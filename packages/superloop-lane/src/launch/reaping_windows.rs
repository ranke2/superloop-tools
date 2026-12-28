//! Windows side of the run unit: a named kill unit takes the place of the transient
//! service and its cgroup.
//!
//! The unit's name is the only part that a record keeps. The name goes with the last
//! handle, so an absent one alone does not show that a run has ended. It counts only
//! together with the absence of every recorded process. A present name can stand for a
//! later unit, so a unit is opened through a recorded process that lives in it. While its
//! owner still ends a unit whose recorded processes are gone, no reading is possible.
//! Even an empty unit misses programs from app packages and processes that a broker such
//! as WMI started for the run, because they are outside it. The access entries of the
//! run's profile stay: every report names them as unmeasured.

use std::fs::{File, OpenOptions};
use std::io::IsTerminal as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use superloop_cli_common::platform::identity::TokenIdentity;
use superloop_cli_common::platform::named_unit::{NamedUnit, in_named_unit, open_named};
use superloop_cli_common::platform::process::{ProcessStamp, priority};
use superloop_cli_common::platform::unit::{Limits, StartRecord, Stream, UnitError, Wait, spawn};

use super::super::{
    driver_identity, helper_identity, helper_parent_identity, launcher_identity, observer_identity,
};
use super::{ReconcileEffects, SCOPE_PREFIX, observing_scope};
use crate::account::Account;
use crate::container_helper::{ProcessPresence, process_presence};
use crate::error::LaneError;
use crate::host_refusal::{detail, refused};

/// The unit is found from every logon session, not only from the one that started it.
pub const OBJECT_PREFIX: &str = r"Global\";
/// Exit status of a process that outlived the launcher.
const STOPPED: u32 = 1;
/// Bound of a forced end, as for the removal of a container.
const END_BOUND: Duration = Duration::from_secs(30);
/// `FILE_SHARE_READ`: neither writing nor deletion is shared.
const SHARE_READ_ONLY: u32 = 1;

/// What a recorded absence of the payload was measured by. The payload starts in the run's
/// unit, so no label of a container runtime is claimed. The word covers the processes of
/// the unit alone, and a proof with it also requires the absence of every recorded process.
pub const PAYLOAD_PROOF: &str = "run-unit";

/// The recorded unit of a run. A proxy is absent, because a record that names one is
/// refused.
pub struct ScopeFields<'a> {
    pub unit: &'a str,
    pub proxy_unit: Option<&'a str>,
    pub invocation: Option<&'a str>,
}

impl<'a> ScopeFields<'a> {
    /// The member of a recovery proof that names the measured unit, and its value.
    pub const fn place(&self) -> (&'static str, &'a str) {
        ("unit", self.unit)
    }
}

/// Whether a word is a unit name that [`run_in_scope`] makes.
pub fn plain_unit(name: &str) -> bool {
    name.strip_prefix(SCOPE_PREFIX).is_some_and(|token| {
        !token.is_empty()
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// Read the unit of a record. A record with the cgroup of a Linux host is refused, and so
/// is one that binds the run to a proxy or whose plan needs one for its vendor hosts.
pub fn scope_fields(record: &Value) -> Result<ScopeFields<'_>, LaneError> {
    let scope = &record["run_scope"];
    let unit = scope["unit"]
        .as_str()
        .ok_or_else(|| LaneError::input("run-scope-record", "unit is absent"))?;
    let hosts = &record["plan"]["vendor_hosts"];
    if !scope["proxy_unit"].is_null()
        || !scope["proxy_invocation"].is_null()
        || hosts
            .as_array()
            .map_or_else(|| !hosts.is_null(), |hosts| !hosts.is_empty())
    {
        return Err(proxy_unfollowed("run scope record"));
    }
    if !plain_unit(unit)
        || ["cgroup", "device", "inode"]
            .iter()
            .any(|key| !scope[*key].is_null())
    {
        return Err(LaneError::input(
            "run-scope-record",
            "scope identity is invalid",
        ));
    }
    Ok(ScopeFields {
        unit,
        proxy_unit: None,
        invocation: None,
    })
}

fn proxy_unfollowed(command: &str) -> LaneError {
    refused(command, "a run unit that ends with its vendor proxy")
}

/// Name the unit of this launcher. Its name in the environment is a claim, and only the
/// unit itself shows whether this process belongs to it.
///
/// # Errors
///
/// Refuses an absent or malformed name and a unit that this process is outside of.
pub fn current_scope(_loop_name: &str) -> Result<Value, LaneError> {
    let unit = std::env::var("SUPERLOOP_RUN_SCOPE_UNIT")
        .map_err(|_| LaneError::input("run-scope", "run unit is absent"))?;
    if !plain_unit(&unit) {
        return Err(LaneError::input("run-scope", "run unit is invalid"));
    }
    let member = in_named_unit(&format!("{OBJECT_PREFIX}{unit}"))
        .map_err(|error| LaneError::operation("run-scope", detail(&error)))?;
    if member != Some(true) {
        return Err(LaneError::input(
            "run-scope",
            "launcher is outside its named unit",
        ));
    }
    Ok(json!({"unit":unit}))
}

/// Start the same command inside a new named unit, wait for it, and end what it leaves.
///
/// The caller owns the unit, so a caller that ends takes the whole run with it, without a
/// recorded end. Ctrl+C reaches the caller but not the unit, so a launch at a terminal is
/// refused.
///
/// shortcut: a console that the caller shares without a terminal stream is not recognised,
/// and Ctrl+C there still breaks the run off; pass it on as a stop request once the
/// platform layer catches it.
///
/// # Errors
///
/// Refuses an invalid launch, a launch behind a vendor proxy or at a terminal, and a
/// failed start.
pub fn run_in_scope(args: &[String]) -> Result<i32, LaneError> {
    let home = crate::caller_home()?;
    if !observing_scope(&home, args)? {
        return Err(proxy_unfollowed("launch"));
    }
    check_console(
        std::io::stdin().is_terminal()
            || std::io::stdout().is_terminal()
            || std::io::stderr().is_terminal(),
    )?;
    let failed = |error: std::io::Error| LaneError::operation("run-scope", error.to_string());
    let unit = format!("{SCOPE_PREFIX}{}", crate::launch::checkout::random_token()?);
    let program = std::env::current_exe().map_err(failed)?;
    let _held = held_program(&program, crate::account::caller())?;
    let mut environment = crate::launch::launch_environment(&home)?;
    environment.insert("SUPERLOOP_RUN_SCOPE_UNIT".into(), unit.clone());
    environment.insert("SUPERLOOP_SCOPE_OBSERVING".into(), "1".into());
    let stdin = std::io::stdin().as_handle().try_clone_to_owned();
    let stdout = std::io::stdout().as_handle().try_clone_to_owned();
    let stderr = std::io::stderr().as_handle().try_clone_to_owned();
    run_unit(StartRecord {
        program,
        arguments: args.iter().map(Into::into).collect(),
        environment: environment
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect(),
        directory: std::env::current_dir().map_err(failed)?,
        inherited: Vec::new(),
        stdin: Stream::Handle(stdin.map_err(failed)?),
        stdout: Stream::Handle(stdout.map_err(failed)?),
        stderr: Stream::Handle(stderr.map_err(failed)?),
        priority: priority().map_err(|error| LaneError::operation("run-scope", detail(&error)))?,
        limits: Limits::default(),
        stop_event: false,
        name: Some(format!("{OBJECT_PREFIX}{unit}")),
    })
}

/// Refuse a launch whose terminal would end this process, and the run with it, on Ctrl+C.
fn check_console(terminal: bool) -> Result<(), LaneError> {
    if terminal {
        return Err(refused("launch", "foreground-console"));
    }
    Ok(())
}

/// Check a program and keep its content and name until the returned file is dropped. The
/// start opens the program by its path, so the file is held before the check begins.
fn held_program(program: &Path, owner: Account) -> Result<File, LaneError> {
    let held = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_ONLY)
        .open(program)
        .map_err(|error| {
            LaneError::operation("run-scope", format!("{}: {error}", program.display()))
        })?;
    crate::pinned::owner_executable(program, owner)?;
    Ok(held)
}

/// Run one command in its unit, end every process that it leaves, and return its status.
fn run_unit(record: StartRecord) -> Result<i32, LaneError> {
    let failed = |error: UnitError| LaneError::operation("run-scope", detail(&error));
    let unit = spawn(record).map_err(failed)?;
    let Wait::Exited(status) = unit.wait(None).map_err(failed)? else {
        return Err(LaneError::operation("run-scope", "launcher end is unknown"));
    };
    if !unit.end(STOPPED, END_BOUND).map_err(failed)? {
        return Err(LaneError::operation(
            "run-reaping",
            "a process of the run outlived its forced end",
        ));
    }
    Ok(status.cast_signed())
}

fn unread(error: &UnitError) -> LaneError {
    LaneError::operation("run-reaping", detail(error))
}

/// The host's name for the recorded unit. A container has names of its own, so a reading
/// from inside one would take every unit for absent.
fn object_name(record: &Value) -> Result<String, LaneError> {
    let unit = scope_fields(record)?.unit;
    let token = TokenIdentity::current()
        .map_err(|error| LaneError::operation("run-reaping", detail(&error)))?;
    if token.container.is_some() {
        return Err(refused("run unit", "a caller outside every container"));
    }
    Ok(format!("{OBJECT_PREFIX}{unit}"))
}

/// Every process that the record names.
fn recorded_processes(record: &Value) -> Result<Vec<(u32, u64)>, LaneError> {
    Ok([
        launcher_identity(record)?,
        driver_identity(record)?,
        helper_identity(record)?,
        helper_parent_identity(record)?,
        observer_identity(record)?,
    ]
    .into_iter()
    .flatten()
    .collect())
}

/// What a launcher reports that owned the units of its helper and its driver. `emptied`
/// says that it saw both of them empty.
pub fn own_units_report(emptied: bool) -> Value {
    if emptied {
        json!({"state":"verified-empty","survivors":[],"container_payload":{"state":"absent","by":PAYLOAD_PROOF}})
    } else {
        json!({"state":"unmeasured","survivors":null,"container_payload":{"state":"unmeasured"}})
    }
}

/// Whether the recorded unit and every recorded process of a run are gone.
///
/// # Errors
///
/// Refuses an invalid record, an unreadable unit and a process whose absence cannot be
/// established.
pub fn run_unit_absent(record: &Value) -> Result<bool, LaneError> {
    if in_named_unit(&object_name(record)?)
        .map_err(|error| unread(&error))?
        .is_some()
    {
        return Ok(false);
    }
    for (pid, start) in recorded_processes(record)? {
        match process_presence(pid, start) {
            ProcessPresence::Absent => {}
            ProcessPresence::Present => return Ok(false),
            ProcessPresence::Unknown => {
                return Err(LaneError::input(
                    "run-presence",
                    "the absence of a recorded process cannot be established",
                ));
            }
        }
    }
    Ok(true)
}

/// Open the recorded unit through a recorded process that lives in it. `None` says that
/// the unit's name is absent.
fn open_recorded(record: &Value) -> Result<Option<NamedUnit>, LaneError> {
    let name = object_name(record)?;
    for (pid, start) in recorded_processes(record)? {
        match open_named(&name, (pid, ProcessStamp::from_raw(start))) {
            Ok(unit) => return Ok(unit),
            Err(UnitError::MemberAbsent) => {}
            Err(error) => return Err(unread(&error)),
        }
    }
    if in_named_unit(&name)
        .map_err(|error| unread(&error))?
        .is_none()
    {
        return Ok(None);
    }
    Err(LaneError::operation(
        "run-reaping",
        "the run unit is still held, and no recorded process lives in it",
    ))
}

/// The processes of an opened unit as a report names them.
fn members(unit: &NamedUnit) -> Result<Vec<Value>, LaneError> {
    Ok(unit
        .processes()
        .map_err(|error| unread(&error))?
        .into_iter()
        .map(|(pid, stamp)| json!({"pid":pid,"start":stamp.map(ProcessStamp::as_raw)}))
        .collect())
}

/// Measure and end what an interrupted run left in its unit.
///
/// # Errors
///
/// Refuses an invalid record, a unit that this process belongs to, and one that is held
/// without a recorded process or cannot be read.
pub fn reap_interrupted_scope(record: &Value, _owner_home: &Path) -> Result<Value, LaneError> {
    let name = scope_fields(record)?.unit;
    let Some(unit) = open_recorded(record)? else {
        if !run_unit_absent(record)? {
            return Err(LaneError::operation(
                "run-reaping",
                "a recorded process lives outside the ended run unit",
            ));
        }
        return Ok(json!({"state":"collected","unit":name,
            "container_payload":{"state":"absent","by":PAYLOAD_PROOF},
            "access_entries":{"state":"unmeasured"}}));
    };
    let before = members(&unit)?;
    let own = std::process::id();
    if before.iter().any(|member| member["pid"] == own) {
        return Err(LaneError::input(
            "run-reaping",
            "this process belongs to the run unit that it would end",
        ));
    }
    let empty = unit.is_empty().map_err(|error| unread(&error))?;
    let ended = empty
        || unit
            .end(STOPPED, END_BOUND)
            .map_err(|error| unread(&error))?;
    let after = members(&unit)?;
    let (state, payload) = match (empty, ended && after.is_empty()) {
        (true, true) => ("verified-empty", "absent"),
        (false, true) => ("survivors-reaped", "absent"),
        _ => ("cleanup-failed", "unmeasured"),
    };
    Ok(
        json!({"state":state,"unit":name,"before":before,"after":after,"survivors":before,
        "container_payload":{"state":payload,"by":PAYLOAD_PROOF},
        "access_entries":{"state":"unmeasured"}}),
    )
}

/// The host as reconciliation sees it.
pub struct HostEffects<'a> {
    pub owner_home: &'a Path,
    /// The report of a unit that is already ended.
    pub reaped: Option<Value>,
}

impl ReconcileEffects for HostEffects<'_> {
    fn show(&mut self, unit: &str) -> Result<(String, String), LaneError> {
        let held =
            in_named_unit(&format!("{OBJECT_PREFIX}{unit}")).map_err(|error| unread(&error))?;
        let state = if held.is_some() { "active" } else { "inactive" };
        Ok((state.into(), String::new()))
    }

    fn presence(&mut self, pid: u32, start: u64) -> ProcessPresence {
        process_presence(pid, start)
    }

    /// The name alone can stand for a later unit, so nothing ends here: `payload` ends the
    /// unit through a recorded process.
    fn stop(&mut self, _unit: &str) -> Result<(), LaneError> {
        Ok(())
    }

    fn reap(&mut self, record: &Value) -> Result<Value, LaneError> {
        self.reaped
            .take()
            .map_or_else(|| reap_interrupted_scope(record, self.owner_home), Ok)
    }

    /// The payload lives in the unit, so the measurement that `reap` reports is made here.
    fn payload(&mut self, record: &Value) -> Result<Value, LaneError> {
        let report = reap_interrupted_scope(record, self.owner_home)?;
        let payload = report["container_payload"].clone();
        self.reaped = Some(report);
        Ok(payload)
    }
}

#[cfg(test)]
#[path = "reaping_windows_tests.rs"]
pub mod tests;
