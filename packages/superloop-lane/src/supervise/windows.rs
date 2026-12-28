//! The foreground supervisor.
//!
//! One process holds the lock of a loop, starts the services of its record in order
//! and holds each in a kill unit. A service starts when all earlier ones accept on
//! their channels, and it ends when an earlier one ends. The units end with the
//! supervisor, also when it is killed or its console closes; only the stop command
//! and an inherited stop event give the services time to end by themselves.
//!
//! Nothing starts a supervisor at sign-in or after a restart of the host.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::channel::{
    ChannelError, Connection, Incoming, Listener, connect, listen,
};
use superloop_cli_common::platform::clock::awake_clock;
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Strength, owner_and_host, require_strength,
};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::process::{ProcessState, process_identity};
use superloop_cli_common::platform::publish::{Existing, PublishError, publish, stage};
use superloop_cli_common::platform::unit::{
    Limits, Priority, StartRecord, StopRequest, StopSignal, Stream, Unit, UnitError, Wait, spawn,
};
use superloop_cli_common::platform::validate_component;

use crate::build::hex_digest;
use crate::error::LaneError;
use crate::host_refusal;
use crate::pinned::hold_trusted;

const SCHEMA: u32 = 1;
const RECORD_FILE: &str = "lane-services.json";
/// Below the folder that no worker grant may cover.
const STATE_ROOT: &str = r".local\state\superloop\lane";
const STATE_FILE: &str = "supervise.json";
const STAGED_STATE: &str = "supervise.json.next";
const LOCK_FILE: &str = "supervise.lock";
const LOCAL_FOLDER: &str = "a link-free folder below a folder of a local NTFS drive";
const FILE_BYTES_MAX: u64 = 65_536;
const SERVICES_MAX: usize = 4;

/// The host releases the lock of an ended process without naming a time.
const LOCK_WAIT: Duration = Duration::from_secs(1);
/// Longest wait for a control client, and so the pause between two judgements of the
/// services.
const TICK: Duration = Duration::from_millis(250);
/// Pause between two looks at the processes of the units, as in [`Unit::wait`].
const LOOK: Duration = Duration::from_millis(50);
const PROBE_LIMIT: Duration = Duration::from_millis(100);
const READY_LIMIT: Duration = Duration::from_secs(60);
/// `TimeoutStopSec` of the worker unit.
pub(super) const STOP_GRACE: Duration = Duration::from_secs(10);
const END_CONFIRMATION: Duration = Duration::from_secs(5);
/// Covers the grace and the confirmation of every service twice, because a stop can
/// arrive while the end of a service already takes its dependents down.
const STOP_LIMIT: Duration = Duration::from_secs(120);
const CONTROL_LIMIT: Duration = Duration::from_secs(5);
/// A service that was ready for this long starts a new count of failures.
const STEADY: Duration = Duration::from_secs(60);
/// `StartLimitBurst` of the user units' manager.
const STARTS_MAX: u32 = 5;
/// Exit code that only the supervisor gives a service.
const ENDED: u32 = 0xE053_544F;

const STOP_WORD: &str = "stop";
const STOPPED_WORD: &str = "stopped";

/// Names that a service receives when the supervisor has them. Nothing else passes,
/// so a session that starts the supervisor does not redirect its services, as the
/// user units' manager keeps the variables of a shell away.
const ENVIRONMENT: &[&str] = &[
    "APPDATA",
    "COMPUTERNAME",
    "ComSpec",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "PATH",
    "PATHEXT",
    "ProgramData",
    "ProgramFiles",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

/// The supervision record of one loop, beside its installation generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Services {
    pub schema: u32,
    #[serde(rename = "loop")]
    pub loop_name: String,
    /// In start order. Each service depends on all earlier ones.
    pub services: Vec<Service>,
}

/// One supervised program.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub program: PathBuf,
    pub arguments: Vec<String>,
    /// Lower-case hexadecimal digest of the program file.
    pub sha256: String,
    /// The channel name on which the program accepts once it is ready.
    pub channel: String,
    /// Pause before a restart after a failure, as `RestartSec`.
    pub restart_pause_seconds: u64,
}

/// What an observation establishes about the supervisor of a loop.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Condition {
    /// No supervisor runs, and no recorded service process was found.
    Stopped,
    Starting,
    /// Every service accepts on its channel.
    Ready,
    Stopping,
    /// The last supervisor gave up; the detail names the cause.
    Failed,
    /// The host refused an observation, or a recorded service process outlived its
    /// supervisor. Callers treat the services as running.
    Unknown,
}

/// Progress of one service inside a running supervisor.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ServicePhase {
    Waiting,
    Starting,
    Ready,
    /// Its end has begun and is not confirmed.
    Ending,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub id: u32,
    /// Creation stamp, comparable on the recording host only.
    pub stamp: u64,
}

/// The recorded state of one service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceState {
    pub name: String,
    pub program: PathBuf,
    pub sha256: String,
    pub state: ServicePhase,
    pub process: Option<Process>,
    /// The processes that were left when the end of the service failed. An empty list
    /// means that the host did not name them.
    pub left: Option<Vec<Process>>,
}

/// The published state of one supervisor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub schema: u32,
    #[serde(rename = "loop")]
    pub loop_name: String,
    #[serde(rename = "state")]
    pub condition: Condition,
    pub detail: Option<String>,
    pub supervisor: Process,
    /// Name of the channel that takes the stop command.
    pub control: String,
    pub record_sha256: String,
    pub services: Vec<ServiceState>,
}

/// The answer to `supervise status`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Status {
    pub state: Condition,
    pub detail: Option<String>,
    /// The holder, while it runs or cannot be observed.
    pub supervisor: Option<Process>,
    /// Digest of the supervision record that the holder read.
    pub record_sha256: Option<String>,
    pub services: Vec<ServiceState>,
}

/// Run `supervise {start|status|stop} LOOP` and return its report.
///
/// # Errors
///
/// A usage error, or the errors of [`start`], [`status`] and [`stop`].
pub fn run(words: &[impl AsRef<OsStr>]) -> Result<Value, LaneError> {
    let usage = || LaneError::input("supervise-usage", "supervise {start|status|stop} LOOP");
    let [action, loop_name] = words else {
        return Err(usage());
    };
    let (Some(action), Some(loop_name)) = (action.as_ref().to_str(), loop_name.as_ref().to_str())
    else {
        return Err(usage());
    };
    let command: fn(&Path, &str) -> Result<Value, LaneError> = match action {
        "start" => start,
        "status" => |home, loop_name| {
            serde_json::to_value(status(home, loop_name)?)
                .map_err(|error| LaneError::operation("supervise-state", error.to_string()))
        },
        "stop" => stop,
        _ => return Err(usage()),
    };
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let mut report = command(&crate::caller_home()?, loop_name)?;
    report["schema"] = json!(SCHEMA);
    report["command"] = json!(format!("supervise {action}"));
    report["loop"] = json!(loop_name);
    Ok(report)
}

/// The path of a loop's supervision record, beside its installation generation.
#[must_use]
pub fn record_path(home: &Path, loop_name: &str) -> PathBuf {
    home.join(r".config\loops")
        .join(loop_name)
        .join(RECORD_FILE)
}

/// Supervise the services of a loop until a stop is requested or a service is given up.
///
/// A service that ends with a failure is restarted after its pause, together with the
/// services after it. It is given up, and the supervisor with it, after
/// five failures without a minute of readiness in between, after status 2, which names
/// a refusal that a restart repeats, and after an end without a failure. A host failure
/// at the start of a program, such as a scanner that holds the file, counts as a
/// failure of its service.
///
/// # Errors
///
/// `supervise-busy` for a second supervisor; `supervise-record` and
/// `supervise-program` for a record or program that is absent, malformed, changed or
/// replaceable by others; `supervise-service` for a service that is given up;
/// `supervise-end` for one whose end is not confirmed.
pub fn start(home: &Path, loop_name: &str) -> Result<Value, LaneError> {
    require_owner("supervise start")?;
    // Before the state folder is created, so that a mistyped loop leaves none.
    read_record(home, loop_name)?;
    let _lock = take_lock(home, loop_name)?;
    let folder = prepare_state(home, loop_name)?;
    // The lock keeps the installation from replacing what is read from here on.
    let (record, record_sha256) = read_record(home, loop_name)?;
    let supervisor = own_process()?;
    let control = format!(
        "superloop-lane-supervise-{loop_name}-{}-{}",
        supervisor.id, supervisor.stamp
    );
    let listener = listen(&control, &[]).map_err(|error| host("supervise-control", &error))?;
    let signal = StopSignal::from_environment().map_err(|error| host("supervise-stop", &error))?;
    let mut running = Supervisor {
        home,
        folder,
        state: State {
            schema: SCHEMA,
            loop_name: loop_name.to_owned(),
            condition: Condition::Starting,
            detail: None,
            supervisor,
            control,
            record_sha256,
            services: Vec::new(),
        },
        slots: record.services.into_iter().map(Slot::new).collect(),
        published: None,
    };
    // A supervisor whose control channel nobody can learn could not be stopped.
    running.write_state(&running.current())?;
    let outcome = running.supervise(&listener, signal.as_ref());
    let ended = running.end_from(0, Condition::Stopping);
    let (client, result) = match (outcome, ended) {
        (Ok(client), ended) => (client, ended),
        (Err(error), Ok(())) => (None, Err(error)),
        (Err(mut error), Err(ended)) => {
            error.detail = format!("{}; {ended}", error.detail);
            (None, Err(error))
        }
    };
    if let Err(error) = &result {
        running.state.condition = Condition::Failed;
        running.state.detail = Some(error.line());
        running.publish_state();
    } else {
        // A state that stays names an ended process and reads as stopped.
        drop(running.folder.remove(OsStr::new(STATE_FILE), Kind::File));
    }
    if let Some(mut client) = client {
        let answer = result
            .as_ref()
            .map_or_else(LaneError::line, |()| STOPPED_WORD.to_owned());
        // The client that left early observes the end by `supervise status`.
        drop(
            client
                .outgoing
                .write_all(format!("{answer}\n").as_bytes(), CONTROL_LIMIT),
        );
    }
    result.map(|()| json!({"state": Condition::Stopped, "reason": "stop-request"}))
}

/// Observe the supervisor of a loop without changing or creating anything.
///
/// A start that has not published its state is reported as stopped: none of its
/// services runs at that time.
///
/// # Errors
///
/// `supervise-state` for a state that is malformed or replaceable by others. An
/// unreadable state is never reported as stopped.
pub fn status(home: &Path, loop_name: &str) -> Result<Status, LaneError> {
    let observed = match open_state(home, loop_name)? {
        Some(folder) => read_state(&folder, loop_name)?,
        None => None,
    };
    Ok(observed.map_or_else(
        || Status {
            state: Condition::Stopped,
            detail: None,
            supervisor: None,
            record_sha256: None,
            services: Vec::new(),
        },
        |state| judge(state, &process_identity),
    ))
}

/// Ask the supervisor of a loop to end, and wait until no service process is left.
///
/// Without a supervisor the call changes nothing, waits for the service processes that the
/// state names, and reports `changed: false`. The state names the first process of each
/// service and what a failed end left. Another descendant, which the host ends with the
/// unit of a killed supervisor, can outlast the return by a moment.
///
/// # Errors
///
/// `supervise-busy` while a start has not published its state, and `supervise-stop`
/// when the end is not confirmed.
pub fn stop(home: &Path, loop_name: &str) -> Result<Value, LaneError> {
    require_owner("supervise stop")?;
    let report = |changed: bool| json!({"state": Condition::Stopped, "changed": changed});
    let Some(folder) = open_state(home, loop_name)? else {
        return Ok(report(false));
    };
    let state = read_state(&folder, loop_name)?;
    let judged = state.clone().map(|state| judge(state, &process_identity));
    let (Some(state), Some(holder)) = (state, judged.and_then(|status| status.supervisor)) else {
        // The lock shows that no start is under way behind an old or absent state.
        drop(take_lock(home, loop_name)?);
        let begun = Instant::now();
        // The host ends the units of a killed supervisor without naming a time.
        while let Status {
            state: Condition::Unknown,
            detail,
            ..
        } = status(home, loop_name)?
        {
            if begun.elapsed() >= END_CONFIRMATION {
                return Err(LaneError::operation(
                    "supervise-stop",
                    detail.unwrap_or_default(),
                ));
            }
            thread::sleep(TICK);
        }
        return Ok(report(false));
    };
    let failed = |error: ChannelError| host("supervise-stop", &error);
    let mut control = connect(&state.control, CONTROL_LIMIT).map_err(failed)?;
    // Another process of the owner's account could serve the name.
    if (control.peer.process_id, control.peer.stamp.as_raw()) != (holder.id, holder.stamp) {
        return Err(LaneError::input(
            "supervise-stop",
            format!(
                "process {} serves the control channel of supervisor process {}",
                control.peer.process_id, holder.id
            ),
        ));
    }
    control
        .outgoing
        .write_all(format!("{STOP_WORD}\n").as_bytes(), CONTROL_LIMIT)
        .map_err(failed)?;
    let answer = read_line(&mut control.incoming, STOP_LIMIT).map_err(failed)?;
    if answer == STOPPED_WORD {
        Ok(report(true))
    } else {
        Err(LaneError::operation(
            "supervise-stop",
            if answer.is_empty() {
                "the supervisor ended without confirming the end of its services".to_owned()
            } else {
                answer
            },
        ))
    }
}

/// Exclude every supervisor of the loop while the returned value lives.
///
/// An installation holds the lock while it replaces the generation and the pointer to it.
///
/// # Errors
///
/// `supervise-busy` while a supervisor or an installation holds it, or a host error.
pub fn take_lock(home: &Path, loop_name: &str) -> Result<FileLock, LaneError> {
    let folder = prepare_state(home, loop_name)?;
    FileLock::acquire(
        &folder,
        OsStr::new(LOCK_FILE),
        LockMode::Exclusive,
        LOCK_WAIT,
    )
    .map_err(|error| lock_refusal(&folder, loop_name, &error))
}

/// Refuse as [`take_lock`] does while another process holds the lock, and create nothing.
/// Without the lock file nobody holds it.
///
/// # Errors
///
/// `supervise-busy` while a supervisor or an installation holds the lock, or a host error.
pub fn probe_lock(home: &Path, loop_name: &str) -> Result<(), LaneError> {
    let Some(folder) = open_state(home, loop_name)? else {
        return Ok(());
    };
    match FileLock::acquire_existing(&folder, OsStr::new(LOCK_FILE), LockMode::Shared, LOCK_WAIT) {
        Err(LockError::Dir(DirError::NotFound)) => Ok(()),
        probed => probed
            .map(drop)
            .map_err(|error| lock_refusal(&folder, loop_name, &error)),
    }
}

fn lock_refusal(folder: &Dir, loop_name: &str, error: &LockError) -> LaneError {
    if !matches!(error, LockError::Timeout(_)) {
        return host("supervise-lock", error);
    }
    let holder = read_state(folder, loop_name).ok().flatten();
    LaneError::input(
        "supervise-busy",
        format!(
            "another process holds the supervision lock of loop {loop_name}{}",
            holder.map_or_else(String::new, |state| format!(
                "; the last recorded supervisor is process {}",
                state.supervisor.id
            ))
        ),
    )
}

/// Only the owner outside every loop and container controls the services: they would
/// inherit the caller's identity.
fn require_owner(command: &str) -> Result<(), LaneError> {
    match require_strength(command, &[Strength::Owner]) {
        Ok(_) => Ok(()),
        Err(error) => Err(identity_refusal(&error)),
    }
}

pub(super) fn identity_refusal(error: &IdentityError) -> LaneError {
    match error {
        IdentityError::StrengthInsufficient {
            command,
            accepted,
            actual,
        } => LaneError::input(
            "identity-strength-insufficient",
            format!("{command} accepts {accepted:?}, found {actual:?}"),
        ),
        error => host("supervise-identity", error),
    }
}

fn host(kind: &'static str, error: &(dyn Error + 'static)) -> LaneError {
    LaneError::operation(kind, host_refusal::detail(error))
}

/// Name a storage that the host layer cannot hold, a path that others control, or
/// the host's failure.
fn refusal(kind: &'static str, path: &Path, error: &AccessError) -> LaneError {
    match error {
        AccessError::Dir(DirError::PathForm | DirError::StorageUnsupported(_)) => {
            host_refusal::refused("supervise", LOCAL_FOLDER)
        }
        AccessError::UntrustedReplacer { .. }
        | AccessError::Dir(
            DirError::NotFound
            | DirError::LinkRefused(_)
            | DirError::NameRefused(_)
            | DirError::KindMismatch,
        ) => LaneError::input(kind, format!("{}: {error}", path.display())),
        _ => LaneError::operation(
            kind,
            format!("{}: {}", path.display(), host_refusal::detail(error)),
        ),
    }
}

/// Refuse an object that anyone but the owner, SYSTEM and administrators can replace.
fn trusted_only(object: BorrowedHandle<'_>) -> Result<(), AccessError> {
    verify_only_trusted_can_replace(object, &owner_and_host()?)
}

/// Open a file that only trusted principals can replace.
fn open_trusted(folder: &Dir, name: &OsStr) -> Result<File, AccessError> {
    let file = folder.open_file(Path::new(name), Access::Read)?;
    trusted_only(file.as_handle())?;
    Ok(file)
}

/// Hold the folder of a file and open the file in the named way, if only trusted
/// principals can replace the file or any folder above it.
fn open_custody(
    kind: &'static str,
    path: &Path,
    open: impl FnOnce(&Dir, &OsStr) -> Result<File, AccessError>,
) -> Result<(Dir, File), LaneError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal(kind, path, &DirError::PathForm.into()));
    };
    let trusted = owner_and_host().map_err(|error| refusal(kind, path, &error.into()))?;
    let folder = hold_trusted(parent, &trusted, Access::Traverse)
        .map_err(|(folder, error)| refusal(kind, &folder, &error))?;
    let file = open(&folder, name).map_err(|error| refusal(kind, path, &error))?;
    Ok((folder, file))
}

fn read_bounded(kind: &'static str, path: &Path, file: File) -> Result<Vec<u8>, LaneError> {
    let mut bytes = Vec::new();
    file.take(FILE_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| LaneError::operation(kind, format!("{}: {error}", path.display())))?;
    if bytes.len() as u64 > FILE_BYTES_MAX {
        return Err(LaneError::input(
            kind,
            format!("{} exceeds {FILE_BYTES_MAX} bytes", path.display()),
        ));
    }
    Ok(bytes)
}

/// Read and check the supervision record, and return it with its digest.
pub fn read_record(home: &Path, loop_name: &str) -> Result<(Services, String), LaneError> {
    let path = record_path(home, loop_name);
    let (_folder, file) = open_custody("supervise-record", &path, open_trusted)?;
    let bytes = read_bounded("supervise-record", &path, file)?;
    let malformed = |reason: String| {
        LaneError::input("supervise-record", format!("{}: {reason}", path.display()))
    };
    let record: Services =
        serde_json::from_slice(&bytes).map_err(|error| malformed(error.to_string()))?;
    check_record(&record, loop_name).map_err(malformed)?;
    Ok((record, hex_digest(&bytes)))
}

/// Check what the types do not carry.
pub fn check_record(record: &Services, loop_name: &str) -> Result<(), String> {
    if record.schema != SCHEMA {
        return Err(format!("schema {} is unknown", record.schema));
    }
    if record.loop_name != loop_name {
        return Err(format!("the record belongs to loop {}", record.loop_name));
    }
    if !(1..=SERVICES_MAX).contains(&record.services.len()) {
        return Err(format!(
            "the record names 0 or more than {SERVICES_MAX} services"
        ));
    }
    for (index, service) in record.services.iter().enumerate() {
        let fault = if service.name.is_empty()
            || !service
                .name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        {
            "the name is not made of lower-case letters and hyphens"
        } else if record.services[..index]
            .iter()
            .any(|earlier| earlier.name == service.name)
        {
            "the name appears twice"
        } else if !service.program.is_absolute() {
            "the program path is not absolute"
        } else if service.sha256.len() != 64
            || !service
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            "sha256 is no lower-case digest"
        } else if validate_component(OsStr::new(&service.channel)).is_err() {
            "the channel name is not representable"
        } else if !(1..=600).contains(&service.restart_pause_seconds) {
            "restart_pause_seconds is outside 1 to 600"
        } else {
            continue;
        };
        return Err(format!("service {:?}: {fault}", service.name));
    }
    Ok(())
}

fn state_path(home: &Path, loop_name: &str) -> PathBuf {
    home.join(STATE_ROOT).join(loop_name)
}

/// Hold the loop's state folder for a writer, creating it with its private rule.
fn prepare_state(home: &Path, loop_name: &str) -> Result<Dir, LaneError> {
    let root = home.join(STATE_ROOT);
    fs::create_dir_all(&root).map_err(|error| host("supervise-state", &error))?;
    let open = || -> Result<Dir, AccessError> {
        let root = Dir::open_root(&root)?;
        let policy = AccessPolicy::owner_only(Principal::current()?).for_subtree();
        let folder = match create_dir_with(&root, OsStr::new(loop_name), &policy) {
            Err(AccessError::Dir(DirError::AlreadyExists)) => {
                root.open_dir(Path::new(loop_name), Access::Write)?
            }
            created => created?,
        };
        trusted_only(folder.as_handle())?;
        Ok(folder)
    };
    open().map_err(|error| refusal("supervise-state", &state_path(home, loop_name), &error))
}

/// Hold an existing state folder. The right to write serves the lock of a stop.
fn open_state(home: &Path, loop_name: &str) -> Result<Option<Dir>, LaneError> {
    let path = state_path(home, loop_name);
    match Dir::open_root(&path)
        .map_err(AccessError::from)
        .and_then(|folder| trusted_only(folder.as_handle()).map(|()| folder))
    {
        Ok(folder) => Ok(Some(folder)),
        Err(AccessError::Dir(DirError::NotFound)) => Ok(None),
        Err(error) => Err(refusal("supervise-state", &path, &error)),
    }
}

fn read_state(folder: &Dir, loop_name: &str) -> Result<Option<State>, LaneError> {
    let path = Path::new(STATE_FILE);
    let file = match open_trusted(folder, path.as_os_str()) {
        Err(AccessError::Dir(DirError::NotFound)) => return Ok(None),
        opened => opened.map_err(|error| refusal("supervise-state", path, &error))?,
    };
    let bytes = read_bounded("supervise-state", path, file)?;
    let state: State = serde_json::from_slice(&bytes)
        .map_err(|error| LaneError::input("supervise-state", format!("{STATE_FILE}: {error}")))?;
    if state.schema != SCHEMA || state.loop_name != loop_name {
        return Err(LaneError::input(
            "supervise-state",
            format!("{STATE_FILE} has another schema or belongs to another loop"),
        ));
    }
    Ok(Some(state))
}

/// Judge a recorded state by what the host says about its processes.
///
/// The recorded phase holds only while the recorded process lives. An identifier with
/// another creation stamp belongs to a later process. A failed end whose processes the
/// host did not name stays unknown until the next start.
pub(super) fn judge(state: State, observe: &dyn Fn(u32) -> ProcessState) -> Status {
    let recorded = |process: Process| match observe(process.id) {
        ProcessState::Live(stamp) if stamp.as_raw() == process.stamp => Ok(true),
        ProcessState::Live(_) | ProcessState::Dead => Ok(false),
        ProcessState::Unknown(reason) => Err(reason),
    };
    let (condition, detail, holds) = match recorded(state.supervisor) {
        Ok(true) => (state.condition, state.detail, true),
        Err(reason) => (
            Condition::Unknown,
            Some(format!(
                "supervisor process {}: {reason}",
                state.supervisor.id
            )),
            true,
        ),
        Ok(false) => {
            let left = state.services.iter().find_map(|service| {
                if service.left.as_ref().is_some_and(Vec::is_empty) {
                    return Some(format!(
                        "the end of service {} was not confirmed",
                        service.name
                    ));
                }
                service
                    .process
                    .iter()
                    .chain(service.left.iter().flatten())
                    .find_map(|process| match recorded(*process) {
                        Ok(false) => None,
                        Ok(true) => Some(format!(
                            "service {} process {} outlived its supervisor",
                            service.name, process.id
                        )),
                        Err(reason) => Some(format!(
                            "service {} process {}: {reason}",
                            service.name, process.id
                        )),
                    })
            });
            match (left, state.condition) {
                (Some(left), _) => (Condition::Unknown, Some(left), false),
                (None, Condition::Failed) => (Condition::Failed, state.detail, false),
                (None, _) => (Condition::Stopped, None, false),
            }
        }
    };
    Status {
        state: condition,
        detail,
        supervisor: holds.then_some(state.supervisor),
        record_sha256: Some(state.record_sha256),
        services: state.services,
    }
}

fn own_process() -> Result<Process, LaneError> {
    let id = std::process::id();
    match process_identity(id) {
        ProcessState::Live(stamp) => Ok(Process {
            id,
            stamp: stamp.as_raw(),
        }),
        ProcessState::Dead | ProcessState::Unknown(_) => Err(LaneError::operation(
            "supervise-identity",
            "the supervisor cannot observe its own process",
        )),
    }
}

/// Print one progress line. A closed standard error does not end the services.
fn note(line: std::fmt::Arguments<'_>) {
    drop(writeln!(io::stderr().lock(), "supervise {line}"));
}

/// Read up to a line end or the end of input. `limit` bounds each wait for bytes.
fn read_line(incoming: &mut Incoming, limit: Duration) -> Result<String, ChannelError> {
    let mut line = Vec::new();
    let mut buffer = [0_u8; 512];
    while !line.contains(&b'\n') && line.len() < 4096 {
        let count = incoming.read(&mut buffer, limit)?;
        if count == 0 {
            break;
        }
        line.extend_from_slice(&buffer[..count]);
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
}

/// Wait one tick for a stop command, and call `look` after every [`LOOK`] without a
/// client. A client that sends anything else is dropped.
pub(super) fn stop_request(
    listener: &Listener,
    mut look: impl FnMut() -> Result<(), LaneError>,
) -> Result<Option<Connection>, LaneError> {
    let begun = Instant::now();
    loop {
        match listener.accept(LOOK) {
            Ok(mut client) => {
                let word = read_line(&mut client.incoming, LOCK_WAIT);
                return Ok(word.is_ok_and(|word| word == STOP_WORD).then_some(client));
            }
            Err(ChannelError::Timeout(_)) => look()?,
            Err(ChannelError::PeerNotAttested(_)) => return Ok(None),
            Err(error) => return Err(host("supervise-control", &error)),
        }
        if begun.elapsed() >= TICK {
            return Ok(None);
        }
    }
}

/// What follows the end of a service that nobody asked to stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Next {
    /// Start again; the number counts the failures without steady readiness.
    Restart(u32),
    GiveUp(&'static str),
}

/// Decide by the exit code, or by its absence for a service that never got ready.
pub(super) const fn after_end(code: Option<u32>, steady: bool, failures: u32) -> Next {
    match code {
        Some(0) => Next::GiveUp("ended without a failure"),
        Some(2) => Next::GiveUp("refused; a restart would repeat the refusal"),
        _ => {
            let failures = if steady { 1 } else { failures + 1 };
            if failures >= STARTS_MAX {
                Next::GiveUp("failed repeatedly")
            } else {
                Next::Restart(failures)
            }
        }
    }
}

/// One service and its unit, while it has one.
pub(super) struct Slot {
    service: Service,
    /// Kept until its end is confirmed.
    pub(super) unit: Option<Unit>,
    ending: bool,
    left: Option<Vec<Process>>,
    started: Duration,
    ready_since: Option<Duration>,
    failures: u32,
    /// On the awake clock, as the other times here.
    start_after: Duration,
}

impl Slot {
    pub(super) const fn new(service: Service) -> Self {
        Self {
            service,
            unit: None,
            ending: false,
            left: None,
            started: Duration::ZERO,
            ready_since: None,
            failures: 0,
            start_after: Duration::ZERO,
        }
    }

    pub(super) fn state(&self) -> ServiceState {
        ServiceState {
            name: self.service.name.clone(),
            program: self.service.program.clone(),
            sha256: self.service.sha256.clone(),
            state: match (&self.unit, self.ready_since) {
                (None, _) => ServicePhase::Waiting,
                (Some(_), _) if self.ending => ServicePhase::Ending,
                (Some(_), None) => ServicePhase::Starting,
                (Some(_), Some(_)) => ServicePhase::Ready,
            },
            process: self.unit.as_ref().map(|unit| Process {
                id: unit.process_id(),
                stamp: unit.stamp().as_raw(),
            }),
            left: self.left.clone(),
        }
    }

    /// Let the unit remember its processes, so that its end awaits also those that the
    /// service ends itself. [`Supervisor::advance`] judges the end of the service.
    pub(super) fn look(&self) -> Result<(), LaneError> {
        self.unit
            .as_ref()
            .map_or(Ok(()), |unit| unit.wait(Some(Duration::ZERO)).map(drop))
            .map_err(|error| host("supervise-service", &error))
    }

    pub(super) fn end(&mut self) -> Result<(), LaneError> {
        let Some(unit) = &self.unit else {
            return Ok(());
        };
        let ended = end_unit(unit, &self.service.name);
        self.settle(ended)
    }

    /// Release the unit after a confirmed end. After a failed one keep it and record
    /// what is left, so that the published state never passes the service off as ended.
    pub(super) fn settle(&mut self, ended: Result<(), LaneError>) -> Result<(), LaneError> {
        if ended.is_ok() {
            self.unit = None;
            self.ending = false;
            self.left = None;
            note(format_args!("service={} state=ended", self.service.name));
        } else {
            self.ending = true;
            self.left = self.unit.as_ref().map(remaining);
        }
        ended
    }
}

/// End the unit, politely first, and confirm that each process seen in it has ended.
/// [`Unit::end`] names the one that is not awaited.
fn end_unit(unit: &Unit, name: &str) -> Result<(), LaneError> {
    let failed = |error| host("supervise-end", &error);
    // Before the request, because a service can obey it by ending units of its own, whose
    // processes leave this unit's list before they are gone. A failed look leaves the end
    // unconfirmed.
    let looked = unit.wait(Some(Duration::ZERO));
    // The forced end below covers a request that failed or is ignored.
    if matches!(unit.request_stop(), Ok(StopRequest::EventSet)) {
        drop(unit.wait(Some(STOP_GRACE)));
    }
    let ended = unit.end(ENDED, END_CONFIRMATION).map_err(failed)?;
    looked.map_err(failed)?;
    if !ended {
        return Err(LaneError::operation(
            "supervise-end",
            format!("service {name} still has processes"),
        ));
    }
    Ok(())
}

/// The live processes of a unit. The list is empty when the host does not name all.
fn remaining(unit: &Unit) -> Vec<Process> {
    unit.process_ids()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|id| match process_identity(id) {
            ProcessState::Live(stamp) => Some(Some(Process {
                id,
                stamp: stamp.as_raw(),
            })),
            ProcessState::Dead => None,
            ProcessState::Unknown(_) => Some(None),
        })
        .collect::<Option<_>>()
        .unwrap_or_default()
}

struct Supervisor<'a> {
    home: &'a Path,
    folder: Dir,
    /// Without the services, which [`Supervisor::current`] reads from the slots.
    state: State,
    slots: Vec<Slot>,
    published: Option<State>,
}

impl Supervisor<'_> {
    /// Run until a stop is requested. The result carries the client that asked.
    fn supervise(
        &mut self,
        listener: &Listener,
        signal: Option<&StopSignal>,
    ) -> Result<Option<Connection>, LaneError> {
        loop {
            self.advance()?;
            let ready = self.slots.iter().all(|slot| slot.ready_since.is_some());
            self.state.condition = if ready {
                Condition::Ready
            } else {
                Condition::Starting
            };
            self.publish_state();
            let look = || self.slots.iter().try_for_each(Slot::look);
            if let Some(client) = stop_request(listener, look)? {
                return Ok(Some(client));
            }
            if let Some(signal) = signal
                && signal
                    .wait(Duration::ZERO)
                    .map_err(|error| host("supervise-stop", &error))?
            {
                return Ok(None);
            }
        }
    }

    /// Look at each service once, up to the first that is not ready.
    fn advance(&mut self) -> Result<(), LaneError> {
        for index in 0..self.slots.len() {
            let now = awake_clock().map_err(|error| host("supervise-clock", &error))?;
            let slot = &mut self.slots[index];
            let Some(unit) = &slot.unit else {
                if now >= slot.start_after {
                    match start_service(self.home, &slot.service) {
                        Ok(unit) => {
                            slot.unit = Some(unit);
                            slot.started = now;
                        }
                        // Only a refusal is certain to repeat itself.
                        Err(error) if error.status == 2 => return Err(error),
                        Err(error) => return self.recover(index, None, &error.line(), now),
                    }
                }
                return Ok(());
            };
            let ended = match unit
                .wait(Some(Duration::ZERO))
                .map_err(|error| host("supervise-service", &error))?
            {
                Wait::Exited(code) => Some((Some(code), format!("status {code}"))),
                Wait::DeadlineReached if slot.ready_since.is_some() => None,
                Wait::DeadlineReached => match accepts(&slot.service.channel, unit) {
                    Ok(()) => {
                        note(format_args!("service={} state=ready", slot.service.name));
                        slot.ready_since = Some(now);
                        None
                    }
                    Err(reason) if now.saturating_sub(slot.started) >= READY_LIMIT => {
                        Some((None, format!("not ready after {READY_LIMIT:?}: {reason}")))
                    }
                    Err(_) => return Ok(()),
                },
            };
            if let Some((code, cause)) = ended {
                return self.recover(index, code, &cause, now);
            }
        }
        Ok(())
    }

    /// Take a failed service down with its dependents, and plan its restart or give up.
    fn recover(
        &mut self,
        index: usize,
        code: Option<u32>,
        cause: &str,
        now: Duration,
    ) -> Result<(), LaneError> {
        let slot = &self.slots[index];
        let steady = slot
            .ready_since
            .is_some_and(|since| now.saturating_sub(since) >= STEADY);
        let next = after_end(code, steady, slot.failures);
        note(format_args!("service={} {cause}", slot.service.name));
        self.end_from(index, Condition::Starting)?;
        let slot = &mut self.slots[index];
        match next {
            Next::Restart(failures) => {
                slot.failures = failures;
                slot.start_after = now + Duration::from_secs(slot.service.restart_pause_seconds);
                Ok(())
            }
            Next::GiveUp(reason) => Err(LaneError::operation(
                "supervise-service",
                format!("{} {reason}: {cause}", slot.service.name),
            )),
        }
    }

    /// End the service at `index` and all that depend on it, the last one first. Every
    /// one is ended even if an earlier end failed; the first failure is returned.
    ///
    /// The condition is published first: an end can take the whole grace, and the
    /// services do not count as ready in that time.
    fn end_from(&mut self, index: usize, condition: Condition) -> Result<(), LaneError> {
        for slot in &mut self.slots[index..] {
            slot.ready_since = None;
            slot.ending = slot.unit.is_some();
        }
        self.state.condition = condition;
        self.publish_state();
        self.slots[index..]
            .iter_mut()
            .rev()
            .map(Slot::end)
            .fold(Ok(()), Result::and)
    }

    fn current(&self) -> State {
        State {
            services: self.slots.iter().map(Slot::state).collect(),
            ..self.state.clone()
        }
    }

    /// Publish a changed state. A failure is repeated with the next look, because a
    /// scanner that holds the file is no reason to end the services.
    fn publish_state(&mut self) {
        let state = self.current();
        if self.published.as_ref() == Some(&state) {
            return;
        }
        match self.write_state(&state) {
            Ok(()) => self.published = Some(state),
            Err(error) => note(format_args!("{error}")),
        }
    }

    fn write_state(&self, state: &State) -> Result<(), LaneError> {
        let bytes = serde_json::to_vec(state)
            .map_err(|error| LaneError::operation("supervise-state", error.to_string()))?;
        let staged = OsStr::new(STAGED_STATE);
        let write = || -> Result<(), PublishError> {
            // A supervisor that was killed can have left it; the lock excludes another.
            match self.folder.remove(staged, Kind::File) {
                Ok(()) | Err(DirError::NotFound) => {}
                Err(error) => return Err(error.into()),
            }
            let policy = AccessPolicy::owner_only(Principal::current().map_err(AccessError::from)?);
            stage(&self.folder, staged, &bytes, &policy)?;
            publish(
                &self.folder,
                staged,
                OsStr::new(STATE_FILE),
                Existing::Replace,
                false,
            )
            .map(drop)
        };
        write().map_err(|error| host("supervise-state", &error))
    }
}

/// Whether a process of this unit accepts on the channel. The reason of a refusal is
/// for the message when the service does not get ready in time.
///
/// The service sees a client that connects and leaves without a byte.
fn accepts(channel: &str, unit: &Unit) -> Result<(), String> {
    let connection = connect(channel, PROBE_LIMIT).map_err(|error| host_refusal::detail(&error))?;
    match connection.peer.in_unit(unit) {
        Ok(true) => Ok(()),
        Ok(false) => Err("a process outside the service serves its channel".to_owned()),
        Err(error) => Err(host_refusal::detail(&error)),
    }
}

/// Start the recorded program in a new unit while its checked file is held.
pub(super) fn start_service(home: &Path, service: &Service) -> Result<Unit, LaneError> {
    let refused = |reason: String| {
        LaneError::input(
            "supervise-program",
            format!("{}: {reason}", service.program.display()),
        )
    };
    // The start opens the program by its path. The held folder keeps that path, and
    // the held file keeps the content, until the start returns.
    let (_folder, mut held) =
        open_custody("supervise-program", &service.program, |folder, name| {
            let file = folder.hold_file(Path::new(name))?;
            trusted_only(file.as_handle())?;
            Ok(file)
        })?;
    let mut bytes = Vec::new();
    held.read_to_end(&mut bytes)
        .map_err(|error| host("supervise-program", &error))?;
    let found = hex_digest(&bytes);
    if found != service.sha256 {
        return Err(refused(format!(
            "sha256 is {found}, the record names {}",
            service.sha256
        )));
    }
    let output = || {
        io::stderr()
            .as_handle()
            .try_clone_to_owned()
            .map(Stream::Handle)
            .map_err(|error| host("supervise-program", &error))
    };
    let unit = spawn(StartRecord {
        program: service.program.clone(),
        arguments: service.arguments.iter().map(OsString::from).collect(),
        environment: ENVIRONMENT
            .iter()
            .filter_map(|name| Some(((*name).into(), std::env::var_os(name)?)))
            .collect(),
        directory: home.to_owned(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        // Standard output carries the supervisor's report alone.
        stdout: output()?,
        stderr: output()?,
        // The service lowers its own class, as under its user unit.
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: true,
        name: None,
    })
    .map_err(|error| match error {
        UnitError::ProgramRejected(_) | UnitError::Quoting(_) => refused(error.to_string()),
        error => host("supervise-program", &error),
    })?;
    note(format_args!(
        "service={} state=starting process_id={}",
        service.name,
        unit.process_id()
    ));
    Ok(unit)
}
