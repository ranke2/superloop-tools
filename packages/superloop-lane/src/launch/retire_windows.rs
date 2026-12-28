//! Windows side of retirement: locks, the evidence that a run has ended, the renames and
//! the release of the worker's profile.
//!
//! No container runtime can be asked for a run. In its place counts that every recorded
//! process is absent and that none of the run's kill units has its name any more. Both
//! are needed: a unit name without a prefix is looked up in the caller's logon session
//! only, while a process is observed across sessions, and a unit ends with the process
//! that owns it.
//!
//! The profile goes last. Its identity follows from the names of the loop and the run, so a
//! later run of the same name has it again. Every access entry that names it is therefore
//! withdrawn first, unlike the number of a worker that a retired home keeps on Linux.

use std::ffi::OsStr;
use std::os::windows::io::AsHandle as _;
use std::path::PathBuf;

use superloop_cli_common::platform::confine;
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError, FileIdentity};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::named_unit::open_named;
use superloop_cli_common::platform::process::{
    CommandLine, ListedProcess, ProcessStamp, all_processes, descendants,
};
use superloop_cli_common::platform::publish;
use superloop_cli_common::platform::unit::UnitError;

use super::super::reaping::{
    OBJECT_PREFIX, PAYLOAD_PROOF, plain_unit, record_reconciliation, require_unsettled_driver,
};
use super::super::{
    identifier_names, lock_mailbox, lock_run_preparation, owner_home_of, withdraw_below,
    withdraw_grants,
};
use super::{
    BTreeSet, Duration, Instant, LaneError, Path, RetireRequest, Settings, Value, checked_presence,
    driver_identity, fs, helper_parent_identity, home, json, launcher_identity, lock_runs_root,
    node, node_record, proof_needed, read_reservation_for_conversion, refuse_import_evidence,
    refuse_pending_collection, reservation_path, retire_error, retire_generations,
    retire_record_confirmed_with, validate_retirement_record,
};
use crate::account::{Account, caller};
use crate::build::tool_folder;
use crate::container_helper::{ProcessPresence, process_presence};
use crate::engine::run_profile;
use crate::engine_gate::{job_name, lane_home, native};
use crate::held::{HeldDir, HeldLock, LockError, LockFile, LockMode, current_owner};
use crate::host_refusal::{detail, refused};
use crate::settings::BoxBackend;

pub const WORKER: &str = "worker_profile";
pub const CONFIRMER: &str = "owner_role";
pub const WORKER_RELEASED: &str = "worker_profile_released";
pub const PAYLOAD_ABSENCE: &str = "absent-by-run-unit";
pub const PAYLOAD_PRESENT: &str = "a kill unit of the run still has its name";
/// The helper of this host is recorded as the helper parent, and no observer starts.
pub const STARTED_IDENTITIES: &[&str] = &["launcher_pid", "driver_entry_pid", "helper_parent_pid"];

const RETIREMENT_NAME_LIMIT: usize = 4096;
const PROCESS_TABLE: &str = "the command line of every process of the host";
const MISSING_LEASE: &str = "retire --confirm-missing-lease";
const EARLIER_FORM: &str = "a run record in the form of an earlier version";

/// The role of the account that confirmed an uncertainty.
pub fn confirmer() -> Value {
    json!("owner")
}

/// The judgments about lost identities that other commands share.
pub mod proof {
    use super::{LaneError, PROCESS_TABLE, Value, refused};

    pub(in crate::launch) use super::super::proof_needed as needed;

    /// Refuse a proof that this host cannot have measured.
    pub fn validate(_proof: &Value) -> Result<(), LaneError> {
        Err(refused(
            "retire of a run with lost identities",
            PROCESS_TABLE,
        ))
    }
}

/// Refuse the forms of the command that need a property which this host lacks.
fn refuse_unported(request: &RetireRequest) -> Result<(), LaneError> {
    for (asked, command, property) in [
        (request.rewrite, "retire rewrite", EARLIER_FORM),
        (
            request.confirm_missing_harvest_fields,
            "retire --confirm-missing-harvest-fields",
            EARLIER_FORM,
        ),
    ] {
        if asked {
            return Err(refused(command, property));
        }
    }
    Ok(())
}

/// Retire one run, complete its node part, or retire unreferenced generations.
pub fn run_with(
    owner_home: &Path,
    request: &RetireRequest,
    runner: Option<&dyn node::Runner>,
    budget: Duration,
) -> Result<Value, LaneError> {
    let table =
        || all_processes().map_err(|error| LaneError::operation("retire-absence", detail(&error)));
    run_beside(owner_home, request, runner, budget, table)
}

/// Retire as [`run_with`] does, with a reader of the host's processes, which only a missing
/// lease needs.
fn run_beside(
    owner_home: &Path,
    request: &RetireRequest,
    runner: Option<&dyn node::Runner>,
    budget: Duration,
    processes: impl FnOnce() -> Result<Vec<ListedProcess>, LaneError>,
) -> Result<Value, LaneError> {
    let begun = Instant::now();
    refuse_unported(request)?;
    let beside = request
        .confirm_missing_lease
        .then(|| processes().and_then(known_lines))
        .transpose()?;
    if request.generations {
        return retire_generations(owner_home, request, begun);
    }
    let loop_dir = owner_home.join(".config/loops").join(&request.loop_name);
    let _configuration = crate::door_node::lock_loop_config(&loop_dir, true)?;
    let settings = Settings::read_beneath(&loop_dir.join("workers.toml"), owner_home)?;
    settings.validate_grant(owner_home, &request.loop_name)?;
    let root = settings.runs_root.as_deref().ok_or_else(|| {
        LaneError::input("retire-grant", "runs_root is absent from loop settings")
    })?;
    let runs_lock = lock_runs_root(root, true, caller())?;
    let run = request
        .run
        .as_deref()
        .ok_or_else(|| LaneError::input("retire-usage", "run name is absent"))?;
    let mut lease = probe_retirement_lease(root, run, caller())?;
    require_lease_form(lease.is_some(), beside.is_some(), request)?;
    if request.node {
        drop(runs_lock);
        return node_record::complete(owner_home, root, request, runner, budget, begun);
    }
    let home = lane_home(&native(owner_home), &request.loop_name, run);
    let record = run_record(root, request, run, &home)?;
    let node_plan = node_record::plan_for_record(owner_home, &request.loop_name, run, &record)?;
    let pending = node_record::pending(&node_plan.value);
    refuse_pending_collection(&record)?;
    refuse_import_evidence(&record)?;
    let mailbox = lock_retirement_mailbox(root, run, caller(), request.dry_run)?;
    let runs = home::pin_parent(root, caller())?;
    let store = crate::requests::store::Store::open(owner_home, &request.loop_name, false)?;
    let requests_guard = store.retirement_guard(run, &runs, request.dry_run)?;
    let mut reconciled = retirement_reconciliation(&record, owner_home)?;
    if let Some(processes) = &beside {
        refuse_named_run(processes, run, &[&home, &root.join(run)])?;
        reconciled["missing_lease_confirmation"] = json!({"flag":"--confirm-missing-lease",CONFIRMER:confirmer(),"measured":PROCESS_TABLE});
    }
    let retire = |dry_run| {
        retire_record_confirmed_with(
            owner_home,
            root,
            run,
            &home,
            &reconciled,
            None,
            (reconciled != record).then_some(&record),
            dry_run,
            request.confirm_uncertain,
            Some(&pending),
            request.expect_digest.as_deref(),
            true,
            process_presence,
            || Ok(payload_measure(&record)?["state"] == "absent"),
        )
        .map_err(retire_error)
    };
    if lease.is_none() && !request.dry_run {
        // A refused digest leaves the lease absent, so the confirmation can be repeated.
        retire(true)?;
        lease = Some(lock_run_preparation(root, run, caller())?);
    }
    let mut result = retire(request.dry_run)?;
    drop(mailbox);
    drop(requests_guard);
    drop(runs_lock);
    if !request.dry_run {
        let path = Path::new(
            result["record"]
                .as_str()
                .ok_or_else(|| LaneError::input("retire-record", "retired path absent"))?,
        );
        result["node_retirement"] = node_record::finish(path, &node_plan, runner, budget)?;
    }
    drop(lease);
    let released = if request.dry_run {
        Value::Null
    } else {
        record[WORKER].clone()
    };
    Ok(
        json!({"schema":1,"command":"retire","loop":request.loop_name,"run":run,"dry_run":request.dry_run,"preview_sha256":result["preview_sha256"],WORKER_RELEASED:released,"retirement":result,"wall_seconds":begun.elapsed().as_secs_f64()}),
    )
}

/// Read the record of a run and require that it names the places of this run.
fn run_record(
    root: &Path,
    request: &RetireRequest,
    run: &str,
    home: &Path,
) -> Result<Value, LaneError> {
    let reservation = reservation_path(root, run);
    // The reader has compared the profile with the names of the loop and the run.
    let record = read_reservation_for_conversion(&reservation)
        .map_err(retire_error)?
        .ok_or_else(|| {
            LaneError::input(
                "retire-record",
                format!("{} is absent", reservation.display()),
            )
        })?;
    validate_retirement_record(&record, request, run)?;
    if record.get("mail_birth").is_some() {
        return Err(refuse_mail_binding());
    }
    let recorded = |key: &str| record["plan"][key].as_str().map(Path::new);
    if recorded("driver_dir") != Some(&root.join(run)) || recorded("home") != Some(home) {
        return Err(LaneError::input(
            "retire-record",
            "recorded paths differ from this run",
        ));
    }
    Ok(record)
}

/// Refuse an absent lease without its confirmation, and a confirmation that nothing needs
/// or that names no preview.
fn require_lease_form(
    present: bool,
    confirmed: bool,
    request: &RetireRequest,
) -> Result<(), LaneError> {
    let (kind, reason) = match (present, confirmed) {
        (false, false) => ("retire-lease", "preparation lease is absent"),
        (true, true) => (
            "retire-absence",
            "preparation lease is present; omit --confirm-missing-lease",
        ),
        (false, true) if !request.dry_run && request.expect_digest.is_none() => (
            "retire-absence",
            "confirmed retirement requires --expect-digest from the same confirmation's --dry-run",
        ),
        _ => return Ok(()),
    };
    Err(LaneError::input(kind, reason))
}

/// Require the command line of every process. One that the host does not show can belong to
/// the run whose lease is missing.
fn known_lines(processes: Vec<ListedProcess>) -> Result<Vec<ListedProcess>, LaneError> {
    if processes
        .iter()
        .any(|process| matches!(process.command_line, CommandLine::Unknown(_)))
    {
        return Err(refused(MISSING_LEASE, PROCESS_TABLE));
    }
    Ok(processes)
}

/// Refuse a process whose command line names the run, one of its folders or a name that is
/// made from the run's. This process and those that started it name the run themselves and
/// are passed over.
fn refuse_named_run(
    processes: &[ListedProcess],
    run: &str,
    folders: &[&Path],
) -> Result<(), LaneError> {
    let plain = |text: &str| text.replace('/', "\\").to_lowercase();
    let run = plain(run);
    // A name that goes on after the run's with a hyphen can be that of another run. These
    // forms are those of its kill units, container files, retired objects and handovers.
    let named = folders
        .iter()
        .map(|folder| plain(&folder.to_string_lossy()))
        .chain([
            format!("-{run}-attempt-"),
            format!(".retired-{run}-"),
            format!(".handover-{run}-"),
        ])
        .collect::<Vec<_>>();
    let own = std::process::id();
    for process in processes {
        let CommandLine::Known(line) = &process.command_line else {
            return Err(refused(MISSING_LEASE, PROCESS_TABLE));
        };
        let line = plain(&line.to_string_lossy());
        if !names_word(&line, &run) && !named.iter().any(|name| line.contains(name)) {
            continue;
        }
        let above = process.process_id == own
            || process.stamp.is_some_and(|stamp| {
                descendants(process.process_id, stamp)
                    .is_ok_and(|below| below.iter().any(|(pid, _)| *pid == own))
            });
        if !above {
            return Err(LaneError::input(
                "retire-busy",
                format!("process {} names the run", process.process_id),
            ));
        }
    }
    Ok(())
}

/// Whether a run name stands in a text without a character of a longer name beside it. A
/// hyphen before it counts as none, because the files and folders of a run have one there;
/// a run whose name only ends in the same way refuses the command too.
fn names_word(text: &str, run: &str) -> bool {
    let inside = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    text.match_indices(run).any(|(place, _)| {
        let before = text[..place].bytes().next_back();
        let after = text[place + run.len()..].bytes().next();
        !before.is_some_and(inside) && !after.is_some_and(|byte| inside(byte) || byte == b'-')
    })
}

/// Take an existing lock file without waiting. An absent one is reported, not created.
fn probe_lock(
    root: &Path,
    name: &str,
    kind: &'static str,
    owner: Account,
) -> Result<Option<HeldLock>, LaneError> {
    let parent = home::pin_parent(root, owner)?;
    let refusal = |kind, reason: &dyn std::fmt::Display| {
        LaneError::input(kind, format!("{}: {reason}", root.join(name).display()))
    };
    let account = current_owner().map_err(|error| refusal(kind, &error))?;
    let attempt = match LockFile::open(&parent, name, &account) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        opened => opened
            .map_err(LockError::from)
            .and_then(|file| file.try_lock(LockMode::Exclusive)),
    };
    attempt.map(Some).map_err(|error| {
        let kind = match error {
            LockError::Busy => "retire-busy",
            LockError::Failed(_) => kind,
        };
        refusal(kind, &error)
    })
}

/// Take the preparation lease of a run that is no longer prepared.
pub fn probe_retirement_lease(
    root: &Path,
    run: &str,
    owner: Account,
) -> Result<Option<HeldLock>, LaneError> {
    probe_lock(root, &format!(".prepare-{run}.lock"), "retire-lease", owner)
}

/// Lock the record of a run. A dry run neither waits nor creates the file.
pub fn lock_retirement_mailbox(
    root: &Path,
    run: &str,
    owner: Account,
    dry_run: bool,
) -> Result<Option<HeldLock>, LaneError> {
    if dry_run {
        probe_lock(root, &format!(".letter-{run}.lock"), "letter-lock", owner)
    } else {
        lock_mailbox(root, run, owner).map(Some)
    }
}

/// Whether the helper is recorded under the name of its parent, whose absence the caller
/// measures. The launcher starts the helper itself here, in a unit that ends with it.
pub fn helper_is_parent(record: &Value) -> Result<bool, LaneError> {
    helper_parent_identity(record).map(|identity| identity.is_some())
}

/// Whether the record shows that no observer was started. No launch of this host starts
/// one, so any other state was not written by it.
#[expect(clippy::unnecessary_wraps, reason = "the Unix sibling reads a report")]
pub fn absent_unrecorded_observer(
    _owner_home: &Path,
    record: &Value,
    state: &str,
    _unstarted_preparation: bool,
) -> Result<bool, LaneError> {
    let end = &record["observer_end"];
    Ok(state == "not-started"
        && (end.is_null()
            || (end["state"] == "not-started"
                && (end["socket"].is_null() || end["socket"]["state"] == "not-applicable"))))
}

/// Measure whether a kill unit of the run still has its name.
///
/// The caller also establishes the absence of every recorded process. A unit whose name
/// exists counts as present even if the recorded process is no member of it.
pub fn payload_measure(record: &Value) -> Result<Value, LaneError> {
    let units = run_units(record)?;
    let (pid, start) = [
        launcher_identity(record)?,
        driver_identity(record)?,
        helper_parent_identity(record)?,
    ]
    .into_iter()
    .flatten()
    .next()
    .ok_or_else(|| LaneError::input("retire-uncertain", "no process of the run is recorded"))?;
    for unit in &units {
        match open_named(unit, (pid, ProcessStamp::from_raw(start))) {
            Ok(None) => {}
            Ok(Some(_)) | Err(UnitError::MemberAbsent) => {
                return Ok(json!({"state":"present","by":PAYLOAD_PROOF,"unit":unit}));
            }
            Err(error) => {
                return Err(LaneError::input(
                    "retire-uncertain",
                    format!("{unit}: {}", detail(&error)),
                ));
            }
        }
    }
    Ok(json!({"state":"absent","by":PAYLOAD_PROOF,"units":units}))
}

/// The names of the units in which processes of the run can live: those of its attempts
/// and the one that encloses the launcher, if one is recorded.
fn run_units(record: &Value) -> Result<Vec<String>, LaneError> {
    let refusal = |reason| LaneError::input("retire-record", reason);
    let (Some(loop_name), Some(run)) = (record["loop"].as_str(), record["run"].as_str()) else {
        return Err(refusal("recorded names are absent"));
    };
    let first = job_name(loop_name, run);
    if record["plan"]["confinement"]["job"] != first.as_str() {
        return Err(refusal("recorded kill unit is not that of the run"));
    }
    let stem = first
        .strip_suffix('1')
        .ok_or_else(|| refusal("name of the kill unit has no attempt"))?;
    let mut units = (1..=4)
        .map(|attempt| format!("{stem}{attempt}"))
        .collect::<Vec<_>>();
    let scope = &record["run_scope"];
    if !scope.is_null() {
        let unit = scope["unit"]
            .as_str()
            .filter(|unit| plain_unit(unit))
            .ok_or_else(|| refusal("recorded run scope names no unit"))?;
        units.push(format!("{OBJECT_PREFIX}{unit}"));
    }
    Ok(units)
}

/// Measure the units of a run and refuse one that is still there.
pub fn retirement_scope(record: &Value) -> Result<Value, LaneError> {
    let measured = payload_measure(record)?;
    if measured["state"] == "absent" {
        Ok(measured)
    } else {
        Err(LaneError::input("retire-busy", measured.to_string()))
    }
}

/// Compute the transition of a run whose processes ended without a recorded end. Nothing
/// is published here.
pub fn retirement_reconciliation(record: &Value, owner_home: &Path) -> Result<Value, LaneError> {
    if proof_needed(record) {
        return Err(refused(
            "retire of a run with lost identities",
            PROCESS_TABLE,
        ));
    }
    let started = record["phase"] == "started";
    if started {
        require_unsettled_driver(record)?;
    } else {
        // A preparation whose launcher lives keeps its phase; the core then refuses it.
        let ended = record["phase"] == "preparing"
            && launcher_identity(record)?.is_some_and(|(pid, start)| {
                process_presence(pid, start) == ProcessPresence::Absent
            });
        if !ended {
            return Ok(record.clone());
        }
    }
    let unit = record["run_scope"]["unit"]
        .as_str()
        .or_else(|| record["plan"]["confinement"]["job"].as_str())
        .unwrap_or_default();
    let mut next = record.clone();
    record_reconciliation(
        &mut next,
        "driver-death",
        unit,
        &json!({"state":"verified-empty"}),
    );
    // A driver that the launcher started without recording it ended with the launcher, which
    // owned its unit. The judgment therefore reads the transition, where its end is named;
    // a helper without an identity stays uncertain, as on Linux.
    let identities = checked_presence(owner_home, &next, false, process_presence)?;
    next["reconciliation"]["reaping"]["identities"] = identities;
    next["reconciliation"]["reaping"]["container_payload"] = retirement_scope(record)?;
    if started {
        next["reconciliation"]["retirement"] = json!("dead-driver");
        next["reconciliation"]["driver"] = json!({"pid":record["driver_entry_pid"],"start":record["driver_entry_start"],"presence":"absent"});
    }
    Ok(next)
}

fn refuse_mail_binding() -> LaneError {
    refused("retire of a run with a mail binding", "a mail store")
}

pub fn retire_mail_identity(
    _owner_home: &Path,
    record: &Value,
) -> Result<Option<Value>, LaneError> {
    if record.get("mail_birth").is_some() {
        return Err(refuse_mail_binding());
    }
    Ok(None)
}

pub fn path_present(path: &Path) -> Result<bool, LaneError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(LaneError::input(
            "retire-record",
            format!("{}: {error}", path.display()),
        )),
    }
}

/// Runs of this host have no socket files, so none is recorded and none is removed.
#[expect(clippy::unnecessary_wraps, reason = "the Unix sibling reads the plan")]
pub const fn recorded_observer_socket(_record: &Value) -> Result<Option<PathBuf>, LaneError> {
    Ok(None)
}

pub fn observer_socket_present(path: &Path) -> Result<bool, LaneError> {
    path_present(path)
}

pub fn validate_retired_socket(journal: &Value) -> Result<(), LaneError> {
    if journal["observer_socket"].is_null() {
        return Ok(());
    }
    Err(LaneError::input(
        "retire-record",
        "the journal names a socket, which no run of this host has",
    ))
}

pub fn remove_retired_observer_socket(record: &Value) -> Result<Value, LaneError> {
    validate_retired_socket(&record["current_retirement"])?;
    Ok(json!({"state":"none"}))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the Unix sibling checks the run name"
)]
pub fn run_custody(root: &Path, run: &str) -> Result<Vec<PathBuf>, LaneError> {
    let named = [format!(".launch-{run}"), format!(".observed-{run}.txt")];
    Ok(named
        .into_iter()
        .chain(identifier_names(run))
        .map(|name| root.join(name))
        .collect())
}

pub fn open_reports(root: &Path) -> Result<HeldDir, LaneError> {
    home::pin_parent(root, caller())
}

/// Inspect directory entries only. Never open a projected credential or follow a state link.
pub fn worker_projection(
    _owner_home: &Path,
    home: &Path,
    saved: &Value,
) -> Result<Value, LaneError> {
    if let Ok(metadata) = fs::symlink_metadata(home)
        && !metadata.is_dir()
    {
        return Err(LaneError::input("retire-projection", "invalid worker home"));
    }
    inspect_projection(home, BoxBackend::from_saved_plan(&saved["plan"])?)
}

/// Report the projected credential by its name and kind. The account that starts the
/// worker reads its home, so an entry that it cannot read has no other observer and refuses.
pub fn inspect_projection(home: &Path, backend: BoxBackend) -> Result<Value, LaneError> {
    let entry = |path: &Path| match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(unmeasured_projection()),
    };
    let state = home.join(backend.state_leaf());
    let name = backend.worker_projection_name();
    match entry(&state)? {
        Some(metadata) if !metadata.is_dir() => return Err(unmeasured_projection()),
        Some(_) => {}
        None => return Ok(json!({"present":false})),
    }
    Ok(entry(&state.join(name))?.map_or_else(
        || json!({"present":false}),
        |metadata| json!({"present":true,"regular":metadata.is_file(),"name":name}),
    ))
}

fn unmeasured_projection() -> LaneError {
    LaneError::input("retire-projection", "worker projection cannot be measured")
}

/// Observe the object under a path, without following a link. An absent name is none.
fn object_identity(
    parent: &Dir,
    path: &Path,
    name: &OsStr,
) -> Result<Option<(FileIdentity, bool)>, LaneError> {
    let refusal = |reason: String| {
        LaneError::input("launch-recover", format!("{}: {reason}", path.display()))
    };
    let directory = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(refusal(error.to_string())),
        Ok(metadata) => metadata.is_dir(),
    };
    let relative = Path::new(name);
    // The handle is closed on return: a held directory cannot be renamed.
    let identity = if directory {
        parent
            .open_dir(relative, Access::Traverse)
            .and_then(|held| dir::identity(held.as_handle()).map_err(DirError::from))
    } else {
        parent
            .open_file(relative, Access::Traverse)
            .and_then(|held| dir::identity(held.as_handle()).map_err(DirError::from))
    };
    identity
        .map(|identity| Some((identity, directory)))
        .map_err(|error| refusal(detail(&error)))
}

fn split(path: &Path) -> Result<(&Path, &OsStr), LaneError> {
    path.parent()
        .zip(path.file_name())
        .ok_or_else(|| LaneError::input("launch-recover", "partial path has no parent"))
}

/// Volume and file number, as the retired name of an object ends.
fn identity_suffix(identity: FileIdentity) -> String {
    let (volume, file) = identity.parts();
    format!("-{volume}-{file}")
}

/// Choose the free name under which an object is retired. It carries the identity of the
/// object, as on Linux.
pub fn planned_retirement(
    path: &Path,
    run: &str,
    index: usize,
) -> Result<Option<Value>, LaneError> {
    let (folder, leaf) = split(path)?;
    if !path_present(folder)? {
        return Ok(None);
    }
    let parent = home::pin_parent(folder, caller())?;
    let Some((identity, _)) = object_identity(&parent, path, leaf)? else {
        return Ok(None);
    };
    let name = format!(".retired-{run}-{index}{}", identity_suffix(identity));
    for suffix in 0..RETIREMENT_NAME_LIMIT {
        let target = if suffix == 0 {
            name.clone()
        } else {
            format!("{name}.{suffix}")
        };
        let target = folder.join(target);
        let Some((occupant, directory)) = object_identity(&parent, &target, split(&target)?.1)?
        else {
            return Ok(Some(json!({"source":path,"target":target})));
        };
        if occupant == identity || directory {
            return Err(LaneError::input(
                "launch-recover",
                format!("{} is the source itself or a directory", target.display()),
            ));
        }
        // A different file can be a report whose rewrite released the number in this name.
    }
    Err(LaneError::input(
        "launch-recover",
        format!("retirement name search reached its {RETIREMENT_NAME_LIMIT} candidate bound"),
    ))
}

/// Rename an object within its directory, never onto another one.
///
/// With `planned` the object must still be the one whose identity the retired name
/// carries. Write-through is requested; no report calls the rename durable.
fn retire_object(source: &Path, target: &Path, planned: bool) -> Result<(), LaneError> {
    let failed = |reason: String| {
        LaneError::operation("launch-recover", format!("{}: {reason}", source.display()))
    };
    let (folder, name) = split(source)?;
    let (_, target_name) = split(target)?;
    let parent = home::pin_parent(folder, caller())?;
    let (identity, _) = object_identity(&parent, source, name)?
        .ok_or_else(|| failed("the object is gone".to_owned()))?;
    let retired = target_name.to_string_lossy();
    let suffix = identity_suffix(identity);
    if planned
        && !retired.ends_with(&suffix)
        && !retired
            .rsplit_once('.')
            .is_some_and(|(base, _)| base.ends_with(&suffix))
    {
        return Err(LaneError::input(
            "launch-recover",
            format!("{} is not the planned object", source.display()),
        ));
    }
    publish::move_between(&parent, name, identity, None, &parent, target_name, true)
        .map(|_requested| ())
        .map_err(|error| {
            if error.is_unsettled() {
                failed(format!(
                    "renamed, but its write-through failed: {}",
                    detail(&error)
                ))
            } else {
                failed(detail(&error))
            }
        })
}

/// Rename every planned path. A repeated call passes over what an earlier one renamed.
pub fn apply_retirement_paths(record: &Value) -> Result<Vec<PathBuf>, LaneError> {
    let refusal = |reason: String| LaneError::input("launch-recover", reason);
    let paths = record["current_retirement"]["planned_paths"]
        .as_array()
        .ok_or_else(|| refusal("planned retirement paths are absent".to_owned()))?;
    let mut retired = Vec::new();
    for pair in paths {
        let (Some(source), Some(target)) = (
            pair["source"].as_str().map(Path::new),
            pair["target"].as_str().map(Path::new),
        ) else {
            return Err(refusal("a retirement path is absent".to_owned()));
        };
        if source.parent() != target.parent()
            || !target
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".retired-"))
        {
            return Err(refusal(
                "retirement target is outside its source directory".to_owned(),
            ));
        }
        match (path_present(source)?, path_present(target)?) {
            (true, false) => retire_object(source, target, true)?,
            (false, true) => {}
            _ => {
                return Err(refusal(format!(
                    "{} and {} have an incomplete retirement",
                    source.display(),
                    target.display()
                )));
            }
        }
        retired.push(target.to_path_buf());
    }
    Ok(retired)
}

/// Withdraw every access entry of the run and remove its profile while the record still
/// names the retirement, so that a failure can be repeated. An absent object or profile is
/// no failure.
///
/// The entries stand on the home from its creation, on what the worker created below it, and
/// after a forced end on the programs that the plan granted. The home is cleaned under its
/// retired name; the other parts of the run never named the worker and are asked as well.
pub fn release_worker(record: &mut Value) -> Result<(), LaneError> {
    let refusal = |reason| LaneError::input("retire-record", reason);
    let profile = record[WORKER]
        .as_str()
        .ok_or_else(|| refusal("worker profile is absent"))?;
    let (Some(loop_name), Some(run)) = (record["loop"].as_str(), record["run"].as_str()) else {
        return Err(refusal("recorded names are absent"));
    };
    if run_profile(loop_name, run)? != profile {
        return Err(refusal("worker profile is not that of the run"));
    }
    let worker = Principal::for_role(loop_name, Role::Run(run))
        .map_err(|error| LaneError::operation("retire-profile", detail(&error)))?;
    let plan = &record["plan"];
    let home = plan["home"]
        .as_str()
        .map(Path::new)
        .ok_or_else(|| refusal("recorded home is absent"))?;
    let mut granted = plan["confinement"]["grants"]
        .as_array()
        .ok_or_else(|| refusal("recorded grants are absent"))?
        .iter()
        .map(|grant| grant["path"].as_str().map(Path::new))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| refusal("a recorded grant names no path"))?;
    // Retirement moved the home with everything in it.
    granted.retain(|path| !path.starts_with(home));
    let moved = record["current_retirement"]["planned_paths"]
        .as_array()
        .ok_or_else(|| refusal("planned retirement paths are absent"))?;
    for pair in moved {
        let (Some(source), Some(target)) = (pair["source"].as_str(), pair["target"].as_str())
        else {
            return Err(refusal("a retirement path is absent"));
        };
        if Path::new(source) == home {
            withdraw_below(&worker, Path::new(target))?;
        } else {
            granted.push(Path::new(target));
        }
    }
    withdraw_grants(&worker, owner_home_of(home)?, granted)?;
    confine::remove_profile(profile)
        .map_err(|error| LaneError::operation("retire-profile", detail(&error)))?;
    record["current_retirement"]["worker_profile_disposition"] =
        json!({"state":"removed","access_entries":"withdrawn"});
    Ok(())
}

/// Give the record its retired name. Its content was replaced after the name was planned,
/// so the name carries the number of an earlier file, as on Linux.
pub fn rename_record(_root: &Path, reservation: &Path, target: &Path) -> Result<(), LaneError> {
    retire_object(reservation, target, false)
}

pub fn lock_generation(directory: &Path, dry_run: bool) -> Result<Option<HeldLock>, LaneError> {
    tool_folder::lock_configuration(&directory.join("workers.toml"), dry_run)
}

/// The tool folder that the installation of a loop records, by its digest.
pub fn installed_image(
    owner_home: &Path,
    loop_name: &str,
    _directory: &Path,
) -> Result<Option<String>, LaneError> {
    crate::install::read_generation(owner_home, loop_name)
        .map(|generation| generation.map(|generation| generation.image_digest))
}

pub fn templates_folder(_owner_home: &Path, row: &loop_home::LoopRecord) -> PathBuf {
    row.home.join("runner-templates")
}

/// List the unreferenced tool folders, which take the place of images. They are only
/// named: as on Linux, their removal is a step of the owner.
pub fn image_candidates(
    owner_home: &Path,
    loop_name: &str,
    protected: &BTreeSet<String>,
) -> Result<Vec<Value>, LaneError> {
    let sample = tool_folder::tool_folder(owner_home, loop_name, "digest");
    let (folder, _) = split(&sample)?;
    let Some(held) = tool_folder::hold_folder(folder, Access::Read)? else {
        return Ok(Vec::new());
    };
    let entries = held
        .read_dir()
        .map_err(|error| LaneError::input("retire-generations", detail(&error)))?;
    let mut candidates = entries
        .into_iter()
        .filter_map(|entry| entry.name.into_string().ok())
        .filter(|name| {
            name.len() == 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .map(|name| (format!("sha256:{name}"), folder.join(name)))
        .filter(|(digest, _)| !protected.contains(digest))
        .collect::<Vec<_>>();
    candidates.sort();
    Ok(candidates
        .into_iter()
        .map(|(digest, path)| json!({"image_digest":digest,"tool_folder":path}))
        .collect())
}

#[cfg(test)]
#[path = "retire_windows_tests.rs"]
mod tests;
