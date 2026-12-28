//! Windows siblings of the reservation functions in `launch.rs`: reading, publication,
//! locks, the observed hosts, the environment of host programs and process identity.
//!
//! The parameters follow the Unix functions. An account number becomes a role, a
//! descriptor becomes a held directory or file, and the lock on the runs root sits on a
//! file of its own. A record names the host that wrote it, because its start stamps count
//! on that host's clock only, and the container profile of its run in place of a worker
//! user.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::windows::fs::FileExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use superloop_cli_common::bound_roots::{ProcessObservation, pid_live_from_proc};
use superloop_cli_common::platform::access::verify_exact;
use superloop_cli_common::platform::clock::awake_clock;
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind, Kind, link_count};
use superloop_cli_common::platform::process::random_bytes;
use superloop_cli_common::platform::publish::{self, Existing};

use super::{MAX_RESERVATION_BYTES, RecordHostsRequest, reservation_path};
use crate::account::{Account, caller};
use crate::container_helper::{ProcessPresence, process_presence_from_observation};
use crate::engine::run_profile;
use crate::error::LaneError;
use crate::held::{
    HeldLock, LockError, LockFile, LockMode, current_owner, exists_no_follow, hold_time_left,
    host_error, open_child, publish_waiting,
};
use crate::home::{MAX_LETTER, pin_parent};
use crate::host_refusal::{detail, refused};
use crate::pinned::{hold_directory, path_word, private_policy, read_held, read_private};

/// The value of `host` in every record that this host writes. A record without it was
/// written elsewhere, and its process numbers mean nothing here.
pub const RECORD_HOST: &str = "windows";

/// The lock file of the runs root. A run name begins with a letter or digit, so no run
/// can take this name.
pub const RUNS_LOCK: &str = ".runs.lock";
/// How long a preparation waits for the lock of an ended process, whose release the host
/// does not date.
const RELEASE_GRACE: Duration = Duration::from_secs(2);
const LOCK_POLL: Duration = Duration::from_millis(20);
const OBSERVATION_BYTES_MAX: usize = 32_768;

/// A letter source that the caller opened before the digest was checked.
#[derive(Debug)]
pub struct RotationSource {
    pub file: File,
    pub digest: String,
}

/// Read a held letter source from its first byte, wherever the file's position stands.
pub fn rotation_source_bytes(
    file: &File,
    expected: &str,
    cwd: &Path,
    owner: Account,
) -> Result<Vec<u8>, LaneError> {
    let refusal = |reason: &str| LaneError::input("rotate-source", reason);
    let policy = private_policy(owner, 0o600)?;
    let regular = file
        .metadata()
        .map_err(|error| refusal(&error.to_string()))?
        .is_file();
    if !regular
        || verify_exact(file.as_handle(), &policy).is_err()
        || link_count(file.as_handle()).map_err(|error| refusal(&detail(&error)))? != 1
    {
        return Err(refusal(
            "source is not a regular file of one name that its owner alone can access",
        ));
    }
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let count = file
            .seek_read(&mut buffer, bytes.len() as u64)
            .map_err(|error| refusal(&error.to_string()))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() as u64 > MAX_LETTER {
            return Err(refusal("source exceeds letter bound"));
        }
    }
    let actual = crate::build::sha256_bytes(&bytes, cwd)?;
    if actual != expected {
        return Err(refusal(&format!(
            "expected digest {expected} differs from source digest {actual}"
        )));
    }
    Ok(bytes)
}

/// Hold the letter source of a rotation and check its bytes.
pub fn pin_rotation_source_at(
    parent: &Dir,
    name: &str,
    expected: &str,
    owner_home: &Path,
    owner: Account,
) -> Result<RotationSource, LaneError> {
    let file = parent
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| {
            LaneError::input("rotate-source", format!("{name}: {}", detail(&error)))
        })?;
    rotation_source_bytes(&file, expected, owner_home, owner)?;
    Ok(RotationSource {
        file,
        digest: expected.to_owned(),
    })
}

/// Refuse to name the loop's account, which a Windows plan does not record.
pub fn recorded_loop_uid(_record: &Value) -> Result<Account, LaneError> {
    Err(refused("loop identity", "a recorded loop role"))
}

/// Read the record of the loop's installation as the document that Linux reads.
///
/// # Errors
///
/// `install-generation` for an absent record and for one that its reader refuses.
pub fn installed_generation(owner_home: &Path, loop_name: &str) -> Result<Value, LaneError> {
    let record = crate::install::read_generation(owner_home, loop_name)?.ok_or_else(|| {
        LaneError::input(
            "install-generation",
            format!("no installation is recorded; run install --pilot {loop_name} first"),
        )
    })?;
    serde_json::to_value(record)
        .map_err(|error| LaneError::operation("install-generation", error.to_string()))
}
/// The complete environment of a host program that a launch starts.
pub fn launch_environment(owner_home: &Path) -> Result<BTreeMap<String, String>, LaneError> {
    let system = superloop_cli_common::platform::process::windows_directory()
        .map_err(|error| LaneError::operation("launch-environment", detail(&error)))?;
    environment_from(
        owner_home,
        &path_word(&system, "launch-environment")?,
        superloop_cli_common::host_priority::inherited_marker(),
        std::env::var_os("ENTER_LOOP_REGISTRY"),
    )
}

/// Build the environment from named values. The profile folder takes the place of `HOME`,
/// and the host's own programs are the whole search path, as on Unix.
fn environment_from(
    owner_home: &Path,
    system: &str,
    marker: Option<String>,
    registry: Option<OsString>,
) -> Result<BTreeMap<String, String>, LaneError> {
    if !crate::settings::plain_absolute(system) {
        return Err(LaneError::input(
            "launch-environment",
            "the host's system folder is no folder below a drive root",
        ));
    }
    let temporary = path_word(&std::env::temp_dir(), "launch-environment")?;
    let mut environment = BTreeMap::from([
        ("PATH".to_owned(), format!(r"{system}\System32")),
        ("SystemRoot".to_owned(), system.to_owned()),
        ("TEMP".to_owned(), temporary.clone()),
        ("TMP".to_owned(), temporary),
        (
            "USERPROFILE".to_owned(),
            path_word(owner_home, "owner-home")?,
        ),
    ]);
    if let Some(marker) = marker {
        environment.insert(
            superloop_cli_common::host_priority::MARKER_ENV.into(),
            marker,
        );
    }
    if let Some(registry) = registry {
        let word = path_word(Path::new(&registry), "registry-path")?;
        if !crate::settings::plain_absolute(&word) {
            return Err(LaneError::input(
                "registry-path",
                format!("{word} is not an absolute link-free registry path"),
            ));
        }
        environment.insert("ENTER_LOOP_REGISTRY".into(), word);
    }
    Ok(environment)
}

/// Take a lock file beneath the held root, creating it for the owner alone.
///
/// A file that another program excludes for a moment counts as held. Without a bound the
/// wait lasts until the holder ends, as a blocking Unix lock does, or until the limit of
/// [`within_hold_limit`](crate::held::within_hold_limit) ends, because the holder can itself
/// wait for a held file.
fn take_lock(
    root: &Dir,
    name: &str,
    mode: LockMode,
    wait: Option<Duration>,
) -> Result<HeldLock, LockError> {
    let now = || awake_clock().map_err(host_error);
    let owner = current_owner()?;
    let start = now()?;
    let wait = wait.or_else(hold_time_left);
    loop {
        let attempt = LockFile::open_or_create(root, name, &owner)
            .map_err(LockError::from)
            .and_then(|file| file.try_lock(mode));
        match attempt {
            Err(LockError::Busy) => {}
            settled => return settled,
        }
        if let Some(wait) = wait
            && now()?.saturating_sub(start) >= wait
        {
            return Err(LockError::Busy);
        }
        std::thread::sleep(LOCK_POLL);
    }
}

/// Lock the runs root against other launches, waiting for the holder to end.
///
/// The lock file stands for the directory that Unix locks, so the order of the locks is
/// the Unix one: runs root, preparation, mailbox.
pub fn lock_runs_root(root: &Path, exclusive: bool, owner: Account) -> Result<HeldLock, LaneError> {
    let mode = if exclusive {
        LockMode::Exclusive
    } else {
        LockMode::Shared
    };
    take_lock(&pin_parent(root, owner)?, RUNS_LOCK, mode, None)
        .map_err(|error| LaneError::operation("uid-lock", format!("{}: {error}", root.display())))
}

/// Lock the preparation of one run. A living holder is reported as busy.
pub fn lock_run_preparation(root: &Path, run: &str, owner: Account) -> Result<HeldLock, LaneError> {
    let parent = pin_parent(root, owner)?;
    let name = format!(".prepare-{run}.lock");
    take_lock(&parent, &name, LockMode::Exclusive, Some(RELEASE_GRACE)).map_err(|error| {
        let kind = match error {
            LockError::Busy => "launch-busy",
            LockError::Failed(_) => "launch-lease",
        };
        LaneError::input(kind, format!("{}: {error}", root.join(&name).display()))
    })
}

/// Lock the record of one run, waiting for the holder to end.
pub fn lock_mailbox(root: &Path, run: &str, owner: Account) -> Result<HeldLock, LaneError> {
    lock_mailbox_at(&pin_parent(root, owner)?, run, owner)
}

/// Lock the record of one run beneath the caller's held runs root.
pub fn lock_mailbox_at(root: &Dir, run: &str, owner: Account) -> Result<HeldLock, LaneError> {
    // Only the owner's role has a private rule; every other role is refused by name.
    private_policy(owner, 0o600)?;
    let name = format!(".letter-{run}.lock");
    take_lock(root, &name, LockMode::Exclusive, None)
        .map_err(|error| LaneError::input("letter-lock", format!("{name}: {error}")))
}

fn unread(path: &Path, reason: &str) -> LaneError {
    LaneError::input("uid-table", format!("{}: {reason}", path.display()))
}

/// Read a record through its held parent. Only an absent file is no record; an absent or
/// replaceable runs root is refused.
pub fn read_reservation_raw_with(
    path: &Path,
    check_node: bool,
    strict_reply: bool,
) -> Result<Option<(Value, Vec<u8>)>, LaneError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(unread(path, "reservation parent or name is absent"));
    };
    let parent = hold_directory(parent, caller()).map_err(|error| unread(path, &error.detail))?;
    match parent.open_file(Path::new(name), Access::Read) {
        Ok(file) => read_opened(file, path, check_node, strict_reply).map(Some),
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(unread(path, &detail(&error))),
    }
}

/// Read a record that the caller opened beneath its own held directory.
pub fn read_reservation_file(
    opened: std::io::Result<File>,
    path: &Path,
    check_node: bool,
) -> Result<Option<Value>, LaneError> {
    match opened {
        Ok(file) => read_opened(file, path, check_node, true).map(|(record, _)| Some(record)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unread(path, &error.to_string())),
    }
}

fn read_opened(
    file: File,
    path: &Path,
    check_node: bool,
    strict_reply: bool,
) -> Result<(Value, Vec<u8>), LaneError> {
    let limit = usize::try_from(MAX_RESERVATION_BYTES)
        .map_err(|error| LaneError::input("reservation-size", error.to_string()))?;
    let bytes = read_held(file, path, &private_policy(caller(), 0o600)?, limit)
        .map_err(|error| LaneError::input("uid-table", error.detail))?;
    let syntax = |error: serde_json::Error| unread(path, &error.to_string());
    let record = if strict_reply {
        crate::placement::reservation_bytes(&bytes, syntax)?
    } else {
        crate::placement::conversion_reservation_bytes(&bytes, syntax)?
    };
    verify_record(&record, path, check_node)?;
    Ok((record, bytes))
}

/// Check the parts of a record that every reader relies on.
///
/// The host ignores case in names and knows short names, so a path can reach the record
/// of another run. A record under a reservation name must therefore name that very run.
fn verify_record(record: &Value, path: &Path, check_node: bool) -> Result<(), LaneError> {
    if record["host"] != RECORD_HOST || record.get("worker_uid").is_some() {
        return Err(unread(path, "no Windows host wrote this reservation"));
    }
    let (Some(loop_name), Some(run), Some(phase)) = (
        record["loop"].as_str(),
        record["run"].as_str(),
        record["phase"].as_str(),
    ) else {
        return Err(unread(path, "invalid reservation"));
    };
    if record["schema"] != 1
        || ![
            "preparing",
            "started",
            "settled",
            "failed",
            "retiring",
            "retired",
        ]
        .contains(&phase)
        || record["worker_profile"] != run_profile(loop_name, run)?.as_str()
    {
        return Err(unread(path, "invalid reservation"));
    }
    if reservation_run(path.file_name()).is_some_and(|named| named != run) {
        return Err(unread(path, "reservation names another run"));
    }
    // The checks of these parts belong to commands that Windows refuses. A record that
    // carries one is not read as if it had passed them.
    for (present, part) in [
        (
            record.get("node_retirement_rewrite").is_some(),
            "node_retirement_rewrite",
        ),
        (
            record["current_retirement"]
                .get("accepted_absences")
                .is_some(),
            "accepted_absences",
        ),
        (
            record.get("retirement_rewrite").is_some(),
            "retirement_rewrite",
        ),
        (record.get("door_pin_history").is_some(), "door_pin_history"),
    ] {
        if present {
            return Err(refused("run record", &format!("a reader of {part}")));
        }
    }
    if check_node && record.get("node_retirement").is_some() {
        super::retire::node_record::read(record)?;
    }
    super::verify_workspace_context(record)
}

/// The run that a reservation file name spells.
fn reservation_run(name: Option<&OsStr>) -> Option<&str> {
    name?
        .to_str()?
        .strip_prefix(".reservation-")?
        .strip_suffix(".json")
}

/// Replace a record by a sibling that carries the owner's rule from its first moment.
///
/// Readers see the complete old or the complete new record. A record that is held is waited
/// for, as [`publish_waiting`] states. Write-through is requested
/// before and after the rename; its survival of a power loss is not established, so no
/// report may call the record durable. When only the request after the rename fails, the
/// error says so and the new record is in place.
pub fn publish_reservation_bytes_at(
    path: &Path,
    bytes: &[u8],
    attempt: Option<&str>,
    held: Option<&Dir>,
) -> Result<(), LaneError> {
    let failed = |error: &dyn std::error::Error| {
        LaneError::operation(
            "uid-table",
            format!("{}: {}", path.display(), detail(error)),
        )
    };
    let size = bytes.len() as u64;
    if size > MAX_RESERVATION_BYTES {
        return Err(LaneError::input(
            "reservation-size",
            format!(
                "serialized reservation is {size} bytes; reader limit is {MAX_RESERVATION_BYTES} bytes"
            ),
        ));
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(LaneError::operation(
            "uid-table",
            "reservation has no parent or no name",
        ));
    };
    let opened;
    let directory = if let Some(held) = held {
        held
    } else {
        opened = pin_parent(parent, caller())?;
        &opened
    };
    let staged = if let Some(nonce) = attempt {
        format!(".reservation-{nonce}.tmp")
    } else {
        let random = random_bytes().map_err(|error| failed(&error))?;
        format!(".reservation-{:016x}.tmp", u64::from_le_bytes(random))
    };
    let staged = OsStr::new(&staged);
    publish::stage(directory, staged, bytes, &private_policy(caller(), 0o600)?)
        .map_err(|error| failed(&error))?;
    publish_waiting(directory, staged, name, Existing::Replace)
        .map(|_requested| ())
        .map_err(|error| {
            // The staged file is gone when only the last flush failed.
            let _removed = directory.remove(staged, Kind::File);
            failed(&error)
        })
}

/// Choose the container profile that takes the place of a free worker user, and list the
/// directories without a record. The caller holds the runs-root lock.
///
/// The profile follows from the names of the loop and the run. A new run is refused when
/// anything of an earlier one with this name is left, or when another record holds the
/// profile. A preparation that never reached its driver keeps its own.
///
/// # Errors
///
/// Refuses names without a profile, an existing run, and any record that cannot be read.
pub fn select_worker_profile(
    root: &Path,
    loop_name: &str,
    run: &str,
) -> Result<(String, Vec<String>), LaneError> {
    if !crate::valid_run_name(run) {
        return Err(LaneError::input(
            "run-name",
            "census run is not a bounded component",
        ));
    }
    let profile = run_profile(loop_name, run)?;
    let held = pin_parent(root, caller())?;
    let taken = || {
        LaneError::input(
            "already-exists",
            format!("{} already exists", root.join(run).display()),
        )
    };
    let failed = |error: &dyn std::error::Error| {
        LaneError::input(
            "runs-root",
            format!("{}: {}", root.display(), detail(error)),
        )
    };
    let own = super::read_reservation(&reservation_path(root, run))?;
    let pending = own.as_ref().is_some_and(|record| {
        record["phase"] == "preparing"
            || (record["phase"] == "failed" && record["pre_driver_failure"].is_string())
    });
    if pending {
        if own.is_some_and(|record| record["worker_profile"] != profile.as_str()) {
            return Err(taken());
        }
    } else {
        let names = [run.to_owned(), format!(".launch-{run}")];
        for name in names.into_iter().chain(identifier_names(run)) {
            if own.is_some() || exists_no_follow(&held, &name).map_err(|error| failed(&error))? {
                return Err(taken());
            }
        }
    }
    let mut skipped = Vec::new();
    for entry in held.read_dir().map_err(|error| failed(&error))? {
        let text = entry.name.to_string_lossy();
        if text.starts_with(".reservation-") && text.ends_with(".json") {
            let record = super::read_reservation(&root.join(&entry.name))?.ok_or_else(|| {
                LaneError::input(
                    "launch-reservation",
                    "reservation disappeared during census",
                )
            })?;
            if record["worker_profile"] == profile.as_str() && record["run"] != run {
                return Err(taken());
            }
        } else if !text.starts_with('.')
            && entry.kind == EntryKind::Directory
            && !exists_no_follow(&held, &format!(".reservation-{text}.json"))
                .map_err(|error| failed(&error))?
        {
            skipped.push(text.into_owned());
        }
    }
    skipped.sort();
    Ok((profile, skipped))
}

/// Record a reviewed subset of the hosts that one named run reached.
///
/// The proxy of the run writes its observation as the owner beside the record, so no
/// other identity has to read it. The backend is the one of the saved plan.
///
/// # Errors
///
/// Refuses an absent or foreign record, unobserved names, a conflicting prior list, or a
/// failed settings check.
pub fn record_hosts(owner_home: &Path, request: &RecordHostsRequest) -> Result<Value, LaneError> {
    let started = Instant::now();
    loop_home::validate_name(&request.loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    // Taking the lock can create its file, so a malformed name answers before it.
    if !crate::valid_run_name(&request.run) {
        return Err(LaneError::input(
            "run-name",
            format!("bad run name: {}", request.run),
        ));
    }
    let config = owner_home.join(".config/loops").join(&request.loop_name);
    let _settings_lock =
        crate::door_node::lock_loop_config(&config, request.dry_run || request.list)?;
    let settings = crate::read_plan_settings(owner_home, &request.loop_name, &request.run)?;
    settings.validate_grant(owner_home, &request.loop_name)?;
    let registry = crate::read_plan_registry(owner_home)?;
    let root = registry
        .runs_root(&request.loop_name)
        .ok_or_else(|| LaneError::input("registry-row", "missing runs_root"))?;
    let _protected_root = hold_directory(root, caller())?;
    super::observation_reservation(root, &request.loop_name, &request.run)?;
    let path = reservation_path(root, &request.run);
    let record = super::read_reservation(&path)?.ok_or_else(|| unread(&path, "record vanished"))?;
    let selected = super::selected_vendor_hosts(&settings, &record["plan"])?;
    if !settings.backend_argv.contains_key(selected.0.name()) {
        return Err(LaneError::input(
            "missing-setting",
            format!(
                "backend_argv.{} is absent for this saved run",
                selected.0.name()
            ),
        ));
    }
    let path = root.join(format!(".observed-{}.txt", request.run));
    let bytes = read_private(root, &path, caller(), 0o600, OBSERVATION_BYTES_MAX)?;
    let observation = super::observation_report(&request.loop_name, &request.run, &path, &bytes)?;
    super::record_observed_hosts(
        owner_home,
        request,
        &settings,
        selected,
        &observation,
        started,
    )
}

/// Read the creation stamp of a live process, which only a record with [`RECORD_HOST`]
/// may carry.
pub fn launch_process_start(pid: u32) -> Result<u64, LaneError> {
    let reason = match pid_live_from_proc(pid) {
        ProcessObservation::Alive { start_ticks } => return Ok(start_ticks),
        ProcessObservation::Dead => "is absent".to_owned(),
        ProcessObservation::Unknown(cause) => format!("cannot be identified: {cause}"),
    };
    Err(LaneError::input(
        "helper-session",
        format!("process {pid} {reason}"),
    ))
}

/// Compare a recorded process with the one that has its number now.
///
/// Number and creation stamp together name one process of this host, and the reader admits
/// records of this host only. A refused observation proves no absence. Neither does the
/// number zero, which names no process that a record could mean.
pub fn process_presence(pid: u32, start: u64) -> ProcessPresence {
    if pid == 0 {
        return ProcessPresence::Unknown;
    }
    process_presence_from_observation(start, &pid_live_from_proc(pid))
}

/// The container identifier files that the attempts of one run leave in the runs root.
pub fn identifier_names(run: &str) -> impl Iterator<Item = String> {
    (1..=4).map(move |attempt| format!(".container-{run}-attempt-{attempt}.id"))
}

/// Whether an attempt left evidence of its start beside the run directory.
pub fn prior_attempt_started(driver_dir: &Path) -> Result<bool, LaneError> {
    let refusal = |reason: &dyn std::fmt::Display| {
        LaneError::input(
            "launch-reservation",
            format!("{}: {reason}", driver_dir.display()),
        )
    };
    let (Some(root), Some(run)) = (
        driver_dir.parent(),
        driver_dir.file_name().and_then(OsStr::to_str),
    ) else {
        return Err(refusal(&"path names no run directory"));
    };
    let root = hold_directory(root, caller())?;
    for name in identifier_names(run) {
        if exists_no_follow(&root, &name).map_err(|error| refusal(&error))? {
            return Ok(true);
        }
    }
    let owner = current_owner().map_err(|error| refusal(&error))?;
    let custody = match open_child(&root, &format!(".launch-{run}"), &owner) {
        Ok(custody) => custody,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(refusal(&format!(
                "attempt custody is not owner-private: {error}"
            )));
        }
    };
    for attempt in 1..=4 {
        for suffix in ["start", "status"] {
            let name = format!("container-attempt-{attempt}.{suffix}.json");
            if exists_no_follow(&custody, &name).map_err(|error| refusal(&error))? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "reservation_windows_tests.rs"]
mod tests;
