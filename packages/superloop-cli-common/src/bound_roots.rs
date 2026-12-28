//! Read driver locks and recorded roots beneath held run-directory descriptors.

use std::collections::BTreeSet;
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(windows)]
use std::io::Read as _;
#[cfg(unix)]
use std::io::{self, Read as _};
#[cfg(unix)]
use std::os::fd::AsRawFd as _;
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
#[cfg(windows)]
use std::path::{Component, Prefix};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
#[cfg(unix)]
use nix::sys::signal::kill;
#[cfg(unix)]
use nix::unistd::Pid;
use serde_json::{Value, json};

#[cfg(windows)]
use crate::platform::dir::{Access, Dir, DirError, EntryKind};
#[cfg(windows)]
use crate::platform::identity::Principal;
#[cfg(windows)]
use crate::platform::process::{ProcessState, process_identity};

/// Driver monitor locks recognized by run evidence and read-only monitors.
pub const DRIVER_LOCK_FILES: [&str; 3] = [CODEX_LOCK_FILE, CLAUDE_LOCK_FILE, AGY_LOCK_FILE];
pub const CODEX_LOCK_FILE: &str = ".codex-lane.lock";
pub const CLAUDE_LOCK_FILE: &str = ".claude-lane.lock";
pub const AGY_LOCK_FILE: &str = ".agy-lane.lock";

// Two decimal PIDs and their separators fit in far less than 4 KiB. This bound
// limits memory and read time if a loop replaces a driver lock.
const LOCK_MAX_BYTES: u64 = 4 * 1024;
// A 1 MiB record accommodates many absolute roots while bounding JSON parsing
// and memory use for every run in the directory inventory.
const RECORD_MAX_BYTES: u64 = 1024 * 1024;

/// Counts measured by the same scan that supplies the clearance verdict.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub runs_scanned: usize,
    pub loop_owned_runs_scanned: usize,
    pub lane_drivers: usize,
}

/// The complete bound-roots result, retaining the command's original JSON and status.
pub struct Scan {
    pub report: Value,
    pub status: u8,
    pub counts: Counts,
}

/// A PID and its start time, when recorded, in the unit of [`ProcessObservation`].
/// On Linux that is the procfs start time in clock ticks since boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockPid {
    pub pid: u32,
    start: Option<u64>,
}

impl LockPid {
    fn parse(line: &str) -> Option<Self> {
        let (pid, start) = match line.split_once(':') {
            Some((pid, ticks)) => (pid, Some(ticks.parse().ok()?)),
            None => (line, None),
        };
        Some(Self {
            pid: pid.parse().ok()?,
            start,
        })
    }

    /// Keep inconclusive evidence conservative and reject a proven PID reuse.
    #[must_use]
    pub fn observe(self, state: ProcessObservation) -> ProcessObservation {
        match (self.start, state) {
            (Some(expected), ProcessObservation::Alive { start_ticks })
                if start_ticks != expected =>
            {
                ProcessObservation::Dead
            }
            (_, state) => state,
        }
    }

    /// Check a stamped holder while retaining the legacy PID-only reading.
    #[must_use]
    pub fn matches_current(self) -> bool {
        self.start.is_none()
            || !matches!(
                self.observe(pid_live_from_proc(self.pid)),
                ProcessObservation::Dead
            )
    }
}

/// Read driver and optional child identities, including legacy bare PIDs.
#[must_use]
pub fn lock_holders(bytes: &[u8]) -> Option<(LockPid, Option<LockPid>)> {
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    let driver = LockPid::parse(lines.next()?)?;
    let child = match lines.next() {
        Some(line) => Some(LockPid::parse(line)?),
        None => None,
    };
    lines.next().is_none().then_some((driver, child))
}

/// Extract numbers for reports and conservative PID-only recovery.
#[must_use]
pub fn parse_lock(bytes: &[u8]) -> Option<(u32, Option<u32>)> {
    let (driver, child) = lock_holders(bytes)?;
    Some((driver.pid, child.map(|holder| holder.pid)))
}

/// What one process-state read establishes.
///
/// `start_ticks` identifies the process among all users of its identifier. Unix
/// counts clock ticks since the start of the host; Windows counts 100-nanosecond
/// steps since 1601. A recorded value is comparable on the recording host only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessObservation {
    Alive { start_ticks: u64 },
    Dead,
    Unknown(String),
}

/// Read a procfs stat record as bytes; process names need not be UTF-8.
///
/// # Errors
/// Returns the kernel's read error, including when the process disappears.
#[cfg(unix)]
pub fn read_proc_stat(pid: u32) -> io::Result<Vec<u8>> {
    fs::read(format!("/proc/{pid}/stat"))
}

#[cfg(unix)]
fn probe_pid(pid: u32) -> Result<(), Errno> {
    let pid = i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or(Errno::ESRCH)?;
    kill(Pid::from_raw(pid), None)
}

/// Read process state and start time from procfs without turning unreadable evidence into death.
#[cfg(unix)]
#[must_use]
pub fn pid_live_from_proc(pid: u32) -> ProcessObservation {
    pid_live_with(pid, &read_proc_stat)
}

/// Read process state and creation time from the host. A refused observation is
/// `Unknown`, and an ended process that a handle still keeps is `Dead`.
#[cfg(windows)]
#[must_use]
pub fn pid_live_from_proc(pid: u32) -> ProcessObservation {
    match process_identity(pid) {
        ProcessState::Live(stamp) => ProcessObservation::Alive {
            start_ticks: stamp.as_raw(),
        },
        ProcessState::Dead => ProcessObservation::Dead,
        ProcessState::Unknown(cause) => ProcessObservation::Unknown(cause),
    }
}

/// Interpret one process read; callers may supply a reader to exercise failures without privileges.
#[cfg(unix)]
#[must_use]
pub fn pid_live_with(pid: u32, reader: &impl Fn(u32) -> io::Result<Vec<u8>>) -> ProcessObservation {
    pid_live_with_probe(pid, reader, &probe_pid)
}

/// Interpret a read from a chosen process root. Only the live `/proc` needs a
/// second kernel probe to distinguish hidden processes from absent ones.
#[cfg(unix)]
#[must_use]
pub fn pid_live_in_root(
    pid: u32,
    root: &Path,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> ProcessObservation {
    if root == Path::new("/proc") {
        pid_live_with(pid, reader)
    } else {
        pid_live_with_probe(pid, reader, &|_| Err(Errno::ESRCH))
    }
}

#[cfg(unix)]
fn pid_live_with_probe(
    pid: u32,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
    probe: &impl Fn(u32) -> Result<(), Errno>,
) -> ProcessObservation {
    let record = match reader(pid) {
        Ok(record) => record,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(Errno::ESRCH as i32) =>
        {
            return match probe(pid) {
                Err(Errno::ESRCH) => ProcessObservation::Dead,
                Ok(()) => {
                    ProcessObservation::Unknown(format!("stat read: {error}; process still exists"))
                }
                Err(cause) => ProcessObservation::Unknown(format!(
                    "stat read: {error}; process probe: {cause}"
                )),
            };
        }
        Err(error) => return ProcessObservation::Unknown(format!("stat read: {error}")),
    };
    let Some(separator) = record.windows(2).rposition(|window| window == b") ") else {
        return ProcessObservation::Unknown(String::from(
            "malformed stat: missing state separator",
        ));
    };
    let fields = record[separator + 2..]
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>();
    let Some(state) = fields.first().filter(|state| state.len() == 1) else {
        return ProcessObservation::Unknown(String::from("malformed stat: missing state"));
    };
    let Some(start_ticks) = fields
        .get(19)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.parse().ok())
    else {
        return ProcessObservation::Unknown(String::from("malformed stat: missing start ticks"));
    };
    match state[0] {
        b'Z' | b'X' => ProcessObservation::Dead,
        b'R' | b'S' | b'D' | b'T' | b't' | b'K' | b'W' | b'P' | b'I' => {
            ProcessObservation::Alive { start_ticks }
        }
        _ => ProcessObservation::Unknown(String::from("malformed stat: unknown state")),
    }
}

#[cfg(unix)]
fn open_child(parent: &File, name: &Path, directory: bool) -> Result<Option<File>, Errno> {
    let flags = OFlag::O_RDONLY
        | OFlag::O_CLOEXEC
        | if directory {
            OFlag::O_DIRECTORY
        } else {
            OFlag::O_NONBLOCK
        };
    let how = OpenHow::new()
        .flags(flags)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    match openat2(parent, name, how) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn read_child(
    parent: &File,
    name: &str,
    max_bytes: u64,
) -> Result<Option<(Vec<u8>, SystemTime)>, ()> {
    let Some(mut file) = open_child(parent, Path::new(name), false).map_err(|_| ())? else {
        return Ok(None);
    };
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(());
    }
    let modified = metadata.modified().map_err(|_| ())?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if u64::try_from(bytes.len()).map_err(|_| ())? > max_bytes {
        return Err(());
    }
    Ok(Some((bytes, modified)))
}

/// Read one bounded file below a held run directory. The open refuses links, and
/// a file that another process has locked for itself fails the read.
#[cfg(windows)]
fn read_child(
    parent: &Dir,
    name: &str,
    max_bytes: u64,
) -> Result<Option<(Vec<u8>, SystemTime)>, ()> {
    let mut file = match parent.open_file(Path::new(name), Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(_) => return Err(()),
    };
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(());
    }
    let modified = metadata.modified().map_err(|_| ())?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if u64::try_from(bytes.len()).map_err(|_| ())? > max_bytes {
        return Err(());
    }
    Ok(Some((bytes, modified)))
}

/// Decode a version-one bound-roots record without trusting its path claims.
///
/// # Errors
/// Returns `bound-roots-shape` when the record is not a version-one object of absolute roots.
pub fn record_roots(bytes: &[u8]) -> Result<Vec<PathBuf>, &'static str> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "bound-roots-shape")?;
    let object = value.as_object().ok_or("bound-roots-shape")?;
    if object.len() != 2 || value["schema"].as_u64() != Some(1) {
        return Err("bound-roots-shape");
    }
    value["roots"]
        .as_array()
        .ok_or("bound-roots-shape")?
        .iter()
        .map(|root| {
            let root = PathBuf::from(root.as_str().ok_or("bound-roots-shape")?);
            if root.is_absolute() {
                Ok(root)
            } else {
                Err("bound-roots-shape")
            }
        })
        .collect()
}

#[cfg(unix)]
fn run_evidence(
    run: &str,
    directory: &File,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> (Value, Vec<Value>) {
    let mut failures = Vec::new();
    let mut locks = Vec::new();
    for name in DRIVER_LOCK_FILES {
        match read_child(directory, name, LOCK_MAX_BYTES) {
            Ok(None) => {}
            Err(()) => failures.push(json!({"kind": "bound-roots-lock", "run": run})),
            Ok(Some((bytes, modified))) => {
                if let Some((holder, helper)) = lock_holders(&bytes) {
                    let pid = holder.pid;
                    let child = helper.map(|entry| entry.pid);
                    let driver = holder.observe(pid_live_with(pid, reader));
                    let child_state =
                        helper.map(|entry| entry.observe(pid_live_with(entry.pid, reader)));
                    for (pid, state) in [
                        (pid, Some(&driver)),
                        (child.unwrap_or(0), child_state.as_ref()),
                    ] {
                        if let Some(ProcessObservation::Unknown(cause)) = state {
                            failures.push(json!({"kind": "bound-roots-process", "run": run, "pid": pid, "cause": cause}));
                        }
                    }
                    let live = !matches!(driver, ProcessObservation::Dead)
                        || child_state
                            .is_some_and(|state| !matches!(state, ProcessObservation::Dead));
                    locks.push(((live, modified, name), (name, pid, child, live)));
                } else {
                    failures.push(json!({"kind": "bound-roots-lock", "run": run}));
                }
            }
        }
    }
    let lock = locks
        .into_iter()
        .max_by_key(|(key, _)| *key)
        .map(|(_, lock)| lock);
    (
        json!({
            "run": run,
            "lock": lock.map(|(name, _, _, _)| name),
            "driver_pid": lock.map(|(_, pid, _, _)| pid),
            "child_pid": lock.and_then(|(_, _, child, _)| child),
            "live": lock.is_some_and(|(_, _, _, live)| live),
        }),
        failures,
    )
}

/// Weigh one run's locks by the rule of the Unix form.
#[cfg(windows)]
fn run_evidence(
    run: &str,
    directory: &Dir,
    reader: &impl Fn(u32) -> ProcessObservation,
) -> (Value, Vec<Value>) {
    let mut failures = Vec::new();
    let mut locks = Vec::new();
    for name in DRIVER_LOCK_FILES {
        match read_child(directory, name, LOCK_MAX_BYTES) {
            Ok(None) => {}
            Err(()) => failures.push(json!({"kind": "bound-roots-lock", "run": run})),
            Ok(Some((bytes, modified))) => {
                if let Some((holder, helper)) = lock_holders(&bytes) {
                    let pid = holder.pid;
                    let child = helper.map(|entry| entry.pid);
                    let driver = holder.observe(reader(pid));
                    let child_state = helper.map(|entry| entry.observe(reader(entry.pid)));
                    for (pid, state) in [
                        (pid, Some(&driver)),
                        (child.unwrap_or(0), child_state.as_ref()),
                    ] {
                        if let Some(ProcessObservation::Unknown(cause)) = state {
                            failures.push(json!({"kind": "bound-roots-process", "run": run, "pid": pid, "cause": cause}));
                        }
                    }
                    let live = !matches!(driver, ProcessObservation::Dead)
                        || child_state
                            .is_some_and(|state| !matches!(state, ProcessObservation::Dead));
                    locks.push(((live, modified, name), (name, pid, child, live)));
                } else {
                    failures.push(json!({"kind": "bound-roots-lock", "run": run}));
                }
            }
        }
    }
    let lock = locks
        .into_iter()
        .max_by_key(|(key, _)| *key)
        .map(|(_, lock)| lock);
    (
        json!({
            "run": run,
            "lock": lock.map(|(name, _, _, _)| name),
            "driver_pid": lock.map(|(_, pid, _, _)| pid),
            "child_pid": lock.and_then(|(_, _, child, _)| child),
            "live": lock.is_some_and(|(_, _, _, live)| live),
        }),
        failures,
    )
}

/// Scan all direct run directories beneath a held root, with no pathname reopen.
///
/// # Errors
/// Returns a named bound-roots refusal when directory enumeration or evidence reading fails.
#[cfg(unix)]
pub fn scan(root: &File, paths: &[PathBuf], loop_uid: Option<u32>) -> Result<Scan, &'static str> {
    scan_with_reader(root, paths, loop_uid, &read_proc_stat)
}

/// Scan with a supplied process reader, retaining the production scan's verdict and report form.
///
/// # Errors
/// Returns a named bound-roots refusal when directory enumeration or evidence reading fails.
#[cfg(unix)]
pub fn scan_with_reader(
    root: &File,
    paths: &[PathBuf],
    loop_uid: Option<u32>,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> Result<Scan, &'static str> {
    let entries = fs::read_dir(format!("/proc/self/fd/{}", root.as_raw_fd()))
        .map_err(|_| "bound-roots-read")?;
    let mut directories = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "bound-roots-read")?;
        if entry.file_type().map_err(|_| "bound-roots-read")?.is_dir() {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "bound-roots-name")?;
            directories.push(name);
        }
    }
    directories.sort();
    let mut matches = vec![Vec::new(); paths.len()];
    let mut unrecorded = Vec::new();
    let mut live_runs = BTreeSet::new();
    let mut failures = Vec::new();
    let mut counts = Counts::default();
    for name in directories {
        let directory = match open_child(root, Path::new(&name), true) {
            Ok(Some(directory)) => directory,
            Ok(None) => continue,
            Err(_) => {
                counts.runs_scanned += 1;
                failures.push(json!({"kind": "bound-roots-lock", "run": name}));
                failures.push(json!({"kind": "bound-roots-read", "run": name}));
                continue;
            }
        };
        counts.runs_scanned += 1;
        if loop_uid.is_some_and(|uid| {
            directory.metadata().is_ok_and(|meta| {
                use std::os::unix::fs::MetadataExt as _;
                meta.uid() == uid
            })
        }) {
            counts.loop_owned_runs_scanned += 1;
        }
        let (evidence, lock_failures) = run_evidence(&name, &directory, reader);
        failures.extend(lock_failures);
        let roots = match read_child(&directory, "bound-roots.json", RECORD_MAX_BYTES) {
            Ok(Some((bytes, _modified))) => record_roots(&bytes),
            Ok(None) => {
                if evidence["live"] == true {
                    unrecorded.push(evidence);
                }
                continue;
            }
            Err(()) => Err("bound-roots-read"),
        };
        match roots {
            Ok(roots) => {
                for (path, runs) in paths.iter().zip(&mut matches) {
                    if roots.iter().any(|root| root.starts_with(path)) {
                        runs.push(evidence.clone());
                        if evidence["live"] == true {
                            live_runs.insert(name.clone());
                        }
                    }
                }
            }
            Err(kind) => failures.push(json!({"kind": kind, "run": name})),
        }
    }
    counts.lane_drivers = live_runs.len() + unrecorded.len();
    let (refusal, status) = if !failures.is_empty() {
        (
            json!({"kind": failures[0]["kind"], "runs": failures.iter().map(|failure| failure["run"].clone()).collect::<Vec<_>>()}),
            1,
        )
    } else if !unrecorded.is_empty() {
        (
            json!({"kind": "bound-roots-unrecorded", "runs": unrecorded.iter().map(|run| run["run"].clone()).collect::<Vec<_>>()}),
            3,
        )
    } else if !live_runs.is_empty() {
        (json!({"kind": "bound-roots-live", "runs": live_runs}), 3)
    } else {
        (Value::Null, 0)
    };
    let report = json!({
        "schema": 1,
        "paths": paths.iter().zip(matches).map(|(path, runs)| json!({"path": path, "runs": runs})).collect::<Vec<_>>(),
        "unrecorded_live_runs": unrecorded,
        "verdict": if status == 0 { "clear" } else { "refused" },
        "refusal": refusal,
    });
    let report = if status == 1 {
        json!({"schema": 1, "command": "superloop-lane bound-roots", "class": "runtime", "kind": report["refusal"]["kind"], "failures": failures, "evidence": report})
    } else {
        report
    };
    Ok(Scan {
        report,
        status,
        counts,
    })
}

/// The components of a path in the form that the host compares: without letter
/// case, and with one form for a drive or share and its verbatim spelling.
///
/// Folding can equate a few names that the host keeps apart. That adds a match
/// and never hides one.
#[cfg(windows)]
fn compared_components(path: &Path) -> impl Iterator<Item = String> + '_ {
    path.components().map(|component| {
        let text = match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    format!("{}:", char::from(drive))
                }
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => format!(
                    "\\\\{}\\{}",
                    server.to_string_lossy(),
                    share.to_string_lossy()
                ),
                _ => prefix.as_os_str().to_string_lossy().into_owned(),
            },
            other => other.as_os_str().to_string_lossy().into_owned(),
        };
        text.to_uppercase()
    })
}

/// Whether `root` is `path` or lies below it.
#[cfg(windows)]
fn covers(path: &Path, root: &Path) -> bool {
    let mut root = compared_components(root);
    compared_components(path).all(|component| root.next() == Some(component))
}

/// Scan all direct run directories beneath a held root, with no pathname reopen.
///
/// A link in the root is no run directory, as on Unix. Paths match without letter
/// case and in plain or verbatim spelling. A short name, a substituted drive and a
/// path through a link do not match their target, so requests and records hold
/// canonical paths. A lock file that its driver has locked exclusively cannot be
/// read, and the scan reports it as a failure. `loop_owner` counts the runs that
/// this identity owns; loops of one account share their owner.
///
/// # Errors
/// Returns a named bound-roots refusal when directory enumeration or evidence reading fails.
#[cfg(windows)]
pub fn scan(
    root: &Dir,
    paths: &[PathBuf],
    loop_owner: Option<&Principal>,
) -> Result<Scan, &'static str> {
    scan_with_reader(root, paths, loop_owner, &pid_live_from_proc)
}

/// Scan with a supplied process observation, retaining the verdict and report form
/// of [`scan`] and its obligations.
///
/// # Errors
/// Returns a named bound-roots refusal when directory enumeration or evidence reading fails.
#[cfg(windows)]
pub fn scan_with_reader(
    root: &Dir,
    paths: &[PathBuf],
    loop_owner: Option<&Principal>,
    reader: &impl Fn(u32) -> ProcessObservation,
) -> Result<Scan, &'static str> {
    let mut directories = Vec::new();
    for entry in root.read_dir().map_err(|_| "bound-roots-read")? {
        if entry.kind == EntryKind::Directory {
            directories.push(entry.name.into_string().map_err(|_| "bound-roots-name")?);
        }
    }
    directories.sort();
    let mut matches = vec![Vec::new(); paths.len()];
    let mut unrecorded = Vec::new();
    let mut live_runs = BTreeSet::new();
    let mut failures = Vec::new();
    let mut counts = Counts::default();
    for name in directories {
        let directory = match root.open_dir(Path::new(&name), Access::Traverse) {
            Ok(directory) => directory,
            Err(DirError::NotFound) => continue,
            Err(_) => {
                counts.runs_scanned += 1;
                failures.push(json!({"kind": "bound-roots-lock", "run": name}));
                failures.push(json!({"kind": "bound-roots-read", "run": name}));
                continue;
            }
        };
        counts.runs_scanned += 1;
        if loop_owner.is_some_and(|loop_owner| {
            Principal::owner_of(directory.as_handle()).is_ok_and(|owner| owner == *loop_owner)
        }) {
            counts.loop_owned_runs_scanned += 1;
        }
        let (evidence, lock_failures) = run_evidence(&name, &directory, reader);
        failures.extend(lock_failures);
        let roots = match read_child(&directory, "bound-roots.json", RECORD_MAX_BYTES) {
            Ok(Some((bytes, _modified))) => record_roots(&bytes),
            Ok(None) => {
                if evidence["live"] == true {
                    unrecorded.push(evidence);
                }
                continue;
            }
            Err(()) => Err("bound-roots-read"),
        };
        match roots {
            Ok(roots) => {
                for (path, runs) in paths.iter().zip(&mut matches) {
                    if roots.iter().any(|root| covers(path, root)) {
                        runs.push(evidence.clone());
                        if evidence["live"] == true {
                            live_runs.insert(name.clone());
                        }
                    }
                }
            }
            Err(kind) => failures.push(json!({"kind": kind, "run": name})),
        }
    }
    counts.lane_drivers = live_runs.len() + unrecorded.len();
    let (refusal, status) = if !failures.is_empty() {
        (
            json!({"kind": failures[0]["kind"], "runs": failures.iter().map(|failure| failure["run"].clone()).collect::<Vec<_>>()}),
            1,
        )
    } else if !unrecorded.is_empty() {
        (
            json!({"kind": "bound-roots-unrecorded", "runs": unrecorded.iter().map(|run| run["run"].clone()).collect::<Vec<_>>()}),
            3,
        )
    } else if !live_runs.is_empty() {
        (json!({"kind": "bound-roots-live", "runs": live_runs}), 3)
    } else {
        (Value::Null, 0)
    };
    let report = json!({
        "schema": 1,
        "paths": paths.iter().zip(matches).map(|(path, runs)| json!({"path": path, "runs": runs})).collect::<Vec<_>>(),
        "unrecorded_live_runs": unrecorded,
        "verdict": if status == 0 { "clear" } else { "refused" },
        "refusal": refusal,
    });
    let report = if status == 1 {
        json!({"schema": 1, "command": "superloop-lane bound-roots", "class": "runtime", "kind": report["refusal"]["kind"], "failures": failures, "evidence": report})
    } else {
        report
    };
    Ok(Scan {
        report,
        status,
        counts,
    })
}

#[cfg(all(test, unix))]
mod process_tests {
    use super::*;

    /// # Panics
    /// Panics if the synthetic lock cannot be prepared or Agy evidence is skipped.
    /// ´test:unit:bound-roots-observes-agy-driver-lock´
    #[test]
    fn bound_roots_observes_agy_driver_lock() {
        let fixture = tempfile::tempdir().expect("fixture");
        fs::write(fixture.path().join(".agy-lane.lock"), b"99999999\n").expect("synthetic lock");
        let directory = File::open(fixture.path()).expect("directory");
        let (evidence, failures) = run_evidence("synthetic", &directory, &|_| {
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert_eq!(evidence["lock"], ".agy-lane.lock");
        assert_eq!(failures, Vec::<Value>::new());
    }

    /// ´test:unit:process-stat-absence-needs-kernel-confirmation´
    #[test]
    fn process_stat_absence_needs_kernel_confirmation() {
        let absent = |_| Err(io::Error::from_raw_os_error(Errno::ENOENT as i32));
        assert_eq!(
            pid_live_with_probe(42, &absent, &|_| Err(Errno::ESRCH)),
            ProcessObservation::Dead
        );
        assert!(matches!(
            pid_live_with_probe(42, &absent, &|_| Ok(())),
            ProcessObservation::Unknown(cause) if cause.contains("still exists")
        ));
        assert!(matches!(
            pid_live_with_probe(42, &absent, &|_| Err(Errno::EPERM)),
            ProcessObservation::Unknown(cause) if cause.contains("EPERM") || cause.contains("Operation not permitted")
        ));
    }

    /// ´test:unit:alternate-process-root-does-not-probe-live-proc´
    #[test]
    fn alternate_process_root_does_not_probe_live_proc() {
        let pid = std::process::id();
        let absent = |_| Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(
            pid_live_in_root(pid, Path::new("/fixture/proc"), &absent),
            ProcessObservation::Dead
        );
        assert!(matches!(
            pid_live_in_root(pid, Path::new("/proc"), &absent),
            ProcessObservation::Unknown(_)
        ));
    }

    /// ´test:unit:process-stat-name-does-not-need-utf8´
    #[test]
    fn process_stat_name_does_not_need_utf8() {
        let mut record = b"42 (".to_vec();
        record.push(0xff);
        record.extend_from_slice(b") R ");
        let mut fields = vec!["0"; 18];
        fields.push("73");
        record.extend_from_slice(fields.join(" ").as_bytes());
        assert_eq!(
            pid_live_with(42, &|_| Ok(record.clone())),
            ProcessObservation::Alive { start_ticks: 73 }
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::fs;

    fn run(root: &Path, name: &str, record: Option<&str>, lock: Option<&str>) {
        let directory = root.join(name);
        fs::create_dir(&directory).expect("run directory");
        if let Some(bound) = record {
            let record = json!({"schema": 1, "roots": [bound]}).to_string();
            fs::write(directory.join("bound-roots.json"), record).expect("record");
        }
        if let Some(lock) = lock {
            fs::write(directory.join(CODEX_LOCK_FILE), lock).expect("lock");
        }
    }

    fn inspect(root: &Path, observation: &ProcessObservation) -> Scan {
        let root = Dir::open_root(root).expect("held root");
        let paths = [PathBuf::from(r"\\?\C:\Work\Clone")];
        scan_with_reader(&root, &paths, None, &|_| observation.clone()).expect("scan")
    }

    /// The recorded spelling differs in case and prefix from the requested one.
    /// A comparison by spelling would clear the live run.
    /// ´test:unit:held-scan-separates-live-dead-and-unknown´
    #[test]
    fn held_scan_separates_live_dead_and_unknown() {
        let fixture = tempfile::tempdir().expect("fixture");
        run(
            fixture.path(),
            "one",
            Some(r"c:\work\clone\part"),
            Some("42\n"),
        );
        let live = inspect(
            fixture.path(),
            &ProcessObservation::Alive { start_ticks: 1 },
        );
        assert_eq!(live.status, 3);
        assert_eq!(live.report["refusal"]["kind"], "bound-roots-live");
        assert_eq!(live.counts.lane_drivers, 1);
        let dead = inspect(fixture.path(), &ProcessObservation::Dead);
        assert_eq!((dead.status, dead.counts.runs_scanned), (0, 1));
        assert_eq!(dead.report["paths"][0]["runs"][0]["driver_pid"], 42);
        let unknown = inspect(
            fixture.path(),
            &ProcessObservation::Unknown(String::from("denied")),
        );
        assert_eq!(unknown.status, 1);
        assert_eq!(unknown.report["failures"][0]["kind"], "bound-roots-process");
    }

    /// A reused identifier belongs to a process with another start time. A refused
    /// observation shows none, so a stamped lock stays unsettled as well.
    /// ´test:unit:held-scan-excludes-a-reused-identifier´
    #[test]
    fn held_scan_excludes_a_reused_identifier() {
        let alive = ProcessObservation::Alive { start_ticks: 7 };
        for (lock, status) in [
            ("42:7\n", 3),
            ("42:6\n", 0),
            ("42:6\n43:7\n", 3),
            ("42:6\n43:6\n", 0),
            ("42\n", 3),
        ] {
            let fixture = tempfile::tempdir().expect("fixture");
            run(fixture.path(), "one", Some(r"C:\Work\Clone"), Some(lock));
            assert_eq!(inspect(fixture.path(), &alive).status, status, "{lock:?}");
        }

        let fixture = tempfile::tempdir().expect("fixture");
        run(
            fixture.path(),
            "one",
            Some(r"C:\Work\Clone"),
            Some("42:6\n"),
        );
        let denied = ProcessObservation::Unknown(String::from("denied"));
        let scan = inspect(fixture.path(), &denied);
        assert_eq!(scan.status, 1);
        assert_eq!(scan.report["failures"][0]["kind"], "bound-roots-process");
    }

    /// ´test:unit:held-scan-refuses-missing-and-oversized-evidence´
    #[test]
    fn held_scan_refuses_missing_and_oversized_evidence() {
        let fixture = tempfile::tempdir().expect("fixture");
        let alive = ProcessObservation::Alive { start_ticks: 1 };
        run(fixture.path(), "unrecorded", None, Some("42\n43\n"));
        let scan = inspect(fixture.path(), &alive);
        assert_eq!(scan.status, 3);
        assert_eq!(scan.report["refusal"]["kind"], "bound-roots-unrecorded");
        run(fixture.path(), "large", None, Some(&"1".repeat(4097)));
        let scan = inspect(fixture.path(), &alive);
        assert_eq!(scan.status, 1);
        assert_eq!(
            scan.report["failures"],
            json!([{"kind": "bound-roots-lock", "run": "large"}])
        );
    }

    /// ´test:unit:held-scan-counts-runs-of-the-named-owner´
    #[test]
    fn held_scan_counts_runs_of_the_named_owner() {
        let fixture = tempfile::tempdir().expect("fixture");
        run(fixture.path(), "one", None, None);
        let root = Dir::open_root(fixture.path()).expect("held root");
        let run = root.open_dir(Path::new("one"), Access::Traverse);
        let owner = Principal::owner_of(run.expect("run").as_handle()).expect("owner");
        let system = Principal::system().expect("system identity");
        for (named, expected) in [(&owner, 1), (&system, 0)] {
            let counts = scan(&root, &[], Some(named)).expect("scan").counts;
            assert_eq!(counts.loop_owned_runs_scanned, expected);
        }
    }

    /// ´test:unit:recorded-root-matches-as-the-host-compares´
    #[test]
    fn recorded_root_matches_as_the_host_compares() {
        for (path, root, expected) in [
            (r"C:\work", r"c:\WORK\clone", true),
            (r"\\?\C:\work", r"C:\work", true),
            ("C:\\w\u{e4}", "C:\\W\u{c4}\\x", true),
            (r"\\?\UNC\host\share\a", r"\\HOST\share\a\b", true),
            (r"C:\work", r"C:\workshop", false),
            (r"C:\work\clone", r"C:\work", false),
            (r"C:\work", r"D:\work", false),
        ] {
            assert_eq!(
                covers(Path::new(path), Path::new(root)),
                expected,
                "{path} {root}"
            );
        }
    }

    /// ´test:unit:host-observation-feeds-driver-verdict´
    #[test]
    fn host_observation_feeds_driver_verdict() {
        let own = std::process::id();
        let first = pid_live_from_proc(own);
        assert!(matches!(first, ProcessObservation::Alive { start_ticks } if start_ticks > 0));
        assert_eq!(pid_live_from_proc(own), first);
        assert_eq!(pid_live_from_proc(own + 1), ProcessObservation::Dead);
    }

    /// A lock stamped from the host's own observation names that process, and any
    /// other stamp proves reuse. A bare identifier proves nothing and stays.
    /// ´test:unit:stamped-lock-names-the-observed-windows-process´
    #[test]
    fn stamped_lock_names_the_observed_windows_process() {
        let own = std::process::id();
        let ProcessObservation::Alive { start_ticks } = pid_live_from_proc(own) else {
            panic!("the test process is alive");
        };
        let lock = format!("{own}:{start_ticks}\n{own}:{}\n", start_ticks + 1);
        let (driver, reused) = lock_holders(lock.as_bytes()).expect("stamped lock");
        assert!(driver.matches_current());
        assert!(!reused.expect("second holder").matches_current());
        let (bare, _) = lock_holders(format!("{own}\n").as_bytes()).expect("bare lock");
        assert!(bare.matches_current());
        assert_eq!(lock_holders(format!("{own}:\n").as_bytes()), None);
    }
}
