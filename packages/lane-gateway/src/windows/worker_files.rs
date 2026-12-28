//! Link-free worker files on Windows hosts.
//!
//! Every operation holds the registered worktree by handle and descends from there one
//! component at a time. A link on the way, on the worktree's own path, or at the final name
//! is refused, so nothing outside the worktree is read, created or replaced. A worktree on
//! storage that cannot carry this guarantee is refused as an unusable worktree.

use std::ffi::OsStr;
use std::io::{self, Read as _};
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use superloop_cli_common::platform::SystemError;
use superloop_cli_common::platform::access::{AccessError, AccessPolicy, create_dir_with};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, stage,
};

use super::service::HOLD_LIMIT;
use crate::gateway::GatewayError;
use crate::types::{WorkerFileFailure, WorkerPathClass, WorkerPathDefect};

static RESULT_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Tries of an open or a read before a held object is reported.
const ATTEMPTS: u32 = 10;
/// Pause after the first try. It doubles up to [`LONGEST_PAUSE`], so all pauses of one step
/// together stay below one second.
const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_millis(100);
/// A read met a byte range that another program has locked.
const ERROR_LOCK_VIOLATION: i32 = 33;

/// Read at most `limit` bytes from a worker file that was opened without following a link.
/// A missing worktree or file is absent.
///
/// An object that another program holds without sharing is reported as
/// [`WorkerPathDefect::Held`]. A request is tried once, because the serve loop reads it again
/// in its next cycle; any other file is tried for a bounded time.
///
/// # Errors
///
/// Returns a typed worker failure for a refused path or read error.
pub fn read_worker_regular(
    worktree: &Path,
    relative: &str,
    limit: u64,
    path_class: WorkerPathClass,
) -> Result<Option<Vec<u8>>, GatewayError> {
    let read = || read_once(worktree, relative, limit, path_class);
    if path_class == WorkerPathClass::Request {
        read()
    } else {
        wait_for_holder(read)
    }
}

/// Repeat a step while another program holds its object.
fn wait_for_holder<T>(
    mut step: impl FnMut() -> Result<T, GatewayError>,
) -> Result<T, GatewayError> {
    let mut pause = FIRST_PAUSE;
    for _ in 1..ATTEMPTS {
        match step() {
            Err(GatewayError::WorkerFile(failure)) if failure.defect == WorkerPathDefect::Held => {}
            settled => return settled,
        }
        thread::sleep(pause);
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
    step()
}

fn read_once(
    worktree: &Path,
    relative: &str,
    limit: u64,
    path_class: WorkerPathClass,
) -> Result<Option<Vec<u8>>, GatewayError> {
    let root = match Dir::open_root_with(worktree, Access::Traverse) {
        Ok(root) => root,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => {
            return Err(failure(
                WorkerPathClass::Worktree,
                open_defect(&error, false),
            ));
        }
    };
    let relative = Path::new(relative);
    let file = match root.open_file(relative, Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        // The kind is wrong at the final name or at a directory before it.
        Err(DirError::KindMismatch) if root.open_dir(relative, Access::Traverse).is_ok() => {
            return Err(failure(path_class, WorkerPathDefect::Directory));
        }
        Err(error) => return Err(failure(path_class, open_defect(&error, false))),
    };
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            let defect = if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
                WorkerPathDefect::Held
            } else {
                WorkerPathDefect::Unreadable
            };
            failure(path_class, defect)
        })?;
    if bytes.len() as u64 > limit {
        return Err(failure(path_class, WorkerPathDefect::TooLarge));
    }
    Ok(Some(bytes))
}

/// Replace a worker file by a finished sibling that carries [`worker_rule`] from its first
/// moment. The rename acts on the held directory, and readers see the old or the new file.
///
/// The final name must be free or hold a regular file. Another program that holds it without
/// sharing deletion, or the host itself, delays the replacement. After [`HOLD_LIMIT`] the old
/// file stays, and the publication fails as [`WorkerPathDefect::Held`].
pub fn write_json(
    worktree: &Path,
    relative: &str,
    path_class: WorkerPathClass,
    value: &impl Serialize,
) -> Result<(), GatewayError> {
    let mut encoded =
        serde_json::to_vec(value).map_err(|_error| GatewayError::Serialization("result_json"))?;
    encoded.push(b'\n');
    let (parent_name, name) = relative
        .rsplit_once('/')
        .ok_or(GatewayError::CorruptState("result_path"))?;
    let root = hold_worktree(worktree)?;
    let parent = wait_for_holder(|| {
        root.open_dir(Path::new(parent_name), Access::Write)
            .map_err(|error| match open_defect(&error, true) {
                // This open asks for the right that Unix finds missing at the file's creation.
                defect @ WorkerPathDefect::UnwritableDirectory => failure(path_class, defect),
                defect => failure(WorkerPathClass::ProtocolDirectory, defect),
            })
    })?;
    wait_for_holder(
        || match parent.open_file(Path::new(name), Access::Traverse) {
            Ok(_) | Err(DirError::NotFound) => Ok(()),
            Err(DirError::KindMismatch) => Err(failure(path_class, WorkerPathDefect::Directory)),
            Err(error) => Err(failure(path_class, open_defect(&error, false))),
        },
    )?;
    let suffix = RESULT_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let staged = format!(".result.{}.{suffix}.tmp", std::process::id());
    let staged = OsStr::new(&staged);
    worker_rule(&root)
        .map_err(PublishError::from)
        .and_then(|rule| stage(&parent, staged, &encoded, &rule))
        .and_then(|()| {
            repeat_while_busy(HOLD_LIMIT, || {
                publish(&parent, staged, OsStr::new(name), Existing::Replace, true)
            })
        })
        .map(|_durability| ())
        .map_err(|error| {
            // A taken staged name belongs to someone else.
            if !matches!(
                error,
                PublishError::Access(AccessError::Dir(DirError::AlreadyExists))
            ) {
                drop(parent.remove(staged, Kind::File));
            }
            let defect = match &error {
                PublishError::Access(AccessError::Dir(error)) | PublishError::Dir(error) => {
                    open_defect(error, true)
                }
                PublishError::Busy { .. } => WorkerPathDefect::Held,
                _ => WorkerPathDefect::WriteFailed,
            };
            failure(path_class, defect)
        })
}

/// Create the missing directories of `relative` below the worktree, never the worktree itself.
///
/// A new directory passes its rule on, so a file that a worker creates there stays readable to
/// the gateway. An existing directory keeps the rule it has.
pub fn ensure_worker_directory(worktree: &Path, relative: &str) -> Result<(), GatewayError> {
    let refuse = |error| {
        let defect = match &error {
            AccessError::Dir(error) => open_defect(error, true),
            _ => WorkerPathDefect::WriteFailed,
        };
        failure(WorkerPathClass::ProtocolDirectory, defect)
    };
    let mut parent = hold_worktree(worktree)?;
    let rule = worker_rule(&parent).map_err(refuse)?.for_subtree();
    for name in relative.split('/') {
        parent = wait_for_holder(|| open_or_create(&parent, name, &rule).map_err(refuse))?;
    }
    Ok(())
}

fn open_or_create(parent: &Dir, name: &str, rule: &AccessPolicy) -> Result<Dir, AccessError> {
    let open = || parent.open_dir(Path::new(name), Access::Traverse);
    match open() {
        Err(DirError::NotFound) => {}
        opened => return Ok(opened?),
    }
    match create_dir_with(parent, OsStr::new(name), rule) {
        // The worker made it between the two steps.
        Err(AccessError::Dir(DirError::AlreadyExists)) => Ok(open()?),
        created => created,
    }
}

fn hold_worktree(worktree: &Path) -> Result<Dir, GatewayError> {
    wait_for_holder(|| {
        Dir::open_root_with(worktree, Access::Traverse).map_err(|error| {
            let defect = match error {
                DirError::NotFound => WorkerPathDefect::MissingWorktree,
                error => open_defect(&error, true),
            };
            failure(WorkerPathClass::Worktree, defect)
        })
    })
}

/// The access rule of gateway-authored files in this worktree.
///
/// The worktree's owner stands for its worker. The rule replaces what the directory would pass
/// on, so an entry that a worker placed there opens no result to another account.
pub(super) fn worker_rule(worktree: &Dir) -> Result<AccessPolicy, AccessError> {
    Ok(rule_for(
        Principal::current()?,
        Principal::owner_of(worktree.as_handle())?,
    ))
}

/// The gateway's account writes, and a worker of another account reads.
pub(super) fn rule_for(gateway: Principal, worker: Principal) -> AccessPolicy {
    if worker == gateway {
        AccessPolicy::owner_only(gateway)
    } else {
        AccessPolicy::owner_and_readers(gateway, worker)
    }
}

const fn failure(path_class: WorkerPathClass, defect: WorkerPathDefect) -> GatewayError {
    GatewayError::WorkerFile(WorkerFileFailure { path_class, defect })
}

fn open_defect(error: &DirError, write: bool) -> WorkerPathDefect {
    match error {
        DirError::LinkRefused(_) => WorkerPathDefect::Symlink,
        DirError::KindMismatch => WorkerPathDefect::NotARegularFile,
        DirError::Busy => WorkerPathDefect::Held,
        DirError::System(error) if write && is_denial(error) => {
            WorkerPathDefect::UnwritableDirectory
        }
        _ if write => WorkerPathDefect::WriteFailed,
        _ => WorkerPathDefect::Unreadable,
    }
}

fn is_denial(error: &SystemError) -> bool {
    error.code().is_some_and(|code| {
        matches!(
            io::Error::from_raw_os_error(code.cast_signed()).kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
        )
    })
}
