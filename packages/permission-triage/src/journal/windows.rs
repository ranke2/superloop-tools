//! Windows siblings of the journal's roots, files, locks and outbox.
//!
//! Every open stands on a directory whose complete access rule was checked on its handle and that
//! keeps its name while it is held. Files carry their finished rule from their first moment.
//! Creating or appending requests write-through; the host confirms no durability.
//!
//! Every file belongs to the one account that runs all loops. Neither a journal line nor an outbox
//! file therefore proves which worker wrote it.

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, verify_exact,
    verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity, owner_and_host};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};

use super::{
    Journal, JournalError, RootShape, exhausted_lock_error, journal_filename, lock_error,
    lock_filename,
};
use crate::request::Scope;
use crate::role::{
    RegistryEntry, RegistryError, io_error, local_path, open_plain_root, open_public_root,
    open_state_root, open_state_root_for_review, reason, require_own_path,
};

/// The path of a held root. The handle keeps the directory's name in place, so the path selects
/// the held directory; every open compares the two.
pub(super) fn anchored_root(_directory: &Dir, path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// A configured path in the plain form that registered paths have, or as written when it has none.
/// The open refuses the latter.
pub(super) fn configured_path(value: OsString) -> PathBuf {
    local_path(Path::new(&value)).unwrap_or_else(|| PathBuf::from(value))
}

fn root_error(error: RegistryError) -> JournalError {
    match error {
        RegistryError::DirectoryMetadata(error) => JournalError::RootMetadata(error),
        error => JournalError::RootRefused(error),
    }
}

fn file_error(error: &DirError) -> JournalError {
    match error {
        DirError::LinkRefused(_) => JournalError::FinalSymlink,
        DirError::KindMismatch => JournalError::NotRegularFile,
        error => JournalError::Open(io_error(error)),
    }
}

/// The rule of journals and lock files: the calling account alone.
///
/// A public journal has it too. Its readers run under the same account, so no other principal
/// needs an entry.
fn private_rule() -> Result<AccessPolicy, AccessError> {
    Ok(AccessPolicy::owner_only(Principal::current()?))
}

/// The rule of an event file in an outbox, in place of mode 0644. Its readers are other loops of
/// the same account, so the list of further readers is empty.
pub fn outbox_event_rule() -> Result<AccessPolicy, AccessError> {
    Ok(AccessPolicy::public_read(Principal::current()?, []))
}

/// The rule of a loop's outbox, in place of mode 1775: the account owns it, and the identity that
/// the loop's workers share deposits files without removing those of others.
pub(super) fn outbox_rule(loop_name: &str) -> Result<AccessPolicy, AccessError> {
    Ok(AccessPolicy::drop_box(
        Principal::current()?,
        Principal::for_role(loop_name, Role::Workers)?,
    ))
}

/// Open a root by its shape and require that it is the directory the journal holds.
fn hold_root(
    root: &Path,
    journal: &Journal,
    open_private: fn(&Path) -> Result<Dir, RegistryError>,
) -> Result<Dir, JournalError> {
    let opened = open_root(root, journal.shape, open_private)?;
    if let Some(held) = &journal.root_handle {
        let identity = |directory: &Dir| {
            dir::identity(directory.as_handle())
                .map_err(|error| JournalError::RootMetadata(io::Error::other(reason(&error))))
        };
        if identity(held)? != identity(&opened)? {
            return Err(JournalError::RootReplaced);
        }
    }
    Ok(opened)
}

fn open_root(
    root: &Path,
    shape: RootShape,
    open_private: fn(&Path) -> Result<Dir, RegistryError>,
) -> Result<Dir, JournalError> {
    if !root.is_absolute() {
        return Err(JournalError::StateRootNotAbsolute);
    }
    match shape {
        RootShape::Private => open_private(root),
        RootShape::Public => TokenIdentity::current()
            .map_err(RegistryError::from)
            .and_then(|identity| open_public_root(root, identity)),
    }
    .map_err(root_error)
}

/// Check the identity, owner and complete rule of a root that the journal holds. A journal that
/// selects its root by path has nothing to compare; its read checks the rule.
pub(super) fn verify_held_root(journal: &Journal) -> Result<(), JournalError> {
    if journal.root_handle.is_some() {
        hold_root(journal.state_root()?, journal, open_state_root_for_review)?;
    }
    Ok(())
}

impl Journal {
    /// A second handle on the held root, after its identity and complete rule are checked.
    pub(crate) fn root_descriptor(&self) -> Option<Dir> {
        self.root_handle.as_ref()?;
        hold_root(self.state_root().ok()?, self, open_state_root).ok()
    }
}

/// Create an owner-only root with its finished rule, or check the complete rule of an existing one.
///
/// The host's token supplies the owner, so nothing can be passed in place of the test uid that the
/// Unix sibling takes.
pub fn establish_root(root: &Path, _uid: Option<Infallible>) -> Result<(), JournalError> {
    let opened = open_root(root, RootShape::Private, open_state_root);
    match opened {
        Err(JournalError::RootMetadata(error)) if error.kind() == io::ErrorKind::NotFound => {
            create_root(root)?;
            open_root(root, RootShape::Private, open_state_root).map(drop)
        }
        opened => opened.map(drop),
    }
}

fn create_root(root: &Path) -> Result<(), JournalError> {
    let (Some(parent_path), Some(name)) = (root.parent(), root.file_name()) else {
        return Err(JournalError::RootNotDirectory);
    };
    let parent = Dir::open_root_with(parent_path, Access::Traverse)
        .map_err(|error| JournalError::RootCreate(io_error(&error)))?;
    create_root_below(&parent, parent_path, name)
}

/// Create the root below its held parent. An alias of the parent is refused before that, so that
/// the refusal leaves no directory behind.
fn create_root_below(parent: &Dir, parent_path: &Path, name: &OsStr) -> Result<(), JournalError> {
    require_own_path(parent, parent_path).map_err(root_error)?;
    match private_rule().and_then(|rule| create_dir_with(parent, name, &rule)) {
        // Another process created the root; the caller checks its rule.
        Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => Ok(()),
        Err(error) => Err(JournalError::RootCreate(io::Error::other(reason(&error)))),
    }
}

/// Establish a private root, or check a public one that its provisioner made.
pub(super) fn establish_journal_root(root: &Path, journal: &Journal) -> Result<(), JournalError> {
    if journal.shape == RootShape::Private && journal.root_handle.is_none() {
        return establish_root(root, None);
    }
    hold_root(root, journal, open_state_root).map(drop)
}

/// Read one journal beneath a root whose complete rule is checked on its handle.
///
/// Reading requires the rule that writing requires: this host has no counterpart of a root with
/// mode 0500.
pub(super) fn read_scoped_journal_bytes(
    state_root: &Path,
    scope: Scope,
    shape: RootShape,
) -> Result<Vec<u8>, JournalError> {
    read_scoped_named_bytes(state_root, shape, journal_filename(scope))
}

/// Read one named stream by the rules of [`read_scoped_journal_bytes`].
pub(super) fn read_scoped_named_bytes(
    state_root: &Path,
    shape: RootShape,
    filename: &str,
) -> Result<Vec<u8>, JournalError> {
    let root = open_root(state_root, shape, open_state_root_for_review)?;
    let mut file = match root.open_file(Path::new(filename), Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(Vec::new()),
        Err(error) => return Err(file_error(&error)),
    };
    verify_journal_file(&file, shape)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(JournalError::Read)?;
    Ok(bytes)
}

/// Open the journal for writing, or create it with its finished rule.
///
/// The handle does not append by itself. The caller holds the journal lock and writes only after
/// it has moved to the end, so records of writers that take the lock never overlap.
///
/// A new file that the host stored under another rule is refused and stays, and so every later use
/// is refused too. Another writer can already hold it, so it is not removed.
pub(super) fn open_journal_file(path: &Path, journal: &Journal) -> Result<File, JournalError> {
    let (Some(root), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(JournalError::NotRegularFile);
    };
    let root = hold_root(root, journal, open_state_root)?;
    match private_rule().and_then(|rule| create_new_with(&root, name, &rule)) {
        Ok(file) => {
            file.sync_all().map_err(JournalError::Sync)?;
            Ok(file)
        }
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            let file = root
                .open_file(Path::new(name), Access::Write)
                .map_err(|error| file_error(&error))?;
            verify_journal_file(&file, journal.shape)?;
            Ok(file)
        }
        Err(AccessError::Dir(error)) => Err(file_error(&error)),
        Err(error) => Err(JournalError::FileRule(error)),
    }
}

/// Require the exact private rule, or for a public journal the calling account as owner and no
/// other principal that can change it.
fn verify_journal_file(file: &File, shape: RootShape) -> Result<(), JournalError> {
    let verified = match shape {
        RootShape::Private => private_rule().and_then(|rule| verify_exact(file.as_handle(), &rule)),
        RootShape::Public => verify_public_file(file),
    };
    verified.map_err(JournalError::FileRule)
}

fn verify_public_file(file: &File) -> Result<(), AccessError> {
    // The trusted principals below may own the file too; the journal's writer is stricter.
    if Principal::owner_of(file.as_handle())? != Principal::current()? {
        return verify_exact(file.as_handle(), &private_rule()?);
    }
    verify_only_trusted_can_replace(file.as_handle(), &owner_and_host()?)
}

/// The held journal lock. The lock ends before the root is let go.
#[derive(Debug)]
pub(super) struct LockGuard {
    _lock: FileLock,
    _root: Dir,
}

fn lock_file_error(path: &Path, error: &DirError) -> JournalError {
    match error {
        DirError::LinkRefused(_) | DirError::KindMismatch => file_error(error),
        error => lock_error(path, io_error(error)),
    }
}

/// Take the lock file of the journal's scope by the rules of [`acquire_lock_at`].
pub(super) fn acquire_lock(root: &Path, journal: &Journal) -> Result<LockGuard, JournalError> {
    acquire_lock_at(root, journal, lock_filename(journal.scope))
}

/// Take the named lock file, waiting at most the journal's budget.
///
/// The file names no process and is neither taken over nor removed: the host releases the lock of
/// an ended process. An exhausted wait is `WouldBlock`, as on Linux.
///
/// A new lock file that the host stored under another rule stays and is refused by every later use,
/// because another writer can already wait for it.
pub(super) fn acquire_lock_at(
    root: &Path,
    journal: &Journal,
    filename: &str,
) -> Result<LockGuard, JournalError> {
    let path = root.join(filename);
    let name = OsStr::new(filename);
    let root = hold_root(root, journal, open_state_root)?;
    let rule = private_rule().map_err(JournalError::FileRule)?;
    match create_new_with(&root, name, &rule) {
        Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => {}
        Err(AccessError::Dir(error)) => return Err(lock_file_error(&path, &error)),
        Err(error) => return Err(JournalError::FileRule(error)),
    }
    // A file that vanished meanwhile is not made again: it would take another rule.
    let lock = FileLock::acquire_existing(&root, name, LockMode::Exclusive, journal.lock_wait)
        .map_err(|error| match error {
            LockError::Timeout(_) => exhausted_lock_error(&path, journal, "lock-file wait elapsed"),
            LockError::Dir(error) => lock_file_error(&path, &error),
            error => lock_error(&path, io::Error::other(reason(&error))),
        })?;
    verify_exact(lock.as_handle(), &rule).map_err(JournalError::FileRule)?;
    Ok(LockGuard {
        _lock: lock,
        _root: root,
    })
}

/// The journal lock as the request operations take it.
pub(super) mod request_lock {
    use request_core::{Directory, Error};

    use super::super::Journal;
    use super::{LockGuard, acquire_lock};
    use crate::requests::failure;

    /// Take the lock that journal writers take, so that both exclude each other.
    ///
    /// The directory comes from the same journal, whose held root the lock file is opened under.
    pub(in crate::journal) fn acquire(
        _directory: &Directory,
        journal: &Journal,
    ) -> Result<LockGuard, Error> {
        acquire_lock(journal.state_root().map_err(failure)?, journal).map_err(failure)
    }
}

/// The outbox of a registered loop and the name from which its rule follows.
#[derive(Debug)]
pub(super) struct OutboxDestination {
    pub(super) path: PathBuf,
    loop_name: String,
}

/// The outbox beside the registry, with the rule of the registered loop's workers.
#[allow(clippy::unnecessary_wraps)] // A registration without a uid has no outbox on Unix.
pub(super) fn outbox_destination(
    entry: &RegistryEntry,
    registry: &Path,
) -> Option<OutboxDestination> {
    Some(OutboxDestination {
        path: registry.parent()?.join("outboxes").join(entry.name()),
        loop_name: entry.name().to_owned(),
    })
}

/// Open the outbox as a depositor and require its complete drop-box rule.
///
/// The rule lets depositors traverse and create, but not list, so the open requests no listing.
pub(super) fn open_outbox(destination: &OutboxDestination) -> Result<Dir, JournalError> {
    let directory = open_plain_root(&destination.path, Access::Traverse).map_err(|error| {
        JournalError::OutboxUnavailable {
            detail: format!("{}: {error}", destination.path.display()),
        }
    })?;
    outbox_rule(&destination.loop_name)
        .and_then(|rule| verify_exact(directory.as_handle(), &rule))
        .map_err(JournalError::OutboxRule)?;
    Ok(directory)
}

/// Create one event file with its finished rule. A taken name keeps its content, and an incomplete
/// file is removed.
pub(super) fn write_outbox_file(
    directory: &Dir,
    outbox_path: &Path,
    id: &str,
    line: &[u8],
    write_line: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
) -> Result<(), JournalError> {
    let name = OsStr::new(id);
    let mut file = outbox_event_rule()
        .and_then(|rule| create_new_with(directory, name, &rule))
        .map_err(|error| event_creation_error(directory, outbox_path, id, error))?;
    let result = write_line(&mut file, line)
        .map_err(JournalError::OutboxWrite)
        .and_then(|()| file.sync_all().map_err(JournalError::OutboxSync));
    if result.is_err() {
        drop(file);
        let _cleanup = directory.remove(name, Kind::File);
    }
    result
}

/// Name a failed creation of an event file.
///
/// A file that the host stored under another rule still holds the name. It is removed, because an
/// empty event would make every later attempt a collision.
fn event_creation_error(
    directory: &Dir,
    outbox_path: &Path,
    id: &str,
    error: AccessError,
) -> JournalError {
    match error {
        AccessError::Dir(DirError::AlreadyExists) => JournalError::OutboxCollision {
            event_id: id.to_owned(),
        },
        AccessError::Dir(error) => JournalError::OutboxUnavailable {
            detail: format!("{}: {}", outbox_path.display(), reason(&error)),
        },
        error => {
            if matches!(error, AccessError::Mismatch { .. }) {
                let _cleanup = directory.remove(OsStr::new(id), Kind::File);
            }
            JournalError::OutboxRule(error)
        }
    }
}

/// Open the run root that the caller's marker selects.
pub(super) fn open_run_root(
    entry: &RegistryEntry,
    identity: TokenIdentity,
) -> Option<(PathBuf, Dir)> {
    let root = entry.worker_run_root(identity.clone())?;
    let directory = open_public_root(&root, identity).ok()?;
    Some((root, directory))
}

/// The identities by which a worker selects its run root. A worker in a container is refused.
pub(super) fn worker_identity(
    identity: impl FnOnce() -> Result<TokenIdentity, RegistryError>,
) -> Result<TokenIdentity, String> {
    unconfined(identity().map_err(|error| error.to_string())?)
}

/// Refuse a worker in a container by name.
///
/// Its token reaches only objects whose rule names the container. Every held directory is opened
/// from the drive root, and the rules of the directories above the run root name no container.
fn unconfined(identity: TokenIdentity) -> Result<TokenIdentity, String> {
    if identity.container.is_some() {
        return Err("host-unsupported: permission-triage-hook requires opening a run root whose parent directories admit no confined worker".to_owned());
    }
    Ok(identity)
}

#[cfg(test)]
mod tests;
