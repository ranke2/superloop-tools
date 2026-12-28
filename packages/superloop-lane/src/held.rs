//! Held directories, private leaves and lock files of the door and its requests.
//!
//! The types stand for each host's own objects under one name, so that a caller
//! writes one body. Names are single components by the rule that every host shares.
//! Failures are [`io::Error`] values; the caller adds its own refusal kind.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
#[cfg(windows)]
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::Path;

#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg, OFlag, OpenHow, ResolveFlag, openat2};
#[cfg(unix)]
use nix::sys::stat::{FileStat, Mode, SFlag, fstat};
#[cfg(windows)]
use superloop_cli_common::platform::Durability;
#[cfg(windows)]
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_new_with, verify_exact,
};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError, FileIdentity};
#[cfg(windows)]
use superloop_cli_common::platform::identity::Principal;
#[cfg(windows)]
use superloop_cli_common::platform::lock;
#[cfg(windows)]
use superloop_cli_common::platform::publish::{Existing, PublishError, publish, repeat_while_busy};
use superloop_cli_common::platform::validate_component;

/// A directory held by descriptor.
#[cfg(unix)]
pub type HeldDir = std::os::fd::OwnedFd;
/// A directory held by handle. It keeps its name while the value lives.
#[cfg(windows)]
pub type HeldDir = Dir;

/// An owner as a structure stores it: the user number.
#[cfg(unix)]
pub type OwnerId = u32;
/// An owner as a structure stores it: the host's identity, never written to a file.
#[cfg(windows)]
pub type OwnerId = Principal;

/// An owner as a function takes it.
#[cfg(unix)]
pub type OwnerRef<'a> = u32;
/// An owner as a function takes it.
#[cfg(windows)]
pub type OwnerRef<'a> = &'a Principal;

/// What tells two lock files apart: device and inode.
#[cfg(unix)]
pub type LockKey = (u64, u64);
/// What tells two lock files apart: volume and file number.
#[cfg(windows)]
pub type LockKey = FileIdentity;

/// The identity whose files the calling process owns.
///
/// # Errors
///
/// Never fails on Unix.
#[cfg(unix)]
pub fn current_owner() -> io::Result<OwnerId> {
    Ok(nix::unistd::Uid::effective().as_raw())
}

/// The identity whose files the calling process owns, from its token.
///
/// # Errors
///
/// Reports an unreadable token.
#[cfg(windows)]
pub fn current_owner() -> io::Result<OwnerId> {
    Principal::current().map_err(host_error)
}

/// Pass a stored owner to a function.
#[cfg(unix)]
#[must_use]
pub const fn owner_ref(owner: &OwnerId) -> OwnerRef<'_> {
    *owner
}

/// Pass a stored owner to a function.
#[cfg(windows)]
#[must_use]
pub const fn owner_ref(owner: &OwnerId) -> OwnerRef<'_> {
    owner
}

#[cfg(windows)]
pub(crate) fn host_error(error: impl std::error::Error) -> io::Error {
    io::Error::other(crate::host_refusal::detail(&error))
}

/// How long the publication of a record waits for the end of a hold. The host's own
/// process held a file that was published shortly before for almost twenty-two minutes in
/// the longest case met on Windows 11 build 26300, and no upper limit is known.
#[cfg(windows)]
pub(crate) const HOLD_LIMIT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// How long a step waits while a started driver, or the client in it, waits for that step.
///
/// The clocks of the driver run meanwhile and its helper waits only so long for its record,
/// so a hold that lasts longer refuses the step by name. Most holds that were met do.
#[cfg(windows)]
pub(crate) const DRIVEN_HOLD_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(windows)]
thread_local! {
    static HOLD_END: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

/// Do some work of this thread whose waits for held files and for the locks of a run share
/// one limit, for a caller on which another process waits. An inner limit never extends an
/// outer one. A publication after the end is still tried once.
#[cfg(windows)]
pub(crate) fn within_hold_limit<T>(limit: std::time::Duration, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            HOLD_END.set(self.0);
        }
    }
    let end = std::time::Instant::now() + limit;
    let outer = HOLD_END.get();
    let _restore = Restore(outer);
    HOLD_END.set(Some(outer.map_or(end, |outer| outer.min(end))));
    work()
}

/// What is left of the limit of [`within_hold_limit`], if one is set.
#[cfg(windows)]
pub(crate) fn hold_time_left() -> Option<std::time::Duration> {
    HOLD_END
        .get()
        .map(|end| end.saturating_duration_since(std::time::Instant::now()))
}

/// Give a staged file its final name with requested write-through, and wait while the host
/// or another program holds the file of that name: for the rest of the limit that
/// [`within_hold_limit`] set, otherwise for [`HOLD_LIMIT`].
///
/// This serves the records of a run, a build and an installation, which are replaced again
/// and again: a command that cannot replace its record ends without a true one. Programs
/// are not published here, because one that is in use is reported at once. The caller keeps
/// its lock for the whole wait, so the order of the writers stays. A file that a program
/// holds for good uses up the wait and then ends in `Busy`; the final file is complete all
/// the time.
///
/// # Errors
///
/// Returns the errors of [`publish`], `Busy` only after the wait.
#[cfg(windows)]
pub(crate) fn publish_waiting(
    directory: &Dir,
    staged: &OsStr,
    target: &OsStr,
    existing: Existing,
) -> Result<Durability, PublishError> {
    let wait = hold_time_left().unwrap_or(HOLD_LIMIT);
    publish_within(wait, directory, staged, target, existing, || Ok(()))
}

/// [`publish_waiting`] with a wait of the caller; without one the first `Busy` is final.
/// `admit` is asked before every attempt. Its `Busy` counts as a held file, and any other
/// error ends the wait.
#[cfg(windows)]
pub(crate) fn publish_within(
    wait: std::time::Duration,
    directory: &Dir,
    staged: &OsStr,
    target: &OsStr,
    existing: Existing,
    admit: impl Fn() -> Result<(), PublishError>,
) -> Result<Durability, PublishError> {
    let published = repeat_while_busy(wait, || {
        let step = admit().and_then(|()| publish(directory, staged, target, existing, true));
        #[cfg(test)]
        holds::count(&step, false);
        step
    });
    #[cfg(test)]
    holds::count(&published, true);
    published
}

/// A hold on a file that ends at a counted refusal of this thread, so that a test shows a
/// wait without a clock. A reader that shares no deletion stands for the host's own hold,
/// which no call brings about.
#[cfg(all(test, windows))]
pub(crate) mod holds {
    use std::cell::RefCell;
    use std::fs::File;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::Path;

    use super::PublishError;

    const SHARE_READ_AND_WRITE: u32 = 3;

    /// The refusal that ends the hold.
    #[derive(Clone, Copy)]
    pub enum Until {
        /// So many refused attempts, also within one wait.
        Refused(u32),
        /// So many publications that gave up.
        GivenUp(u32),
    }

    thread_local! {
        static HELD: RefCell<Option<(Until, File)>> = const { RefCell::new(None) };
    }

    pub fn open(path: &Path) -> File {
        File::options()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(path)
            .expect("holder")
    }

    pub fn hold(path: &Path, until: Until) {
        keep(open(path), until);
    }

    pub fn keep(holder: File, until: Until) {
        HELD.set(Some((until, holder)));
    }

    pub fn holding() -> bool {
        HELD.with_borrow(Option::is_some)
    }

    pub(super) fn count<T>(outcome: &Result<T, PublishError>, last: bool) {
        if !matches!(outcome, Err(PublishError::Busy { .. })) {
            return;
        }
        HELD.with_borrow_mut(|held| {
            let left = match held {
                Some((Until::Refused(left), _)) if !last => left,
                Some((Until::GivenUp(left), _)) if last => left,
                _ => return,
            };
            *left -= 1;
            if *left == 0 {
                *held = None;
            }
        });
    }
}

/// Keep apart what callers tell apart; everything else is one kind.
#[cfg(windows)]
pub(crate) fn dir_error(error: DirError) -> io::Error {
    match error {
        DirError::NotFound => io::Error::new(io::ErrorKind::NotFound, error),
        DirError::AlreadyExists => io::Error::new(io::ErrorKind::AlreadyExists, error),
        DirError::Busy => io::Error::new(io::ErrorKind::ResourceBusy, error),
        error => host_error(error),
    }
}

#[cfg(windows)]
fn access_error(error: AccessError) -> io::Error {
    match error {
        AccessError::Dir(error) => dir_error(error),
        error => host_error(error),
    }
}

/// Accept a name that is exactly one component on every host.
fn component(name: &str) -> io::Result<&Path> {
    validate_component(OsStr::new(name))
        .map(Path::new)
        .map_err(|refusal| io::Error::new(io::ErrorKind::InvalidInput, refusal))
}

/// Open one component through its held parent without following a link.
#[cfg(unix)]
fn open_component(parent: &HeldDir, name: &str, flags: OFlag) -> io::Result<std::os::fd::OwnedFd> {
    let mut how = OpenHow::new()
        .flags(flags | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    // The kernel refuses a mode without a creation.
    if flags.contains(OFlag::O_CREAT) {
        how = how.mode(Mode::S_IRUSR | Mode::S_IWUSR);
    }
    Ok(openat2(parent, component(name)?, how)?)
}

/// Require the owner, the type and the exact mode of an opened object.
#[cfg(unix)]
fn verify_private(
    object: &std::os::fd::OwnedFd,
    owner: OwnerRef<'_>,
    kind: SFlag,
    mode: u32,
) -> io::Result<FileStat> {
    let stat = fstat(object)?;
    if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != kind
        || stat.st_uid != owner
        || stat.st_mode & 0o7777 != mode
    {
        return Err(io::Error::other("owner, type or mode differs"));
    }
    Ok(stat)
}

/// Require a complete rule that lists the owner alone.
///
/// The owner's entry on a directory may also pass to later children.
#[cfg(windows)]
pub(crate) fn verify_private(object: BorrowedHandle<'_>, owner: OwnerRef<'_>) -> io::Result<()> {
    let rule = AccessPolicy::owner_only(owner.clone());
    verify_exact(object, &rule)
        .or_else(|error| verify_exact(object, &rule.for_subtree()).map_err(|_| error))
        .map_err(access_error)
}

/// Open an owner-private child directory: owned by `owner`, mode 0700.
///
/// # Errors
///
/// Refuses a link, another type, owner or mode. An absent child is `NotFound`.
#[cfg(unix)]
pub fn open_child(parent: &HeldDir, name: &str, owner: OwnerRef<'_>) -> io::Result<HeldDir> {
    let child = open_component(parent, name, OFlag::O_RDONLY | OFlag::O_DIRECTORY)?;
    verify_private(&child, owner, SFlag::S_IFDIR, 0o700)?;
    Ok(child)
}

/// Open an owner-private child directory: owned by `owner`, whose entry is the only one.
///
/// # Errors
///
/// Refuses a link, a junction, another type, owner or rule. An absent child is
/// `NotFound`.
#[cfg(windows)]
pub fn open_child(parent: &HeldDir, name: &str, owner: OwnerRef<'_>) -> io::Result<HeldDir> {
    let child = parent
        .open_dir(component(name)?, Access::Write)
        .map_err(dir_error)?;
    verify_private(child.as_handle(), owner)?;
    Ok(child)
}

/// Read an owner-private file of at most `limit` bytes. An absent file is `None`.
///
/// # Errors
///
/// Refuses a link, another type, owner or mode than 0600, and excess bytes.
#[cfg(unix)]
pub fn read_leaf(
    parent: &HeldDir,
    name: &str,
    owner: OwnerRef<'_>,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    let file = match open_component(parent, name, OFlag::O_RDONLY) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        opened => opened?,
    };
    verify_private(&file, owner, SFlag::S_IFREG, 0o600)?;
    read_bounded(File::from(file), limit).map(Some)
}

/// Read an owner-private file of at most `limit` bytes. An absent file is `None`.
///
/// # Errors
///
/// Refuses a link, another type, owner or rule than the owner's alone, and excess bytes.
#[cfg(windows)]
pub fn read_leaf(
    parent: &HeldDir,
    name: &str,
    owner: OwnerRef<'_>,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    let file = match parent.open_file(component(name)?, Access::Read) {
        Err(DirError::NotFound) => return Ok(None),
        opened => opened.map_err(dir_error)?,
    };
    verify_private(file.as_handle(), owner)?;
    read_bounded(file, limit).map(Some)
}

/// Read at most `limit` bytes, also from a file that grows meanwhile.
fn read_bounded(file: impl io::Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(format!("exceeds {limit} bytes")));
    }
    Ok(bytes)
}

/// Whether any object, a link included, has this name.
///
/// # Errors
///
/// Reports a directory that cannot be searched; that is never an absence.
#[cfg(unix)]
pub fn exists_no_follow(parent: &HeldDir, name: &str) -> io::Result<bool> {
    match nix::sys::stat::fstatat(
        parent,
        component(name)?,
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => Ok(true),
        Err(nix::errno::Errno::ENOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Whether any object, a link included, has this name.
///
/// The open asks for attributes only, so a holder that locks the content does not
/// matter. A directory and a link refuse the open by their type, which proves them.
///
/// # Errors
///
/// Reports a name that cannot be examined, also while its deletion is pending; that
/// is never an absence.
#[cfg(windows)]
pub fn exists_no_follow(parent: &HeldDir, name: &str) -> io::Result<bool> {
    match parent.open_file(component(name)?, Access::Traverse) {
        Ok(_) | Err(DirError::KindMismatch | DirError::LinkRefused(_)) => Ok(true),
        Err(DirError::NotFound) => Ok(false),
        Err(error) => Err(dir_error(error)),
    }
}

/// Many readers or one writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockMode {
    Shared,
    Exclusive,
}

/// Why a lock is not held.
#[derive(Debug)]
pub enum LockError {
    /// Another holder excludes this one. A later attempt can succeed.
    Busy,
    /// The lock file is unusable. Waiting does not help.
    Failed(io::Error),
}

impl fmt::Display for LockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => formatter.write_str("another holder excludes this lock"),
            Self::Failed(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for LockError {}

/// An open that another program excludes for a moment counts as a holder.
impl From<io::Error> for LockError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::ResourceBusy {
            Self::Busy
        } else {
            Self::Failed(error)
        }
    }
}

/// An owner-private lock file, named and identified but not locked.
///
/// The file serves only as a lock. Each attempt opens it anew, so two attempts
/// exclude each other within one process too. The found file stays open while the
/// value lives, so no later file takes over its identity, also after a deletion.
#[derive(Debug)]
pub struct LockFile<'a> {
    directory: &'a HeldDir,
    name: &'a str,
    owner: OwnerRef<'a>,
    key: LockKey,
    found: File,
}

/// A held lock. Dropping the value releases it.
#[derive(Debug)]
pub struct HeldLock {
    #[cfg(unix)]
    _held: Flock<File>,
    #[cfg(windows)]
    _held: lock::FileLock,
}

impl<'a> LockFile<'a> {
    /// Find an existing lock file.
    ///
    /// # Errors
    ///
    /// Refuses a link, a second name, and another type, owner or rule. An absent
    /// file is `NotFound`.
    pub fn open(directory: &'a HeldDir, name: &'a str, owner: OwnerRef<'a>) -> io::Result<Self> {
        Self::identify(directory, name, owner, false)
    }

    /// Find a lock file or create it for the owner alone.
    ///
    /// # Errors
    ///
    /// The refusals of [`LockFile::open`], and a failed creation.
    pub fn open_or_create(
        directory: &'a HeldDir,
        name: &'a str,
        owner: OwnerRef<'a>,
    ) -> io::Result<Self> {
        Self::identify(directory, name, owner, true)
    }

    fn identify(
        directory: &'a HeldDir,
        name: &'a str,
        owner: OwnerRef<'a>,
        create: bool,
    ) -> io::Result<Self> {
        let (found, key) = open_lock(directory, name, owner, create)?;
        Ok(Self {
            directory,
            name,
            owner,
            key,
            found,
        })
    }

    /// The file's identity, for queues that order the waiters of one lock. It names
    /// this file only while the value lives.
    #[must_use]
    pub const fn key(&self) -> LockKey {
        self.key
    }

    /// Whether the file holds no byte. The answer comes from its attributes, so a
    /// holder that locks the content does not matter.
    ///
    /// # Errors
    ///
    /// Reports attributes that cannot be read.
    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.found.metadata()?.len() == 0)
    }

    /// Take the lock in one attempt, without waiting.
    ///
    /// # Errors
    ///
    /// `Busy` for an incompatible holder; `Failed` when the file was replaced since it
    /// was found or no longer passes its checks.
    pub fn try_lock(&self, mode: LockMode) -> Result<HeldLock, LockError> {
        let (file, key) = open_lock(self.directory, self.name, self.owner, false)?;
        if key != self.key {
            return Err(replaced());
        }
        self.lock_opened(file, mode)
    }

    /// Lock the opened description, which no other attempt shares.
    #[cfg(unix)]
    #[allow(clippy::unused_self)] // the Windows sibling opens the name once more
    fn lock_opened(&self, file: File, mode: LockMode) -> Result<HeldLock, LockError> {
        let operation = match mode {
            LockMode::Shared => FlockArg::LockSharedNonblock,
            LockMode::Exclusive => FlockArg::LockExclusiveNonblock,
        };
        match Flock::lock(file, operation) {
            Ok(held) => Ok(HeldLock { _held: held }),
            Err((_, nix::errno::Errno::EWOULDBLOCK)) => Err(LockError::Busy),
            Err((_, error)) => Err(LockError::Failed(error.into())),
        }
    }

    /// Lock through the layer, whose open keeps the file from being removed, and show
    /// that it locked the checked file.
    #[cfg(windows)]
    fn lock_opened(&self, checked: File, mode: LockMode) -> Result<HeldLock, LockError> {
        let mode = match mode {
            LockMode::Shared => lock::LockMode::Shared,
            LockMode::Exclusive => lock::LockMode::Exclusive,
        };
        let held = lock::FileLock::try_acquire(self.directory, OsStr::new(self.name), mode)
            .map_err(|error| match error {
                lock::LockError::Busy | lock::LockError::Dir(DirError::Busy) => LockError::Busy,
                error => LockError::Failed(host_error(error)),
            })?;
        drop(checked);
        if dir::identity(held.as_handle()).map_err(host_error)? != self.key {
            return Err(replaced());
        }
        Ok(HeldLock { _held: held })
    }
}

fn replaced() -> LockError {
    LockError::Failed(io::Error::other("lock file identity changed"))
}

/// Take the lock that a door service holds while it runs, without waiting. The service
/// locks its own folder.
///
/// # Errors
///
/// `EWOULDBLOCK` while a service runs.
#[cfg(unix)]
pub fn hold_idle_door(door: HeldDir) -> Result<Flock<File>, nix::errno::Errno> {
    Flock::lock(File::from(door), FlockArg::LockExclusiveNonblock).map_err(|(_, error)| error)
}

/// The file in the door's folder that a door service locks while it runs.
#[cfg(windows)]
pub const DOOR_SERVICE_LOCK: &str = "door-service.lock";

/// Take the lock that a door service holds while it runs, without waiting. A folder
/// carries no lock on this host, so the lock is the file [`DOOR_SERVICE_LOCK`] in it.
///
/// The folder stays held with the lock, so its name keeps leading to the locked file.
///
/// # Errors
///
/// `Busy` while a service runs; `Failed` for a lock file that others can use.
#[cfg(windows)]
pub fn hold_idle_door(door: HeldDir) -> Result<(HeldLock, HeldDir), LockError> {
    let owner = current_owner()?;
    let held = LockFile::open_or_create(&door, DOOR_SERVICE_LOCK, &owner)?
        .try_lock(LockMode::Exclusive)?;
    Ok((held, door))
}

/// Open a lock file and check its owner, type, mode 0600 and single name.
#[cfg(unix)]
fn open_lock(
    directory: &HeldDir,
    name: &str,
    owner: OwnerRef<'_>,
    create: bool,
) -> io::Result<(File, LockKey)> {
    let creation = if create {
        OFlag::O_CREAT
    } else {
        OFlag::empty()
    };
    let file = open_component(directory, name, OFlag::O_RDWR | creation)?;
    let stat = verify_private(&file, owner, SFlag::S_IFREG, 0o600)?;
    if stat.st_nlink != 1 {
        return Err(io::Error::other("lock file has another name"));
    }
    Ok((File::from(file), (stat.st_dev, stat.st_ino)))
}

/// Open a lock file and check its rule and single name. A created file carries the
/// owner's rule from its first moment, which the layer's own creation does not promise.
#[cfg(windows)]
fn open_lock(
    directory: &HeldDir,
    name: &str,
    owner: OwnerRef<'_>,
    create: bool,
) -> io::Result<(File, LockKey)> {
    let path = component(name)?;
    let open = || directory.open_file(path, Access::Read).map_err(dir_error);
    let file = match open() {
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
            let rule = AccessPolicy::owner_only(owner.clone());
            match create_new_with(directory, OsStr::new(name), &rule) {
                Err(AccessError::Dir(DirError::AlreadyExists)) => open()?,
                created => created.map_err(access_error)?,
            }
        }
        opened => opened?,
    };
    verify_private(file.as_handle(), owner)?;
    if dir::link_count(file.as_handle()).map_err(host_error)? != 1 {
        return Err(io::Error::other("lock file has another name"));
    }
    let key = dir::identity(file.as_handle()).map_err(host_error)?;
    Ok((file, key))
}

#[cfg(test)]
mod tests {
    use super::{
        HeldDir, LockError, LockFile, LockMode, current_owner, exists_no_follow, open_child,
        owner_ref, read_leaf,
    };
    use std::io;
    use std::path::{Path, PathBuf};

    #[cfg(windows)]
    use crate::pinned::fixtures;

    #[cfg(unix)]
    fn hold(folder: &Path) -> HeldDir {
        std::fs::File::open(folder).expect("held folder").into()
    }

    #[cfg(windows)]
    fn hold(folder: &Path) -> HeldDir {
        HeldDir::open_root(folder).expect("held folder")
    }

    #[cfg(unix)]
    fn make_folder(folder: &Path) {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(folder)
            .expect("private folder");
    }

    #[cfg(windows)]
    fn split(path: &Path) -> (&Path, &str) {
        path.parent()
            .zip(path.file_name().and_then(std::ffi::OsStr::to_str))
            .expect("fixture path")
    }

    #[cfg(windows)]
    fn make_folder(folder: &Path) {
        let (parent, name) = split(folder);
        fixtures::folder(parent, name, &fixtures::private());
    }

    #[cfg(unix)]
    fn make_file(path: &Path, bytes: &[u8]) {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| file.write_all(bytes))
            .expect("private file");
    }

    #[cfg(windows)]
    fn make_file(path: &Path, bytes: &[u8]) {
        let (parent, name) = split(path);
        fixtures::file(parent, name, &fixtures::private(), bytes);
    }

    /// A private folder, its path and its held value. The held value drops first,
    /// because a held folder cannot be removed on Windows.
    fn fixture() -> (tempfile::TempDir, PathBuf, HeldDir) {
        let root = tempfile::tempdir().expect("fixture");
        let place = root.path().join("held");
        make_folder(&place);
        let held = hold(&place);
        (root, place, held)
    }

    /// ´test:unit:held-private-objects-are-read-and-absence-is-no-failure´
    #[test]
    fn held_private_objects_are_read_and_absence_is_no_failure() {
        let (_root, place, held) = fixture();
        let owner = current_owner().expect("owner");
        let owner = owner_ref(&owner);
        make_folder(&place.join("queue"));
        make_file(&place.join("queue/record.json"), b"record");
        let queue = open_child(&held, "queue", owner).expect("private child");
        let read = |name, limit| read_leaf(&queue, name, owner, limit);
        assert_eq!(
            read("record.json", 6).expect("exact bound").as_deref(),
            Some(b"record".as_slice())
        );
        read("record.json", 5).expect_err("one byte beyond the bound");
        assert_eq!(read("absent.json", 6).expect("absent file"), None);
        assert_eq!(
            open_child(&held, "absent", owner)
                .expect_err("absent child")
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(exists_no_follow(&held, "queue").expect("directory"));
        assert!(exists_no_follow(&queue, "record.json").expect("file"));
        assert!(!exists_no_follow(&queue, "absent.json").expect("absent"));
        for name in ["queue/record.json", "..", ""] {
            assert_eq!(
                exists_no_follow(&held, name)
                    .expect_err("no component")
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    /// ´test:unit:held-lock-reports-a-second-holder-as-busy´
    #[test]
    fn held_lock_reports_a_second_holder_as_busy() {
        let (_root, _place, held) = fixture();
        let owner = current_owner().expect("owner");
        let owner = owner_ref(&owner);
        assert_eq!(
            LockFile::open(&held, "service.lock", owner)
                .expect_err("absent lock file")
                .kind(),
            io::ErrorKind::NotFound
        );
        let file = LockFile::open_or_create(&held, "service.lock", owner).expect("new lock file");
        let again = LockFile::open(&held, "service.lock", owner).expect("existing lock file");
        assert_eq!(file.key(), again.key());

        let writer = file.try_lock(LockMode::Exclusive).expect("first holder");
        assert!(again.is_empty().expect("size of a locked file"));
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            assert!(matches!(again.try_lock(mode), Err(LockError::Busy)));
        }
        drop(writer);
        let reader = file.try_lock(LockMode::Shared).expect("first reader");
        let second = again.try_lock(LockMode::Shared).expect("second reader");
        assert!(matches!(
            again.try_lock(LockMode::Exclusive),
            Err(LockError::Busy)
        ));
        drop((reader, second));
        again.try_lock(LockMode::Exclusive).expect("free again");
    }

    /// ´test:unit:held-lock-refuses-a-replaced-file-as-a-failure´
    #[test]
    fn held_lock_refuses_a_replaced_file_as_a_failure() {
        let (_root, place, held) = fixture();
        let owner = current_owner().expect("owner");
        let owner = owner_ref(&owner);
        let file = LockFile::open_or_create(&held, "service.lock", owner).expect("lock file");
        std::fs::rename(place.join("service.lock"), place.join("retired")).expect("retired file");
        assert!(matches!(
            file.try_lock(LockMode::Exclusive),
            Err(LockError::Failed(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        make_file(&place.join("service.lock"), b"");
        assert!(matches!(
            file.try_lock(LockMode::Exclusive),
            Err(LockError::Failed(_))
        ));
        std::fs::hard_link(place.join("service.lock"), place.join("second")).expect("second name");
        LockFile::open(&held, "service.lock", owner).expect_err("lock file with two names");
    }

    /// A file system can give a new file the number of a deleted one that nobody holds.
    ///
    /// ´test:unit:held-lock-refuses-a-recreated-file-as-a-failure´
    #[test]
    fn held_lock_refuses_a_recreated_file_as_a_failure() {
        let (_root, place, held) = fixture();
        let owner = current_owner().expect("owner");
        let owner = owner_ref(&owner);
        let file = LockFile::open_or_create(&held, "service.lock", owner).expect("lock file");
        std::fs::remove_file(place.join("service.lock")).expect("deleted file");
        let again = LockFile::open_or_create(&held, "service.lock", owner).expect("new lock file");
        assert_ne!(file.key(), again.key());
        assert!(matches!(
            file.try_lock(LockMode::Exclusive),
            Err(LockError::Failed(error)) if error.kind() == io::ErrorKind::Other
        ));
        again.try_lock(LockMode::Exclusive).expect("new lock");
    }

    /// A running service keeps a second holder out, and its end lets the next one in.
    ///
    /// ´test:unit:held-door-lock-excludes-a-running-service´
    #[test]
    fn held_door_lock_excludes_a_running_service() {
        let (_root, place, held) = fixture();
        let service = super::hold_idle_door(held).expect("running service");
        super::hold_idle_door(hold(&place)).expect_err("door in use");
        drop(service);
        super::hold_idle_door(hold(&place)).expect("stopped service");
    }

    /// ´test:unit:held-objects-refuse-links-and-wider-modes´
    #[cfg(unix)]
    #[test]
    fn held_objects_refuse_links_and_wider_modes() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let (_root, place, held) = fixture();
        let owner = current_owner().expect("owner");
        make_folder(&place.join("queue"));
        make_file(&place.join("record"), b"record");
        symlink("queue", place.join("queue-link")).expect("directory link");
        symlink("record", place.join("record-link")).expect("file link");
        open_child(&held, "queue-link", owner).expect_err("directory link");
        read_leaf(&held, "record-link", owner, 6).expect_err("file link");
        LockFile::open(&held, "record-link", owner).expect_err("lock link");
        assert!(exists_no_follow(&held, "record-link").expect("link exists"));
        for (name, mode) in [("queue", 0o750), ("record", 0o640)] {
            std::fs::set_permissions(place.join(name), std::fs::Permissions::from_mode(mode))
                .expect("wider mode");
        }
        open_child(&held, "queue", owner).expect_err("wider directory");
        read_leaf(&held, "record", owner, 6).expect_err("wider file");
        LockFile::open(&held, "record", owner).expect_err("wider lock file");
    }

    #[cfg(windows)]
    mod windows {
        use super::super::{
            DOOR_SERVICE_LOCK, Existing, LockError, LockFile, PublishError, current_owner,
            exists_no_follow, hold_idle_door, hold_time_left, holds, open_child, publish_waiting,
            read_leaf, within_hold_limit,
        };
        use super::{fixture, make_file, make_folder};
        use crate::pinned::fixtures::{file, folder, junction, private, shared};
        use superloop_cli_common::platform::identity::Principal;

        /// ´test:unit:windows-held-objects-refuse-junctions´
        #[test]
        fn windows_held_objects_refuse_junctions() {
            let (_root, place, held) = fixture();
            let owner = current_owner().expect("owner");
            make_folder(&place.join("queue"));
            junction(&place.join("linked"), &place.join("queue"));
            open_child(&held, "queue", &owner).expect("the target itself");
            open_child(&held, "linked", &owner).expect_err("junction as directory");
            read_leaf(&held, "linked", &owner, 6).expect_err("junction as file");
            LockFile::open_or_create(&held, "linked", &owner).expect_err("junction as lock");
            assert!(exists_no_follow(&held, "linked").expect("junction exists"));
        }

        /// Another identity could keep a lock file that it may open, so such a file never
        /// shows that the service stopped.
        ///
        /// ´test:unit:windows-door-lock-refuses-a-foreign-lock-file´
        #[test]
        fn windows_door_lock_refuses_a_foreign_lock_file() {
            let (_root, place, held) = fixture();
            file(&place, DOOR_SERVICE_LOCK, &shared(), b"");
            assert!(matches!(hold_idle_door(held), Err(LockError::Failed(_))));
        }

        /// Each object differs from its accepted twin by one reading entry.
        ///
        /// ´test:unit:windows-held-objects-refuse-a-foreign-rule´
        #[test]
        fn windows_held_objects_refuse_a_foreign_rule() {
            let (_root, place, held) = fixture();
            let owner = current_owner().expect("owner");
            make_folder(&place.join("queue"));
            folder(&place, "shared-queue", &shared());
            make_file(&place.join("record"), b"record");
            file(&place, "shared-record", &shared(), b"record");
            open_child(&held, "queue", &owner).expect("private folder");
            open_child(&held, "shared-queue", &owner).expect_err("readable folder");
            read_leaf(&held, "record", &owner, 6).expect("private file");
            read_leaf(&held, "shared-record", &owner, 6).expect_err("readable file");
            LockFile::open(&held, "record", &owner).expect("private lock file");
            LockFile::open_or_create(&held, "shared-record", &owner)
                .expect_err("readable lock file");
            let foreign = Principal::system().expect("system identity");
            open_child(&held, "queue", &foreign).expect_err("folder of another owner");
            read_leaf(&held, "record", &foreign, 6).expect_err("file of another owner");
        }

        /// The hold ends only at the third refusal of the waiting call itself.
        ///
        /// ´test:unit:windows-publication-outlasts-a-hold-and-keeps-the-old-file´
        #[test]
        fn windows_publication_outlasts_a_hold_and_keeps_the_old_file() {
            use std::ffi::OsStr;
            use std::time::Duration;

            let (_root, place, held) = fixture();
            make_file(&place.join("record"), b"old");
            make_file(&place.join("staged"), b"new");
            let read = || std::fs::read(place.join("record")).expect("record");
            let replace = || {
                let names = ["staged", "record"].map(OsStr::new);
                publish_waiting(&held, names[0], names[1], Existing::Replace)
            };
            holds::hold(&place.join("record"), holds::Until::GivenUp(2));
            // An inner limit does not extend the outer one.
            let error = within_hold_limit(Duration::ZERO, || {
                within_hold_limit(Duration::from_secs(600), replace)
            })
            .expect_err("no wait");
            assert!(matches!(error, PublishError::Busy { .. }), "{error}");
            let error = within_hold_limit(Duration::from_secs(1), replace)
                .expect_err("held for the whole wait");
            assert!(matches!(error, PublishError::Busy { .. }), "{error}");
            assert_eq!(hold_time_left(), None);
            assert_eq!(read(), b"old");

            holds::hold(&place.join("record"), holds::Until::Refused(3));
            replace().expect("publication after the hold");
            assert!(!holds::holding());
            assert_eq!(read(), b"new");
            assert!(!place.join("staged").exists());
        }

        /// A file below a folder whose entry passes on carries the owner's rule only by
        /// inheritance and unprotected, so a folder rule alone makes no private file.
        ///
        /// ´test:unit:windows-held-folder-may-pass-its-rule-on´
        #[test]
        fn windows_held_folder_may_pass_its_rule_on() {
            let (_root, place, held) = fixture();
            let owner = current_owner().expect("owner");
            folder(&place, "queue", &private().for_subtree());
            let queue = open_child(&held, "queue", &owner).expect("private subtree");
            std::fs::write(place.join("queue/plain"), b"record").expect("plain file");
            read_leaf(&queue, "plain", &owner, 6).expect_err("unprotected rule");
        }
    }
}
