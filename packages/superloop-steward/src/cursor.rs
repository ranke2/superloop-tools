#[cfg(windows)]
use crate::host;
#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg};
#[cfg(windows)]
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
#[cfg(unix)]
use std::io::Write as _;
use std::io::{self, Read as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use superloop_cli_common::platform::{
    access::{AccessError, AccessPolicy, create_dir_with, create_new_with},
    dir::{Access, Dir, DirError, Kind},
    identity::Principal,
    lock::{FileLock, LockMode},
    publish::{Existing, PublishError, publish, repeat_while_busy, stage},
    validate_component,
};

/// How long an advancing caller waits for the lock. The host names no time for
/// the release of an ended holder's lock.
#[cfg(windows)]
const LOCK_WAIT: Duration = Duration::from_secs(1);

/// How long a save waits while another program holds the saved cursor. The records
/// are already written, so a failed save repeats them; a scanner or a backup is
/// expected to let go within this time. The host's own holds can last many minutes, which a caller who
/// waits for the command is not made to sit out.
#[cfg(windows)]
const CURSOR_WAIT: Duration = Duration::from_secs(10);

/// The command that refusals of an advancing caller name.
#[cfg(windows)]
const ADVANCE: &str = "transcript --advance-cursor";

/// The host's code for an open without a required right.
#[cfg(windows)]
const ACCESS_DENIED: u32 = 5;

/// Read the cursor through one descriptor that follows no link and leaves the
/// access time alone, whether or not the caller holds the lock.
#[cfg(unix)]
pub fn read(path: &Path, _guard: Option<&Guard>) -> io::Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("cursor is not a regular file"));
    }
    contents(file, path)
}

/// Take the bytes of an opened cursor within the size limit; an empty one fails.
fn contents(file: File, path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    file.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(io::Error::other("cursor exceeds limit"));
    }
    if bytes.is_empty() {
        return Err(io::Error::other(format!(
            "empty cursor: {}",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// Read the cursor through one handle that follows no link and leaves the access
/// time alone, whether or not the caller holds the lock.
#[cfg(windows)]
pub fn read(path: &Path, guard: Option<&Guard>) -> io::Result<Option<Vec<u8>>> {
    let name = path.file_name().unwrap_or_default();
    require_component(name)?;
    let bare;
    let state = if let Some(guard) = guard {
        &guard.state
    } else {
        let Some(state) = present_state(path, name)? else {
            return Ok(None);
        };
        bare = state;
        &bare
    };
    match state.open_file(name.as_ref(), Access::ReadPreserving) {
        Ok(file) => contents(file, path),
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(read_failure(path, &error)),
    }
}

/// Hold the directory of a present cursor without changing its access time.
///
/// An absent cursor needs no directory that carries the promises: nothing is read,
/// and nothing is created.
#[cfg(windows)]
fn present_state(path: &Path, name: &OsStr) -> io::Result<Option<Dir>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            require_directory_above(path)?;
            return Ok(None);
        }
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let path = std::path::absolute(path)?;
    let root = path.parent().unwrap_or(&path);
    let state = Dir::open_root_with(root, Access::ReadPreserving).map_err(|error| match error {
        DirError::System(_) => read_failure(root, &error),
        error => refusal("transcript", &error.into()),
    })?;
    require_own_spelling(&state, name)?;
    Ok(Some(state))
}

/// Tell a host that does not grant the preserving read from a failed operation.
///
/// A denied open does not say which right is absent, so one without the right to read
/// counts as the former.
#[cfg(windows)]
pub fn read_failure(path: &Path, error: &DirError) -> io::Error {
    let failure = host::failure(format!("cursor {}", path.display()), error);
    match error {
        DirError::System(cause)
            if cause.code() == Some(ACCESS_DENIED)
                || cause.operation() == "dir::keep_access_time" =>
        {
            host::refuse(format!(
                "host-unsupported: transcript requires cursor reads that preserve access time: {failure}"
            ))
        }
        _ => failure,
    }
}

/// Refuse a cursor name that reaches another server's saved cursor.
///
/// The host compares names without case, so both spellings share one file.
#[cfg(windows)]
fn require_own_spelling(state: &Dir, cursor: &OsStr) -> io::Result<()> {
    let entries = state
        .read_dir()
        .map_err(|error| host::failure("cursor state directory", &error))?;
    if let Some(other) = entries
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(cursor) && entry.name != cursor)
    {
        return Err(host::refuse(format!(
            "name-not-representable: {} differs from {} only by case",
            cursor.display(),
            other.name.display()
        )));
    }
    Ok(())
}

/// Refuse a name that the host would store or reopen as another one.
#[cfg(windows)]
fn require_component(name: &OsStr) -> io::Result<()> {
    validate_component(name)
        .map(drop)
        .map_err(|refusal| host::refuse(format!("{refusal}: {}", name.display())))
}

/// Fail unless the nearest existing ancestor of an absent path is a directory.
///
/// The host reports a path below a regular file as not found, where Unix
/// distinguishes it from an absent one.
#[cfg(windows)]
fn require_directory_above(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors().skip(1) {
        match fs::metadata(ancestor) {
            Ok(metadata) if metadata.is_dir() => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("cursor parent is not a directory: {}", ancestor.display()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Replace the cursor by a synchronized rename and synchronize its directory.
#[cfg(unix)]
pub fn save(_guard: &Guard, path: &Path, bytes: &[u8]) -> io::Result<()> {
    if read(path, None)?.as_deref() == Some(bytes) {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("cursor parent"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()
}

/// Replace the cursor by a renamed sibling that is private from its creation, and
/// request that content and name are written through.
///
/// The host reports no completed durability, so none is claimed. The held lock
/// makes the staged name this caller's own; an ended predecessor can have left it.
/// It also keeps other advancing callers out during the wait for a held cursor.
#[cfg(windows)]
pub fn save(guard: &Guard, path: &Path, bytes: &[u8]) -> io::Result<()> {
    if read(path, Some(guard))?.as_deref() == Some(bytes) {
        return Ok(());
    }
    let subject = format!("cursor {}", path.display());
    let target = path.file_name().unwrap_or_default();
    let staged = [OsStr::new("."), target, OsStr::new(".next")]
        .into_iter()
        .collect::<OsString>();
    match guard.state.remove(&staged, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(host::failure(subject, &error)),
    }
    stage(&guard.state, &staged, bytes, &guard.policy)
        .and_then(|()| {
            repeat_while_busy(CURSOR_WAIT, || {
                publish(&guard.state, &staged, target, Existing::Replace, true)
            })
        })
        .map(drop)
        .map_err(|error| {
            // The failure above is the one to report; this removal is cleanup.
            drop(guard.state.remove(&staged, Kind::File));
            save_failure(subject, &error)
        })
}

/// Tell a staged cursor with another access rule from a failed operation.
#[cfg(windows)]
pub fn save_failure(subject: String, error: &PublishError) -> io::Error {
    match error {
        PublishError::Access(mismatch @ AccessError::Mismatch { .. }) => refusal(ADVANCE, mismatch),
        _ => host::failure(subject, error),
    }
}

/// The held advisory lock that serializes advancing callers.
#[cfg(unix)]
pub struct Guard {
    _held: Flock<File>,
}

/// The held lock that serializes advancing callers, and the state directory that
/// keeps its name and place meanwhile.
#[cfg(windows)]
pub struct Guard {
    _held: FileLock,
    state: Dir,
    /// The rule of every file that this caller creates: its owner alone.
    policy: AccessPolicy,
}

#[cfg(windows)]
impl Guard {
    /// Lock the server's cursor and refuse a name that reaches another server's.
    pub fn acquire(root: &Path, name: &str) -> io::Result<Self> {
        let cursor = format!("cursor-{name}");
        let lock = format!(".{cursor}.lock");
        require_component(cursor.as_ref())?;
        require_component(lock.as_ref())?;
        let root = std::path::absolute(root)?;
        let owner = Principal::current().map_err(|error| host::failure("cursor owner", &error))?;
        let policy = AccessPolicy::owner_only(owner);
        let state = state_directory(&root, &policy.clone().for_subtree())
            .map_err(|error| refusal(ADVANCE, &error))?;
        // The private lock file stays: every caller must lock the same file.
        match create_new_with(&state, lock.as_ref(), &policy) {
            Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => {}
            Err(error) => {
                let error = withdraw(&state, lock.as_ref(), Kind::File, error);
                return Err(refusal(ADVANCE, &error));
            }
        }
        let held =
            FileLock::acquire_existing(&state, lock.as_ref(), LockMode::Exclusive, LOCK_WAIT)
                .map_err(|error| {
                    let subject = format!("cursor lock {}", root.join(&lock).display());
                    host::failure(subject, &error)
                })?;
        require_own_spelling(&state, cursor.as_ref())?;
        Ok(Self {
            _held: held,
            state,
            policy,
        })
    }
}

/// Hold the state directory; create it and absent parents with the rule.
#[cfg(windows)]
fn state_directory(path: &Path, policy: &AccessPolicy) -> Result<Dir, AccessError> {
    match Dir::open_root(path) {
        Err(DirError::NotFound) => {}
        opened => return Ok(opened?),
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(DirError::NotFound.into());
    };
    let parent = state_directory(parent, policy)?;
    match create_dir_with(&parent, name, policy) {
        // Another caller created it between the two operations.
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            Ok(parent.open_dir(name.as_ref(), Access::Write)?)
        }
        created => created.map_err(|error| withdraw(&parent, name, Kind::Directory, error)),
    }
}

/// Remove a new object that the host stored with another rule, and pass the error on.
///
/// A later call would take the object for an existing one and accept its rule. Every
/// other error can concern an object of another caller, which stays.
#[cfg(windows)]
pub fn withdraw(parent: &Dir, name: &OsStr, kind: Kind, error: AccessError) -> AccessError {
    let AccessError::Mismatch { expected, found } = error else {
        return error;
    };
    let found = match parent.remove(name, kind) {
        Ok(()) | Err(DirError::NotFound) => found,
        Err(error) => format!("{found}; {} remains: {error}", name.display()),
    };
    AccessError::Mismatch { expected, found }
}

/// Tell a state directory that cannot carry the promises of `command` from a failed
/// operation.
#[cfg(windows)]
pub fn refusal(command: &str, error: &AccessError) -> io::Error {
    let required = match error {
        AccessError::Mismatch { .. } | AccessError::Dir(DirError::NameRefused(_)) => {
            return host::refuse(error.to_string());
        }
        AccessError::Dir(DirError::PathForm) => {
            "a state directory below an existing folder on a local drive".to_owned()
        }
        AccessError::Dir(DirError::LinkRefused(link)) => {
            format!("a state directory without links, found {}", link.display())
        }
        AccessError::Dir(DirError::StorageUnsupported(found)) => {
            format!("a state directory on local NTFS storage, found {found}")
        }
        _ => return host::failure("cursor state directory", error),
    };
    host::refuse(format!("host-unsupported: {command} requires {required}"))
}

#[cfg(unix)]
impl Guard {
    pub fn acquire(root: &Path, name: &str) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let path = root.join(format!(".cursor-{name}.lock"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(format!(
                "lock is not regular: {}",
                path.display()
            )));
        }
        let held = Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| {
            io::Error::other(format!("cursor lock {}: {error}", path.display()))
        })?;
        // Keep the lock inode: unlinking lets a concurrent opener lock a second inode.
        Ok(Self { _held: held })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{CURSOR_WAIT, Guard, save};
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::Path;
    use std::time::Duration;
    use superloop_cli_common::platform::clock::awake_clock;

    /// Open the cursor as a program does that shares reading and writing, not deletion.
    fn hold(cursor: &Path) -> fs::File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        fs::File::options()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(cursor)
            .unwrap()
    }

    /// The hold ends a second after the staged file appears, later than one publication
    /// tries by itself.
    ///
    /// ´test:unit:windows-save-outlasts-a-short-hold-on-the-cursor´
    #[test]
    fn windows_save_outlasts_a_short_hold_on_the_cursor() {
        let root = tempfile::tempdir().unwrap();
        let cursor = root.path().join("cursor-alpha");
        let staged = root.path().join(".cursor-alpha.next");
        let guard = Guard::acquire(root.path(), "alpha").unwrap();
        save(&guard, &cursor, b"first").unwrap();
        let holder = hold(&cursor);
        std::thread::scope(|scope| {
            let saving = scope.spawn(|| save(&guard, &cursor, b"second"));
            while !staged.exists() && !saving.is_finished() {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(1));
            drop(holder);
            saving.join().unwrap().unwrap();
        });
        assert_eq!(fs::read(&cursor).unwrap(), b"second");
        assert!(!staged.exists());
    }

    /// ´test:unit:windows-save-gives-up-on-a-held-cursor-after-its-wait´
    #[test]
    fn windows_save_gives_up_on_a_held_cursor_after_its_wait() {
        let root = tempfile::tempdir().unwrap();
        let cursor = root.path().join("cursor-alpha");
        let guard = Guard::acquire(root.path(), "alpha").unwrap();
        save(&guard, &cursor, b"first").unwrap();
        let _holder = hold(&cursor);
        let started = awake_clock().unwrap();
        let error = save(&guard, &cursor, b"second").unwrap_err();
        assert!(awake_clock().unwrap() >= started + CURSOR_WAIT);
        let text = error.to_string();
        assert!(text.contains("another process holds the object"), "{text}");
        assert_eq!(fs::read(&cursor).unwrap(), b"first");
        assert!(!root.path().join(".cursor-alpha.next").exists());
    }
}
