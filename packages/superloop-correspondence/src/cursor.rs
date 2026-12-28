#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg};
#[cfg(windows)]
use std::ffi::{OsStr, OsString};
#[cfg(windows)]
use std::fs;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(windows)]
use std::io::Read as _;
#[cfg(unix)]
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use superloop_cli_common::platform::{
    NameRefusal,
    access::{AccessError, AccessPolicy, create_dir_with, create_new_with},
    dir::{Access, Dir, DirError, Kind, stored_path},
    identity::Principal,
    lock::{FileLock, LockError, LockMode},
    publish::{Existing, publish, repeat_while_busy, stage},
    validate_component,
};

/// The largest cursor that a reader accepts.
#[cfg(windows)]
const CURSOR_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// How long an advancing call waits for the lock: the host releases the lock of
/// an ended process without naming a time.
#[cfg(windows)]
const LOCK_RELEASE_WAIT: Duration = Duration::from_secs(1);

/// How long a save waits while another program holds the saved cursor. The records
/// are already written, so a failed save repeats them; a scanner or a backup is
/// expected to let go within this time. The host's own holds can last many minutes, which a caller who
/// waits for the command is not made to sit out.
#[cfg(windows)]
const CURSOR_RELEASE_WAIT: Duration = Duration::from_secs(10);

/// A named refusal of a property this host cannot establish; it exits 2.
#[cfg(windows)]
#[derive(Debug)]
pub struct Refusal(pub String);

#[cfg(windows)]
impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(windows)]
impl std::error::Error for Refusal {}

#[cfg(windows)]
fn host_unsupported(requirement: &str) -> io::Error {
    io::Error::other(Refusal(format!(
        "host-unsupported: superloop-correspondence {requirement}"
    )))
}

/// Read a saved cursor through `O_NOFOLLOW` without moving its access time.
#[cfg(unix)]
pub fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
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

/// Read a saved cursor through a handle that follows no link and leaves the access time.
///
/// A handle that cannot promise the access time refuses before the first byte is read.
#[cfg(windows)]
pub fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let (parent, name) = locate(path)?;
    let directory = match Dir::open_root_with(&parent, Access::Traverse) {
        Ok(directory) => directory,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(directory_refusal(error)),
    };
    let relative = Path::new(&name);
    let file = match directory.open_file(relative, Access::ReadPreserving) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(DirError::LinkRefused(_) | DirError::KindMismatch) => {
            return Err(io::Error::other("cursor is not a regular file"));
        }
        // Only a file that opens for a plain read lacks the promise and not the access.
        Err(DirError::System(_)) if directory.open_file(relative, Access::Read).is_ok() => {
            return Err(host_unsupported(
                "requires a cursor read that preserves the access time",
            ));
        }
        Err(error) => return Err(io::Error::other(error)),
    };
    // The host finds a name in any case, so the stored name tells whose cursor it is.
    let stored = stored_path(file.as_handle()).map_err(io::Error::other)?;
    if let Some(stored) = stored.file_name().filter(|stored| *stored != name) {
        return Err(other_case(stored));
    }
    if file.metadata()?.len() == 0 {
        return Err(io::Error::other(format!(
            "empty cursor: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(CURSOR_MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CURSOR_MAX_BYTES {
        return Err(io::Error::other("cursor exceeds limit"));
    }
    Ok(Some(bytes))
}
/// Split a path into its absolute directory and one checked name.
///
/// The name is checked as spelled: making it absolute would drop a final dot and
/// reach the file of another host.
#[cfg(windows)]
fn locate(path: &Path) -> io::Result<(PathBuf, OsString)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("cursor name"))?;
    validate_component(name).map_err(name_refusal)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((std::path::absolute(parent)?, name.to_owned()))
}

/// The refusal text of the platform layer already starts with its refusal word.
#[cfg(windows)]
fn name_refusal(refusal: NameRefusal) -> io::Error {
    io::Error::other(Refusal(refusal.to_string()))
}

/// Name why the state directory cannot be held.
#[cfg(windows)]
fn directory_refusal(error: DirError) -> io::Error {
    match error {
        DirError::KindMismatch => io::Error::other("cursor parent is not a directory"),
        DirError::LinkRefused(_) => {
            host_unsupported("requires a state directory path without links")
        }
        DirError::PathForm | DirError::StorageUnsupported(_) => {
            host_unsupported("requires a state directory below a folder of a local NTFS drive")
        }
        DirError::NameRefused(refusal) => name_refusal(refusal),
        other => io::Error::other(other),
    }
}

/// Hold the state directory, creating what is absent.
///
/// The state directory itself is born owner-only. Missing directories above it
/// take the rule of their place.
#[cfg(windows)]
fn hold_state(root: &Path, policy: &AccessPolicy) -> io::Result<Dir> {
    match Dir::open_root(root) {
        Err(DirError::NotFound) => {}
        settled => return settled.map_err(directory_refusal),
    }
    let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else {
        return Err(directory_refusal(DirError::PathForm));
    };
    create_parents(parent)?;
    let parent = Dir::open_root(parent).map_err(directory_refusal)?;
    match create_dir_with(&parent, name, policy) {
        Ok(directory) => Ok(directory),
        // Another process created the directory between the two calls.
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            Dir::open_root(root).map_err(directory_refusal)
        }
        Err(AccessError::Dir(error)) => Err(directory_refusal(error)),
        Err(error) => Err(io::Error::other(error)),
    }
}

/// Create missing directories, each only after its parent passed the link and
/// storage checks, so a refused path leaves nothing behind.
#[cfg(windows)]
fn create_parents(path: &Path) -> io::Result<()> {
    match Dir::open_root_with(path, Access::Traverse) {
        Ok(_) => Ok(()),
        Err(DirError::NotFound) => {
            create_parents(
                path.parent()
                    .ok_or_else(|| directory_refusal(DirError::PathForm))?,
            )?;
            fs::create_dir_all(path)
        }
        Err(error) => Err(directory_refusal(error)),
    }
}

/// The rule of every file and directory that holds a cursor.
#[cfg(windows)]
fn owner_only() -> io::Result<AccessPolicy> {
    Principal::current()
        .map(AccessPolicy::owner_only)
        .map_err(io::Error::other)
}

/// Replace a cursor atomically and synchronize its directory.
#[cfg(unix)]
pub fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if read(path)?.as_deref() == Some(bytes) {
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

/// Replace a cursor atomically by an owner-only file and request write-through.
///
/// The caller holds the cursor's [`Guard`], so a leftover staged file belongs to
/// an ended process, and no other advancing call saves during the wait for a held
/// cursor. Whether the replacement survives a power loss is unmeasured.
#[cfg(windows)]
pub fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if read(path)?.as_deref() == Some(bytes) {
        return Ok(());
    }
    let (parent, name) = locate(path)?;
    let directory = Dir::open_root(&parent).map_err(directory_refusal)?;
    // As long as the lock's name, which the guard checked before the first effect.
    let mut staged = OsString::from(".");
    staged.push(&name);
    staged.push(".next");
    match directory.remove(&staged, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(io::Error::other(error)),
    }
    stage(&directory, &staged, bytes, &owner_only()?).map_err(io::Error::other)?;
    let published = repeat_while_busy(CURSOR_RELEASE_WAIT, || {
        publish(&directory, &staged, &name, Existing::Replace, true)
    });
    match published {
        Ok(_requested) => Ok(()),
        Err(error) => {
            // The publication failure is the cause to report; the removal is cleanup.
            drop(directory.remove(&staged, Kind::File));
            Err(io::Error::other(error))
        }
    }
}

/// A per-host `flock` that the kernel releases when its holder ends.
#[cfg(unix)]
pub struct Guard {
    _held: Flock<File>,
}

/// A per-host file lock that the host releases when its holder ends. The held
/// directory keeps its name and place for the later save.
#[cfg(windows)]
pub struct Guard {
    _held: FileLock,
    _directory: Dir,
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

#[cfg(windows)]
impl Guard {
    /// Take the lock on a file that is born owner-only and never removed.
    pub fn acquire(root: &Path, name: &str) -> io::Result<Self> {
        let (root, cursor) = locate(&root.join(format!("cursor-{name}")))?;
        let lock = OsString::from(format!(".cursor-{name}.lock"));
        validate_component(&lock).map_err(name_refusal)?;
        let policy = owner_only()?;
        let directory = hold_state(&root, &policy)?;
        let path = root.join(&lock);
        refuse_other_case(&directory, [&cursor, &lock])?;
        match create_new_with(&directory, &lock, &policy) {
            Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => {}
            Err(AccessError::Dir(error)) => return Err(lock_refusal(&path, error)),
            Err(error) => return Err(io::Error::other(error)),
        }
        // Only the creation above gives the lock file its rule.
        let held =
            FileLock::acquire_existing(&directory, &lock, LockMode::Exclusive, LOCK_RELEASE_WAIT)
                .map_err(|error| match error {
                LockError::Dir(error) => lock_refusal(&path, error),
                other => io::Error::other(format!("cursor lock {}: {other}", path.display())),
            })?;
        // A concurrent caller can have created either name after the first look.
        refuse_other_case(&directory, [&cursor, &lock])?;
        Ok(Self {
            _held: held,
            _directory: directory,
        })
    }
}

/// Name why the lock file cannot be created or opened. The host reports a
/// directory or a link in its place at either step.
#[cfg(windows)]
fn lock_refusal(path: &Path, error: DirError) -> io::Error {
    match error {
        DirError::LinkRefused(_) | DirError::KindMismatch => {
            io::Error::other(format!("lock is not regular: {}", path.display()))
        }
        other => io::Error::other(format!("cursor lock {}: {other}", path.display())),
    }
}

/// Refuse a host whose files the host system would take for those of a host that
/// is spelled in another case.
#[cfg(windows)]
fn refuse_other_case(directory: &Dir, names: [&OsStr; 2]) -> io::Result<()> {
    for entry in directory.read_dir().map_err(io::Error::other)? {
        if names
            .iter()
            .any(|name| entry.name.eq_ignore_ascii_case(name) && entry.name != **name)
        {
            return Err(other_case(&entry.name));
        }
    }
    Ok(())
}

/// Name the stored file that belongs to a host of another spelling.
#[cfg(windows)]
fn other_case(stored: &OsStr) -> io::Error {
    io::Error::other(Refusal(format!(
        "name-not-representable: the host differs only in case from the one of {}",
        stored.display()
    )))
}

#[cfg(all(test, windows))]
mod tests {
    use super::{CURSOR_RELEASE_WAIT, Guard, Refusal, owner_only, read, save};
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::Path;
    use std::time::Duration;
    use superloop_cli_common::platform::access::verify_exact;
    use superloop_cli_common::platform::clock::awake_clock;
    use superloop_cli_common::platform::dir::{Access, Dir, identity};

    #[track_caller]
    fn assert_error<T>(result: io::Result<T>, words: &str, named: bool) {
        let error = result.err().expect("error");
        assert!(error.to_string().contains(words), "{error}");
        let refusal = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Refusal>());
        assert_eq!(refusal.is_some(), named, "{error}");
    }

    #[track_caller]
    fn host_command(arguments: &[&OsStr]) {
        let output = std::process::Command::new("cmd")
            .args(["/d", "/c"])
            .args(arguments)
            .output()
            .expect("host command runs");
        assert!(output.status.success(), "{output:?}");
    }

    /// Create a junction, which needs no privilege.
    #[track_caller]
    fn junction(link: &Path, target: &Path) {
        host_command(&[
            "mklink".as_ref(),
            "/J".as_ref(),
            link.as_os_str(),
            target.as_os_str(),
        ]);
    }

    /// The error is a named refusal, which exits 2.
    #[track_caller]
    fn assert_named<T>(result: io::Result<T>, words: &str) {
        assert_error(result, words, true);
    }

    /// The error is an ordinary failure, which exits 1.
    #[track_caller]
    fn assert_failure<T>(result: io::Result<T>, words: &str) {
        assert_error(result, words, false);
    }

    /// # Panics
    /// Panics only if the state directory, its lock or a saved cursor is born with a wider rule.
    /// ´test:unit:windows-advance-creates-owner-only-state-lock-and-cursor´
    #[test]
    fn windows_advance_creates_owner_only_state_lock_and_cursor() {
        let root = tempfile::tempdir().expect("fixture directory");
        let state = root.path().join("above").join("state");
        let _guard = Guard::acquire(&state, "alpha").expect("guard");
        let cursor = state.join("cursor-alpha");
        assert_eq!(read(&cursor).expect("absent cursor"), None);
        save(&cursor, b"position-one").expect("saved");
        assert_eq!(fs::read(&cursor).expect("cursor"), b"position-one");

        let policy = owner_only().expect("policy");
        let held = Dir::open_root_with(&state, Access::Read).expect("state directory");
        verify_exact(held.as_handle(), &policy).expect("directory rule");
        for name in [".cursor-alpha.lock", "cursor-alpha"] {
            let file = held
                .open_file(Path::new(name), Access::Read)
                .expect("state file");
            verify_exact(file.as_handle(), &policy).expect("file rule");
        }
        assert_eq!(held.read_dir().expect("entries").len(), 2);
    }

    /// # Panics
    /// Panics only if a changed cursor is not replaced by a new owner-only file, an equal
    /// one is replaced, or a leftover staged file blocks the save.
    /// ´test:unit:windows-save-replaces-changed-cursors-only´
    #[test]
    fn windows_save_replaces_changed_cursors_only() {
        let root = tempfile::tempdir().expect("fixture directory");
        let cursor = root.path().join("cursor-alpha");
        let staged = root.path().join(".cursor-alpha.next");
        fs::write(&cursor, "old").expect("earlier cursor");
        fs::write(&staged, "torn").expect("leftover");
        let object = || {
            let file = fs::File::open(&cursor).expect("cursor");
            (identity(file.as_handle()).expect("identity"), file)
        };
        // The open file keeps its number from being reused.
        let (before, _old) = object();
        save(&cursor, b"old").expect("equal cursor");
        assert_eq!(object().0, before);
        assert!(staged.exists());

        save(&cursor, b"new").expect("changed cursor");
        let (after, file) = object();
        assert_ne!(after, before);
        verify_exact(file.as_handle(), &owner_only().expect("policy")).expect("file rule");
        assert_eq!(read(&cursor).expect("cursor"), Some(b"new".to_vec()));
        assert!(!staged.exists());
    }

    /// Open the cursor as a program does that shares reading and writing, not deletion.
    fn hold(cursor: &Path) -> fs::File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        fs::File::options()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(cursor)
            .expect("holder")
    }

    /// The hold ends a second after the staged file appears, later than one publication
    /// tries by itself.
    ///
    /// # Panics
    /// Panics only if a save gives up on a cursor that is released during its wait.
    /// ´test:unit:windows-save-outlasts-a-short-hold-on-the-cursor´
    #[test]
    fn windows_save_outlasts_a_short_hold_on_the_cursor() {
        let root = tempfile::tempdir().expect("fixture directory");
        let cursor = root.path().join("cursor-alpha");
        let staged = root.path().join(".cursor-alpha.next");
        let _guard = Guard::acquire(root.path(), "alpha").expect("guard");
        save(&cursor, b"old").expect("earlier cursor");
        let holder = hold(&cursor);
        std::thread::scope(|scope| {
            let saving = scope.spawn(|| save(&cursor, b"new"));
            while !staged.exists() && !saving.is_finished() {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(1));
            drop(holder);
            saving.join().expect("saving thread").expect("saved");
        });
        assert_eq!(fs::read(&cursor).expect("cursor"), b"new");
        assert!(!staged.exists());
    }

    /// # Panics
    /// Panics only if a cursor that stays held is changed, its save succeeds or ends
    /// before the wait, or the staged file remains.
    /// ´test:unit:windows-save-gives-up-on-a-held-cursor-and-keeps-it´
    #[test]
    fn windows_save_gives_up_on_a_held_cursor_and_keeps_it() {
        let root = tempfile::tempdir().expect("fixture directory");
        let cursor = root.path().join("cursor-alpha");
        let _guard = Guard::acquire(root.path(), "alpha").expect("guard");
        save(&cursor, b"old").expect("earlier cursor");
        let _holder = hold(&cursor);
        let started = awake_clock().expect("clock");
        assert_failure(save(&cursor, b"new"), "another process holds the object");
        assert!(awake_clock().expect("clock") >= started + CURSOR_RELEASE_WAIT);
        assert_eq!(fs::read(&cursor).expect("cursor"), b"old");
        assert!(!root.path().join(".cursor-alpha.next").exists());
    }

    /// # Panics
    /// Panics only if a held lock admits a second caller, its release does not, or a
    /// directory or link in the lock's place is not named.
    /// ´test:unit:windows-cursor-lock-excludes-a-second-caller-of-one-host´
    #[test]
    fn windows_cursor_lock_excludes_a_second_caller_of_one_host() {
        let root = tempfile::tempdir().expect("fixture directory");
        let held = Guard::acquire(root.path(), "alpha").expect("guard");
        assert_failure(Guard::acquire(root.path(), "alpha"), "cursor lock ");
        let _other = Guard::acquire(root.path(), "beta").expect("another host");
        drop(held);
        let _next = Guard::acquire(root.path(), "alpha").expect("released lock");

        let misplaced = root.path().join(".cursor-gamma.lock");
        fs::create_dir(&misplaced).expect("misplaced directory");
        junction(&root.path().join(".cursor-delta.lock"), &misplaced);
        for host in ["gamma", "delta"] {
            assert_failure(Guard::acquire(root.path(), host), "lock is not regular: ");
        }
    }

    /// # Panics
    /// Panics only if a host whose lock name is too long leaves a state directory, or the
    /// longest accepted host cannot save its cursor.
    /// ´test:unit:windows-overlong-host-refuses-before-any-effect´
    #[test]
    fn windows_overlong_host_refuses_before_any_effect() {
        let root = tempfile::tempdir().expect("fixture directory");
        let state = root.path().join("state");
        // The lock's name adds 13 units to the host; one component holds 255.
        assert_named(
            Guard::acquire(&state, &"a".repeat(243)),
            "name-not-representable: ",
        );
        assert!(!state.exists());

        let host = "a".repeat(242);
        let _guard = Guard::acquire(&state, &host).expect("guard");
        let cursor = state.join(format!("cursor-{host}"));
        save(&cursor, b"position-one").expect("saved");
        assert_eq!(
            read(&cursor).expect("cursor"),
            Some(b"position-one".to_vec())
        );
    }

    /// # Panics
    /// Panics only if two hosts that Windows stores under one name share a cursor.
    /// ´test:unit:windows-hosts-that-share-one-file-name-refuse´
    #[test]
    fn windows_hosts_that_share_one_file_name_refuse() {
        let root = tempfile::tempdir().expect("fixture directory");
        let state = root.path().join("state");
        assert_named(Guard::acquire(&state, "alpha."), "name-not-representable: ");
        assert_named(
            read(&state.join("cursor-alpha.")),
            "name-not-representable: ",
        );
        assert!(!state.exists());

        fs::create_dir(&state).expect("state directory");
        fs::write(state.join("cursor-alpha"), "position-one").expect("saved cursor");
        assert_named(Guard::acquire(&state, "Alpha"), "differs only in case");
        assert_named(read(&state.join("cursor-Alpha")), "differs only in case");
        assert!(!state.join(".cursor-alpha.lock").exists());
        let _alpha = Guard::acquire(&state, "alpha").expect("guard");
        fs::remove_file(state.join("cursor-alpha")).expect("cursor is removed");
        assert_named(Guard::acquire(&state, "Alpha"), "differs only in case");
    }

    /// # Panics
    /// Panics only if an unsupported state directory is used, created or refused without its name.
    /// ´test:unit:windows-state-directory-refuses-links-shares-and-files´
    #[test]
    fn windows_state_directory_refuses_links_shares_and_files() {
        let root = tempfile::tempdir().expect("fixture directory");
        let target = root.path().join("target");
        fs::create_dir(&target).expect("link target");
        let link = root.path().join("link");
        junction(&link, &target);
        let state = link.join("above").join("state");
        assert_named(
            Guard::acquire(&state, "alpha"),
            "requires a state directory path without links",
        );
        assert!(fs::read_dir(&target).expect("target").next().is_none());

        let share = Path::new(r"\\fixture.invalid\share\state");
        assert_named(
            Guard::acquire(share, "alpha"),
            "requires a state directory below a folder of a local NTFS drive",
        );

        let file = root.path().join("file");
        fs::write(&file, "text").expect("misplaced file");
        assert_failure(
            Guard::acquire(&file.join("state"), "alpha"),
            "cursor parent is not a directory",
        );
        assert_eq!(fs::read(&file).expect("file remains"), b"text");
    }

    /// The platform layer measures the control, an ordinary read that moves the time.
    ///
    /// # Panics
    /// Panics only if a read moves the access time, or a file whose rule withholds that
    /// promise is read or refused without its name.
    /// ´test:unit:windows-cursor-read-keeps-the-access-time-or-refuses´
    #[test]
    fn windows_cursor_read_keeps_the_access_time_or_refuses() {
        let root = tempfile::tempdir().expect("fixture directory");
        let cursor = root.path().join("cursor-alpha");
        fs::write(&cursor, "position-one").expect("saved cursor");
        let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_hours(300_000);
        fs::File::options()
            .write(true)
            .open(&cursor)
            .expect("cursor")
            .set_times(fs::FileTimes::new().set_accessed(past))
            .expect("aged access time");
        assert_eq!(
            read(&cursor).expect("cursor"),
            Some(b"position-one".to_vec())
        );
        let accessed = || fs::metadata(&cursor).and_then(|found| found.accessed());
        assert_eq!(accessed().expect("access time"), past);

        // The entry for the owner rights leaves the owner reading and nothing else.
        host_command(&[
            "icacls".as_ref(),
            cursor.as_os_str(),
            "/inheritance:r".as_ref(),
            "/grant:r".as_ref(),
            "*S-1-3-4:(R)".as_ref(),
        ]);
        assert_named(
            read(&cursor),
            "host-unsupported: superloop-correspondence requires a cursor read that preserves the access time",
        );
        assert_eq!(accessed().expect("access time"), past);
    }

    /// # Panics
    /// Panics only if a read accepts an empty, oversized or irregular cursor.
    /// ´test:unit:windows-cursor-read-refuses-unusable-cursors´
    #[test]
    fn windows_cursor_read_refuses_unusable_cursors() {
        let root = tempfile::tempdir().expect("fixture directory");
        let cursor = root.path().join("cursor-alpha");
        fs::write(&cursor, []).expect("empty cursor");
        assert_failure(read(&cursor), "empty cursor: ");
        let file = fs::File::create(&cursor).expect("large cursor");
        file.set_len(super::CURSOR_MAX_BYTES + 1).expect("length");
        drop(file);
        assert_failure(read(&cursor), "cursor exceeds limit");
        fs::remove_file(&cursor).expect("cursor is removed");
        fs::create_dir(&cursor).expect("directory in the cursor's place");
        assert_failure(read(&cursor), "cursor is not a regular file");
        assert_failure(save(&cursor, b"new"), "cursor is not a regular file");
    }
}
