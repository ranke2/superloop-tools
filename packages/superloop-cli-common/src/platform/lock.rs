//! Lock files between processes.
//!
//! Windows cannot lock a directory, and a locked range blocks the readers of its
//! file. The lock therefore sits on a file of its own, never on a payload file.

use std::ffi::OsStr;
use std::fs::{File, TryLockError};
use std::io::Read as _;
use std::os::windows::io::{AsHandle, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, ERROR_OPLOCK_NOT_GRANTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FileStandardInfo, ReOpenFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_READ, REQUEST_OPLOCK_CURRENT_VERSION,
    REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
};

use super::SystemError;
use super::access::inheriting_descriptor;
use super::clock::awake_clock;
use super::dir::{Dir, DirError, Disposition, Kind, OpenRequest, open_component, query};
use super::ffi::{check, create_event, own_handle, record_size};
use super::identity::IdentityError;

/// Pause after the first refused attempt. It doubles up to [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_millis(100);

/// Every other process may read, write, rename and delete.
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Many readers or one writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockMode {
    Shared,
    Exclusive,
}

/// Why a lock is not held.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LockError {
    /// Another process holds an incompatible lock.
    #[error("another process holds the lock")]
    Busy,
    /// The lock stayed taken for the whole wait.
    #[error("the lock stayed taken for {0:?}")]
    Timeout(Duration),
    /// The host does not show the property that the operation promises.
    #[error("host-unsupported: {0}")]
    Unsupported(&'static str),
    #[error(transparent)]
    Dir(#[from] DirError),
    /// The owner of a new lock file could not be established.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    System(#[from] SystemError),
}

/// A held lock. Dropping the value releases it.
///
/// The host releases the lock of an ended process without naming a time, so a
/// successor uses [`FileLock::acquire`] with a wait and not a single attempt.
///
/// While any process has the lock file open through this module, the file can be
/// neither removed nor renamed, so all holders mean the same file. The handle is
/// not inheritable. A second lock on the same name conflicts within one process
/// too.
#[derive(Debug)]
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Take the lock, waiting at most `wait`.
    ///
    /// `name` is a direct child of `dir` that serves only as a lock file. It is
    /// created when absent and is never removed by this module. The wait counts
    /// awake time. The lock is tried at least once and again at the end of the
    /// wait; waiting processes have no order, and new readers can keep a writer
    /// waiting.
    ///
    /// A created lock file takes the rule that `dir` passes on to new objects. If
    /// `dir` passes on none, the host applies the default rule of the creating
    /// process's token. Where several principals share a lock, the set-up creates
    /// the file with [`super::access::create_new_with`]. A shared lock needs the
    /// right to read the file, an exclusive lock also the right to write it.
    ///
    /// # Errors
    /// `Timeout`, `Dir` for the lock file, `Identity` or `System`.
    pub fn acquire(
        dir: &Dir,
        name: &OsStr,
        mode: LockMode,
        wait: Duration,
    ) -> Result<Self, LockError> {
        repeat_while_busy(wait, || Self::try_acquire(dir, name, mode))
    }

    /// Take the lock on a file that exists, waiting at most `wait`.
    ///
    /// This is [`FileLock::acquire`] without the creation. An absent name ends the
    /// wait at once, because only the set-up creates the file.
    ///
    /// # Errors
    /// `Dir(NotFound)` for an absent name, `Timeout`, `Dir` for the lock file, or
    /// `System`.
    pub fn acquire_existing(
        dir: &Dir,
        name: &OsStr,
        mode: LockMode,
        wait: Duration,
    ) -> Result<Self, LockError> {
        repeat_while_busy(wait, || Self::try_acquire_existing(dir, name, mode))
    }

    /// Take the lock in one attempt.
    ///
    /// The lock file follows the rules of [`FileLock::acquire`].
    ///
    /// # Errors
    /// `Busy`, `Dir` for the lock file, `Identity` or `System`. `Dir(Busy)` means
    /// that another program, such as a scanner, excludes opening the lock file.
    pub fn try_acquire(dir: &Dir, name: &OsStr, mode: LockMode) -> Result<Self, LockError> {
        Self::lock(open_or_create(dir, name, mode)?, mode)
    }

    /// Take the lock on a file that exists, in one attempt.
    ///
    /// This is [`FileLock::try_acquire`] without the creation.
    ///
    /// # Errors
    /// `Dir(NotFound)` for an absent name, `Busy`, `Dir` for the lock file, or
    /// `System`.
    pub fn try_acquire_existing(
        dir: &Dir,
        name: &OsStr,
        mode: LockMode,
    ) -> Result<Self, LockError> {
        Self::lock(open_lock_file(dir, name, mode, Disposition::Open)?, mode)
    }

    /// Whether anybody holds an exclusive lock on a file that exists, without taking one.
    /// The caller's own locks count.
    ///
    /// The probe reads one byte, which the host refuses inside a range that another handle
    /// has locked exclusively. It takes no lock and shares everything, so it makes no
    /// concurrent attempt at the lock fail, which a trial lock would. It needs the right to
    /// read the file.
    ///
    /// The answer describes one moment. `false` admits nobody: whoever acts on it takes the
    /// lock. A shared holder is not seen here, but by [`FileLock::is_held`]. An
    /// [`InheritableLease`] is a share mode and no lock: a sole holder of one refuses the
    /// probe with `Dir(Busy)`, and shared holders are not seen. While the probe has the file
    /// open, an attempt at a sole lease fails.
    ///
    /// # Errors
    /// `Dir(NotFound)` for an absent name, `Dir(Busy)` when another program excludes the
    /// probe, other `Dir` errors, or `System`. No error means that the lock is free.
    pub fn is_held_exclusively(dir: &Dir, name: &OsStr) -> Result<bool, LockError> {
        const OPERATION: &str = "lock::is_held_exclusively";
        Ok(bars_reading(OPERATION, &open_probe(dir, name)?)?)
    }

    /// Whether anybody holds a lock of either mode on a file that exists and has content,
    /// without taking one.
    ///
    /// This is [`FileLock::is_held_exclusively`] with a second question for shared holders:
    /// the host grants no read cache while a byte of the content is locked. The request is
    /// withdrawn at once and disturbs no attempt either. The host can refuse a cache for a
    /// reason of its own, so `true` can also mean that it did not show the file free.
    ///
    /// Measured on Windows 11 build 26300 on local NTFS: the host counts only locks below
    /// the space that the file occupies. An empty file, as [`FileLock::acquire`] creates it,
    /// therefore looks free under a shared lock, and the question is refused there. A lock
    /// file whose shared holders are to be found is created with a byte of content.
    ///
    /// Shared holders of an [`InheritableLease`] are not seen here either, so `false` says
    /// nothing about them. [`InheritableLease::open_existing`] with a zero wait tells.
    ///
    /// # Errors
    /// `Unsupported` for a file without content that nobody holds exclusively, and the
    /// errors of [`FileLock::is_held_exclusively`].
    pub fn is_held(dir: &Dir, name: &OsStr) -> Result<bool, LockError> {
        const OPERATION: &str = "lock::is_held";
        let file = open_probe(dir, name)?;
        if bars_reading(OPERATION, &file)? {
            return Ok(true);
        }
        if occupied_bytes(OPERATION, file.as_handle())? == 0 {
            return Err(LockError::Unsupported(
                "the question for shared holders requires a lock file with content",
            ));
        }
        Ok(!admits_read_cache(OPERATION, file.as_handle())?)
    }

    /// Release the lock and report a failure, which a drop does not.
    ///
    /// The lock file is closed in either case.
    ///
    /// # Errors
    /// `System` when the host does not confirm the release.
    pub fn release(self) -> Result<(), LockError> {
        self.file
            .unlock()
            .map_err(|source| SystemError::new("lock::release", source).into())
    }

    fn lock(file: File, mode: LockMode) -> Result<Self, LockError> {
        let attempt = match mode {
            LockMode::Shared => file.try_lock_shared(),
            LockMode::Exclusive => file.try_lock(),
        };
        match attempt {
            Ok(()) => Ok(Self { file }),
            Err(TryLockError::WouldBlock) => Err(LockError::Busy),
            Err(TryLockError::Error(source)) => {
                Err(SystemError::new("lock::try_acquire", source).into())
            }
        }
    }
}

impl Drop for FileLock {
    /// The host names no time for the release at closing, so the lock is released
    /// first. Closing the file covers a failure of the explicit release.
    fn drop(&mut self) {
        drop(self.file.unlock());
    }
}

impl AsHandle for FileLock {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

/// Open a lock file for a question. It excludes nobody who locks through this module.
fn open_probe(dir: &Dir, name: &OsStr) -> Result<File, DirError> {
    let request = OpenRequest {
        kind: Kind::File,
        desired_access: FILE_GENERIC_READ,
        share: SHARE_ALL,
        disposition: Disposition::Open,
    };
    open_component(dir.as_handle(), name, &request).map(File::from)
}

/// Whether an exclusive lock covers the first byte. The host checks the lock before the
/// end of the file, so an empty file answers too.
fn bars_reading(operation: &'static str, mut file: &File) -> Result<bool, SystemError> {
    let refused = match file.read(&mut [0]) {
        Ok(_) => return Ok(false),
        Err(error) => SystemError::new(operation, error),
    };
    if refused.code() == Some(ERROR_LOCK_VIOLATION) {
        Ok(true)
    } else {
        Err(refused)
    }
}

/// The space that the host has set aside for the content.
#[allow(unsafe_code)]
fn occupied_bytes(operation: &'static str, file: BorrowedHandle<'_>) -> Result<i64, SystemError> {
    // SAFETY: `FileStandardInfo` fills a `FILE_STANDARD_INFO`; the host writes its two
    // flags as zero or one.
    unsafe { query::<FILE_STANDARD_INFO>(operation, file, FileStandardInfo) }
        .map(|information| information.AllocationSize)
}

/// Ask the host for a read cache on the file and give it back. The host grants it only
/// while no byte of the content is locked.
fn admits_read_cache(
    operation: &'static str,
    file: BorrowedHandle<'_>,
) -> Result<bool, SystemError> {
    let file = reopen_overlapped(operation, file)?;
    let event = create_event(operation)?;
    match request_read_cache(operation, file.as_handle(), event.as_handle()) {
        Ok(()) => Ok(true),
        Err(error) if error.code() == Some(ERROR_OPLOCK_NOT_GRANTED) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Open the same file again for asynchronous requests, which the host demands for a cache.
#[allow(unsafe_code)]
fn reopen_overlapped(
    operation: &'static str,
    file: BorrowedHandle<'_>,
) -> Result<OwnedHandle, SystemError> {
    // SAFETY: the borrow keeps the original open for the call; the result is the failure
    // value or a new handle that nothing else owns.
    unsafe {
        own_handle(
            operation,
            ReOpenFile(
                file.as_raw_handle(),
                FILE_READ_ATTRIBUTES,
                SHARE_ALL,
                FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT,
            ),
        )
    }
}

/// Request a read cache. A granted one stays pending until it ends, so it is withdrawn
/// here before the buffers go. A refusal is the host's error.
#[allow(unsafe_code)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "the version and the size of the record are far below the limit of the type"
)]
fn request_read_cache(
    operation: &'static str,
    file: BorrowedHandle<'_>,
    event: BorrowedHandle<'_>,
) -> Result<(), SystemError> {
    let input = REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
        StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
        RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ,
        Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
    };
    let mut output = REQUEST_OPLOCK_OUTPUT_BUFFER::default();
    let mut state = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    let state = &raw mut state;
    // SAFETY: the borrows keep the handles open. The buffers and the state live until the
    // end of this function, which waits below for the end of a pending request.
    let answered = check(operation, unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_REQUEST_OPLOCK,
            (&raw const input).cast(),
            record_size::<REQUEST_OPLOCK_INPUT_BUFFER>(),
            (&raw mut output).cast(),
            record_size::<REQUEST_OPLOCK_OUTPUT_BUFFER>(),
            std::ptr::null_mut(),
            state,
        )
    });
    match answered {
        Err(error) if error.code() == Some(ERROR_IO_PENDING) => {}
        settled => return settled,
    }
    let mut bytes = 0;
    // SAFETY: the state belongs to the pending request on this handle. The wait returns only
    // when the host has finished with the buffers. A request that ended by itself has
    // nothing to cancel, and how a granted one ends does not change that it was granted.
    unsafe {
        CancelIoEx(file.as_raw_handle(), state);
        GetOverlappedResult(file.as_raw_handle(), state, &raw mut bytes, 1);
    }
    Ok(())
}

/// Repeat an attempt while the lock or its file is taken, for at most `wait`.
fn repeat_while_busy<T>(
    wait: Duration,
    attempt: impl Fn() -> Result<T, LockError>,
) -> Result<T, LockError> {
    let start = awake_clock()?;
    let mut pause = FIRST_PAUSE;
    loop {
        match attempt() {
            Err(LockError::Busy | LockError::Dir(DirError::Busy)) => {}
            settled => return settled,
        }
        let left = wait.saturating_sub(awake_clock()?.saturating_sub(start));
        if left.is_zero() {
            return Err(LockError::Timeout(wait));
        }
        std::thread::sleep(pause.min(left));
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

const fn content_access(mode: LockMode) -> u32 {
    match mode {
        LockMode::Shared => FILE_GENERIC_READ,
        LockMode::Exclusive => FILE_GENERIC_READ | FILE_GENERIC_WRITE,
    }
}

/// Open the lock file.
///
/// Deletion is not shared: a removed or renamed lock file would let a second
/// process lock a new file of the same name.
fn open_lock_file(
    dir: &Dir,
    name: &OsStr,
    mode: LockMode,
    disposition: Disposition<'_>,
) -> Result<File, DirError> {
    let request = OpenRequest {
        kind: Kind::File,
        desired_access: content_access(mode),
        share: FILE_SHARE_READ | FILE_SHARE_WRITE,
        disposition,
    };
    open_component(dir.as_handle(), name, &request).map(File::from)
}

/// Open the lock file, creating it when absent.
fn open_or_create(dir: &Dir, name: &OsStr, mode: LockMode) -> Result<File, LockError> {
    match open_lock_file(dir, name, mode, Disposition::Open) {
        Err(DirError::NotFound) => {}
        opened => return Ok(opened?),
    }
    let descriptor = inheriting_descriptor("lock::open_or_create")?;
    match open_lock_file(dir, name, mode, Disposition::CreateNew(&descriptor)) {
        // Another process created the file between the two opens.
        Err(DirError::AlreadyExists) => Ok(open_lock_file(dir, name, mode, Disposition::Open)?),
        created => Ok(created?),
    }
}

/// An admission that passes to a child process without a gap.
///
/// It is the share mode of the open file. The host keeps that with the file object behind
/// all inherited and duplicated handles, so the admission ends when the last of them has
/// closed and not with the process that opened it. The file can be neither removed nor
/// renamed meanwhile.
///
/// A child receives it through [`super::unit::StartRecord::inherited`], as a duplicate that
/// the holder makes with `as_handle().try_clone_to_owned()`. The child has it from its first
/// instruction, whether it knows of it or not. A child that takes announced objects with
/// [`super::handle::inherited_from_environment`] keeps the original open until it ends, so
/// dropping the taken handle does not end the admission early. A child whose own starts
/// inherit every inheritable handle passes the admission on.
///
/// Measured on Windows 11 build 26300: a third process stays refused after the first holder
/// has ended, until its child ends too. This holds for a sole holder and for several that
/// exclude writers together. A byte-range lock cannot carry an admission: it bars the child
/// with the inherited handle and ends with the process that took it. The tests
/// `opened_lease_passes_through_a_start_and_outlives_its_opener` and
/// `share_mode_passes_to_a_child_and_outlives_its_parent` hold both.
#[derive(Debug)]
pub struct InheritableLease {
    file: File,
}

impl InheritableLease {
    /// Open a file that exists with the share mode of the admission, waiting at most `wait`.
    ///
    /// `name` is a direct child of `dir` that serves only this purpose; the set-up creates
    /// it. An exclusive holder reads and writes and shares nothing. Shared holders read and
    /// share reading only, so they admit each other and exclude every writer. A zero wait
    /// tries once.
    ///
    /// A share mode judges every open for content, not only those of this module. Another
    /// program that reads the file keeps an exclusive holder out, and one that writes it a
    /// shared holder too. The file must not also serve as a [`FileLock`]: a shared holder of
    /// one admits a shared holder of the other.
    ///
    /// # Errors
    /// `Dir(NotFound)` for an absent name, at once; `Timeout` while an incompatible open
    /// lasts; other `Dir` errors; `System` for the clock.
    pub fn open_existing(
        dir: &Dir,
        name: &OsStr,
        mode: LockMode,
        wait: Duration,
    ) -> Result<Self, LockError> {
        let request = OpenRequest {
            kind: Kind::File,
            desired_access: content_access(mode),
            share: match mode {
                LockMode::Shared => FILE_SHARE_READ,
                LockMode::Exclusive => 0,
            },
            disposition: Disposition::Open,
        };
        repeat_while_busy(wait, || {
            let file = open_component(dir.as_handle(), name, &request)?;
            Ok(Self { file: file.into() })
        })
    }

    /// Refuse to turn a file that is open already into an admission.
    ///
    /// The refusal closes `file`. The vendor documents no query for the share mode of an
    /// open file, so nothing shows that this one excludes anybody.
    /// [`InheritableLease::open_existing`] opens the file itself and can promise it.
    ///
    /// # Errors
    /// `Unsupported` as a standing refusal.
    pub fn hold(file: File) -> Result<Self, LockError> {
        drop(file);
        Err(LockError::Unsupported(
            "an inheritable lease requires a file whose share mode the host shows",
        ))
    }
}

impl AsHandle for InheritableLease {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

#[cfg(test)]
mod tests {
    use super::{FileLock, InheritableLease, LockError, LockMode};
    use crate::platform::NameRefusal;
    use crate::platform::dir::{Dir, DirError};
    use crate::platform::handle::inherited_from_environment;
    use crate::platform::process::{ProcessState, process_identity};
    use crate::platform::unit::{
        OwnerExit, StartOptions, StartRecord, Stream, Wait, spawn, spawn_with_options, test_role,
    };
    use std::ffi::OsStr;
    use std::fs::{self, File, TryLockError};
    use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_LOCK_VIOLATION, ERROR_NOT_LOCKED, ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    const NAME: &str = "state.lock";
    const ROLE_ENV: &str = "SUPERLOOP_LOCK_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);
    /// Files of the lease test, relative to the working directory of its processes.
    const LEASE: &str = "lease";
    const RANGED: &str = "ranged";
    const SHARED_HOLDER: &str = "shared-holder";
    const SOLE_HOLDER: &str = "sole-holder";
    const SHARED_OPENER: &str = "shared-opener";
    const SOLE_OPENER: &str = "sole-opener";
    const LOCK_SHARED: &str = "lock-shared";
    const LOCK_SOLE: &str = "lock-sole";

    /// The directory is dropped before the folder that it holds.
    fn held() -> (tempfile::TempDir, Dir) {
        let root = tempfile::tempdir().expect("temporary folder");
        let dir = Dir::open_root(root.path()).expect("held folder");
        (root, dir)
    }

    fn attempt(dir: &Dir, mode: LockMode) -> Result<FileLock, LockError> {
        FileLock::try_acquire(dir, OsStr::new(NAME), mode)
    }

    /// ´test:unit:lock-file-admits-many-readers-or-one-writer´
    #[test]
    fn lock_file_admits_many_readers_or_one_writer() {
        let (_root, dir) = held();
        let first = attempt(&dir, LockMode::Shared).expect("first reader");
        let second = attempt(&dir, LockMode::Shared).expect("second reader");
        assert!(matches!(
            attempt(&dir, LockMode::Exclusive),
            Err(LockError::Busy)
        ));
        drop(first);
        assert!(matches!(
            attempt(&dir, LockMode::Exclusive),
            Err(LockError::Busy)
        ));
        drop(second);
        let writer = attempt(&dir, LockMode::Exclusive).expect("writer");
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            assert!(matches!(attempt(&dir, mode), Err(LockError::Busy)));
        }
        drop(writer);
        attempt(&dir, LockMode::Shared).expect("reader after the writer");
    }

    /// ´test:unit:lock-wait-ends-with-a-named-timeout´
    #[test]
    fn lock_wait_ends_with_a_named_timeout() {
        let (_root, dir) = held();
        let _writer = attempt(&dir, LockMode::Exclusive).expect("writer");
        let wait = Duration::from_millis(60);
        let start = Instant::now();
        assert!(matches!(
            FileLock::acquire(&dir, OsStr::new(NAME), LockMode::Shared, wait),
            Err(LockError::Timeout(waited)) if waited == wait
        ));
        // Half the wait leaves room for the resolution of the two clocks.
        assert!(start.elapsed() >= wait / 2);
    }

    /// ´test:unit:lock-wait-succeeds-after-a-release´
    #[test]
    fn lock_wait_succeeds_after_a_release() {
        let (_root, dir) = held();
        let writer = attempt(&dir, LockMode::Exclusive).expect("writer");
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                drop(writer);
            });
            FileLock::acquire(
                &dir,
                OsStr::new(NAME),
                LockMode::Exclusive,
                Duration::from_secs(30),
            )
            .expect("lock after the release");
        });
    }

    /// ´test:unit:free-lock-is-taken-without-any-wait´
    #[test]
    fn free_lock_is_taken_without_any_wait() {
        let (_root, dir) = held();
        FileLock::acquire(&dir, OsStr::new(NAME), LockMode::Exclusive, Duration::ZERO)
            .expect("free lock");
    }

    /// ´test:unit:held-lock-file-keeps-its-name´
    #[test]
    fn held_lock_file_keeps_its_name() {
        let (root, dir) = held();
        let path = root.path().join(NAME);
        let lock = attempt(&dir, LockMode::Shared).expect("reader");
        fs::remove_file(&path).expect_err("a held lock file cannot be removed");
        fs::rename(&path, root.path().join("moved")).expect_err("nor renamed");
        assert!(path.exists());
        drop(lock);
        assert!(path.exists(), "the release leaves the file in place");
        fs::remove_file(&path).expect("a free lock file can be removed");
    }

    /// ´test:unit:lock-name-is-one-plain-component´
    #[test]
    fn lock_name_is_one_plain_component() {
        let (root, dir) = held();
        fs::create_dir(root.path().join("below")).expect("folder");
        assert!(matches!(
            FileLock::try_acquire(&dir, OsStr::new("below\\state.lock"), LockMode::Shared),
            Err(LockError::Dir(DirError::NameRefused(
                NameRefusal::Character('\\')
            )))
        ));
        assert!(!root.path().join("below").join(NAME).exists());
        assert!(matches!(
            FileLock::try_acquire(&dir, OsStr::new("below"), LockMode::Shared),
            Err(LockError::Dir(DirError::KindMismatch))
        ));
    }

    /// ´test:unit:inheritable-lease-is-refused-by-name´
    #[test]
    fn inheritable_lease_is_refused_by_name() {
        let file = tempfile::tempfile().expect("file");
        let refusal = InheritableLease::hold(file).expect_err("standing refusal");
        assert!(matches!(refusal, LockError::Unsupported(_)));
        assert!(refusal.to_string().starts_with("host-unsupported: "));
    }

    /// ´test:unit:existing-lock-form-never-creates-the-file´
    #[test]
    fn existing_lock_form_never_creates_the_file() {
        let (root, dir) = held();
        let name = OsStr::new(NAME);
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            for refused in [
                FileLock::try_acquire_existing(&dir, name, mode),
                // A wait for the absent file would end with a timeout.
                FileLock::acquire_existing(&dir, name, mode, Duration::from_millis(60)),
            ] {
                assert!(matches!(refused, Err(LockError::Dir(DirError::NotFound))));
            }
            assert!(!root.path().join(NAME).exists());
        }
        // The creating form shows that the folder admits the file.
        drop(attempt(&dir, LockMode::Shared).expect("created lock"));
        assert!(root.path().join(NAME).exists());
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            FileLock::try_acquire_existing(&dir, name, mode).expect("existing file");
            FileLock::acquire_existing(&dir, name, mode, Duration::ZERO).expect("existing file");
        }
    }

    /// ´test:unit:existing-lock-form-meets-the-creating-form´
    #[test]
    fn existing_lock_form_meets_the_creating_form() {
        let (_root, dir) = held();
        let name = OsStr::new(NAME);
        let writer = attempt(&dir, LockMode::Exclusive).expect("writer");
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            assert!(matches!(
                FileLock::try_acquire_existing(&dir, name, mode),
                Err(LockError::Busy)
            ));
        }
        let wait = Duration::from_millis(60);
        assert!(matches!(
            FileLock::acquire_existing(&dir, name, LockMode::Shared, wait),
            Err(LockError::Timeout(waited)) if waited == wait
        ));
        drop(writer);
        let _reader =
            FileLock::try_acquire_existing(&dir, name, LockMode::Shared).expect("first reader");
        attempt(&dir, LockMode::Shared).expect("second reader");
        assert!(matches!(
            attempt(&dir, LockMode::Exclusive),
            Err(LockError::Busy)
        ));
    }

    /// ´test:unit:released-lock-is-free-at-once´
    #[test]
    fn released_lock_is_free_at_once() {
        let (_root, dir) = held();
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            let lock = attempt(&dir, mode).expect("lock");
            assert!(matches!(
                attempt(&dir, LockMode::Exclusive),
                Err(LockError::Busy)
            ));
            lock.release().expect("release");
            attempt(&dir, LockMode::Exclusive).expect("lock after the release");
        }
    }

    /// Both answers for the lock file of [`held`].
    fn questions(dir: &Dir) -> (bool, Result<bool, LockError>) {
        let name = OsStr::new(NAME);
        let exclusively = FileLock::is_held_exclusively(dir, name).expect("answer");
        (exclusively, FileLock::is_held(dir, name))
    }

    /// ´test:unit:held-question-sees-both-modes-and-takes-nothing´
    #[test]
    fn held_question_sees_both_modes_and_takes_nothing() {
        let (root, dir) = held();
        let name = OsStr::new(NAME);
        for absent in [
            FileLock::is_held_exclusively(&dir, name),
            FileLock::is_held(&dir, name),
        ] {
            assert!(matches!(absent, Err(LockError::Dir(DirError::NotFound))));
        }
        let path = root.path().join(NAME);
        assert!(!path.exists(), "a question creates nothing");
        fs::write(&path, "content").expect("file");
        assert!(matches!(questions(&dir), (false, Ok(false))));
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            let lock = attempt(&dir, mode).expect("free after the questions");
            for _ in 0..2 {
                let (exclusively, either) = questions(&dir);
                assert_eq!(exclusively, mode == LockMode::Exclusive);
                assert!(either.expect("answer"), "{mode:?}");
            }
            // An open file alone is no lock.
            let _open = ranged(&path);
            lock.release().expect("release");
            assert!(matches!(questions(&dir), (false, Ok(false))));
        }
        let first = attempt(&dir, LockMode::Shared).expect("first reader");
        let second = attempt(&dir, LockMode::Shared).expect("second reader");
        drop(first);
        assert!(matches!(questions(&dir), (false, Ok(true))));
        drop(second);
        assert!(matches!(questions(&dir), (false, Ok(false))));
    }

    /// The host shows no shared lock in an empty file, so an answer would call it free.
    /// ´test:unit:held-question-refuses-an-empty-file-without-exclusive-holder´
    #[test]
    fn held_question_refuses_an_empty_file_without_exclusive_holder() {
        let (_root, dir) = held();
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            let lock = attempt(&dir, mode).expect("created lock");
            let (exclusively, either) = questions(&dir);
            assert_eq!(exclusively, mode == LockMode::Exclusive);
            if exclusively {
                assert!(either.expect("answer"));
            } else {
                assert!(matches!(either, Err(LockError::Unsupported(_))));
            }
            drop(lock);
            assert!(matches!(
                questions(&dir),
                (false, Err(LockError::Unsupported(_)))
            ));
        }
    }

    /// A trial lock in place of a question would make some of the attempts fail.
    /// ´test:unit:held-question-disturbs-no-attempt-at-the-lock´
    #[test]
    fn held_question_disturbs_no_attempt_at_the_lock() {
        let (root, dir) = held();
        fs::write(root.path().join(NAME), "content").expect("file");
        let done = AtomicBool::new(false);
        let asked = AtomicU32::new(0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let dir = Dir::open_root(root.path()).expect("second hold");
                while !done.load(Ordering::Relaxed) {
                    questions(&dir).1.expect("answer");
                    asked.fetch_add(1, Ordering::Relaxed);
                }
            });
            let start = Instant::now();
            let (mut attempts, mut refused) = (0, 0);
            while (attempts < 500 || asked.load(Ordering::Relaxed) < 500)
                && start.elapsed() < PATIENCE
            {
                attempts += 1;
                refused += u32::from(attempt(&dir, LockMode::Exclusive).is_err());
            }
            // Set before any assertion, so that a failure does not leave the thread asking.
            done.store(true, Ordering::Relaxed);
            assert_eq!(refused, 0, "of {attempts}");
            assert!(asked.load(Ordering::Relaxed) >= 500, "too few questions");
        });
    }

    /// ´test:unit:held-question-sees-the-lock-of-another-process´
    #[test]
    fn held_question_sees_the_lock_of_another_process() {
        for holder in [LOCK_SHARED, LOCK_SOLE] {
            let (root, dir) = held();
            fs::write(root.path().join(NAME), "content").expect("file");
            let mut unit = spawn(StartRecord {
                directory: root.path().to_owned(),
                stdin: Stream::Pipe,
                stdout: Stream::Pipe,
                ..role(holder)
            })
            .expect("holder");
            heir_report(unit.stdout.take().expect("pipe"));
            let (exclusively, either) = questions(&dir);
            assert_eq!(exclusively, holder == LOCK_SOLE);
            assert!(either.expect("answer"), "{holder}");
            assert!(unit.end(1, PATIENCE).expect("end"));
            admission("the lock ends with its process", || {
                matches!(questions(&dir), (false, Ok(false)))
            });
        }
    }

    /// ´test:unit:opened-lease-names-its-share-mode´
    #[test]
    fn opened_lease_names_its_share_mode() {
        let (root, dir) = held();
        let name = OsStr::new(LEASE);
        let path = root.path().join(LEASE);
        let open = |mode| InheritableLease::open_existing(&dir, name, mode, Duration::ZERO);
        for mode in [LockMode::Shared, LockMode::Exclusive] {
            // A wait for the absent file would end with a timeout.
            let absent =
                InheritableLease::open_existing(&dir, name, mode, Duration::from_millis(60));
            assert!(matches!(absent, Err(LockError::Dir(DirError::NotFound))));
        }
        assert!(!path.exists());
        fs::write(&path, "content").expect("file");

        let first = open(LockMode::Shared).expect("first holder");
        let second = open(LockMode::Shared).expect("second holder");
        assert_excluded(&path, "shared holders exclude writers");
        // They hold no lock, so a question about one does not see them.
        for held in [
            FileLock::is_held_exclusively(&dir, name),
            FileLock::is_held(&dir, name),
        ] {
            assert!(!held.expect("answer"));
        }
        assert!(matches!(
            open(LockMode::Exclusive),
            Err(LockError::Timeout(_))
        ));
        assert_eq!(fs::read(&path).expect("readers pass"), b"content");
        drop(first);
        assert!(matches!(
            open(LockMode::Exclusive),
            Err(LockError::Timeout(_))
        ));
        fs::remove_file(&path).expect_err("a held file keeps its name");
        drop(second);

        let sole = open(LockMode::Exclusive).expect("sole holder");
        assert!(matches!(open(LockMode::Shared), Err(LockError::Timeout(_))));
        assert_excluded(&path, "a sole holder excludes everybody");
        File::open(&path).expect_err("readers too");
        // A question about a byte-range lock gets no answer that calls this file free.
        assert!(matches!(
            FileLock::is_held_exclusively(&dir, name),
            Err(LockError::Dir(DirError::Busy))
        ));
        let copy = sole.as_handle().try_clone_to_owned().expect("duplicate");
        drop(sole);
        assert_excluded(&path, "a duplicate carries the admission");
        drop(copy);
        open(LockMode::Exclusive).expect("free after the last handle");
    }

    /// ´test:unit:failed-release-is-reported-and-closes-the-file´
    #[test]
    fn failed_release_is_reported_and_closes_the_file() {
        let (root, dir) = held();
        let lock = attempt(&dir, LockMode::Exclusive).expect("lock");
        lock.file.unlock().expect("lock taken away");
        let Err(LockError::System(error)) = lock.release() else {
            panic!("the host has no lock to release");
        };
        assert_eq!(error.operation(), "lock::release");
        assert_eq!(error.code(), Some(ERROR_NOT_LOCKED));
        fs::remove_file(root.path().join(NAME)).expect("the file is closed");
    }

    /// Open a file as one of several holders that exclude writers, or as the only one.
    fn leased(path: &Path, mode: LockMode) -> io::Result<File> {
        let shared = mode == LockMode::Shared;
        File::options()
            .read(true)
            .write(!shared)
            .share_mode(if shared { FILE_SHARE_READ } else { 0 })
            .open(path)
    }

    fn ranged(path: &Path) -> File {
        File::options()
            .read(true)
            .write(true)
            .open(path)
            .expect("shared open")
    }

    /// The host admits neither a sole holder nor a writer that itself shares everything.
    fn assert_excluded(path: &Path, context: &str) {
        for refused in [
            leased(path, LockMode::Exclusive),
            File::options().write(true).open(path),
        ] {
            assert_eq!(
                refused
                    .expect_err(context)
                    .raw_os_error()
                    .map(i32::cast_unsigned),
                Some(ERROR_SHARING_VIOLATION),
                "{context}"
            );
        }
    }

    /// Repeat an attempt until it succeeds. The host names no time for a release.
    fn admission(context: &str, attempt: impl Fn() -> bool) {
        let start = Instant::now();
        while !attempt() {
            assert!(start.elapsed() < PATIENCE, "{context}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A record that runs [`lease_role`] of this test program.
    fn role(name: &str) -> StartRecord {
        test_role(concat!(module_path!(), "::lease_role"), ROLE_ENV, name)
    }

    /// Processes of the lease test.
    ///
    /// ´test:unit:lease-role´
    #[test]
    #[ignore = "the lease test of this module starts it as its processes"]
    fn lease_role() {
        let Some(name) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        match name.to_str().expect("role") {
            holder @ (SHARED_HOLDER | SOLE_HOLDER) => {
                let mode = if holder == SHARED_HOLDER {
                    LockMode::Shared
                } else {
                    LockMode::Exclusive
                };
                let lease = leased(Path::new(LEASE), mode).expect("lease");
                let range = ranged(Path::new(RANGED));
                range.try_lock().expect("range lock");
                let program = std::env::current_exe().expect("test program");
                // The library passes a standard stream as an inheritable duplicate.
                // The heir shares the outer unit and therefore outlives this process.
                let mut command = Command::new(program);
                command
                    .args(role("heir").arguments)
                    .env(ROLE_ENV, "heir")
                    .stdin(Stdio::from(range))
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::from(lease));
                let heir = command.spawn().expect("heir");
                io::stdin().read_line(&mut String::new()).expect("go");
                // The command keeps this process's own handles open until here.
                drop((heir, command));
            }
            opener @ (SHARED_OPENER | SOLE_OPENER) => {
                let mode = if opener == SHARED_OPENER {
                    LockMode::Shared
                } else {
                    LockMode::Exclusive
                };
                let folder = std::env::current_dir().expect("folder");
                let dir = Dir::open_root(&folder).expect("held folder");
                let lease =
                    InheritableLease::open_existing(&dir, OsStr::new(LEASE), mode, Duration::ZERO)
                        .expect("lease");
                let output = io::stdout().as_handle().try_clone_to_owned();
                let record = StartRecord {
                    directory: folder,
                    inherited: vec![lease.as_handle().try_clone_to_owned().expect("duplicate")],
                    stdout: Stream::Handle(output.expect("output")),
                    ..role("announced-heir")
                };
                let options = StartOptions {
                    on_owner_exit: OwnerExit::Survive,
                    announce_inherited: true,
                    ..StartOptions::default()
                };
                let heir = spawn_with_options(record, options).expect("heir");
                io::stdin().read_line(&mut String::new()).expect("go");
                drop((heir, lease));
            }
            "announced-heir" => {
                let taken = inherited_from_environment().expect("announced lease");
                assert_eq!(taken.len(), 1);
                // The original stays open, so this does not end the admission.
                drop(taken);
                writeln!(io::stdout(), "\nheir {} 0", std::process::id()).expect("report");
                std::thread::sleep(PATIENCE * 4);
            }
            holder @ (LOCK_SHARED | LOCK_SOLE) => {
                let mode = if holder == LOCK_SHARED {
                    LockMode::Shared
                } else {
                    LockMode::Exclusive
                };
                let folder = std::env::current_dir().expect("folder");
                let dir = Dir::open_root(&folder).expect("held folder");
                let _lock = attempt(&dir, mode).expect("lock");
                writeln!(io::stdout(), "\nheir {} 0", std::process::id()).expect("report");
                std::thread::sleep(PATIENCE * 4);
            }
            "heir" => {
                let read = io::stdin().read(&mut [0]);
                let code = read.err().and_then(|error| error.raw_os_error());
                // The harness can leave an unfinished line before the report.
                writeln!(
                    io::stdout(),
                    "\nheir {} {}",
                    std::process::id(),
                    code.unwrap_or(0)
                )
                .expect("report");
                std::thread::sleep(PATIENCE * 4);
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    /// The heir's process identifier and the error code of its read in the locked
    /// range. The stream is read to its end so that no writer meets a closed pipe.
    fn heir_report(stream: File) -> (u32, u32) {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if let Some(report) = line.strip_prefix("heir ") {
                    // The receiver is gone when the deadline has failed the test.
                    drop(sender.send(report.to_owned()));
                }
            }
        });
        let report = receiver.recv_timeout(PATIENCE).expect("heir report");
        let (process_id, code) = report.split_once(' ').expect("two values");
        (
            process_id.parse().expect("process identifier"),
            code.parse().expect("error code"),
        )
    }

    /// Holds the measured behaviour that [`InheritableLease`] names. The range lock
    /// beside the share mode is the counter-example that ends with its process.
    /// ´test:unit:share-mode-passes-to-a-child-and-outlives-its-parent´
    #[test]
    fn share_mode_passes_to_a_child_and_outlives_its_parent() {
        for (holder, further_holders) in [(SOLE_HOLDER, false), (SHARED_HOLDER, true)] {
            assert_lease_passes(holder, further_holders);
        }
    }

    /// The operation that opens the file, a start of this layer and an heir that takes the
    /// announced objects, from end to end.
    /// ´test:unit:opened-lease-passes-through-a-start-and-outlives-its-opener´
    #[test]
    fn opened_lease_passes_through_a_start_and_outlives_its_opener() {
        for (opener, further_holders) in [(SOLE_OPENER, false), (SHARED_OPENER, true)] {
            let (root, dir) = held();
            let lease = root.path().join(LEASE);
            fs::write(&lease, "content").expect("file");
            let shared = || {
                InheritableLease::open_existing(
                    &dir,
                    OsStr::new(LEASE),
                    LockMode::Shared,
                    Duration::ZERO,
                )
            };
            let mut unit = spawn(StartRecord {
                directory: root.path().to_owned(),
                stdin: Stream::Pipe,
                stdout: Stream::Pipe,
                ..role(opener)
            })
            .expect("opener");
            let (heir, _) = heir_report(unit.stdout.take().expect("pipe"));
            assert_ne!(heir, unit.process_id());
            assert_excluded(&lease, "the opener and its heir live");

            let mut go = unit.stdin.take().expect("pipe");
            go.write_all(b"\n").expect("go");
            assert_eq!(
                unit.wait(Some(PATIENCE)).expect("wait"),
                Wait::Exited(0),
                "the opener ends"
            );
            assert_excluded(&lease, "the heir alone carries the lease");
            assert_eq!(shared().is_ok(), further_holders);
            assert!(matches!(process_identity(heir), ProcessState::Live(_)));

            assert!(unit.end(1, PATIENCE).expect("end"));
            InheritableLease::open_existing(&dir, OsStr::new(LEASE), LockMode::Exclusive, PATIENCE)
                .expect("the lease ends with the heir");
        }
    }

    fn assert_lease_passes(holder: &str, further_holders: bool) {
        let root = tempfile::tempdir().expect("temporary folder");
        let (lease, range) = (root.path().join(LEASE), root.path().join(RANGED));
        for path in [&lease, &range] {
            fs::write(path, "content").expect("file");
        }
        let mut unit = spawn(StartRecord {
            directory: root.path().to_owned(),
            stdin: Stream::Pipe,
            stdout: Stream::Pipe,
            ..role(holder)
        })
        .expect("holder");
        let (heir, read_code) = heir_report(unit.stdout.take().expect("pipe"));
        let heir_lives = || matches!(process_identity(heir), ProcessState::Live(_));

        assert_excluded(&lease, "the holder and its heir live");
        assert!(matches!(
            ranged(&range).try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        assert_eq!(
            read_code, ERROR_LOCK_VIOLATION,
            "a range lock bars the inherited handle"
        );

        let mut go = unit.stdin.take().expect("pipe");
        go.write_all(b"\n").expect("go");
        assert_eq!(
            unit.wait(Some(PATIENCE)).expect("wait"),
            Wait::Exited(0),
            "the holder ends"
        );
        assert_excluded(&lease, "the heir alone carries the lease");
        admission("a range lock ends with its process", || {
            ranged(&range).try_lock().is_ok()
        });
        assert_excluded(&lease, "the lease outlasts the range lock");
        assert_eq!(leased(&lease, LockMode::Shared).is_ok(), further_holders);
        assert!(heir_lives(), "every answer fell into the heir's life");

        assert!(unit.end(1, PATIENCE).expect("end"));
        assert!(!heir_lives());
        admission("the lease ends with the heir", || {
            leased(&lease, LockMode::Exclusive).is_ok()
        });
    }
}
