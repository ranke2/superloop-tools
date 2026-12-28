//! Atomic publication beneath a held directory, and moves between two of them.

use std::ffi::OsStr;
use std::io::Write as _;
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_0,
    FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FileProcessIdsUsingFileInformation,
    FileRenameInformationEx, NtQueryInformationFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_LOCK_VIOLATION,
    ERROR_NOT_SAME_DEVICE, ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_READONLY, FILE_BASIC_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileBasicInfo,
    FlushFileBuffers, READ_CONTROL, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::access::{AccessError, AccessPolicy, create_new_with, verify_exact};
use super::clock::awake_clock;
use super::dir::{
    Dir, DirError, Disposition, FileIdentity, Kind, OpenRequest, identity, link_count,
    open_component, query,
};
use super::ffi::{check, record_size, wide};
use super::{Durability, SystemError, validate_component};

/// Tries before a held object is reported as [`PublishError::Busy`].
const ATTEMPTS: u32 = 10;
/// Pause after the first try. It doubles up to [`LONGEST_PAUSE`], so all pauses
/// of one step together stay below one second.
const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_millis(100);

/// Rights that every rename needs on the object.
const RENAMING: u32 = DELETE | FILE_READ_ATTRIBUTES;
/// Every other process may read, write, rename and delete.
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Number of the host's own process, in which the kernel holds files.
const SYSTEM_PROCESS: usize = 4;

/// Operations of a failed flush. Callers compare the texts, so they stay as they are.
const FLUSH_BEFORE: &str = "publish::flush_before_rename";
const FLUSH_AFTER: &str = "publish::flush_after_rename";

/// What happens when the final name is taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Existing {
    /// Readers see the complete old or the complete new object.
    Replace,
    /// The publication fails and the existing object stays untouched.
    Refuse,
}

impl Existing {
    /// The part of the host's rename that this choice decides.
    const fn flags(self) -> u32 {
        match self {
            Self::Replace => FILE_RENAME_REPLACE_IF_EXISTS,
            Self::Refuse => 0,
        }
    }
}

/// Why nothing was published or moved. The object stays under its earlier name,
/// except where [`PublishError::is_unsettled`] is true.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublishError {
    /// The final name is taken and replacing was not allowed. The comparison
    /// ignores case, as the host does.
    #[error("the final name is taken")]
    Exists,
    /// Another process kept the staged or final object in use through every
    /// attempt. Running programs and directories with open files end here, and so
    /// does a final file that the host's own process holds (see [`publish`]).
    #[error("another process holds the object after {attempts} attempts")]
    Busy { attempts: u32 },
    /// The two directories of a move lie on different volumes. Nothing is copied
    /// instead.
    #[error("the source and the target lie on different volumes")]
    CrossVolume,
    /// Another object than the expected one stands under the source name.
    #[error("the object under the source name is not the expected one")]
    Changed,
    /// Another name reaches the content of a file that is moved under a demanded rule.
    #[error("the file has several names")]
    SeveralNames,
    /// A durable move needs the right to write the object, which the caller lacks or
    /// a read-only attribute withholds.
    #[error("the object cannot be opened for the write-through of a durable move")]
    FlushDenied,
    /// The staged file was not created with its rule, or a moved object does not
    /// carry the demanded one.
    #[error(transparent)]
    Access(#[from] AccessError),
    #[error(transparent)]
    Dir(#[from] DirError),
    #[error(transparent)]
    System(#[from] SystemError),
}

impl PublishError {
    /// Whether the rename took place and only a flush after it failed.
    ///
    /// The object then has its final name, and the requested write-through is not
    /// established. For every other error the object stands where it was.
    #[must_use]
    pub fn is_unsettled(&self) -> bool {
        matches!(self, Self::System(error) if error.operation() == FLUSH_AFTER)
    }
}

/// Write a new sibling that carries its final access rule from its first moment.
///
/// The file is a direct child of `dir` and is closed on return, ready for
/// [`publish`], which keeps the rule. Content is not flushed here; a durable
/// publication flushes it.
///
/// # Errors
/// `Access` when the file is not created, with `Dir(AlreadyExists)` inside it when
/// the staged name is taken; an existing file is never written. `System` when
/// writing fails; the incomplete file is then removed if the host allows it, and a
/// leftover keeps its staged name.
pub fn stage(
    dir: &Dir,
    staged: &OsStr,
    bytes: &[u8],
    policy: &AccessPolicy,
) -> Result<(), PublishError> {
    let mut file = create_new_with(dir, staged, policy)?;
    let written = file.write_all(bytes);
    drop(file);
    written.map_err(|source| {
        // The write failure is the cause to report; the removal is cleanup.
        drop(dir.remove(staged, Kind::File));
        SystemError::new("publish::stage", source).into()
    })
}

/// Give a finished sibling its final name.
///
/// `staged` and `target` are direct children of `dir`, so source and target share
/// one volume. `dir` is held with [`super::dir::Access::Write`]. The staged object
/// is opened without following links and renamed by its handle. It keeps its own
/// access rule. A final name that is a link is replaced itself, not its target.
///
/// A directory can be published with [`Existing::Refuse`] only. The caller closes
/// its own handles on that directory and on everything below it first: a held
/// [`Dir`] excludes the rename, and the host does not rename a directory with open
/// files.
///
/// Readers that opened the old file with shared deletion keep reading the old
/// content. A program that holds it without sharing deletion prevents the
/// replacement, which then ends in `Busy`. A running program at the final name cannot be replaced: stop it first.
/// A read-only file at the final name is not replaced either; [`replace_read_only`] does that.
///
/// The host's own process can hold a file that was published shortly before. The host
/// then refuses to replace it with the code of a missing right, although every open of
/// the file succeeds, also one that shares nothing. This ends in `Busy` as well: the
/// final file stays complete, and a later publication succeeds.
///
/// Measured on Windows 11 build 26300 with sixteen threads that each replaced one file
/// of their own with write-through on a loaded machine:
/// - The hold came up between once in two thousand and once in half a million
///   replacements in the runs that met it. A run of about a quarter of a million
///   replacements met none, so a run without a hold does not show that the cause is gone.
/// - It lasted from seven seconds to almost twelve minutes in these runs, and about 22
///   minutes in the longest case, which another program met on the same build. It always
///   ended by itself, also minutes after the load had stopped. The pause between the
///   attempts, from a tenth of a second to a minute, made no difference. In one run nine
///   files were held from different moments on and became free at almost the same time.
///   The call does not wait that long; a caller that must get through repeats it with
///   [`repeat_while_busy`].
/// - The refusal belongs to the final file: every staged file was refused there and
///   accepted under a free name. A rename without the POSIX flag, a flush and a rewrite
///   of the final file, each tried once, did not end it.
/// - The list of processes that use the file named the host's process in every refused
///   case and nobody for a file that could be replaced. The vendor reserves that list
///   for the system, so it only names a refusal and permits nothing. Without an answer
///   the host's code stays.
/// - Which part of the host holds the file is unknown. Open readers and writers that
///   share deletion, mapped data, locked ranges and other names of the file do not
///   prevent a replacement.
///
/// A missing right stays a `System` error. So does a hold on a final file that the caller
/// may not open for writing, because it looks like a read-only file.
///
/// With `durable`, the object is flushed before the rename and once more after it,
/// which requests that the renamed entry is written through. The result is then
/// [`Durability::Requested`] and never more. For a directory the flush covers the
/// directory itself; the writer flushes the files below it. Without `durable` the
/// result is [`Durability::NotRequested`].
///
/// The call can sleep between attempts, for less than one second per step.
///
/// # Errors
/// `Exists`, `Busy` after a bounded number of attempts, `Dir` for the staged
/// object or for a final name of the wrong form or kind, or `System`. A failed
/// durability request is an error, not a weaker success: the operation
/// `publish::flush_before_rename` left the final name untouched, and
/// `publish::flush_after_rename` failed when the rename had taken place, which
/// [`PublishError::is_unsettled`] tells apart.
pub fn publish(
    dir: &Dir,
    staged: &OsStr,
    target: &OsStr,
    existing: Existing,
    durable: bool,
) -> Result<Durability, PublishError> {
    // The rename interface takes the text as it is: a colon would name a stream
    // and a separator would leave the directory.
    validate_component(target).map_err(DirError::from)?;
    let access = RENAMING | if durable { FILE_WRITE_DATA } else { 0 };
    let (object, kind) = with_attempts(|| open_staged(dir, staged, existing, access, SHARE_ALL))?;
    if durable {
        flush(FLUSH_BEFORE, object.as_handle())?;
    }
    with_attempts(|| {
        rename(
            object.as_handle(),
            dir.as_handle(),
            target,
            existing.flags(),
        )
        .map_err(|error| refusal(error, dir, target, existing, kind))
    })?;
    if durable {
        flush(FLUSH_AFTER, object.as_handle())?;
        return Ok(Durability::Requested);
    }
    Ok(Durability::NotRequested)
}

/// Replace a protected file by a finished sibling that is protected as well.
///
/// Protected means the read-only attribute, which [`publish`] never overrides. The staged
/// file gets the attribute first and is then renamed over the final name, and the rename
/// itself overrides the attribute of the old file. That attribute is never taken off, so at
/// every moment a complete and protected file has the final name. The published file is
/// always read-only, also when the staged or the old one was not, and a free final name is
/// simply taken. Everything else about the two names, the access rule, links and open
/// readers is as in [`publish`]; a second name of the old file keeps its content and its
/// attribute.
///
/// An interruption or a refusal leaves the final file as it was and the staged file under
/// its name, possibly read-only. The same call can be repeated with it, also through
/// [`repeat_while_busy`]; [`Dir::remove`] deletes it.
///
/// Nothing is flushed, because the host does not open a read-only file for writing. A
/// caller that needs the write-through flushes the content when it writes the staged file
/// and calls [`request_directory_flush`] afterwards. [`stage`] does not do the first, and
/// neither request covers an attribute that this call sets.
///
/// The host demands the right to write the attributes of the old file, besides the right to
/// delete it. The attribute hides whether a running program prevents the replacement, so
/// every process that uses the final file counts as a holder when the host denies the
/// rename although both rights are there. A mere reader is then named `Busy` too if the
/// denial had a cause at the staged file.
///
/// Measured on Windows 11 build 26300: the host replaces a read-only file in this way, also
/// under an open reader, and refuses it for a running program, for a holder that does not
/// share deletion and without the right to write the attributes.
///
/// # Errors
/// `Busy` after a bounded number of attempts, `Dir` for the staged object or for a final
/// name of the wrong form or kind, or `System`, also for a missing right.
pub fn replace_read_only(dir: &Dir, staged: &OsStr, target: &OsStr) -> Result<(), PublishError> {
    // As in `publish`: the rename interface takes the text as it is.
    validate_component(target).map_err(DirError::from)?;
    let access = RENAMING | FILE_WRITE_ATTRIBUTES;
    let (object, _) =
        with_attempts(|| open_staged(dir, staged, Existing::Replace, access, SHARE_ALL))?;
    let object = object.as_handle();
    protect(object)?;
    let flags = Existing::Replace.flags() | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
    with_attempts(|| {
        rename(object, dir.as_handle(), target, flags)
            .map_err(|error| protected_refusal(error, dir, target))
    })
}

/// Move one object from a held directory into another one on the same volume.
///
/// `name` is a direct child of `from`, and `target` becomes one of `to`. Both
/// directories are held with [`super::dir::Access::Write`]. The object, a file or a
/// directory, is opened without following links, must have the identity `expected`,
/// and is renamed by that handle, so its content and identity stay. A taken target
/// name is never replaced, and nothing is ever copied instead.
///
/// The move makes nothing trustworthy. The object keeps the rule of its origin and
/// takes none from its new place: whoever could write it before can do so afterwards,
/// and open handles stay open. Objects with a protection need are created in their
/// final directory with [`create_new_with`], and their content is copied.
///
/// - Without `policy` the call says nothing about the rule, the writers or further
///   names of the object.
/// - With `policy` the object is opened so that no other handle for writing its
///   content can be open, and none can be opened until the move is done. Before the
///   rename the same handle shows that the object carries exactly this rule and, for
///   a file, that it has one name. A writable mapping that outlived its handle is not
///   excluded, nor is the owner, who can change the rule or add a name at any time.
///   Handles that were opened earlier with the right to change the rule, to take
///   ownership or to delete stay valid and are not detected, whoever holds them: the
///   holder can still change the rule, or remove or rename the object, after the move.
///   For a directory all of this covers the directory itself and not its content.
///
/// The caller compares `expected` with the object that it examined. A file can stay
/// open meanwhile, for reading only when a rule is demanded. A held [`Dir`] excludes
/// the move of its directory, so its value is closed first, and from then on the host
/// can reuse the number of a deleted directory. A directory with open files or
/// directories below it ends in `Busy`.
///
/// With `durable`, the host is asked to write through the object before the rename,
/// and the object, `to` and `from` after it, in this order. The result is
/// [`Durability::Requested`] and never more; for a directory the content below it is
/// not covered. This takes the right to write the object. A participant that may
/// rename an object but not write it moves without `durable` and then calls
/// [`request_directory_flush`] for both directories, which says nothing about the
/// content of the object.
///
/// The call can sleep between attempts, for less than one second per step.
///
/// Measured on Windows 11 build 26300: a move leaves the rule and its inheritance marks
/// as they were, a directory with an open child is not moved, and the host accepts the
/// flush of a directory that is held with the right to write and refuses it without. The
/// answer of the host for two volumes is unmeasured; its test needs a second fixed NTFS
/// volume and reports its absence.
///
/// # Errors
/// `Changed`, `CrossVolume`, `Exists`, `Busy` after a bounded number of attempts,
/// `FlushDenied`, `Access` with `Mismatch` or `SeveralNames` for a demanded rule,
/// `Dir` for the source object or a refused name, or `System`. After each of them the
/// object stands where it was, except when [`PublishError::is_unsettled`] is true: a
/// flush after the rename failed, of the object or of a directory.
/// For a directory `Busy` also stands for a missing right at the target, because the
/// host answers both with one denial code. [`repeat_while_busy`] waits longer for the end
/// of a hold.
pub fn move_between(
    from: &Dir,
    name: &OsStr,
    expected: FileIdentity,
    policy: Option<&AccessPolicy>,
    to: &Dir,
    target: &OsStr,
    durable: bool,
) -> Result<Durability, PublishError> {
    // As in `publish`: the rename interface takes the text as it is.
    validate_component(target).map_err(DirError::from)?;
    let (access, share) = if policy.is_some() {
        (RENAMING | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_DELETE)
    } else {
        (RENAMING, SHARE_ALL)
    };
    let open = |access| with_attempts(|| open_staged(from, name, Existing::Refuse, access, share));
    let opened = if durable {
        match open(access | FILE_WRITE_DATA) {
            // The open without the right to write shows whether that right alone was
            // refused, and for which object.
            Err(PublishError::Dir(DirError::System(error)))
                if error.code() == Some(ERROR_ACCESS_DENIED) =>
            {
                require_identity(open(access)?.0.as_handle(), expected)?;
                return Err(PublishError::FlushDenied);
            }
            opened => opened,
        }
    } else {
        open(access)
    };
    let (object, kind) = opened?;
    let object = object.as_handle();
    require_identity(object, expected)?;
    if let Some(policy) = policy {
        verify_exact(object, policy)?;
        if kind == Kind::File && link_count(object)? != 1 {
            return Err(PublishError::SeveralNames);
        }
    }
    if durable {
        flush(FLUSH_BEFORE, object)?;
    }
    with_attempts(|| {
        rename(object, to.as_handle(), target, Existing::Refuse.flags())
            .map_err(|error| refusal(error, to, target, Existing::Refuse, kind))
    })?;
    if durable {
        for flushed in [object, to.as_handle(), from.as_handle()] {
            flush(FLUSH_AFTER, flushed)?;
        }
        return Ok(Durability::Requested);
    }
    Ok(Durability::NotRequested)
}

/// Repeat a whole publication or move while it ends in `Busy`, for at most `wait`.
///
/// `step` is one call of [`publish`], [`replace_read_only`] or [`move_between`]. Only
/// [`PublishError::Busy`] is repeated; success and every other error, a missing right
/// included, return at once.
/// `Busy` says that nothing was renamed, so the repetition does no step twice.
///
/// The caller chooses `wait`. The hold that [`publish`] describes lasted from seven seconds
/// to about 22 minutes in the measured cases, and no upper limit is known. The other
/// causes of `Busy` end with their holder, which can be never: a running program at the
/// final name uses up the whole wait, and so does a missing right that `Busy` stands for
/// when a directory is renamed.
///
/// During the wait the staged object stays under its name and the final name stays as it
/// is. This call holds neither of them between two steps, so other processes can change
/// both: a replacement that gets through late also replaces what somebody else published
/// meanwhile. Callers that depend on an order keep their lock for the whole wait. After
/// the final `Busy` the staged object is still there, and the caller removes or reuses it.
///
/// The wait counts awake time. The step runs at least once, and the last one can begin as
/// the wait ends. The call can therefore return later than `wait` by the length of one
/// step, whose own pauses take up to two seconds.
///
/// # Errors
/// `Busy` after the wait, with the attempts of all steps together, any other error of
/// `step`, or `System` when the clock cannot be read.
pub fn repeat_while_busy<T>(
    wait: Duration,
    mut step: impl FnMut() -> Result<T, PublishError>,
) -> Result<T, PublishError> {
    let start = awake_clock()?;
    let mut total = 0_u32;
    loop {
        match step() {
            Err(PublishError::Busy { attempts }) => total = total.saturating_add(attempts),
            settled => return settled,
        }
        let left = wait.saturating_sub(awake_clock()?.saturating_sub(start));
        if left.is_zero() {
            return Err(PublishError::Busy { attempts: total });
        }
        std::thread::sleep(LONGEST_PAUSE.min(left));
    }
}

/// Ask the host to write the entries of a held directory through to its storage.
///
/// The directory is held with [`super::dir::Access::Write`]. The result is
/// [`Durability::Requested`] and never more: the survival of a power loss is
/// unmeasured. The request covers the entries and not the content of the files.
///
/// # Errors
/// `System` when the host refuses the request, also for a handle without the right to
/// write. There is no weaker success.
pub fn request_directory_flush(dir: &Dir) -> Result<Durability, PublishError> {
    flush("publish::request_directory_flush", dir.as_handle())?;
    Ok(Durability::Requested)
}

fn require_identity(
    object: BorrowedHandle<'_>,
    expected: FileIdentity,
) -> Result<(), PublishError> {
    if identity(object)? == expected {
        Ok(())
    } else {
        Err(PublishError::Changed)
    }
}

/// Repeat a step while its failure can pass with another process's handle.
///
/// A denial is repeated too: the host reports a name whose deletion is pending
/// with the same code as a missing right.
fn with_attempts<T>(
    mut attempt: impl FnMut() -> Result<T, PublishError>,
) -> Result<T, PublishError> {
    let mut pause = FIRST_PAUSE;
    for _ in 1..ATTEMPTS {
        match attempt() {
            Err(PublishError::Busy { .. }) => {}
            Err(PublishError::System(error)) if error.code() == Some(ERROR_ACCESS_DENIED) => {}
            settled => return settled,
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
    attempt()
}

/// Open the staged object for its rename and report its kind.
///
/// The host can replace an empty directory by a directory, so replacing is
/// limited to files here and not left to the host.
fn open_staged(
    dir: &Dir,
    staged: &OsStr,
    existing: Existing,
    access: u32,
    share: u32,
) -> Result<(OwnedHandle, Kind), PublishError> {
    match open_existing(dir, staged, Kind::File, access, share) {
        Err(DirError::KindMismatch) if existing == Existing::Refuse => {
            open_existing(dir, staged, Kind::Directory, access, share)
                .map(|object| (object, Kind::Directory))
        }
        opened => opened.map(|object| (object, Kind::File)),
    }
    .map_err(|error| match error {
        DirError::Busy => PublishError::Busy { attempts: ATTEMPTS },
        other => other.into(),
    })
}

fn open_existing(
    dir: &Dir,
    name: &OsStr,
    kind: Kind,
    desired_access: u32,
    share: u32,
) -> Result<OwnedHandle, DirError> {
    open_component(
        dir.as_handle(),
        name,
        &OpenRequest {
            kind,
            desired_access,
            share,
            disposition: Disposition::Open,
        },
    )
}

/// Name the reason of a failed rename.
///
/// The host answers with one denial code for a running program, a directory, a
/// read-only file, a holder that does not share deletion and a missing right. Two
/// opens of the final name tell them apart: a running program excludes writing, such
/// a holder excludes deletion, and a directory has the wrong kind. For a staged directory the denial stands for an open file below it.
/// When both opens succeed, the final file is writable and the caller may delete it. The
/// host's own process among its users then stands for the hold that [`publish`] describes.
fn refusal(
    error: SystemError,
    dir: &Dir,
    target: &OsStr,
    existing: Existing,
    kind: Kind,
) -> PublishError {
    const BUSY: PublishError = PublishError::Busy { attempts: ATTEMPTS };
    match (error.code(), existing) {
        (Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_USER_MAPPED_FILE), _) => BUSY,
        (Some(ERROR_NOT_SAME_DEVICE), _) => PublishError::CrossVolume,
        (Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS), Existing::Refuse) => PublishError::Exists,
        (Some(ERROR_ACCESS_DENIED), Existing::Refuse) if kind == Kind::Directory => BUSY,
        (Some(ERROR_ACCESS_DENIED | ERROR_ALREADY_EXISTS), Existing::Replace) => {
            let opens = [FILE_WRITE_DATA, DELETE]
                .map(|access| open_existing(dir, target, Kind::File, access, SHARE_ALL));
            for opened in &opens {
                match opened {
                    Err(DirError::Busy) => return BUSY,
                    Err(DirError::KindMismatch) => return DirError::KindMismatch.into(),
                    _ => {}
                }
            }
            match opens {
                [Ok(object), Ok(_)] if held_by_system(&users(object.as_handle())) => BUSY,
                _ => error.into(),
            }
        }
        _ => error.into(),
    }
}

/// Name the reason of a failed [`replace_read_only`].
///
/// The attribute refuses every open for writing, by which [`refusal`] recognizes a running
/// program. The open with the rights that the host demands excludes a missing right at the
/// final file instead, and the list of its users shows a holder.
fn protected_refusal(error: SystemError, dir: &Dir, target: &OsStr) -> PublishError {
    const BUSY: PublishError = PublishError::Busy { attempts: ATTEMPTS };
    if error.code() != Some(ERROR_ACCESS_DENIED) {
        return refusal(error, dir, target, Existing::Replace, Kind::File);
    }
    let access = DELETE | FILE_WRITE_ATTRIBUTES;
    match open_existing(dir, target, Kind::File, access, SHARE_ALL) {
        Err(DirError::Busy) => BUSY,
        Err(DirError::KindMismatch) => DirError::KindMismatch.into(),
        Ok(object) if users(object.as_handle()).is_ok_and(|users| !users.is_empty()) => BUSY,
        _ => error.into(),
    }
}

/// Whether the host's own process is among the users of a file. A host that names no
/// users leaves the question open, and then nothing is claimed.
fn held_by_system(users: &Result<Vec<usize>, SystemError>) -> bool {
    users
        .as_ref()
        .is_ok_and(|users| users.contains(&SYSTEM_PROCESS))
}

/// The numbers of the processes that use an open file, without this handle's own use.
///
/// More users than the record holds are an error, not a shorter list.
#[allow(unsafe_code)]
fn users(object: BorrowedHandle<'_>) -> Result<Vec<usize>, SystemError> {
    const OPERATION: &str = "publish::users";
    // The host writes a count of four bytes and, from the second word on, the numbers.
    let mut record = [0_usize; 256];
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for the duration of the call. The record is writable,
    // aligned as its words require, and exactly as long as stated. The status location
    // is writable and outlives the call, which completes on return because the handle is
    // synchronous.
    let status = unsafe {
        NtQueryInformationFile(
            object.as_raw_handle(),
            &raw mut status_block,
            record.as_mut_ptr().cast(),
            record_size::<[usize; 256]>(),
            FileProcessIdsUsingFileInformation,
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus(OPERATION, status));
    }
    let [count, numbers @ ..] = record;
    // The rest of the first word is padding.
    let count = count & 0xffff_ffff;
    Ok(numbers.into_iter().take(count).collect())
}

/// Rename an open object to one name below an open directory.
///
/// The native call takes the directory by handle. `SetFileInformationByHandle`
/// refuses a directory handle with `ERROR_INVALID_PARAMETER`, and without one it
/// resolves a plain name against the working directory of the process.
///
/// The object's handle carries the right to delete. The caller has checked that
/// `target` is one plain component. `flags` say what happens to an object at that name.
#[allow(unsafe_code)]
fn rename(
    object: BorrowedHandle<'_>,
    dir: BorrowedHandle<'_>,
    target: &OsStr,
    flags: u32,
) -> Result<(), SystemError> {
    const OPERATION: &str = "publish::rename";
    const NAME_OFFSET: usize = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let name = wide(OPERATION, target)?;
    let too_long = |source| SystemError::new(OPERATION, std::io::Error::other(source));
    // The length leaves out the terminator, which the buffer still carries.
    let name_bytes = u32::try_from((name.len() - 1) * size_of::<u16>()).map_err(too_long)?;
    let bytes =
        (NAME_OFFSET + name.len() * size_of::<u16>()).max(size_of::<FILE_RENAME_INFORMATION>());
    let buffer_bytes = u32::try_from(bytes).map_err(too_long)?;
    let mut buffer = vec![0_u64; bytes.div_ceil(size_of::<u64>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer is aligned to eight bytes, as the structure requires, and
    // holds the structure as well as `name.len()` units from the name's offset on.
    // Both handles are open for the duration of the call, the size names no more
    // than the buffer, and the system only reads it. The status location is writable
    // and outlives the call, which completes on return because the object's handle is
    // synchronous.
    let status = unsafe {
        info.write(FILE_RENAME_INFORMATION {
            Anonymous: FILE_RENAME_INFORMATION_0 {
                Flags: FILE_RENAME_POSIX_SEMANTICS | flags,
            },
            RootDirectory: dir.as_raw_handle(),
            FileNameLength: name_bytes,
            FileName: [0],
        });
        info.byte_add(NAME_OFFSET)
            .cast::<u16>()
            .copy_from_nonoverlapping(name.as_ptr(), name.len());
        NtSetInformationFile(
            object.as_raw_handle(),
            &raw mut status_block,
            info.cast(),
            buffer_bytes,
            FileRenameInformationEx,
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus(OPERATION, status));
    }
    Ok(())
}

/// Set the read-only attribute of an open file. Its other attributes and its times stay.
///
/// The handle carries the right to write attributes.
#[allow(unsafe_code)]
fn protect(object: BorrowedHandle<'_>) -> Result<(), SystemError> {
    const OPERATION: &str = "publish::protect";
    // SAFETY: `FileBasicInfo` fills a `FILE_BASIC_INFO`, which is integers only.
    let found = unsafe { query::<FILE_BASIC_INFO>(OPERATION, object, FileBasicInfo) }?;
    // A zero time stays as it is.
    let information = FILE_BASIC_INFO {
        FileAttributes: found.FileAttributes | FILE_ATTRIBUTE_READONLY,
        ..FILE_BASIC_INFO::default()
    };
    // SAFETY: the class reads one `FILE_BASIC_INFO` of the given size.
    check(OPERATION, unsafe {
        SetFileInformationByHandle(
            object.as_raw_handle(),
            FileBasicInfo,
            (&raw const information).cast(),
            record_size::<FILE_BASIC_INFO>(),
        )
    })
}

/// Ask the host to write an open object through to its storage.
///
/// The handle carries the right to write. A caller of a durable publication gets
/// the refusal of a host that does not flush this kind of object.
#[allow(unsafe_code)]
fn flush(operation: &'static str, object: BorrowedHandle<'_>) -> Result<(), SystemError> {
    // SAFETY: the borrowed handle is open and the call touches no caller memory.
    check(operation, unsafe {
        FlushFileBuffers(object.as_raw_handle())
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ATTEMPTS, Existing, FLUSH_AFTER, FLUSH_BEFORE, PublishError, RENAMING, SHARE_ALL,
        SYSTEM_PROCESS, flush, held_by_system, move_between, open_staged, protect,
        protected_refusal, publish, refusal, rename, repeat_while_busy, replace_read_only,
        request_directory_flush, stage, users,
    };
    use crate::platform::access::{
        AccessEntry, AccessError, AccessPolicy, Reach, Rights, create_dir_with, grant, verify_exact,
    };
    use crate::platform::clock::awake_clock;
    use crate::platform::dir::{
        Access, Dir, DirError, Disposition, FileIdentity, Kind, OpenRequest, identity,
        open_component,
    };
    use crate::platform::ffi::{SecurityDescriptor, SystemError, wide};
    use crate::platform::identity::{Principal, Role, read_descriptor};
    use crate::platform::unit::{Limits, Priority, StartRecord, Stream, Wait, spawn};
    use crate::platform::{Durability, NameRefusal};
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Wdk::Storage::FileSystem::FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_SAME_DEVICE};
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES, GetDriveTypeW,
    };
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

    /// The directory is dropped before the folder that it holds.
    fn held() -> (tempfile::TempDir, Dir) {
        let root = tempfile::tempdir().expect("temporary folder");
        let dir = Dir::open_root(root.path()).expect("held folder");
        (root, dir)
    }

    /// The host's command interpreter.
    fn interpreter() -> PathBuf {
        let system_root = std::env::var_os("SystemRoot").expect("system root");
        PathBuf::from(system_root).join("System32").join("cmd.exe")
    }

    /// A start of the interpreter or a copy of it, with an open input.
    fn record(program: PathBuf, arguments: Vec<OsString>) -> StartRecord {
        StartRecord {
            program,
            arguments,
            environment: vec![(
                "SystemRoot".into(),
                std::env::var_os("SystemRoot").expect("system root"),
            )],
            directory: interpreter().parent().expect("system folder").to_owned(),
            inherited: Vec::new(),
            stdin: Stream::Pipe,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        }
    }

    /// A folder with the held folders `from` and `to` in it. The fields drop in this
    /// order, so both values close before the cleanup.
    struct Places {
        from: Dir,
        to: Dir,
        root: tempfile::TempDir,
    }

    impl Places {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("temporary folder");
            let place = |name: &str| {
                let path = root.path().join(name);
                fs::create_dir(&path).expect("folder");
                Dir::open_root(&path).expect("held folder")
            };
            Self {
                from: place("from"),
                to: place("to"),
                root,
            }
        }

        fn source(&self) -> PathBuf {
            self.root.path().join("from").join("letter")
        }

        fn target(&self) -> PathBuf {
            self.root.path().join("to").join("moved")
        }

        /// The identity of the file `letter`.
        fn letter(&self) -> FileIdentity {
            let file = self.from.open_file(Path::new("letter"), Access::Traverse);
            identity(file.expect("letter").as_handle()).expect("identity")
        }

        fn shift(
            &self,
            expected: FileIdentity,
            policy: Option<&AccessPolicy>,
            durable: bool,
        ) -> Result<Durability, PublishError> {
            move_between(
                &self.from,
                OsStr::new("letter"),
                expected,
                policy,
                &self.to,
                OsStr::new("moved"),
                durable,
            )
        }

        /// The source has this content and the target name is free.
        fn assert_unmoved(&self, content: &str) {
            assert_eq!(fs::read(self.source()).expect("source"), content.as_bytes());
            assert!(!self.target().exists());
        }
    }

    fn owner_only() -> AccessPolicy {
        AccessPolicy::owner_only(Principal::current().expect("principal"))
    }

    fn run(dir: &Dir, target: &str, existing: Existing) -> Result<Durability, PublishError> {
        publish(
            dir,
            OsStr::new("staged"),
            OsStr::new(target),
            existing,
            false,
        )
    }

    /// ´test:unit:replacing-keeps-the-old-content-for-open-readers´
    #[test]
    fn replacing_keeps_the_old_content_for_open_readers() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        fs::write(root.path().join("final"), "old").expect("final");
        let mut reader = fs::File::open(root.path().join("final")).expect("reader");
        assert_eq!(
            run(&dir, "final", Existing::Replace).expect("published"),
            Durability::NotRequested
        );
        let mut seen = String::new();
        reader.read_to_string(&mut seen).expect("old content");
        assert_eq!(seen, "old");
        assert_eq!(
            fs::read(root.path().join("final")).expect("final"),
            b"new".as_slice()
        );
        assert!(!root.path().join("staged").exists());
    }

    /// ´test:unit:durable-publication-reports-a-request-only´
    #[test]
    fn durable_publication_reports_a_request_only() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        let durability = publish(
            &dir,
            OsStr::new("staged"),
            OsStr::new("final"),
            Existing::Refuse,
            true,
        );
        assert_eq!(durability.expect("published"), Durability::Requested);
        assert_eq!(
            fs::read(root.path().join("final")).expect("final"),
            b"new".as_slice()
        );
    }

    /// ´test:unit:durable-folder-publication-is-accepted-by-the-host´
    #[test]
    fn durable_folder_publication_is_accepted_by_the_host() {
        let (root, dir) = held();
        fs::create_dir(root.path().join("staged")).expect("staged");
        let durability = publish(
            &dir,
            OsStr::new("staged"),
            OsStr::new("final"),
            Existing::Refuse,
            true,
        );
        assert_eq!(durability.expect("published"), Durability::Requested);
        assert!(root.path().join("final").is_dir());
    }

    /// ´test:unit:refusing-publication-keeps-a-name-of-other-case´
    #[test]
    fn refusing_publication_keeps_a_name_of_other_case() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        fs::write(root.path().join("Letter.txt"), "old").expect("final");
        assert!(matches!(
            run(&dir, "letter.txt", Existing::Refuse),
            Err(PublishError::Exists)
        ));
        assert_eq!(
            fs::read(root.path().join("Letter.txt")).expect("final"),
            b"old".as_slice()
        );
        assert!(root.path().join("staged").exists());
    }

    /// ´test:unit:publication-refuses-streams-and-other-folders´
    #[test]
    fn publication_refuses_streams_and_other_folders() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        fs::create_dir(root.path().join("below")).expect("folder");
        for (target, excluded) in [("final:stream", ':'), ("below\\final", '\\')] {
            assert!(matches!(
                run(&dir, target, Existing::Replace),
                Err(PublishError::Dir(DirError::NameRefused(NameRefusal::Character(found))))
                    if found == excluded
            ));
        }
        assert!(root.path().join("staged").exists());
        assert!(!root.path().join("below").join("final").exists());
    }

    /// ´test:unit:publication-ends-busy-while-the-staged-file-is-held´
    #[test]
    fn publication_ends_busy_while_the_staged_file_is_held() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        let holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(root.path().join("staged"))
            .expect("holder");
        assert!(matches!(
            run(&dir, "final", Existing::Replace),
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        assert!(!root.path().join("final").exists());
        drop(holder);
        run(&dir, "final", Existing::Replace).expect("published after release");
    }

    /// ´test:unit:final-file-held-without-shared-deletion-ends-busy´
    #[test]
    fn final_file_held_without_shared_deletion_ends_busy() {
        let (root, dir) = held();
        let target = root.path().join("final");
        fs::write(root.path().join("staged"), "new").expect("staged");
        fs::write(&target, "old").expect("final");
        let holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&target)
            .expect("holder");
        assert!(matches!(
            run(&dir, "final", Existing::Replace),
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        assert_eq!(fs::read(&target).expect("final"), b"old".as_slice());
        drop(holder);
        run(&dir, "final", Existing::Replace).expect("published after release");
        assert_eq!(fs::read(&target).expect("final"), b"new".as_slice());
    }

    /// ´test:unit:running-program-at-the-final-name-ends-busy´
    #[test]
    fn running_program_at_the_final_name_ends_busy() {
        let (root, dir) = held();
        let target = root.path().join("final.exe");
        fs::copy(interpreter(), &target).expect("program");
        let old = fs::read(&target).expect("program bytes");
        fs::write(root.path().join("staged"), "new").expect("staged");
        // The interpreter reads its open input and so runs until the unit ends.
        let unit = spawn(record(target.clone(), vec!["/d".into()])).expect("running program");
        let outcome = run(&dir, "final.exe", Existing::Replace);
        let running = unit.wait(Some(Duration::ZERO)).expect("wait");
        unit.kill_all(1).expect("ended");
        unit.wait(Some(Duration::from_secs(30))).expect("wait");
        assert_eq!(running, Wait::DeadlineReached);
        assert!(matches!(
            outcome,
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        assert!(fs::read(&target).expect("program bytes") == old);
    }

    /// ´test:unit:read-only-final-file-is-not-reported-as-busy´
    #[test]
    fn read_only_final_file_is_not_reported_as_busy() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        let target = root.path().join("final");
        fs::write(&target, "old").expect("final");
        let writable = fs::metadata(&target).expect("metadata").permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&target, read_only).expect("read-only");
        let outcome = run(&dir, "final", Existing::Replace);
        // The folder's cleanup needs the attribute gone before any assertion.
        fs::set_permissions(&target, writable).expect("writable");
        assert!(matches!(
            outcome,
            Err(PublishError::System(error)) if error.code() == Some(ERROR_ACCESS_DENIED)
        ));
        assert_eq!(fs::read(&target).expect("final"), b"old".as_slice());
        // The attribute alone was in the way.
        run(&dir, "final", Existing::Replace).expect("published once writable");
        assert_eq!(fs::read(&target).expect("final"), b"new".as_slice());
    }

    /// ´test:unit:only-the-system-process-as-a-user-stands-for-a-hold´
    #[test]
    fn only_the_system_process_as_a_user_stands_for_a_hold() {
        let (root, dir) = held();
        let path = root.path().join("file");
        fs::write(&path, "kept").expect("file");
        let listed = || {
            let file = dir
                .open_file(Path::new("file"), Access::Traverse)
                .expect("file");
            users(file.as_handle())
        };
        let reader = fs::File::open(&path).expect("reader");
        let own = usize::try_from(std::process::id()).expect("process number");
        assert!(listed().expect("users").contains(&own));
        assert!(!held_by_system(&listed()));
        drop(reader);
        assert!(!listed().expect("users").contains(&own));

        assert!(held_by_system(&Ok(vec![own, SYSTEM_PROCESS])));
        let silent = SystemError::from_win32("probe", ERROR_ACCESS_DENIED);
        assert!(!held_by_system(&Err(silent)));
    }

    /// ´test:unit:missing-right-to-replace-is-not-reported-as-busy´
    #[test]
    fn missing_right_to_replace_is_not_reported_as_busy() {
        let (root, dir) = held();
        // Neither the file nor the folder lets the owner delete the file.
        let create = |parent: &Dir, name: &str, kind, rule: &str| {
            let descriptor = SecurityDescriptor::from_sddl("probe", rule).expect("descriptor");
            let request = OpenRequest {
                kind,
                desired_access: FILE_READ_DATA,
                share: SHARE_ALL,
                disposition: Disposition::CreateNew(&descriptor),
            };
            drop(
                open_component(parent.as_handle(), OsStr::new(name), &request).expect("new object"),
            );
        };
        create(&dir, "place", Kind::Directory, "D:P(A;;0x1701bf;;;OW)");
        let place = Dir::open_root(&root.path().join("place")).expect("held folder");
        create(&place, "final", Kind::File, "D:P(A;;0x1601bf;;;OW)");
        fs::write(root.path().join("place").join("staged"), "new").expect("staged");
        let mut steps = 0;
        let outcome = repeat_while_busy(Duration::from_secs(60), || {
            steps += 1;
            run(&place, "final", Existing::Replace)
        });
        // The folder's cleanup needs the right before any assertion.
        let target = place
            .open_file(Path::new("final"), Access::Manage)
            .expect("managed file");
        let right = AccessEntry {
            principal: Principal::current().expect("principal"),
            rights: Rights::Modify,
            reach: Reach::Object,
        };
        drop(grant(target.as_handle(), right).expect("right to delete"));
        drop(target);
        assert!(matches!(
            outcome,
            Err(PublishError::System(error)) if error.code() == Some(ERROR_ACCESS_DENIED)
        ));
        // A longer wait does not repeat it either.
        assert_eq!(steps, 1);
        // The right alone was missing.
        run(&place, "final", Existing::Replace).expect("published with the right");
    }

    /// The host answers with the code of a missing right although both opens succeed.
    /// ´test:unit:staged-file-that-lost-its-name-is-not-reported-as-busy´
    #[test]
    fn staged_file_that_lost_its_name_is_not_reported_as_busy() {
        let (root, dir) = held();
        let name = OsStr::new("final");
        fs::write(root.path().join("staged"), "new").expect("staged");
        fs::write(root.path().join("final"), "old").expect("final");
        let staged = OsStr::new("staged");
        let (object, kind) =
            open_staged(&dir, staged, Existing::Replace, RENAMING, SHARE_ALL).expect("staged");
        dir.remove(staged, Kind::File).expect("removed");
        let error = rename(
            object.as_handle(),
            dir.as_handle(),
            name,
            Existing::Replace.flags(),
        )
        .expect_err("refused rename");
        assert_eq!(error.code(), Some(ERROR_ACCESS_DENIED));
        assert!(matches!(
            refusal(error, &dir, name, Existing::Replace, kind),
            PublishError::System(_)
        ));
    }

    fn set_read_only(path: &Path) {
        let mut permissions = fs::metadata(path).expect("metadata").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).expect("read-only");
    }

    /// A file with this content that carries the read-only attribute.
    fn write_read_only(path: &Path, content: &str) {
        fs::write(path, content).expect("file");
        set_read_only(path);
    }

    fn assert_read_only(path: &Path, content: &str) {
        assert_eq!(fs::read(path).expect("content"), content.as_bytes());
        let metadata = fs::metadata(path).expect("metadata");
        assert!(metadata.permissions().readonly());
    }

    fn replace(dir: &Dir) -> Result<(), PublishError> {
        replace_read_only(dir, OsStr::new("staged"), OsStr::new("final"))
    }

    /// ´test:unit:replaced-read-only-file-is-read-only-again´
    #[test]
    fn replaced_read_only_file_is_read_only_again() {
        for staged_read_only in [false, true] {
            let (root, dir) = held();
            let [staged, target, second] =
                ["staged", "final", "second"].map(|name| root.path().join(name));
            write_read_only(&target, "old");
            fs::hard_link(&target, &second).expect("second name");
            let mut reader = fs::File::open(&target).expect("reader");
            stage(&dir, OsStr::new("staged"), b"new", &owner_only()).expect("staged");
            if staged_read_only {
                set_read_only(&staged);
            }
            let written = fs::metadata(&staged).expect("metadata").modified();
            replace(&dir).expect("replaced");
            assert!(!staged.exists());
            assert_read_only(&target, "new");
            assert_eq!(
                fs::metadata(&target)
                    .expect("metadata")
                    .modified()
                    .expect("time"),
                written.expect("time")
            );
            let file = dir
                .open_file(Path::new("final"), Access::Read)
                .expect("final");
            verify_exact(file.as_handle(), &owner_only()).expect("the rule is unchanged");
            // The old file kept its attribute and its content.
            assert_read_only(&second, "old");
            let mut seen = String::new();
            reader.read_to_string(&mut seen).expect("old content");
            assert_eq!(seen, "old");
        }
    }

    /// ´test:unit:protected-name-is-never-free-or-writable-during-replacements´
    #[test]
    fn protected_name_is_never_free_or_writable_during_replacements() {
        const ROUNDS: usize = 200;
        let (root, dir) = held();
        let target = root.path().join("final");
        // Every content repeats one letter, so a partial one shows by its length.
        write_read_only(&target, &"a".repeat(5000));
        let done = AtomicBool::new(false);
        let seen = std::thread::scope(|scope| {
            let observer = scope.spawn(|| {
                let mut seen = 0_usize;
                while !done.load(Ordering::Relaxed) {
                    let mut file = fs::File::open(&target).expect("the name is taken");
                    let metadata = file.metadata().expect("metadata");
                    assert!(metadata.permissions().readonly());
                    let mut content = String::new();
                    file.read_to_string(&mut content).expect("content");
                    assert_eq!(content.len(), 5000);
                    assert!(
                        content
                            .bytes()
                            .all(|byte| content.starts_with(char::from(byte)))
                    );
                    seen += 1;
                }
                seen
            });
            for letter in ["b", "c"].into_iter().cycle().take(ROUNDS) {
                fs::write(root.path().join("staged"), letter.repeat(5000)).expect("staged");
                let replaced = repeat_while_busy(Duration::from_secs(600), || replace(&dir));
                if replaced.is_err() {
                    // Otherwise the scope waits for the observer for ever.
                    done.store(true, Ordering::Relaxed);
                }
                replaced.expect("replaced");
            }
            done.store(true, Ordering::Relaxed);
            observer.join().expect("observer")
        });
        assert!(seen > 0);
        assert_read_only(&target, &"c".repeat(5000));
    }

    /// ´test:unit:held-read-only-file-stays-as-it-is-and-ends-busy´
    #[test]
    fn held_read_only_file_stays_as_it_is_and_ends_busy() {
        let (root, dir) = held();
        let target = root.path().join("final");
        write_read_only(&target, "old");
        fs::write(root.path().join("staged"), "new").expect("staged");
        let holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&target)
            .expect("holder");
        assert!(matches!(
            replace(&dir),
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        assert_read_only(&target, "old");
        drop(holder);
        // The same staged file serves the repetition.
        replace(&dir).expect("replaced after release");
        assert_read_only(&target, "new");
    }

    /// ´test:unit:running-read-only-program-is-not-replaced-and-ends-busy´
    #[test]
    fn running_read_only_program_is_not_replaced_and_ends_busy() {
        let (root, dir) = held();
        let target = root.path().join("final.exe");
        // A copy by path would carry attributes of the original.
        let old = fs::read(interpreter()).expect("program bytes");
        fs::write(&target, &old).expect("program");
        set_read_only(&target);
        fs::write(root.path().join("staged"), "new").expect("staged");
        // The interpreter reads its open input and so runs until the unit ends.
        let unit = spawn(record(target.clone(), vec!["/d".into()])).expect("running program");
        let outcome = replace_read_only(&dir, OsStr::new("staged"), OsStr::new("final.exe"));
        let running = unit.wait(Some(Duration::ZERO)).expect("wait");
        unit.kill_all(1).expect("ended");
        unit.wait(Some(Duration::from_secs(30))).expect("wait");
        assert_eq!(running, Wait::DeadlineReached);
        assert!(matches!(
            outcome,
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        assert!(fs::read(&target).expect("program bytes") == old);
        let metadata = fs::metadata(&target).expect("metadata");
        assert!(metadata.permissions().readonly());
    }

    /// Before the rename only the staged file changes.
    /// ´test:unit:interrupted-replacement-leaves-the-old-protected-file´
    #[test]
    fn interrupted_replacement_leaves_the_old_protected_file() {
        let (root, dir) = held();
        let target = root.path().join("final");
        write_read_only(&target, "old");
        let staged = OsStr::new("staged");
        let access = RENAMING | FILE_WRITE_ATTRIBUTES;
        let open = || open_staged(&dir, staged, Existing::Replace, access, SHARE_ALL);
        fs::write(root.path().join("staged"), "new").expect("staged");
        // The end of the process closes the handle at this point.
        let (object, _) = open().expect("staged");
        protect(object.as_handle()).expect("read-only");
        drop(object);
        assert_read_only(&target, "old");
        assert_read_only(&root.path().join("staged"), "new");

        // A rename that the host refuses, because the staged file lost its name.
        let (object, _) = open().expect("staged");
        dir.remove(staged, Kind::File).expect("removed");
        let flags = Existing::Replace.flags() | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        let name = OsStr::new("final");
        let error =
            rename(object.as_handle(), dir.as_handle(), name, flags).expect_err("refused rename");
        assert!(matches!(
            protected_refusal(error, &dir, name),
            PublishError::System(_)
        ));
        assert_read_only(&target, "old");

        fs::write(root.path().join("staged"), "next").expect("staged again");
        replace(&dir).expect("replaced");
        assert_read_only(&target, "next");
    }

    /// ´test:unit:protected-file-without-the-right-to-its-attributes-is-not-replaced´
    #[test]
    fn protected_file_without_the_right_to_its_attributes_is_not_replaced() {
        let (root, dir) = held();
        // The owner has every right except the one to write the attributes.
        let descriptor =
            SecurityDescriptor::from_sddl("probe", "D:P(A;;0x1f00ff;;;OW)").expect("descriptor");
        let created = open_component(
            dir.as_handle(),
            OsStr::new("final"),
            &OpenRequest {
                kind: Kind::File,
                desired_access: FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                share: SHARE_ALL,
                disposition: Disposition::CreateNew(&descriptor),
            },
        );
        // The handle of the creation carries the right that the rule withholds.
        protect(created.expect("new file").as_handle()).expect("read-only");
        fs::write(root.path().join("staged"), "new").expect("staged");
        let outcome = replace(&dir);
        let target = root.path().join("final");
        let kept = fs::metadata(&target).expect("metadata");
        // The folder's cleanup needs the right before any assertion.
        let managed = dir
            .open_file(Path::new("final"), Access::Manage)
            .expect("managed file");
        let right = AccessEntry {
            principal: Principal::current().expect("principal"),
            rights: Rights::Modify,
            reach: Reach::Object,
        };
        drop(grant(managed.as_handle(), right).expect("right to the attributes"));
        drop(managed);
        assert!(matches!(
            outcome,
            Err(PublishError::System(error)) if error.code() == Some(ERROR_ACCESS_DENIED)
        ));
        assert!(kept.permissions().readonly() && kept.len() == 0);
        // The right alone was missing.
        replace(&dir).expect("replaced with the right");
        assert_read_only(&target, "new");
    }

    /// ´test:unit:protected-replacement-takes-free-names-but-no-folders-or-streams´
    #[test]
    fn protected_replacement_takes_free_names_but_no_folders_or_streams() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "new").expect("staged");
        fs::create_dir(root.path().join("folder")).expect("folder");
        let staged = OsStr::new("staged");
        assert!(matches!(
            replace_read_only(&dir, staged, OsStr::new("folder")),
            Err(PublishError::Dir(DirError::KindMismatch))
        ));
        assert!(root.path().join("folder").is_dir());
        assert!(matches!(
            replace_read_only(&dir, staged, OsStr::new("final:stream")),
            Err(PublishError::Dir(DirError::NameRefused(
                NameRefusal::Character(':')
            )))
        ));
        replace(&dir).expect("published under a free name");
        assert_read_only(&root.path().join("final"), "new");
    }

    /// Measures the hold of the host's own process that [`publish`] describes. No call
    /// brings it about, so the test replaces files under load until one hold has come and
    /// gone, and fails when it met none.
    /// ´test:unit:refused-replacement-under-load-ends-busy-and-passes-later´
    #[test]
    #[ignore = "it loads every processor for minutes, can wait for half an hour and depends on the host's timing"]
    fn refused_replacement_under_load_ends_busy_and_passes_later() {
        const LOAD: Duration = Duration::from_secs(300);
        const LONGEST_HOLD: Duration = Duration::from_secs(1800);
        let policy = owner_only();
        let measured = AtomicBool::new(false);
        let replace_repeatedly = || {
            let (_root, dir) = held();
            let begun = Instant::now();
            let mut holds = Vec::new();
            let mut round = 0_u32;
            while begun.elapsed() < LOAD && !measured.load(Ordering::Relaxed) {
                round += 1;
                let content = round.to_string();
                stage(&dir, OsStr::new("staged"), content.as_bytes(), &policy).expect("staged");
                let refused = Instant::now();
                let mut steps = 0;
                let replaced = repeat_while_busy(LONGEST_HOLD, || {
                    steps += 1;
                    let (staged, name) = (OsStr::new("staged"), OsStr::new("final"));
                    publish(&dir, staged, name, Existing::Replace, true)
                });
                if let Err(error) = replaced {
                    panic!("round {round}: {error:?}");
                }
                if steps > 1 {
                    holds.push(refused.elapsed());
                    measured.store(true, Ordering::Relaxed);
                }
            }
            (round, holds)
        };
        std::thread::scope(|scope| {
            let threads = [(); 16].map(|()| scope.spawn(replace_repeatedly));
            for thread in threads {
                let (rounds, holds) = thread.join().expect("replacements");
                writeln!(
                    std::io::stderr(),
                    "{rounds} replacements, refused for {holds:?}"
                )
                .expect("report");
            }
        });
        assert!(
            measured.into_inner(),
            "no hold came up, nothing is measured"
        );
    }

    /// Until the hold ends, both files stay as they were.
    /// ´test:unit:repeated-publication-passes-once-the-hold-ends´
    #[test]
    fn repeated_publication_passes_once_the_hold_ends() {
        let (root, dir) = held();
        let (staged, target) = (root.path().join("staged"), root.path().join("final"));
        fs::write(&staged, "new").expect("staged");
        fs::write(&target, "old").expect("final");
        let mut holder = Some(
            fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(&target)
                .expect("holder"),
        );
        let mut steps = 0;
        let published = repeat_while_busy(Duration::from_secs(600), || {
            steps += 1;
            assert_eq!(fs::read(&staged).expect("staged"), b"new".as_slice());
            assert_eq!(fs::read(&target).expect("final"), b"old".as_slice());
            if steps == 3 {
                drop(holder.take());
            }
            run(&dir, "final", Existing::Replace)
        });
        assert_eq!(published.expect("published"), Durability::NotRequested);
        assert_eq!(steps, 3);
        assert_eq!(fs::read(&target).expect("final"), b"new".as_slice());
        assert!(!staged.exists());
    }

    /// ´test:unit:repeated-publication-ends-busy-at-the-end-of-the-wait´
    #[test]
    fn repeated_publication_ends_busy_at_the_end_of_the_wait() {
        let (root, dir) = held();
        let (staged, target) = (root.path().join("staged"), root.path().join("final"));
        fs::write(&staged, "new").expect("staged");
        fs::write(&target, "old").expect("final");
        let _holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&target)
            .expect("holder");
        for wait in [Duration::ZERO, Duration::from_secs(2)] {
            let mut steps = 0;
            let start = awake_clock().expect("clock");
            let outcome = repeat_while_busy(wait, || {
                steps += 1;
                run(&dir, "final", Existing::Replace)
            });
            assert!(awake_clock().expect("clock") >= start + wait);
            assert!(matches!(
                outcome,
                Err(PublishError::Busy { attempts }) if attempts == steps * ATTEMPTS
            ));
            // Without a wait the step runs exactly once.
            assert!(!wait.is_zero() || steps == 1);
            assert_eq!(fs::read(&staged).expect("staged"), b"new".as_slice());
            assert_eq!(fs::read(&target).expect("final"), b"old".as_slice());
        }
    }

    /// ´test:unit:repetition-returns-every-other-error-at-once´
    #[test]
    fn repetition_returns_every_other_error_at_once() {
        for error in [
            PublishError::Exists,
            PublishError::Changed,
            PublishError::Dir(DirError::NotFound),
            SystemError::from_win32("probe", ERROR_ACCESS_DENIED).into(),
        ] {
            let expected = error.to_string();
            let mut errors = Some(error);
            let outcome = repeat_while_busy(Duration::from_secs(60), || {
                Err::<(), _>(errors.take().expect("a single step"))
            });
            assert_eq!(outcome.expect_err("refused").to_string(), expected);
        }
    }

    /// ´test:unit:repeated-move-passes-once-the-open-child-closes´
    #[test]
    fn repeated_move_passes_once_the_open_child_closes() {
        let places = Places::new();
        fs::create_dir(places.source()).expect("folder");
        let entry = places.source().join("entry");
        fs::write(&entry, "kept").expect("entry");
        let folder = places.from.open_dir(Path::new("letter"), Access::Traverse);
        let known = identity(folder.expect("folder").as_handle()).expect("identity");
        let mut holder = Some(fs::File::open(&entry).expect("holder"));
        let mut steps = 0;
        let moved = repeat_while_busy(Duration::from_secs(600), || {
            steps += 1;
            if steps == 2 {
                drop(holder.take());
            }
            places.shift(known, None, false)
        });
        assert_eq!(moved.expect("moved"), Durability::NotRequested);
        assert_eq!(steps, 2);
        assert!(places.target().join("entry").exists());
    }

    /// ´test:unit:folder-is-published-whole-under-a-free-name´
    #[test]
    fn folder_is_published_whole_under_a_free_name() {
        let (root, dir) = held();
        fs::create_dir(root.path().join("staged")).expect("staged");
        fs::write(root.path().join("staged").join("entry"), "kept").expect("entry");
        run(&dir, "final", Existing::Refuse).expect("published");
        assert_eq!(
            fs::read(root.path().join("final").join("entry")).expect("entry"),
            b"kept".as_slice()
        );
        assert!(!root.path().join("staged").exists());
    }

    /// ´test:unit:folder-with-an-open-file-is-not-published´
    #[test]
    fn folder_with_an_open_file_is_not_published() {
        let (root, dir) = held();
        fs::create_dir(root.path().join("staged")).expect("staged");
        let entry = root.path().join("staged").join("entry");
        fs::write(&entry, "kept").expect("entry");
        let holder = fs::File::open(&entry).expect("holder");
        assert!(matches!(
            run(&dir, "final", Existing::Refuse),
            Err(PublishError::Busy { .. })
        ));
        drop(holder);
        assert!(entry.exists());
        assert!(!root.path().join("final").exists());
    }

    /// ´test:unit:replacing-never-touches-folders´
    #[test]
    fn replacing_never_touches_folders() {
        let (root, dir) = held();
        fs::create_dir(root.path().join("final")).expect("final");
        fs::write(root.path().join("staged"), "new").expect("staged file");
        assert!(matches!(
            run(&dir, "final", Existing::Replace),
            Err(PublishError::Dir(DirError::KindMismatch))
        ));
        fs::remove_file(root.path().join("staged")).expect("staged file removed");
        // An empty folder is the case that the host itself can replace.
        fs::create_dir(root.path().join("staged")).expect("staged folder");
        assert!(matches!(
            run(&dir, "final", Existing::Replace),
            Err(PublishError::Dir(DirError::KindMismatch))
        ));
        assert!(root.path().join("staged").is_dir());
        assert!(root.path().join("final").is_dir());
    }

    /// ´test:unit:staged-file-carries-its-rule-through-publication´
    #[test]
    fn staged_file_carries_its_rule_through_publication() {
        let (root, dir) = held();
        let policy = AccessPolicy::owner_only(Principal::current().expect("principal"));
        stage(&dir, OsStr::new("staged"), b"new", &policy).expect("staged");
        run(&dir, "final", Existing::Refuse).expect("published");
        let file = dir
            .open_file(Path::new("final"), Access::Read)
            .expect("final");
        verify_exact(file.as_handle(), &policy).expect("the rule is unchanged");
        assert_eq!(
            fs::read(root.path().join("final")).expect("final"),
            b"new".as_slice()
        );
    }

    /// ´test:unit:staging-never-writes-an-existing-file´
    #[test]
    fn staging_never_writes_an_existing_file() {
        let (root, dir) = held();
        fs::write(root.path().join("staged"), "old").expect("existing");
        let policy = AccessPolicy::owner_only(Principal::current().expect("principal"));
        assert!(matches!(
            stage(&dir, OsStr::new("staged"), b"new", &policy),
            Err(PublishError::Access(AccessError::Dir(
                DirError::AlreadyExists
            )))
        ));
        assert_eq!(
            fs::read(root.path().join("staged")).expect("existing"),
            b"old".as_slice()
        );
    }

    /// ´test:unit:moves-between-folders-keep-identity-and-content´
    #[test]
    fn moves_between_folders_keep_identity_and_content() {
        for (durable, durability) in [
            (false, Durability::NotRequested),
            (true, Durability::Requested),
        ] {
            let places = Places::new();
            fs::write(places.source(), "kept").expect("file");
            let known = places.letter();
            assert_eq!(
                places.shift(known, None, durable).expect("moved file"),
                durability
            );
            assert!(!places.source().exists());
            assert_eq!(fs::read(places.target()).expect("file"), b"kept".as_slice());
            let moved = places
                .to
                .open_file(Path::new("moved"), Access::Traverse)
                .expect("moved file");
            assert_eq!(identity(moved.as_handle()).expect("identity"), known);

            let places = Places::new();
            fs::create_dir(places.source()).expect("folder");
            fs::write(places.source().join("entry"), "kept").expect("entry");
            let folder = |place: &Dir, name: &str| {
                let held = place.open_dir(Path::new(name), Access::Traverse);
                identity(held.expect("folder").as_handle()).expect("identity")
            };
            let known = folder(&places.from, "letter");
            assert_eq!(
                places.shift(known, None, durable).expect("moved folder"),
                durability
            );
            assert!(!places.source().exists());
            assert_eq!(folder(&places.to, "moved"), known);
            assert_eq!(
                fs::read(places.target().join("entry")).expect("entry"),
                b"kept".as_slice()
            );
        }
    }

    /// ´test:unit:moves-never-replace-a-taken-name´
    #[test]
    fn moves_never_replace_a_taken_name() {
        let places = Places::new();
        fs::write(places.source(), "new").expect("source");
        let taken = places.root.path().join("to").join("MOVED");
        fs::write(&taken, "old").expect("taken name");
        assert!(matches!(
            places.shift(places.letter(), None, false),
            Err(PublishError::Exists)
        ));
        assert_eq!(fs::read(&taken).expect("target"), b"old".as_slice());
        assert_eq!(
            fs::read(places.source()).expect("source"),
            b"new".as_slice()
        );
        // Control: a rename by path replaces the same target.
        fs::rename(places.source(), &taken).expect("replaced by path");
        assert_eq!(fs::read(&taken).expect("target"), b"new".as_slice());
    }

    /// ´test:unit:moves-refuse-streams-and-other-folders´
    #[test]
    fn moves_refuse_streams_and_other_folders() {
        let places = Places::new();
        fs::write(places.source(), "kept").expect("source");
        fs::create_dir(places.root.path().join("to").join("below")).expect("folder");
        for (target, excluded) in [("moved:stream", ':'), ("below\\moved", '\\')] {
            let outcome = move_between(
                &places.from,
                OsStr::new("letter"),
                places.letter(),
                None,
                &places.to,
                OsStr::new(target),
                false,
            );
            assert!(matches!(
                outcome,
                Err(PublishError::Dir(DirError::NameRefused(NameRefusal::Character(found))))
                    if found == excluded
            ));
        }
        places.assert_unmoved("kept");
    }

    /// ´test:unit:moves-refuse-an-exchanged-source´
    #[test]
    fn moves_refuse_an_exchanged_source() {
        let places = Places::new();
        fs::write(places.source(), "examined").expect("examined file");
        let known = places.letter();
        fs::rename(places.source(), places.root.path().join("aside")).expect("set aside");
        fs::write(places.source(), "exchanged").expect("other file");
        for durable in [false, true] {
            assert!(matches!(
                places.shift(known, None, durable),
                Err(PublishError::Changed)
            ));
            places.assert_unmoved("exchanged");
        }
        // Control: a rename by path moves the wrong file.
        fs::rename(places.source(), places.target()).expect("moved by path");
        assert_eq!(
            fs::read(places.target()).expect("target"),
            b"exchanged".as_slice()
        );
    }

    /// ´test:unit:moves-refuse-a-link-as-the-source´
    #[test]
    fn moves_refuse_a_link_as_the_source() {
        let places = Places::new();
        let outside = places.root.path().join("outside");
        fs::create_dir(&outside).expect("link target");
        fs::write(outside.join("entry"), "kept").expect("entry");
        let words = ["/d", "/c", "mklink", "/J"].map(OsString::from);
        let paths = [places.source().into(), outside.clone().into()];
        let arguments = words.into_iter().chain(paths).collect();
        // A junction is the link kind that needs no privilege.
        let unit = spawn(record(interpreter(), arguments)).expect("interpreter");
        assert_eq!(
            unit.wait(Some(Duration::from_secs(30))).expect("wait"),
            Wait::Exited(0)
        );
        let known = identity(Dir::open_root(&outside).expect("link target").as_handle());
        assert!(matches!(
            places.shift(known.expect("identity"), None, false),
            Err(PublishError::Dir(DirError::LinkRefused(name))) if name == "letter"
        ));
        assert!(!places.target().exists());
        // Control: the ordinary path still reaches the content through the link.
        assert_eq!(
            fs::read(places.source().join("entry")).expect("entry"),
            b"kept".as_slice()
        );
        fs::remove_dir(places.source()).expect("remove the junction itself");
    }

    /// ´test:unit:demanded-rule-refuses-a-foreign-rule-that-a-plain-move-carries´
    #[test]
    fn demanded_rule_refuses_a_foreign_rule_that_a_plain_move_carries() {
        let places = Places::new();
        let policy = owner_only();
        stage(&places.from, OsStr::new("letter"), b"kept", &policy).expect("file");
        let foreign = AccessEntry {
            principal: Principal::for_role("alpha", Role::Run("writer")).expect("worker"),
            rights: Rights::Modify,
            reach: Reach::Object,
        };
        let managed = places
            .from
            .open_file(Path::new("letter"), Access::Manage)
            .expect("managed file");
        drop(grant(managed.as_handle(), foreign).expect("foreign writer"));
        drop(managed);
        let known = places.letter();
        assert!(matches!(
            places.shift(known, Some(&policy), false),
            Err(PublishError::Access(AccessError::Mismatch { .. }))
        ));
        places.assert_unmoved("kept");
        // Control: without a demanded rule the foreign writer arrives with the file.
        places.shift(known, None, false).expect("plain move");
        let moved = places
            .to
            .open_file(Path::new("moved"), Access::Read)
            .expect("moved file");
        assert!(matches!(
            verify_exact(moved.as_handle(), &policy),
            Err(AccessError::Mismatch { .. })
        ));
    }

    /// ´test:unit:demanded-rule-refuses-a-second-name´
    #[test]
    fn demanded_rule_refuses_a_second_name() {
        let places = Places::new();
        let policy = owner_only();
        stage(&places.from, OsStr::new("letter"), b"kept", &policy).expect("file");
        let second = places.root.path().join("second");
        fs::hard_link(places.source(), &second).expect("second name");
        let known = places.letter();
        assert!(matches!(
            places.shift(known, Some(&policy), false),
            Err(PublishError::SeveralNames)
        ));
        places.assert_unmoved("kept");
        fs::remove_file(&second).expect("second name removed");
        // The second name alone was in the way, and the rule arrives unchanged.
        places.shift(known, Some(&policy), true).expect("moved");
        let moved = places
            .to
            .open_file(Path::new("moved"), Access::Read)
            .expect("moved file");
        verify_exact(moved.as_handle(), &policy).expect("the rule is unchanged");
    }

    /// ´test:unit:demanded-rule-refuses-an-open-writer´
    #[test]
    fn demanded_rule_refuses_an_open_writer() {
        let places = Places::new();
        let policy = owner_only();
        stage(&places.from, OsStr::new("letter"), b"kept", &policy).expect("file");
        let known = places.letter();
        let mut writer = places
            .from
            .open_file(Path::new("letter"), Access::Write)
            .expect("writer");
        assert!(matches!(
            places.shift(known, Some(&policy), false),
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        places.assert_unmoved("kept");
        // Control: without a demanded rule the writer stays open across the move.
        places.shift(known, None, false).expect("plain move");
        writer.write_all(b"late").expect("write after the move");
        assert_eq!(
            fs::read(places.target()).expect("target"),
            b"late".as_slice()
        );
    }

    /// ´test:unit:demanded-rule-covers-the-moved-folder-itself´
    #[test]
    fn demanded_rule_covers_the_moved_folder_itself() {
        let places = Places::new();
        let policy = owner_only();
        let folder = create_dir_with(&places.from, OsStr::new("letter"), &policy).expect("folder");
        let known = identity(folder.as_handle()).expect("identity");
        // A held folder excludes its own move.
        assert!(matches!(
            places.shift(known, Some(&policy), false),
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        drop(folder);
        assert!(matches!(
            places.shift(known, Some(&policy.clone().for_subtree()), false),
            Err(PublishError::Access(AccessError::Mismatch { .. }))
        ));
        assert!(places.source().is_dir());
        places.shift(known, Some(&policy), true).expect("moved");
        assert!(places.target().is_dir());
    }

    /// Measures what a move does to an inherited rule.
    /// ´test:unit:moved-file-keeps-the-inherited-rule-of-its-origin´
    #[test]
    fn moved_file_keeps_the_inherited_rule_of_its_origin() {
        let places = Places::new();
        let foreign = Principal::for_role("alpha", Role::Run("reader")).expect("worker");
        let owner = Principal::current().expect("principal");
        let policy = AccessPolicy::owner_and_readers(owner, foreign).for_subtree();
        let place = create_dir_with(&places.to, OsStr::new("place"), &policy).expect("place");
        let rule = |dir: &Dir, name: &str| {
            let file = dir
                .open_file(Path::new(name), Access::Traverse)
                .expect("file");
            let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            read_descriptor("probe", file.as_handle(), parts).expect("rule")
        };
        fs::write(places.source(), "kept").expect("file");
        let before = rule(&places.from, "letter");
        move_between(
            &places.from,
            OsStr::new("letter"),
            places.letter(),
            None,
            &place,
            OsStr::new("moved"),
            false,
        )
        .expect("moved");
        assert_eq!(rule(&place, "moved"), before);
        // Control: a file that is created there takes the rule of the place.
        let path = place.current_path().expect("path");
        fs::write(path.join("created"), "").expect("created file");
        assert_ne!(rule(&place, "created"), before);
    }

    /// ´test:unit:folder-with-an-open-child-is-not-moved´
    #[test]
    fn folder_with_an_open_child_is_not_moved() {
        let places = Places::new();
        fs::create_dir(places.source()).expect("folder");
        let entry = places.source().join("entry");
        fs::write(&entry, "kept").expect("entry");
        let folder = places.from.open_dir(Path::new("letter"), Access::Traverse);
        let known = identity(folder.expect("folder").as_handle()).expect("identity");
        let holder = fs::File::open(&entry).expect("holder");
        assert!(matches!(
            places.shift(known, None, false),
            Err(PublishError::Busy { attempts: ATTEMPTS })
        ));
        assert!(entry.exists());
        assert!(!places.target().exists());
        drop(holder);
        places
            .shift(known, None, false)
            .expect("moved after release");
    }

    /// ´test:unit:durable-move-without-the-right-to-write-is-refused´
    #[test]
    fn durable_move_without_the_right_to_write_is_refused() {
        let places = Places::new();
        // The owner reads and deletes; an entry for the owner's rights replaces the
        // rights that the host would add.
        let descriptor =
            SecurityDescriptor::from_sddl("probe", "D:P(A;;FRSD;;;OW)").expect("descriptor");
        let created = open_component(
            places.from.as_handle(),
            OsStr::new("letter"),
            &OpenRequest {
                kind: Kind::File,
                desired_access: FILE_READ_DATA,
                share: FILE_SHARE_READ,
                disposition: Disposition::CreateNew(&descriptor),
            },
        );
        drop(created.expect("file without a writer"));
        let known = places.letter();
        assert!(matches!(
            places.shift(known, None, true),
            Err(PublishError::FlushDenied)
        ));
        places.assert_unmoved("");
        // The way of such a participant: the plain move, then both folders.
        assert_eq!(
            places.shift(known, None, false).expect("plain move"),
            Durability::NotRequested
        );
        for dir in [&places.to, &places.from] {
            assert_eq!(
                request_directory_flush(dir).expect("flushed"),
                Durability::Requested
            );
        }
    }

    /// ´test:unit:durable-move-of-a-read-only-file-is-refused´
    #[test]
    fn durable_move_of_a_read_only_file_is_refused() {
        let places = Places::new();
        fs::write(places.source(), "kept").expect("file");
        let known = places.letter();
        let writable = fs::metadata(places.source())
            .expect("metadata")
            .permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(places.source(), read_only).expect("read-only");
        let outcome = places.shift(known, None, true);
        // The folder's cleanup needs the attribute gone before any assertion.
        fs::set_permissions(places.source(), writable).expect("writable");
        assert!(matches!(outcome, Err(PublishError::FlushDenied)));
        places.assert_unmoved("kept");
        places
            .shift(known, None, true)
            .expect("moved once writable");
    }

    /// ´test:unit:only-a-flush-after-the-rename-is-unsettled´
    #[test]
    fn only_a_flush_after_the_rename_is_unsettled() {
        let (root, dir) = held();
        fs::write(root.path().join("file"), "").expect("file");
        let readable = dir
            .open_file(Path::new("file"), Access::Read)
            .expect("file without the right to write");
        for (operation, unsettled) in [(FLUSH_BEFORE, false), (FLUSH_AFTER, true)] {
            let error = flush(operation, readable.as_handle()).expect_err("refused flush");
            assert_eq!(error.operation(), operation);
            assert_eq!(PublishError::from(error).is_unsettled(), unsettled);
        }
        for error in [
            PublishError::Exists,
            PublishError::Changed,
            PublishError::FlushDenied,
        ] {
            assert!(!error.is_unsettled());
        }
    }

    /// ´test:unit:failed-folder-flush-after-a-move-is-unsettled´
    #[test]
    fn failed_folder_flush_after_a_move_is_unsettled() {
        // Each folder in turn is held without the right to write its entries.
        for place in ["to", "from"] {
            let mut places = Places::new();
            fs::write(places.source(), "kept").expect("file");
            let known = places.letter();
            let path = places.root.path().join(place);
            let weak = Dir::open_root_with(&path, Access::Read).expect("weaker handle");
            if place == "to" {
                places.to = weak;
            } else {
                places.from = weak;
            }
            let error = places
                .shift(known, None, true)
                .expect_err("refused folder flush");
            assert!(error.is_unsettled(), "{error:?}");
            assert!(!places.source().exists());
            assert_eq!(
                fs::read(places.target()).expect("target"),
                b"kept".as_slice()
            );
        }
    }

    /// ´test:unit:folder-flush-needs-the-right-to-write´
    #[test]
    fn folder_flush_needs_the_right_to_write() {
        let (root, dir) = held();
        assert_eq!(
            request_directory_flush(&dir).expect("flushed"),
            Durability::Requested
        );
        for access in [Access::Traverse, Access::Read] {
            let weak = Dir::open_root_with(root.path(), access).expect("weaker handle");
            let error = request_directory_flush(&weak).expect_err("refused flush");
            assert!(!error.is_unsettled());
            assert!(matches!(
                error,
                PublishError::System(cause) if cause.code() == Some(ERROR_ACCESS_DENIED)
            ));
        }
    }

    /// ´test:unit:host-refusal-between-volumes-has-its-own-name´
    #[test]
    fn host_refusal_between_volumes_has_its_own_name() {
        let (_root, dir) = held();
        let error = SystemError::from_win32("probe", ERROR_NOT_SAME_DEVICE);
        assert!(matches!(
            refusal(
                error,
                &dir,
                OsStr::new("moved"),
                Existing::Refuse,
                Kind::File
            ),
            PublishError::CrossVolume
        ));
    }

    /// A new folder on a fixed local NTFS volume other than the one of `places`.
    #[allow(unsafe_code)]
    fn folder_on_another_volume(places: &Places) -> Option<(tempfile::TempDir, Dir)> {
        let volume = |dir: &Dir| identity(dir.as_handle()).expect("identity").volume;
        ('C'..='Z').find_map(|letter| {
            let drive = format!("{letter}:\\");
            // Nothing is created in the root of the drive that is known to be the same.
            if places.root.path().starts_with(&drive) {
                return None;
            }
            let text = wide("probe", &drive).expect("drive text");
            // SAFETY: the text is terminated and lives until the call returns.
            if unsafe { GetDriveTypeW(text.as_ptr()) } != DRIVE_FIXED {
                return None;
            }
            let root = tempfile::tempdir_in(drive).ok()?;
            let dir = Dir::open_root(root.path()).ok()?;
            if volume(&dir) == volume(&places.from) {
                // A further letter of the same volume. The held folder excludes its
                // own removal, so it closes first.
                drop(dir);
                root.close().expect("probe folder removed");
                return None;
            }
            Some((root, dir))
        })
    }

    /// ´test:unit:moves-between-volumes-are-refused-and-copy-nothing´
    #[test]
    fn moves_between_volumes_are_refused_and_copy_nothing() {
        let places = Places::new();
        fs::write(places.source(), "kept").expect("file");
        let Some((other, to)) = folder_on_another_volume(&places) else {
            writeln!(
                std::io::stderr(),
                "not measurable: no second fixed NTFS volume with a writable root"
            )
            .expect("report");
            return;
        };
        for durable in [false, true] {
            let outcome = move_between(
                &places.from,
                OsStr::new("letter"),
                places.letter(),
                None,
                &to,
                OsStr::new("moved"),
                durable,
            );
            assert!(
                matches!(outcome, Err(PublishError::CrossVolume)),
                "{outcome:?}"
            );
            places.assert_unmoved("kept");
            assert!(!other.path().join("moved").exists());
        }
    }
}
