//! Held directories, link-free opens and file identity.
//!
//! A held [`Dir`] is the only starting point for a descent. Every component is
//! opened relative to its parent's handle without following a reparse point, and
//! the object that was checked is the object that the caller then uses.
//! [`Dir::open_granted`] and [`open_granted_file`] are the exception: they open a whole
//! path in one step for a process that may not descend, and judge only the object itself.
//!
//! Windows hides the reparse point of a cloud placeholder from most programs.
//! Opens and listings here ask for the undisguised view, so a synchronized
//! folder that uses the host's placeholder mechanism is refused like a link. A
//! synchronization client that keeps ordinary files leaves no mark to detect.

use std::ffi::{OsStr, OsString, c_void};
use std::fmt;
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of_val};
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{
    AsHandle, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle,
};
use std::path::{Component, Components, Path, PathBuf, Prefix};
use std::sync::{Mutex, PoisonError};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, FileFsDeviceInformation, NtCreateFile,
    NtQueryVolumeInformationFile, RtlSetThreadPlaceholderCompatibilityMode,
};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
    ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE, NTSTATUS, OBJ_CASE_INSENSITIVE,
    STATUS_DELETE_PENDING, STATUS_FILE_IS_A_DIRECTORY, STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SHARING_VIOLATION, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_DEVICE_DISK, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FULL_DIR_INFO, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_STANDARD_INFO, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FileAttributeTagInfo, FileBasicInfo, FileDispositionInfoEx, FileFullDirectoryInfo,
    FileFullDirectoryRestartInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, OPEN_EXISTING, QueryDosDeviceW,
    READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS, VOLUME_NAME_NONE,
    VOLUME_NAME_NT, WRITE_DAC,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::{
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};

use super::access::{AccessError, AccessPolicy, verify_exact};
use super::ffi::{SecurityDescriptor, check, own_handle, record_size, wide};
use super::{NameRefusal, SystemError, validate_component};

/// Every other process may read, write, rename and delete.
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Rights of [`Access::Traverse`] on a directory.
const TRAVERSE_DIRECTORY: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL;

/// Bytes of one listing request. The longest entry takes less than 600.
const LISTING_BYTES: usize = 8 * 1024;

/// Why a held-directory operation did not produce its object.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DirError {
    #[error("no object has this name")]
    NotFound,
    #[error("an object already has this name")]
    AlreadyExists,
    /// The component is a symbolic link, junction, mount point, cloud
    /// placeholder or another reparse point.
    #[error("component {0:?} is a link or another reparse point")]
    LinkRefused(OsString),
    #[error(transparent)]
    NameRefused(#[from] NameRefusal),
    /// The path is not of the form that the operation takes: absolute for a
    /// root, relative without a prefix for a descent.
    #[error("the path form does not fit the operation")]
    PathForm,
    #[error("the object is a file where a directory is required, or the reverse")]
    KindMismatch,
    /// Another object than the expected one stands under the name.
    #[error("the object under the name is not the expected one")]
    Changed,
    /// The volume cannot carry the guarantees of this module.
    #[error("the storage under the root is unsupported: {0}")]
    StorageUnsupported(String),
    /// Another process holds the object in a way that excludes this open.
    #[error("another process holds the object")]
    Busy,
    /// A handle from another process carries more or fewer rights than the
    /// receiver asked for.
    #[error("the handle does not carry exactly the requested rights")]
    RightsMismatch,
    /// The receiver of a directory handle may not open that directory itself. The
    /// received handle is no substitute, because its sender can share its state.
    #[error("the directory behind the received handle cannot be opened again")]
    ReopenRefused,
    #[error(transparent)]
    System(#[from] SystemError),
}

/// Storage below a held directory, read from the handle rather than from a path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageKind {
    LocalNtfs,
    /// FAT, exFAT, `ReFS`, a network share or a synchronized folder, by name.
    /// A synchronized folder is known by its placeholder mark only.
    Unsupported(String),
}

/// Rights that an open requests. No open requests more than its variant names,
/// so a handle for writing content does not carry the right to set timestamps.
/// Only [`Access::ReadPreserving`] carries that right.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// Attributes and the access rule, no content and no listing.
    Traverse,
    /// `Traverse` plus file content or directory entries.
    Read,
    /// `Read` without updating the object's last access time.
    ///
    /// The handle also carries the right to write attributes, and the host was told
    /// before the return to leave the time alone for this handle. If the host refuses
    /// the right or the request, the open fails. Other handles, also of the same
    /// process, update the time as usual.
    ///
    /// Measured on Windows 11 build 26300, which updates the time for ordinary handles:
    /// reading a file and listing a directory through the handle leave the time
    /// unchanged, and the open leaves the [`ChangeStamp`] unchanged.
    ReadPreserving,
    /// `Read` plus writing content or creating entries.
    Write,
    /// `Traverse` plus changing the access rule. Renaming and deleting open the
    /// object themselves: a held right to delete would exclude every open that does
    /// not share deletion, such as the start of a held program.
    Manage,
}

/// Object type that an open or a removal requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Directory,
    File,
}

/// Type of a listed entry. A link is reported, never followed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Directory,
    File,
    Link,
}

/// One entry of a directory listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    /// The stored name. It can fail [`super::validate_component`] when another
    /// program created it.
    pub name: OsString,
    pub kind: EntryKind,
}

/// Volume serial number and 128-bit file number of one object.
///
/// The value identifies the object only while some handle keeps it open: a file
/// number can be reused after deletion. The text form is for reports. The order is
/// that of the numbers and says nothing about age.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FileIdentity {
    pub(super) volume: u64,
    pub(super) file: u128,
}

impl FileIdentity {
    /// The volume serial number and the file number, for records that store both.
    #[must_use]
    pub const fn parts(self) -> (u64, u128) {
        (self.volume, self.file)
    }
}

impl fmt::Display for FileIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:016x}-{:032x}", self.volume, self.file)
    }
}

/// Identity, length, write time, change time and name count of one open object.
///
/// Different stamps mean that the object changed. Equal stamps mean only that no
/// change through a handle that is closed by now became visible: the host settles
/// the times when the changing handle closes, so a writer that keeps its handle and
/// overwrites the same length can work between two equal stamps. A caller that needs
/// the bytes unchanged while it reads holds the file with [`Dir::hold_file`]; the
/// stamp compares over longer times, for example with an earlier reading.
///
/// The stamp is no evidence against a deliberate writer, because the right to write
/// attributes includes setting and freezing the change time. The fields are private
/// so that no caller compares a part of them.
///
/// Measured on Windows 11 build 26300: a writer that overwrites the same length and
/// restores the write time has changed the stamp once it has closed. Unmeasured: the
/// stamp while such a writer is open, the resolution of the change time for two quick
/// writes, and the effect of an open writable mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChangeStamp {
    identity: FileIdentity,
    length: i64,
    written: i64,
    changed: i64,
    names: u32,
}

/// A directory held by handle.
///
/// The handle shares reading and writing but not deletion, so the directory
/// keeps its name and place while the value lives, and its removal ends in `Busy`,
/// also from the same process. Several values can hold one directory, whatever
/// their [`Access`]. The handle is not inheritable.
#[derive(Debug)]
pub struct Dir {
    handle: OwnedHandle,
    /// The listing position belongs to the handle; two listings must not share it.
    listing: Mutex<()>,
}

impl AsHandle for Dir {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }
}

impl Dir {
    /// Hold the directory at an absolute path.
    ///
    /// The path must name a drive root followed by one or more plain components,
    /// with or without a verbatim prefix; UNC, device and drive-relative forms
    /// are refused. A substituted drive is refused, because its letter stands for
    /// a path that nobody checked for links. The descent from the drive root
    /// follows the rule of [`Dir::open_dir`]. The held handle has [`Access::Write`];
    /// [`Dir::open_root_with`] serves a directory that the caller may not write.
    ///
    /// # Errors
    /// `PathForm`, `StorageUnsupported` for anything but [`StorageKind::LocalNtfs`],
    /// and every error of [`Dir::open_dir`].
    pub fn open_root(path: &Path) -> Result<Self, DirError> {
        Self::open_root_with(path, Access::Write)
    }

    /// Hold the directory at an absolute path with the named rights, by the rule of
    /// [`Dir::open_root`].
    ///
    /// # Errors
    /// The errors of [`Dir::open_root`].
    pub fn open_root_with(path: &Path, access: Access) -> Result<Self, DirError> {
        let (drive, names) = drive_and_names(path)?;
        drive.descend_to_dir(&names, access)
    }

    /// Hold the root directory of a drive with [`Access::Traverse`].
    ///
    /// The path has exactly the form `X:\`. The storage rule is that of
    /// [`Dir::open_root`]. The value serves to read the root's access rule and to
    /// open or create objects below it; it does not list. The host never renames or
    /// removes a drive root, so its handle shares deletion.
    ///
    /// Measured on Windows 11 build 26300: a process without elevation can hold the root
    /// of the system drive in this way. Unmeasured: the root of a data drive, and that
    /// [`super::access::create_dir_with`] creates a directory relative to the value where
    /// the root's rule permits it.
    ///
    /// # Errors
    /// `PathForm`, `StorageUnsupported` for anything but [`StorageKind::LocalNtfs`]
    /// and for a substituted drive, `NotFound` for an unused letter, or `System`.
    pub fn open_drive_root(path: &Path) -> Result<Self, DirError> {
        match path.as_os_str().as_encoded_bytes() {
            [letter, b':', b'\\'] if letter.is_ascii_alphabetic() => {
                checked_drive("dir::open_drive_root", *letter)
            }
            _ => Err(DirError::PathForm),
        }
    }

    /// Hold a directory that carries exactly the named rule, although the caller may not
    /// open the directories above it.
    ///
    /// This serves a process that was granted single objects, such as a worker in a
    /// container; [`Dir::open_root_with`] stays the operation for everyone who may descend.
    /// The host walks the path in one step, so no directory above is judged, not even the
    /// drive root, and a synchronized folder above is not recognized. Three comparisons at
    /// the held handle replace the descent:
    ///
    /// 1. The last name is not followed as a link, and the storage is
    ///    [`StorageKind::LocalNtfs`].
    /// 2. The host's own path of the object is the given one on the volume that the drive
    ///    letter names. A link above and a drive of `subst` lead to another path and are
    ///    refused. The spelling may differ in the case of ASCII letters only, so an 8.3
    ///    short name is refused too.
    /// 3. Owner, protection and the complete list equal `rule`, as in
    ///    [`super::access::verify_exact`]. An entry that was granted on top belongs into
    ///    `rule`, and an object that inherits its rule is refused.
    ///
    /// The rule binds the object and not its place: whoever may rename a directory above can
    /// put another object with an equal rule there before the open.
    ///
    /// Measured on Windows 11 build 26300 with a parent that is closed to an ordinary
    /// process. Unmeasured: the call in a container; an ignored test holds that measurement.
    ///
    /// # Errors
    /// `Mismatch` for another owner or rule; `Dir` with `NotFound`, `KindMismatch`,
    /// `PathForm`, `NameRefused`, `StorageUnsupported` or `Busy`, with `LinkRefused`, which
    /// names the whole path when the object lies elsewhere, and with `System` when the
    /// object's rule does not permit `access`; `System` when the host does not describe the
    /// object.
    pub fn open_granted(
        path: &Path,
        access: Access,
        rule: &AccessPolicy,
    ) -> Result<Self, AccessError> {
        open_granted_object(path, Kind::Directory, access, rule).map(Self::from_handle)
    }

    /// Wrap a directory handle that [`open_component`] returned.
    pub(super) const fn from_handle(handle: OwnedHandle) -> Self {
        Self {
            handle,
            listing: Mutex::new(()),
        }
    }

    /// Open the last name after passing every earlier one as a directory.
    fn descend(
        &self,
        names: &[&OsStr],
        request: &OpenRequest<'_>,
    ) -> Result<OwnedHandle, DirError> {
        let (last, intermediate) = names.split_last().ok_or(DirError::PathForm)?;
        let mut held: Option<OwnedHandle> = None;
        for name in intermediate {
            let parent = held.as_ref().unwrap_or(&self.handle).as_handle();
            // Intermediate handles share deletion: a neighbour that moves the
            // directory changes its place, not the object the descent stands on.
            let next = open_component(
                parent,
                name,
                &OpenRequest {
                    kind: Kind::Directory,
                    desired_access: TRAVERSE_DIRECTORY,
                    share: SHARE_ALL,
                    disposition: Disposition::Open,
                },
            )?;
            held = Some(next);
        }
        open_component(
            held.as_ref().unwrap_or(&self.handle).as_handle(),
            last,
            request,
        )
    }

    /// Open an existing object with everything that its [`Access`] promises.
    fn descend_existing(
        &self,
        names: &[&OsStr],
        kind: Kind,
        access: Access,
    ) -> Result<OwnedHandle, DirError> {
        let object = self.descend(names, &OpenRequest::existing(kind, access))?;
        if access == Access::ReadPreserving {
            keep_access_time(object.as_handle())?;
        }
        Ok(object)
    }

    fn descend_to_dir(&self, names: &[&OsStr], access: Access) -> Result<Self, DirError> {
        self.descend_existing(names, Kind::Directory, access)
            .map(Self::from_handle)
    }

    /// Report the storage that carries this directory.
    ///
    /// # Errors
    /// `System` when the host does not describe the volume.
    pub fn storage_kind(&self) -> Result<StorageKind, DirError> {
        Ok(storage_kind(self.as_handle())?)
    }

    /// Open a directory below this one, one component at a time.
    ///
    /// `relative` holds one or more components. Each must pass
    /// [`super::validate_component`]; intermediate handles use [`Access::Traverse`].
    /// Name lookup ignores case, and an 8.3 short name reaches its long name's
    /// object, so callers compare [`FileIdentity`] and not spellings.
    ///
    /// # Errors
    /// `NotFound`, `LinkRefused` with the component, `NameRefused`, `PathForm` for
    /// an absolute, prefixed or empty path, `KindMismatch`, `Busy` or `System`.
    pub fn open_dir(&self, relative: &Path, access: Access) -> Result<Self, DirError> {
        self.descend_to_dir(&plain_names(relative.components())?, access)
    }

    /// Open an existing file below this directory by the rule of [`Dir::open_dir`].
    ///
    /// The file shares reading, writing and deletion with other processes, so a
    /// reader does not stop a publication. It supports synchronous I/O.
    ///
    /// # Errors
    /// The errors of [`Dir::open_dir`].
    pub fn open_file(&self, relative: &Path, access: Access) -> Result<File, DirError> {
        self.descend_existing(&plain_names(relative.components())?, Kind::File, access)
            .map(File::from)
    }

    /// Open an existing file for reading and keep others from changing its content.
    ///
    /// The descent follows the rule of [`Dir::open_dir`]. The file shares reading
    /// only: while the value lives, nobody can open it to write its content or to
    /// delete it, and renaming or replacing it fails, also for a regular publication.
    /// The value is not inheritable.
    ///
    /// The hold has three limits:
    ///
    /// 1. A writable mapping that was made before the open and outlives its handle is
    ///    not excluded.
    /// 2. Attributes and the access rule are not locked. Whoever may write them can
    ///    change them during the hold, and may be able to turn the file into a reparse
    ///    point or give it another name. Against untrusted accounts,
    ///    [`super::access::verify_only_trusted_can_replace`] on this handle covers the
    ///    limit, because it counts both rights. Nothing covers it against the
    ///    caller's own account.
    /// 3. A directory above the file is protected only while somebody holds it.
    ///
    /// Unmeasured: a writable mapping without a handle; access through a second name of
    /// the file; setting a reparse point on a held file and then starting it by path; a
    /// running virus scanner; a program start from a held file.
    ///
    /// # Errors
    /// The errors of [`Dir::open_dir`]; `Busy` when a writer or a deleter holds the
    /// file.
    pub fn hold_file(&self, relative: &Path) -> Result<File, DirError> {
        self.descend(
            &plain_names(relative.components())?,
            &OpenRequest {
                share: FILE_SHARE_READ,
                ..OpenRequest::existing(Kind::File, Access::Read)
            },
        )
        .map(File::from)
    }

    /// List the entries through the held handle, without `.` and `..`.
    ///
    /// The order is unspecified. Repeated calls start from the first entry, and
    /// concurrent calls on one value wait for each other. The directory must be
    /// open with [`Access::Read`] or [`Access::Write`].
    ///
    /// # Errors
    /// `System` when the handle does not permit listing or the listing fails
    /// part-way; no partial list is returned.
    pub fn read_dir(&self) -> Result<Vec<Entry>, DirError> {
        let _position = self.listing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut buffer = ListingBuffer([0; LISTING_BYTES]);
        let mut entries = Vec::new();
        let mut class = FileFullDirectoryRestartInfo;
        loop {
            match list_into(self.as_handle(), class, &mut buffer) {
                Ok(()) => entries.extend(parse_listing(&buffer.0).ok_or_else(|| {
                    SystemError::new(
                        "dir::read_dir",
                        io::Error::new(io::ErrorKind::InvalidData, "malformed directory listing"),
                    )
                })?),
                Err(error) if error.code() == Some(ERROR_NO_MORE_FILES) => return Ok(entries),
                // A drive root has no `.` entry, so an empty one has no first match.
                Err(error)
                    if class == FileFullDirectoryRestartInfo
                        && error.code() == Some(ERROR_FILE_NOT_FOUND) =>
                {
                    return Ok(entries);
                }
                Err(error) => return Err(error.into()),
            }
            class = FileFullDirectoryInfo;
        }
    }

    /// Remove one direct child of the required kind.
    ///
    /// The removal acts on the opened object, and the name is free on return even
    /// if another process still reads the file, provided that process shares
    /// deletion. A directory must be empty. A read-only attribute does not
    /// protect a file. A running program and a mapped file cannot be removed.
    /// A link is refused, not removed.
    ///
    /// # Errors
    /// The errors of [`Dir::open_dir`]; `Busy` also covers a running program;
    /// `System` covers a directory with entries.
    pub fn remove(&self, name: &OsStr, kind: Kind) -> Result<(), DirError> {
        let object = open_component(
            self.as_handle(),
            name,
            &OpenRequest {
                kind,
                desired_access: DELETE,
                share: SHARE_ALL,
                disposition: Disposition::Open,
            },
        )?;
        delete_object("dir::remove", object.as_handle())
    }

    /// Remove one direct child file if it is the expected object.
    ///
    /// The comparison and the removal act on one handle, which excludes every deletion and
    /// renaming by others in between: the name does not pass to another file after the
    /// comparison. Otherwise the removal follows [`Dir::remove`]. The caller keeps the file
    /// open from its own judgement until the return, because the identity names the file only
    /// while a handle holds it. That handle shares deletion, as [`Dir::open_file`] does.
    ///
    /// The identity belongs to the file and not to the name. Another name of the same file
    /// passes the comparison, only the given name goes, and the content stays under the
    /// other one; a caller that must not leave it asks [`link_count`] first. The content is
    /// not compared.
    ///
    /// # Errors
    /// `Changed` when another file stands under the name, and the errors of
    /// [`Dir::remove`]. After each of them the name stays as it was.
    pub fn remove_expected(&self, name: &OsStr, expected: FileIdentity) -> Result<(), DirError> {
        let file = self.open_expected(name, expected)?;
        delete_object("dir::remove_expected", file.as_handle())
    }

    /// Hold the expected file for its removal and keep its name in place.
    fn open_expected(&self, name: &OsStr, expected: FileIdentity) -> Result<OwnedHandle, DirError> {
        let file = open_component(
            self.as_handle(),
            name,
            &OpenRequest {
                kind: Kind::File,
                desired_access: DELETE,
                share: FILE_SHARE_READ | FILE_SHARE_WRITE,
                disposition: Disposition::Open,
            },
        )?;
        if identity(file.as_handle())? == expected {
            Ok(file)
        } else {
            Err(DirError::Changed)
        }
    }

    /// Remove one direct child that is a symbolic link or a junction.
    ///
    /// The link itself is opened, judged and removed through one handle; its target is
    /// never opened. A volume mount point has the mark of a junction and is removed
    /// like one, without a change to the volume.
    ///
    /// # Errors
    /// `KindMismatch` for an ordinary file or directory, `LinkRefused` for a cloud
    /// placeholder and every other reparse point; `NotFound`, `NameRefused`, `Busy`
    /// or `System`. A refused object stays in place.
    pub fn remove_link(&self, name: &OsStr) -> Result<(), DirError> {
        const OPERATION: &str = "dir::remove_link";
        let text = validate_component(name)?;
        // Without a kind option the host opens a link of either kind.
        let request = OpenRequest {
            kind: Kind::File,
            desired_access: DELETE,
            share: SHARE_ALL,
            disposition: Disposition::Open,
        };
        with_placeholders_exposed(OPERATION, || {
            let object = native_open(self.as_handle(), text, &request, 0)
                .map_err(|status| open_refusal(OPERATION, status))?;
            match reparse_tag(OPERATION, object.as_handle())? {
                None => Err(DirError::KindMismatch),
                Some(IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT) => {
                    delete_object(OPERATION, object.as_handle())
                }
                Some(_) => Err(DirError::LinkRefused(name.to_owned())),
            }
        })?
    }

    /// The directory's path at the time of the call, without a verbatim prefix.
    ///
    /// For process starts and messages. Reopening the path gives up the held
    /// object's guarantee unless the caller compares identities afterwards.
    ///
    /// # Errors
    /// `System` when the host cannot name the object.
    pub fn current_path(&self) -> Result<PathBuf, DirError> {
        Ok(drive_path("dir::current_path", self.as_handle())?)
    }
}

/// Open a file that carries exactly the named rule, by the rule of [`Dir::open_granted`].
///
/// The file shares reading, writing and deletion, as with [`Dir::open_file`]. A second name
/// of the file is no reason to refuse it, because the rule covers the file under each name.
///
/// # Errors
/// The errors of [`Dir::open_granted`].
pub fn open_granted_file(
    path: &Path,
    access: Access,
    rule: &AccessPolicy,
) -> Result<File, AccessError> {
    open_granted_object(path, Kind::File, access, rule).map(File::from)
}

fn open_granted_object(
    path: &Path,
    kind: Kind,
    access: Access,
    rule: &AccessPolicy,
) -> Result<OwnedHandle, AccessError> {
    const OPERATION: &str = "dir::open_granted";
    let (letter, names) = letter_and_names(path)?;
    let last = names.last().ok_or(DirError::PathForm)?;
    let below = names.join(OsStr::new("\\"));
    let below = below
        .to_str()
        .ok_or(DirError::NameRefused(NameRefusal::NotText))?;
    let drive = format!("{}:", char::from(letter));
    let device = drive_device(OPERATION, &drive)?;
    let request = OpenRequest::existing(kind, access);
    let object = open_validated(None, last, &format!(r"\??\{drive}\{below}"), &request)?;
    if let StorageKind::Unsupported(name) = storage_kind(object.as_handle())? {
        return Err(DirError::StorageUnsupported(name).into());
    }
    // The form with a drive letter would ask the mount manager as well, which a container
    // can be denied; the form with the device comes from the object's handle.
    let stored = final_path(OPERATION, object.as_handle(), VOLUME_NAME_NT)?;
    if !is_path_on_device(&OsString::from_wide(&stored), device, below) {
        return Err(DirError::LinkRefused(path.as_os_str().to_owned()).into());
    }
    verify_exact(object.as_handle(), rule)?;
    if access == Access::ReadPreserving {
        keep_access_time(object.as_handle())?;
    }
    Ok(object)
}

/// Whether `stored`, a path in the form with the device, is `below` on `device`.
fn is_path_on_device(stored: &OsStr, device: OsString, below: &str) -> bool {
    let mut expected = device;
    expected.push("\\");
    expected.push(below);
    stored.eq_ignore_ascii_case(&expected)
}

/// The stored long path of an open file or directory, without a verbatim prefix.
///
/// An object that was opened by an 8.3 short name or in another spelling is named as
/// the host stores it. The path serves reports and comparisons of names. It never
/// replaces the handle: another object can stand at the path when it is opened.
///
/// # Errors
/// `System` when the host cannot name the object below a drive letter.
pub fn stored_path(object: BorrowedHandle<'_>) -> Result<PathBuf, DirError> {
    Ok(drive_path("dir::stored_path", object)?)
}

/// Read the [`ChangeStamp`] of an open file or directory.
///
/// # Errors
/// Returns the host's error; the write time never stands in for the change time.
#[allow(unsafe_code)]
pub fn change_stamp(object: BorrowedHandle<'_>) -> Result<ChangeStamp, SystemError> {
    const OPERATION: &str = "dir::change_stamp";
    let identity = identity(object)?;
    // The times come first: a change between the two queries then leaves an old time
    // in the stamp, and the next stamp differs.
    // SAFETY: `FileBasicInfo` fills a `FILE_BASIC_INFO`, which is integers only.
    let times = unsafe { query::<FILE_BASIC_INFO>(OPERATION, object, FileBasicInfo) }?;
    // SAFETY: as in `link_count`.
    let size = unsafe { query::<FILE_STANDARD_INFO>(OPERATION, object, FileStandardInfo) }?;
    Ok(ChangeStamp {
        identity,
        length: size.EndOfFile,
        written: times.LastWriteTime,
        changed: times.ChangeTime,
        names: size.NumberOfLinks,
    })
}

/// Read the identity of an open file or directory.
///
/// # Errors
/// Returns the host's error; there is no fallback to the 64-bit file index.
#[allow(unsafe_code)]
pub fn identity(object: BorrowedHandle<'_>) -> Result<FileIdentity, SystemError> {
    // SAFETY: `FileIdInfo` fills a `FILE_ID_INFO`, which is integers only.
    let information = unsafe { query::<FILE_ID_INFO>("dir::identity", object, FileIdInfo) }?;
    Ok(FileIdentity {
        volume: information.VolumeSerialNumber,
        file: u128::from_le_bytes(information.FileId.Identifier),
    })
}

/// Count the names of an open file. More than one means that another name
/// reaches the same bytes.
///
/// # Errors
/// Returns the host's error.
#[allow(unsafe_code)]
pub fn link_count(file: BorrowedHandle<'_>) -> Result<u32, SystemError> {
    // SAFETY: `FileStandardInfo` fills a `FILE_STANDARD_INFO`; the host writes
    // zero or one to its two flags.
    unsafe { query::<FILE_STANDARD_INFO>("dir::link_count", file, FileStandardInfo) }
        .map(|information| information.NumberOfLinks)
}

/// Read the type of an open object. No access right is needed.
#[allow(unsafe_code)]
pub(super) fn is_directory(
    operation: &'static str,
    object: BorrowedHandle<'_>,
) -> Result<bool, SystemError> {
    // SAFETY: as in `link_count`.
    unsafe { query::<FILE_STANDARD_INFO>(operation, object, FileStandardInfo) }
        .map(|information| information.Directory)
}

/// Whether an open object is removed or marked for deletion. No access right is needed.
#[allow(unsafe_code)]
pub(super) fn is_removed(
    operation: &'static str,
    object: BorrowedHandle<'_>,
) -> Result<bool, SystemError> {
    // SAFETY: as in `link_count`.
    unsafe { query::<FILE_STANDARD_INFO>(operation, object, FileStandardInfo) }
        .map(|information| information.DeletePending || information.NumberOfLinks == 0)
}

/// Whether [`open_component`] takes an existing object or makes a new one.
pub(super) enum Disposition<'a> {
    Open,
    /// Fail with `AlreadyExists` if the name is taken. The object carries the
    /// descriptor from its first moment.
    CreateNew(&'a SecurityDescriptor),
}

/// One relative native open. The access and publish leaves share it so that the
/// link refusal and the name rule have one implementation.
pub(super) struct OpenRequest<'a> {
    pub(super) kind: Kind,
    /// Windows access mask. The operation adds `SYNCHRONIZE` for synchronous I/O
    /// and `FILE_READ_ATTRIBUTES` for the link check.
    pub(super) desired_access: u32,
    /// Windows share mask.
    pub(super) share: u32,
    pub(super) disposition: Disposition<'a>,
}

impl OpenRequest<'_> {
    /// Hold an existing object. A directory keeps its name while it is held; a file
    /// shares deletion, so that a holder does not stop a publication.
    ///
    /// The mask alone does not fulfil [`Access::ReadPreserving`]; a caller that opens
    /// with it also calls [`keep_access_time`].
    pub(super) const fn existing(kind: Kind, access: Access) -> Self {
        Self {
            kind,
            desired_access: desired_access(kind, access),
            share: match kind {
                Kind::Directory => FILE_SHARE_READ | FILE_SHARE_WRITE,
                Kind::File => SHARE_ALL,
            },
            disposition: Disposition::Open,
        }
    }
}

/// Hold the directory or file at an absolute path, by the rule of [`Dir::open_root`].
///
/// # Errors
/// The errors of [`Dir::open_root`].
pub(super) fn open_object(path: &Path, access: Access) -> Result<OwnedHandle, DirError> {
    let (drive, names) = drive_and_names(path)?;
    match drive.descend_existing(&names, Kind::Directory, access) {
        Err(DirError::KindMismatch) => drive.descend_existing(&names, Kind::File, access),
        opened => opened,
    }
}

/// Hold the directory at an absolute path with [`Access::Write`], although the caller may
/// not open the directories above it.
///
/// The host walks the path in one step, so no directory above is judged. Two comparisons
/// replace the descent of [`Dir::open_root`]: the last name is opened without following a
/// link, and the host's own path of the opened object must be the given one, on the volume
/// of the drive. A link above leads to another path and is refused. The spelling may differ
/// in the case of ASCII letters only, so an 8.3 short name is refused too.
///
/// # Errors
/// The errors of [`Dir::open_root`]. `LinkRefused` names the whole path when the object
/// lies elsewhere.
pub(super) fn open_below_closed(path: &Path) -> Result<Dir, DirError> {
    const OPERATION: &str = "dir::open_below_closed";
    let (drive, names) = drive_and_names(path)?;
    let last = names.last().ok_or(DirError::PathForm)?;
    let below = names.join(OsStr::new("\\"));
    let text = below.to_str().ok_or(NameRefusal::NotText)?;
    let request = OpenRequest::existing(Kind::Directory, Access::Write);
    let object = open_validated(Some(drive.as_handle()), last, text, &request)?;
    let stored = drive_path(OPERATION, object.as_handle())?;
    let expected = drive.current_path()?.join(&below);
    if stored.as_os_str().eq_ignore_ascii_case(&expected)
        && identity(object.as_handle())?.volume == identity(drive.as_handle())?.volume
    {
        Ok(Dir::from_handle(object))
    } else {
        Err(DirError::LinkRefused(path.as_os_str().to_owned()))
    }
}

/// Split an absolute path into its checked drive root and the names below it.
fn drive_and_names(path: &Path) -> Result<(Dir, Vec<&OsStr>), DirError> {
    let (letter, names) = letter_and_names(path)?;
    Ok((checked_drive("dir::open_root", letter)?, names))
}

/// Split an absolute path into its drive letter and the names below, without any open.
fn letter_and_names(path: &Path) -> Result<(u8, Vec<&OsStr>), DirError> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(DirError::PathForm);
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return Err(DirError::PathForm);
    };
    if components.next() != Some(Component::RootDir) {
        return Err(DirError::PathForm);
    }
    Ok((letter, plain_names(components)?))
}

/// Hold a drive root that is local NTFS and not substituted.
fn checked_drive(operation: &'static str, letter: u8) -> Result<Dir, DirError> {
    let drive = Dir::from_handle(open_drive(operation, letter)?);
    if let StorageKind::Unsupported(name) = drive.storage_kind()? {
        return Err(DirError::StorageUnsupported(name));
    }
    let place = final_path(operation, drive.as_handle(), VOLUME_NAME_NONE)?;
    if place != [u16::from(b'\\')] {
        return Err(DirError::StorageUnsupported("substituted drive".to_owned()));
    }
    Ok(drive)
}

/// Open or create exactly one component relative to a held directory.
///
/// The name passes [`super::validate_component`] first. The open does not follow
/// a reparse point; an opened reparse point is closed and refused. The handle is
/// synchronous and not inheritable.
///
/// # Errors
/// The errors of [`Dir::open_dir`], plus `AlreadyExists`.
pub(super) fn open_component(
    parent: BorrowedHandle<'_>,
    name: &OsStr,
    request: &OpenRequest<'_>,
) -> Result<OwnedHandle, DirError> {
    open_validated(Some(parent), name, validate_component(name)?, request)
}

/// Open or create the object at `text`, whose components the caller has validated and
/// whose last one is `name`. Only the last one is kept from being followed as a link.
/// Without a parent `text` is a complete native path.
fn open_validated(
    parent: Option<BorrowedHandle<'_>>,
    name: &OsStr,
    text: &str,
    request: &OpenRequest<'_>,
) -> Result<OwnedHandle, DirError> {
    let kind_option = match request.kind {
        Kind::Directory => FILE_DIRECTORY_FILE,
        Kind::File => FILE_NON_DIRECTORY_FILE,
    };
    with_placeholders_exposed("dir::open_component", || {
        match native_open(parent, text, request, kind_option) {
            Ok(object) if is_link("dir::open_component", object.as_handle())? => {
                Err(DirError::LinkRefused(name.to_owned()))
            }
            Ok(object) => Ok(object),
            Err(STATUS_NOT_A_DIRECTORY | STATUS_FILE_IS_A_DIRECTORY) => {
                Err(mismatch(parent, name, text))
            }
            Err(status) => Err(open_refusal("dir::open_component", status)),
        }
    })?
}

/// Name the reason why an object of the other kind stands at this name.
///
/// The host compares the kind before this module sees the object, so a link of
/// the other kind needs a second look. The result is a refusal either way.
fn mismatch(parent: Option<BorrowedHandle<'_>>, name: &OsStr, text: &str) -> DirError {
    let probe = OpenRequest {
        kind: Kind::File,
        desired_access: FILE_READ_ATTRIBUTES,
        share: SHARE_ALL,
        disposition: Disposition::Open,
    };
    let linked = native_open(parent, text, &probe, 0)
        .is_ok_and(|object| matches!(is_link("dir::open_component", object.as_handle()), Ok(true)));
    if linked {
        DirError::LinkRefused(name.to_owned())
    } else {
        DirError::KindMismatch
    }
}

/// Translate the status of a failed native open.
fn open_refusal(operation: &'static str, status: NTSTATUS) -> DirError {
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE => {
            DirError::NotFound
        }
        STATUS_OBJECT_NAME_COLLISION => DirError::AlreadyExists,
        // A name whose deletion is pending waits for another holder's close.
        STATUS_SHARING_VIOLATION | STATUS_DELETE_PENDING => DirError::Busy,
        _ => SystemError::from_ntstatus(operation, status).into(),
    }
}

/// The Windows access mask of one [`Access`] for one kind of object.
pub(super) const fn desired_access(kind: Kind, access: Access) -> u32 {
    let (traverse, read, write) = match kind {
        Kind::Directory => (
            TRAVERSE_DIRECTORY,
            FILE_LIST_DIRECTORY,
            FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY,
        ),
        // On a file the traverse bit would mean execution.
        Kind::File => (
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_READ_DATA,
            FILE_WRITE_DATA | FILE_APPEND_DATA,
        ),
    };
    match access {
        Access::Traverse => traverse,
        Access::Read => traverse | read,
        Access::ReadPreserving => traverse | read | FILE_WRITE_ATTRIBUTES,
        Access::Write => traverse | read | write,
        Access::Manage => traverse | WRITE_DAC,
    }
}

/// Collect the components of a descent and refuse all others before any open.
fn plain_names(components: Components<'_>) -> Result<Vec<&OsStr>, DirError> {
    let names = components
        .map(|component| match component {
            Component::Prefix(_) | Component::RootDir => Err(DirError::PathForm),
            Component::CurDir | Component::ParentDir | Component::Normal(_) => {
                let name = component.as_os_str();
                validate_component(name)?;
                Ok(name)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    if names.is_empty() {
        return Err(DirError::PathForm);
    }
    Ok(names)
}

/// Describe the storage below an open object.
fn storage_kind(object: BorrowedHandle<'_>) -> Result<StorageKind, SystemError> {
    let device = volume_device(object)?;
    let file_system = file_system_name(object)?;
    let placeholder = is_link("dir::storage_kind", object)?;
    Ok(classify_storage(device, file_system, placeholder))
}

/// Decide from the volume's own description whether it is local NTFS.
///
/// A server can report NTFS for a share, so the name alone decides nothing.
fn classify_storage(
    device: FILE_FS_DEVICE_INFORMATION,
    file_system: String,
    placeholder: bool,
) -> StorageKind {
    if device.Characteristics & FILE_REMOTE_DEVICE != 0 {
        StorageKind::Unsupported("network share".to_owned())
    } else if device.DeviceType != FILE_DEVICE_DISK {
        StorageKind::Unsupported(format!("device type {}", device.DeviceType))
    } else if file_system != "NTFS" {
        StorageKind::Unsupported(file_system)
    } else if placeholder {
        StorageKind::Unsupported("synchronized folder".to_owned())
    } else {
        StorageKind::LocalNtfs
    }
}

/// Drop the verbatim prefix that the host puts before a final path.
fn without_verbatim(path: &[u16]) -> Vec<u16> {
    let share = r"\\?\UNC\".encode_utf16().collect::<Vec<_>>();
    let plain = r"\\?\".encode_utf16().collect::<Vec<_>>();
    if let Some(rest) = path.strip_prefix(share.as_slice()) {
        return r"\\".encode_utf16().chain(rest.iter().copied()).collect();
    }
    path.strip_prefix(plain.as_slice()).unwrap_or(path).to_vec()
}

/// Memory for one listing request, aligned for the 64-bit fields of an entry.
#[repr(C, align(8))]
struct ListingBuffer([u8; LISTING_BYTES]);

/// Read one filled listing buffer. A broken chain or length yields `None`.
fn parse_listing(buffer: &[u8]) -> Option<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut rest = buffer;
    loop {
        let field = |offset: usize| {
            let bytes = rest.get(offset..)?.first_chunk::<4>()?;
            Some(u32::from_ne_bytes(*bytes))
        };
        let next = usize::try_from(field(offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset))?).ok()?;
        let attributes = field(offset_of!(FILE_FULL_DIR_INFO, FileAttributes))?;
        let length =
            usize::try_from(field(offset_of!(FILE_FULL_DIR_INFO, FileNameLength))?).ok()?;
        let name = rest
            .get(offset_of!(FILE_FULL_DIR_INFO, FileName)..)?
            .get(..length)?;
        let (units, odd) = name.as_chunks::<2>();
        if !odd.is_empty() {
            return None;
        }
        let units = units
            .iter()
            .map(|unit| u16::from_ne_bytes(*unit))
            .collect::<Vec<_>>();
        let name = OsString::from_wide(&units);
        if name != "." && name != ".." {
            let kind = if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                EntryKind::Link
            } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            entries.push(Entry { name, kind });
        }
        if next == 0 {
            return Some(entries);
        }
        rest = rest.get(next..)?;
    }
}

/// Whether the open object is a reparse point of any kind.
pub(super) fn is_link(
    operation: &'static str,
    object: BorrowedHandle<'_>,
) -> Result<bool, SystemError> {
    reparse_tag(operation, object).map(|tag| tag.is_some())
}

/// The kind of reparse point that the open object is, or `None` for an ordinary one.
///
/// Cloud placeholders count only inside [`with_placeholders_exposed`], which
/// this function enters itself.
#[allow(unsafe_code)]
fn reparse_tag(
    operation: &'static str,
    object: BorrowedHandle<'_>,
) -> Result<Option<u32>, SystemError> {
    let information = with_placeholders_exposed(operation, || {
        // SAFETY: `FileAttributeTagInfo` fills a `FILE_ATTRIBUTE_TAG_INFO`,
        // which is two integers.
        unsafe { query::<FILE_ATTRIBUTE_TAG_INFO>(operation, object, FileAttributeTagInfo) }
    })??;
    let linked = information.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    Ok(linked.then_some(information.ReparseTag))
}

/// Run `action` while this thread sees cloud placeholders as reparse points.
pub(super) fn with_placeholders_exposed<T>(
    operation: &'static str,
    action: impl FnOnce() -> T,
) -> Result<T, SystemError> {
    /// `PHCM_EXPOSE_PLACEHOLDERS` of the native interface.
    const EXPOSE: i8 = 2;
    let previous = set_placeholder_mode(operation, EXPOSE)?;
    let result = action();
    set_placeholder_mode(operation, previous)?;
    Ok(result)
}

/// Set this thread's placeholder view and return the earlier one.
#[allow(unsafe_code)]
fn set_placeholder_mode(operation: &'static str, mode: i8) -> Result<i8, SystemError> {
    // SAFETY: the call takes a value, changes this thread's mode only and
    // touches no memory of the caller.
    let previous = unsafe { RtlSetThreadPlaceholderCompatibilityMode(mode) };
    if previous < 0 {
        return Err(SystemError::new(
            operation,
            io::Error::other("the host refused the placeholder view"),
        ));
    }
    Ok(previous)
}

/// Open or create one name relative to `parent` without following a link.
///
/// The caller has validated `name`, which is a complete native path without a parent.
/// Errors are the unchanged native status.
#[allow(unsafe_code)]
pub(super) fn native_open<'a>(
    parent: impl Into<Option<BorrowedHandle<'a>>>,
    name: &str,
    request: &OpenRequest<'_>,
    kind_option: u32,
) -> Result<OwnedHandle, NTSTATUS> {
    let parent = parent.into();
    let mut units = name.encode_utf16().collect::<Vec<_>>();
    let bytes =
        u16::try_from(size_of_val(units.as_slice())).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_mut_ptr(),
    };
    let (disposition, descriptor) = match request.disposition {
        Disposition::Open => (FILE_OPEN, std::ptr::null()),
        Disposition::CreateNew(descriptor) => (FILE_CREATE, descriptor.as_ptr().cast_const()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: record_size::<OBJECT_ATTRIBUTES>(),
        RootDirectory: parent.map_or(std::ptr::null_mut(), |parent| parent.as_raw_handle()),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor.cast(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut handle = std::ptr::null_mut();
    // SAFETY: `attributes` points to the counted name, the borrowed parent, if any, and
    // the descriptor, all of which outlive this synchronous call; the handle and
    // status locations are writable; the optional buffers are absent.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            request.desired_access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &raw const attributes,
            &raw mut status_block,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            request.share,
            disposition,
            kind_option | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: a successful call stored an open handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Open the root directory of a drive letter with [`Access::Traverse`].
#[allow(unsafe_code)]
fn open_drive(operation: &'static str, letter: u8) -> Result<OwnedHandle, DirError> {
    let path = wide(operation, format!(r"\\?\{}:\", char::from(letter)))?;
    // SAFETY: the path is terminated; the security attributes and the template
    // are optional and absent.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            TRAVERSE_DIRECTORY | SYNCHRONIZE,
            SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: the handle comes straight from the call and has no other owner.
    unsafe { own_handle(operation, handle) }.map_err(|error| match error.code() {
        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => DirError::NotFound,
        _ => error.into(),
    })
}

/// Read one fixed-size information class of an open object.
///
/// # Safety
/// `class` fills a complete `T`, and every value the host writes is valid for it.
#[allow(unsafe_code)]
pub(super) unsafe fn query<T: Default>(
    operation: &'static str,
    object: BorrowedHandle<'_>,
    class: FILE_INFO_BY_HANDLE_CLASS,
) -> Result<T, SystemError> {
    let mut information = T::default();
    // SAFETY: the buffer is a writable `T` and the size names it; the caller
    // matched the class to the type.
    check(operation, unsafe {
        GetFileInformationByHandleEx(
            object.as_raw_handle(),
            class,
            (&raw mut information).cast::<c_void>(),
            record_size::<T>(),
        )
    })?;
    Ok(information)
}

/// The 32-bit size form that the system calls take.
fn buffer_size(operation: &'static str, size: usize) -> Result<u32, SystemError> {
    u32::try_from(size).map_err(|error| {
        SystemError::new(
            operation,
            io::Error::new(io::ErrorKind::InvalidInput, error),
        )
    })
}

/// Fill the buffer with the next entries of a directory.
#[allow(unsafe_code)]
fn list_into(
    directory: BorrowedHandle<'_>,
    class: FILE_INFO_BY_HANDLE_CLASS,
    buffer: &mut ListingBuffer,
) -> Result<(), SystemError> {
    with_placeholders_exposed("dir::read_dir", || {
        // SAFETY: the buffer is writable, aligned for the entries and as long as the
        // size says; the call returns after filling it.
        check("dir::read_dir", unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle(),
                class,
                (&raw mut buffer.0).cast(),
                record_size::<ListingBuffer>(),
            )
        })
    })?
}

/// Tell the host to leave the last access time alone for I/O through this handle.
///
/// The handle needs the right to write attributes. A zero field stays as it is.
#[allow(unsafe_code)]
pub(super) fn keep_access_time(object: BorrowedHandle<'_>) -> Result<(), SystemError> {
    let information = FILE_BASIC_INFO {
        LastAccessTime: -1,
        ..FILE_BASIC_INFO::default()
    };
    // SAFETY: the class reads one `FILE_BASIC_INFO` of the given size.
    check("dir::keep_access_time", unsafe {
        SetFileInformationByHandle(
            object.as_raw_handle(),
            FileBasicInfo,
            (&raw const information).cast(),
            record_size::<FILE_BASIC_INFO>(),
        )
    })
}

/// Free the object's name when its handle closes; other readers keep the bytes.
///
/// The open already granted deletion, so a denial here means that the object is
/// mapped or running.
#[allow(unsafe_code)]
fn delete_object(operation: &'static str, object: BorrowedHandle<'_>) -> Result<(), DirError> {
    let information = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: the class reads one `FILE_DISPOSITION_INFO_EX` of the given size.
    check(operation, unsafe {
        SetFileInformationByHandle(
            object.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const information).cast(),
            record_size::<FILE_DISPOSITION_INFO_EX>(),
        )
    })
    .map_err(|error| match error.code() {
        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_USER_MAPPED_FILE) => {
            DirError::Busy
        }
        _ => error.into(),
    })
}

/// The object's stored path below its drive letter, without a verbatim prefix.
fn drive_path(operation: &'static str, object: BorrowedHandle<'_>) -> Result<PathBuf, SystemError> {
    let path = final_path(operation, object, VOLUME_NAME_DOS)?;
    Ok(PathBuf::from(OsString::from_wide(&without_verbatim(&path))))
}

/// The device that a drive letter with its colon stands for. A drive of `subst` yields a
/// path, which is never the beginning of a path in the form with the device.
#[allow(unsafe_code)]
fn drive_device(operation: &'static str, drive: &str) -> Result<OsString, DirError> {
    let name = wide(operation, drive)?;
    let mut target = [0_u16; 1024];
    let capacity = buffer_size(operation, target.len())?;
    // SAFETY: the name is terminated and the buffer is writable for `capacity` units.
    let length = unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), capacity) };
    if length == 0 {
        let error = SystemError::last(operation);
        return Err(match error.code() {
            Some(ERROR_FILE_NOT_FOUND) => DirError::NotFound,
            _ => error.into(),
        });
    }
    // The first text is the mapping in effect; older ones follow it.
    let units = target.split(|unit| *unit == 0).next().unwrap_or_default();
    Ok(OsString::from_wide(units))
}

/// Ask the host for the object's path in the given volume form, unterminated.
#[allow(unsafe_code)]
fn final_path(
    operation: &'static str,
    object: BorrowedHandle<'_>,
    form: u32,
) -> Result<Vec<u16>, SystemError> {
    let mut path = vec![0_u16; 512];
    loop {
        let capacity = buffer_size(operation, path.len())?;
        // SAFETY: the buffer is writable for `capacity` units.
        let length = unsafe {
            GetFinalPathNameByHandleW(object.as_raw_handle(), path.as_mut_ptr(), capacity, form)
        };
        if length == 0 {
            return Err(SystemError::last(operation));
        }
        // On a short buffer the length is the required one; a rename between two
        // calls can require another round.
        let fits = length < capacity;
        path.resize(length as usize, 0);
        if fits {
            return Ok(path);
        }
    }
}

/// Read the device type and characteristics of the volume below an object.
#[allow(unsafe_code)]
fn volume_device(object: BorrowedHandle<'_>) -> Result<FILE_FS_DEVICE_INFORMATION, SystemError> {
    let mut information = FILE_FS_DEVICE_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the class fills one `FILE_FS_DEVICE_INFORMATION` of the given size;
    // both locations are writable and outlive the call on a synchronous handle.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            object.as_raw_handle(),
            &raw mut status_block,
            (&raw mut information).cast(),
            record_size::<FILE_FS_DEVICE_INFORMATION>(),
            FileFsDeviceInformation,
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus("dir::storage_kind", status));
    }
    Ok(information)
}

/// Read the name of the file system below an object.
#[allow(unsafe_code)]
fn file_system_name(object: BorrowedHandle<'_>) -> Result<String, SystemError> {
    let mut name = [0_u16; 261];
    let capacity = buffer_size("dir::storage_kind", name.len())?;
    // SAFETY: the name buffer is writable for `capacity` units; every other
    // output is optional and absent.
    check("dir::storage_kind", unsafe {
        GetVolumeInformationByHandleW(
            object.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            name.as_mut_ptr(),
            capacity,
        )
    })?;
    let units = name.split(|unit| *unit == 0).next().unwrap_or_default();
    Ok(String::from_utf16_lossy(units))
}

/// Links for the tests of this layer.
#[cfg(test)]
pub(super) mod links {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_DATA, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

    /// Make a junction, the link kind that needs no privilege.
    pub fn junction(link: &Path, target: &Path) {
        std::fs::create_dir(link).expect("link directory");
        turn_into_junction(link, target);
    }

    /// Turn an existing, empty directory into a junction to `target`.
    pub fn turn_into_junction(directory: &Path, target: &Path) {
        let units = format!(r"\??\{}", target.to_str().expect("text path"))
            .encode_utf16()
            .collect::<Vec<_>>();
        let name_bytes = u16::try_from(units.len() * 2).expect("short name");
        let mut data = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
        // Data length, reserved, substitute offset and length, print offset and
        // length; both names are terminated and the print name is empty.
        for field in [name_bytes + 12, 0, 0, name_bytes, name_bytes + 2, 0] {
            data.extend(field.to_le_bytes());
        }
        for unit in units.into_iter().chain([0, 0]) {
            data.extend(unit.to_le_bytes());
        }
        set_reparse_point(directory, &data);
    }

    /// Turn an empty directory or a file into the reparse point that `data` describes.
    #[allow(unsafe_code)]
    pub fn set_reparse_point(path: &Path, data: &[u8]) {
        let handle = OpenOptions::new()
            // The host asks for no more, so the right to create files suffices.
            .access_mode(FILE_WRITE_DATA | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .expect("link handle");
        let mut returned = 0;
        // SAFETY: the input buffer has the given size, there is no output buffer,
        // and the byte count is writable on this synchronous handle.
        let set = unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr().cast(),
                u32::try_from(data.len()).expect("short data"),
                std::ptr::null_mut(),
                0,
                &raw mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(set, 0, "{}", std::io::Error::last_os_error());
    }
}

#[cfg(test)]
mod tests {
    use super::links::{junction, set_reparse_point};
    use super::{
        Access, Dir, DirError, Disposition, EntryKind, FileIdentity, Kind, LISTING_BYTES,
        OpenRequest, SHARE_ALL, StorageKind, change_stamp, classify_storage, delete_object,
        identity, is_path_on_device, link_count, open_component, open_granted_file, parse_listing,
        stored_path, without_verbatim,
    };
    use crate::platform::NameRefusal;
    use crate::platform::access::{self, AccessError, AccessPolicy, Reach, Rights};
    use crate::platform::confine::{
        Confinement, Network, PathGrant, ensure_profile, remove_profile, start_confined,
    };
    use crate::platform::ffi::{SecurityDescriptor, wide};
    use crate::platform::identity::{Principal, Role, TokenIdentity};
    use crate::platform::process::system_directory;
    use crate::platform::unit::{StartRecord, Stream, Wait, test_role};
    use std::ffi::OsStr;
    use std::fs::{self, File, FileTimes, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;
    use windows_sys::Wdk::System::SystemServices::{
        FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_DIR_NOT_EMPTY, ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DEVICE_DISK, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_DATA, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, GetShortPathNameW,
    };

    /// A fresh directory and the held value for it. Bind the directory first, so
    /// that the held handle closes before the cleanup.
    fn fixture() -> (TempDir, Dir) {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let root = Dir::open_root(temporary.path()).expect("held root");
        (temporary, root)
    }

    /// Say why a test could not decide, so that its pass is not read as evidence.
    fn not_measurable(reason: &str) {
        writeln!(std::io::stderr(), "not measurable on this host: {reason}").expect("diagnostic");
    }

    /// Set the last access time of a file or directory far into the past.
    fn age_access(path: &Path) -> SystemTime {
        let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .expect("attribute handle")
            .set_times(FileTimes::new().set_accessed(past))
            .expect("access time");
        past
    }

    fn accessed(path: &Path) -> SystemTime {
        let metadata = fs::metadata(path).expect("metadata");
        metadata.accessed().expect("access time")
    }

    /// The host's 8.3 form of a path, which is the path itself without short names.
    #[allow(unsafe_code)]
    fn short_path(path: &Path) -> PathBuf {
        let long = wide("probe", path).expect("wide path");
        let mut short = vec![0_u16; 1024];
        let capacity = u32::try_from(short.len()).expect("small buffer");
        // SAFETY: the path is terminated and the buffer is writable for `capacity`
        // units.
        let length = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), capacity) };
        assert!(length > 0 && length < capacity, "short path");
        short.truncate(length as usize);
        std::ffi::OsString::from_wide(&short).into()
    }

    /// ´test:unit:held-descent-reads-and-writes-below-the-root´
    #[test]
    fn held_descent_reads_and_writes_below_the_root() {
        let (temporary, root) = fixture();
        fs::create_dir_all(temporary.path().join("one/two")).expect("directories");
        fs::write(temporary.path().join("one/two/file"), "old").expect("file");
        let mut file = root
            .open_file(Path::new("one/two/file"), Access::Write)
            .expect("writable file");
        file.write_all(b"new").expect("write");
        let inner = root
            .open_dir(Path::new("ONE/Two"), Access::Read)
            .expect("directory in another spelling");
        let mut text = String::new();
        inner
            .open_file(Path::new("file"), Access::Read)
            .expect("readable file")
            .read_to_string(&mut text)
            .expect("read");
        assert_eq!(text, "new");
        assert!(matches!(
            root.open_file(Path::new("one/absent"), Access::Read),
            Err(DirError::NotFound)
        ));
    }

    /// ´test:unit:held-descent-refuses-junctions-that-paths-follow´
    #[test]
    fn held_descent_refuses_junctions_that_paths_follow() {
        let (temporary, root) = fixture();
        let target = temporary.path().join("target");
        fs::create_dir(&target).expect("target");
        fs::write(target.join("file"), "outside").expect("file");
        let link = temporary.path().join("link");
        junction(&link, &target);
        // Control: the ordinary path reaches the file through the junction.
        assert_eq!(
            fs::read_to_string(link.join("file")).expect("followed"),
            "outside"
        );
        let refused = |error: &DirError| matches!(error, DirError::LinkRefused(component) if component == "link");
        let through = root.open_file(Path::new("link/file"), Access::Read);
        assert!(refused(&through.expect_err("link on the way")));
        let last = root.open_dir(Path::new("link"), Access::Read);
        assert!(refused(&last.expect_err("link at the end")));
        let as_file = root.open_file(Path::new("link"), Access::Read);
        assert!(refused(&as_file.expect_err("link of the other kind")));
        assert!(refused(
            &Dir::open_root(&link).expect_err("link as the root")
        ));
        let removal = root.remove(OsStr::new("link"), Kind::Directory);
        assert!(refused(&removal.expect_err("link removal")));
        assert!(link.join("file").exists());
        let listed = root.read_dir().expect("listing");
        let entry = listed.iter().find(|entry| entry.name == "link");
        assert_eq!(entry.expect("listed link").kind, EntryKind::Link);
        fs::remove_dir(&link).expect("remove the junction itself");
    }

    /// ´test:unit:held-root-refuses-other-path-forms´
    #[test]
    fn held_root_refuses_other_path_forms() {
        for path in [
            "",
            "relative",
            r"\rooted",
            r"C:relative",
            r"C:\",
            r"\\server\share\directory",
            r"\\.\C:\directory",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\directory",
        ] {
            assert!(
                matches!(Dir::open_root(Path::new(path)), Err(DirError::PathForm)),
                "{path:?}"
            );
        }
        assert!(matches!(
            Dir::open_root(Path::new(r"C:\one\..\two")),
            Err(DirError::NameRefused(NameRefusal::Relative))
        ));
    }

    /// ´test:unit:drive-root-is-held-for-its-rule-and-descent´
    #[test]
    fn drive_root_is_held_for_its_rule_and_descent() {
        let (_temporary, root) = fixture();
        let place = root.current_path().expect("path");
        let drive = place.ancestors().last().expect("drive root");
        let held = Dir::open_drive_root(drive).expect("held drive root");
        assert_eq!(held.current_path().expect("path"), drive);
        Principal::owner_of(held.as_handle()).expect("owner of the drive root");
        let below = place.strip_prefix(drive).expect("path below the drive");
        let again = held
            .open_dir(below, Access::Traverse)
            .expect("descent from the drive root");
        assert_eq!(
            identity(again.as_handle()).expect("identity"),
            identity(root.as_handle()).expect("identity")
        );
        let Err(DirError::System(error)) = held.read_dir() else {
            panic!("the drive root was opened for listing");
        };
        assert_eq!(error.code(), Some(ERROR_ACCESS_DENIED));
        // Control: the ordinary root refuses the same path.
        assert!(matches!(Dir::open_root(drive), Err(DirError::PathForm)));
    }

    /// ´test:unit:drive-root-refuses-other-path-forms´
    #[test]
    fn drive_root_refuses_other_path_forms() {
        for path in [
            "",
            "C",
            "C:",
            "C:/",
            r"C:\\",
            r"C:\.",
            r"C:\a",
            r"1:\",
            r"\",
            "relative",
            r"\\host\share",
            r"\\?\C:\",
        ] {
            assert!(
                matches!(
                    Dir::open_drive_root(Path::new(path)),
                    Err(DirError::PathForm)
                ),
                "{path:?}"
            );
        }
    }

    /// ´test:unit:held-file-keeps-content-and-name´
    #[test]
    fn held_file_keeps_content_and_name() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        let other = temporary.path().join("other");
        let moved = temporary.path().join("moved");
        fs::write(&path, "kept").expect("file");
        fs::write(&other, "new").expect("other file");
        let writer = OpenOptions::new().write(true).open(&path).expect("writer");
        assert!(matches!(
            root.hold_file(Path::new("file")),
            Err(DirError::Busy)
        ));
        drop(writer);
        let mut held = root.hold_file(Path::new("file")).expect("held file");
        let writing = OpenOptions::new().write(true).open(&path);
        assert_eq!(
            writing.expect_err("write open").raw_os_error(),
            Some(ERROR_SHARING_VIOLATION.cast_signed())
        );
        assert!(fs::remove_file(&path).is_err());
        assert!(matches!(
            root.remove(OsStr::new("file"), Kind::File),
            Err(DirError::Busy)
        ));
        assert!(fs::rename(&path, &moved).is_err());
        assert!(fs::rename(&other, &path).is_err());
        let mut text = String::new();
        held.read_to_string(&mut text).expect("read");
        assert_eq!(text, "kept");
        root.open_file(Path::new("file"), Access::Read)
            .expect("second reader");
        drop(held);
        // Control: an ordinary read handle stops none of the four.
        let reader = root
            .open_file(Path::new("file"), Access::Read)
            .expect("ordinary reader");
        fs::write(&path, "changed").expect("write beside an ordinary reader");
        fs::rename(&path, &moved).expect("rename beside an ordinary reader");
        fs::rename(&other, &moved).expect("replacement beside an ordinary reader");
        drop(reader);
        let reader = root
            .open_file(Path::new("moved"), Access::Read)
            .expect("reader of the replacement");
        fs::remove_file(&moved).expect("removal beside an ordinary reader");
        drop(reader);
    }

    /// ´test:unit:held-file-follows-no-link-and-takes-no-directory´
    #[test]
    fn held_file_follows_no_link_and_takes_no_directory() {
        let (temporary, root) = fixture();
        let target = temporary.path().join("target");
        fs::create_dir(&target).expect("target");
        fs::write(target.join("file"), "outside").expect("file");
        junction(&temporary.path().join("link"), &target);
        assert!(matches!(
            root.hold_file(Path::new("link/file")),
            Err(DirError::LinkRefused(component)) if component == "link"
        ));
        assert!(matches!(
            root.hold_file(Path::new("target")),
            Err(DirError::KindMismatch)
        ));
        root.hold_file(Path::new("target/file"))
            .expect("file on the plain way");
    }

    /// ´test:unit:link-removal-spares-the-target´
    #[test]
    fn link_removal_spares_the_target() {
        let (temporary, root) = fixture();
        let target = temporary.path().join("target");
        fs::create_dir(&target).expect("target");
        fs::write(target.join("file"), "kept").expect("file");
        let link = temporary.path().join("link");
        junction(&link, &target);
        // Control: the ordinary removal refuses the link.
        assert!(matches!(
            root.remove(OsStr::new("link"), Kind::Directory),
            Err(DirError::LinkRefused(_))
        ));
        root.remove_link(OsStr::new("link")).expect("link removal");
        assert!(fs::symlink_metadata(&link).is_err());
        assert_eq!(
            fs::read_to_string(target.join("file")).expect("target file"),
            "kept"
        );
    }

    /// ´test:unit:link-removal-refuses-everything-else´
    #[test]
    fn link_removal_refuses_everything_else() {
        let (temporary, root) = fixture();
        let file = temporary.path().join("file");
        let directory = temporary.path().join("directory");
        let foreign = temporary.path().join("foreign");
        fs::write(&file, "").expect("file");
        fs::create_dir(&directory).expect("directory");
        fs::write(&foreign, "").expect("file");
        // A tag without the vendor's bit carries an identifier before its data.
        let mut data = 0x42_u32.to_le_bytes().to_vec();
        data.extend([4, 0, 0, 0]);
        data.extend([7; 16]);
        data.extend([1; 4]);
        set_reparse_point(&foreign, &data);
        for name in ["file", "directory"] {
            assert!(
                matches!(
                    root.remove_link(OsStr::new(name)),
                    Err(DirError::KindMismatch)
                ),
                "{name}"
            );
        }
        assert!(matches!(
            root.remove_link(OsStr::new("foreign")),
            Err(DirError::LinkRefused(name)) if name == "foreign"
        ));
        for path in [&file, &directory, &foreign] {
            assert!(fs::symlink_metadata(path).is_ok(), "{}", path.display());
        }
        assert!(matches!(
            root.remove_link(OsStr::new("absent")),
            Err(DirError::NotFound)
        ));
        assert!(matches!(
            root.remove_link(OsStr::new(r"directory\link")),
            Err(DirError::NameRefused(NameRefusal::Character('\\')))
        ));
    }

    /// The comparison counts only on a host where the control updates the time.
    /// ´test:unit:preserving-read-leaves-the-access-time´
    #[test]
    fn preserving_read_leaves_the_access_time() {
        let (temporary, root) = fixture();
        let file = temporary.path().join("file");
        let directory = temporary.path().join("directory");
        fs::write(&file, "content").expect("file");
        fs::create_dir(&directory).expect("directory");
        fs::write(directory.join("child"), "").expect("child");
        let read = |access| {
            let mut text = String::new();
            root.open_file(Path::new("file"), access)
                .expect("file")
                .read_to_string(&mut text)
                .expect("read");
            assert_eq!(text, "content");
        };
        let list = |access| {
            for held in [
                root.open_dir(Path::new("directory"), access)
                    .expect("directory below the root"),
                Dir::open_root_with(&directory, access).expect("directory as the root"),
            ] {
                assert_eq!(held.read_dir().expect("listing").len(), 1);
            }
        };
        let past = age_access(&file);
        read(Access::ReadPreserving);
        assert_eq!(accessed(&file), past);
        read(Access::Read);
        if accessed(&file) == past {
            not_measurable("reading a file does not update its access time");
        }
        let past = age_access(&directory);
        list(Access::ReadPreserving);
        assert_eq!(accessed(&directory), past);
        list(Access::Read);
        if accessed(&directory) == past {
            not_measurable("listing a directory does not update its access time");
        }
    }

    /// ´test:unit:preserving-read-needs-the-right-to-write-attributes´
    #[test]
    fn preserving_read_needs_the_right_to_write_attributes() {
        let (_temporary, root) = fixture();
        // The owner may read and delete the file and nothing else.
        let descriptor =
            SecurityDescriptor::from_sddl("probe", "D:P(A;;FRSD;;;OW)").expect("descriptor");
        let request = OpenRequest {
            kind: Kind::File,
            desired_access: FILE_READ_DATA,
            share: SHARE_ALL,
            disposition: Disposition::CreateNew(&descriptor),
        };
        drop(open_component(root.as_handle(), OsStr::new("file"), &request).expect("new file"));
        root.open_file(Path::new("file"), Access::Read)
            .expect("control: plain reading is permitted");
        let Err(DirError::System(error)) =
            root.open_file(Path::new("file"), Access::ReadPreserving)
        else {
            panic!("a handle without the promised property was returned");
        };
        assert_eq!(error.code(), Some(ERROR_ACCESS_DENIED));
    }

    /// ´test:unit:change-stamp-sees-a-write-behind-a-restored-time´
    #[test]
    fn change_stamp_sees_a_write_behind_a_restored_time() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        fs::write(&path, "first").expect("file");
        let reader = root
            .open_file(Path::new("file"), Access::Read)
            .expect("reader");
        let look = |file: &File| {
            let metadata = file.metadata().expect("metadata");
            (metadata.len(), metadata.modified().expect("write time"))
        };
        let stamp = change_stamp(reader.as_handle()).expect("stamp");
        let seen = look(&reader);
        // Longer than one step of the clock that stamps the change.
        std::thread::sleep(Duration::from_millis(50));
        let mut writer = OpenOptions::new().write(true).open(&path).expect("writer");
        writer.write_all(b"other").expect("same length");
        writer
            .set_times(FileTimes::new().set_modified(seen.1))
            .expect("restored write time");
        // The stamp is judged after the writer's close; until then the hold refuses.
        assert!(matches!(
            root.hold_file(Path::new("file")),
            Err(DirError::Busy)
        ));
        drop(writer);
        // Control: length and write time alone miss the change.
        assert_eq!(look(&reader), seen);
        assert_ne!(change_stamp(reader.as_handle()).expect("stamp"), stamp);
    }

    /// ´test:unit:change-stamp-follows-rule-and-names-but-not-reads´
    #[test]
    fn change_stamp_follows_rule_and_names_but_not_reads() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        fs::write(&path, "content").expect("file");
        let stamp = || {
            let file = root
                .open_file(Path::new("file"), Access::Traverse)
                .expect("file");
            change_stamp(file.as_handle()).expect("stamp")
        };
        let first = stamp();
        std::thread::sleep(Duration::from_millis(50));
        let mut text = String::new();
        root.open_file(Path::new("file"), Access::Read)
            .expect("reader")
            .read_to_string(&mut text)
            .expect("read");
        assert_eq!(stamp(), first);
        let managed = root
            .open_file(Path::new("file"), Access::Manage)
            .expect("managed file");
        let owner = Principal::owner_of(managed.as_handle()).expect("owner");
        access::apply(managed.as_handle(), &AccessPolicy::owner_only(owner)).expect("new rule");
        drop(managed);
        let ruled = stamp();
        assert_ne!(ruled, first);
        fs::hard_link(&path, temporary.path().join("second")).expect("hard link");
        assert_ne!(stamp(), ruled);
    }

    /// ´test:unit:preserving-open-leaves-the-change-stamp´
    #[test]
    fn preserving_open_leaves_the_change_stamp() {
        let (temporary, root) = fixture();
        fs::write(temporary.path().join("file"), "content").expect("file");
        let open = |access| root.open_file(Path::new("file"), access).expect("file");
        let first = change_stamp(open(Access::Traverse).as_handle()).expect("stamp");
        std::thread::sleep(Duration::from_millis(50));
        let mut text = String::new();
        open(Access::ReadPreserving)
            .read_to_string(&mut text)
            .expect("read");
        let second = change_stamp(open(Access::Traverse).as_handle()).expect("stamp");
        assert_eq!(second, first);
    }

    /// ´test:unit:stored-path-ignores-the-opened-spelling´
    #[test]
    fn stored_path_ignores_the_opened_spelling() {
        let (temporary, root) = fixture();
        let name = "A long File name.text";
        fs::write(temporary.path().join(name), "").expect("file");
        let expected = root.current_path().expect("path").join(name);
        let stored = |spelling: &OsStr| {
            let file = root
                .open_file(Path::new(spelling), Access::Traverse)
                .expect("file");
            stored_path(file.as_handle()).expect("stored path")
        };
        assert_eq!(stored(OsStr::new("a LONG file NAME.TEXT")), expected);
        assert_eq!(
            stored_path(root.as_handle()).expect("directory path"),
            root.current_path().expect("path")
        );
        let short = short_path(&expected);
        let short = short.file_name().expect("short name");
        if short == name {
            not_measurable("the volume gives no short names");
        } else {
            assert_eq!(stored(short), expected);
        }
    }

    /// ´test:unit:held-descent-refuses-escapes-and-streams´
    #[test]
    fn held_descent_refuses_escapes_and_streams() {
        let (temporary, root) = fixture();
        fs::create_dir(temporary.path().join("inner")).expect("directory");
        fs::write(temporary.path().join("file"), "content").expect("file");
        // Control: the ordinary path reaches the stream of the file.
        fs::write(temporary.path().join("file:stream"), "hidden").expect("stream");
        assert!(matches!(
            root.open_file(Path::new("file:stream"), Access::Read),
            Err(DirError::NameRefused(NameRefusal::Character(':')))
        ));
        for path in ["..", "inner/../file", "./file"] {
            assert!(
                matches!(
                    root.open_file(Path::new(path), Access::Read),
                    Err(DirError::NameRefused(NameRefusal::Relative))
                ),
                "{path:?}"
            );
        }
        for path in ["", r"\file", r"C:\file", "C:file"] {
            assert!(
                matches!(
                    root.open_file(Path::new(path), Access::Read),
                    Err(DirError::PathForm)
                ),
                "{path:?}"
            );
        }
        assert!(matches!(
            root.remove(OsStr::new(r"inner\file"), Kind::File),
            Err(DirError::NameRefused(NameRefusal::Character('\\')))
        ));
    }

    /// ´test:unit:held-descent-separates-files-from-directories´
    #[test]
    fn held_descent_separates_files_from_directories() {
        let (temporary, root) = fixture();
        fs::create_dir(temporary.path().join("directory")).expect("directory");
        fs::write(temporary.path().join("file"), "").expect("file");
        for result in [
            root.open_dir(Path::new("file"), Access::Read).err(),
            root.open_file(Path::new("directory"), Access::Read).err(),
            root.open_file(Path::new("file/below"), Access::Read).err(),
            root.remove(OsStr::new("file"), Kind::Directory).err(),
            root.remove(OsStr::new("directory"), Kind::File).err(),
        ] {
            assert!(matches!(result, Some(DirError::KindMismatch)), "{result:?}");
        }
        assert!(temporary.path().join("file").exists());
        assert!(temporary.path().join("directory").exists());
    }

    /// ´test:unit:held-listing-is-complete-and-repeatable´
    #[test]
    fn held_listing_is_complete_and_repeatable() {
        let (temporary, root) = fixture();
        assert_eq!(root.read_dir().expect("empty listing"), []);
        // More entries than one request returns.
        let mut expected = (0..LISTING_BYTES / 64)
            .map(|index| format!("entry-{index:04}"))
            .collect::<Vec<_>>();
        for name in &expected {
            fs::write(temporary.path().join(name), "").expect("file");
        }
        fs::create_dir(temporary.path().join("nested")).expect("directory");
        expected.push("nested".to_owned());
        for _ in 0..2 {
            let mut entries = root.read_dir().expect("listing");
            entries.sort_by(|left, right| left.name.cmp(&right.name));
            let names = entries.iter().map(|entry| entry.name.to_str());
            assert!(names.eq(expected.iter().map(|name| Some(name.as_str()))));
            for entry in entries {
                let directory = entry.name == "nested";
                assert_eq!(entry.kind == EntryKind::Directory, directory);
                assert_eq!(entry.kind == EntryKind::File, !directory);
            }
        }
    }

    /// ´test:unit:traverse-handle-does-not-list´
    #[test]
    fn traverse_handle_does_not_list() {
        let (temporary, root) = fixture();
        fs::create_dir(temporary.path().join("inner")).expect("directory");
        fs::write(temporary.path().join("inner/file"), "").expect("file");
        let inner = root
            .open_dir(Path::new("inner"), Access::Traverse)
            .expect("traverse handle");
        let Err(DirError::System(error)) = inner.read_dir() else {
            panic!("a traverse handle listed the directory");
        };
        assert_eq!(error.code(), Some(ERROR_ACCESS_DENIED));
        assert!(inner.open_file(Path::new("file"), Access::Read).is_ok());
    }

    /// ´test:unit:broken-listing-chain-is-refused´
    #[test]
    fn broken_listing_chain_is_refused() {
        assert_eq!(parse_listing(&[0; 64]), None);
        let mut entry = vec![0_u8; 80];
        entry[60] = 2;
        entry[68] = b'a';
        assert_eq!(parse_listing(&entry).expect("one entry")[0].name, "a");
        let mut long = entry.clone();
        long[60] = 200;
        assert_eq!(parse_listing(&long), None);
        let mut odd = entry.clone();
        odd[60] = 3;
        assert_eq!(parse_listing(&odd), None);
        entry[0] = 100;
        assert_eq!(parse_listing(&entry), None);
    }

    /// ´test:unit:removal-frees-the-name-under-a-reader´
    #[test]
    fn removal_frees_the_name_under_a_reader() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        fs::write(&path, "kept").expect("file");
        let mut permissions = fs::metadata(&path).expect("metadata").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions).expect("read-only attribute");
        let mut reader = root
            .open_file(Path::new("file"), Access::Read)
            .expect("reader");
        root.remove(OsStr::new("file"), Kind::File)
            .expect("removal");
        // Without POSIX semantics the name would stay taken until the reader closes.
        fs::write(&path, "next").expect("free name");
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("read");
        assert_eq!(text, "kept");
        assert!(matches!(
            root.remove(OsStr::new("absent"), Kind::File),
            Err(DirError::NotFound)
        ));
    }

    /// ´test:unit:removal-keeps-full-and-foreign-held-objects´
    #[test]
    fn removal_keeps_full_and_foreign_held_objects() {
        let (temporary, root) = fixture();
        let full = temporary.path().join("full");
        fs::create_dir(&full).expect("directory");
        fs::write(full.join("file"), "").expect("file");
        let Err(DirError::System(error)) = root.remove(OsStr::new("full"), Kind::Directory) else {
            panic!("a directory with entries was removed");
        };
        assert_eq!(error.code(), Some(ERROR_DIR_NOT_EMPTY));
        let holder = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(full.join("file"))
            .expect("exclusive holder");
        let held = root
            .open_dir(Path::new("full"), Access::Read)
            .expect("held directory");
        assert!(matches!(
            held.remove(OsStr::new("file"), Kind::File),
            Err(DirError::Busy)
        ));
        drop(holder);
        held.remove(OsStr::new("file"), Kind::File)
            .expect("file removal");
        drop(held);
        root.remove(OsStr::new("full"), Kind::Directory)
            .expect("empty directory removal");
        assert!(!full.exists());
    }

    /// ´test:unit:expected-removal-keeps-another-file-under-the-name´
    #[test]
    fn expected_removal_keeps_another_file_under_the_name() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        let name = OsStr::new("file");
        fs::write(&path, "judged").expect("file");
        let judged = root
            .open_file(Path::new("file"), Access::Read)
            .expect("judged file");
        let expected = identity(judged.as_handle()).expect("identity");
        let other = temporary.path().join("other");
        fs::write(&other, "other").expect("other file");
        fs::rename(&other, &path).expect("exchange before the comparison");
        assert!(matches!(
            root.remove_expected(name, expected),
            Err(DirError::Changed)
        ));
        assert_eq!(fs::read_to_string(&path).expect("content"), "other");
        fs::remove_file(&path).expect("removal");
        assert!(matches!(
            root.remove_expected(name, expected),
            Err(DirError::NotFound)
        ));
        fs::create_dir(&path).expect("directory");
        assert!(matches!(
            root.remove_expected(name, expected),
            Err(DirError::KindMismatch)
        ));
        assert!(path.exists());
    }

    /// The removal is taken apart here, so that the exchange falls between its two steps.
    /// ´test:unit:expected-removal-excludes-an-exchange-after-the-comparison´
    #[test]
    fn expected_removal_excludes_an_exchange_after_the_comparison() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        let other = temporary.path().join("other");
        let moved = temporary.path().join("moved");
        let name = OsStr::new("file");
        fs::write(&path, "judged").expect("file");
        fs::write(&other, "other").expect("other file");
        let judged = root
            .open_file(Path::new("file"), Access::Read)
            .expect("judged file");
        let expected = identity(judged.as_handle()).expect("identity");

        let compared = root.open_expected(name, expected).expect("compared file");
        assert!(fs::rename(&path, &moved).is_err());
        assert!(fs::rename(&other, &path).is_err());
        assert!(fs::remove_file(&path).is_err());
        assert!(matches!(root.remove(name, Kind::File), Err(DirError::Busy)));
        drop(compared);
        // Control: the comparison alone held the name, not the judged handle.
        fs::rename(&path, &moved).expect("rename after the release");
        fs::rename(&moved, &path).expect("rename back");

        let compared = root.open_expected(name, expected).expect("compared file");
        delete_object("probe", compared.as_handle()).expect("removal");
        drop(compared);
        assert!(!path.exists());
        assert_eq!(fs::read_to_string(&other).expect("content"), "other");
    }

    /// ´test:unit:expected-removal-takes-one-name-of-the-file´
    #[test]
    fn expected_removal_takes_one_name_of_the_file() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        let second = temporary.path().join("second");
        fs::write(&path, "kept").expect("file");
        fs::hard_link(&path, &second).expect("hard link");
        let judged = root
            .open_file(Path::new("file"), Access::Read)
            .expect("judged file");
        let expected = identity(judged.as_handle()).expect("identity");
        root.remove_expected(OsStr::new("second"), expected)
            .expect("removal of the second name");
        assert!(!second.exists());
        assert_eq!(fs::read_to_string(&path).expect("content"), "kept");
        assert_eq!(link_count(judged.as_handle()).expect("count"), 1);

        let holder = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
            .expect("holder without shared deletion");
        assert!(matches!(
            root.remove_expected(OsStr::new("file"), expected),
            Err(DirError::Busy)
        ));
        drop(holder);
        root.remove_expected(OsStr::new("file"), expected)
            .expect("removal of the last name");
        assert!(!path.exists());
    }

    fn me() -> Principal {
        Principal::current().expect("current principal")
    }

    /// A rule with an entry for the system and none for its owner, the calling account.
    fn closed_rule(root: &Dir) -> AccessPolicy {
        let descriptor =
            SecurityDescriptor::from_sddl("probe", "D:P(A;;FA;;;SY)").expect("descriptor");
        let request = OpenRequest {
            disposition: Disposition::CreateNew(&descriptor),
            ..OpenRequest::existing(Kind::File, Access::Traverse)
        };
        let made = open_component(root.as_handle(), OsStr::new("model"), &request).expect("model");
        access::observed(made.as_handle())
            .and_then(|rule| rule.to_policy())
            .expect("closed rule")
    }

    /// ´test:unit:granted-object-opens-below-a-closed-parent´
    #[test]
    fn granted_object_opens_below_a_closed_parent() {
        let (_temporary, root) = fixture();
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker");
        let open = AccessPolicy::owner_only(me());
        let rule = AccessPolicy::owner_and_writer(me(), worker);
        let parent = access::create_dir_with(&root, OsStr::new("closed"), &open).expect("parent");
        drop(access::create_dir_with(&parent, OsStr::new("run"), &rule).expect("directory"));
        drop(access::create_new_with(&parent, OsStr::new("file"), &rule).expect("file"));
        let place = parent.current_path().expect("path");
        drop(parent);
        let closed = closed_rule(&root);
        let parent = root
            .open_dir(Path::new("closed"), Access::Manage)
            .expect("managed parent");
        access::apply(parent.as_handle(), &closed).expect("closed parent");
        let (directory, file) = (place.join("run"), place.join("file"));
        let listing = fs::read_dir(&place).map(drop);
        let descent = Dir::open_root(&directory).map(drop);
        let held = Dir::open_granted(&directory, Access::Write, &rule);
        let read = open_granted_file(&file, Access::Read, &rule);
        let upper = PathBuf::from(directory.to_str().expect("text").to_ascii_uppercase());
        let other_case = Dir::open_granted(&upper, Access::Read, &rule).map(drop);
        let other_rule = Dir::open_granted(&directory, Access::Read, &open).map(drop);
        let other_file_rule = open_granted_file(&file, Access::Read, &open).map(drop);
        let other_kind = open_granted_file(&directory, Access::Read, &rule).map(drop);
        let absent = Dir::open_granted(&place.join("absent"), Access::Read, &rule).map(drop);
        // The parent opens again before any claim, so that a failure leaves no closed folder.
        access::apply(parent.as_handle(), &open).expect("open parent");

        assert!(listing.is_err());
        assert!(matches!(descent, Err(DirError::System(_))));
        let held = held.expect("directory by its path");
        assert_eq!(held.current_path().expect("path"), directory);
        fs::write(directory.join("entry"), "").expect("entry");
        assert_eq!(held.read_dir().expect("listing").len(), 1);
        assert!(fs::rename(&directory, place.join("moved")).is_err());
        let read = read.expect("file by its path");
        assert_eq!(stored_path(read.as_handle()).expect("path"), file);
        other_case.expect("another spelling");
        for refused in [other_rule, other_file_rule] {
            assert!(
                matches!(refused, Err(AccessError::Mismatch { .. })),
                "{refused:?}"
            );
        }
        assert!(matches!(
            other_kind,
            Err(AccessError::Dir(DirError::KindMismatch))
        ));
        assert!(matches!(absent, Err(AccessError::Dir(DirError::NotFound))));
    }

    /// ´test:unit:granted-open-refuses-links-and-other-path-forms´
    #[test]
    fn granted_open_refuses_links_and_other_path_forms() {
        let (_temporary, root) = fixture();
        let place = root.current_path().expect("path");
        let rule = AccessPolicy::owner_only(me());
        let target = access::create_dir_with(&root, OsStr::new("target"), &rule).expect("target");
        drop(access::create_dir_with(&target, OsStr::new("A long folder"), &rule).expect("inner"));
        drop(access::create_new_with(&target, OsStr::new("file"), &rule).expect("file"));
        junction(&place.join("link"), &place.join("target"));
        // Control: the same objects open by their own path, the file also by a second name.
        let inner = place.join(r"target\A long folder");
        Dir::open_granted(&inner, Access::Write, &rule).expect("own path");
        fs::hard_link(place.join(r"target\file"), place.join("second")).expect("hard link");
        for name in [r"target\file", "second"] {
            open_granted_file(&place.join(name), Access::ReadPreserving, &rule).expect(name);
        }

        let elsewhere = |path: &Path, outcome: Result<(), AccessError>| {
            assert!(
                matches!(
                    &outcome,
                    Err(AccessError::Dir(DirError::LinkRefused(whole))) if whole == path.as_os_str()
                ),
                "{outcome:?}"
            );
        };
        let path = place.join(r"link\A long folder");
        elsewhere(
            &path,
            Dir::open_granted(&path, Access::Read, &rule).map(drop),
        );
        let path = place.join(r"link\file");
        elsewhere(
            &path,
            open_granted_file(&path, Access::Read, &rule).map(drop),
        );
        let short = short_path(&inner);
        let short = inner.with_file_name(short.file_name().expect("short name"));
        if short == inner {
            not_measurable("the volume gives no short names");
        } else {
            elsewhere(
                &short,
                Dir::open_granted(&short, Access::Read, &rule).map(drop),
            );
        }
        assert!(matches!(
            Dir::open_granted(&place.join("link"), Access::Read, &rule),
            Err(AccessError::Dir(DirError::LinkRefused(name))) if name == "link"
        ));
        for path in ["relative", r"C:\", r"\\server\share\directory"] {
            assert!(
                matches!(
                    Dir::open_granted(Path::new(path), Access::Read, &rule),
                    Err(AccessError::Dir(DirError::PathForm))
                ),
                "{path:?}"
            );
        }
        assert!(matches!(
            open_granted_file(&place.join("file:stream"), Access::Read, &rule),
            Err(AccessError::Dir(DirError::NameRefused(
                NameRefusal::Character(':')
            )))
        ));
    }

    /// The names are invented, so that no drive is substituted on the host. A drive of
    /// `subst` stands for a path with the prefix of the host's name table.
    /// ´test:unit:granted-path-comparison-refuses-a-substituted-drive´
    #[test]
    fn granted_path_comparison_refuses_a_substituted_drive() {
        let stored = OsStr::new(r"\Device\HarddiskVolume7\place\folder");
        let on = |device: &str, below: &str| is_path_on_device(stored, device.into(), below);
        // Control: the volume's own drive letter, in both spellings.
        assert!(on(r"\Device\HarddiskVolume7", r"place\folder"));
        assert!(on(r"\Device\HarddiskVolume7", r"PLACE\Folder"));
        // The substituted drive leads to the same object by a shorter and by the same path.
        assert!(!on(r"\??\Q:\place", "folder"));
        assert!(!on(r"\??\Q:\", r"place\folder"));
        assert!(!on(r"\??\Q:", r"place\folder"));
        // Another volume, and one whose name begins alike.
        assert!(!on(r"\Device\HarddiskVolume8", r"place\folder"));
        assert!(!on(r"\Device\HarddiskVolume", r"place\folder"));
    }

    const PLACE_ENV: &str = "SUPERLOOP_TEST_GRANTED_PLACE";

    /// The rules that the measured container is granted, for its folder and its file.
    fn container_rules(worker: &Principal) -> [AccessPolicy; 2] {
        [
            AccessPolicy::owner_and_writer(me(), worker.clone()),
            AccessPolicy::owner_and_readers(me(), worker.clone()),
        ]
    }

    /// Child side of the measurement below, in the container.
    ///
    /// ´test:unit:granted-open-container-role´
    #[test]
    #[ignore = "another test of this module starts it as its child process"]
    fn granted_open_container_role() {
        let Some(place) = std::env::var_os(PLACE_ENV).map(PathBuf::from) else {
            return;
        };
        let own = TokenIdentity::current().expect("identity");
        let [folder_rule, file_rule] = container_rules(&own.container.expect("container"));
        let (folder, file) = (place.join("run"), place.join("file"));
        // Control: the descent ends where the container has no entry.
        Dir::open_root(&folder).expect_err("descent in a container");
        let held = Dir::open_granted(&folder, Access::Write, &folder_rule).expect("folder");
        assert_eq!(held.read_dir().expect("listing"), []);
        open_granted_file(&file, Access::Read, &file_rule).expect("file");
        let wrong = Dir::open_granted(&folder, Access::Read, &file_rule);
        assert!(
            matches!(wrong, Err(AccessError::Mismatch { .. })),
            "{wrong:?}"
        );
    }

    /// Measures [`Dir::open_granted`] and [`open_granted_file`] in a container that may open
    /// nothing above the granted objects.
    /// ´test:unit:container-opens-granted-objects-below-closed-parents´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn container_opens_granted_objects_below_closed_parents() {
        let profile = "superloop.test.run.granted";
        let (temporary, root) = fixture();
        let program = temporary.path().join("program.exe");
        fs::copy(std::env::current_exe().expect("test program"), &program).expect("program");
        let worker = ensure_profile(profile).expect("profile");
        let [folder_rule, file_rule] = container_rules(&worker);
        let open = AccessPolicy::owner_only(me());
        let parent = access::create_dir_with(&root, OsStr::new("closed"), &open).expect("parent");
        drop(access::create_dir_with(&parent, OsStr::new("run"), &folder_rule).expect("folder"));
        drop(access::create_new_with(&parent, OsStr::new("file"), &file_rule).expect("file"));
        let place = parent.current_path().expect("path");
        let record = StartRecord {
            program: program.clone(),
            directory: system_directory().expect("system folder"),
            stderr: Stream::Pipe,
            ..test_role(
                concat!(module_path!(), "::granted_open_container_role"),
                PLACE_ENV,
                place.to_str().expect("text path"),
            )
        };
        let confinement = Confinement {
            profile: profile.to_owned(),
            network: Network::None,
            grants: vec![PathGrant {
                path: program,
                rights: Rights::Read,
                reach: Reach::Object,
            }],
        };
        // Nothing before the removal of the profile ends the test.
        let measured = start_confined(record, &confinement).map(|mut started| {
            let report = started.unit.stderr.take();
            let waited = started.unit.wait(Some(Duration::from_secs(60)));
            (waited, started.end(), report)
        });
        let removed = remove_profile(profile);
        let (waited, ended, report) = measured.expect("confined start");
        ended.expect("ended");
        removed.expect("removed");
        // The unit has ended, so its report is complete.
        let mut text = String::new();
        report
            .expect("piped report")
            .read_to_string(&mut text)
            .expect("report");
        assert!(matches!(waited, Ok(Wait::Exited(0))), "{waited:?}: {text}");
    }

    /// ´test:unit:held-directory-keeps-its-name´
    #[test]
    fn held_directory_keeps_its_name() {
        let (temporary, root) = fixture();
        let from = temporary.path().join("from");
        let to = temporary.path().join("to");
        fs::create_dir(&from).expect("directory");
        let held = root
            .open_dir(Path::new("from"), Access::Traverse)
            .expect("held directory");
        assert!(fs::rename(&from, &to).is_err());
        assert!(matches!(
            root.remove(OsStr::new("from"), Kind::Directory),
            Err(DirError::Busy)
        ));
        let manager = root
            .open_dir(Path::new("from"), Access::Manage)
            .expect("second value on the directory");
        drop(held);
        assert!(fs::rename(&from, &to).is_err());
        root.open_dir(Path::new("from"), Access::Write)
            .expect("a manager excludes no other value");
        drop(manager);
        fs::rename(&from, &to).expect("rename after release");
    }

    /// ´test:unit:file-identity-follows-the-object´
    #[test]
    fn file_identity_follows_the_object() {
        let (temporary, root) = fixture();
        let path = temporary.path().join("file");
        fs::write(&path, "").expect("file");
        let open = |name: &str| {
            root.open_file(Path::new(name), Access::Traverse)
                .expect("file handle")
        };
        let first = open("file");
        let known = identity(first.as_handle()).expect("identity");
        assert_eq!(link_count(first.as_handle()).expect("count"), 1);
        fs::hard_link(&path, temporary.path().join("second")).expect("hard link");
        assert_eq!(link_count(first.as_handle()).expect("count"), 2);
        let second = identity(open("second").as_handle()).expect("identity");
        assert_eq!(second, known);
        fs::remove_file(&path).expect("remove");
        fs::write(&path, "").expect("replacement");
        let replacement = identity(open("file").as_handle()).expect("identity");
        assert_ne!(replacement, known);
    }

    /// ´test:unit:file-identity-text-has-fixed-width´
    #[test]
    fn file_identity_text_has_fixed_width() {
        let value = FileIdentity {
            volume: 0xab,
            file: 0x12,
        };
        assert_eq!(
            value.to_string(),
            "00000000000000ab-00000000000000000000000000000012"
        );
    }

    /// ´test:unit:file-identity-parts-carry-the-order´
    #[test]
    fn file_identity_parts_carry_the_order() {
        let of = |volume, file| FileIdentity { volume, file };
        assert_eq!(of(1, u128::MAX).parts(), (1, u128::MAX));
        assert!(of(1, u128::MAX) < of(2, 0));
        assert!(of(2, 0) < of(2, 1));
    }

    /// ´test:unit:current-path-reopens-the-same-directory´
    #[test]
    fn current_path_reopens_the_same_directory() {
        let (_temporary, root) = fixture();
        let path = root.current_path().expect("path");
        assert!(!path.to_str().expect("text path").starts_with(r"\\"));
        let again = Dir::open_root(&path).expect("reopened");
        assert_eq!(
            identity(again.as_handle()).expect("identity"),
            identity(root.as_handle()).expect("identity")
        );
    }

    /// ´test:unit:verbatim-prefixes-are-dropped´
    #[test]
    fn verbatim_prefixes_are_dropped() {
        for (from, to) in [
            (r"\\?\C:\one", r"C:\one"),
            (r"\\?\UNC\server\share", r"\\server\share"),
            (r"\one", r"\one"),
        ] {
            let units = without_verbatim(&from.encode_utf16().collect::<Vec<_>>());
            assert_eq!(String::from_utf16_lossy(&units), to);
        }
    }

    /// ´test:unit:only-local-ntfs-is-supported-storage´
    #[test]
    fn only_local_ntfs_is_supported_storage() {
        let (_temporary, root) = fixture();
        assert_eq!(
            root.storage_kind().expect("storage"),
            StorageKind::LocalNtfs
        );
        let disk = FILE_FS_DEVICE_INFORMATION {
            DeviceType: FILE_DEVICE_DISK,
            Characteristics: 0,
        };
        let share = FILE_FS_DEVICE_INFORMATION {
            Characteristics: FILE_REMOTE_DEVICE,
            ..disk
        };
        let other = FILE_FS_DEVICE_INFORMATION {
            DeviceType: 2,
            ..disk
        };
        for (device, file_system, placeholder, name) in [
            // A server reports its own file system's name.
            (share, "NTFS", false, "network share"),
            (other, "NTFS", false, "device type 2"),
            (disk, "exFAT", false, "exFAT"),
            (disk, "ReFS", false, "ReFS"),
            (disk, "NTFS", true, "synchronized folder"),
        ] {
            assert_eq!(
                classify_storage(device, file_system.to_owned(), placeholder),
                StorageKind::Unsupported(name.to_owned())
            );
        }
    }

    /// ´test:unit:exclusive-creation-keeps-an-existing-object´
    #[test]
    fn exclusive_creation_keeps_an_existing_object() {
        let (temporary, root) = fixture();
        let descriptor =
            SecurityDescriptor::from_sddl("probe", "D:P(A;;FA;;;OW)").expect("descriptor");
        let create = |name: &str, kind| {
            open_component(
                root.as_handle(),
                OsStr::new(name),
                &OpenRequest {
                    kind,
                    desired_access: FILE_READ_DATA,
                    share: SHARE_ALL,
                    disposition: Disposition::CreateNew(&descriptor),
                },
            )
        };
        drop(create("directory", Kind::Directory).expect("new directory"));
        assert!(temporary.path().join("directory").is_dir());
        fs::write(temporary.path().join("file"), "kept").expect("file");
        for (name, kind) in [
            ("file", Kind::File),
            ("FILE", Kind::Directory),
            ("directory", Kind::Directory),
        ] {
            assert!(matches!(create(name, kind), Err(DirError::AlreadyExists)));
        }
        assert!(matches!(
            create("nul", Kind::File),
            Err(DirError::NameRefused(NameRefusal::Device))
        ));
        assert_eq!(
            fs::read_to_string(temporary.path().join("file")).expect("content"),
            "kept"
        );
    }
}
