//! Held folders, opened component by component without following redirections.

use super::handle::{adopt, last_error};
use super::program::record_size;
use super::security::SecurityDescriptor;
use super::wide;
use crate::refusal::{Refusal, Word};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    FileFsDeviceInformation, NtCreateFile, NtQueryVolumeInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE};
use windows_sys::Win32::Foundation::{
    HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_REPARSE_POINT_NOT_RESOLVED, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DEVICE_DISK, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_DATA,
    FileAttributeTagInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE, VOLUME_NAME_DOS,
    VOLUME_NAME_NONE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// Every other handle may read, write, rename and delete.
pub(super) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Rights of a held folder: list it, step below it and read its rule. Creating a
/// child is checked against the caller and needs no right at the handle.
const HELD: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | READ_CONTROL;

/// Open folder. Operations address children relative to its handle.
///
/// The handle does not share deletion, so the folder keeps its name and place
/// while the value lives.
#[derive(Debug)]
pub struct Directory(OwnedHandle);

impl AsHandle for Directory {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl From<OwnedHandle> for Directory {
    /// Wrap a handle that was opened on a folder.
    fn from(handle: OwnedHandle) -> Self {
        Self(handle)
    }
}

impl Directory {
    /// Open an absolute folder from the root of its drive, each component without
    /// following a redirection. Only a local NTFS volume is admitted.
    ///
    /// # Errors
    /// Returns `path-redirected`, `volume-unsupported`, `area-absent` for a
    /// missing component, or `internal`.
    pub fn open_root(path: &Path) -> Result<Self, Refusal> {
        let mut components = path.components();
        let letter = match components.next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
                _ => return Err(Word::VolumeUnsupported.into()),
            },
            _ => return Err(no_plain_path()),
        };
        if components.next() != Some(Component::RootDir) {
            return Err(no_plain_path());
        }
        let names = components
            .map(|component| match component {
                Component::Normal(name) => plain_name(name),
                _ => Err(no_plain_path()),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let drive = open_drive(letter)?;
        require_local_ntfs(drive.as_handle())?;
        // A substituted drive stands for a path that nobody checked.
        if final_path(drive.as_handle(), VOLUME_NAME_NONE)? != r"\" {
            return Err(Word::VolumeUnsupported.into());
        }
        let Some((last, above)) = names.split_last() else {
            return Ok(Self(drive));
        };
        let mut held = drive;
        for name in above {
            held = open_folder(held.as_handle(), name, FILE_READ_ATTRIBUTES, SHARE_ALL)?;
        }
        open_folder(
            held.as_handle(),
            last,
            HELD,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
        .map(Self)
    }

    /// Open one child folder without following a redirection.
    ///
    /// # Errors
    /// Returns `path-redirected`, `area-absent` or `internal`.
    pub fn open_child(&self, name: &OsStr) -> Result<Self, Refusal> {
        open_folder(
            self.as_handle(),
            &plain_name(name)?,
            HELD,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
        .map(Self)
    }

    /// Create one child folder with its finished rule. An existing entry is
    /// `None` and never a success: the caller opens and compares it.
    ///
    /// # Errors
    /// Returns `area-create-failed` with the system value.
    pub fn create_child(
        &self,
        name: &OsStr,
        rule: &SecurityDescriptor,
    ) -> Result<Option<Self>, Refusal> {
        let request = Request {
            access: HELD,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE,
            options: FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT,
            create: Some(rule),
        };
        match open_relative(self.as_handle(), &plain_name(name)?, &request) {
            Ok(handle) => Ok(Some(Self(handle))),
            Err(STATUS_OBJECT_NAME_COLLISION) => Ok(None),
            Err(status) => Err(refusal_of(Word::AreaCreateFailed, status)),
        }
    }

    /// Create one new file with its finished rule and open it for writing. Nobody
    /// else can open it before the value is dropped.
    ///
    /// # Errors
    /// Returns `internal` with the system value, also for a taken name.
    pub(super) fn create_file(
        &self,
        name: &OsStr,
        rule: &SecurityDescriptor,
    ) -> Result<File, Refusal> {
        let request = Request {
            access: FILE_READ_DATA | FILE_WRITE_DATA | READ_CONTROL,
            share: 0,
            options: FILE_NON_DIRECTORY_FILE,
            create: Some(rule),
        };
        open_relative(self.as_handle(), &plain_name(name)?, &request)
            .map(File::from)
            .map_err(|status| refusal_of(Word::Internal, status))
    }

    /// Path of the folder. It stays valid for this object while the value lives and
    /// nobody else may rename the folders above.
    ///
    /// # Errors
    /// Returns `internal` with the system value.
    pub(super) fn path(&self) -> Result<PathBuf, Refusal> {
        final_path(self.as_handle(), VOLUME_NAME_DOS).map(PathBuf::from)
    }
}

/// One native open or creation relative to a held folder.
pub(super) struct Request<'a> {
    /// Access mask. `FILE_READ_ATTRIBUTES` is added for the look at the object.
    pub(super) access: u32,
    /// Share mask.
    pub(super) share: u32,
    /// Options besides the refusal to follow a reparse point.
    pub(super) options: u32,
    /// Rule of a new object; `None` opens an existing one.
    pub(super) create: Option<&'a SecurityDescriptor>,
}

/// Open or create the one name `units` below `parent`, itself when it is a reparse
/// point. The caller has checked that the name is one component.
///
/// A `parent` that became a junction after its opening leads nowhere, which a test
/// shows. `OBJ_DONT_REPARSE` besides refuses every redirection on the way.
///
/// A mask with nothing but rule rights leaves `SYNCHRONIZE` out, because the owner
/// of an object with a closed rule holds the rule rights alone.
pub(super) fn open_relative(
    parent: BorrowedHandle<'_>,
    units: &[u16],
    request: &Request<'_>,
) -> Result<OwnedHandle, NTSTATUS> {
    let bytes = u16::try_from(size_of_val(units)).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: record_size::<OBJECT_ATTRIBUTES>(),
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: request
            .create
            .map_or(std::ptr::null(), |rule| rule.as_ptr().cast_const().cast()),
        SecurityQualityOfService: std::ptr::null(),
    };
    let (access, options) = if request.access & !super::tree::RULE_RIGHTS == 0 {
        (request.access, request.options)
    } else {
        (
            request.access | SYNCHRONIZE,
            request.options | FILE_SYNCHRONOUS_IO_NONALERT,
        )
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: The attributes point to the counted name, which the call only reads, to
    // the open parent and to the owned descriptor; handle and status block are
    // writable; the optional buffers are absent.
    #[allow(unsafe_code)]
    let status = unsafe {
        NtCreateFile(
            &raw mut raw,
            access | FILE_READ_ATTRIBUTES,
            &raw const attributes,
            &raw mut status_block,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            request.share,
            if request.create.is_some() {
                FILE_CREATE
            } else {
                FILE_OPEN
            },
            options | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: The successful call stored an open handle for this function alone.
    #[allow(unsafe_code)]
    unsafe { adopt(raw, Word::Internal) }.map_err(|_| STATUS_OBJECT_NAME_INVALID)
}

/// Refusal with a native status.
pub(super) const fn refusal_of(word: Word, status: NTSTATUS) -> Refusal {
    Refusal::with_os(word, status.cast_unsigned())
}

/// Attribute bits of an open object, read at its handle.
pub(super) fn attributes_of(object: BorrowedHandle<'_>) -> Result<u32, Refusal> {
    attribute_tag_of(object).map(|found| found.FileAttributes)
}

/// Attribute bits and reparse tag of an open object, read at its handle.
pub(super) fn attribute_tag_of(
    object: BorrowedHandle<'_>,
) -> Result<FILE_ATTRIBUTE_TAG_INFO, Refusal> {
    let mut information = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: The class fills the writable record, whose size is given.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetFileInformationByHandleEx(
            object.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut information).cast(),
            record_size::<FILE_ATTRIBUTE_TAG_INFO>(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(information)
}

/// Open a child that must be a folder and no redirection. The backup intent has an
/// effect only while the token has an enabled backup or restore privilege.
fn open_folder(
    parent: BorrowedHandle<'_>,
    name: &[u16],
    access: u32,
    share: u32,
) -> Result<OwnedHandle, Refusal> {
    let request = Request {
        access,
        share,
        options: FILE_OPEN_FOR_BACKUP_INTENT,
        create: None,
    };
    let handle = open_relative(parent, name, &request).map_err(|status| match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => {
            refusal_of(Word::AreaAbsent, status)
        }
        STATUS_REPARSE_POINT_ENCOUNTERED | STATUS_REPARSE_POINT_NOT_RESOLVED => {
            refusal_of(Word::PathRedirected, status)
        }
        _ => refusal_of(Word::Internal, status),
    })?;
    let attributes = attributes_of(handle.as_handle())?;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Word::PathRedirected.into());
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(Refusal::with_detail(
            Word::Internal,
            "a path component is no folder",
        ));
    }
    Ok(handle)
}

/// Units of a name that every layer of the host reads as the same one component.
fn plain_name(name: &OsStr) -> Result<Vec<u16>, Refusal> {
    let text = wide::exact(name)?;
    let forbidden = |unit: char| unit < ' ' || r#"\/:*?"<>|"#.contains(unit);
    if text.is_empty() || text.contains(forbidden) || text.ends_with(['.', ' ']) {
        return Err(no_plain_path());
    }
    Ok(name.encode_wide().collect())
}

const fn no_plain_path() -> Refusal {
    Refusal::with_detail(
        Word::Internal,
        "a path is not absolute or has no plain names",
    )
}

fn open_drive(letter: u8) -> Result<OwnedHandle, Refusal> {
    let path = wide::terminated(format!(r"\\?\{}:\", char::from(letter)))?;
    // SAFETY: The path ends with a NUL; security attributes and template are absent.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            HELD | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: The call returned the invalid value or a handle for this function.
    #[allow(unsafe_code)]
    unsafe {
        adopt(raw, Word::VolumeUnsupported)
    }
}

/// Admit a local disk with NTFS only. A server may call its share NTFS, so the name
/// of the file system alone decides nothing.
fn require_local_ntfs(object: BorrowedHandle<'_>) -> Result<(), Refusal> {
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: The class fills the writable record of the given size, and the handle is
    // synchronous, so nothing is written after the call.
    #[allow(unsafe_code)]
    let status = unsafe {
        NtQueryVolumeInformationFile(
            object.as_raw_handle(),
            &raw mut status_block,
            (&raw mut device).cast(),
            record_size::<FILE_FS_DEVICE_INFORMATION>(),
            FileFsDeviceInformation,
        )
    };
    if status < 0 {
        return Err(refusal_of(Word::VolumeUnsupported, status));
    }
    let mut name = [0_u16; 64];
    // SAFETY: The buffer is writable for the 64 units; every other output is absent.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetVolumeInformationByHandleW(
            object.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            name.as_mut_ptr(),
            64,
        )
    };
    if done == 0 {
        return Err(last_error(Word::VolumeUnsupported));
    }
    let ntfs = name.iter().copied().take_while(|unit| *unit != 0);
    if device.Characteristics & FILE_REMOTE_DEVICE != 0
        || device.DeviceType != FILE_DEVICE_DISK
        || !ntfs.eq("NTFS".encode_utf16())
    {
        return Err(Word::VolumeUnsupported.into());
    }
    Ok(())
}

/// Path of an open object in the given volume form.
fn final_path(object: BorrowedHandle<'_>, form: u32) -> Result<OsString, Refusal> {
    let mut path = vec![0_u16; 512];
    loop {
        let capacity = u32::try_from(path.len()).map_err(|_| Word::Internal)?;
        // SAFETY: The buffer is writable for `capacity` units.
        #[allow(unsafe_code)]
        let length = unsafe {
            GetFinalPathNameByHandleW(object.as_raw_handle(), path.as_mut_ptr(), capacity, form)
        };
        if length == 0 {
            return Err(last_error(Word::Internal));
        }
        // On a short buffer the length is the required one with the closing NUL.
        path.resize(length as usize, 0);
        if length < capacity {
            return Ok(OsString::from_wide(&path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Directory;
    use crate::refusal::Word;
    use crate::windows::security::{SecurityDescriptor, matches};
    use crate::windows::token;
    use std::ffi::OsStr;
    use std::os::windows::io::AsHandle;
    use std::path::Path;

    /// ´test:unit:held-folder-creates-a-child-with-its-rule´
    #[test]
    fn held_folder_creates_a_child_with_its_rule() {
        let folder = tempfile::tempdir().expect("folder");
        let user = token::current_facts().expect("facts").user;
        let root = Directory::open_root(folder.path()).expect("held folder");
        let text = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})");
        let rule = SecurityDescriptor::from_sddl(&text).expect("rule");
        let name = OsStr::new("child");
        let child = root.create_child(name, &rule).expect("created");
        assert!(matches(child.expect("new").as_handle(), &rule).expect("rule"));
        assert!(root.create_child(name, &rule).expect("taken").is_none());
        assert!(root.path().expect("path").join("child").is_dir());
        let absent = root.open_child(OsStr::new("absent")).expect_err("absent");
        assert_eq!(absent.word, Word::AreaAbsent);
        // The held folder keeps its name.
        let held = root.open_child(name).expect("held child");
        let moved = folder.path().join("moved");
        assert!(std::fs::rename(folder.path().join("child"), &moved).is_err());
        drop(held);
        std::fs::rename(folder.path().join("child"), moved).expect("moved");
    }

    /// ´test:unit:held-folder-refuses-other-path-forms´
    #[test]
    fn held_folder_refuses_other_path_forms() {
        for path in [
            "relative",
            r"C:relative",
            r"\\host\share\folder",
            r"\rooted",
        ] {
            assert!(Directory::open_root(Path::new(path)).is_err(), "{path}");
        }
        let folder = tempfile::tempdir().expect("folder");
        std::fs::write(folder.path().join("file"), []).expect("file");
        let root = Directory::open_root(folder.path()).expect("held folder");
        for name in [
            "",
            ".",
            "..",
            "a\\b",
            "a/b",
            "file:stream",
            "child.",
            "file",
        ] {
            assert!(root.open_child(OsStr::new(name)).is_err(), "{name}");
        }
    }
}
