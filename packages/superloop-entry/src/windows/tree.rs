//! Descent through trees whose content another program chose.

use super::directory::{Directory, Request, SHARE_ALL, attributes_of, open_relative, refusal_of};
use super::handle::{adopt, last_error};
use super::program::{record_size, this_process};
use super::wide;
use crate::refusal::{Refusal, Word};
use std::ffi::{OsStr, OsString};
use std::mem::offset_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN_FOR_BACKUP_INTENT;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_NOT_ALL_ASSIGNED, LUID,
    STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_FULL_DIR_INFO,
    FILE_LIST_DIRECTORY, FileDispositionInfoEx, FileFullDirectoryInfo,
    FileFullDirectoryRestartInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    READ_CONTROL, SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::OpenProcessToken;

/// Rights over the rule of an object, which reach no content.
pub(super) const RULE_RIGHTS: u32 = READ_CONTROL | WRITE_DAC | WRITE_OWNER;
/// Privileges that open every object with backup intent.
const TREE_PRIVILEGES: [&str; 2] = ["SeBackupPrivilege", "SeRestorePrivilege"];
/// Bytes of one listing request. The longest entry takes less than 600.
const LISTING_BYTES: usize = 8 * 1024;

/// Object opened relative to its held parent, never through a redirection.
#[derive(Debug)]
pub struct Object {
    handle: OwnedHandle,
    /// Whether the object is a folder.
    pub directory: bool,
    /// Whether the object is a reparse point; it is never entered.
    pub reparse_point: bool,
}

impl AsHandle for Object {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }
}

impl From<Object> for OwnedHandle {
    fn from(object: Object) -> Self {
        object.handle
    }
}

/// Open the child with the raw `name` and the rights `access`.
///
/// `backup` opens with backup intent, which needs enabled backup or restore
/// privileges. Names that the Win32 layer refuses are admitted. The attributes are
/// read besides, which the right to list the parent admits too.
///
/// # Errors
/// Returns `area-read-failed` with the system value.
pub fn open_child(
    parent: BorrowedHandle<'_>,
    name: &OsStr,
    access: u32,
    backup: bool,
) -> Result<Object, Refusal> {
    let units: Vec<u16> = name.encode_wide().collect();
    let separator =
        |unit: &u16| [0, u16::from(b'\\'), u16::from(b'/'), u16::from(b':')].contains(unit);
    if units.is_empty() || name == "." || name == ".." || units.iter().any(separator) {
        return Err(Refusal::with_detail(
            Word::AreaReadFailed,
            "a name is not one component",
        ));
    }
    let request = Request {
        access,
        share: SHARE_ALL,
        options: if backup {
            FILE_OPEN_FOR_BACKUP_INTENT
        } else {
            0
        },
        create: None,
    };
    let handle = open_relative(parent, &units, &request)
        .map_err(|status| refusal_of(Word::AreaReadFailed, status))?;
    let attributes = attributes_of(handle.as_handle()).map_err(unread)?;
    Ok(Object {
        handle,
        directory: attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        reparse_point: attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
    })
}

/// Same system value under the word of an unread area.
fn unread(refusal: Refusal) -> Refusal {
    Refusal {
        os: refusal.os,
        ..Word::AreaReadFailed.into()
    }
}

/// Whether a refusal of [`open_child`] says that no object has the name.
pub(super) fn is_absent(refusal: &Refusal) -> bool {
    refusal.os == Some(STATUS_OBJECT_NAME_NOT_FOUND.cast_unsigned())
}

/// Number of names of an open file, and the number of the file on its volume.
///
/// # Errors
/// Returns `area-read-failed` with the system value.
pub(super) fn names_of(file: BorrowedHandle<'_>) -> Result<(u32, u64), Refusal> {
    let mut found = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is open and the call fills the one writable record.
    #[allow(unsafe_code)]
    let done = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut found) };
    if done == 0 {
        return Err(last_error(Word::AreaReadFailed));
    }
    let file = (u64::from(found.nFileIndexHigh) << 32) | u64::from(found.nFileIndexLow);
    Ok((found.nNumberOfLinks, file))
}

/// Memory for one listing request, aligned for the 64-bit fields of an entry.
#[repr(C, align(8))]
struct Listing([u8; LISTING_BYTES]);

/// Raw names of all entries of a folder, without the two relative ones.
///
/// # Errors
/// Returns `area-read-failed` with the system value.
pub fn list(directory: BorrowedHandle<'_>) -> Result<Vec<OsString>, Refusal> {
    let mut names = Vec::new();
    let mut listing = Listing([0; LISTING_BYTES]);
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: The buffer is writable, aligned for the entries and as long as the
        // size says; the handle is synchronous.
        #[allow(unsafe_code)]
        let done = unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle(),
                class,
                (&raw mut listing.0).cast(),
                record_size::<Listing>(),
            )
        };
        if done == 0 {
            let refusal = last_error(Word::AreaReadFailed);
            return match refusal.os {
                // An empty drive root has no first match.
                Some(ERROR_NO_MORE_FILES | ERROR_FILE_NOT_FOUND) => Ok(names),
                _ => Err(refusal),
            };
        }
        names.extend(entry_names(&listing.0).ok_or(Word::AreaReadFailed)?);
        class = FileFullDirectoryInfo;
    }
}

/// Names of one filled listing buffer. A broken chain or length is `None`.
fn entry_names(buffer: &[u8]) -> Option<Vec<OsString>> {
    let mut names = Vec::new();
    let mut rest = buffer;
    loop {
        let field = |offset: usize| {
            let bytes = rest.get(offset..)?.first_chunk()?;
            usize::try_from(u32::from_ne_bytes(*bytes)).ok()
        };
        let next = field(offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset))?;
        let length = field(offset_of!(FILE_FULL_DIR_INFO, FileNameLength))?;
        let bytes = rest
            .get(offset_of!(FILE_FULL_DIR_INFO, FileName)..)?
            .get(..length)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_ne_bytes(*unit))
            .collect();
        let name = OsString::from_wide(&units);
        if name != "." && name != ".." {
            names.push(name);
        }
        if next == 0 {
            return Some(names);
        }
        rest = rest.get(next..)?;
    }
}

/// Folder on the way down, with the names that are left in it.
struct Level {
    object: Object,
    names: Vec<OsString>,
}

/// Delete `name` and everything below it and return the number of objects.
///
/// Reparse points are deleted themselves. Rules and owners are not rewritten.
/// Backup and restore privileges are enabled for this run where the token has
/// them. The descent keeps its own stack. An absent `name` is no object.
///
/// # Errors
/// Returns `tree-remove-failed` when any object remains.
pub fn remove_tree(parent: &Directory, name: &OsStr) -> Result<usize, Refusal> {
    // Without the privileges the ordinary access check decides about each object.
    let _privileges = Privileges::for_trees()?;
    let mut removed = 0;
    let mut failure: Option<Refusal> = None;
    let mut fail = |refusal: Refusal| {
        failure.get_or_insert_with(|| Refusal {
            os: refusal.os,
            ..Word::TreeRemoveFailed.into()
        });
    };
    let mut levels: Vec<Level> = Vec::new();
    let mut next = Some(name.to_owned());
    loop {
        if let Some(name) = next.take() {
            let folder = levels
                .last()
                .map_or_else(|| parent.as_handle(), |level| level.object.as_handle());
            match open_for_removal(folder, &name) {
                Ok(object) if object.directory && !object.reparse_point => {
                    let names = list(object.as_handle()).unwrap_or_else(|refusal| {
                        fail(refusal);
                        Vec::new()
                    });
                    levels.push(Level { object, names });
                }
                Ok(object) => match delete(object.as_handle()) {
                    Ok(()) => removed += 1,
                    Err(refusal) => fail(refusal),
                },
                // Another program may have removed it first.
                Err(refusal) if is_absent(&refusal) => {}
                Err(refusal) => fail(refusal),
            }
        }
        let Some(level) = levels.last_mut() else {
            break;
        };
        next = level.names.pop();
        if next.is_none()
            && let Some(level) = levels.pop()
        {
            match delete(level.object.as_handle()) {
                Ok(()) => removed += 1,
                Err(refusal) => fail(refusal),
            }
        }
    }
    failure.map_or(Ok(removed), Err)
}

/// Open an object to delete it and, where that is admitted, to list it.
fn open_for_removal(parent: BorrowedHandle<'_>, name: &OsStr) -> Result<Object, Refusal> {
    open_child(parent, name, DELETE | FILE_LIST_DIRECTORY, true).or_else(|refusal| {
        if is_absent(&refusal) {
            return Err(refusal);
        }
        open_child(parent, name, DELETE, true)
    })
}

/// Delete the child `name` when it is a file, a reparse point or an empty folder.
///
/// # Errors
/// Returns `tree-remove-failed` for every other object.
pub(super) fn remove_single(parent: &Directory, name: &OsStr) -> Result<(), Refusal> {
    let _privileges = Privileges::for_trees()?;
    open_child(parent.as_handle(), name, DELETE, true)
        .and_then(|object| delete(object.as_handle()))
        .map_err(|refusal| Refusal {
            os: refusal.os,
            ..Word::TreeRemoveFailed.into()
        })
}

/// Delete the open object. Its name is free as soon as the handle closes.
fn delete(object: BorrowedHandle<'_>) -> Result<(), Refusal> {
    let information = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: The class reads the one record of the given size.
    #[allow(unsafe_code)]
    let done = unsafe {
        SetFileInformationByHandle(
            object.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const information).cast(),
            record_size::<FILE_DISPOSITION_INFO_EX>(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::TreeRemoveFailed));
    }
    Ok(())
}

/// Privileges of this process that are switched for a while. Dropping the value
/// restores each privilege to the state it had.
pub(super) struct Privileges {
    token: OwnedHandle,
    previous: Vec<TOKEN_PRIVILEGES>,
    /// Whether the token has every named privilege.
    pub(super) complete: bool,
}

impl Privileges {
    /// Enable the backup and restore privileges where the token has them.
    ///
    /// # Errors
    /// Returns `internal` with the system value.
    pub(super) fn for_trees() -> Result<Self, Refusal> {
        Self::switch(&TREE_PRIVILEGES, SE_PRIVILEGE_ENABLED)
    }

    /// Set each of `names` that the token has to `attributes`; 0 disables.
    ///
    /// # Errors
    /// Returns `internal` with the system value.
    pub(super) fn switch(names: &[&str], attributes: u32) -> Result<Self, Refusal> {
        let mut raw = std::ptr::null_mut();
        // SAFETY: The process value is valid and `raw` receives one handle.
        #[allow(unsafe_code)]
        let done = unsafe {
            OpenProcessToken(
                this_process().as_raw_handle(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &raw mut raw,
            )
        };
        if done == 0 {
            return Err(last_error(Word::Internal));
        }
        // SAFETY: The successful call opened the handle for this function.
        #[allow(unsafe_code)]
        let token = unsafe { adopt(raw, Word::Internal) }?;
        let mut privileges = Self {
            token,
            previous: Vec::new(),
            complete: true,
        };
        for name in names {
            let wanted = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: privilege(name)?,
                    Attributes: attributes,
                }],
            };
            match adjust(privileges.token.as_handle(), &wanted)? {
                // A count of zero means that the state was the wanted one already.
                Some(previous) if previous.PrivilegeCount == 0 => {}
                Some(previous) => privileges.previous.push(previous),
                None => privileges.complete = false,
            }
        }
        Ok(privileges)
    }
}

impl Drop for Privileges {
    fn drop(&mut self) {
        for previous in &self.previous {
            // A failure leaves an administrator with its own privilege enabled until
            // the process ends, which is all that could follow from it.
            let _restored = adjust(self.token.as_handle(), previous);
        }
    }
}

/// Identifier of a privilege on this host.
fn privilege(name: &str) -> Result<LUID, Refusal> {
    let name = wide::terminated(name)?;
    let mut identifier = LUID::default();
    // SAFETY: The name ends with a NUL and `identifier` receives one value.
    #[allow(unsafe_code)]
    let done =
        unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &raw mut identifier) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(identifier)
}

/// Set one privilege and return its earlier state; `None` when the token lacks it.
fn adjust(
    token: BorrowedHandle<'_>,
    wanted: &TOKEN_PRIVILEGES,
) -> Result<Option<TOKEN_PRIVILEGES>, Refusal> {
    let mut previous = TOKEN_PRIVILEGES::default();
    let mut length = 0;
    // SAFETY: Both records hold one privilege and their size is given; `length`
    // receives one value.
    #[allow(unsafe_code)]
    let done = unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            wanted,
            record_size::<TOKEN_PRIVILEGES>(),
            &raw mut previous,
            &raw mut length,
        )
    };
    // The call succeeds without the privilege and says so in the error value.
    let outcome = last_error(Word::Internal);
    match (done, outcome.os) {
        (0, _) => Err(outcome),
        (_, Some(ERROR_NOT_ALL_ASSIGNED)) => Ok(None),
        _ => Ok(Some(previous)),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        delete, entry_names, is_absent, list, open_child, open_for_removal, remove_single,
        remove_tree,
    };
    use crate::refusal::Word;
    use crate::windows::directory::{Directory, Request, SHARE_ALL, open_relative};
    use crate::windows::security::SecurityDescriptor;
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{AsHandle, AsRawHandle as _};
    use std::path::Path;
    use std::process::Command;
    use windows_sys::Win32::Foundation::{
        STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_REPARSE_POINT_NOT_RESOLVED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, READ_CONTROL,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

    /// Make a junction, the redirection that needs no privilege.
    fn junction(link: &Path, target: &Path) {
        let done = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("command interpreter");
        assert!(done.status.success());
    }

    /// Turn the empty `folder` itself into a redirection, beside every open handle.
    fn redirect(folder: &Path, target: &Path) {
        let name = format!(r"\??\{}", target.display());
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let length = u16::try_from(name.len()).expect("short name");
        // Length of the rest, reserved, offset and length of the name, then of the
        // empty name for display; both names end with a NUL.
        let mut data = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
        for value in [length + 12, 0, 0, length, length + 2, 0] {
            data.extend(value.to_le_bytes());
        }
        data.extend(name);
        data.extend([0; 4]);
        let handle = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(folder)
            .expect("second handle");
        let mut returned = 0;
        // SAFETY: Pointer and size describe `data`, no data comes back, and the count
        // is writable on this synchronous handle.
        #[allow(unsafe_code)]
        let done = unsafe {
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
        assert_ne!(done, 0, "{}", std::io::Error::last_os_error());
    }

    /// The names were read before the folder became a redirection to a folder that
    /// holds the same names, as a program in the area can arrange during a removal.
    /// ´test:unit:folder-redirected-after-its-opening-leads-nowhere´
    #[test]
    fn folder_redirected_after_its_opening_leads_nowhere() {
        let folder = tempfile::tempdir().expect("folder");
        let outside = folder.path().join("outside");
        let tree = folder.path().join("tree");
        for place in [&outside, &tree] {
            fs::create_dir_all(place.join("inner")).expect("inner folder");
            fs::write(place.join("kept"), "content").expect("file");
        }
        let parent = Directory::open_root(folder.path()).expect("held folder");
        let held = open_for_removal(parent.as_handle(), OsStr::new("tree")).expect("tree");
        let mut names = list(held.as_handle()).expect("names");
        names.sort();
        assert_eq!(names, ["inner", "kept"]);
        fs::remove_dir(tree.join("inner")).expect("removed folder");
        fs::remove_file(tree.join("kept")).expect("removed file");
        redirect(&tree, &outside);
        assert!(tree.join("kept").exists(), "the redirection works");

        for name in names {
            let found = open_for_removal(held.as_handle(), &name).map(drop);
            let refused = found.expect_err("no way outside");
            assert_eq!(refused.word, Word::AreaReadFailed);
            let redirected = [
                STATUS_REPARSE_POINT_ENCOUNTERED,
                STATUS_REPARSE_POINT_NOT_RESOLVED,
            ]
            .map(i32::cast_unsigned);
            assert!(refused.os.is_some_and(|value| redirected.contains(&value)));
            assert!(!is_absent(&refused), "a removal has to report it");
        }
        // The held object is the redirection now and goes without its target.
        delete(held.as_handle()).expect("removed redirection");
        drop(held);
        assert!(!tree.exists());
        assert!(outside.join("inner").exists() && outside.join("kept").exists());
    }

    /// Every caller passes one component. The longer name shows that the call itself
    /// refuses a redirection on the way, which the plain path follows.
    /// ´test:unit:relative-open-follows-no-redirection-on-the-way´
    #[test]
    fn relative_open_follows_no_redirection_on_the_way() {
        let folder = tempfile::tempdir().expect("folder");
        let outside = tempfile::tempdir().expect("outside");
        fs::write(outside.path().join("kept"), "content").expect("file");
        junction(&folder.path().join("link"), outside.path());
        assert!(folder.path().join("link").join("kept").exists());
        let parent = Directory::open_root(folder.path()).expect("held folder");
        let request = Request {
            access: READ_CONTROL,
            share: SHARE_ALL,
            options: 0,
            create: None,
        };
        let name: Vec<u16> = r"link\kept".encode_utf16().collect();
        let status = open_relative(parent.as_handle(), &name, &request).expect_err("no way");
        assert_eq!(status, STATUS_REPARSE_POINT_ENCOUNTERED);
    }

    /// ´test:unit:held-folder-redirected-later-opens-and-creates-nothing´
    #[test]
    fn held_folder_redirected_later_opens_and_creates_nothing() {
        let folder = tempfile::tempdir().expect("folder");
        let outside = folder.path().join("outside");
        fs::create_dir_all(outside.join("inner")).expect("outside");
        let place = folder.path().join("place");
        fs::create_dir(&place).expect("place");
        let held = Directory::open_root(&place).expect("held folder");
        redirect(&place, &outside);

        let refused = held.open_child(OsStr::new("inner")).expect_err("no child");
        assert_eq!(refused.word, Word::PathRedirected);
        let rule = SecurityDescriptor::from_sddl("D:P(A;OICI;FA;;;WD)").expect("rule");
        let refused = held.create_child(OsStr::new("new"), &rule);
        assert_eq!(refused.expect_err("no folder").word, Word::AreaCreateFailed);
        assert!(held.create_file(OsStr::new("file"), &rule).is_err());
        assert_eq!(fs::read_dir(&outside).expect("outside").count(), 1);
    }

    /// The tree holds a redirection to the outside, a read-only file and a name with
    /// a closing dot, which only the native interface can address.
    /// ´test:unit:tree-removal-stays-inside´
    #[test]
    fn tree_removal_stays_inside() {
        let folder = tempfile::tempdir().expect("folder");
        let outside = folder.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        fs::write(outside.join("kept"), "content").expect("kept file");
        let tree = folder.path().join("tree");
        fs::create_dir_all(tree.join("a").join("b")).expect("tree");
        fs::write(tree.join("a").join("b").join("file"), []).expect("file");
        junction(&tree.join("a").join("link"), &outside);
        let locked = tree.join("read-only");
        fs::write(&locked, []).expect("file");
        let mut permissions = fs::metadata(&locked).expect("metadata").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&locked, permissions).expect("read-only");
        let dotted = format!(r"\\?\{}\dotted.", tree.display());
        fs::write(dotted, []).expect("dotted file");

        let parent = Directory::open_root(folder.path()).expect("held folder");
        let refused = remove_single(&parent, OsStr::new("tree")).expect_err("not empty");
        assert_eq!(refused.word, Word::TreeRemoveFailed);
        assert_eq!(remove_tree(&parent, OsStr::new("tree")), Ok(7));
        assert!(!tree.exists());
        assert_eq!(
            fs::read_to_string(outside.join("kept")).expect("kept file"),
            "content"
        );
        assert_eq!(remove_tree(&parent, OsStr::new("tree")), Ok(0));
    }

    /// ´test:unit:tree-listing-reports-every-raw-name´
    #[test]
    fn tree_listing_reports_every_raw_name() {
        let folder = tempfile::tempdir().expect("folder");
        let mut expected: Vec<OsString> = (0..300)
            .map(|index| OsString::from(format!("entry-with-a-longer-name-{index:03}")))
            .collect();
        for name in &expected {
            fs::write(folder.path().join(name), []).expect("file");
        }
        let link = folder.path().join("link");
        let target = tempfile::tempdir().expect("target");
        junction(&link, target.path());
        expected.push("link".into());
        let parent = Directory::open_root(folder.path()).expect("held folder");
        let mut names = list(parent.as_handle()).expect("names");
        names.sort();
        assert_eq!(names, expected);

        let link = open_child(parent.as_handle(), OsStr::new("link"), READ_CONTROL, false)
            .expect("link itself");
        assert!(link.directory && link.reparse_point);
        for name in ["", ".", "..", r"link\child", "a:b"] {
            let refused = open_child(
                parent.as_handle(),
                OsStr::new(name),
                FILE_LIST_DIRECTORY,
                false,
            )
            .expect_err(name);
            assert_eq!(refused.word, Word::AreaReadFailed, "{name}");
        }
    }

    /// ´test:unit:broken-listing-is-refused´
    #[test]
    fn broken_listing_is_refused() {
        assert_eq!(entry_names(&[]), None);
        let mut buffer = vec![0_u8; 128];
        assert_eq!(entry_names(&buffer), Some(vec![OsString::new()]));
        buffer[0] = 200;
        assert_eq!(entry_names(&buffer), None);
    }
}
