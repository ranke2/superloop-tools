//! Objects that another process passed on: taking them, their rights, and a directory
//! made from one.
//!
//! A handle value says nothing about the object behind it. The receiver therefore checks
//! kind, rights and identity of everything that [`inherited_from_environment`] returns.

use std::ffi::OsStr;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Wdk::Foundation::{NtQueryObject, ObjectBasicInformation};
use windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, NTSTATUS,
    STATUS_ACCESS_DENIED, STATUS_DELETE_PENDING, STATUS_FILE_DELETED, STATUS_INVALID_PARAMETER,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_SYNTAX_BAD, STATUS_SHARING_VIOLATION, SetHandleInformation,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};
use windows_sys::Win32::System::WindowsProgramming::PUBLIC_OBJECT_BASIC_INFORMATION;

use super::SystemError;
use super::dir::{
    Access, Dir, DirError, Kind, OpenRequest, StorageKind, desired_access, identity, is_directory,
    is_link, is_removed, keep_access_time, native_open, stored_path, with_placeholders_exposed,
};
use super::ffi::{check, record_size};
use super::unit::{INHERITED_ENV, duplicate};

/// Whether this process has asked for its announced objects.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Why the announced objects were not taken.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InheritedError {
    #[error("the start announced no inherited objects")]
    Absent,
    /// An earlier call has taken the objects or has failed.
    #[error("the inherited objects were already asked for in this process")]
    AlreadyTaken,
    #[error("the announcement of inherited objects is malformed: {0}")]
    Malformed(&'static str),
    /// A value names no open handle, or one that this process did not inherit.
    #[error("the announcement names an object that this process did not inherit")]
    NotInherited,
    #[error(transparent)]
    System(#[from] SystemError),
}

/// Take the objects that the start announced under [`INHERITED_ENV`], in its order.
///
/// Only one call in a process takes them. A call that finds the variable uses this up,
/// also when it then fails. An empty announcement gives an empty list.
///
/// Every value is checked before the first object is touched. Each object is then
/// duplicated without inheritance, the duplicate is the result, and the original loses
/// its inheritance too. A start that another thread makes during the call can still pass
/// the originals on, so a program calls this before it starts others.
///
/// The originals stay open until the process ends, because a wrong value could otherwise
/// close a handle of other code. The other side of a passed pipe therefore sees its end
/// only with the end of this process, and a passed directory stays in use as long. The
/// variable stays in the environment. A caller leaves it out of what it passes to its own
/// children; the starts of [`super::unit`] refuse it.
///
/// A value that passes proves nothing about the object. If other code hands the
/// environment on to a further process, an old number can meet another inherited handle
/// there, for example a standard stream. The receiver checks kind, rights and identity.
///
/// # Errors
/// `Absent`, `AlreadyTaken`, `Malformed`, `NotInherited`, or `System` when an object
/// cannot be duplicated.
pub fn inherited_from_environment() -> Result<Vec<OwnedHandle>, InheritedError> {
    let value = std::env::var_os(INHERITED_ENV).ok_or(InheritedError::Absent)?;
    if TAKEN.swap(true, Ordering::Relaxed) {
        return Err(InheritedError::AlreadyTaken);
    }
    take(&announced(&value)?)
}

/// Read an announcement. The rule keeps pseudo handles out: -1 names the process itself
/// with all rights, and the host would duplicate it.
fn announced(value: &OsStr) -> Result<Vec<usize>, InheritedError> {
    let text = value
        .to_str()
        .ok_or(InheritedError::Malformed("it is not text"))?;
    let mut values = Vec::new();
    if text.is_empty() {
        return Ok(values);
    }
    for word in text.split(',') {
        // The parser would take a sign.
        let digits = word.bytes().all(|byte| byte.is_ascii_digit());
        let value = word
            .parse::<isize>()
            .ok()
            .filter(|value| digits && *value > 0)
            .ok_or(InheritedError::Malformed("a value is no handle number"))?
            .cast_unsigned();
        // The host ignores the two lowest bits, so such a value is a second spelling.
        if !value.is_multiple_of(4) {
            return Err(InheritedError::Malformed("a value is no multiple of four"));
        }
        if values.contains(&value) {
            return Err(InheritedError::Malformed("a value is repeated"));
        }
        values.push(value);
    }
    Ok(values)
}

/// Take the objects behind the values, or none when one of them was not inherited.
fn take(values: &[usize]) -> Result<Vec<OwnedHandle>, InheritedError> {
    const OPERATION: &str = "handle::inherited_from_environment";
    let sources = values
        .iter()
        .map(|value| std::ptr::with_exposed_provenance_mut(*value))
        .collect::<Vec<HANDLE>>();
    for source in &sources {
        match is_inheritable(OPERATION, *source) {
            Ok(true) => {}
            Ok(false) => return Err(InheritedError::NotInherited),
            Err(error) if error.code() == Some(ERROR_INVALID_HANDLE) => {
                return Err(InheritedError::NotInherited);
            }
            Err(error) => return Err(error.into()),
        }
    }
    sources
        .into_iter()
        .map(|source| {
            let taken = duplicate(OPERATION, source, None, false)?;
            stop_inheritance(OPERATION, source)?;
            Ok(taken)
        })
        .collect()
}

/// Whether children of this process inherit the handle. The host rejects a value that
/// names no open handle, so any value is a sound input.
#[allow(unsafe_code)]
fn is_inheritable(operation: &'static str, handle: HANDLE) -> Result<bool, SystemError> {
    let mut flags = 0;
    // SAFETY: the host checks the handle, and the output location is writable.
    check(operation, unsafe {
        GetHandleInformation(handle, &raw mut flags)
    })?;
    Ok(flags & HANDLE_FLAG_INHERIT != 0)
}

/// Keep children of this process from inheriting the handle, which stays open.
#[allow(unsafe_code)]
fn stop_inheritance(operation: &'static str, handle: HANDLE) -> Result<(), SystemError> {
    // SAFETY: the host checks the handle; the call changes one of its flags and touches no
    // memory of the caller.
    check(operation, unsafe {
        SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0)
    })
}

/// The rights that one handle was granted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandleRights(u32);

impl HandleRights {
    /// Whether the rights are those that [`Dir::open_dir`] or [`Dir::open_file`] receives
    /// for `access`. Further rights are as unequal as missing ones.
    ///
    /// The handles of [`super::access::create_dir_with`] and
    /// [`super::access::create_new_with`] carry a wider set, which includes writing
    /// attributes. A caller that passes such an object on opens it again with
    /// [`Dir::open_dir`] or [`Dir::open_file`] first.
    #[must_use]
    pub const fn exactly(self, kind: Kind, access: Access) -> bool {
        // Every open of the layer adds these two.
        self.0 == desired_access(kind, access) | SYNCHRONIZE | FILE_READ_ATTRIBUTES
    }
}

/// Read the rights that this handle was granted.
///
/// Measured on Windows 11 build 26300: the rights in a child after inheritance are those
/// of the parent's handle.
///
/// # Errors
/// Returns the host's error.
#[allow(unsafe_code)]
pub fn handle_rights(object: BorrowedHandle<'_>) -> Result<HandleRights, SystemError> {
    let mut information = PUBLIC_OBJECT_BASIC_INFORMATION::default();
    // SAFETY: the class fills one `PUBLIC_OBJECT_BASIC_INFORMATION`, which is integers
    // only, of exactly the given size; the returned length is optional.
    let status = unsafe {
        NtQueryObject(
            object.as_raw_handle(),
            ObjectBasicInformation,
            (&raw mut information).cast(),
            record_size::<PUBLIC_OBJECT_BASIC_INFORMATION>(),
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus("handle::handle_rights", status));
    }
    Ok(HandleRights(information.GrantedAccess))
}

/// Hold the directory behind a handle that another process passed on.
///
/// The handle is only the starting point. It must carry exactly the rights of `access`,
/// as [`HandleRights::exactly`] says. The directory is then opened again relative to it,
/// with the options and the sharing of [`Dir::open_dir`], and only the new handle is in
/// the value; the given one is closed, also on an error. The promises of [`Dir`] hold
/// without an assumption about the sender: the directory keeps its name and place even if
/// the given handle shared deletion, the listing position belongs to this value alone,
/// and a handle that was opened for asynchronous use does no harm.
///
/// The value stands for whatever directory was passed. The caller compares its
/// [`super::dir::FileIdentity`] or judges its rule.
///
/// Measured on Windows 11 build 26300: an open relative to a directory with an empty name
/// gives a file object of its own with a listing position of its own, and on a junction it
/// opens the junction itself. The host opens a directory in this way even when it is
/// removed or marked for deletion, so the call asks the new handle for that state. The new
/// handle does not share deletion, so the answer stays true while the value lives.
///
/// # Errors
/// `RightsMismatch`; `ReopenRefused` when this process may not open the directory itself
/// or it is removed or marked for deletion, because the given handle is no substitute;
/// `KindMismatch`; `LinkRefused` with the name of the link; `StorageUnsupported` for
/// anything but [`StorageKind::LocalNtfs`]; `Busy`, also while a handle that can delete
/// the directory is open; `System`.
pub fn adopt_dir(handle: OwnedHandle, access: Access) -> Result<Dir, DirError> {
    const OPERATION: &str = "handle::adopt_dir";
    let given = handle.as_handle();
    if !handle_rights(given)?.exactly(Kind::Directory, access) {
        return Err(DirError::RightsMismatch);
    }
    if !is_directory(OPERATION, given)? {
        return Err(DirError::KindMismatch);
    }
    let request = OpenRequest::existing(Kind::Directory, access);
    let own = with_placeholders_exposed(OPERATION, || {
        native_open(given, "", &request, FILE_DIRECTORY_FILE)
    })?
    .map_err(|status| reopen_refusal(OPERATION, status))?;
    if is_removed(OPERATION, own.as_handle())? {
        return Err(DirError::ReopenRefused);
    }
    if is_link(OPERATION, own.as_handle())? {
        let path = stored_path(own.as_handle())?;
        let name = path.file_name().unwrap_or_default();
        return Err(DirError::LinkRefused(name.to_owned()));
    }
    let directory = Dir::from_handle(own);
    if let StorageKind::Unsupported(name) = directory.storage_kind()? {
        return Err(DirError::StorageUnsupported(name));
    }
    if identity(directory.as_handle())? != identity(given)? {
        return Err(DirError::ReopenRefused);
    }
    if access == Access::ReadPreserving {
        keep_access_time(directory.as_handle())?;
    }
    // Open until here, so that the host could not give its file number to another object.
    drop(handle);
    Ok(directory)
}

/// Translate the status of a failed open with an empty name.
fn reopen_refusal(operation: &'static str, status: NTSTATUS) -> DirError {
    match status {
        STATUS_NOT_A_DIRECTORY => DirError::KindMismatch,
        STATUS_SHARING_VIOLATION => DirError::Busy,
        // Denied, gone, or a host that does not take the empty name. The pending deletion is
        // that of the passed directory itself, so waiting does not bring it back.
        STATUS_ACCESS_DENIED
        | STATUS_DELETE_PENDING
        | STATUS_FILE_DELETED
        | STATUS_INVALID_PARAMETER
        | STATUS_OBJECT_NAME_INVALID
        | STATUS_OBJECT_NAME_NOT_FOUND
        | STATUS_OBJECT_PATH_SYNTAX_BAD => DirError::ReopenRefused,
        _ => SystemError::from_ntstatus(operation, status).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FILE_DIRECTORY_FILE, InheritedError, adopt_dir, announced, handle_rights,
        inherited_from_environment, is_inheritable, native_open, take,
    };
    use crate::platform::access::{AccessPolicy, create_dir_with};
    use crate::platform::collect::collect;
    use crate::platform::dir::links::junction;
    use crate::platform::dir::{
        Access, Dir, DirError, Disposition, Kind, OpenRequest, desired_access, identity,
        open_component,
    };
    use crate::platform::ffi::SecurityDescriptor;
    use crate::platform::identity::Principal;
    use crate::platform::unit::{
        StartOptions, StartRecord, Stream, Unit, Wait, duplicate, spawn, spawn_with_options,
        test_role,
    };
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{AsHandle, AsRawHandle as _, OwnedHandle};
    use std::path::Path;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    const ROLE_ENV: &str = "SUPERLOOP_HANDLE_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(60);
    const ACCESSES: [Access; 5] = [
        Access::Traverse,
        Access::Read,
        Access::ReadPreserving,
        Access::Write,
        Access::Manage,
    ];
    /// Entries of a listing that takes about ten requests.
    const ENTRIES: usize = 1000;

    /// Bind the directory first, so that the held handle closes before the cleanup.
    fn fixture() -> (TempDir, Dir) {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let root = Dir::open_root(temporary.path()).expect("held root");
        (temporary, root)
    }

    /// A further handle to the same file object, as inheritance gives it to a child.
    fn copy(object: &impl AsHandle) -> OwnedHandle {
        object.as_handle().try_clone_to_owned().expect("duplicate")
    }

    /// Open an object the way a sender outside this layer could, sharing everything.
    fn opened(path: &Path, rights: u32, flags: u32) -> OwnedHandle {
        OpenOptions::new()
            .access_mode(rights)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags)
            .open(path)
            .expect("foreign handle")
            .into()
    }

    /// The rights of a directory that is open for listing.
    const fn reading() -> u32 {
        desired_access(Kind::Directory, Access::Read)
    }

    fn role(name: &str) -> StartRecord {
        test_role(
            concat!(module_path!(), "::handle_child_role"),
            ROLE_ENV,
            name,
        )
    }

    /// Start a role that finds the objects by the announcement.
    fn announcing(mut record: StartRecord, inherited: Vec<OwnedHandle>) -> Unit {
        record.inherited = inherited;
        let options = StartOptions {
            announce_inherited: true,
            ..StartOptions::default()
        };
        spawn_with_options(record, options).expect("start")
    }

    /// Run a role to its end and return what it and its children wrote.
    fn report(mut record: StartRecord, inherited: Vec<OwnedHandle>) -> String {
        record.stdout = Stream::Pipe;
        record.stderr = Stream::Pipe;
        let ran =
            collect(announcing(record, inherited), None, 1 << 20, PATIENCE).expect("complete run");
        let text = String::from_utf8_lossy(&ran.stdout).into_owned();
        let errors = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.code, 0, "{text}\n{errors}");
        text
    }

    /// How the child reports the object at a place of the list.
    fn line(place: usize, object: &impl AsHandle) -> String {
        let identity = identity(object.as_handle()).expect("identity");
        format!("[{place}={identity}]")
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:handle-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    fn handle_child_role() {
        let Some(name) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let taken = inherited_from_environment();
        match name.to_str().expect("role") {
            "take" => {
                let objects = taken.expect("announced objects");
                tell(&objects);
                let [directory, file] = objects.as_slice() else {
                    panic!("two objects were announced");
                };
                let rights = handle_rights(directory.as_handle()).expect("rights");
                assert!(rights.exactly(Kind::Directory, Access::Read), "{rights:?}");
                let rights = handle_rights(file.as_handle()).expect("rights");
                assert!(rights.exactly(Kind::File, Access::Read), "{rights:?}");
                assert!(matches!(
                    inherited_from_environment(),
                    Err(InheritedError::AlreadyTaken)
                ));
                assert!(further("refused"), "a further process received the objects");
            }
            "refused" => {
                assert!(
                    matches!(taken, Err(InheritedError::NotInherited)),
                    "{taken:?}"
                );
                // The failed call has used up the only one.
                assert!(matches!(
                    inherited_from_environment(),
                    Err(InheritedError::AlreadyTaken)
                ));
            }
            "tell" => tell(&taken.expect("announced objects")),
            "empty" => assert!(taken.expect("empty announcement").is_empty()),
            "absent" => {
                for answer in [taken, inherited_from_environment()] {
                    assert!(matches!(answer, Err(InheritedError::Absent)), "{answer:?}");
                }
            }
            "list" => {
                let object = taken.expect("announced objects").pop().expect("directory");
                let directory = adopt_dir(object, Access::Read).expect("adopted directory");
                for _ in 0..200 {
                    assert_eq!(directory.read_dir().expect("listing").len(), ENTRIES);
                }
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    /// Child side: a process in between that hands everything on without taking it.
    ///
    /// ´test:unit:handle-passing-role´
    #[test]
    #[ignore = "a test of this module starts it as its child process"]
    fn handle_passing_role() {
        if std::env::var_os(ROLE_ENV).is_some() {
            assert!(further("tell"), "the further process lacks the objects");
        }
    }

    fn tell(objects: &[OwnedHandle]) {
        let mut output = std::io::stdout();
        // The harness can leave an unfinished line before the report.
        writeln!(output).expect("report");
        for (place, object) in objects.iter().enumerate() {
            writeln!(output, "{}", line(place, object)).expect("report");
        }
    }

    /// Start a role with the standard library, which passes on the environment and every
    /// inheritable handle, and say whether it succeeded.
    fn further(name: &str) -> bool {
        std::process::Command::new(std::env::current_exe().expect("program"))
            .args(role(name).arguments)
            .env(ROLE_ENV, name)
            .stdin(std::process::Stdio::null())
            .status()
            .expect("further process")
            .success()
    }

    /// ´test:unit:announced-objects-are-taken-once-and-stay-here´
    #[test]
    fn announced_objects_are_taken_once_and_stay_here() {
        let (temporary, root) = fixture();
        fs::create_dir(temporary.path().join("directory")).expect("directory");
        fs::write(temporary.path().join("file"), "content").expect("file");
        let directory = root
            .open_dir(Path::new("directory"), Access::Read)
            .expect("directory");
        let file = root
            .open_file(Path::new("file"), Access::Read)
            .expect("file");
        let expected = [line(0, &directory), line(1, &file)];
        let objects = || vec![copy(&directory), copy(&file)];
        let text = report(role("take"), objects());
        for line in &expected {
            assert!(text.contains(line), "{line} in {text}");
        }
        // Control: when nobody takes them, the further process receives the objects.
        let passing = concat!(module_path!(), "::handle_passing_role");
        let text = report(test_role(passing, ROLE_ENV, "pass"), objects());
        for line in &expected {
            assert!(text.contains(line), "{line} in {text}");
        }
    }

    /// ´test:unit:absent-and-empty-announcements-differ´
    #[test]
    fn absent_and_empty_announcements_differ() {
        report(role("empty"), Vec::new());
        // Control: the same start without the announcement.
        let unit = spawn(role("absent")).expect("start");
        assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
    }

    /// ´test:unit:announcement-refuses-what-is-no-handle-value´
    #[test]
    fn announcement_refuses_what_is_no_handle_value() {
        assert_eq!(announced(OsStr::new("")).expect("empty"), [0_usize; 0]);
        assert_eq!(announced(OsStr::new("4,128")).expect("values"), [4, 128]);
        let beyond = (isize::MAX.cast_unsigned() + 1).to_string();
        let pseudo = usize::MAX.to_string();
        for text in [
            "-1", "0", "+4", "6", "4,4", "4,04", "4,", ",4", "4, 8", "0x4", "word", &beyond,
            &pseudo,
        ] {
            assert!(
                matches!(
                    announced(OsStr::new(text)),
                    Err(InheritedError::Malformed(_))
                ),
                "{text:?}"
            );
        }
        assert!(matches!(
            announced(&OsString::from_wide(&[0xd800])),
            Err(InheritedError::Malformed(_))
        ));
        // Control: a mere duplication takes -1 for the process itself.
        duplicate("probe", INVALID_HANDLE_VALUE, None, false).expect("pseudo handle");
    }

    /// ´test:unit:objects-that-were-not-inherited-are-left-alone´
    #[test]
    fn objects_that_were_not_inherited_are_left_alone() {
        let (temporary, root) = fixture();
        fs::write(temporary.path().join("file"), "content").expect("file");
        let mut own = root
            .open_file(Path::new("file"), Access::Read)
            .expect("file");
        let passed = duplicate("probe", own.as_raw_handle(), None, true).expect("inheritable");
        let own_value = own.as_raw_handle().expose_provenance();
        let passed_value = passed.as_raw_handle().expose_provenance();
        let inheritable = || is_inheritable("probe", passed.as_raw_handle()).expect("flags");
        assert!(matches!(
            take(&[passed_value, own_value]),
            Err(InheritedError::NotInherited)
        ));
        // Nothing was taken before every value had passed.
        assert!(inheritable());
        let mut text = String::new();
        own.read_to_string(&mut text).expect("the handle is open");
        assert_eq!(text, "content");
        // Handle values of a process stay far below this one.
        assert!(matches!(
            take(&[0x7fff_fff0]),
            Err(InheritedError::NotInherited)
        ));
        // Control: the inheritable one alone is taken, and nothing passes on afterwards.
        let taken = take(&[passed_value]).expect("inherited object");
        assert!(!inheritable());
        assert!(!is_inheritable("probe", taken[0].as_raw_handle()).expect("flags"));
        assert_eq!(line(0, &taken[0]), line(0, &own));
    }

    /// ´test:unit:handle-rights-equal-those-of-one-access´
    #[test]
    fn handle_rights_equal_those_of_one_access() {
        let (temporary, root) = fixture();
        fs::create_dir(temporary.path().join("directory")).expect("directory");
        fs::write(temporary.path().join("file"), "content").expect("file");
        for access in ACCESSES {
            let directory = root
                .open_dir(Path::new("directory"), access)
                .expect("directory");
            let file = root.open_file(Path::new("file"), access).expect("file");
            for (kind, object) in [
                (Kind::Directory, directory.as_handle()),
                (Kind::File, file.as_handle()),
            ] {
                let rights = handle_rights(object).expect("rights");
                for other in ACCESSES {
                    assert_eq!(
                        rights.exactly(kind, other),
                        other == access,
                        "{kind:?} {access:?} {other:?}"
                    );
                }
            }
        }
    }

    /// ´test:unit:adopted-directory-has-the-named-access´
    #[test]
    fn adopted_directory_has_the_named_access() {
        let (temporary, root) = fixture();
        fs::create_dir_all(temporary.path().join("directory/inner")).expect("directories");
        for access in ACCESSES {
            let sent = root
                .open_dir(Path::new("directory"), access)
                .expect("directory");
            let adopted = adopt_dir(copy(&sent), access).expect("adopted directory");
            assert_eq!(line(0, &adopted), line(0, &sent));
            let rights = handle_rights(adopted.as_handle()).expect("rights");
            assert!(rights.exactly(Kind::Directory, access), "{access:?}");
            adopted
                .open_dir(Path::new("inner"), Access::Traverse)
                .expect("descent");
        }
    }

    /// ´test:unit:adoption-refuses-other-rights-kinds-and-links´
    #[test]
    fn adoption_refuses_other_rights_kinds_and_links() {
        let (temporary, root) = fixture();
        let directory = temporary.path().join("directory");
        fs::create_dir(&directory).expect("directory");
        let adopt = |rights, flags| adopt_dir(opened(&directory, rights, flags), Access::Read);
        adopt(reading(), 0).expect("exact rights");
        assert!(matches!(
            adopt(reading() | DELETE, 0),
            Err(DirError::RightsMismatch)
        ));
        let less = desired_access(Kind::Directory, Access::Traverse);
        assert!(matches!(adopt(less, 0), Err(DirError::RightsMismatch)));

        // On a file and on a link the same bits are granted, so the rights pass.
        let file = temporary.path().join("file");
        fs::write(&file, "content").expect("file");
        assert!(matches!(
            adopt_dir(opened(&file, reading(), 0), Access::Read),
            Err(DirError::KindMismatch)
        ));
        let link = temporary.path().join("link");
        junction(&link, &directory);
        let sent = opened(&link, reading(), FILE_FLAG_OPEN_REPARSE_POINT);
        assert!(matches!(
            adopt_dir(sent, Access::Read),
            Err(DirError::LinkRefused(name)) if name == "link"
        ));
        fs::remove_dir(&link).expect("remove the junction itself");

        // A creation returns a wider set of rights than an open.
        let policy = AccessPolicy::owner_only(Principal::current().expect("principal"));
        let made = create_dir_with(&root, OsStr::new("made"), &policy).expect("directory");
        assert!(matches!(
            adopt_dir(copy(&made), Access::Write),
            Err(DirError::RightsMismatch)
        ));
        let again = root
            .open_dir(Path::new("made"), Access::Write)
            .expect("directory");
        adopt_dir(copy(&again), Access::Write).expect("reopened directory");
    }

    /// ´test:unit:adoption-needs-the-receivers-own-access´
    #[test]
    fn adoption_needs_the_receivers_own_access() {
        let (_temporary, root) = fixture();
        // The owner may delete the directory, but neither list nor traverse it. The
        // creating handle has the requested rights all the same.
        let rule = SecurityDescriptor::from_sddl("probe", "D:P(A;;FA;;;SY)(A;;0x130080;;;OW)");
        let rule = rule.expect("descriptor");
        let request = OpenRequest {
            disposition: Disposition::CreateNew(&rule),
            ..OpenRequest::existing(Kind::Directory, Access::Read)
        };
        let closed = OsStr::new("closed");
        let sent = open_component(root.as_handle(), closed, &request).expect("directory");
        assert!(matches!(
            adopt_dir(copy(&sent), Access::Read),
            Err(DirError::ReopenRefused)
        ));
        // Control: the sent handle itself would have served.
        let listed = Dir::from_handle(sent).read_dir().expect("listing");
        assert_eq!(listed, []);
        root.remove(closed, Kind::Directory).expect("cleanup");
    }

    /// ´test:unit:adopted-directory-keeps-its-name´
    #[test]
    fn adopted_directory_keeps_its_name() {
        let (temporary, _root) = fixture();
        let (path, moved) = (temporary.path().join("one"), temporary.path().join("two"));
        fs::create_dir(&path).expect("directory");
        let sent = opened(&path, reading(), 0);
        // Control: the sent handle shares deletion and stops no rename.
        fs::rename(&path, &moved).expect("rename beside the sent handle");
        fs::rename(&moved, &path).expect("rename back");
        let adopted = adopt_dir(sent, Access::Read).expect("adopted directory");
        assert!(fs::rename(&path, &moved).is_err());
        drop(adopted);
        fs::rename(&path, &moved).expect("rename after the drop");
    }

    /// ´test:unit:adoption-refuses-a-removed-directory´
    #[test]
    fn adoption_refuses_a_removed_directory() {
        let (temporary, _root) = fixture();
        let path = temporary.path().join("directory");
        fs::create_dir(&path).expect("directory");
        let sent = opened(&path, reading(), 0);
        // Control: the same file object is adopted while the directory exists.
        drop(adopt_dir(copy(&sent), Access::Read).expect("adopted directory"));
        fs::remove_dir(&path).expect("remove beside the sent handle");
        assert_removal_is_noticed(sent);

        // A deletion of the older kind keeps the name until the last handle has closed.
        fs::create_dir(&path).expect("directory");
        let sent = opened(&path, reading(), 0);
        let deleter = opened(&path, DELETE, FILE_FLAG_DELETE_ON_CLOSE);
        assert!(matches!(
            adopt_dir(copy(&sent), Access::Read),
            Err(DirError::Busy)
        ));
        drop(deleter);
        assert!(fs::create_dir(&path).is_err(), "the name is still taken");
        assert_removal_is_noticed(sent);
        fs::create_dir(&path).expect("the name is free after the last handle");
    }

    /// The control shows that the host itself opens such a directory again.
    fn assert_removal_is_noticed(sent: OwnedHandle) {
        for access in ACCESSES {
            let request = OpenRequest::existing(Kind::Directory, access);
            native_open(sent.as_handle(), "", &request, FILE_DIRECTORY_FILE)
                .expect("the host opens the directory again");
        }
        let refused = adopt_dir(sent, Access::Read).expect_err("removed directory");
        assert!(matches!(refused, DirError::ReopenRefused), "{refused:?}");
    }

    /// ´test:unit:asynchronous-handle-becomes-an-ordinary-directory´
    #[test]
    fn asynchronous_handle_becomes_an_ordinary_directory() {
        let (temporary, _root) = fixture();
        File::create(temporary.path().join("entry")).expect("entry");
        let sent = opened(temporary.path(), reading(), FILE_FLAG_OVERLAPPED);
        let adopted = adopt_dir(sent, Access::Read).expect("adopted directory");
        for _ in 0..2 {
            assert_eq!(adopted.read_dir().expect("listing").len(), 1);
        }
    }

    /// ´test:unit:adopted-listing-has-a-position-of-its-own´
    #[test]
    fn adopted_listing_has_a_position_of_its_own() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        for index in 0..ENTRIES {
            File::create(temporary.path().join(format!("entry-{index}"))).expect("entry");
        }
        let count = |directory: &Dir| directory.read_dir().expect("listing").len();
        let sent = Dir::open_root_with(temporary.path(), Access::Read).expect("directory");
        let unit = announcing(role("list"), vec![copy(&sent)]);
        let began = Instant::now();
        // The sender lists through the passed file object while the child lists its own.
        let code = loop {
            assert_eq!(count(&sent), ENTRIES);
            if let Wait::Exited(code) = unit.wait(Some(Duration::ZERO)).expect("wait") {
                break code;
            }
            assert!(began.elapsed() < PATIENCE, "the child did not end");
        };
        assert_eq!(code, 0, "the child missed entries");

        // Control: two values on one file object take entries from each other.
        let pair = [(); 2].map(|()| Dir::from_handle(copy(&sent)));
        let together = Barrier::new(2);
        let disturbed = (0..200).any(|_| {
            let counts = std::thread::scope(|scope| {
                let listings = pair.each_ref().map(|directory| {
                    scope.spawn(|| {
                        together.wait();
                        count(directory)
                    })
                });
                listings.map(|listing| listing.join().expect("listing thread"))
            });
            counts != [ENTRIES; 2]
        });
        assert!(disturbed, "a shared position lost no entry");
    }
}
