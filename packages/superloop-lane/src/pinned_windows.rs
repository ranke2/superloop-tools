//! Windows sibling of the protected reads, built on held directories and access rules.
//!
//! A mode names an access rule and an account names a role. Only the owner's rules
//! need no loop name, so every other role or rule is refused by name.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::windows::io::AsHandle as _;
use std::path::{Component, Path, PathBuf, Prefix};

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, verify_exact, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, link_count};
use superloop_cli_common::platform::identity::{IdentityError, Principal};
use superloop_cli_common::platform::process;
use superloop_cli_common::platform::validate_component;

use crate::account::{AccessRule, Account};
use crate::error::LaneError;
use crate::host_refusal::{detail, refused};

fn identity(error: &IdentityError) -> LaneError {
    LaneError::input("protected-path", detail(error))
}

fn principal(owner: Account) -> Result<Principal, LaneError> {
    match owner {
        Account::Owner => Principal::current().map_err(|error| identity(&error)),
        Account::Loop | Account::Workers | Account::Run => Err(refused(
            "protected path",
            "the loop name of its owner's role",
        )),
    }
}

/// Name the finished access rule of a private object.
///
/// # Errors
///
/// Refuses a derived role, an unnamed mode, and a rule that names further accounts.
pub fn private_policy(owner: Account, mode: u32) -> Result<AccessPolicy, LaneError> {
    let owner = principal(owner)?;
    match AccessRule::for_mode(mode)? {
        AccessRule::OwnerOnly => Ok(AccessPolicy::owner_only(owner)),
        _ => Err(LaneError::input(
            "access-rule",
            format!("mode {mode:04o} names further accounts and is no private rule"),
        )),
    }
}

/// Everyone who may replace an owner's object: the owner, the host itself and its
/// administrators, who control the host whatever a rule says.
///
/// # Errors
///
/// Reports an identity that the host does not name.
pub fn trusted_with(owner: Principal) -> Result<Vec<Principal>, IdentityError> {
    Ok(vec![
        owner,
        Principal::system()?,
        Principal::administrators()?,
    ])
}

/// Everyone who may replace the object of a role.
///
/// # Errors
///
/// Refuses a derived role, and reports an identity that the host does not name.
pub fn trusted(owner: Account) -> Result<Vec<Principal>, LaneError> {
    trusted_with(principal(owner)?).map_err(|error| identity(&error))
}

/// Hold a directory after a link-free descent in which only `trusted` can replace the
/// drive root or a directory below it, the last one included.
///
/// `access` applies to the last one alone. A failure names the directory it concerns.
///
/// The host's installer owns the root of the system drive and is accepted there alone.
/// `hold_trusted` of the platform layer takes one set for the whole descent, which would
/// admit the installer to the owner's own directories as well.
///
/// # Errors
///
/// Refuses a link, a path without a folder below a local drive, or a directory that
/// others can replace, such as the root of a data drive whose rule lets every account
/// create files.
pub fn hold_trusted(
    path: &Path,
    trusted: &[Principal],
    access: Access,
) -> Result<Dir, (PathBuf, AccessError)> {
    let installer = Principal::installer().map_err(|error| (path.to_owned(), error.into()))?;
    hold_below(path, &[trusted, &[installer]].concat(), trusted, access)
}

/// [`hold_trusted`] with a trusted set of its own for the drive root.
fn hold_below(
    path: &Path,
    at_root: &[Principal],
    trusted: &[Principal],
    access: Access,
) -> Result<Dir, (PathBuf, AccessError)> {
    let judged = |opened: Result<Dir, DirError>, trusted: &[Principal]| {
        let opened = opened?;
        verify_only_trusted_can_replace(opened.as_handle(), trusted)?;
        Ok(opened)
    };
    let mut names = path.components();
    let root = match (names.next(), names.next()) {
        (Some(Component::Prefix(drive)), Some(Component::RootDir)) => match drive.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                Some(format!(r"{}:\", char::from(letter)))
            }
            _ => None,
        },
        _ => None,
    }
    .filter(|_| names.clone().next().is_some())
    .ok_or_else(|| (path.to_owned(), DirError::PathForm.into()))?;
    // A verbatim path keeps a slash in one name, which would hide a directory.
    names
        .clone()
        .try_for_each(|name| validate_component(name.as_os_str()).map(drop))
        .map_err(|error| (path.to_owned(), DirError::from(error).into()))?;
    let mut reached = path.components().take(2).collect::<PathBuf>();
    let mut held = judged(Dir::open_drive_root(Path::new(&root)), at_root)
        .map_err(|error| (reached.clone(), error))?;
    while let Some(name) = names.next() {
        reached.push(name);
        let access = if names.clone().next().is_none() {
            access
        } else {
            Access::Traverse
        };
        let next = held.open_dir(Path::new(name.as_os_str()), access);
        held = judged(next, trusted).map_err(|error| (reached.clone(), error))?;
    }
    Ok(held)
}

/// Hold a directory for passing through, and refuse in this program's words.
fn hold(path: &Path, trusted: &[Principal], kind: &'static str) -> Result<Dir, LaneError> {
    hold_trusted(path, trusted, Access::Traverse).map_err(|(reached, error)| {
        LaneError::input(kind, format!("{}: {}", reached.display(), detail(&error)))
    })
}

/// Hold a directory that only the owner, the host and its administrators can replace,
/// by the same rule for every directory above it.
///
/// # Errors
///
/// Refuses a link, a relative path, or a directory that others can replace.
pub fn hold_directory(path: &Path, owner: Account) -> Result<Dir, LaneError> {
    hold(path, &trusted(owner)?, "protected-path")
}

/// Refuse a target that is not a plain descendant of an absolute anchor.
fn check_beneath(anchor: &Path, path: &Path) -> Result<(), LaneError> {
    let relative = path.strip_prefix(anchor).map_err(|_| {
        LaneError::input(
            "protected-path",
            format!("{} is outside {}", path.display(), anchor.display()),
        )
    })?;
    if !anchor.is_absolute()
        || relative.as_os_str().is_empty()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(LaneError::input(
            "protected-path",
            "anchor or target is not a child path",
        ));
    }
    Ok(())
}

/// Hold a directory below the anchor. Every directory above it is opened without
/// following a link, and only the owner, the host and its administrators can replace one.
///
/// # Errors
///
/// Refuses a link, a path outside the anchor, or a directory that others can replace.
pub fn open_protected(anchor: &Path, path: &Path, owner: Account) -> Result<Dir, LaneError> {
    check_beneath(anchor, path)?;
    hold_directory(path, owner)
}

/// Check that a program is an executable image that only the host or its owner replaces.
///
/// The same holds for every directory above it. The host's administrators count as the
/// host, and below the system folder and the host's program folder also its installer,
/// which owns both. In the program folder the owner's account does not count: a program
/// there is accepted only when the host alone can replace it, and one of an app package or
/// below a name with a tilde, as short names have, is refused. So is a command script,
/// because it needs an interpreter.
///
/// # Errors
///
/// Refuses a relative path, a link, a script, or a replaceable program.
pub fn owner_executable(path: &Path, owner: Account) -> Result<(), LaneError> {
    #[cfg(test)]
    if fixtures::accepted(path) {
        return Ok(());
    }
    open_executable(path, owner, &HostFolders::named()?, |folder, name| {
        folder.open_file(name, Access::Read)
    })
    .map(drop)
}

/// The folders below which the host's installer counts as the host.
struct HostFolders {
    system: PathBuf,
    /// Absent when the host does not name it. The installer then stays refused there.
    programs: Option<PathBuf>,
}

impl HostFolders {
    /// The folders as the host names them. The environment belongs to the caller.
    fn named() -> Result<Self, LaneError> {
        Ok(Self {
            system: process::windows_directory()
                .map_err(|error| LaneError::operation("owner-program", detail(&error)))?,
            programs: process::program_files_directory().ok(),
        })
    }

    /// Everyone who may replace a program in `folder` or a directory above it.
    ///
    /// Measured on Windows 11 build 26300 for an installed git: the installer owns the
    /// program folder, administrators own what lies below it, and beside these two only
    /// `SYSTEM` holds a right to replace an object on the way.
    fn replacers(&self, folder: &Path, owner: Principal) -> Result<Vec<Principal>, IdentityError> {
        // The folders of app packages, whose rules depend on the calling program.
        const PACKAGES: [&str; 2] = ["WindowsApps", "ModifiableWindowsApps"];
        // The descent goes by components, so another spelling of the separators must not
        // hide a folder from the comparison.
        let folder: PathBuf = folder.components().collect();
        // An 8.3 short name carries a tilde and could stand for a folder of app packages.
        let shortened = folder.to_string_lossy().contains('~');
        let below = |area: &Path| {
            folder
                .ancestors()
                .any(|above| above.as_os_str().eq_ignore_ascii_case(area))
        };
        if self.programs.as_deref().is_some_and(|programs| {
            below(programs)
                && !shortened
                && !PACKAGES.iter().any(|name| below(&programs.join(name)))
        }) {
            return Ok(vec![
                Principal::system()?,
                Principal::administrators()?,
                Principal::installer()?,
            ]);
        }
        let mut trusted = trusted_with(owner)?;
        if below(&self.system) {
            trusted.push(Principal::installer()?);
        }
        Ok(trusted)
    }
}

/// Check a program by the rule of [`owner_executable`] and keep it from being written,
/// renamed or deleted until the returned file, which stands at its first byte, is dropped.
/// A start by path therefore runs the checked bytes while the caller keeps the file.
///
/// The limits are those of [`Dir::hold_file`]: a writable mapping that is older than the
/// hold is not excluded; the owner can still change the attributes and the access rule or
/// give the file another name; a folder above it stays only while somebody holds it.
///
/// # Errors
///
/// Refuses what [`owner_executable`] refuses, and a program that somebody holds open for
/// writing or deletion.
pub fn hold_program(path: &Path, owner: Account) -> Result<File, LaneError> {
    let refusal =
        |reason: &str| LaneError::input("owner-program", format!("{}: {reason}", path.display()));
    #[cfg(test)]
    if fixtures::accepted(path) {
        return fixtures::hold(path).map_err(|error| refusal(&detail(&error)));
    }
    let mut program = open_executable(path, owner, &HostFolders::named()?, Dir::hold_file)?;
    program
        .rewind()
        .map_err(|error| refusal(&error.to_string()))?;
    Ok(program)
}

/// Hold a program as [`hold_program`] does and require that it has only one name.
///
/// The host's own programs have several names, so this suits the owner's programs alone.
///
/// # Errors
///
/// Refuses what [`hold_program`] refuses and a program with a second name.
pub fn hold_executable(path: &Path, owner: Account) -> Result<File, LaneError> {
    let program = hold_program(path, owner)?;
    #[cfg(test)]
    if fixtures::accepted(path) {
        return Ok(program);
    }
    let refusal =
        |reason: &str| LaneError::input("owner-program", format!("{}: {reason}", path.display()));
    if link_count(program.as_handle()).map_err(|error| refusal(&detail(&error)))? != 1 {
        return Err(refusal("file has more than one name"));
    }
    Ok(program)
}

/// Open an executable in the named way and check it at the opened file, by the trusted set
/// that `host` names for its place.
fn open_executable(
    path: &Path,
    owner: Account,
    host: &HostFolders,
    open: impl FnOnce(&Dir, &Path) -> Result<File, DirError>,
) -> Result<File, LaneError> {
    let refusal =
        |reason: &str| LaneError::input("owner-program", format!("{}: {reason}", path.display()));
    if !path.is_absolute() {
        return Err(refusal("path is not absolute"));
    }
    if path.extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
    }) {
        return Err(refusal(
            "a command script needs an interpreter; name the program itself",
        ));
    }
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal("path names no file"));
    };
    let trusted = host
        .replacers(folder, principal(owner)?)
        .map_err(|error| refusal(&detail(&error)))?;
    let folder = hold(folder, &trusted, "owner-program")?;
    let mut program = open(&folder, Path::new(name)).map_err(|error| refusal(&detail(&error)))?;
    verify_only_trusted_can_replace(program.as_handle(), &trusted)
        .map_err(|error| refusal(&detail(&error)))?;
    match image_machine(&mut program) {
        Ok(Some(_)) => Ok(program),
        Ok(None) => Err(refusal("file is no executable image")),
        Err(error) => Err(refusal(&error.to_string())),
    }
}

/// The processor of an executable image, or nothing for any other content, a library
/// included.
pub fn image_machine(image: &mut (impl Read + Seek)) -> std::io::Result<Option<u16>> {
    const EXECUTABLE: u16 = 0x0002;
    const LIBRARY: u16 = 0x2000;
    let mut read = || -> std::io::Result<Option<u16>> {
        let mut header = [0_u8; 64];
        image.read_exact(&mut header)?;
        if !header.starts_with(b"MZ") {
            return Ok(None);
        }
        let offset = u32::from_le_bytes([header[60], header[61], header[62], header[63]]);
        image.seek(SeekFrom::Start(offset.into()))?;
        let mut header = [0_u8; 24];
        image.read_exact(&mut header)?;
        let traits = u16::from_le_bytes([header[22], header[23]]);
        Ok(
            (header.starts_with(b"PE\0\0") && traits & (EXECUTABLE | LIBRARY) == EXECUTABLE)
                .then(|| u16::from_le_bytes([header[4], header[5]])),
        )
    };
    match read() {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
        result => result,
    }
}

/// Read an open regular file that carries exactly the rule and only one name.
///
/// # Errors
///
/// Refuses another rule, a second name, or excess bytes.
pub fn read_held(
    file: File,
    path: &Path,
    policy: &AccessPolicy,
    limit: usize,
) -> Result<Vec<u8>, LaneError> {
    let refusal =
        |reason: &str| LaneError::input("protected-file", format!("{}: {reason}", path.display()));
    verify_exact(file.as_handle(), policy).map_err(|error| refusal(&detail(&error)))?;
    if link_count(file.as_handle()).map_err(|error| refusal(&detail(&error)))? != 1 {
        return Err(refusal("file has more than one name"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refusal(&error.to_string()))?;
    if bytes.len() > limit {
        return Err(refusal(&format!("file exceeds {limit} bytes")));
    }
    Ok(bytes)
}

/// Read a bounded file with a named finished rule through held protected parents.
///
/// # Errors
///
/// Refuses a link, a replaceable parent, another rule, a second name, or excess bytes.
pub fn read_checked(
    anchor: &Path,
    path: &Path,
    parent_owner: Account,
    policy: &AccessPolicy,
    limit: usize,
) -> Result<Vec<u8>, LaneError> {
    read_optional(anchor, path, parent_owner, policy, limit)?.ok_or_else(|| {
        LaneError::input(
            "protected-file",
            format!("{}: {}", path.display(), DirError::NotFound),
        )
    })
}

/// Read a bounded file that only its owner can access.
///
/// # Errors
///
/// Refuses what [`read_checked`] refuses, and a mode that names further accounts.
pub fn read_private(
    anchor: &Path,
    path: &Path,
    owner: Account,
    mode: u32,
    limit: usize,
) -> Result<Vec<u8>, LaneError> {
    read_checked(anchor, path, owner, &private_policy(owner, mode)?, limit)
}

/// Read a private file that may be absent from its protected parent.
///
/// # Errors
///
/// Refuses what [`read_private`] refuses except an absent file; its parent must exist.
pub fn read_private_optional(
    anchor: &Path,
    path: &Path,
    owner: Account,
    mode: u32,
    limit: usize,
) -> Result<Option<Vec<u8>>, LaneError> {
    read_optional(anchor, path, owner, &private_policy(owner, mode)?, limit)
}

fn read_optional(
    anchor: &Path,
    path: &Path,
    owner: Account,
    policy: &AccessPolicy,
    limit: usize,
) -> Result<Option<Vec<u8>>, LaneError> {
    check_beneath(anchor, path)?;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(LaneError::input("protected-file", "path names no file"));
    };
    match hold_directory(parent, owner)?.open_file(Path::new(name), Access::Read) {
        Ok(file) => read_held(file, path, policy, limit).map(Some),
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(LaneError::input(
            "protected-file",
            format!("{}: {}", path.display(), detail(&error)),
        )),
    }
}

/// Objects with a chosen access rule in a folder that is removed with its content.
#[cfg(test)]
pub mod fixtures {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::Write as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};

    use superloop_cli_common::platform::access::{
        AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant,
    };
    use superloop_cli_common::platform::dir::{Access, Dir, DirError};
    use superloop_cli_common::platform::identity::{Principal, Role};

    thread_local! {
        static ACCEPTED: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Let the check of programs pass this one in this thread, whoever can replace it.
    pub fn accept_program(path: PathBuf) {
        ACCEPTED.set(Some(path));
    }

    pub fn accepted(path: &Path) -> bool {
        ACCEPTED.with_borrow(|accepted| accepted.as_deref() == Some(path))
    }

    pub fn hold(path: &Path) -> Result<File, DirError> {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(DirError::PathForm);
        };
        Dir::open_root_with(folder, Access::Traverse)?.hold_file(Path::new(name))
    }

    fn me() -> Principal {
        Principal::current().expect("own identity")
    }

    fn stranger() -> Principal {
        Principal::for_role("alpha", Role::Workers).expect("worker identity")
    }

    pub fn private() -> AccessPolicy {
        AccessPolicy::owner_only(me())
    }

    /// The owner's rule plus a reader, which no private object may carry.
    pub fn shared() -> AccessPolicy {
        AccessPolicy::owner_and_readers(me(), stranger())
    }

    /// The owner's rule for a folder in which another identity may create files.
    pub fn open_folder() -> AccessPolicy {
        AccessPolicy::drop_box(me(), stranger())
    }

    pub fn folder(parent: &Path, name: &str, policy: &AccessPolicy) -> PathBuf {
        let held = Dir::open_root(parent).expect("held parent");
        create_dir_with(&held, OsStr::new(name), policy).expect("folder");
        parent.join(name)
    }

    pub fn file(parent: &Path, name: &str, policy: &AccessPolicy, bytes: &[u8]) -> PathBuf {
        let held = Dir::open_root(parent).expect("held parent");
        create_new_with(&held, OsStr::new(name), policy)
            .expect("file")
            .write_all(bytes)
            .expect("content");
        parent.join(name)
    }

    /// Let another identity change a file.
    pub fn open_to_stranger(path: &Path) {
        let held = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        let file = held
            .open_file(Path::new(path.file_name().expect("name")), Access::Manage)
            .expect("managed file");
        let entry = AccessEntry {
            principal: stranger(),
            rights: Rights::Modify,
            reach: Reach::Object,
        };
        let _mark = grant(file.as_handle(), entry).expect("foreign writer");
    }

    /// Make a junction, the link kind that needs no privilege.
    pub fn junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt as _;
        // `mklink` reads a name after a forward slash as an option, and `cmd` splits an
        // operand without quotes at `=`.
        let operand = |path: &Path| {
            let native = path.components().collect::<PathBuf>();
            format!("\"{}\"", native.display())
        };
        let linked = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .raw_arg(operand(link))
            .raw_arg(operand(target))
            .output()
            .expect("junction command");
        assert!(linked.status.success(), "{linked:?}");
    }

    /// The smallest header that names a processor and the traits of an image.
    pub fn image(machine: u16, traits: u16) -> Vec<u8> {
        let mut bytes = vec![0_u8; 88];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&machine.to_le_bytes());
        bytes[86..88].copy_from_slice(&traits.to_le_bytes());
        bytes
    }

    pub fn system_program(name: &str) -> PathBuf {
        superloop_cli_common::platform::process::system_directory()
            .expect("system folder")
            .join(name)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::Path;

    use superloop_cli_common::platform::access::AccessError;
    use superloop_cli_common::platform::dir::{Access, Dir, DirError};
    use superloop_cli_common::platform::identity::Principal;
    use superloop_cli_common::platform::{NameRefusal, process};

    use super::fixtures::{
        file, folder, image, junction, open_folder, open_to_stranger, private, shared,
        system_program,
    };
    use super::{
        HostFolders, hold_below, hold_executable, hold_program, hold_trusted, image_machine,
        open_executable, open_protected, owner_executable, read_checked, read_private,
        read_private_optional, trusted,
    };
    use crate::account::Account;

    /// ´test:unit:windows-private-reader-requires-the-exact-rule-and-one-name´
    #[test]
    fn windows_private_reader_requires_the_exact_rule_and_one_name() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let read = |path: &Path, limit| read_private(root, path, Account::Owner, 0o600, limit);
        let path = file(root, "record.json", &private(), b"record");
        assert_eq!(read(&path, 6).expect("private file"), b"record");
        let over = read(&path, 5).expect_err("one byte over the limit");
        assert_eq!((over.status, over.kind), (2, "protected-file"));

        let open = file(root, "shared.json", &shared(), b"record");
        let error = read(&open, 6).expect_err("rule with a reader");
        assert_eq!(error.kind, "protected-file");
        assert!(error.detail.contains("access-policy-mismatch"), "{error}");
        assert_eq!(
            read_checked(root, &open, Account::Owner, &shared(), 6).expect("named rule"),
            b"record"
        );

        let written = file(root, "written.json", &private(), b"record");
        read(&written, 6).expect("file before the foreign writer");
        open_to_stranger(&written);
        let error = read(&written, 6).expect_err("file with a foreign writer");
        assert_eq!((error.status, error.kind), (2, "protected-file"));
        assert!(error.detail.contains("access-policy-mismatch"), "{error}");

        std::fs::hard_link(&path, root.join("second.json")).expect("second name");
        let error = read(&path, 6).expect_err("file with two names");
        assert!(error.detail.contains("more than one name"), "{error}");
    }

    /// ´test:unit:windows-private-reader-tells-an-absent-file-from-a-refused-one´
    #[test]
    fn windows_private_reader_tells_an_absent_file_from_a_refused_one() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let read = |path: &Path| read_private_optional(root, path, Account::Owner, 0o600, 16);
        assert_eq!(read(&root.join("absent")).expect("absent file"), None);
        let present = file(root, "present", &private(), b"content");
        assert_eq!(
            read(&present).expect("private file").expect("content"),
            b"content"
        );
        assert!(read_private(root, &root.join("absent"), Account::Owner, 0o600, 16).is_err());
        assert!(read(&root.join("none").join("absent")).is_err());
        assert!(read(&folder(root, "folder", &private())).is_err());
    }

    /// ´test:unit:windows-private-reader-refuses-rules-it-cannot-name´
    #[test]
    fn windows_private_reader_refuses_rules_it_cannot_name() {
        let fixture = tempfile::tempdir().expect("fixture");
        let path = file(fixture.path(), "record", &private(), b"record");
        for (owner, mode, kind) in [
            (Account::Owner, 0o640, "access-rule"),
            (Account::Owner, 0o666, "access-rule"),
            (Account::Workers, 0o600, "host-unsupported"),
            (Account::Loop, 0o600, "host-unsupported"),
            (Account::Run, 0o600, "host-unsupported"),
        ] {
            let error = read_private(fixture.path(), &path, owner, mode, 16)
                .expect_err("rule without a private form");
            assert_eq!((error.status, error.kind), (2, kind), "{owner:?} {mode:o}");
        }
    }

    /// ´test:unit:windows-protected-path-refuses-links-and-foreign-writers´
    #[test]
    fn windows_protected_path_refuses_links_and_foreign_writers() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let inner = folder(&folder(root, "outer", &private()), "inner", &private());
        open_protected(root, &inner, Account::Owner).expect("protected folder");
        let path = file(&inner, "record", &private(), b"record");
        let read = |path: &Path| read_private(root, path, Account::Owner, 0o600, 16);
        read(&path).expect("protected file");

        junction(&root.join("link"), &root.join("outer"));
        let linked = root.join("link").join("inner");
        let error = open_protected(root, &linked, Account::Owner).expect_err("link in the path");
        assert_eq!((error.status, error.kind), (2, "protected-path"));
        assert!(read(&linked.join("record")).is_err());

        let foreign = folder(root, "foreign", &open_folder());
        let below = file(
            &folder(&foreign, "inner", &private()),
            "record",
            &private(),
            b"record",
        );
        assert_eq!(
            read(&below).expect_err("folder with a foreign writer").kind,
            "protected-path"
        );
    }

    /// The installer owns the system drive's root and the Windows folder, so the place of
    /// the refusal shows where each trusted set counts.
    ///
    /// ´test:unit:windows-protected-path-judges-the-drive-root-and-trusts-the-installer-there´
    #[test]
    fn windows_protected_path_judges_the_drive_root_and_trusts_the_installer_there() {
        let system = process::windows_directory().expect("system folder");
        let root = system.ancestors().last().expect("drive root");
        let own = trusted(Account::Owner).expect("trusted identities");
        let host = [
            own.as_slice(),
            &[Principal::installer().expect("installer")],
        ]
        .concat();
        let place = |at_root: &[Principal], below: &[Principal]| {
            hold_below(&system, at_root, below, Access::Traverse)
                .map(drop)
                .map_err(|(place, _)| place)
        };
        assert_eq!(place(&own, &own), Err(root.to_owned()));
        assert_eq!(place(&host, &own), Err(system.clone()));
        assert_eq!(place(&host, &host), Ok(()));
        let (refused, _) =
            hold_trusted(&system, &own, Access::Traverse).expect_err("installer's folder");
        assert_eq!(refused, system);

        for path in [
            "",
            "C:",
            r"C:\",
            "C:folder",
            r"\folder",
            r"\\host\share\folder",
        ] {
            hold_trusted(Path::new(path), &host, Access::Traverse).expect_err(path);
        }
        for (path, reason) in [
            (r"C:\one\..\two", NameRefusal::Relative),
            (r"\\?\C:\one/two", NameRefusal::Character('/')),
        ] {
            let (refused, error) = hold_trusted(Path::new(path), &host, Access::Traverse)
                .expect_err("name that is no single component");
            assert_eq!(refused, Path::new(path));
            assert!(
                matches!(&error, AccessError::Dir(DirError::NameRefused(found)) if *found == reason),
                "{path:?}: {error}"
            );
        }
    }

    /// ´test:unit:windows-protected-path-refuses-every-path-outside-its-anchor´
    #[test]
    fn windows_protected_path_refuses_every_path_outside_its_anchor() {
        let fixture = tempfile::tempdir().expect("fixture");
        let anchor = folder(fixture.path(), "anchor", &private());
        let other = folder(fixture.path(), "other", &private());
        for (anchor, path) in [
            (anchor.as_path(), other),
            (&anchor, anchor.clone()),
            (&anchor, anchor.join("..").join("other")),
            (Path::new("anchor"), Path::new("anchor").join("other")),
            (Path::new("C:anchor"), Path::new("C:anchor").join("other")),
            (Path::new(r"\anchor"), Path::new(r"\anchor").join("other")),
        ] {
            let error = open_protected(anchor, &path, Account::Owner).expect_err("outside path");
            assert_eq!(
                (error.status, error.kind),
                (2, "protected-path"),
                "{path:?}"
            );
        }
    }

    /// ´test:unit:windows-owner-program-refuses-scripts-and-replaceable-files´
    #[test]
    fn windows_owner_program_refuses_scripts_and_replaceable_files() {
        let check = |path: &Path| owner_executable(path, Account::Owner);
        check(&system_program("cmd.exe")).expect("host program");

        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let program = image(0x8664, 0x0022);
        let path = file(root, "program.exe", &private(), &program);
        check(&path).expect("own program");
        open_to_stranger(&path);
        let refused = check(&path).expect_err("replaceable program");
        assert_eq!((refused.status, refused.kind), (2, "owner-program"));

        let foreign = folder(root, "foreign", &open_folder());
        let inside = file(&foreign, "program.exe", &private(), &program);
        let refused = check(&inside).expect_err("own program in a folder others can fill");
        assert_eq!((refused.status, refused.kind), (2, "owner-program"));
        assert!(
            refused
                .detail
                .starts_with(&format!("{}: ", foreign.display())),
            "{refused}"
        );

        for name in ["program.cmd", "program.BAT", "program.exe.bat"] {
            let error = check(&file(root, name, &private(), &program)).expect_err("script name");
            assert!(error.detail.contains("needs an interpreter"), "{error}");
        }
        let text = file(root, "text.exe", &private(), b"@echo off\r\n");
        let error = check(&text).expect_err("script content");
        assert!(error.detail.contains("no executable image"), "{error}");

        junction(&root.join("link"), root);
        let linked = file(root, "linked.exe", &private(), &program);
        check(&linked).expect("program by its own path");
        for path in [
            root.join("link").join("linked.exe"),
            root.join("absent.exe"),
            "cmd.exe".into(),
            "C:cmd.exe".into(),
            r"\Windows\System32\cmd.exe".into(),
        ] {
            let error = check(&path).expect_err("unusable program path");
            assert_eq!(error.kind, "owner-program", "{path:?}");
        }
    }

    /// The installer owns the host's programs, so they show whom a value makes trusted.
    ///
    /// ´test:unit:windows-owner-executable-trusts-the-installer-only-below-the-system-folder´
    #[test]
    fn windows_owner_executable_trusts_the_installer_only_below_the_system_folder() {
        let program = system_program("cmd.exe");
        let system = process::windows_directory().expect("system folder");
        let fixture = tempfile::tempdir().expect("fixture");
        let own = file(
            fixture.path(),
            "entry.exe",
            &private(),
            &image(0x8664, 0x0022),
        );
        let check = |path: &Path, system: &Path| {
            let host = HostFolders {
                system: system.to_owned(),
                programs: None,
            };
            open_executable(path, Account::Owner, &host, |folder, name| {
                folder.open_file(name, Access::Read)
            })
        };
        let respelled = system.as_os_str().to_ascii_lowercase();
        check(&program, Path::new(&respelled)).expect("another spelling of the system folder");
        for named in [fixture.path(), Path::new("Windows")] {
            check(&own, named).expect("the owner's program needs no installer");
            let refusal =
                check(&program, named).expect_err("installer's program outside the named folder");
            assert_eq!((refusal.status, refusal.kind), (2, "owner-program"));
        }
    }

    /// Each invented place lists the owner and the writers of its levels, from the drive
    /// root to the program.
    ///
    /// ´test:unit:windows-installed-program-is-accepted-when-the-host-alone-changes-it´
    #[test]
    fn windows_installed_program_is_accepted_when_the_host_alone_changes_it() {
        type Level<'a> = (&'a Principal, &'a [&'a Principal]);
        let host = HostFolders {
            system: r"C:\Windows".into(),
            programs: Some(r"C:\Program Files".into()),
        };
        let own = trusted(Account::Owner).expect("own identities");
        let [me, system, admins] = own.as_slice() else {
            panic!("owner, host and administrators");
        };
        let installer = &Principal::installer().expect("installer");
        let everyone = &Principal::all_containers().expect("group of others");
        let accepted = |folder: &str, levels: &[Level<'_>]| {
            let trusted = host
                .replacers(Path::new(folder), me.clone())
                .expect("trusted identities");
            levels.iter().all(|(owner, writers)| {
                trusted.contains(owner) && writers.iter().all(|writer| trusted.contains(writer))
            })
        };
        let usual: &[&Principal] = &[system, admins, installer];
        let top: Level<'_> = (installer, usual);
        let git = r"C:\Program Files\Git\cmd";
        assert!(accepted(git, &[top, (admins, usual), (admins, usual)]));
        assert!(accepted(r"c:\program files\Tool", &[top, (system, usual)]));
        assert!(accepted(r"C:\Program Files", &[top, (admins, usual)]));
        assert!(accepted(
            r"C:/Program Files\.\\Git",
            &[top, (admins, usual)]
        ));
        for (other, writers) in [
            (me, usual),
            (everyone, usual),
            (admins, &[system, me][..]),
            (admins, &[system, everyone]),
        ] {
            assert!(!accepted(git, &[top, (other, writers), (admins, usual)]));
            assert!(!accepted(git, &[top, (admins, usual), (other, writers)]));
        }
        for elsewhere in [
            r"C:\Programs\Git\cmd",
            r"C:\Program Files (x86)\Git\cmd",
            r"C:\Data\Program Files\Git",
            r"D:\Program Files\Git",
            r"C:\Program Files\WindowsApps\Tool",
            r"C:\Program Files\windowsapps",
            r"C:\Program Files\ModifiableWindowsApps\Tool",
            r"C:\Program Files\.\WindowsApps\Tool",
            r"C:\Program Files\\WindowsApps\Tool",
            r"C:\Program Files/WindowsApps\Tool",
            r"C:\Program Files\WINDOW~1\Tool",
        ] {
            assert!(!accepted(elsewhere, &[top]), "{elsewhere}");
            assert!(accepted(elsewhere, &[(me, &[me])]), "{elsewhere}");
        }
        let unnamed = HostFolders {
            programs: None,
            ..host
        };
        let trusted = unnamed.replacers(Path::new(git), me.clone());
        assert!(!trusted.expect("own identities").contains(installer));
    }

    /// The same program shows that its place decides: below the program folder a right of the
    /// owner's account on a level above it refuses.
    ///
    /// ´test:unit:windows-program-folder-refuses-what-the-owner-can-change´
    #[test]
    fn windows_program_folder_refuses_what_the_owner_can_change() {
        let fixture = tempfile::tempdir().expect("fixture");
        let programs = folder(fixture.path(), "programs", &private());
        let path = file(
            &folder(&programs, "tool", &private()),
            "tool.exe",
            &private(),
            &image(0x8664, 0x0022),
        );
        let check = |path: &Path, programs: Option<&Path>| {
            let host = HostFolders {
                system: process::windows_directory().expect("system folder"),
                programs: programs.map(Path::to_owned),
            };
            open_executable(path, Account::Owner, &host, Dir::hold_file).map(drop)
        };
        check(&path, None).expect("the owner's program");
        check(&path, Some(&fixture.path().join("other"))).expect("another program folder");
        let refusal = check(&path, Some(&programs)).expect_err("the owner can change it");
        assert_eq!((refusal.status, refusal.kind), (2, "owner-program"));
        assert!(refusal.detail.contains("untrusted-replacer"), "{refusal}");

        let programs = process::program_files_directory().expect("program folder");
        let packaged = programs.join(r"WindowsApps\tool\tool.exe");
        let refusal = owner_executable(&packaged, Account::Owner).expect_err("app package");
        assert!(
            refusal.detail.starts_with(&format!(
                "{}: untrusted-replacer: owned by installer",
                programs.display()
            )),
            "{refusal}"
        );
    }

    /// The first pair shows that the hold and not the rule refuses the writer.
    ///
    /// ´test:unit:windows-held-program-refuses-writers-until-it-is-dropped´
    #[test]
    fn windows_held_program_refuses_writers_until_it_is_dropped() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let path = file(root, "entry.exe", &private(), &image(0x8664, 0x0022));
        let write = || std::fs::OpenOptions::new().write(true).open(&path);
        let writer = write().expect("writer before the hold");
        let refusal = hold_program(&path, Account::Owner).expect_err("open writer");
        assert_eq!((refusal.status, refusal.kind), (2, "owner-program"));
        owner_executable(&path, Account::Owner).expect("the check alone admits a writer");
        drop(writer);

        let held = hold_program(&path, Account::Owner).expect("held program");
        write().expect_err("writer during the hold");
        std::fs::rename(&path, root.join("moved.exe")).expect_err("rename during the hold");
        std::fs::remove_file(&path).expect_err("removal during the hold");
        drop(held);
        write().expect("writer after the hold");

        hold_executable(&path, Account::Owner).expect("one name");
        std::fs::hard_link(&path, root.join("second.exe")).expect("second name");
        hold_program(&path, Account::Owner).expect("the host's programs have several names");
        let refusal = hold_executable(&path, Account::Owner).expect_err("second name");
        assert!(refusal.detail.contains("more than one name"), "{refusal}");

        open_to_stranger(&path);
        hold_program(&path, Account::Owner).expect_err("replaceable program");
        hold_program(&system_program("cmd.exe"), Account::Owner).expect("host program");
    }

    /// ´test:unit:windows-owner-program-word-keeps-the-checked-spelling´
    #[test]
    fn windows_owner_program_word_keeps_the_checked_spelling() {
        use std::os::windows::ffi::OsStringExt as _;

        let program = system_program("cmd.exe");
        let word = |path: &Path| crate::pinned::owner_executable_word(path, Account::Owner);
        assert_eq!(
            Some(word(&program).expect("child argument").as_str()),
            program.to_str()
        );
        let unpaired = std::ffi::OsString::from_wide(&[0xd800, 0x2e, 0x65, 0x78, 0x65]);
        for path in [program.with_file_name(unpaired), r"C:\entry.exe".into()] {
            assert_eq!(
                word(&path).expect_err("refused program").kind,
                "owner-program"
            );
        }
    }

    /// ´test:unit:windows-image-header-names-the-processor-of-programs-only´
    #[test]
    fn windows_image_header_names_the_processor_of_programs_only() {
        let machine = |bytes: &[u8]| image_machine(&mut Cursor::new(bytes)).expect("readable");
        let program = image(0x8664, 0x0022);
        assert_eq!(machine(&program), Some(0x8664));
        assert_eq!(machine(&image(0xAA64, 0x0022)), Some(0xAA64));
        assert_eq!(machine(&image(0x8664, 0x2022)), None, "library");
        assert_eq!(machine(&image(0x8664, 0x0020)), None, "object");
        assert_eq!(machine(&program[..87]), None, "truncated header");
        assert_eq!(machine(b""), None);
        assert_eq!(machine(&[b'M'; 88]), None);
        let mut far = program;
        far[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(machine(&far), None, "header beyond the file");
    }
}
