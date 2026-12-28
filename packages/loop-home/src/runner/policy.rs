//! Windows sibling of `sign_in_policy.py` and `program_policy.py`.
//!
//! The check names are those of the Python programs. Owner and mode become the role
//! of the owner and a sentence about who can replace the object. A set-id bit has no
//! counterpart on this host. `program-executable` stands for a file that is no
//! executable image, because the host starts scripts through an interpreter only.
//!
//! The drive root is judged like every directory below it, except that the host's
//! installer, which owns the root of the system drive, may own it. The descent is made
//! here and not by `hold_trusted` of the platform layer, whose refusal does not tell an
//! owner from a writer.

use std::error::Error;
use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    verify_only_trusted_can_read, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Role, Strength, TokenIdentity, require_strength,
};
use superloop_cli_common::platform::{detail, validate_component};

use super::agent_output::is_blank;
use super::identity_reason;
use crate::LoopError;
use crate::mail::journal::digest;
use crate::planner::trusted;
use crate::registry::{Boundary, validate_name};

const RUBRIC_LIMIT: usize = 65_536;
const PATH_LIMIT: usize = 4096;
/// Roles of the trusted principals, in the order of [`EnteredLoop::trusted`].
const ROLES: [&str; 4] = ["owner", "system", "administrators", "installer"];

/// The Win32 code at the end of an error's chain of causes.
pub fn error_code(error: &(dyn Error + 'static)) -> Option<u32> {
    std::iter::successors(Some(error), |error| (*error).source())
        .filter_map(|error| error.downcast_ref::<io::Error>())
        .find_map(io::Error::raw_os_error)
        .map(i32::cast_unsigned)
}

/// A failed check with its evidence, which names roles and never an identifier.
#[derive(Debug)]
pub struct Failure {
    check: &'static str,
    path: String,
    owner_role: Option<&'static str>,
    rule: Option<String>,
    errno: Option<u32>,
    reason: Option<String>,
    /// No object has the checked name.
    pub absent: bool,
}

impl Failure {
    fn new(check: &'static str, path: &str) -> Self {
        Self {
            check,
            path: path.chars().take(PATH_LIMIT).collect(),
            owner_role: None,
            rule: None,
            errno: None,
            reason: None,
            absent: false,
        }
    }

    fn caused(check: &'static str, path: &str, error: &(dyn Error + 'static)) -> Self {
        Self {
            errno: error_code(error),
            reason: Some(detail(error)),
            ..Self::new(check, path)
        }
    }

    pub fn evidence(&self) -> Value {
        json!({
            "check": self.check,
            "path": self.path,
            "owner_role": self.owner_role,
            "rule": self.rule,
            "errno": self.errno,
            "reason": self.reason,
        })
    }
}

/// Check names for one kind of object on a path.
struct Checks {
    open: &'static str,
    link: &'static str,
    kind: &'static str,
    owner: &'static str,
    writable: &'static str,
}

const RUBRIC_FOLDER: Checks = Checks {
    open: "ancestor-open",
    link: "ancestor-open",
    kind: "ancestor-open",
    owner: "ancestor-owner",
    writable: "ancestor-writable",
};
const RUBRIC_FILE: Checks = Checks {
    open: "file-open",
    link: "file-open",
    kind: "file-type",
    owner: "file-owner",
    writable: "file-writable",
};
const PROGRAM_FOLDER: Checks = Checks {
    open: "program-open",
    link: "program-link",
    kind: "program-directory",
    owner: "program-owner",
    writable: "program-writable",
};
const PROGRAM_FILE: Checks = Checks {
    kind: "program-type",
    ..PROGRAM_FOLDER
};
const SIGN_IN: Checks = Checks {
    open: "sign-in-open",
    link: "sign-in-link",
    kind: "sign-in-type",
    owner: "sign-in-owner",
    writable: "sign-in-writable",
};

/// Admit one opened object that nobody outside `trusted` owns or can replace.
fn admit<T: AsHandle>(
    opened: Result<T, DirError>,
    path: &str,
    trusted: &[Principal],
    checks: &Checks,
) -> Result<T, Failure> {
    let object = opened.map_err(|error| {
        let check = match error {
            DirError::LinkRefused(_) => checks.link,
            DirError::KindMismatch => checks.kind,
            _ => checks.open,
        };
        Failure {
            absent: matches!(error, DirError::NotFound),
            ..Failure::caused(check, path, &error)
        }
    })?;
    let owner = Principal::owner_of(object.as_handle())
        .map_err(|error| Failure::caused(checks.open, path, &error))?;
    let role = trusted
        .iter()
        .zip(ROLES)
        .find_map(|(principal, role)| (*principal == owner).then_some(role));
    let Some(role) = role else {
        return Err(Failure {
            owner_role: Some("other"),
            ..Failure::new(checks.owner, path)
        });
    };
    verify_only_trusted_can_replace(object.as_handle(), trusted).map_err(|error| Failure {
        owner_role: Some(role),
        rule: Some(error.to_string()),
        ..Failure::new(checks.writable, path)
    })?;
    Ok(object)
}

/// The names below the drive root of a path that the host takes unchanged.
fn plain_names(path: &str) -> Option<Vec<&str>> {
    let [letter, b':', b'\\' | b'/', ..] = path.as_bytes() else {
        return None;
    };
    let names = path[3..].split(['\\', '/']).collect::<Vec<_>>();
    (letter.is_ascii_alphabetic()
        && path.chars().count() <= PATH_LIMIT
        && names
            .iter()
            .all(|name| validate_component(name.as_ref()).is_ok()))
    .then_some(names)
}

/// Hold the folder of a file after judging it and every directory above it, each through
/// its own handle, and return it with the file's name. `at_root` holds for the drive root.
fn admit_folder<'a>(
    path: &'a str,
    at_root: &[Principal],
    trusted: &[Principal],
    form: &'static str,
    folder: &Checks,
) -> Result<(Dir, &'a Path), Failure> {
    let mut names = plain_names(path).ok_or_else(|| Failure::new(form, path))?;
    let leaf = names.pop().unwrap_or_default();
    // A folder of its own is demanded, because the system drive's root is shared.
    if names.is_empty() {
        return Err(Failure::caused(folder.open, path, &DirError::PathForm));
    }
    let root = path[..3].replace('/', "\\");
    let mut held = admit(
        Dir::open_drive_root(Path::new(&root)),
        &root,
        at_root,
        folder,
    )?;
    let mut place = PathBuf::from(&path[..3]);
    for name in names {
        place.push(name);
        held = admit(
            held.open_dir(name.as_ref(), Access::Traverse),
            &place.to_string_lossy(),
            trusted,
            folder,
        )?;
    }
    Ok((held, leaf.as_ref()))
}

/// A rubric and the SHA-256 commitment of its bytes.
pub type Rubric = (String, String);

/// Take the rubric that the caller has pinned and put into the request.
pub fn snapshot_rubric(value: Option<&Value>) -> Result<Rubric, Failure> {
    value
        .and_then(Value::as_str)
        .filter(|text| !is_blank(text) && text.len() <= RUBRIC_LIMIT)
        .map(|text| (text.to_owned(), digest(text.as_bytes())))
        .ok_or_else(|| Failure::new("snapshot-input", "snapshot-input"))
}

/// A checked vendor program. While the value lives, the file can be neither written
/// nor deleted nor renamed, and so its directories keep their names.
#[derive(Debug)]
pub struct HeldProgram {
    pub path: PathBuf,
    _image: File,
}

/// The calling process as an entered loop, established by its own token.
pub struct EnteredLoop {
    trusted: Vec<Principal>,
}

impl EnteredLoop {
    /// Show that this process has the stated separation. The runner compares the
    /// statement with the loop's registry row.
    ///
    /// `owner` takes the owner's ordinary token, which separates no loops from each
    /// other. `entry-service` takes only a token with the marker of this very loop
    /// and never falls back to the other form. `lock` refuses, because the token does not
    /// show it and the platform layer cannot ask for membership in an entry's job.
    ///
    /// # Errors
    /// Refuses with status 2: `identity-strength-insufficient` for another form of
    /// token, `entry-identity` for the marker of another loop, a bad loop name, and a
    /// system folder that cannot be identified.
    pub fn verify(command: &str, loop_name: &str, boundary: Boundary) -> Result<Self, LoopError> {
        validate_name(loop_name)?;
        let refused = |error: IdentityError| LoopError::refusal(identity_reason(command, &error));
        match boundary {
            Boundary::Owner => {
                require_strength(command, &[Strength::Owner]).map_err(refused)?;
            }
            Boundary::Lock => {
                return Err(LoopError::host_unsupported(
                    command,
                    "entry-lock-membership",
                ));
            }
            Boundary::EntryService => {
                require_strength(command, &[Strength::Entry]).map_err(refused)?;
                let marker = Principal::for_role(loop_name, Role::Loop).map_err(refused)?;
                let token = TokenIdentity::current().map_err(refused)?;
                if !token.groups.contains(&marker) {
                    return Err(LoopError::refusal(format!(
                        "entry-identity: the process lacks the marker of loop {loop_name}"
                    )));
                }
            }
        }
        Ok(Self {
            trusted: trusted()?,
        })
    }

    /// The owner, `SYSTEM` and administrators, without the host's installer.
    fn keepers(&self) -> &[Principal] {
        &self.trusted[..3]
    }

    /// Read a bounded rubric that only the owner, `SYSTEM` and administrators can
    /// replace.
    ///
    /// # Errors
    /// The first failed check.
    pub fn read_rubric(&self, path: &str) -> Result<Rubric, Failure> {
        let (folder, name) =
            admit_folder(path, &self.trusted, self.keepers(), "path", &RUBRIC_FOLDER)?;
        let file = admit(
            folder.open_file(name, Access::Read),
            path,
            self.keepers(),
            &RUBRIC_FILE,
        )?;
        let mut bytes = Vec::new();
        file.take(RUBRIC_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Failure::caused("file-read", path, &error))?;
        let blank = bytes
            .iter()
            .all(|byte| byte.is_ascii_whitespace() || *byte == 0x0b);
        if bytes.len() > RUBRIC_LIMIT || blank {
            return Err(Failure::new("file-size", path));
        }
        let digest = digest(&bytes);
        let text =
            String::from_utf8(bytes).map_err(|error| Failure::caused("file-utf8", path, &error))?;
        Ok((text, digest))
    }

    /// Check the loop's own sign-in without reading it.
    ///
    /// The directory and the file belong to the process's user, nobody but the trusted
    /// principals can replace them or read the file, whose rule may be an inherited one.
    ///
    /// # Errors
    /// The first failed check; `absent` when the directory or the file is missing.
    pub fn check_sign_in(&self, folder: &Path, file: &str) -> Result<(), Failure> {
        let own = |owner: Result<Principal, IdentityError>, path: &str| {
            let owner = owner.map_err(|error| Failure::caused(SIGN_IN.open, path, &error))?;
            if owner == self.trusted[0] {
                Ok(())
            } else {
                Err(Failure::new(SIGN_IN.owner, path))
            }
        };
        let place = folder.to_string_lossy();
        let held = admit(
            Dir::open_root_with(folder, Access::Traverse),
            &place,
            self.keepers(),
            &SIGN_IN,
        )?;
        own(Principal::owner_of(held.as_handle()), &place)?;
        let path = folder.join(file);
        let place = path.to_string_lossy();
        let file = admit(
            held.open_file(file.as_ref(), Access::Traverse),
            &place,
            self.keepers(),
            &SIGN_IN,
        )?;
        own(Principal::owner_of(file.as_handle()), &place)?;
        verify_only_trusted_can_read(file.as_handle(), self.keepers()).map_err(|error| Failure {
            owner_role: Some(ROLES[0]),
            rule: Some(error.to_string()),
            ..Failure::new("sign-in-readable", &place)
        })
    }

    /// Admit and hold the vendor program.
    ///
    /// Besides the owner, `SYSTEM` and administrators, the host's installer identity
    /// may own it. No link leads to it.
    ///
    /// # Errors
    /// The first failed check, also when another process has the file open for writing.
    pub fn admit_program(&self, path: &str) -> Result<HeldProgram, Failure> {
        let (folder, name) = admit_folder(
            path,
            &self.trusted,
            &self.trusted,
            "program-path",
            &PROGRAM_FOLDER,
        )?;
        let mut image = admit(folder.hold_file(name), path, &self.trusted, &PROGRAM_FILE)?;
        let unopened = |error: &(dyn Error + 'static)| Failure::caused("program-open", path, error);
        let script = Path::new(path).extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
        });
        let mut start = [0; 2];
        let read = image.read(&mut start).map_err(|error| unopened(&error))?;
        if script || read != 2 || &start != b"MZ" {
            return Err(Failure::new("program-executable", path));
        }
        image.rewind().map_err(|error| unopened(&error))?;
        Ok(HeldProgram {
            path: PathBuf::from(path),
            _image: image,
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::{EnteredLoop, Failure, snapshot_rubric};
    use crate::allocations::tests::junction;
    use crate::mail::journal::digest;
    use crate::registry::Boundary;
    use serde_json::{Value, json};
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use superloop_cli_common::platform::access::{
        AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_inheriting,
        create_new_with, grant,
    };
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};

    /// A private folder in the temporary folder, removed with its content.
    pub struct Fixture(pub PathBuf);

    impl Fixture {
        pub fn new(label: &str) -> Self {
            let parent = std::env::temp_dir();
            let name = format!("loop-home-{label}-{}", std::process::id());
            let held = Dir::open_root(&parent).expect("temporary folder");
            create_dir_with(&held, OsStr::new(&name), &private()).expect("fixture folder");
            Self(parent.join(name))
        }

        pub fn folder(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            let held = Dir::open_root(path.parent().expect("parent")).expect("parent folder");
            create_dir_with(&held, path.file_name().expect("name"), &private()).expect("folder");
            path
        }

        /// Create a file that carries the owner-only rule.
        pub fn file(&self, name: &str, bytes: &[u8]) -> String {
            let path = self.0.join(name);
            let held = Dir::open_root(path.parent().expect("parent")).expect("folder");
            create_new_with(&held, path.file_name().expect("name"), &private())
                .expect("file")
                .write_all(bytes)
                .expect("content");
            path.into_os_string().into_string().expect("path text")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    fn private() -> AccessPolicy {
        AccessPolicy::owner_only(Principal::current().expect("caller"))
    }

    /// Give another identity a right on a file or folder.
    fn share(path: &Path, rights: Rights) {
        let entry = AccessEntry {
            principal: Principal::for_role("alpha", Role::Workers).expect("worker identity"),
            rights,
            reach: Reach::Object,
        };
        let parent = Dir::open_root(path.parent().expect("parent")).expect("folder");
        let name = Path::new(path.file_name().expect("name"));
        if path.is_dir() {
            let folder = parent.open_dir(name, Access::Manage).expect("folder");
            drop(grant(folder.as_handle(), entry).expect("entry"));
        } else {
            let file = parent.open_file(name, Access::Manage).expect("file");
            drop(grant(file.as_handle(), entry).expect("entry"));
        }
    }

    pub fn system_program(name: &str) -> String {
        let folder = PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"));
        let path = folder.join("System32").join(name);
        path.into_os_string().into_string().expect("path text")
    }

    fn entered() -> EnteredLoop {
        EnteredLoop::verify("fixture", "alpha", Boundary::Owner).expect("owner token")
    }

    fn assert_check<T: std::fmt::Debug>(result: Result<T, Failure>, check: &str) -> Value {
        let evidence = result.expect_err(check).evidence();
        assert_eq!(evidence["check"], check, "{evidence}");
        evidence
    }

    /// ´claim:loophome:windows-rubric-read-names-the-failed-check-of-each-unfit-file´
    /// ´test:unit:windows-rubric-read-names-each-failed-check´
    #[test]
    fn windows_rubric_read_names_each_failed_check() {
        let fixture = Fixture::new("rubric");
        let entered = entered();
        let good = fixture.file("good", b"rule \xc3\xa4\n");
        let (text, sum) = entered.read_rubric(&good).expect("private rubric");
        assert_eq!(
            (text.as_str(), sum),
            ("rule \u{e4}\n", digest(b"rule \xc3\xa4\n"))
        );

        let limit = fixture.file("limit", &vec![b'a'; 65_536]);
        assert!(entered.read_rubric(&limit).is_ok());
        for (name, bytes, check) in [
            ("long", vec![b'a'; 65_537], "file-size"),
            ("empty", Vec::new(), "file-size"),
            ("blank", b" \t\r\n\x0b\x0c".to_vec(), "file-size"),
            ("bytes", b"a\xff".to_vec(), "file-utf8"),
        ] {
            assert_check(entered.read_rubric(&fixture.file(name, &bytes)), check);
        }
        for path in [
            "good".to_owned(),
            r"\\server\share\good".to_owned(),
            format!(r"\\?\{good}"),
            good.replacen("good", r"x\..\good", 1),
            good.replacen("good", r".\good", 1),
            format!("{good}:stream"),
            format!("{good}."),
            format!(r"D:\{}", "a".repeat(4096)),
        ] {
            assert_check(entered.read_rubric(&path), "path");
        }
        let missing = fixture.0.join("missing");
        let missing = missing.to_str().expect("path text");
        assert_check(entered.read_rubric(missing), "file-open");
        assert_check(
            entered.read_rubric(&format!(r"{missing}\file")),
            "ancestor-open",
        );
        let folder = fixture.0.to_str().expect("path text");
        assert_check(entered.read_rubric(folder), "file-type");
    }

    /// Every refused object holds the text of a rubric that is accepted elsewhere.
    ///
    /// ´claim:loophome:windows-rubric-read-refuses-links-foreign-writers-and-foreign-owners´
    /// ´test:unit:windows-rubric-read-refuses-links-and-foreign-writers´
    #[test]
    fn windows_rubric_read_refuses_links_and_foreign_writers() {
        let fixture = Fixture::new("rubric-rule");
        let entered = entered();
        let folder = fixture.folder("folder");
        let path = fixture.file("folder/rubric", b"rule");
        let link = fixture.0.join("link");
        junction(&link, &folder);
        let through = link.join("rubric");
        assert!(through.is_file());
        assert_check(
            entered.read_rubric(through.to_str().expect("path text")),
            "ancestor-open",
        );
        std::fs::remove_dir(&link).expect("link removal");

        // A foreign reader is harmless.
        share(Path::new(&path), Rights::Read);
        entered.read_rubric(&path).expect("readable rubric");
        share(Path::new(&path), Rights::Modify);
        let evidence = assert_check(entered.read_rubric(&path), "file-writable");
        assert_eq!(evidence["owner_role"], "owner");
        let rule = evidence["rule"].as_str().expect("rule text");
        assert!(rule.starts_with("untrusted-replacer: "), "{rule}");
        assert!(!rule.contains("S-1-"), "{rule}");

        fixture.file("folder/second", b"rule");
        share(&folder, Rights::Deposit);
        let second = folder.join("second");
        assert_check(
            entered.read_rubric(second.to_str().expect("path text")),
            "ancestor-writable",
        );
        // The installer owns the system's programs and is no keeper of a rubric.
        let foreign = system_program("cmd.exe");
        assert_eq!(
            assert_check(entered.read_rubric(&foreign), "ancestor-owner")["owner_role"],
            "other"
        );
    }

    /// ´claim:loophome:windows-rubric-snapshot-accepts-bounded-text-only´
    /// ´test:unit:windows-rubric-snapshot-is-bounded-text´
    #[test]
    fn windows_rubric_snapshot_is_bounded_text() {
        let limit = "a".repeat(65_536);
        let (text, sum) = snapshot_rubric(Some(&json!(limit))).expect("snapshot");
        assert_eq!(sum, digest(text.as_bytes()));
        for value in [
            None,
            Some(json!(7)),
            Some(json!(" \n")),
            Some(json!(limit + "a")),
        ] {
            assert_check(snapshot_rubric(value.as_ref()), "snapshot-input");
        }
    }

    /// ´claim:loophome:windows-sign-in-must-be-private-and-its-absence-is-told-apart´
    /// ´test:unit:windows-sign-in-must-be-private-to-the-owner´
    #[test]
    fn windows_sign_in_must_be_private_to_the_owner() {
        let fixture = Fixture::new("sign-in");
        let entered = entered();
        let folder = fixture.0.join(".codex");
        let check = || entered.check_sign_in(&folder, "auth.json");
        assert!(check().expect_err("missing folder").absent);
        fixture.folder(".codex");
        assert!(check().expect_err("missing file").absent);
        let file = fixture.file(".codex/auth.json", b"{}");
        check().expect("private sign-in");

        // The rule of a file that the loop's own program wrote comes from its folder.
        let rule = private().for_subtree();
        let above = Dir::open_root(&fixture.0).expect("fixture folder");
        let passing = create_dir_with(&above, OsStr::new("passing"), &rule).expect("folder");
        create_new_inheriting(&passing, OsStr::new("auth.json")).expect("inherited rule");
        entered
            .check_sign_in(&fixture.0.join("passing"), "auth.json")
            .expect("sign-in with an inherited private rule");
        drop(passing);

        share(Path::new(&file), Rights::Read);
        let failure = check().expect_err("foreign reader");
        assert!(!failure.absent);
        assert_check(Err::<(), _>(failure), "sign-in-readable");
        share(Path::new(&file), Rights::Modify);
        assert_check(check(), "sign-in-writable");

        // The file in the shared folder stays private, so only the folder can fail.
        let shared = fixture.folder("shared");
        fixture.file("shared/auth.json", b"{}");
        let check = || entered.check_sign_in(&shared, "auth.json");
        check().expect("private folder");
        share(&shared, Rights::Deposit);
        let evidence = assert_check(check(), "sign-in-writable");
        assert_eq!(evidence["path"], shared.to_str().expect("path text"));
    }

    /// ´claim:loophome:windows-vendor-program-is-checked-and-held-against-change´
    /// ´test:unit:windows-vendor-program-is-checked-and-held´
    #[test]
    fn windows_vendor_program_is_checked_and_held() {
        let fixture = Fixture::new("vendor-program");
        let entered = entered();
        let system = entered
            .admit_program(&system_program("cmd.exe"))
            .expect("system program");
        assert!(system.path.ends_with("cmd.exe"));

        let program = fixture.file("agent.exe", b"MZ rest");
        let held = entered.admit_program(&program).expect("own program");
        std::fs::write(&program, b"MZ other").expect_err("held against writing");
        std::fs::remove_file(&program).expect_err("held against deletion");
        std::fs::rename(&program, fixture.0.join("moved")).expect_err("held against renaming");
        drop(held);

        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&program)
            .expect("writer");
        assert_check(entered.admit_program(&program), "program-open");
        drop(writer);

        for name in ["agent.cmd", "agent.BAT"] {
            let script = fixture.file(name, b"MZ rest");
            assert_check(entered.admit_program(&script), "program-executable");
        }
        for (name, bytes) in [("text.exe", &b"#!"[..]), ("short.exe", b"M")] {
            let text = fixture.file(name, bytes);
            assert_check(entered.admit_program(&text), "program-executable");
        }
        assert_check(entered.admit_program("agent.exe"), "program-path");
        let folder = fixture.0.to_str().expect("path text");
        assert_check(entered.admit_program(folder), "program-type");
        assert_check(
            entered.admit_program(&format!(r"{program}\agent.exe")),
            "program-directory",
        );
        let link = fixture.0.join("link");
        junction(&link, &fixture.0);
        assert_check(
            entered.admit_program(link.join("agent.exe").to_str().expect("path text")),
            "program-link",
        );
        std::fs::remove_dir(&link).expect("link removal");
        share(Path::new(&program), Rights::Modify);
        assert_check(entered.admit_program(&program), "program-writable");

        let shared = fixture.folder("shared");
        let program = fixture.file("shared/agent.exe", b"MZ rest");
        drop(entered.admit_program(&program).expect("private folder"));
        share(&shared, Rights::Deposit);
        let evidence = assert_check(entered.admit_program(&program), "program-writable");
        assert_eq!(evidence["path"], shared.to_str().expect("path text"));
    }

    /// ´claim:loophome:windows-entry-service-and-lock-loops-never-fall-back-to-the-owner´
    /// ´test:unit:windows-entry-service-identity-never-falls-back´
    #[test]
    fn windows_entry_service_identity_never_falls_back() {
        let refusal = |name, boundary| {
            let refusal = EnteredLoop::verify("fixture", name, boundary)
                .err()
                .expect("refusal");
            assert_eq!(refusal.status(), 2);
            refusal.message().to_owned()
        };
        let message = refusal("alpha", Boundary::EntryService);
        assert!(
            message.starts_with("identity-strength-insufficient: fixture "),
            "{message}"
        );
        assert_eq!(
            refusal("alpha", Boundary::Lock),
            "host-unsupported: fixture requires entry-lock-membership"
        );
        assert_eq!(refusal("Alpha", Boundary::Owner), "bad loop name: Alpha");
    }
}
