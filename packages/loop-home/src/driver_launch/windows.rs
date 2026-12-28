//! Windows sibling of the settings reader and of the launch checks.
//!
//! Exact access rules replace owner and mode, and held directories replace path
//! descriptors.

use std::io::Read as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;

use superloop_cli_common::platform::access::{AccessError, AccessPolicy, verify_exact};
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::dir::{Access, DirError};
use superloop_cli_common::platform::identity::{Principal, Role, owner_and_host};

use self::run_paths::PinnedRunPath;
use super::{
    DriverBackend, HostSettingsChoice, missing_host_settings, one_line_path,
    validate_driver_launch_for_owner_inner,
};
use crate::registry::{Boundary, hold_trusted_directory, lacks_private_rule, private_remedy};
use crate::runner::identity_reason;
use crate::workers_settings::{owner_executable, settings_owner};
use crate::{LoopError, LoopRecord, require_entry_service};

/// Most bytes of one settings file.
const MAX_SETTINGS: u64 = 65_536;

/// Read a loop's workers settings from an owner-private file.
///
/// # Errors
/// Refuses an absent, oversized or linked file, and a file or directory that does not
/// carry exactly the owner-only rule.
pub fn read_driver_setting(path: &Path, owner: Principal) -> Result<String, LoopError> {
    read_setting(path, owner, "workers settings", None)
}

/// Read the default host settings from an owner-private file.
///
/// # Errors
/// The refusals of [`read_driver_setting`].
pub fn read_host_setting(path: &Path, owner: Principal) -> Result<String, LoopError> {
    let choice = Some(HostSettingsChoice::Default);
    read_setting(path, owner, "owner host settings", choice)
}

/// Read host settings that the session selected by path from an owner-private file.
///
/// # Errors
/// The refusals of [`read_driver_setting`].
pub fn read_explicit_host_setting(path: &Path, owner: Principal) -> Result<String, LoopError> {
    let choice = Some(HostSettingsChoice::Explicit);
    read_setting(path, owner, "owner host settings", choice)
}

/// Read one settings file below a held directory.
///
/// Both carry exactly the owner-only rule, which stands for the modes 0700 and 0600.
/// The drive root and every directory above them is reached without a link and
/// replaceable by the owner, administrators and `SYSTEM` only.
///
/// A directory or file made by hand carries another rule, so the refusal names the
/// commands that set this one, as `chmod` does on Unix. Set on a directory, they also
/// withdraw the entries that its content inherited, and the owner is then denied that
/// content until the commands have run on it too. The refusal names them there as well.
fn read_setting(
    path: &Path,
    owner: Principal,
    kind: &str,
    host_choice: Option<HostSettingsChoice>,
) -> Result<String, LoopError> {
    let parent = path
        .parent()
        .ok_or_else(|| LoopError::refusal(format!("{kind} has no parent")))?;
    let name = path
        .file_name()
        .ok_or_else(|| LoopError::refusal(format!("{kind} has no name")))?;
    if !parent.is_absolute() {
        return Err(LoopError::refusal(format!(
            "{kind} directory is not absolute: {}",
            one_line_path(parent)
        )));
    }
    let not_private = |requirement: &str, place: &Path, error: &AccessError| {
        LoopError::refusal(format!(
            "{kind} {requirement}: {}: {}{}",
            one_line_path(place),
            detail(error),
            private_remedy(error)
        ))
    };
    let unheld = |directory: &Path, error: &AccessError| match (error, host_choice) {
        (AccessError::Dir(DirError::NotFound), Some(choice)) => missing_host_settings(path, choice),
        _ if directory == parent && lacks_private_rule(error) => {
            not_private("directory must be owner-private", parent, error)
        }
        _ => LoopError::refusal(format!(
            "could not hold {kind} directory {}: {}",
            one_line_path(directory),
            detail(error)
        )),
    };
    let trusted = owner_and_host().map_err(|error| unheld(parent, &error.into()))?;
    let held = hold_trusted_directory(parent, &trusted)
        .map_err(|(directory, error)| unheld(&directory, &error))?;
    let private = AccessPolicy::owner_only(owner);
    verify_exact(held.as_handle(), &private)
        .map_err(|error| not_private("directory must be owner-private", parent, &error))?;
    let unreadable = |error: &dyn std::error::Error| {
        LoopError::refusal(format!(
            "could not read {kind} {}: {}",
            one_line_path(path),
            detail(error)
        ))
    };
    let file = held
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| match (&error, host_choice) {
            (DirError::NotFound, Some(choice)) => missing_host_settings(path, choice),
            (DirError::NotFound, None)
                if std::fs::symlink_metadata(parent.join("box.toml")).is_ok() =>
            {
                LoopError::refusal(format!(
                    "{kind} {} is missing; rename box.toml to workers.toml",
                    one_line_path(path)
                ))
            }
            _ => {
                let error = AccessError::from(error);
                if lacks_private_rule(&error) {
                    not_private("must be an owner-private file", path, &error)
                } else {
                    unreadable(&error)
                }
            }
        })?;
    verify_exact(file.as_handle(), &private)
        .map_err(|error| not_private("must be an owner-private file", path, &error))?;
    let mut source = String::new();
    file.take(MAX_SETTINGS + 1)
        .read_to_string(&mut source)
        .map_err(|error| unreadable(&error))?;
    if source.len() as u64 > MAX_SETTINGS {
        return Err(LoopError::refusal(format!(
            "{kind} exceeds {MAX_SETTINGS} bytes: {}",
            one_line_path(path)
        )));
    }
    Ok(source)
}

/// Require a driver program that only trusted identities can replace.
pub(super) fn check_driver_program(driver_bin: &Path) -> Result<(), LoopError> {
    owner_executable(driver_bin, settings_owner()?)
}

/// The exact access rule of a loop's declared runs root.
///
/// It stands for mode 0711. With the boundary `owner` the entered loop is the owner, so
/// the owner-only rule remains. With `entry-service` the loop's group marker would traverse.
/// With `lock` the runs would lie in the closed area, out of reach of the owner's launch.
///
/// # Errors
/// Refuses `entry-service` with `identity-strength-insufficient`, because the entry
/// service is not offered; there is no fallback to the rule of the boundary `owner`.
pub fn runs_root_rule(record: &LoopRecord) -> Result<AccessPolicy, LoopError> {
    rule_with(record, require_entry_service)
}

/// The rule of [`runs_root_rule`] with the answer of `service`, which is asked only for
/// `entry-service`: a marker can have a name although nothing issues it.
fn rule_with(
    record: &LoopRecord,
    service: impl FnOnce(&str) -> Result<(), LoopError>,
) -> Result<AccessPolicy, LoopError> {
    let owner = settings_owner()?;
    match record.boundary {
        Boundary::Owner => Ok(AccessPolicy::owner_only(owner)),
        Boundary::Lock => Err(LoopError::host_unsupported(
            "driver-launch",
            "run-directories-outside-the-lock",
        )),
        Boundary::EntryService => {
            let command = format!("loop {} declares entry-service; driver-launch", record.name);
            service(&command)?;
            Principal::for_role(&record.name, Role::Loop)
                .map(|entered| AccessPolicy::traverse(owner, entered))
                .map_err(|error| LoopError::refusal(identity_reason(&command, &error)))
        }
    }
}

/// Check the settings, the driver program and the run directory before a launch.
///
/// The returned value holds the runs root and the run directory, so neither can be
/// renamed or removed until it is dropped. Holding does not stop someone who may create
/// files from turning an empty directory into a link; the runs root's exact rule and the
/// check of the run directory leave that to the owner, administrators and `SYSTEM`.
///
/// # Errors
/// Returns a status-two refusal that names the first invalid input.
pub fn validate_driver_launch(
    caller_home: &Path,
    record: &LoopRecord,
    runs_root: Option<&Path>,
    run: &str,
    driver_bin: &Path,
    run_dir: &Path,
    backend: DriverBackend,
) -> Result<PinnedRunPath, LoopError> {
    validate_driver_launch_for_owner_inner(
        caller_home,
        record,
        runs_root,
        run,
        driver_bin,
        run_dir,
        &runs_root_rule(record)?,
        backend,
        true,
    )
}

pub mod run_paths {
    //! Checks for durable run paths on held directories.

    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};

    use superloop_cli_common::platform::access::{
        AccessError, AccessPolicy, verify_exact, verify_only_trusted_can_replace,
    };
    use superloop_cli_common::platform::dir::{Access, Dir, DirError};

    use crate::registry::hold_trusted_directory;

    use superloop_cli_common::platform::detail;
    use superloop_cli_common::platform::identity::owner_and_host;

    /// A failed component and the reason it cannot be trusted.
    #[derive(Debug)]
    pub struct RunPathFailure {
        pub path: PathBuf,
        pub reason: String,
    }

    fn refused(path: &Path, error: &AccessError) -> RunPathFailure {
        let reason = match error {
            AccessError::Dir(DirError::LinkRefused(_)) => "is reached through a link".to_owned(),
            AccessError::Dir(DirError::KindMismatch) => "has a nondirectory component".to_owned(),
            AccessError::UntrustedReplacer { .. } => {
                format!("has a replaceable component: {}", detail(error))
            }
            AccessError::Mismatch { .. } => {
                format!("does not carry its exact rule: {}", detail(error))
            }
            _ => format!("cannot inspect: {}", detail(error)),
        };
        RunPathFailure {
            path: path.to_owned(),
            reason,
        }
    }

    /// A held durable runs root that carried its exact rule when it was checked.
    #[derive(Debug)]
    pub struct PinnedRunsRoot {
        directory: Dir,
        path: PathBuf,
    }

    /// Hold a declared root after a link-free descent, without comparing its rule.
    ///
    /// The drive root and every directory below it must be replaceable by the owner,
    /// administrators and `SYSTEM` only; the installer may own the root.
    ///
    /// # Errors
    /// Returns the first component that cannot be held or trusted, with the reason.
    pub fn hold_runs_root(path: &Path) -> Result<Dir, RunPathFailure> {
        if !path.is_absolute() {
            return Err(RunPathFailure {
                path: path.to_owned(),
                reason: "is not absolute".to_owned(),
            });
        }
        let trusted = owner_and_host().map_err(|error| refused(path, &error.into()))?;
        hold_trusted_directory(path, &trusted)
            .map_err(|(component, error)| refused(&component, &error))
    }

    /// Hold a declared root as [`hold_runs_root`] does and compare its rule.
    ///
    /// # Errors
    /// Those of [`hold_runs_root`], and a root that does not carry exactly `rule`.
    pub fn pin_runs_root(
        path: &Path,
        rule: &AccessPolicy,
    ) -> Result<PinnedRunsRoot, RunPathFailure> {
        let directory = hold_runs_root(path)?;
        verify_exact(directory.as_handle(), rule).map_err(|error| refused(path, &error))?;
        Ok(PinnedRunsRoot {
            directory,
            path: path.to_owned(),
        })
    }

    /// The held root and its held run directory, kept through launch dispatch.
    #[derive(Debug)]
    pub struct PinnedRunPath {
        pub root: PinnedRunsRoot,
        pub run: Dir,
    }

    /// Hold one run directory directly below a held root.
    ///
    /// # Errors
    /// Refuses a link, a file, an absent directory and one that anyone but the owner,
    /// administrators and `SYSTEM` can replace or turn into a link.
    pub fn pin_run_directory(
        root: PinnedRunsRoot,
        run: &str,
    ) -> Result<PinnedRunPath, RunPathFailure> {
        let path = root.path.join(run);
        let trusted = owner_and_host().map_err(|error| refused(&path, &error.into()))?;
        let held = root
            .directory
            .open_dir(Path::new(run), Access::Traverse)
            .map_err(|error| refused(&path, &error.into()))?;
        verify_only_trusted_can_replace(held.as_handle(), &trusted)
            .map_err(|error| refused(&path, &error))?;
        Ok(PinnedRunPath { root, run: held })
    }
}

#[cfg(test)]
pub mod tests {
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use superloop_cli_common::platform::access::{
        AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant,
    };
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};

    use super::run_paths::PinnedRunPath;
    use super::{MAX_SETTINGS, read_driver_setting, rule_with, validate_driver_launch};
    use crate::allocations::tests::junction;
    use crate::driver_launch::{DriverBackend, one_line_path, settings_path, valid_run_name};
    use crate::registry::{Boundary, SET_PRIVATE};
    use crate::workers_settings::read_host_execution_settings;
    use crate::{LoopError, LoopRecord};

    /// A fictitious profile folder that is removed with its content.
    pub struct Profile(pub PathBuf);

    impl Profile {
        pub fn new(label: &str) -> Self {
            let parent = std::env::temp_dir();
            let name = format!("loop-home-{label}-{}", std::process::id());
            let held = Dir::open_root(&parent).expect("temporary directory");
            create_dir_with(&held, OsStr::new(&name), &private()).expect("fresh profile");
            Self(parent.join(name))
        }

        /// Make one directory with the rule. Its parent exists.
        pub fn directory(&self, relative: &str, rule: &AccessPolicy) -> PathBuf {
            let path = self.0.join(relative);
            let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
            create_dir_with(&parent, path.file_name().expect("name"), rule).expect("directory");
            path
        }

        /// Make one file with the rule. Its parent exists.
        pub fn file(&self, relative: &str, rule: &AccessPolicy, content: &str) -> PathBuf {
            let path = self.0.join(relative);
            let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
            create_new_with(&parent, path.file_name().expect("name"), rule)
                .expect("file")
                .write_all(content.as_bytes())
                .expect("content");
            path
        }
    }

    impl Drop for Profile {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    pub fn private() -> AccessPolicy {
        AccessPolicy::owner_only(Principal::current().expect("own identity"))
    }

    fn worker() -> Principal {
        Principal::for_role("alpha", Role::Workers).expect("worker identity")
    }

    /// The owner's rule plus a reader, which no private object may carry.
    fn with_reader() -> AccessPolicy {
        AccessPolicy::owner_and_readers(Principal::current().expect("own identity"), worker())
    }

    /// A rule by which another identity can add entries.
    pub fn with_depositor() -> AccessPolicy {
        AccessPolicy::drop_box(Principal::current().expect("own identity"), worker())
    }

    /// Let another identity write one file whose directory stays private.
    pub fn open_to_a_worker(file: &Path) {
        let held = Dir::open_root(file.parent().expect("parent")).expect("held parent");
        let file = held
            .open_file(Path::new(file.file_name().expect("name")), Access::Manage)
            .expect("managed file");
        let entry = AccessEntry {
            principal: worker(),
            rights: Rights::Modify,
            reach: Reach::Object,
        };
        drop(grant(file.as_handle(), entry).expect("foreign writer"));
    }

    pub fn alpha(boundary: Boundary) -> LoopRecord {
        LoopRecord {
            name: "alpha".to_owned(),
            boundary,
            home: PathBuf::from(r"D:\fixture\.var\loops\alpha"),
            launch: PathBuf::from(r"D:\fixture\work"),
            session: None,
            door_floor: None,
        }
    }

    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(result: Result<T, LoopError>, part: &str) {
        let refusal = result.expect_err(part);
        assert_eq!(refusal.status(), 2);
        assert!(refusal.message().contains(part), "{part}: {refusal}");
    }

    /// ´claim:loophome:windows-settings-come-from-owner-private-files-on-an-unlinked-trusted-path´
    /// ´test:unit:windows-settings-come-from-owner-private-files-only´
    #[test]
    fn windows_settings_come_from_owner_private_files_only() {
        let profile = Profile::new("settings");
        let owner = || Principal::current().expect("own identity");
        let read = |path: &Path| read_driver_setting(path, owner());
        let source = "retention = 'keep'\n";
        let own = profile.directory("own", &private());
        let path = profile.file("own/workers.toml", &private(), source);
        assert_eq!(read(&path), Ok(source.to_owned()));

        // Another owner than the file's fails the same comparison.
        assert_refused(
            read_driver_setting(&path, Principal::system().expect("system identity")),
            "directory must be owner-private",
        );
        let shared = profile.file("own/shared.toml", &with_reader(), source);
        assert_refused(read(&shared), "must be an owner-private file");
        let writable = profile.file("own/writable.toml", &private(), source);
        open_to_a_worker(&writable);
        assert_refused(read(&writable), "access-policy-mismatch");

        profile.directory("listed", &with_reader());
        let path = profile.file("listed/workers.toml", &private(), source);
        assert_refused(read(&path), "directory must be owner-private");

        // The last directory is private itself; its parent decides.
        profile.directory("open", &with_depositor());
        profile.directory("open/nested", &private());
        let path = profile.file("open/nested/workers.toml", &private(), source);
        assert_refused(read(&path), "untrusted-replacer");

        let link = profile.0.join("link");
        junction(&link, &own);
        let through = link.join("workers.toml");
        assert!(through.is_file());
        assert_refused(read(&through), "is a link");
        std::fs::remove_dir(&link).expect("link removal");

        profile.directory("own/directory.toml", &private());
        assert_refused(read(&own.join("directory.toml")), "could not read");
        assert_refused(
            read(Path::new(r"own\workers.toml")),
            "directory is not absolute",
        );
    }

    /// The commands of the refusal, in its order.
    pub fn set_private(path: &Path) {
        let variable = |name| std::env::var(name).expect(name);
        let grant = format!("{}\\{}:F", variable("USERDOMAIN"), variable("USERNAME"));
        for arguments in [
            &["/reset"][..],
            &["/inheritance:r", "/grant:r", grant.as_str()][..],
        ] {
            let set = Command::new("icacls")
                .arg(path)
                .args(arguments)
                .output()
                .expect("rule command");
            assert!(set.status.success(), "{set:?}");
        }
    }

    /// Entries can come from the parent or, below a private directory, from the token.
    /// The commands on a directory leave content that inherited its entries with none.
    ///
    /// ´claim:loophome:windows-handmade-settings-load-after-the-commands-that-the-refusal-names´
    /// ´test:unit:windows-handmade-settings-take-the-rule-that-the-refusal-names´
    #[test]
    fn windows_handmade_settings_take_the_rule_that_the_refusal_names() {
        let profile = Profile::new("handmade");
        let read =
            |path: &Path| read_driver_setting(path, Principal::current().expect("own identity"));
        let source = "retention = 'keep'\n";
        let config = profile.directory("config", &with_reader().for_subtree());
        let sibling = config.join("beta");
        std::fs::create_dir(&sibling).expect("handmade sibling");
        let settings = config.join("alpha");
        std::fs::create_dir(&settings).expect("handmade directory");
        let path = settings.join("workers.toml");
        std::fs::write(&path, source).expect("handmade file");
        assert_refused(read(&path), SET_PRIVATE);
        set_private(&settings);
        let denied = std::fs::read(&path).expect_err("withdrawn entries");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        assert_refused(read(&path), "must be an owner-private file");
        assert_refused(read(&path), SET_PRIVATE);
        set_private(&path);
        assert_eq!(read(&path), Ok(source.to_owned()));

        let later = settings.join("later.toml");
        std::fs::write(&later, source).expect("later file");
        assert_refused(read(&later), SET_PRIVATE);
        set_private(&later);
        assert_eq!(read(&later), Ok(source.to_owned()));

        // On the parent they shut the untouched directory and spare the protected one.
        let shut = sibling.join("workers.toml");
        std::fs::write(&shut, source).expect("sibling file");
        set_private(&config);
        assert_eq!(read(&path), Ok(source.to_owned()));
        let denied = std::fs::read_dir(&sibling).expect_err("withdrawn entries");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        assert_refused(read(&shut), "directory must be owner-private");
        assert_refused(read(&shut), SET_PRIVATE);
        set_private(&sibling);
        assert_refused(read(&shut), "must be an owner-private file");
        set_private(&shut);
        assert_eq!(read(&shut), Ok(source.to_owned()));
    }

    /// ´claim:loophome:windows-settings-refusals-name-an-absent-file-and-an-exceeded-limit´
    /// ´test:unit:windows-settings-name-an-absent-or-oversized-file´
    #[test]
    fn windows_settings_name_an_absent_or_oversized_file() {
        let profile = Profile::new("bounds");
        let read =
            |path: &Path| read_driver_setting(path, Principal::current().expect("own identity"));
        let path = profile.0.join("workers.toml");
        assert_refused(read(&path), "no object has this name");
        profile.file("box.toml", &private(), "");
        assert_refused(read(&path), "rename box.toml to workers.toml");

        let limit = usize::try_from(MAX_SETTINGS).expect("small limit");
        let full = "\n".repeat(limit);
        profile.file("workers.toml", &private(), &full);
        assert_eq!(read(&path), Ok(full.clone()));
        let over = profile.file("over.toml", &private(), &format!("{full}\n"));
        assert_refused(read(&over), "exceeds 65536 bytes");
    }

    /// Everything that one launch reads, in a fresh profile.
    struct Launch {
        profile: Profile,
        runs: PathBuf,
        driver: PathBuf,
    }

    impl Launch {
        fn new(label: &str, runs_rule: &AccessPolicy) -> Self {
            let profile = Profile::new(label);
            for relative in [".config", ".config/loops", ".config/loops/alpha", "tools"] {
                profile.directory(relative, &private());
            }
            let runs = profile.directory("runs", runs_rule);
            profile.directory("runs/R", &private());
            profile.file(
                ".config/loops/allocations.toml",
                &private(),
                "[alpha]\nworkers = ['build-1']\n",
            );
            let driver = profile.file("tools/driver.exe", &private(), "");
            let launch = Self {
                profile,
                runs,
                driver,
            };
            let source = launch.settings(&launch.driver);
            launch
                .profile
                .file(".config/loops/alpha/workers.toml", &private(), &source);
            launch
        }

        fn settings(&self, driver: &Path) -> String {
            format!(
                "driver_argv = ['{}', '--backend', 'codex']\nbackend_argv = {{ codex = ['D:\\fixture\\codex.exe'] }}\nruns_root = '{}'\n",
                driver.display(),
                self.runs.display()
            )
        }

        /// Replace the settings' content; the file keeps its rule.
        fn write_settings(&self, source: &str) {
            std::fs::write(settings_path(&self.profile.0, "alpha"), source).expect("settings");
        }

        fn check(&self, run: &str, driver: &Path) -> Result<PinnedRunPath, LoopError> {
            self.check_as(Boundary::Owner, run, driver, &self.runs.join(run))
        }

        fn check_as(
            &self,
            boundary: Boundary,
            run: &str,
            driver: &Path,
            run_dir: &Path,
        ) -> Result<PinnedRunPath, LoopError> {
            validate_driver_launch(
                &self.profile.0,
                &alpha(boundary),
                Some(&self.runs),
                run,
                driver,
                run_dir,
                DriverBackend::Codex,
            )
        }
    }

    /// ´claim:loophome:windows-launch-refuses-each-unsafe-run-directory-and-driver´
    /// ´test:unit:windows-launch-checks-refuse-each-unsafe-input´
    #[test]
    fn windows_launch_checks_refuse_each_unsafe_input() {
        let launch = Launch::new("launch", &private());
        let driver = launch.driver.clone();
        drop(launch.check("R", &driver).expect("valid launch"));

        assert_refused(launch.check("nul", &driver), "bad run name: nul");
        assert_refused(launch.check("absent", &driver), "no object has this name");
        assert_refused(
            launch.check("R", Path::new("driver.exe")),
            "driver path is not absolute",
        );
        assert_refused(
            launch.check("R", &driver.with_file_name("other.exe")),
            "driver path differs from workers settings",
        );
        let outside = launch.profile.directory("R", &private());
        assert_refused(
            launch.check_as(Boundary::Owner, "R", &driver, &outside),
            "run directory is outside the loop runs root",
        );
        let file = launch.profile.file("runs/file", &private(), "");
        assert_refused(launch.check("file", &driver), "is not a directory");
        std::fs::remove_file(file).expect("file removal");
        let link = launch.runs.join("link");
        junction(&link, &outside);
        assert_refused(launch.check("link", &driver), "reached through a link");
        std::fs::remove_dir(&link).expect("link removal");
        // Whoever may add files can turn the empty directory into a link while it is held.
        launch.profile.directory("runs/open", &with_depositor());
        assert_refused(
            launch.check("open", &driver),
            "run directory has a replaceable component: untrusted-replacer",
        );

        let script = launch.profile.file("tools/driver.cmd", &private(), "");
        launch.write_settings(&launch.settings(&script));
        assert_refused(launch.check("R", &script), "is not an .exe program");
        launch.write_settings(&launch.settings(&driver));
        open_to_a_worker(&driver);
        assert_refused(launch.check("R", &driver), "untrusted-replacer");
    }

    /// The runs root of another loop, or one with a wider rule, is no grant.
    ///
    /// ´claim:loophome:windows-launch-requires-an-owner-only-runs-root-equal-to-its-settings´
    /// ´test:unit:windows-launch-requires-the-exact-runs-root´
    #[test]
    fn windows_launch_requires_the_exact_runs_root() {
        let launch = Launch::new("runs-root", &with_reader());
        assert_refused(launch.check("R", &launch.driver), "access-policy-mismatch");
        let other = launch.profile.directory("other", &private());
        launch.write_settings(&launch.settings(&launch.driver).replace(
            &format!("'{}'", launch.runs.display()),
            &format!("'{}'", other.display()),
        ));
        assert_refused(launch.check("R", &launch.driver), "settings-grant: ");
    }

    /// Without the held directories every one of these exchanges would succeed.
    ///
    /// ´claim:loophome:windows-held-run-directory-and-runs-root-cannot-be-exchanged-until-release´
    /// ´test:unit:windows-held-run-directory-cannot-be-exchanged´
    #[test]
    fn windows_held_run_directory_cannot_be_exchanged() {
        let launch = Launch::new("held", &private());
        let (run, aside) = (launch.runs.join("R"), launch.runs.join("aside"));
        let runs_aside = launch.profile.0.join("runs-aside");
        let pinned = launch.check("R", &launch.driver).expect("held run");
        assert!(std::fs::rename(&run, &aside).is_err());
        assert!(std::fs::remove_dir(&run).is_err());
        assert!(std::fs::rename(&launch.runs, &runs_aside).is_err());
        std::fs::write(run.join("result"), "").expect("usable run directory");
        drop(pinned);
        std::fs::rename(&run, &aside).expect("released run directory");
        std::fs::rename(&launch.runs, &runs_aside).expect("released runs root");
    }

    /// A loop that declares the entry service never gets the owner's weaker form. The
    /// answers stand in for the service, so none of this machine is asked.
    ///
    /// ´claim:loophome:windows-launch-refuses-a-service-or-lock-loop-that-an-owner-loop-would-pass´
    /// ´test:unit:windows-launch-refuses-a-loop-without-its-entry-service´
    #[test]
    fn windows_launch_refuses_a_loop_without_its_entry_service() {
        let launch = Launch::new("service", &private());
        drop(launch.check("R", &launch.driver).expect("owner boundary"));
        let run = launch.runs.join("R");
        let service = alpha(Boundary::EntryService);
        let rule = |answer: Result<(), LoopError>| {
            rule_with(&service, |command| {
                assert_eq!(command, "loop alpha declares entry-service; driver-launch");
                answer
            })
        };
        let refusal = rule(Err(LoopError::refusal("no service"))).expect_err("no service");
        assert_eq!((refusal.status(), refusal.message()), (2, "no service"));
        match (Principal::for_role("alpha", Role::Loop), rule(Ok(()))) {
            (Ok(marker), Ok(rule)) => {
                let owner = Principal::current().expect("owner");
                assert_eq!(rule, AccessPolicy::traverse(owner, marker));
            }
            (Err(_), Err(unnamed)) => {
                assert_eq!(unnamed.status(), 2);
                assert_eq!(
                    unnamed.message(),
                    "identity-strength-insufficient: loop alpha declares entry-service; driver-launch requires the loop identity of the entry service"
                );
            }
            outcome => panic!("the identities disagree: {outcome:?}"),
        }
        assert_refused(
            launch.check_as(Boundary::Lock, "R", &launch.driver, &run),
            "host-unsupported: driver-launch requires run-directories-outside-the-lock",
        );
    }

    /// ´claim:loophome:windows-run-names-are-storable-directory-names´
    /// ´test:unit:windows-run-names-are-storable-directory-names´
    #[test]
    fn windows_run_names_are_storable_directory_names() {
        for valid in ["R", "20260929T023200Z-readback", "a_b.c", "console", "com0"] {
            assert!(valid_run_name(valid), "{valid}");
        }
        for invalid in [
            "nul", "CON", "com1.log", "R.", "a:b", r"a\b", "a/b", "", "-bad",
        ] {
            assert!(!valid_run_name(invalid), "{invalid}");
        }
    }

    /// ´claim:loophome:windows-host-settings-prefer-the-session-file-then-the-loop-then-the-host´
    /// ´test:unit:windows-host-settings-choose-one-complete-file´
    #[test]
    fn windows_host_settings_choose_one_complete_file() {
        let launch = Launch::new("host", &private());
        let home = &launch.profile.0;
        let read = |backend: &str, explicit: Option<&Path>| {
            read_host_execution_settings(
                home,
                &alpha(Boundary::Owner),
                Some(&launch.runs),
                backend,
                explicit,
            )
        };
        assert_refused(read("codex", None), "ask operations to supply");
        let absent = home.join("none").join("selected.toml");
        assert_refused(
            read("codex", Some(&absent)),
            &format!(
                "session --host-settings {} is missing",
                one_line_path(&absent)
            ),
        );

        let vector = |name: &str| format!("backend_argv.codex = ['D:\\fixture\\{name}.exe']\n");
        let selected = |explicit: Option<&Path>| {
            read("codex", explicit).expect("host settings").backend_argv["codex"][0].clone()
        };
        let file =
            |relative: &str, name: &str| launch.profile.file(relative, &private(), &vector(name));
        file(".config/loops/host-workers.toml", "wide");
        assert_eq!(selected(None), r"D:\fixture\wide.exe");
        file(".config/loops/alpha/host-workers.toml", "loop");
        assert_eq!(selected(None), r"D:\fixture\loop.exe");
        let explicit = file("selected.toml", "session");
        assert_eq!(selected(Some(&explicit)), r"D:\fixture\session.exe");
        assert_refused(
            read("claude", Some(&explicit)),
            "backend_argv.claude is absent",
        );
        open_to_a_worker(&explicit);
        assert_refused(
            read("codex", Some(&explicit)),
            "must be an owner-private file",
        );
    }
}
