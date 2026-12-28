//! Windows sibling of the host driver's directory checks and of its start.
//!
//! Exact access rules replace owner and mode. A process cannot be replaced there, so the
//! driver runs in a kill unit of its own: this process waits for it, passes a stop request
//! on and returns the driver's code. What the driver leaves running ends with it.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use superloop_cli_common::platform::access::{AccessError, AccessPolicy, verify_exact};
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::dir::DirError;
use superloop_cli_common::platform::unit::same_name;

use super::Request;
use crate::driver_launch::DriverBackend;
use crate::registry::{hold_trusted_directory, private_remedy, same_directory};
use crate::runner::{exit_status, names_own_objects, run_session};
use crate::workers_settings::{SettingsOwner, hold_owner_executable, settings_owner};
use crate::{LoopError, LoopRecord};
use superloop_cli_common::platform::identity::owner_and_host;

/// Require a directory and, for a named owner, exactly the owner-only rule.
///
/// Such a directory is reached without a link, and the drive root and every
/// directory above it are replaceable by the owner, administrators and `SYSTEM` only; the
/// installer may own the root.
pub(super) fn available_directory(
    path: &Path,
    kind: &str,
    owner: Option<SettingsOwner>,
) -> Result<(), LoopError> {
    let Some(owner) = owner else {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            LoopError::refusal(format!("{kind} {} is unavailable: {error}", path.display()))
        })?;
        return if metadata.is_dir() {
            Ok(())
        } else {
            Err(LoopError::refusal(format!(
                "{kind} {} must be a directory",
                path.display()
            )))
        };
    };
    let refused = |place: &Path, error: &AccessError| {
        let requirement = match error {
            AccessError::Dir(DirError::NotFound) => "is unavailable",
            _ => "must be an owner-private directory",
        };
        let remedy = if place == path {
            private_remedy(error)
        } else {
            ""
        };
        LoopError::refusal(format!(
            "{kind} {} {requirement}: {}: {}{remedy}",
            path.display(),
            place.display(),
            detail(error)
        ))
    };
    let trusted = owner_and_host().map_err(|error| refused(path, &error.into()))?;
    let held =
        hold_trusted_directory(path, &trusted).map_err(|(place, error)| refused(&place, &error))?;
    verify_exact(held.as_handle(), &AccessPolicy::owner_only(owner))
        .map_err(|error| refused(path, &error))
}

/// Spell a path with the host's separator throughout, as programs there expect it.
pub(super) fn one_separator(path: &Path) -> PathBuf {
    path.components().collect()
}

/// Refuse a Claude vector that points into the loop's entered home.
///
/// That vector selects the private source, whose pinned programs and publication exist on
/// Linux only. The ordinary way would run it with the owner's own sign-in instead. What
/// [`names_private_home`] does not recognise counts as an ordinary vector.
pub(super) fn private_claude_state(
    request: &Request<'_>,
    _caller_home: &Path,
    _driver: &str,
    words: &[String],
    entered: &Path,
) -> Result<bool, LoopError> {
    if request.backend == DriverBackend::Claude && names_private_home(words, entered) {
        return Err(LoopError::refusal(
            "unmeasured-combination: driver-host with a Claude client in the loop's private home",
        ));
    }
    Ok(false)
}

/// Whether the program lies in the entered home or a word names that home.
///
/// The checked program is judged by the folders that its path reaches, so its spelling
/// does not matter. Every word is also compared as text, without regard to case, kind and
/// number of separators, `.` and `..`; a sibling whose name only begins like the home
/// counts as the home. A relative path, a short name or a link in a further word is not
/// recognised. Neither is the area of an `entry-service` loop, which lies elsewhere and
/// which the owner's ordinary programs, this one and the driver included, cannot open.
fn names_private_home(words: &[String], entered: &Path) -> bool {
    let is_entered = same_directory(entered);
    // The program's check has opened every folder above it. An entered home that cannot be
    // opened is therefore none of them, and a failed comparison means another folder.
    let holds_program = words.first().is_some_and(|program| {
        Path::new(program)
            .ancestors()
            .skip(1)
            .any(|folder| is_entered(folder) == Ok(true))
    });
    let entered = plain_text(&entered.to_string_lossy());
    holds_program || words.iter().any(|word| plain_text(word).contains(&entered))
}

/// One spelling for path texts that differ in case, separators, `.` and `..` only.
fn plain_text(text: &str) -> String {
    let text = text.replace('/', "\\").to_lowercase();
    let mut names = Vec::new();
    for name in text.split('\\') {
        match name {
            "" | "." => {}
            ".." => {
                names.pop();
            }
            name => names.push(name),
        }
    }
    names.join("\\")
}

/// The caller's profile folder. `HOME` is not read there.
pub(super) fn session_home() -> Result<PathBuf, LoopError> {
    let profile = std::env::home_dir();
    crate::app::caller_home(profile.as_deref().map(Path::as_os_str))
}

/// The words of a named launch, which [`Named::prepare`] refuses.
#[derive(Clone, Copy)]
#[expect(dead_code, reason = "the refusal does not depend on the words")]
pub(super) struct Named<'a> {
    pub(super) lane: &'a str,
    pub(super) worker: &'a str,
    pub(super) log: &'a Path,
}

impl Named<'_> {
    /// Refuse before the log or a record exists.
    ///
    /// A named launch publishes its record durably before the driver starts, identifies
    /// the driver by boot and process space, and leaves it running after this process.
    /// The host confirms no directory entry as durable, and the kill unit ends the driver
    /// with this process.
    #[expect(
        clippy::unused_self,
        reason = "the signature is that of the Unix sibling"
    )]
    pub(super) fn prepare(
        self,
        _record: &LoopRecord,
        _backend: &str,
        _root: &Path,
        _arguments: &mut [OsString],
    ) -> Result<Launch, LoopError> {
        Err(LoopError::host_unsupported(
            "driver-host --lane",
            "durable-launch-record",
        ))
    }
}

/// A prepared named launch. It has no value there, because [`Named::prepare`] refuses.
#[allow(clippy::empty_enums)]
pub(super) enum Launch {}

impl Launch {
    pub(super) const fn start(self, _command: &mut Command) -> Result<String, LoopError> {
        match self {}
    }
}

/// The inherited variables under the prepared changes. Names that the host
/// takes for one are one variable. What names objects of this process stays out.
fn environment(
    changes: &[(&OsStr, Option<&OsStr>)],
    inherited: impl Iterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let kept = |name: &OsStr| {
        !names_own_objects(name) && !changes.iter().any(|(changed, _)| same_name(name, changed))
    };
    inherited
        .filter(|(name, _)| kept(name))
        .chain(
            changes
                .iter()
                .filter_map(|(name, value)| Some(((*name).to_owned(), (*value)?.to_owned()))),
        )
        .collect()
}

/// Run the driver to its end and return its status.
///
/// The program is checked once more and held from then on, so that the start finds the
/// checked file.
// The Unix sibling consumes the command with its process.
#[allow(clippy::needless_pass_by_value)]
pub(super) fn execute<E: io::Write>(command: Command, error: &mut E) -> u8 {
    let program = Path::new(command.get_program());
    let result = settings_owner()
        .and_then(|owner| hold_owner_executable(program, owner))
        .map_err(|refusal| refusal.message().to_owned())
        .and_then(|_held| {
            run_session(
                program.to_owned(),
                command.get_args().map(OsStr::to_owned).collect(),
                environment(&command.get_envs().collect::<Vec<_>>(), std::env::vars_os()),
            )
        });
    match result {
        Ok(code) => exit_status(code.cast_signed()),
        Err(failure) => {
            let _written = writeln!(
                error,
                "driver-host could not execute {}: {failure}",
                command.get_program().display()
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStringExt as _;
    use std::path::Path;
    use std::process::Command;

    use superloop_cli_common::platform::unit::{INHERITED_ENV, STOP_EVENT_ENV};

    use super::super::{parse, prepare};
    use super::{environment, execute, names_private_home};
    use crate::LoopError;
    use crate::driver_launch::tests::{Profile, open_to_a_worker, private, with_depositor};

    /// Text that the case's child compares, in the child only.
    const EXPECTED: &str = "LOOP_HOME_DRIVER_HOST_EXPECTED";

    /// Run a case in a child without session variables but the given ones, because the
    /// preparation reads its process. Only the child receives the expected text.
    fn in_session(case: &str, expected: &str, variables: &[(&str, &str)]) -> Option<String> {
        if let Ok(expected) = std::env::var(EXPECTED) {
            return Some(expected);
        }
        let mut child = Command::new(std::env::current_exe().expect("test executable"));
        child.args([
            "--exact",
            &format!("driver_host::windows::tests::{case}"),
            "--nocapture",
        ]);
        for name in [
            "ENTER_LOOP_REGISTRY",
            "LANE_BOXED_RUNTIME",
            "LANE_RUNS_ROOT",
            "LANE_RUN_DIR",
            "TMPDIR",
        ] {
            child.env_remove(name);
        }
        let output = child
            .env(EXPECTED, expected)
            .envs(variables.iter().copied())
            .output()
            .expect("session process");
        assert!(output.status.success(), "{variables:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        None
    }

    /// Everything that one preparation reads, in a fresh profile.
    struct Session(Profile);

    impl Session {
        fn new(label: &str) -> Self {
            let profile = Profile::new(label);
            for relative in [
                ".cache",
                ".cache/tmp",
                ".config",
                ".config/loops",
                ".config/loops/alpha",
                ".config/loops/alpha/agy",
                ".config/loops/alpha/claude",
                ".config/loops/alpha/codex",
                "runs",
                "tools",
            ] {
                profile.directory(relative, &private());
            }
            profile.file("tools/driver.exe", &private(), "");
            profile.file("tools/client.exe", &private(), "");
            let place = |relative: &str| profile.0.join(relative).display().to_string();
            profile.file(
                ".config/loops/registry.toml",
                &private(),
                &format!(
                    "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{}' }}]\n",
                    place("runs")
                ),
            );
            profile.file(
                ".config/loops/alpha/workers.toml",
                &private(),
                &format!(
                    "driver_argv = ['{}', 'driver', 'start', '--backend', 'codex']\nruns_root = '{}'\n",
                    place(r"tools\driver.exe"),
                    place("runs")
                ),
            );
            profile.file(".config/loops/host-workers.toml", &private(), "");
            let session = Self(profile);
            session.select_client(r"tools\client.exe");
            session
        }

        /// Name one client program for every vendor.
        fn select_client(&self, relative: &str) {
            let client = self.0.0.join(relative);
            let vendors = ["codex", "claude", "agy"]
                .map(|vendor| format!("backend_argv.{vendor} = ['{}']\n", client.display()));
            std::fs::write(
                self.0.0.join(".config/loops/host-workers.toml"),
                vendors.concat(),
            )
            .expect("host settings");
        }

        fn prepare(&self, backend: &str, tail: &[OsString]) -> Result<Command, LoopError> {
            let mut words = ["alpha", "--backend", backend, "--"]
                .map(OsString::from)
                .to_vec();
            words.extend_from_slice(tail);
            parse(&words)
                .and_then(|request| prepare(&request, &self.0.0))
                .map(|(command, _launch)| command)
        }

        #[track_caller]
        fn assert_refused(&self, backend: &str, tail: &[&str], part: &str) {
            let tail = tail.iter().map(OsString::from).collect::<Vec<_>>();
            let refusal = self.prepare(backend, &tail).expect_err(part);
            assert_eq!(refusal.status(), 2);
            assert!(refusal.message().contains(part), "{part}: {refusal}");
        }
    }

    /// The value that a prepared command sets, or nothing for a removed variable. A
    /// variable that it leaves to the session fails the case.
    fn change<'a>(command: &'a Command, name: &str) -> Option<&'a OsStr> {
        command
            .get_envs()
            .find(|(changed, _)| *changed == name)
            .expect("changed variable")
            .1
    }

    /// ´claim:loophome:windows-host-driver-receives-exact-words-and-only-its-vendor-home´
    /// ´test:unit:windows-host-driver-receives-exact-words-and-vendor-home´
    #[test]
    fn windows_host_driver_receives_exact_words_and_vendor_home() {
        let case = "windows_host_driver_receives_exact_words_and_vendor_home";
        if in_session(case, "run", &[]).is_none() {
            return;
        }
        let session = Session::new("driver-host-words");
        let home = &session.0.0;
        // An unpaired surrogate is no Unicode text and still an argument.
        let unpaired = OsString::from_wide(&[0xd800, 0x20]);
        let tail = [
            "--ignore-pool".into(),
            "-n".into(),
            "step".into(),
            "a \"b\" \\".into(),
            unpaired,
        ];
        let vendors = [
            ("codex", "CODEX_HOME"),
            ("claude", "CLAUDE_CONFIG_DIR"),
            ("agy", "AGY_HOME"),
        ];
        for (backend, variable) in vendors {
            let command = session.prepare(backend, &tail).expect(backend);
            assert_eq!(command.get_program(), home.join(r"tools\driver.exe"));
            let words = ["driver", "start", "--backend", backend]
                .map(OsString::from)
                .into_iter()
                .chain(tail.iter().cloned())
                .collect::<Vec<_>>();
            assert_eq!(command.get_args().collect::<Vec<_>>(), words);

            let vendor_home = home.join(r".config\loops\alpha").join(backend);
            for (_, other) in vendors {
                let expected = (other == variable).then_some(vendor_home.as_os_str());
                assert_eq!(change(&command, other), expected, "{backend}: {other}");
            }
            let temporary = home.join(r".cache\tmp");
            for name in ["TMPDIR", "TEMP", "TMP"] {
                assert_eq!(change(&command, name), Some(temporary.as_os_str()));
            }
            let runs = home.join("runs");
            assert_eq!(change(&command, "LANE_RUNS_ROOT"), Some(runs.as_os_str()));
            assert_eq!(change(&command, "LANE_CLAUDE_CUSTODY"), None);
            let evidence = change(&command, "LANE_SETTINGS_EVIDENCE")
                .and_then(OsStr::to_str)
                .expect("evidence");
            assert!(evidence.contains("host_settings_path"), "{evidence}");
        }
    }

    /// Without its own check every one of these preparations would succeed.
    ///
    /// ´claim:loophome:windows-host-driver-refuses-unsafe-programs-directories-and-homes´
    /// ´test:unit:windows-host-driver-refuses-unsafe-programs-and-homes´
    #[test]
    fn windows_host_driver_refuses_unsafe_programs_and_homes() {
        let case = "windows_host_driver_refuses_unsafe_programs_and_homes";
        if in_session(case, "run", &[]).is_none() {
            return;
        }
        let session = Session::new("driver-host-refusals");
        let profile = &session.0;
        for backend in ["codex", "claude", "agy"] {
            drop(session.prepare(backend, &["-nstep".into()]).expect(backend));
        }
        session.assert_refused(
            "codex",
            &["-d", r"D:\fixture\R"],
            "run directory is outside loop settings runs_root",
        );

        profile.file("tools/client.cmd", &private(), "");
        session.select_client(r"tools\client.cmd");
        session.assert_refused("codex", &["-nstep"], "is not an .exe program");

        for relative in [
            ".var",
            ".var/loops",
            ".var/loops/alpha",
            ".var/loops/alpha/private",
        ] {
            profile.directory(relative, &private());
        }
        profile.file(".var/loops/alpha/private/client.exe", &private(), "");
        for client in [
            r".var\LOOPS\alpha\private\client.exe",
            r".var\loops\alpha\\private\client.exe",
        ] {
            session.select_client(client);
            session.assert_refused("claude", &["-nstep"], "unmeasured-combination: driver-host");
        }
        // The private source belongs to the one vendor.
        drop(session.prepare("codex", &["-nstep".into()]).expect("codex"));
        session.select_client(r"tools\client.exe");

        let vendor_home = |vendor: &str| profile.0.join(".config/loops/alpha").join(vendor);
        std::fs::remove_dir(vendor_home("codex")).expect("absent vendor home");
        session.assert_refused("codex", &["-nstep"], "is unavailable");
        std::fs::remove_dir(vendor_home("agy")).expect("exchanged vendor home");
        profile.directory(".config/loops/alpha/agy", &with_depositor());
        session.assert_refused("agy", &["-nstep"], "must be an owner-private directory");
        std::fs::remove_dir(profile.0.join(".cache/tmp")).expect("absent folder");
        session.assert_refused("claude", &["-nstep"], "session TMPDIR");
    }

    /// The same words without a lane are accepted, so only the name decides.
    ///
    /// ´claim:loophome:windows-named-launch-refuses-before-it-creates-anything´
    /// ´test:unit:windows-named-launch-refuses-before-it-creates-anything´
    #[test]
    fn windows_named_launch_refuses_before_it_creates_anything() {
        let case = "windows_named_launch_refuses_before_it_creates_anything";
        if in_session(case, "run", &[]).is_none() {
            return;
        }
        let session = Session::new("driver-host-named");
        let home = &session.0.0;
        drop(
            session
                .prepare("codex", &["-nstep".into(), "-t60".into()])
                .expect("ordinary launch"),
        );
        let log = home.join("worker.out");
        let words = [
            OsStr::new("alpha"),
            OsStr::new("--lane"),
            OsStr::new("build"),
            OsStr::new("--log"),
            log.as_os_str(),
            OsStr::new("--backend"),
            OsStr::new("codex"),
            OsStr::new("--"),
            OsStr::new("-nstep"),
            OsStr::new("-t60"),
        ]
        .map(OsStr::to_owned);
        let refusal = parse(&words)
            .and_then(|request| prepare(&request, home))
            .err()
            .expect("named launch");
        assert_eq!(refusal.status(), 2);
        assert_eq!(
            refusal.message(),
            "host-unsupported: driver-host --lane requires durable-launch-record"
        );
        assert!(!log.exists());
        assert!(!home.join(".var").exists());
    }

    /// ´claim:loophome:windows-host-driver-finds-the-private-home-behind-other-spellings´
    /// ´test:unit:windows-host-driver-recognises-the-private-home-in-a-vector´
    #[test]
    fn windows_host_driver_recognises_the_private_home_in_a_vector() {
        let named = |word: &str| {
            let words = [r"D:\tools\client.exe", word].map(str::to_owned);
            names_private_home(&words, Path::new(r"D:\owner/.var/loops\alpha\private"))
        };
        for word in [
            r"D:\owner\.var\loops\alpha\private",
            r"d:/OWNER/.var/loops/alpha/private/settings.json",
            r"D:\owner\.var\loops\alpha\\private\settings.json",
            r"D:\owner\.var\.\loops\beta\..\alpha\private\settings.json",
            r"--settings=D:\owner\.var\loops\alpha\private\settings.json",
        ] {
            assert!(named(word), "{word}");
        }
        for word in [
            "--verbose",
            r"D:\owner\.var\loops\alpha\settings.json",
            r"D:\owner\.var\loops\beta\private\settings.json",
            r"D:\owner\.var\loops\alpha\private\..\settings.json",
        ] {
            assert!(!named(word), "{word}");
        }
    }

    /// The verbatim spelling of the home occurs in no word, so only the folder decides.
    ///
    /// ´claim:loophome:windows-host-driver-recognises-a-private-program-by-its-folder´
    /// ´test:unit:windows-host-driver-recognises-a-private-program-by-its-folder´
    #[test]
    fn windows_host_driver_recognises_a_private_program_by_its_folder() {
        let profile = Profile::new("driver-host-folder");
        let home = profile.directory("private", &private());
        profile.directory("tools", &private());
        let verbatim = format!(r"\\?\{}", home.display());
        let named = |relative: &str| {
            let program = profile.0.join(relative).display().to_string();
            names_private_home(&[program], Path::new(&verbatim))
        };
        assert!(named(r"private\bin\client.exe"));
        assert!(!named(r"tools\client.exe"));
    }

    /// ´claim:loophome:windows-host-driver-refuses-lane-variables-and-unfit-session-paths´
    /// ´test:unit:windows-host-driver-refuses-foreign-session-variables´
    #[test]
    fn windows_host_driver_refuses_foreign_session_variables() {
        let case = "windows_host_driver_refuses_foreign_session_variables";
        for (name, value, part) in [
            ("LANE_RUN_DIR", "R", "driver-host is the host form"),
            ("LANE_BOXED_RUNTIME", "1", "driver-host is the host form"),
            (
                "LANE_RUNS_ROOT",
                r"D:\fixture",
                "session LANE_RUNS_ROOT differs",
            ),
            ("TMPDIR", "tmp", "session TMPDIR must be absolute"),
        ] {
            if let Some(expected) = in_session(case, part, &[(name, value)]) {
                Session::new("driver-host-session").assert_refused("codex", &["-nstep"], &expected);
                return;
            }
        }
    }

    /// The preparation has accepted the program before; the start does not rely on it.
    ///
    /// ´claim:loophome:windows-host-driver-is-checked-again-and-held-at-its-start´
    /// ´test:unit:windows-host-driver-is-checked-at-its-start´
    #[test]
    fn windows_host_driver_is_checked_at_its_start() {
        let profile = Profile::new("driver-host-start");
        let program = profile.file("driver.exe", &private(), "");
        let started = || {
            let mut error = Vec::new();
            let code = execute(Command::new(&program), &mut error);
            (code, String::from_utf8(error).expect("text"))
        };
        let (code, error) = started();
        assert_eq!(code, 1);
        assert!(error.contains("program rejected: "), "{error}");
        open_to_a_worker(&program);
        let (code, error) = started();
        assert_eq!(code, 1);
        assert!(error.contains("untrusted-replacer"), "{error}");
    }

    /// ´claim:loophome:windows-host-driver-environment-holds-each-name-once-and-no-stop-event´
    /// ´test:unit:windows-host-driver-environment-holds-each-name-once´
    #[test]
    fn windows_host_driver_environment_holds_each_name_once() {
        let changes = [
            (OsStr::new("TEMP"), Some(OsStr::new("new"))),
            (OsStr::new("CODEX_HOME"), None),
        ];
        let pair = |(name, value): (&str, &str)| (OsString::from(name), OsString::from(value));
        let inherited = [
            ("Temp", "old"),
            ("codex_home", "foreign"),
            (STOP_EVENT_ENV, "42"),
            (INHERITED_ENV, "44"),
            ("Path", "kept"),
        ];
        assert_eq!(
            environment(&changes, inherited.into_iter().map(pair)),
            [("Path", "kept"), ("TEMP", "new")].map(pair)
        );
    }
}
