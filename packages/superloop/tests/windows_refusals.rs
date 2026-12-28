//! Named refusals of the built programs on Windows: status 2, no output and an
//! untouched profile directory. Two cases enter a loop through the built program.
#![cfg(windows)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use superloop_cli_common::host_priority::MARKER_ENV;
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::process::program_files_directory;

/// Whether this machine has the installed entry program. The host names the program folder,
/// and no environment hides it, so a case that rests on its absence is left out here.
fn installed() -> bool {
    let programs = program_files_directory().expect("program folder");
    programs
        .join(r"superloop-entry\superloop-entry.exe")
        .exists()
}

/// Run one built program with `root` as profile and working directory.
fn run(program: &mut Command, root: &Path, arguments: &[&str]) -> Output {
    program
        .args(arguments)
        .current_dir(root)
        .env("USERPROFILE", root)
        .env("HOME", root)
        .env_remove(MARKER_ENV)
        .env_remove("ENTER_LOOP_REGISTRY")
        .env_remove("LANE_BOXED_RUNTIME")
        .env_remove("LANE_RUNS_ROOT")
        .env_remove("LANE_RUN_DIR")
        .env_remove("TMPDIR")
        .env("CLAUDE_TOOLBOX", "fixture")
        .env("GH_CONFIG_DIR", root)
        .stdin(Stdio::null())
        .output()
        .expect("built program")
}

fn superloop(root: &Path, arguments: &[&str]) -> Output {
    run(
        &mut Command::new(env!("CARGO_BIN_EXE_superloop")),
        root,
        arguments,
    )
}

fn mail(root: &Path, arguments: &[&str]) -> Output {
    run(
        &mut Command::new(env!("CARGO_BIN_EXE_superloop-mail")),
        root,
        arguments,
    )
}

fn assert_refused(output: &Output, command: &str, property: &str) {
    assert_eq!(output.status.code(), Some(2), "{command}: {output:?}");
    assert_eq!(output.stdout, b"", "{command}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("host-unsupported: {command} requires {property}\n")
    );
}

/// The profile holds no registry, so a command that reaches the loop entry ends there.
fn assert_unregistered(output: &Output) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, b"");
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        diagnostic.starts_with("could not read loop registry: ") && diagnostic.lines().count() == 1,
        "{diagnostic}"
    );
}

fn assert_untouched(root: &Path) {
    assert_eq!(fs::read_dir(root).expect("fixture root").count(), 0);
}

/// Register the loop `alpha` in the profile `root`, as its only content.
fn register(root: &Path, boundary: &str) {
    let folder = root.join(".config/loops");
    fs::create_dir_all(&folder).expect("registry folder");
    fs::write(
        folder.join("registry.toml"),
        format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", launch = \"work\", boundary = \"{boundary}\" }}]\n"
        ),
    )
    .expect("registry fixture");
}

/// Assert that the profile holds what `register` wrote and nothing else.
fn assert_only_registered(root: &Path) {
    for (folder, only) in [
        ("", ".config"),
        (".config", "loops"),
        (".config/loops", "registry.toml"),
    ] {
        let names = fs::read_dir(root.join(folder))
            .expect("fixture folder")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        assert_eq!(names, [only], "{folder}");
    }
}

/// Assert status 2 without output and return the reason, the only line of the diagnostic.
fn refused_for_alpha(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, b"");
    let reason = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(reason.lines().count(), 1, "{reason}");
    reason
}

/// ´claim:superloop:windows-forge-bridge-refuses-for-the-missing-container-host-bridge´
/// ´test:integration:windows-forge-bridge-refuses-by-name´
#[test]
fn windows_forge_bridge_refuses_by_name() {
    let root = tempfile::tempdir().expect("fixture root");
    assert_refused(
        &superloop(root.path(), &["run-bridge", "gh", "--", "status"]),
        "run-bridge gh",
        "container-host-bridge",
    );
    assert_untouched(root.path());
}

/// A command without a Windows form refuses before the registry is read; an entry, the
/// verification and the driver starts read it. An entry and the verification refuse a
/// boundary that the host cannot hold.
/// ´claim:superloop:windows-loop-command-refusals-name-their-reason-and-change-nothing´
/// ´test:integration:windows-loop-entry-refuses-through-the-built-program´
#[test]
fn windows_loop_entry_refuses_through_the_built_program() {
    let root = tempfile::tempdir().expect("fixture root");
    for (arguments, property) in [
        (&["migrate-cache", "alpha"][..], "linux-cache-layout"),
        (
            &[
                "driver-credential",
                "alpha",
                "--driver-bin",
                r"D:\fixture\driver.exe",
                "--request",
                "state",
            ],
            "sign-in-publication",
        ),
    ] {
        assert_refused(&superloop(root.path(), arguments), arguments[0], property);
    }
    for arguments in [
        &["enter", "alpha", "--", "program"][..],
        &["provision", "alpha"],
        &["show", "alpha"],
        &["verify", "alpha"],
        &["driver-host", "alpha", "--backend", "codex", "--", "word"],
        // The same grammar accepts the named form, which also ends at the absent registry.
        // `windows_named_driver_refuses_through_the_built_program` covers its own refusal.
        &[
            "driver-host",
            "alpha",
            "--lane",
            "build",
            "--log",
            "worker.out",
            "--backend",
            "codex",
            "--",
            "word",
        ],
        &[
            "driver-launch",
            "alpha",
            "run",
            "--driver-bin",
            r"D:\fixture\driver.exe",
            "--run-dir",
            r"D:\fixture\run",
            "--backend",
            "codex",
            "--",
            "word",
        ],
    ] {
        assert_unregistered(&superloop(root.path(), arguments));
    }
    assert_untouched(root.path());
    register(root.path(), "entry-service");
    // With the program installed, these commands would enter through the host's service.
    if !installed() {
        for (command, arguments) in [
            ("enter", &["enter", "alpha", "--", "program"][..]),
            ("provision", &["provision", "alpha"]),
            ("verify", &["verify", "alpha"]),
        ] {
            assert_eq!(
                refused_for_alpha(&superloop(root.path(), arguments)),
                format!("host-unsupported: {command} requires the entry service\n")
            );
        }
    }
    assert_only_registered(root.path());
}

/// Give the profile `root` everything that a driver start of the loop `alpha` reads. The
/// driver is a copy of the command interpreter, which reads past the driver's own words to
/// its options.
fn configure_driver(root: &Path) {
    let private = || AccessPolicy::owner_only(Principal::current().expect("own identity"));
    let held = |path: &Path| Dir::open_root(path.parent().expect("parent")).expect("held parent");
    let system = PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"));
    let driver = root.join("driver.exe");
    fs::copy(system.join("System32/cmd.exe"), &driver).expect("driver program");
    for relative in [
        "runs",
        ".cache",
        ".cache/tmp",
        ".config",
        ".config/loops",
        ".config/loops/alpha",
        ".config/loops/alpha/codex",
    ] {
        let path = root.join(relative);
        create_dir_with(&held(&path), path.file_name().expect("name"), &private())
            .expect("private folder");
    }
    let (driver, runs) = (driver.display(), root.join("runs"));
    let runs = runs.display();
    for (relative, content) in [
        (
            "registry.toml",
            format!(
                "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{runs}' }}]\n"
            ),
        ),
        (
            "host-workers.toml",
            format!("backend_argv.codex = ['{driver}']\n"),
        ),
        (
            "alpha/workers.toml",
            format!(
                "driver_argv = ['{driver}', 'driver', 'start', '--backend', 'codex']\nruns_root = '{runs}'\n"
            ),
        ),
    ] {
        let path = root.join(".config/loops").join(relative);
        create_new_with(&held(&path), path.file_name().expect("name"), &private())
            .expect("private file")
            .write_all(content.as_bytes())
            .expect("content");
    }
}

/// Every path below `folder`, in order.
fn paths_below(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).expect("fixture folder") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            found.extend(paths_below(&path));
        }
        found.push(path);
    }
    found.sort();
    found
}

/// The same profile and words without a lane start the driver, so only the name decides.
/// ´claim:superloop:windows-named-driver-refuses-before-its-log-a-record-or-the-driver´
/// ´test:integration:windows-named-driver-refuses-through-the-built-program´
#[test]
fn windows_named_driver_refuses_through_the_built_program() {
    let root = tempfile::tempdir().expect("fixture root");
    configure_driver(root.path());
    let before = paths_below(root.path());
    let log = root.path().join("worker.out");
    let named = ["--lane", "build", "--log", log.to_str().expect("Unicode")];
    let start = |named: &[&str]| {
        let tail = ["--backend", "codex", "--", "--ignore-pool", "-n", "step"];
        let command = ["/d", "/c", "echo.>started&exit 7"];
        superloop(
            root.path(),
            &[&["driver-host", "alpha"], named, &tail, &command].concat(),
        )
    };
    assert_refused(
        &start(&named),
        "driver-host --lane",
        "durable-launch-record",
    );
    assert_eq!(paths_below(root.path()), before);
    let ordinary = start(&[]);
    assert_eq!(ordinary.status.code(), Some(7), "{ordinary:?}");
    assert!(root.path().join("started").exists());
}

/// The built program holds its own output streams while the entered command writes to them.
/// ´claim:superloop:windows-owner-entry-passes-command-output-and-status´
/// ´test:integration:windows-owner-entry-runs-through-the-built-program´
#[test]
fn windows_owner_entry_runs_through_the_built_program() {
    let root = tempfile::tempdir().expect("fixture root");
    register(root.path(), "owner");
    for class in [".var", ".cache"] {
        fs::create_dir(root.path().join(class)).expect("class root");
    }
    let output = superloop(
        root.path(),
        &["enter", "alpha", "--", "cmd", "/d", "/c", "cd&exit 7"],
    );
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        root.path().to_str().expect("Unicode fixture")
    );
    let error = String::from_utf8_lossy(&output.stderr);
    let lines = error.lines().collect::<Vec<_>>();
    let [separation, report] = lines.as_slice() else {
        panic!("{error}");
    };
    assert!(
        separation.contains("nothing separates this loop"),
        "{error}"
    );
    assert!(
        report.starts_with("ENTER-REPORT loop=alpha boundary=owner exit=7 "),
        "{error}"
    );
}

/// The built program is its own probe: it reports an absent home without creating it and
/// enters a complete one to state what the entered process holds.
/// ´claim:superloop:windows-owner-verification-reports-an-absent-home-and-probes-a-provisioned-one´
/// ´test:integration:windows-owner-verification-runs-through-the-built-program´
#[test]
fn windows_owner_verification_runs_through_the_built_program() {
    let root = tempfile::tempdir().expect("fixture root");
    register(root.path(), "owner");
    for class in [".var", ".cache"] {
        fs::create_dir(root.path().join(class)).expect("class root");
    }
    let verify = |status| {
        let output = superloop(root.path(), &["verify", "alpha"]);
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(error.lines().count(), 1, "{error}");
        assert!(
            error.starts_with(&format!(
                "ENTER-REPORT loop=alpha boundary=owner exit={status} "
            )),
            "{error}"
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("report")
    };
    assert_eq!(verify(3)["probe"]["made"], false);
    for class in [".var", ".cache"] {
        let content = fs::read_dir(root.path().join(class)).expect("class root");
        assert_eq!(content.count(), 0, "{class}");
    }
    let provision = superloop(root.path(), &["provision", "alpha"]);
    assert_eq!(provision.status.code(), Some(0), "{provision:?}");
    let report = verify(0);
    assert_eq!(report["probe"], serde_json::json!({"made": true}));
    assert_eq!(report["separation"], "none");
    assert_eq!(report["private"], "readable");
    assert_eq!(report["env_drift"], serde_json::json!([]));
}

/// The half inside an area reads the row itself. Started without a marker, it passes the
/// marker of the loop on to the command and writes no report of its own.
/// ´claim:superloop:windows-entered-half-sets-the-loop-marker-without-a-report´
/// ´test:integration:windows-entered-half-passes-the-loop-marker-on´
#[test]
fn windows_entered_half_passes_the_loop_marker_on() {
    let root = tempfile::tempdir().expect("fixture root");
    register(root.path(), "lock");
    let area = root.path().join(".var/loops/alpha");
    fs::create_dir_all(&area).expect("area");
    let report = root.path().join("report");
    fs::write(&report, "").expect("report");
    let place = [&area, &report].map(|path| path.to_str().expect("Unicode fixture"));
    let front = ["_enter-area", place[0], place[1], "lock"];
    let command = format!("echo %{MARKER_ENV}%&exit 7");
    for (words, status, printed) in [
        (
            &["enter", "alpha", "--", "cmd", "/d", "/c", &command][..],
            7,
            "1:alpha:10",
        ),
        (&["provision", "alpha"], 0, ""),
    ] {
        let output = superloop(root.path(), &[&front, words].concat());
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim_end(), printed);
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    }
}

/// A copy named as a bridge acts as that bridge, also for a sole `--version`: it misses
/// the key ring of its loop and prints no version.
/// ´claim:superloop:windows-bridge-name-dispatches-before-version-handling´
/// ´test:integration:windows-bridge-name-dispatches-before-version-handling´
#[test]
fn windows_bridge_name_dispatches_before_version_handling() {
    let root = tempfile::tempdir().expect("fixture root");
    register(root.path(), "owner");
    let programs = tempfile::tempdir().expect("program directory");
    let bridge = programs.path().join("alpha-gpg.exe");
    fs::copy(env!("CARGO_BIN_EXE_superloop"), &bridge).expect("bridge copy");
    let reason = refused_for_alpha(&run(
        &mut Command::new(&bridge),
        root.path(),
        &["--version"],
    ));
    assert!(reason.starts_with("gpg-keyring-absent: "), "{reason}");
    assert_only_registered(root.path());
}

/// ´claim:superloop:windows-mail-program-refuses-every-command-by-its-missing-property´
/// ´test:integration:windows-mail-program-refuses-every-command´
#[test]
fn windows_mail_program_refuses_every_command() {
    let root = tempfile::tempdir().expect("fixture root");
    let home = root.path().to_str().expect("Unicode fixture");
    for (command, property) in [
        ("serve", "mail-service-identity"),
        ("_serve", "namespace-entry"),
        ("scan", "mail-service-identity"),
        ("initialize", "mail-service-identity"),
        ("_mail-configure", "mail-service-identity"),
        ("_mail-journal", "mail-service-identity"),
        ("_mail-worker-state", "mail-service-identity"),
        ("_mail-worker-pins", "mail-service-identity"),
        ("migrate", "linux-mail-layout"),
        ("_mail-migration-inventory", "linux-mail-layout"),
    ] {
        assert_refused(
            &mail(root.path(), &[command, home]),
            &format!("superloop-mail {command}"),
            property,
        );
    }
    assert_untouched(root.path());
}

/// A missing or unknown word is a usage error and claims no missing host property. The
/// last case differs from a known command in letter case only.
/// ´claim:superloop:windows-mail-program-answers-a-missing-or-unknown-word-with-its-usage´
/// ´test:integration:windows-mail-program-keeps-its-usage-refusal´
#[test]
fn windows_mail_program_keeps_its_usage_refusal() {
    let root = tempfile::tempdir().expect("fixture root");
    let home = root.path().to_str().expect("Unicode fixture");
    for arguments in [&[][..], &["deliver", home], &["SCAN", home]] {
        let output = mail(root.path(), arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(output.stdout, b"", "{arguments:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "usage: superloop-mail {serve|scan|initialize} HOST_HOME\n"
        );
    }
    assert_untouched(root.path());
}

/// ´claim:superloop:windows-programs-answer-version-help-and-interface-queries´
/// ´test:integration:windows-version-help-and-interface-queries-answer´
#[test]
fn windows_version_help_and_interface_queries_answer() {
    let root = tempfile::tempdir().expect("fixture root");
    for output in [
        superloop(root.path(), &["--version"]),
        mail(root.path(), &["--version"]),
    ] {
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(env!("CARGO_PKG_VERSION")),
            "{output:?}"
        );
    }
    let help = superloop(root.path(), &["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(help.stdout.starts_with(b"usage: superloop "), "{help:?}");
    let interface = superloop(root.path(), &["driver-launch", "--interface-version"]);
    assert_eq!(interface.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&interface.stdout),
        format!(
            "superloop-driver-entry {} {}\n",
            env!("CARGO_PKG_VERSION"),
            loop_home::DRIVER_ENTRY_INTERFACE_VERSION
        )
    );
    assert_untouched(root.path());
}
