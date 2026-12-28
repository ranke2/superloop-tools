//! Bridge installation, account delegation and entry priority of the built program on
//! Windows.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use superloop_cli_common::host_priority::MARKER_ENV;
use superloop_cli_common::platform::process;
use superloop_cli_common::platform::unit::STOP_EVENT_ENV;

/// Names the file in which the account helper double records its call.
const RECORD: &str = "SUPERLOOP_BRIDGES_TEST_RECORD";
/// Marks the test process that keeps its program file running.
const HOLD: &str = "SUPERLOOP_BRIDGES_TEST_HOLD";
/// Marks the test process that has a console of its own.
const CONSOLE: &str = "SUPERLOOP_BRIDGES_TEST_CONSOLE";
/// File in the working directory that asks the entered double for its priority. The
/// environment cannot ask, because an entry passes none of the caller's variables.
const PRIORITY: &str = "entered-priority";
/// Creation flag `CREATE_NO_WINDOW`: a new console without a window.
const NO_WINDOW: u32 = 0x0800_0000;
/// Exit code `STATUS_ACCESS_VIOLATION` of a crashed program.
const ACCESS_VIOLATION: i32 = 0xc000_0005_u32.cast_signed();

/// The built entry with `root` as profile and working directory.
fn superloop(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_superloop"));
    command
        .current_dir(root)
        .env("USERPROFILE", root)
        .env_remove("DESTDIR")
        .env_remove("SUPERLOOP_ACCOUNT_BIN")
        .stdin(Stdio::null());
    command
}

fn registry(root: &Path, name: &str) -> PathBuf {
    let path = root.join("registry.toml");
    fs::write(
        &path,
        format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"{name}\", launch = \"work\", boundary = \"owner\" }}]\n"
        ),
    )
    .expect("registry fixture");
    path
}

fn install(root: &Path, registry: &Path, destination: &Path) -> Output {
    superloop(root)
        .arg("_install-bridges")
        .args([registry, destination])
        .output()
        .expect("installation")
}

fn installed(output: &Output) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stderr, b"", "{output:?}");
    serde_json::from_slice(&output.stdout).expect("installation report")
}

/// Assert status 2 without a report and return the diagnostic.
fn refusal(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, b"");
    String::from_utf8(output.stderr.clone()).expect("UTF-8 diagnostic")
}

/// File names as stored, so a leftover of a failed publication shows.
fn names(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .expect("directory")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.into_string().expect("Unicode name")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

/// ´claim:superloop:windows-bridge-install-copies-the-root-and-replaces-only-deviating-bridges´
/// ´test:integration:windows-bridge-install-copies-the-root-and-repeats-without-changes´
#[test]
fn windows_bridge_install_copies_the_root_and_repeats_without_changes() {
    let root = tempfile::tempdir().expect("fixture root");
    let registry = registry(root.path(), "alpha");
    let destination = root.path().join(r"libexec\superloop");
    let own = fs::read(env!("CARGO_BIN_EXE_superloop")).expect("built program");
    for changed in [2, 0] {
        let report = installed(&install(root.path(), &registry, &destination));
        assert_eq!(report["changed"], changed);
        assert_eq!(
            report["bridges"],
            serde_json::json!([
                destination.join("alpha-gpg.exe"),
                destination.join("alpha-ssh.exe")
            ])
        );
        assert_eq!(names(&destination), ["alpha-gpg.exe", "alpha-ssh.exe"]);
        for name in names(&destination) {
            assert!(
                fs::read(destination.join(&name)).expect("bridge") == own,
                "{name}"
            );
        }
    }
    // The same bytes under another access rule are not the installed bridge.
    let replaced = destination.join("alpha-gpg.exe");
    fs::remove_file(&replaced).expect("remove bridge");
    fs::write(&replaced, &own).expect("copy without the rule");
    assert_eq!(
        installed(&install(root.path(), &registry, &destination))["changed"],
        1
    );
    fs::write(destination.join("alpha-ssh.exe"), b"outdated").expect("outdated bridge");
    assert_eq!(
        installed(&install(root.path(), &registry, &destination))["changed"],
        1
    );
    assert!(fs::read(destination.join("alpha-ssh.exe")).expect("bridge") == own);
    assert_eq!(names(&destination), ["alpha-gpg.exe", "alpha-ssh.exe"]);
}

/// Each copy reaches the refusal of its own kind instead of printing a version. Beside
/// the copies lies no entry program, which the boundary `lock` needs.
/// ´claim:superloop:windows-installed-bridge-dispatches-by-name-in-any-letter-case´
/// ´test:integration:windows-installed-bridge-dispatches-in-any-letter-case´
#[test]
fn windows_installed_bridge_dispatches_in_any_letter_case() {
    let root = tempfile::tempdir().expect("fixture root");
    let registry = registry(root.path(), "alpha");
    let destination = root.path().join("libexec");
    installed(&install(root.path(), &registry, &destination));
    let ring = "gpg-keyring-absent: ";
    let client = "unmeasured-combination: run-bridge ssh requires ";
    let program = "host-unsupported: run-bridge gpg requires the entry program beside superloop\n";
    for (name, boundary, reason) in [
        ("alpha-gpg.exe", "owner", ring),
        ("ALPHA-GPG.EXE", "owner", ring),
        ("Alpha-Ssh.exe", "owner", client),
        ("alpha-gpg.exe", "lock", program),
    ] {
        let row = fs::read_to_string(&registry).expect("registry");
        fs::write(
            &registry,
            row.replace("\"owner\"", &format!("\"{boundary}\"")),
        )
        .expect("registry boundary");
        let bridge = destination.join(name);
        let output = Command::new(&bridge)
            .arg("--version")
            .current_dir(root.path())
            .env("USERPROFILE", root.path())
            .env("ENTER_LOOP_REGISTRY", &registry)
            .output()
            .expect("bridge");
        let diagnostic = refusal(&output);
        assert!(
            diagnostic.starts_with(reason) && diagnostic.lines().count() == 1,
            "{name}: {diagnostic}"
        );
    }
    assert_eq!(names(root.path()), ["libexec", "registry.toml"]);
}

/// A copy looks for the entry program in its own directory, where the installation
/// puts none, and does not fall back to an entry without it.
/// ´claim:superloop:windows-bridge-refuses-a-lock-boundary-without-its-entry-program´
/// ´test:integration:windows-installed-bridge-refuses-a-lock-without-its-entry-program´
#[test]
fn windows_installed_bridge_refuses_a_lock_without_its_entry_program() {
    let root = tempfile::tempdir().expect("fixture root");
    let registry = registry(root.path(), "alpha");
    let owner = fs::read_to_string(&registry).expect("registry fixture");
    let lock = owner.replace("boundary = \"owner\"", "boundary = \"lock\"");
    assert_ne!(lock, owner);
    fs::write(&registry, lock).expect("registry fixture");
    let destination = root.path().join("libexec");
    installed(&install(root.path(), &registry, &destination));
    let bridge = destination.join("alpha-gpg.exe");
    let output = Command::new(&bridge)
        .arg("--version")
        .current_dir(root.path())
        .env("USERPROFILE", root.path())
        .env("ENTER_LOOP_REGISTRY", &registry)
        .stdin(Stdio::null())
        .output()
        .expect("bridge");
    assert_eq!(
        refusal(&output),
        "host-unsupported: run-bridge gpg requires the entry program beside superloop\n"
    );
    assert_eq!(names(&destination), ["alpha-gpg.exe", "alpha-ssh.exe"]);
    assert_eq!(names(root.path()), ["libexec", "registry.toml"]);
}

/// The entered program runs in the lowered class and receives the loop's own marker,
/// whatever marker the caller carries.
/// ´claim:superloop:windows-entry-lowers-the-priority-and-replaces-the-inherited-marker´
/// ´test:integration:windows-entry-lowers-the-priority-and-passes-its-marker´
#[test]
fn windows_entry_lowers_the_priority_and_passes_its_marker() {
    let root = tempfile::tempdir().expect("fixture root");
    let registry = registry(root.path(), "alpha");
    for folder in [".var", ".cache", ".config"] {
        fs::create_dir(root.path().join(folder)).expect("class root");
    }
    let record = root.path().join(PRIORITY);
    for inherited in ["", "1:beta:10", "damaged"] {
        fs::write(&record, b"").expect("record");
        let output = superloop(root.path())
            .args(["enter", "alpha", "--"])
            .arg(std::env::current_exe().expect("test executable"))
            .args(["windows_entered_priority_fixture", "--exact"])
            .env("ENTER_LOOP_REGISTRY", &registry)
            .env(MARKER_ENV, inherited)
            .output()
            .expect("entry");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(!diagnostic.contains("host priority: "), "{diagnostic}");
        assert_eq!(
            fs::read_to_string(&record).expect("record"),
            "BelowNormal 1:alpha:10",
            "{inherited}"
        );
    }
}

/// Answers only as the entered program of the priority test.
/// ´claim:superloop:windows-entered-fixture-records-its-priority-and-marker´
/// ´test:integration:windows-entered-priority-fixture´
#[test]
fn windows_entered_priority_fixture() {
    if let Ok(mut record) = fs::OpenOptions::new().write(true).open(PRIORITY) {
        let class = process::priority().expect("priority class");
        let marker = std::env::var(MARKER_ENV).unwrap_or_default();
        write!(record, "{class:?} {marker}").expect("record");
    }
}

/// ´claim:superloop:windows-bridge-install-refuses-a-running-copy-and-keeps-it´
/// ´test:integration:windows-bridge-install-keeps-a-running-copy´
#[test]
fn windows_bridge_install_keeps_a_running_copy() {
    let root = tempfile::tempdir().expect("fixture root");
    let registry = registry(root.path(), "alpha");
    let destination = root.path().join("libexec");
    fs::create_dir(&destination).expect("destination");
    let running = destination.join("alpha-gpg.exe");
    fs::copy(std::env::current_exe().expect("test executable"), &running).expect("other program");
    let before = fs::read(&running).expect("other program");
    let mut child = Command::new(&running)
        .args(["--exact", "windows_running_copy_fixture", "--nocapture"])
        .env(HOLD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("running copy");
    let output = install(root.path(), &registry, &destination);
    drop(child.stdin.take());
    assert!(child.wait().expect("running copy").success());
    let diagnostic = refusal(&output);
    assert!(diagnostic.contains(": bridge-in-use: "), "{diagnostic}");
    assert!(fs::read(&running).expect("kept program") == before);
    assert_eq!(names(&destination), ["alpha-gpg.exe"]);
    // The refusal came from the running program alone.
    assert_eq!(
        installed(&install(root.path(), &registry, &destination))["changed"],
        2
    );
}

/// Runs until its standard input ends, only as the copy started above.
/// ´claim:superloop:windows-running-copy-fixture-runs-until-its-input-ends´
/// ´test:integration:windows-running-copy-fixture´
#[test]
fn windows_running_copy_fixture() {
    if std::env::var_os(HOLD).is_some() {
        std::io::stdin()
            .read_to_end(&mut Vec::new())
            .expect("end of input");
    }
}

/// ´claim:superloop:windows-bridge-install-input-refusals-create-nothing´
/// ´test:integration:windows-bridge-install-refuses-before-creating-anything´
#[test]
fn windows_bridge_install_refuses_before_creating_anything() {
    let root = tempfile::tempdir().expect("fixture root");
    let destination = root.path().join("libexec");
    let absent = root.path().join("absent.toml");
    // The registry is absent, so the refusal of a stage precedes its reading.
    let staged = superloop(root.path())
        .arg("_install-bridges")
        .args([&absent, &destination])
        .env("DESTDIR", root.path().join("stage"))
        .output()
        .expect("staged installation");
    assert_eq!(
        refusal(&staged),
        "host-unsupported: _install-bridges requires staged-destination\n"
    );
    let unread = refusal(&install(root.path(), &absent, &destination));
    assert!(
        unread.starts_with("superloop bridges: could not read loop registry: "),
        "{unread}"
    );
    // The long name fits one component itself and exceeds it with the suffix.
    for (name, reason) in [
        ("con".to_owned(), "reserved for a device"),
        ("a".repeat(250), "exceeds 255 UTF-16 units"),
    ] {
        let diagnostic = refusal(&install(
            root.path(),
            &registry(root.path(), &name),
            &destination,
        ));
        assert!(
            diagnostic.contains("name-not-representable: ") && diagnostic.contains(reason),
            "{diagnostic}"
        );
    }
    let registry = registry(root.path(), "alpha");
    assert_eq!(
        refusal(&install(root.path(), &registry, Path::new("libexec"))),
        "superloop bridges: private directory must be absolute\n"
    );
    assert_eq!(names(root.path()), ["registry.toml"]);
}

/// ´claim:superloop:windows-bridge-install-refuses-redirected-and-occupied-destinations´
/// ´test:integration:windows-bridge-install-refuses-redirected-destinations´
#[test]
fn windows_bridge_install_refuses_redirected_destinations() {
    let root = tempfile::tempdir().expect("fixture root");
    let registry = registry(root.path(), "alpha");
    let elsewhere = root.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("link target");
    let link = root.path().join("link");
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .args([&link, &elsewhere])
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
    for destination in [link.clone(), link.join("below")] {
        let diagnostic = refusal(&install(root.path(), &registry, &destination));
        assert!(diagnostic.contains("reparse point"), "{diagnostic}");
    }
    assert_eq!(names(&elsewhere), [""; 0]);
    let occupied = root.path().join("libexec");
    fs::create_dir_all(occupied.join("alpha-gpg.exe")).expect("directory at a bridge name");
    let diagnostic = refusal(&install(root.path(), &registry, &occupied));
    assert!(
        diagnostic.contains("a file where a directory is required, or the reverse"),
        "{diagnostic}"
    );
    assert_eq!(names(&occupied), ["alpha-gpg.exe"]);
}

/// ´claim:superloop:windows-account-passes-the-call-but-no-inherited-stop-event´
/// ´test:integration:windows-account-passes-arguments-streams-and-environment´
#[test]
fn windows_account_passes_arguments_streams_and_environment() {
    let root = tempfile::tempdir().expect("fixture root");
    let record = root.path().join("record");
    let mut input = tempfile::tempfile().expect("input");
    input.write_all(b"key line\n").expect("input");
    std::io::Seek::rewind(&mut input).expect("input start");
    // The double takes its first word as its exact name; the rest is test data.
    let words = [
        "windows_account_helper_fixture",
        "--exact",
        "--nocapture",
        "two words",
        r#"quo"te"#,
        r"trailing slash\",
        r#"both\" ends\\"#,
        "",
        "%PATH%",
        "caf\u{e9}",
    ];
    let output = superloop(root.path())
        .arg("account")
        .args(words)
        .env(
            "SUPERLOOP_ACCOUNT_BIN",
            std::env::current_exe().expect("test executable"),
        )
        .env(RECORD, &record)
        // An invented handle value of another process, which must not reach the helper.
        .env(STOP_EVENT_ENV, "4")
        .stdin(input)
        .output()
        .expect("account");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("helper output"),
        "{output:?}"
    );
    assert_eq!(output.stderr, b"helper diagnostic\n");
    let mut expected = words.join("\n");
    expected.push_str("\nkey line\n");
    assert_eq!(fs::read_to_string(record).expect("record"), expected);
}

/// Answers only as the helper double of the delegation test.
/// ´claim:superloop:windows-account-helper-fixture-records-its-call´
/// ´test:integration:windows-account-helper-fixture´
#[test]
fn windows_account_helper_fixture() {
    let Some(record) = std::env::var_os(RECORD) else {
        return;
    };
    assert_eq!(std::env::var_os(STOP_EVENT_ENV), None);
    let mut call = std::env::args().skip(1).collect::<Vec<_>>().join("\n");
    call.push('\n');
    std::io::stdin()
        .read_to_string(&mut call)
        .expect("helper input");
    fs::write(record, call).expect("record");
    writeln!(std::io::stdout(), "helper output").expect("output");
    writeln!(std::io::stderr(), "helper diagnostic").expect("diagnostic");
}

/// The inner half runs with a console of its own, so the outcome does not depend on
/// the caller's terminal.
/// ´claim:superloop:windows-account-refuses-a-terminal-on-any-standard-stream-before-its-helper´
/// ´test:integration:windows-account-refuses-a-terminal-before-its-helper´
#[test]
fn windows_account_refuses_a_terminal_before_its_helper() {
    if std::env::var_os(CONSOLE).is_none() {
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "windows_account_refuses_a_terminal_before_its_helper",
            ])
            .env(CONSOLE, "1")
            .creation_flags(NO_WINDOW)
            .stdin(Stdio::null())
            .output()
            .expect("inner test");
        assert!(output.status.success(), "{output:?}");
        return;
    }
    let root = tempfile::tempdir().expect("fixture root");
    let console = |name: &str| {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .expect("console")
    };
    let call = || {
        let mut command = superloop(root.path());
        command
            .args(["account", "/D", "/C", "echo ran> effect"])
            .env("SUPERLOOP_ACCOUNT_BIN", interpreter());
        command
    };
    let named = "host-unsupported: account requires foreground-console\n";
    let input = call().stdin(console("CONIN$")).output().expect("input");
    assert_eq!(refusal(&input), named);
    let output = call().stdout(console("CONOUT$")).output().expect("output");
    assert_eq!(refusal(&output), named);
    // The diagnostic goes to the console here, so only the status is visible.
    let diagnostics = call().stderr(console("CONOUT$")).output().expect("error");
    assert_eq!(diagnostics.status.code(), Some(2), "{diagnostics:?}");
    // The refusal precedes the setting, so a missing one changes nothing.
    let unset = call()
        .env_remove("SUPERLOOP_ACCOUNT_BIN")
        .stdin(console("CONIN$"))
        .output()
        .expect("unset helper");
    assert_eq!(refusal(&unset), named);
    assert_eq!(names(root.path()), [""; 0]);
    // The attached console alone is no reason: the same call runs when redirected.
    let redirected = call().output().expect("redirected");
    assert_eq!(redirected.status.code(), Some(0), "{redirected:?}");
    assert_eq!(names(root.path()), ["effect"]);
}

/// The command interpreter of the system, as a helper with a chosen status.
fn interpreter() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join(r"System32\cmd.exe")
}

/// ´claim:superloop:windows-account-ends-with-every-bit-of-the-helper-status´
/// ´test:integration:windows-account-returns-the-helper-status´
#[test]
fn windows_account_returns_the_helper_status() {
    let root = tempfile::tempdir().expect("fixture root");
    let run = |status: i32| {
        let script = format!("echo out& echo err>&2& exit {status}");
        superloop(root.path())
            .args(["account", "/D", "/C", &script])
            .env("SUPERLOOP_ACCOUNT_BIN", interpreter())
            .output()
            .expect("account")
    };
    // The low byte of 256 and 65536 is zero, which must not read as a success. The last
    // value is the host's code of an access violation.
    for status in [0, 7, 255, 256, 65536, ACCESS_VIOLATION] {
        let output = run(status);
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(output.stdout, b"out\r\n", "{status}");
        assert_eq!(output.stderr, b"err\r\n", "{status}");
    }
}

/// ´claim:superloop:windows-account-refuses-a-helper-that-is-no-absolute-executable-file´
/// ´test:integration:windows-account-refuses-a-wrong-helper-setting´
#[test]
fn windows_account_refuses_a_wrong_helper_setting() {
    let root = tempfile::tempdir().expect("fixture root");
    let run = |helper: &OsStr| {
        let output = superloop(root.path())
            .args(["account", "keygen"])
            .env("SUPERLOOP_ACCOUNT_BIN", helper)
            .output()
            .expect("account");
        refusal(&output)
    };
    // The relative name exists below the working directory of the entry.
    fs::copy(
        env!("CARGO_BIN_EXE_superloop"),
        root.path().join("helper.exe"),
    )
    .expect("helper");
    assert_eq!(
        run(OsStr::new("helper.exe")),
        "superloop: SUPERLOOP_ACCOUNT_BIN must name the configured absolute private account helper\n"
    );
    let effect = root.path().join("effect");
    for name in ["helper.cmd", "helper.bat"] {
        let script = root.path().join(name);
        fs::write(&script, format!("@echo ran> \"{}\"\r\n", effect.display())).expect("script");
        let diagnostic = run(script.as_os_str());
        assert!(
            diagnostic.contains("must name a regular .exe file that is no link: "),
            "{diagnostic}"
        );
    }
    let directory = root.path().join("directory.exe");
    fs::create_dir(&directory).expect("directory");
    let diagnostic = run(directory.as_os_str());
    assert!(
        diagnostic.contains("must name a regular .exe file"),
        "{diagnostic}"
    );
    let text = root.path().join("text.exe");
    fs::write(&text, "no program").expect("text");
    let diagnostic = run(text.as_os_str());
    assert!(
        diagnostic.contains("is no executable image"),
        "{diagnostic}"
    );
    let absent = root.path().join("absent.exe");
    let diagnostic = run(absent.as_os_str());
    assert!(
        diagnostic.starts_with(&format!(
            "superloop: SUPERLOOP_ACCOUNT_BIN {}: ",
            absent.display()
        )),
        "{diagnostic}"
    );
    assert!(!effect.exists());
}

/// ´claim:superloop:windows-account-refuses-a-symbolic-link-as-its-helper´
/// ´test:integration:windows-account-refuses-a-linked-helper´
#[test]
fn windows_account_refuses_a_linked_helper() {
    let root = tempfile::tempdir().expect("fixture root");
    let link = root.path().join("linked.exe");
    if let Err(error) = std::os::windows::fs::symlink_file(interpreter(), &link) {
        writeln!(
            std::io::stderr(),
            "SKIP windows_account_refuses_a_linked_helper: {error}"
        )
        .expect("named skip is printed");
        return;
    }
    let output = superloop(root.path())
        .args(["account", "/D", "/C", "exit", "0"])
        .env("SUPERLOOP_ACCOUNT_BIN", &link)
        .output()
        .expect("account");
    assert_eq!(
        refusal(&output),
        format!(
            "superloop: SUPERLOOP_ACCOUNT_BIN must name a regular .exe file that is no link: {}\n",
            link.display()
        )
    );
}
