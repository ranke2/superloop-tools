//! `enter`, `provision`, `run-bridge` and both driver starts on Windows, without an
//! installed entry service.
//!
//! Every case runs in a child process whose profile folder is a fixture and whose
//! standard input is no terminal, because the entry reads both from its process.
#![cfg(windows)]

use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use loop_home::{
    CommandOutput, CommandSpec, EntryPlan, ProcessRunner, RunError, Runner, enter_loop_entry,
    entry_listing, load_registry, private_home, require_entry_service,
};
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::process::program_files_directory;

const FIXTURE: &str = "LOOP_HOME_ENTRY_FIXTURE";
/// Place of the installed entry program below the program folder.
const INSTALLED: &str = "superloop-entry/superloop-entry.exe";
const REGISTRY: &str = r#"namespace = "org.superloop-tools.loophome.registry"
version = [1, 0, 0]
loops = [
  { name = "alpha", launch = "work", boundary = "owner" },
  { name = "beta", launch = "work", boundary = "entry-service" },
  { name = "gamma", launch = "work", boundary = "lock" },
]
"#;

struct Profile(PathBuf);

impl Drop for Profile {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// Whether this machine has the installed entry program. No environment hides it, so a case
/// that rests on its absence leaves that part out here and never enters a real loop.
fn installed() -> bool {
    let programs = program_files_directory().expect("program folder");
    programs.join(INSTALLED).exists()
}

/// Whether this process is the child of a case. Otherwise run the case as a child.
///
/// The child's environment names a program folder with a decoy of the entry program. Whoever
/// followed it would refuse the decoy as `program-folder-refused`, because the owner can
/// replace it.
fn in_fixture(test: &str) -> bool {
    if std::env::var_os(FIXTURE).is_some() {
        return true;
    }
    let profile = Profile(std::env::temp_dir().join(format!("{test}-{}", std::process::id())));
    for folder in ["", ".var", ".cache", ".config", "programs"] {
        std::fs::create_dir(profile.0.join(folder)).expect("profile fixture");
    }
    std::fs::write(profile.0.join("registry.toml"), REGISTRY).expect("registry fixture");
    let decoy = profile.0.join("programs").join(INSTALLED);
    std::fs::create_dir(decoy.parent().expect("folder")).expect("decoy folder");
    std::fs::write(decoy, "").expect("decoy program");
    let caller = std::env::var_os("PATH").unwrap_or_default();
    let search = std::iter::once(profile.0.join("programs")).chain(std::env::split_paths(&caller));
    let search = std::env::join_paths(search).expect("search path");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture"])
        .env(FIXTURE, "1")
        .env("USERPROFILE", &profile.0)
        .env("ProgramFiles", profile.0.join("programs"))
        // The host copies this value over the other one at every start.
        .env("ProgramW6432", profile.0.join("programs"))
        .env("ENTER_LOOP_REGISTRY", profile.0.join("registry.toml"))
        .env("PATH", search)
        .current_dir(&profile.0)
        .output()
        .expect("fixture process");
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    false
}

fn superloop(argv0: &str, arguments: &[&str]) -> (u8, String, String) {
    let (mut output, mut error) = (Vec::new(), Vec::new());
    let status = enter_loop_entry(
        OsStr::new(argv0),
        arguments,
        &mut ProcessRunner,
        &mut output,
        &mut error,
        &mut |_, _| None,
    );
    let text = |bytes| String::from_utf8(bytes).expect("UTF-8 output");
    (status, text(output), text(error))
}

/// The fixture profile, in the case's child only.
fn profile() -> PathBuf {
    std::env::home_dir().expect("fixture profile")
}

/// Values of the variables that `set` wrote to a file.
fn written(path: &Path) -> impl Fn(&str) -> Option<String> + use<> {
    let bytes = std::fs::read(path).expect("environment of the command");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    move |name| {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(found, _)| *found == name)
            .map(|(_, value)| value.to_owned())
    }
}

/// ´claim:loophome:a-windows-owner-entry-passes-code-and-working-folder-with-its-own-environment´
/// ´test:integration:windows-owner-entry-passes-code-folder-and-environment´
#[test]
fn windows_owner_entry_passes_code_folder_and_environment() {
    if !in_fixture("windows_owner_entry_passes_code_folder_and_environment") {
        return;
    }
    let (status, _, error) = superloop(
        "superloop",
        &["enter", "alpha", "--", "cmd", "/d", "/c", "set>set.txt"],
    );
    assert_eq!(status, 0, "{error}");
    assert_eq!(error.matches("nothing separates this loop").count(), 1);
    let last = error.lines().last().expect("report");
    assert!(
        last.starts_with("ENTER-REPORT loop=alpha boundary=owner exit=0 wall=")
            && last.ends_with(" corrected=0")
            && !last.contains(" created=0 "),
        "{error}"
    );
    // The file lies in the caller's working folder.
    let value = written(&profile().join("set.txt"));
    let home = value("USERPROFILE").expect("entered home");
    assert!(home.ends_with(r"\.var\loops\alpha\private"), "{home}");
    assert_eq!(value("USER").as_deref(), Some("alpha"));
    for absent in [FIXTURE, "ProgramFiles", "GH_CONFIG_DIR"] {
        assert_eq!(value(absent), None, "{absent}");
    }
    // The loop has no custody. Its key ring is named all the same and stays absent.
    let ring = value("GNUPGHOME").expect("key ring");
    assert!(
        ring.ends_with(r"\.config\loops\alpha\private\gpg"),
        "{ring}"
    );
    assert!(!Path::new(&ring).exists());

    let exit = |code: &str| {
        superloop(
            "superloop",
            &[
                "--json", "enter", "alpha", "--", "cmd", "/d", "/c", "exit", code,
            ],
        )
    };
    for (code, expected) in [("7", 7), ("300", 1)] {
        let (status, _, error) = exit(code);
        assert_eq!(status, expected, "{error}");
        let last = error.lines().last().expect("report");
        assert!(
            last.starts_with(&format!(
                "{{\"loop\":\"alpha\",\"boundary\":\"owner\",\"exit\":{code},\"wall_seconds\":"
            )) && last.ends_with(",\"created\":0,\"corrected\":0}"),
            "{error}"
        );
    }
}

/// The key ring program is a copy of the command interpreter, which shows its own
/// environment and tries to move a folder that the entry holds.
///
/// ´claim:loophome:a-windows-key-bridge-requires-complete-custody-and-holds-its-folder´
/// ´test:integration:windows-owner-entry-holds-custody-and-runs-the-key-bridge´
#[test]
fn windows_owner_entry_holds_custody_and_runs_the_key_bridge() {
    if !in_fixture("windows_owner_entry_holds_custody_and_runs_the_key_bridge") {
        return;
    }
    let system = PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"));
    let bridge = profile().join("programs/gpg.exe");
    std::fs::copy(system.join("System32/cmd.exe"), bridge).expect("bridge program");
    let tier = profile().join(".config/loops/alpha/private");
    let ring = tier.join("gpg");
    std::fs::create_dir_all(&ring).expect("key ring");
    let gpg = |command: &str| superloop("alpha-gpg.exe", &["/d", "/c", command]);

    let (status, _, error) = gpg("echo.>started");
    assert_eq!(status, 2, "{error}");
    assert!(
        error.starts_with("ssh-custody-absent: ") && error.lines().count() == 1,
        "{error}"
    );
    let mut loops = std::fs::read_dir(profile().join(".var")).expect("class root");
    assert!(loops.next().is_none(), "nothing precedes the refusal");

    // The folder has the rule of its parent, and a correction would not reach the file.
    std::fs::create_dir(tier.join("ssh")).expect("client folder");
    std::fs::write(ring.join("ring"), "").expect("key file");
    let (status, _, error) = gpg("echo.>started");
    assert_eq!(status, 2, "{error}");
    assert!(
        error.contains("content ring would keep its own rule"),
        "{error}"
    );
    assert!(!profile().join("started").exists());

    std::fs::remove_file(ring.join("ring")).expect("empty key ring");
    let (status, _, error) = gpg("set>set.txt&exit 4");
    assert_eq!(status, 4, "{error}");
    let value = written(&profile().join("set.txt"));
    for (name, end) in [("GNUPGHOME", "gpg"), ("GH_CONFIG_DIR", "gh")] {
        let folder = value(name).expect(name);
        assert!(
            folder.ends_with(&format!(r"\.config\loops\alpha\private\{end}")),
            "{folder}"
        );
        assert!(Path::new(&folder).is_dir(), "{folder}");
    }

    let (status, _, error) = gpg(r"ren .config\loops\alpha\private\gpg moved");
    assert_eq!(status, 1, "{error}");
    assert!(ring.is_dir() && !tier.join("moved").exists());
}

/// ´claim:loophome:a-repeated-windows-owner-provision-changes-nothing´
/// ´test:integration:windows-owner-provision-repeats-without-change´
#[test]
fn windows_owner_provision_repeats_without_change() {
    if !in_fixture("windows_owner_provision_repeats_without_change") {
        return;
    }
    let (status, _, error) = superloop("superloop", &["provision", "alpha"]);
    assert_eq!(status, 0, "{error}");
    assert!(!error.contains(" created=0 "), "{error}");
    assert!(
        profile()
            .join(".var/loops/alpha/private/.local/bin")
            .is_dir()
    );
    let (status, _, error) = superloop("superloop", &["provision", "alpha"]);
    assert_eq!(status, 0, "{error}");
    assert!(error.ends_with(" created=0 corrected=0\n"), "{error}");
}

/// Without its program neither boundary falls back to a weaker one.
///
/// ´claim:loophome:a-refused-windows-entry-starts-and-creates-nothing´
/// ´test:integration:windows-refused-entries-start-and-create-nothing´
#[test]
fn windows_refused_entries_start_and_create_nothing() {
    if !in_fixture("windows_refused_entries_start_and_create_nothing") {
        return;
    }
    let command = ["--", "cmd", "/d", "/c", "echo.>started"];
    let enter = |name| [&["enter", name][..], &command].concat();
    for (argv0, arguments, message) in [
        (
            "superloop",
            enter("beta"),
            "host-unsupported: enter requires the entry service\n",
        ),
        (
            "superloop",
            vec!["provision", "beta"],
            "host-unsupported: provision requires the entry service\n",
        ),
        (
            "superloop",
            enter("gamma"),
            "host-unsupported: enter requires the entry program beside superloop\n",
        ),
        (
            "superloop",
            vec!["verify", "beta"],
            "host-unsupported: verify requires the entry service\n",
        ),
        (
            "superloop",
            vec!["verify", "gamma"],
            "host-unsupported: verify requires the entry program beside superloop\n",
        ),
        ("superloop", enter("delta"), "unknown loop: delta\n"),
        (
            "superloop",
            vec!["enter", "alpha", "--", "no-such-program"],
            "entry-program-absent: the entry's search path holds no no-such-program.exe\n",
        ),
        (
            "alpha-ssh.exe",
            vec!["host"],
            "unmeasured-combination: run-bridge ssh requires a client confined to the loop's keys\n",
        ),
    ] {
        if arguments.contains(&"beta") && installed() {
            continue;
        }
        assert_eq!(
            superloop(argv0, &arguments),
            (2, String::new(), message.to_owned()),
            "{arguments:?}"
        );
    }
    let (status, _, error) = superloop("alpha-gpg.exe", &["--version"]);
    assert_eq!(status, 2);
    assert!(error.starts_with("gpg-keyring-absent: "), "{error}");
    let entries = std::fs::read_dir(profile()).expect("profile").count();
    assert_eq!(entries, 5, "the fixture's own entries alone");
    for class in [".var", ".cache", ".config"] {
        let mut content = std::fs::read_dir(profile().join(class)).expect("class root");
        assert!(content.next().is_none(), "{class}");
    }
}

/// States what an entered process with the planned environment would. The test program
/// itself does not know the private word.
struct Probed;

impl Runner for Probed {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        panic!("verify started {request:?}");
    }

    fn run_entry(&mut self, plan: &EntryPlan) -> Result<CommandOutput, RunError> {
        let folders = profile();
        let folders = folders.to_str().expect("path text");
        assert_eq!(
            plan.command.argv[1..],
            ["_verify-probe", "alpha", "owner", folders]
        );
        let env = plan
            .environment
            .iter()
            .map(|(name, value)| [name, value].map(|text| text.to_str().expect("text").to_owned()))
            .map(|[name, value]| (name, Value::from(value)))
            .collect::<serde_json::Map<_, _>>();
        let statement = json!({
            "custody": {},
            "env_drift": null,
            "group_mark": "not-declared",
            "home": env["USERPROFILE"],
            "private": "readable",
            "roots": null,
            "env": env,
        });
        Ok(CommandOutput {
            status: 0,
            stdout: format!("{statement}\n").into_bytes(),
            stderr: Vec::new(),
            wall: std::time::Duration::ZERO,
        })
    }
}

/// ´claim:loophome:windows-verify-reports-an-owner-loop-as-it-is-and-changes-nothing´
/// ´test:integration:windows-verify-reports-an-owner-loop-and-changes-nothing´
#[test]
fn windows_verify_reports_an_owner_loop_and_changes_nothing() {
    if !in_fixture("windows_verify_reports_an_owner_loop_and_changes_nothing") {
        return;
    }
    let verify = || {
        let (mut output, mut error) = (Vec::new(), Vec::new());
        let status = enter_loop_entry(
            OsStr::new("superloop"),
            ["verify", "alpha"],
            &mut Probed,
            &mut output,
            &mut error,
            &mut |name, _| panic!("verify changed the priority of {name}"),
        );
        let error = String::from_utf8(error).expect("UTF-8 report");
        let report: Value = serde_json::from_slice(&output).expect(&error);
        (status, report, error)
    };
    let (status, report, error) = verify();
    assert_eq!(status, 3, "{error}");
    assert_eq!(report["probe"]["made"], false);
    assert_eq!(report["env"], Value::Null);
    assert!(
        error.starts_with("ENTER-REPORT loop=alpha boundary=owner exit=3 wall=")
            && error.ends_with(&format!(
                " would_create={} would_correct=0\n",
                report["would_create"]
            )),
        "{error}"
    );
    for class in [".var", ".cache", ".config"] {
        let mut content = std::fs::read_dir(profile().join(class)).expect("class root");
        assert!(content.next().is_none(), "{class}");
    }

    let (status, _, error) = superloop("superloop", &["provision", "alpha"]);
    assert_eq!(status, 0, "{error}");
    let (status, report, error) = verify();
    assert_eq!(status, 0, "{error}");
    assert_eq!(report["probe"], json!({"made": true}));
    assert_eq!(report["boundary"], "owner");
    assert_eq!(report["separation"], "none");
    assert_eq!(report["group_mark"], "not-declared");
    assert_eq!(report["env_drift"], json!([]));
    assert_eq!(report["registry_drift"], Value::Null);
    let private = profile().join(".var/loops/alpha/private");
    let content = std::fs::read_dir(private).expect("private folder").count();
    assert_eq!(content, 3, "the folders of the preparation alone");

    let absent = profile().join("absent");
    let row = format!("\"owner\", runs_root = '{}'", absent.display());
    let registry = REGISTRY.replace("\"owner\"", &row);
    std::fs::write(profile().join("registry.toml"), registry).expect("registry fixture");
    // This runner would start the test program, whose answer is no statement.
    let (status, output, error) = superloop("superloop", &["verify", "alpha"]);
    assert_eq!((status, output.as_str()), (1, ""), "{error}");
    assert!(error.starts_with("runs_root for loop alpha "), "{error}");
}

/// The host names the program folder, so the decoy in the environment's one is never asked.
///
/// ´claim:loophome:the-windows-service-question-refuses-without-an-installed-entry-program´
/// ´test:integration:windows-service-question-refuses-an-absent-program´
#[test]
fn windows_service_question_refuses_an_absent_program() {
    if !in_fixture("windows_service_question_refuses_an_absent_program") {
        return;
    }
    let answer = require_entry_service("install-door");
    if installed() {
        assert!(!format!("{answer:?}").contains("program-folder-refused"));
        return;
    }
    let refusal = answer.expect_err("no installed program");
    assert_eq!(refusal.status(), 2);
    assert_eq!(
        refusal.message(),
        "identity-strength-insufficient: install-door requires the entry service: host-unsupported: superloop-entry status requires the installed entry program"
    );
}

/// The profile holds a letter under the service loop's name, which is not its mail.
///
/// ´claim:loophome:a-windows-service-loop-without-its-entry-program-has-no-home-and-stops-no-other-loop´
/// ´test:integration:windows-service-home-refuses-an-absent-program´
#[test]
fn windows_service_home_refuses_an_absent_program() {
    if !in_fixture("windows_service_home_refuses_an_absent_program") {
        return;
    }
    let registry = load_registry(&profile().join("registry.toml")).expect("registry");
    let rows = registry.rows(&profile());
    let [owner, service, lock] = rows.as_slice() else {
        panic!("three loops: {rows:?}");
    };
    let inbox = service.home.join("mail/inbox");
    std::fs::create_dir_all(inbox.join("letter")).expect("letter in the profile");
    if !installed() {
        let message = "host-unsupported: private-home requires the entry service";
        let refusal = private_home(service, &mut ProcessRunner).expect_err("no installed program");
        assert_eq!((refusal.status(), refusal.message()), (2, message));
        let listed = entry_listing::run(&profile(), &service.name, &inbox);
        assert_eq!(listed.expect_err("no installed program"), message);
    }
    for row in [owner, lock] {
        assert_eq!(
            private_home(row, &mut ProcessRunner).as_ref(),
            Ok(&row.home)
        );
    }
    let (status, _, error) = superloop("superloop", &["enter", "alpha", "--", "cmd", "/d", "/c"]);
    assert_eq!(status, 0, "{error}");
}

/// ´claim:loophome:the-windows-verification-word-states-its-own-process-and-takes-exact-words´
/// ´test:integration:windows-verify-word-measures-its-own-process´
#[test]
fn windows_verify_word_measures_its_own_process() {
    if !in_fixture("windows_verify_word_measures_its_own_process") {
        return;
    }
    let folders = profile();
    let folders = folders.to_str().expect("path text");

    for (boundary, mark, roots) in [
        ("owner", "not-declared", false),
        ("lock", "not-declared", true),
        ("entry-service", "absent", true),
    ] {
        let words = ["_verify-probe", "alpha", boundary, folders];
        let (status, output, error) = superloop("superloop", &words);
        assert_eq!((status, error.as_str()), (0, ""));
        let statement: Value = serde_json::from_str(&output).expect("one object");
        assert_eq!(statement["home"], folders);
        assert_eq!(statement["private"], "readable");
        assert_eq!(statement["group_mark"], mark);
        assert_eq!(statement["env"][FIXTURE], "1");
        assert_eq!(statement["roots"].is_object(), roots, "{boundary}");
    }
    // The entry service bounds the names of its loops below the registry's bound.
    let long = "a".repeat(65);
    let words = ["_verify-probe", &long, "entry-service", folders];
    let (status, output, error) = superloop("superloop", &words);
    assert_eq!((status, output.as_str()), (2, ""));
    assert!(error.starts_with("name-not-representable: "), "{error}");
    for words in [
        &["_verify-probe"][..],
        &["_verify-probe", "alpha", "service", folders],
        &["_verify-probe", "alpha", "lock", "area"],
        &["_verify-probe", "alpha", "lock", folders, "more"],
    ] {
        assert_eq!(
            superloop("superloop", words),
            (
                2,
                String::new(),
                "usage: superloop _verify-probe NAME BOUNDARY FOLDERS\n".to_owned()
            )
        );
    }
}

/// The half inside takes the area of its loop alone and compares the entered boundary.
///
/// ´claim:loophome:the-entered-windows-half-accepts-only-its-own-area-and-boundary´
/// ´test:integration:windows-entered-half-keeps-the-loop-inside-its-area´
#[test]
fn windows_entered_half_keeps_the_loop_inside_its_area() {
    if !in_fixture("windows_entered_half_keeps_the_loop_inside_its_area") {
        return;
    }
    let area = profile().join(".var/loops/gamma");
    let foreign = profile().join("foreign");
    let report = profile().join("report");
    std::fs::write(&report, "").expect("report");
    let half_in = |area: &Path, boundary: &str, words: &[&str]| {
        let place = [area, &report].map(|path| path.to_str().expect("path text"));
        let front = ["_enter-area", place[0], place[1], boundary];
        // The name of a bridge must not turn the inner words into its arguments.
        superloop("alpha-gpg.exe", &[&front, words].concat())
    };
    let half = |words: &[&str]| half_in(&area, "lock", words);
    let command = |tail| ["enter", "gamma", "--", "cmd", "/d", "/c", tail];
    let (status, _, error) = half(&command("exit 5"));
    assert_eq!(status, 2);
    assert!(error.starts_with("area-absent: "), "{error}");

    std::fs::create_dir_all(&area).expect("area");
    std::fs::create_dir(&foreign).expect("foreign folder");
    let (status, _, error) = half_in(&foreign, "lock", &command("echo.>started"));
    assert_eq!(status, 2);
    assert!(error.starts_with("entry-area-mismatch: "), "{error}");
    let (status, _, error) = half_in(&area, "entry-service", &command("echo.>started"));
    assert_eq!(status, 2);
    assert_eq!(
        error,
        "entry-boundary-changed: loop gamma was entered with entry-service, its registry row names lock\n"
    );
    if !installed() {
        let words = ["enter", "beta", "--", "cmd"];
        let (status, _, error) = half_in(&foreign, "entry-service", &words);
        assert_eq!(status, 2);
        assert_eq!(
            error,
            "host-unsupported: enter requires the entry service\n"
        );
    }
    for folder in [&foreign, &area] {
        let mut content = std::fs::read_dir(folder).expect("folder");
        assert!(content.next().is_none(), "{}", folder.display());
    }
    assert!(!profile().join("started").exists());
    assert_eq!(std::fs::read(&report).expect("report"), b"");

    let (status, _, error) = half(&command("set>set.txt&exit 5"));
    assert_eq!((status, error.as_str()), (5, ""));
    let stated = std::fs::read_to_string(&report).expect("report");
    assert!(
        stated.ends_with(" 5") && !stated.starts_with("0 "),
        "{stated}"
    );
    let value = written(&profile().join("set.txt"));
    for (name, end) in [
        ("USERPROFILE", r"\gamma\private"),
        ("TEMP", r"\gamma\.cache\loops\gamma\tmp\files"),
    ] {
        let found = value(name).expect(name);
        assert!(found.ends_with(end), "{found}");
    }
    let mut cache = std::fs::read_dir(profile().join(".cache")).expect("class root");
    assert!(cache.next().is_none(), "the loop's cache lies in its area");

    let (status, _, error) = half(&["enter", "alpha", "--", "cmd"]);
    assert_eq!(status, 2);
    assert_eq!(error, "_enter-area: loop alpha has no area\n");
    for (area, boundary) in [(Path::new("area"), "lock"), (&area, "enter")] {
        let (status, _, error) = half_in(area, boundary, &["provision", "gamma"]);
        assert_eq!(status, 2);
        assert_eq!(
            error,
            "usage: superloop _enter-area AREA REPORT BOUNDARY COMMAND...\n"
        );
    }
}

/// Give every loop of the fixture a driver, which is a copy of the command interpreter.
/// It reads past the driver's own words to its options and returns the driver's path.
fn drivers() -> String {
    let owner_only = || AccessPolicy::owner_only(Principal::current().expect("own identity"));
    let held = |path: &Path| Dir::open_root(path.parent().expect("parent")).expect("held parent");
    let folder = |relative: &str| {
        let path = profile().join(relative);
        let name = path.file_name().expect("name");
        create_dir_with(&held(&path), name, &owner_only()).expect("private folder");
    };
    let file = |relative: &str, content: &str| {
        let path = profile().join(relative);
        let name = path.file_name().expect("name");
        create_new_with(&held(&path), name, &owner_only())
            .expect("private file")
            .write_all(content.as_bytes())
            .expect("content");
    };
    let system = PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"));
    let driver = profile().join(r"programs\driver.exe");
    std::fs::copy(system.join("System32/cmd.exe"), &driver).expect("driver program");
    let driver = driver.into_os_string().into_string().expect("path text");
    let runs = profile().join("runs").display().to_string();
    for relative in ["runs", "runs/R", "R", ".cache/tmp", ".config/loops"] {
        folder(relative);
    }
    let vendors = format!("backend_argv.codex = ['{driver}']\n");
    file(".config/loops/host-workers.toml", &vendors);
    file(
        ".config/loops/allocations.toml",
        "[alpha]\nworkers = ['build-1']\n[beta]\nworkers = ['build-2']\n[gamma]\nworkers = ['build-3']\n",
    );
    folder(".config/loops/alpha");
    folder(".config/loops/alpha/codex");
    file(
        ".config/loops/alpha/workers.toml",
        &format!(
            "driver_argv = ['{driver}', 'driver', 'start', '--backend', 'claude']\nruns_root = '{runs}'\n{vendors}"
        ),
    );
    let registry = REGISTRY.replace(
        r#"boundary = "owner""#,
        &format!(r#"boundary = "owner", runs_root = '{runs}'"#),
    );
    std::fs::write(profile().join("registry.toml"), registry).expect("registry");
    driver
}

/// ´claim:loophome:a-windows-host-driver-keeps-code-words-and-session-and-gets-lane-variables´
/// ´test:integration:windows-host-driver-passes-code-words-and-environment´
#[test]
fn windows_host_driver_passes_code_words_and_environment() {
    if !in_fixture("windows_host_driver_passes_code_words_and_environment") {
        return;
    }
    drivers();
    let start = |command: &str| {
        let words = ["driver-host", "alpha", "--backend", "codex", "--"];
        let tail = ["--ignore-pool", "-n", "step", "/d", "/c", command];
        superloop("superloop", &[&words[..], &tail].concat())
    };
    assert_eq!(
        start("set>set.txt & exit 7"),
        (7, String::new(), String::new())
    );
    let value = written(&profile().join("set.txt"));
    // The driver keeps the owner's session: this is no entry.
    assert_eq!(value(FIXTURE).as_deref(), Some("1"));
    for (name, place) in [
        ("USERPROFILE", ""),
        ("CODEX_HOME", r".config\loops\alpha\codex"),
        ("LANE_RUNS_ROOT", "runs"),
        ("TEMP", r".cache\tmp"),
        ("TMP", r".cache\tmp"),
        ("TMPDIR", r".cache\tmp"),
    ] {
        let found = value(name).expect(name);
        assert_eq!(Path::new(&found), profile().join(place), "{name}");
    }
    for absent in ["LANE_BOXED_RUNTIME", "LANE_RUN_DIR", "CLAUDE_CONFIG_DIR"] {
        assert_eq!(value(absent), None, "{absent}");
    }
    // The process status holds 8 bits, so a larger code is a plain failure.
    assert_eq!(start("exit 300").0, 1);
}

/// The words of one driver start in run `R`.
const fn launch_words<'a>(
    driver: &'a str,
    name: &'a str,
    run_dir: &'a str,
    command: &'a str,
) -> [&'a str; 13] {
    [
        "driver-launch",
        name,
        "R",
        "--driver-bin",
        driver,
        "--run-dir",
        run_dir,
        "--backend",
        "codex",
        "--",
        "/d",
        "/c",
        command,
    ]
}

/// ´claim:loophome:a-windows-driver-launch-admits-owner-loops-and-holds-the-run-directory´
/// ´test:integration:windows-driver-launch-enters-with-the-held-run´
#[test]
fn windows_driver_launch_enters_with_the_held_run() {
    if !in_fixture("windows_driver_launch_enters_with_the_held_run") {
        return;
    }
    let driver = drivers();
    let place = |relative: &str| profile().join(relative).display().to_string();
    let launch = |name: &str, run_dir: &str, command: &str| {
        superloop("superloop", &launch_words(&driver, name, run_dir, command))
    };
    let run_dir = place(r"runs\R");

    // Each refusal comes from one check, and nothing has been started or created.
    for (name, run_dir, message) in [
        (
            "alpha",
            place("R"),
            "run directory is outside the loop runs root",
        ),
        (
            "gamma",
            run_dir.clone(),
            "host-unsupported: driver-launch requires run-directories-outside-the-lock",
        ),
        (
            "beta",
            run_dir.clone(),
            "identity-strength-insufficient: loop beta declares entry-service; driver-launch requires the entry service: host-unsupported: superloop-entry status requires the installed entry program",
        ),
    ] {
        if name == "beta" && installed() {
            continue;
        }
        let (status, _, error) = launch(name, &run_dir, "echo.>started");
        assert_eq!(status, 2, "{error}");
        assert!(
            error.starts_with(message) && error.lines().count() == 1,
            "{error}"
        );
    }
    // The half inside an area repeats the check.
    let (area, report) = (profile().join(".var/loops/gamma"), place("report"));
    std::fs::create_dir_all(&area).expect("area");
    std::fs::write(&report, "").expect("report");
    let inner = launch_words(&driver, "gamma", &run_dir, "echo.>started");
    let front = [
        "_enter-area",
        area.to_str().expect("path text"),
        &report,
        "lock",
    ];
    let (status, _, error) = superloop("superloop", &[&front[..], &inner].concat());
    assert_eq!(status, 2, "{error}");
    assert!(
        error.contains("run-directories-outside-the-lock"),
        "{error}"
    );
    assert!(!profile().join("started").exists());
    std::fs::remove_dir_all(profile().join(".var/loops")).expect("unused area");

    let (status, _, error) = launch(
        "alpha",
        &run_dir,
        r"set>set.txt & ren runs\R moved & exit 7",
    );
    assert_eq!(status, 7, "{error}");
    let last = error.lines().last().expect("report");
    assert!(
        last.starts_with("ENTER-REPORT loop=alpha boundary=owner exit=7 "),
        "{error}"
    );
    assert!(Path::new(&run_dir).is_dir(), "the run directory is held");
    let value = written(&profile().join("set.txt"));
    for (name, expected) in [
        ("LANE_BOXED_RUNTIME", "1"),
        ("LANE_RUN_DIR", run_dir.as_str()),
        ("LANE_RUNS_ROOT", place("runs").as_str()),
        ("USERPROFILE", place(r".var\loops\alpha\private").as_str()),
    ] {
        assert_eq!(value(name).as_deref(), Some(expected), "{name}");
    }
    assert!(value("LANE_SETTINGS_EVIDENCE").is_some());
    assert_eq!(
        value(FIXTURE),
        None,
        "the entry has an environment of its own"
    );
}

/// ´claim:loophome:the-windows-inbox-word-distinguishes-empty-full-and-absent-folders´
/// ´test:integration:windows-inbox-word-tells-empty-full-and-absent´
#[test]
fn windows_inbox_word_tells_empty_full_and_absent() {
    let inbox =
        Profile(std::env::temp_dir().join(format!("loop-home-inbox-{}", std::process::id())));
    let path = inbox.0.to_str().expect("path text");
    let list = || superloop("superloop", &["_list-inbox", path]);
    let answer = |text: &str| (0, text.to_owned(), String::new());
    assert_eq!(list(), answer("unavailable\n"));
    std::fs::create_dir(&inbox.0).expect("inbox");
    assert_eq!(list(), answer(""));
    std::fs::write(inbox.0.join("letter"), "").expect("letter");
    assert_eq!(list(), answer("1\n"));
    let (status, output, error) = superloop("superloop", &["_list-inbox"]);
    assert_eq!((status, output.as_str()), (2, ""));
    assert_eq!(error, "usage: superloop _list-inbox DIRECTORY\n");
}
