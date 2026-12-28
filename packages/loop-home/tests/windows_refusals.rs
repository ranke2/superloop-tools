//! `show` reports a registry row on Windows and the root steps answer their operands;
//! an unsupported command refuses by name with status 2 and creates nothing.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Output;

use loop_home::mail::{Address, Outgoing, valid_identity_name};
use loop_home::{
    BridgeKind, CommandOutput, CommandSpec, IoMode, ProcessRunner, RunError, Runner,
    enter_loop_entry,
};

const FIXTURE: &str = "LOOP_HOME_REFUSAL_FIXTURE";
const SHOW_FIXTURE: &str = "LOOP_HOME_SHOW_FIXTURE";

/// Refuses to be used: no Windows command may reach the process boundary.
struct UnusedRunner;

impl Runner for UnusedRunner {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        panic!("a refused command started {request:?}");
    }
}

fn entry(argv0: &str, arguments: &str) -> (u8, String) {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let status = enter_loop_entry(
        OsStr::new(argv0),
        arguments.split_whitespace(),
        &mut UnusedRunner,
        &mut output,
        &mut error,
        &mut |name, _| panic!("a refused command lowered the priority for {name}"),
    );
    assert!(output.is_empty(), "{arguments}");
    (status, String::from_utf8(error).expect("UTF-8 refusal"))
}

fn assert_refused(argv0: &str, arguments: &str, command: &str, property: &str) {
    assert_eq!(
        entry(argv0, arguments),
        (
            2,
            format!("host-unsupported: {command} requires {property}\n")
        ),
        "{argv0} {arguments}"
    );
}

/// ´claim:loophome:unsupported-windows-commands-refuse-by-name-and-malformed-ones-by-usage´
/// ´test:integration:windows-entry-refuses-every-command-by-name´
#[test]
fn windows_entry_refuses_every_command_by_name() {
    for request in [
        "inspect",
        "pool-state",
        "pool-switch --member c --expect-revision 4",
        "pool-reconcile --expect-generation 3",
        "pool-place --member c",
        "pool-init --member c",
        "pool-retire --member c",
    ] {
        assert_refused(
            "superloop.exe",
            &format!("driver-credential alpha --driver-bin d --request {request}"),
            "driver-credential",
            "sign-in-publication",
        );
    }
    for (command, property) in [
        ("migrate-cache", "linux-cache-layout"),
        ("_door-rubric", "sealed-descriptor-transport"),
        ("_door-agent", "sealed-descriptor-transport"),
        ("_door-metadata", "sealed-descriptor-transport"),
        ("_door-consumer", "sealed-descriptor-transport"),
        ("_supervise-command", "signal-relay"),
        ("bind-custody", "mount-namespace"),
        ("_mail-worker-birth", "mail-service-identity"),
        ("_mail-worker-state", "mail-service-identity"),
        ("_mail-worker-pins", "mail-service-identity"),
        ("_mail-provision", "mail-service-identity"),
        ("_mail-configure", "mail-service-identity"),
        ("_mail-journal", "mail-service-identity"),
        ("_mail-group", "linux-mail-groups"),
        ("lane-install-private", "worker-identity"),
        ("_migrate-cache", "linux-cache-layout"),
    ] {
        assert_refused("superloop", command, command, property);
        assert_refused(
            "superloop",
            &format!("{command} alpha word"),
            command,
            property,
        );
    }
    for command in ["ensure-roots", "inspect-roots"] {
        assert_eq!(
            entry("superloop", &format!("{command} alpha word")),
            (
                2,
                format!("usage: superloop {command} BOUNDARY NAME HOME REPORT\n")
            )
        );
        assert_eq!(
            entry(
                "superloop",
                &format!(r"{command} entry-service alpha D:\fixture D:\fixture\report")
            ),
            (
                2,
                format!("identity-strength-insufficient: {command} accepts [Entry], found Owner\n")
            )
        );
    }
    for (arguments, usage) in [
        ("enter", "usage: superloop "),
        (
            "driver-launch alpha R --driver-bin d",
            "usage: superloop driver-launch ",
        ),
        ("driver-host alpha word", "driver-host requires LOOP "),
        (
            "driver-credential alpha --driver-bin d --request pool-switch --member c",
            "pool-switch form is invalid",
        ),
        (
            "driver-credential alpha --driver-bin d --request pool-place --member ../c",
            "pool member label is invalid",
        ),
    ] {
        let (status, refusal) = entry("superloop", arguments);
        assert_eq!(status, 2);
        assert!(refusal.starts_with(usage), "{refusal}");
    }
}

/// Malformed words end before the request is read or anything is created.
///
/// ´claim:loophome:a-windows-agent-runner-with-malformed-words-ends-with-its-usage´
/// ´test:integration:windows-agent-runner-refuses-malformed-words´
#[test]
fn windows_agent_runner_refuses_malformed_words() {
    for arguments in [
        "_agent-runner",
        "_agent-runner program model low 5000 rubric 4102444800 alpha",
        "_agent-runner program model low 5000 rubric 4102444800 alpha 41001",
        "_agent-runner program model low 5000 rubric 4102444800 alpha owner more",
    ] {
        let (status, usage) = entry("superloop", arguments);
        assert_eq!(status, 2, "{arguments}");
        assert!(
            usage.starts_with("usage: superloop _agent-runner PROGRAM "),
            "{usage}"
        );
    }
}

/// ´claim:loophome:windows-mail-commands-refuse-by-their-missing-property´
/// ´test:integration:windows-mail-refuses-every-command-by-name´
#[test]
fn windows_mail_refuses_every_command_by_name() {
    let mail = |arguments: &[&str]| {
        let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
        let mut report = Vec::new();
        let status = loop_home::mail::command::entry(&arguments, &mut report);
        (status, String::from_utf8(report).expect("UTF-8 refusal"))
    };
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
        assert_eq!(
            mail(&[command, "home"]),
            (
                2,
                format!("host-unsupported: superloop-mail {command} requires {property}\n")
            )
        );
    }
    for arguments in [&[][..], &["unknown", "home"][..]] {
        let (status, usage) = mail(arguments);
        assert_eq!(status, 2);
        assert!(usage.starts_with("usage: superloop-mail "), "{usage}");
    }
}

/// Run one test of this file in a child process with its own profile directory.
fn run_fixture(test: &str, marker: &str, profile: &Path) -> Output {
    std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture"])
        .env(marker, "1")
        .env("USERPROFILE", profile)
        .env("ENTER_LOOP_REGISTRY", profile.join("registry.toml"))
        .current_dir(profile)
        .output()
        .expect("fixture process")
}

/// ´claim:loophome:refused-windows-commands-create-nothing-in-the-profile´
/// ´test:integration:windows-refusals-leave-the-profile-empty´
#[test]
fn windows_refusals_leave_the_profile_empty() {
    let profile = std::env::temp_dir().join(format!("loop-home-refusals-{}", std::process::id()));
    std::fs::create_dir(&profile).expect("fresh profile fixture");
    let output = run_fixture("windows_refusal_fixture", FIXTURE, &profile);
    let created = std::fs::read_dir(&profile).expect("profile").count();
    std::fs::remove_dir_all(&profile).expect("fixture removal");
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    assert_eq!(created, 0);
}

/// ´claim:loophome:the-windows-entry-and-mail-refusals-hold-in-a-marked-child´
/// ´test:integration:windows-refusal-fixture´
#[test]
fn windows_refusal_fixture() {
    if std::env::var_os(FIXTURE).is_none() {
        return;
    }
    windows_entry_refuses_every_command_by_name();
    windows_mail_refuses_every_command_by_name();
}

/// ´claim:loophome:windows-show-reads-the-registry-and-creates-nothing´
/// ´test:integration:windows-show-names-the-boundary-of-each-loop´
#[test]
fn windows_show_names_the_boundary_of_each_loop() {
    let profile = std::env::temp_dir().join(format!("loop-home-show-{}", std::process::id()));
    std::fs::create_dir(&profile).expect("fresh profile fixture");
    std::fs::write(
        profile.join("registry.toml"),
        "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }, { name = \"beta\", launch = \"other\", boundary = \"entry-service\" }]\n",
    )
    .expect("registry fixture");
    let output = run_fixture("windows_show_fixture", SHOW_FIXTURE, &profile);
    let created = std::fs::read_dir(&profile).expect("profile").count();
    std::fs::remove_dir_all(&profile).expect("fixture removal");
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    assert_eq!(created, 1);
}

/// ´claim:loophome:windows-show-reports-the-declared-boundary-and-refuses-unknown-loops´
/// ´test:integration:windows-show-fixture´
#[test]
fn windows_show_fixture() {
    if std::env::var_os(SHOW_FIXTURE).is_none() {
        return;
    }
    let show = |name: &str| {
        let (mut output, mut error, mut lowered) = (Vec::new(), Vec::new(), Vec::new());
        let status = enter_loop_entry(
            OsStr::new("superloop.exe"),
            ["show", name],
            &mut UnusedRunner,
            &mut output,
            &mut error,
            &mut |name, _| {
                lowered.push(name.to_owned());
                None
            },
        );
        let text = |bytes| String::from_utf8(bytes).expect("UTF-8 report");
        (status, text(output), text(error), lowered)
    };
    for (name, boundary) in [("alpha", "owner"), ("beta", "entry-service")] {
        let (status, output, error, lowered) = show(name);
        assert_eq!((status, error.as_str()), (0, ""));
        assert_eq!(lowered, [name]);
        assert!(
            output.starts_with(&format!("{{\"boundary\":\"{boundary}\",\"launch\":"))
                && output.ends_with(&format!("\"name\":\"{name}\",\"session\":null}}\n")),
            "{output}"
        );
    }
    assert_eq!(
        show("gamma"),
        (
            2,
            String::new(),
            "unknown loop: gamma\n".to_owned(),
            Vec::new()
        )
    );
}

/// ´claim:loophome:windows-bridge-names-are-read-without-the-executable-suffix´
/// ´test:integration:windows-bridge-names-drop-the-executable-suffix´
#[test]
fn windows_bridge_names_drop_the_executable_suffix() {
    for (argv0, kind) in [
        ("alpha-gpg", BridgeKind::Gpg),
        ("alpha-gpg.exe", BridgeKind::Gpg),
        (r"D:\fixture\alpha-ssh.EXE", BridgeKind::Ssh),
    ] {
        assert_eq!(
            loop_home::app::argv0_bridge(OsStr::new(argv0)),
            Some((String::from("alpha"), kind)),
            "{argv0}"
        );
    }
    for argv0 in ["superloop.exe", "alpha-gpg.com", ""] {
        assert_eq!(loop_home::app::argv0_bridge(OsStr::new(argv0)), None);
    }
}

/// ´claim:loophome:windows-keeps-the-mail-identity-and-address-grammar´
/// ´test:integration:windows-keeps-the-identity-and-address-language´
#[test]
fn windows_keeps_the_identity_and_address_language() {
    for name in ["a", "0", "alpha-1", "a-"] {
        assert!(valid_identity_name(name), "{name}");
    }
    for name in ["", "-a", "Alpha", "a.b", "a_b", "a/b", r"a\b", "a:b", "ä"] {
        assert!(!valid_identity_name(name), "{name}");
    }
    let address = Address::parse("alpha+worker-1").expect("worker address");
    assert_eq!(address.loop_name(), "alpha");
    assert_eq!(address.worker(), Some("worker-1"));
    assert_eq!(address.to_string(), "alpha+worker-1");
    assert!(Address::parse("alpha+").is_err());
    assert_eq!(
        Outgoing::parse("alpha.note.letter")
            .expect("submission")
            .slug,
        "note"
    );
    assert!(Outgoing::parse("alpha.no:te.letter").is_err());
}

/// ´claim:loophome:a-missing-or-empty-windows-caller-home-is-refused´
/// ´test:integration:windows-caller-home-keeps-its-refusals´
#[test]
fn windows_caller_home_keeps_its_refusals() {
    for home in [None, Some(OsStr::new(""))] {
        let refusal = loop_home::app::caller_home(home).expect_err("missing home");
        assert_eq!(refusal.status(), 2);
    }
    assert!(loop_home::app::caller_home(Some(OsStr::new(r"D:\fixture"))).is_ok());
}

/// ´claim:loophome:a-windows-process-runner-refuses-searched-programs-and-the-container-route´
/// ´test:integration:windows-process-runner-refuses-a-searched-program´
#[test]
fn windows_process_runner_refuses_a_searched_program() {
    let request = CommandSpec {
        label: String::from("enter"),
        argv: vec![String::from("cmd")],
        io: IoMode::Capture,
        descriptors: loop_home::CommandDescriptors::default(),
    };
    let failure = ProcessRunner
        .run(&request)
        .expect_err("no search path applies");
    assert_eq!(failure.detail, "program rejected: cmd is not absolute");
    let refusal = ProcessRunner
        .verify_route()
        .expect_err("no container route");
    assert_eq!(refusal.status(), 2);
    assert_eq!(
        refusal.message(),
        "host-unsupported: verify requires system-container-route"
    );
}

/// ´claim:loophome:a-windows-registry-takes-a-contained-launch-path-and-a-plain-absolute-runs-root´
/// ´test:integration:windows-registry-refuses-escaping-paths´
#[test]
fn windows_registry_refuses_escaping_paths() {
    let path = std::env::temp_dir().join(format!("loop-home-registry-{}", std::process::id()));
    for (launch, runs_root, accepted) in [
        ("work/alpha", r"D:\runs\alpha", true),
        (r"work\alpha", r"D:\runs\alpha", true),
        ("/work", r"D:\runs\alpha", false),
        (r"\work", r"D:\runs\alpha", false),
        (r"D:\work", r"D:\runs\alpha", false),
        ("D:work", r"D:\runs\alpha", false),
        (r"work\..\..\other", r"D:\runs\alpha", false),
        ("work/alpha", r"D:\runs\..\other", false),
        ("work/alpha", "D:/runs/./x", false),
        ("work/alpha", r"\runs", false),
        ("work/alpha", "D:runs", false),
    ] {
        let source = format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", boundary = \"owner\", launch = '{launch}', runs_root = '{runs_root}' }}]\n"
        );
        std::fs::write(&path, source).expect("registry fixture");
        assert_eq!(
            loop_home::load_registry(&path).is_ok(),
            accepted,
            "{launch} {runs_root}"
        );
    }
    std::fs::remove_file(&path).expect("fixture removal");
}
