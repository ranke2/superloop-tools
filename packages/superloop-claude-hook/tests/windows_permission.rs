//! The permission helper on Windows: what is checked before it starts, how long it may
//! run, and which of its answers count.
#![cfg(windows)]

#[path = "heartbeat/support/mod.rs"]
mod support;

use std::ffi::OsStr;
use std::fs;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use superloop_cli_common::platform::access::{AccessEntry, Reach, Rights, grant};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_test_support::stand_in::{Case, StandIn};
use support::host::HostRoots as _;
use support::{TestDir, write_payload};

const ALLOW: &str = "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}\n";
const DENY: &str =
    "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\"}}\n";
const REQUEST: &[u8] = b"{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\"}";
const INSTANCE: &str = "PERMISSION_TRIAGE_MODE=enforce\nPERMISSION_TRIAGE_STATE_ROOT=C:\\fixture\\state\nPERMISSION_TRIAGE_CLI=C:\\fixture\\cli.exe\n";

/// A profile whose helper allows every call, so each denial has another cause.
struct Fixture {
    dir: TestDir,
    settings: PathBuf,
    instance: PathBuf,
    hooks: PathBuf,
    helper: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = TestDir::new("permission");
        let settings = dir.home().join(".claude");
        let instance = settings.join("permission-triage.env");
        let hooks: PathBuf = dir
            .home()
            .join(".local/libexec/superloop/hooks")
            .components()
            .collect();
        fs::create_dir_all(&settings).expect("instance directory");
        fs::create_dir_all(&hooks).expect("private hooks");
        fs::write(&instance, INSTANCE).expect("instance");
        let program = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
            .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
        let helper = StandIn::default()
            .publish(Path::new(&program), &hooks, "permission-triage-hook")
            .expect("helper");
        let fixture = Self {
            dir,
            settings,
            instance,
            hooks,
            helper,
        };
        fixture.answer(ALLOW, 0, 0);
        fixture
    }

    fn record(&self) -> PathBuf {
        self.dir.path().join("calls.log")
    }

    fn answer(&self, stdout: &str, status: u8, delay_ms: u64) {
        StandIn {
            record: Some(self.record()),
            cases: vec![Case {
                arguments: vec!["hook".to_owned()],
                read_stdin: true,
                delay_ms,
                stdout: stdout.into(),
                status,
                ..Case::default()
            }],
        }
        .replace_table(&self.helper)
        .expect("helper answer");
    }

    fn run(&self) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_superloop-claude-hook"))
            .arg("pre-tool-use")
            .user_root(&self.dir.home())
            .current_dir(self.dir.path())
            // Entries that a starter made for the adapter; the helper's start refuses them.
            .env("SUPERLOOP_STOP_EVENT", "4")
            .env("SUPERLOOP_INHERITED_HANDLES", "8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hook");
        write_payload(child.stdin.take().expect("stdin"), REQUEST, "request");
        child.wait_with_output().expect("hook exit")
    }

    /// The call is denied for this reason, and the helper ran only if `started`.
    fn denies(&self, reason: &str, started: bool, label: &str) {
        let output = self.run();
        assert_eq!(output.status.code(), Some(2), "{label}: {output:?}");
        let reply: Value = serde_json::from_slice(&output.stdout).expect("denial reply");
        assert_eq!(
            reply["hookSpecificOutput"]["permissionDecision"], "deny",
            "{label}"
        );
        let expected = format!("infrastructure-failure: {reason}; no policy judgment was made");
        assert_eq!(
            reply["hookSpecificOutput"]["permissionDecisionReason"], expected,
            "{label}"
        );
        assert_eq!(self.record().exists(), started, "{label}");
    }
}

/// Let another identity change an object.
fn open_to_stranger(object: BorrowedHandle<'_>) {
    let entry = AccessEntry {
        principal: Principal::for_role("alpha", Role::Workers).expect("derived principal"),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let _mark = grant(object, entry).expect("foreign writer");
}

fn open_file_to_stranger(directory: &Path, name: &str) {
    let file = Dir::open_root(directory)
        .and_then(|held| held.open_file(Path::new(name), Access::Manage))
        .expect("managed file");
    open_to_stranger(file.as_handle());
}

/// Move a directory away and leave a junction, the link kind that needs no privilege.
fn replace_by_junction(directory: &Path) {
    let moved = directory.with_file_name("moved");
    fs::rename(directory, &moved).expect("move directory");
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .args([directory, &moved])
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
}

/// ´test:integration:windows-permission-answer-passes-unchanged´
#[test]
fn windows_permission_answer_passes_unchanged() {
    for (stdout, status) in [(ALLOW, 0), (DENY, 0), (DENY, 2), ("", 0)] {
        let fixture = Fixture::new();
        fixture.answer(stdout, status, 0);
        let output = fixture.run();
        assert_eq!(output.status.code(), Some(status.into()), "{output:?}");
        assert_eq!(output.stdout, stdout.as_bytes());
        let calls = fs::read_to_string(fixture.record()).expect("helper call");
        assert_eq!(
            calls,
            format!(
                "CALL\thook\nSTDIN\t{}\nEXIT\t{status}\n",
                REQUEST.escape_ascii()
            )
        );
    }
}

/// ´test:integration:windows-permission-answer-outside-the-contract-denies´
#[test]
fn windows_permission_answer_outside_the_contract_denies() {
    let oversized = format!("{ALLOW}{}", " ".repeat(65_536));
    for (label, stdout, status) in [
        ("allow at the refusal status", ALLOW, 2),
        ("unknown status", ALLOW, 9),
        ("silent refusal", "", 2),
        ("no reply record", "allow", 0),
        ("other event", &ALLOW.replace("PreToolUse", "Stop"), 0),
        ("unknown decision", &ALLOW.replace("allow", "ask"), 0),
        ("oversized reply", &oversized, 0),
    ] {
        let fixture = Fixture::new();
        fixture.answer(stdout, status, 0);
        fixture.denies("wrapper internal error", true, label);
    }
}

/// ´test:integration:windows-permission-hanging-helper-denies-at-its-ceiling´
#[test]
fn windows_permission_hanging_helper_denies_at_its_ceiling() {
    const DELAY: Duration = Duration::from_secs(40);
    let fixture = Fixture::new();
    fs::write(
        &fixture.instance,
        format!("{INSTANCE}PERMISSION_TRIAGE_HOOK_CEILING_MS=1000\n"),
    )
    .expect("instance");
    fixture.answer(ALLOW, 0, 40_000);
    let started = Instant::now();
    fixture.denies("permission helper unfinished", true, "hanging helper");
    assert!(started.elapsed() >= Duration::from_secs(3));
    assert!(started.elapsed() < DELAY);
}

/// ´test:integration:windows-permission-replaceable-or-linked-files-deny-before-the-start´
#[test]
fn windows_permission_replaceable_or_linked_files_deny_before_the_start() {
    type Change = fn(&Fixture);
    const INSTANCE_MISSING: &str = "instance file missing";
    const HELPER_MISSING: &str = "hook binary missing";
    let cases: [(&str, &str, Change); 9] = [
        ("absent helper", HELPER_MISSING, |fixture| {
            fs::remove_file(&fixture.helper).expect("remove helper");
        }),
        ("absent instance", INSTANCE_MISSING, |fixture| {
            fs::remove_file(&fixture.instance).expect("remove instance");
        }),
        ("no program image", HELPER_MISSING, |fixture| {
            fs::write(&fixture.helper, "@exit 0\r\n").expect("script");
        }),
        ("directory for helper", HELPER_MISSING, |fixture| {
            fs::remove_file(&fixture.helper).expect("remove helper");
            fs::create_dir(&fixture.helper).expect("directory");
        }),
        ("foreign writer of helper", HELPER_MISSING, |fixture| {
            open_file_to_stranger(&fixture.hooks, "permission-triage-hook.exe");
        }),
        ("foreign writer of folder", HELPER_MISSING, |fixture| {
            let parent = fixture.hooks.parent().expect("parent");
            let folder = Dir::open_root(parent)
                .and_then(|held| held.open_dir(Path::new(OsStr::new("hooks")), Access::Manage))
                .expect("managed folder");
            open_to_stranger(folder.as_handle());
        }),
        ("foreign writer of instance", INSTANCE_MISSING, |fixture| {
            open_file_to_stranger(&fixture.settings, "permission-triage.env");
        }),
        ("linked hooks", HELPER_MISSING, |fixture| {
            replace_by_junction(&fixture.hooks);
        }),
        ("linked settings", INSTANCE_MISSING, |fixture| {
            replace_by_junction(&fixture.settings);
        }),
    ];
    for (label, reason, change) in cases {
        let fixture = Fixture::new();
        change(&fixture);
        fixture.denies(reason, false, label);
    }
}

/// ´test:integration:windows-permission-malformed-instance-denies-before-the-start´
#[test]
fn windows_permission_malformed_instance_denies_before_the_start() {
    let comment = "PERMISSION_TRIAGE_MODEL=".to_owned() + &"a".repeat(65_536);
    for (label, instance) in [
        (
            "relative program",
            INSTANCE.replace("C:\\fixture\\cli.exe", "cli.exe"),
        ),
        ("carriage returns", INSTANCE.replace('\n', "\r\n")),
        (
            "user number",
            format!("{INSTANCE}PERMISSION_TRIAGE_ESTATE_UID=41001\n"),
        ),
        ("beyond the bound", format!("{INSTANCE}{comment}\n")),
    ] {
        let fixture = Fixture::new();
        fs::write(&fixture.instance, instance).expect("instance");
        fixture.denies("instance file malformed", false, label);
    }
}

/// ´test:integration:windows-permission-unrepresentable-path-denies-by-name-before-the-start´
#[test]
fn windows_permission_unrepresentable_path_denies_by_name_before_the_start() {
    for name in ["my state", "st\u{e4}te"] {
        let fixture = Fixture::new();
        let instance = INSTANCE.replace("C:\\fixture\\state", &format!("C:/fixture/{name}"));
        fs::write(&fixture.instance, instance).expect("instance");
        fixture.denies(
            "name-not-representable: an instance path holds a space or a character beyond ASCII: write it with forward slashes, without spaces and in ASCII",
            false,
            name,
        );
    }
}
