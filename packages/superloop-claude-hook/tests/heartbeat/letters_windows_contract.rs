//! Mail notice through an executable loop entry on Windows.
#![cfg(windows)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_test_support::stand_in::{Case, StandIn};
use support::host::HostRoots as _;
use support::{TestDir, write_payload};

const CONTEXTS: [&str; 2] = ["SessionStart", "UserPromptSubmit"];
/// This host lists no steps, and a session start says so.
const NOT_KNOWN: &str = "Host steps: not known (host-unsupported: host step listing requires durable-launch-record). Ask: superloop-lane waits alpha";
const NOT_ASKED: &str = "Host steps: not asked. Ask: superloop-lane waits alpha";

struct Fixture {
    dir: TestDir,
    root: PathBuf,
    entry: PathBuf,
    registry: PathBuf,
    record: PathBuf,
}

impl Fixture {
    /// A registered loop whose entry answers with `stdout`.
    fn new(stdout: &str) -> Self {
        let dir = TestDir::new("windows-mail");
        let root = dir.project("project");
        let bin = dir.home().join(".local/bin");
        fs::create_dir_all(&bin).expect("entry directory");
        let program = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
            .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
        let entry = StandIn::default()
            .publish(Path::new(&program), &bin, "superloop")
            .expect("entry");
        let fixture = Self {
            registry: dir.path().join("registry.toml"),
            record: dir.path().join("calls.log"),
            dir,
            root,
            entry,
        };
        fixture.register("project", "owner");
        fixture.answer(Case {
            stdout: stdout.into(),
            ..Case::default()
        });
        fixture
    }

    fn register(&self, launch: &str, boundary: &str) {
        fs::write(&self.registry, format!("namespace='org.superloop-tools.loophome.registry'\nversion=[1,0,0]\nloops=[{{name='alpha',boundary='{boundary}',launch='{launch}'}}]\n")).expect("registry");
    }

    fn answer(&self, answer: Case) {
        StandIn {
            record: Some(self.record.clone()),
            cases: vec![Case {
                arguments: ["enter", "alpha", "--"].map(str::to_owned).to_vec(),
                more_arguments: true,
                ..answer
            }],
        }
        .replace_table(&self.entry)
        .expect("entry answer");
    }

    fn enable(&self) {
        self.dir.enable(&self.root.to_string_lossy());
    }

    fn run(&self, event: &str) -> Output {
        let transcript = self.dir.write_transcript("transcript.jsonl", &[]);
        let payload = json!({"hook_event_name":event,"cwd":self.root,"session_id":"fixture","transcript_path":transcript});
        let command = match event {
            "Stop" => "stop",
            "SessionStart" => "session-start",
            _ => "user-prompt-submit",
        };
        let mut child = Command::new(env!("CARGO_BIN_EXE_superloop-claude-hook"))
            .arg(command)
            .env_clear()
            .envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)))
            .user_root(&self.dir.home())
            .env("ENTER_LOOP_REGISTRY", &self.registry)
            .current_dir(self.dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hook");
        write_payload(
            child.stdin.take().expect("stdin"),
            payload.to_string().as_bytes(),
            "payload",
        );
        let output = child.wait_with_output().expect("hook exit");
        assert_eq!(output.stderr, [] as [u8; 0], "{event}: {output:?}");
        assert_eq!(output.status.code(), Some(0), "{event}: {output:?}");
        output
    }

    /// The check fails: the contexts record it and stay silent about mail, and Stop names
    /// it without blocking. A session start adds `host_steps`, which is empty if no loop
    /// is known.
    fn fails_open(&self, reason: &str, host_steps: &str) {
        for event in CONTEXTS {
            let steps = if event == "SessionStart" {
                host_steps
            } else {
                ""
            };
            assert_eq!(context(&self.run(event)), steps, "{event}: {reason}");
        }
        let log = fs::read_to_string(self.dir.state_path("orchestrator.log"))
            .expect("redacted failure record");
        assert_eq!(log.matches("LettersListingFailed").count(), 2, "{log}");
        let reply = reply(&self.run("Stop"));
        assert!(reply.get("decision").is_none(), "{reply}");
        assert!(message(&reply).contains(reason), "{reason}: {reply}");
    }
}

fn reply(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("reply record")
}

/// The added context, or an empty text for a silent hook.
fn context(output: &Output) -> String {
    if output.stdout.is_empty() {
        return String::new();
    }
    reply(output)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("context")
        .to_owned()
}

fn message(reply: &Value) -> &str {
    reply["systemMessage"].as_str().expect("Stop message")
}

/// ´test:integration:windows-mail-context-is-presence-only-at-all-three-events´
#[test]
fn windows_mail_context_is_presence_only_at_all_three_events() {
    let empty = Fixture::new("");
    let arrived = Fixture::new("1\n");
    for event in ["SessionStart", "UserPromptSubmit", "Stop"] {
        let (silent, notice) = if event == "SessionStart" {
            (NOT_KNOWN, format!("You've got mail.\n\n{NOT_KNOWN}"))
        } else {
            ("", "You've got mail.".to_owned())
        };
        assert_eq!(context(&empty.run(event)), silent, "{event}");
        // Nothing remembers a delivered notice, so a repeated event repeats it.
        for _ in 0..2 {
            let output = arrived.run(event);
            if event == "Stop" {
                assert_eq!(message(&reply(&output)), notice);
            } else {
                assert_eq!(context(&output), notice, "{event}");
            }
        }
    }
    let calls = fs::read_to_string(&arrived.record).expect("entry calls");
    let calls: Vec<_> = calls
        .lines()
        .filter(|line| line.starts_with("CALL\t"))
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect();
    assert_eq!(calls.len(), 6);
    for call in calls {
        assert_eq!(call[1..4], ["enter", "alpha", "--"]);
        assert_eq!(call[5], "_list-inbox");
        assert!(call[6].ends_with("inbox"), "{call:?}");
        assert_eq!(call.len(), 7);
    }
    assert!(!arrived.dir.state_path("guard-count-fixture").exists());
}

/// ´test:integration:windows-mail-failures-report-without-blocking´
#[test]
fn windows_mail_failures_report_without_blocking() {
    for (stdout, stderr, status, reason) in [
        ("1\r\n", "", 0, "unexpected inbox presence result"),
        (
            "unavailable\n",
            "",
            0,
            "mail inbox is missing or unreadable",
        ),
        ("1\n", "entry refusal\n", 2, "entry refusal"),
    ] {
        let fixture = Fixture::new("");
        fixture.answer(Case {
            stdout: stdout.into(),
            stderr: stderr.into(),
            status,
            ..Case::default()
        });
        fixture.fails_open(reason, NOT_ASKED);
    }
}

/// ´test:integration:windows-mail-check-refuses-before-an-unusable-entry´
#[test]
fn windows_mail_check_refuses_before_an_unusable_entry() {
    let locked = Fixture::new("1\n");
    locked.register("project", "lock");
    locked.fails_open(
        "host-unsupported: inbox listing requires an orderly end of the lock",
        NOT_ASKED,
    );
    assert!(!locked.record.exists(), "the entry never ran");

    let absent = Fixture::new("1\n");
    fs::remove_file(&absent.entry).expect("undeploy");
    let started = Instant::now();
    absent.fails_open("entry unavailable:", NOT_ASKED);
    // Three checks that each waited for the deadline would take 15 seconds.
    assert!(started.elapsed() < Duration::from_secs(12));
}

/// ´test:integration:windows-mail-check-runs-only-for-a-registered-loop´
#[test]
fn windows_mail_check_runs_only_for_a_registered_loop() {
    let fixture = Fixture::new("1\n");
    fixture.register("another-project", "owner");
    for absent in [false, true] {
        if absent {
            fs::remove_file(&fixture.registry).expect("absent registry");
        }
        for event in ["SessionStart", "UserPromptSubmit", "Stop"] {
            assert_eq!(fixture.run(event).stdout, [] as [u8; 0], "{event}");
        }
    }
    assert!(!fixture.record.exists());
}

/// A present registry that is refused is named, whatever refuses it; the entry never runs.
/// ´test:integration:windows-mail-check-names-a-refused-registry´
#[test]
fn windows_mail_check_names_a_refused_registry() {
    let foreign = Fixture::new("1\n");
    let source = fs::read_to_string(&foreign.registry).expect("registry");
    fs::write(
        &foreign.registry,
        source.replace("boundary='owner'", "uid=41001"),
    )
    .expect("registry with a foreign key");
    foreign.fails_open("unknown loop row key: uid", "");
    assert!(!foreign.record.exists());

    // A directory in the place of the file exists, so it is no absent registry.
    let replaced = Fixture::new("1\n");
    fs::remove_file(&replaced.registry).expect("remove registry");
    fs::create_dir(&replaced.registry).expect("directory at the registry path");
    replaced.fails_open("could not read loop registry:", "");
    assert!(!replaced.record.exists());
}

/// ´test:integration:windows-mail-deadline-keeps-the-heartbeat-prompt´
#[test]
fn windows_mail_deadline_keeps_the_heartbeat_prompt() {
    let fixture = Fixture::new("");
    fixture.answer(Case {
        stdout: b"1\n".to_vec(),
        delay_ms: 40_000,
        ..Case::default()
    });
    fixture.enable();
    let started = Instant::now();
    let reply = reply(&fixture.run("Stop"));
    assert!(started.elapsed() >= Duration::from_secs(5));
    assert!(started.elapsed() < Duration::from_secs(40));
    assert_eq!(reply["decision"], "block", "{reply}");
    assert!(message(&reply).contains("listing timed out after 5 s"));
    assert!(fixture.dir.state_path("guard-prompt-fixture").exists());
}

/// ´test:integration:windows-mail-notice-composes-with-heartbeat-counter-and-lapse´
#[test]
fn windows_mail_notice_composes_with_heartbeat_counter_and_lapse() {
    let fixture = Fixture::new("1\n");
    fixture.enable();
    let count =
        || fs::read_to_string(fixture.dir.state_path("guard-count-fixture")).expect("block count");
    for blocked in 1..=3 {
        let reply = reply(&fixture.run("Stop"));
        assert_eq!(reply["decision"], "block", "{reply}");
        assert!(
            reply["reason"]
                .as_str()
                .is_some_and(|reason| reason.starts_with("HEARTBEAT GUARD:")),
            "{reply}"
        );
        assert_eq!(message(&reply), "You've got mail.");
        assert_eq!(count(), format!("None {blocked}"));
    }
    let lapse = reply(&fixture.run("Stop"));
    assert!(lapse.get("decision").is_none(), "{lapse}");
    assert!(message(&lapse).contains("LAPSED"));
    assert!(message(&lapse).contains("You've got mail."));
    assert_eq!(count(), "None 3");
}
