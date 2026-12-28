//! Inbox-presence notice on Windows; the built stand-in answers as `superloop.exe`.
#![cfg(windows)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use superloop_test_support::stand_in::{Case, StandIn};

/// The listing's own deadline.
const DEADLINE: Duration = Duration::from_secs(5);

/// A profile whose guarded project belongs to the loop `alpha` with one waiting letter.
struct Fixture {
    root: PathBuf,
    home: PathBuf,
    cwd: PathBuf,
    state: PathBuf,
    search: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("antigravity-letters-{name}-{}", std::process::id()));
        std::fs::create_dir(&root).expect("fixture root");
        let home = root.join("home");
        let fixture = Self {
            cwd: home.join("project"),
            state: home.join(".local/state/superloop-tools/hook/antigravity"),
            search: root.join("programs"),
            home,
            root,
        };
        for directory in [
            &fixture.cwd,
            &fixture.state,
            &fixture.search,
            &fixture.inbox(),
        ] {
            std::fs::create_dir_all(directory).expect("fixture directory");
        }
        std::fs::write(fixture.inbox().join("arrival"), b"invented").expect("arrival");
        std::fs::write(
            fixture.cwd.join("transcript.jsonl"),
            "{\"source\":\"USER\",\"type\":\"USER_INPUT\"}\n",
        )
        .expect("transcript");
        std::fs::write(fixture.guard(), []).expect("enabled guard");
        fixture
            .register("project", "boundary='owner'")
            .expect("usable registry");
        fixture
    }

    /// The inbox as the adapter spells it: each `join` adds the host separator, and the
    /// stand-in compares arguments as text.
    fn inbox(&self) -> PathBuf {
        self.home
            .join(".var/loops")
            .join("alpha")
            .join("mail/inbox")
    }

    fn guard(&self) -> PathBuf {
        let key = session_core::host::project_key(&self.cwd).expect("project key");
        self.state.join(format!("heartbeat{key}"))
    }

    fn registry(&self) -> PathBuf {
        self.root.join("registry.toml")
    }

    fn register(&self, launch: &str, identity: &str) -> Result<(), String> {
        std::fs::write(self.registry(), format!("namespace='org.superloop-tools.loophome.registry'\nversion=[1,0,0]\nloops=[{{name='alpha',{identity},launch='{launch}'}}]\n")).expect("registry");
        loop_home::load_registry(&self.registry())
            .map(drop)
            .map_err(|refusal| refusal.message().to_owned())
    }

    /// Publish an entry in the search path that gives `answer` to the exact listing call.
    fn publish(&self, answer: Case) -> PathBuf {
        let program = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
            .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
        self.table(&self.search.join("superloop.exe"), answer)
            .publish(Path::new(&program), &self.search, "superloop")
            .expect("publish the entry")
    }

    /// The table of an entry that the adapter spells as `entry`.
    fn table(&self, entry: &Path, answer: Case) -> StandIn {
        let text = |path: &Path| path.to_str().expect("path text").to_owned();
        StandIn {
            record: Some(self.root.join("calls.log")),
            cases: vec![Case {
                arguments: vec![
                    "enter".to_owned(),
                    "alpha".to_owned(),
                    "--".to_owned(),
                    text(entry),
                    "_list-inbox".to_owned(),
                    text(&self.inbox()),
                ],
                ..answer
            }],
        }
    }

    /// First words of the entry's record lines, or none when it never ran.
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("calls.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.split('\t').next().map(str::to_owned))
            .collect()
    }

    fn run(&self, event: &str, payload: &serde_json::Value) -> serde_json::Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_superloop-antigravity-hook"))
            .arg(event)
            .env_clear()
            .env("USERPROFILE", &self.home)
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").expect("system folder"),
            )
            .env("ENTER_LOOP_REGISTRY", self.registry())
            .env("PATH", &self.search)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hook process");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("payload");
        let output = child.wait_with_output().expect("hook result");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        serde_json::from_slice(&output.stdout).expect("response")
    }

    fn stop(&self) -> serde_json::Value {
        self.run("stop", &serde_json::json!({"hookEventName":"Stop","conversationId":"session","rootConversationId":"session","transcriptPath":self.cwd.join("transcript.jsonl"),"cwd":self.cwd,"terminationReason":"NO_TOOL_CALL","continuationActive":false}))
    }

    /// A turn start whose missing transcript leaves out the rulebook.
    fn turn_start(&self) -> serde_json::Value {
        self.run("pre-invocation", &serde_json::json!({"hookEventName":"PreInvocation","conversationId":"session","rootConversationId":"session","transcriptPath":self.cwd.join("missing.jsonl"),"cwd":self.cwd,"invocationNum":0,"initialNumSteps":5}))
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.state.join("orchestrator.log")).unwrap_or_default()
    }

    /// Both events report the failure `reason` and never a mail notice.
    fn assert_failure(&self, reason: &str) {
        let response = self.stop();
        assert_eq!(response["decision"], "continue");
        let text = response["reason"].as_str().expect("reason");
        assert!(text.contains("no schedule wakeup is armed"), "{text}");
        assert!(
            text.contains(&format!("LETTERS listing failed reason=\"{reason}\"")),
            "{text}"
        );
        assert!(!text.contains("You've got mail."), "{text}");
        let records = self.log().matches("LettersListingFailed").count();
        assert_eq!(self.turn_start(), serde_json::json!({}));
        assert_eq!(
            self.log().matches("LettersListingFailed").count(),
            records + 1,
            "{reason}"
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.root));
    }
}

fn answer(stdout: &[u8]) -> Case {
    Case {
        stdout: stdout.to_vec(),
        ..Case::default()
    }
}

/// Waiting mail is announced at a stop and at a turn start, there also with the
/// orchestrator disabled and without scope state; an empty inbox stays silent.
/// ´test:integration:antigravity-windows-inbox-notice-reaches-stop-and-turn-start´
#[test]
fn antigravity_windows_inbox_notice_reaches_stop_and_turn_start() {
    let fixture = Fixture::new("notice");
    let entry = fixture.publish(answer(b"1\n"));
    let response = fixture.stop();
    assert_eq!(response["decision"], "continue");
    let reason = response["reason"].as_str().expect("reason");
    assert!(reason.contains("You've got mail."), "{reason}");
    assert!(reason.contains("no schedule wakeup is armed"), "{reason}");

    let notice =
        serde_json::json!({"injectSteps":[{"systemMessage":{"systemMessage":"You've got mail."}}]});
    let (global, project) = session_core::orchestrator_toggle::flags(
        &fixture.state,
        fixture.cwd.to_str().expect("project text"),
    );
    for flag in [&global, &project] {
        std::fs::write(flag, []).expect("disable the orchestrator");
        assert_eq!(fixture.turn_start(), notice, "{}", flag.display());
        std::fs::remove_file(flag).expect("enable the orchestrator");
    }
    assert!(
        std::fs::read_dir(&fixture.state)
            .expect("state")
            .all(|entry| {
                let name = entry.expect("state entry").file_name();
                !name.to_string_lossy().starts_with("orchestrator-scope-")
            })
    );
    assert_eq!(fixture.calls(), ["CALL", "EXIT"].repeat(3));

    fixture
        .table(&entry, answer(b""))
        .replace_table(&entry)
        .expect("empty inbox");
    let response = fixture.stop();
    let reason = response["reason"].as_str().expect("reason");
    assert!(!reason.contains("You've got mail."), "{reason}");
    assert!(!reason.contains("LETTERS"), "{reason}");
    assert_eq!(fixture.turn_start(), serde_json::json!({}));
    assert!(!fixture.log().contains("LettersListingFailed"));
    assert_eq!(fixture.calls(), ["CALL", "EXIT"].repeat(5));
}

/// The program deployed in the profile answers before one in the search path.
/// ´test:integration:antigravity-windows-inbox-check-prefers-the-deployed-entry´
#[test]
fn antigravity_windows_inbox_check_prefers_the_deployed_entry() {
    let fixture = Fixture::new("deployed");
    let other = fixture.publish(answer(b""));
    let directory = fixture.home.join(".local/bin");
    std::fs::create_dir_all(&directory).expect("program directory");
    fixture
        .table(
            &fixture.home.join(".local/bin/superloop.exe"),
            answer(b"1\n"),
        )
        .publish(&other, &directory, "superloop")
        .expect("publish the deployed entry");
    let response = fixture.stop();
    let reason = response["reason"].as_str().expect("reason");
    assert!(reason.contains("You've got mail."), "{reason}");
}

/// Without a program, and with an entry that refuses, the check fails at once.
/// ´test:integration:antigravity-windows-unusable-entry-fails-without-waiting´
#[test]
fn antigravity_windows_unusable_entry_fails_without_waiting() {
    let fixture = Fixture::new("unusable");
    let started = Instant::now();
    fixture.assert_failure("entry failed");
    // Two checks ran, so a single wait for the deadline would already show.
    assert!(started.elapsed() < DEADLINE, "{:?}", started.elapsed());
    assert_eq!(fixture.calls(), [] as [&str; 0]);

    fixture.publish(Case {
        // The notice bytes must not count beside a failed status.
        stdout: b"1\n".to_vec(),
        stderr: b"host-unsupported: enter requires the entry service\n".to_vec(),
        status: 2,
        ..Case::default()
    });
    let started = Instant::now();
    fixture.assert_failure("entry failed");
    assert!(started.elapsed() < DEADLINE, "{:?}", started.elapsed());
    assert_eq!(fixture.calls(), ["CALL", "EXIT"].repeat(2));
}

/// ´test:integration:antigravity-windows-unlistable-inbox-is-reported´
#[test]
fn antigravity_windows_unlistable_inbox_is_reported() {
    let fixture = Fixture::new("unlistable");
    let entry = fixture.publish(answer(b"unavailable\n"));
    fixture.assert_failure("mail inbox unavailable");
    fixture
        .table(&entry, answer(b"1\r\n"))
        .replace_table(&entry)
        .expect("unexpected answer");
    fixture.assert_failure("unexpected presence result");
}

/// An entry that would answer after the deadline is ended with it.
/// ´test:integration:antigravity-windows-silent-entry-ends-at-the-deadline´
#[test]
fn antigravity_windows_silent_entry_ends_at_the_deadline() {
    let fixture = Fixture::new("silent");
    fixture.publish(Case {
        delay_ms: 60_000,
        ..answer(b"1\n")
    });
    let started = Instant::now();
    let response = fixture.stop();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= DEADLINE && elapsed < Duration::from_secs(45),
        "{elapsed:?}"
    );
    let reason = response["reason"].as_str().expect("reason");
    assert!(reason.contains("reason=\"entry failed\""), "{reason}");
    assert!(!reason.contains("You've got mail."), "{reason}");
    assert_eq!(fixture.calls(), ["CALL"]);
}

/// A letter left at the profile path never answers for a loop whose mail lies in its area.
/// ´test:integration:antigravity-windows-entry-service-loop-is-refused-by-name´
#[test]
fn antigravity_windows_entry_service_loop_is_refused_by_name() {
    let fixture = Fixture::new("service");
    fixture.publish(answer(b"1\n"));
    fixture
        .register("project", "boundary='entry-service'")
        .expect("usable registry");
    assert!(fixture.inbox().join("arrival").is_file());
    fixture.assert_failure("host-unsupported: inbox listing requires the inbox inside the area");
    assert_eq!(fixture.calls(), [] as [&str; 0]);
}

/// A loop behind the lock is refused by name before any program starts, with the guard
/// on or off; an unregistered project gives no feedback.
/// ´test:integration:antigravity-windows-locked-loop-is-refused-by-name´
#[test]
fn antigravity_windows_locked_loop_is_refused_by_name() {
    const REFUSAL: &str = "host-unsupported: inbox listing requires an orderly end of the lock";
    let fixture = Fixture::new("lock");
    fixture.publish(answer(b"1\n"));
    fixture
        .register("project", "boundary='lock'")
        .expect("usable registry");
    fixture.assert_failure(REFUSAL);

    std::fs::remove_file(fixture.guard()).expect("disable the guard");
    let response = fixture.stop();
    assert_eq!(response["decision"], "stop");
    let reason = response["reason"].as_str().expect("reason");
    assert!(reason.contains(REFUSAL), "{reason}");

    fixture
        .register("elsewhere", "boundary='owner'")
        .expect("usable registry");
    assert_eq!(fixture.stop(), serde_json::json!({}));

    assert_eq!(fixture.calls(), [] as [&str; 0]);
    assert_eq!(
        std::fs::read(fixture.inbox().join("arrival")).expect("arrival"),
        b"invented"
    );
}

/// A refused registry is reported without its content and never holds the answer; only
/// an absent one stays silent.
/// ´test:integration:antigravity-windows-refused-registry-is-reported-and-an-absent-one-is-silent´
#[test]
fn antigravity_windows_refused_registry_is_reported_and_an_absent_one_is_silent() {
    let fixture = Fixture::new("registry");
    fixture.publish(answer(b"1\n"));
    assert_eq!(
        fixture.register("project", "uid=41001"),
        Err("unknown loop row key: uid".to_owned())
    );
    fixture.assert_failure("loop registry refused");

    std::fs::remove_file(fixture.guard()).expect("disable the guard");
    let response = fixture.stop();
    assert_eq!(response["decision"], "stop");
    let reason = response["reason"].as_str().expect("reason");
    assert!(reason.contains("loop registry refused"), "{reason}");

    std::fs::remove_file(fixture.registry()).expect("absent registry");
    let records = fixture.log();
    assert_eq!(fixture.stop(), serde_json::json!({}));
    assert_eq!(fixture.turn_start(), serde_json::json!({}));
    assert_eq!(fixture.log(), records);
    assert_eq!(fixture.calls(), [] as [&str; 0]);
}
