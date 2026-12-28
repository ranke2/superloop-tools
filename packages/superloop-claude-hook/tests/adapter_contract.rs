mod host_support;

use std::env::consts::EXE_SUFFIX;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use host_support::{HostRoots as _, INSTANCE, project_key};
use serde_json::{Value, json};

const ALLOW: &str = "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}\n";
const DENY: &str = "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"fixture denial\"}}\n";
const LETTERS: &str = "You've got mail.";
const RULEBOOK: &str = "ORCHESTRATION_SCOPE_MARKER v1 sha256=6ac9f156a3b4475ed2731f61db1381590b153ce9897d108506c62dd5aa7707a5 mtime=1700000000123456789\n# Fixture rules\n\nKeep evidence exact.\nORCHESTRATION_SCOPE_MARKER_END v1 sha256=6ac9f156a3b4475ed2731f61db1381590b153ce9897d108506c62dd5aa7707a5";

/// Identity field that a loop row requires on this host.
#[cfg(unix)]
const LOOP_IDENTITY: &str = "uid = 41001";
/// Identity field that a loop row requires on this host; `uid` is refused.
#[cfg(windows)]
const LOOP_IDENTITY: &str = "boundary = \"owner\"";

/// What a session start adds to the mail notice: the loop has no waits directory.
#[cfg(unix)]
const HOST_STEPS: &str = "";
/// What a session start adds to the mail notice: this host lists no steps and says so.
#[cfg(windows)]
const HOST_STEPS: &str = "\n\nHost steps: not known (host-unsupported: host step listing requires durable-launch-record). Ask: superloop-lane waits alpha";

const PASSED: &[u8] = b"adapter contract: event validation, reply bytes, combined contexts, refusal matrix and helper checks passed\n";

struct Fixture {
    root: PathBuf,
    project: PathBuf,
    state: PathBuf,
    helper: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("claude-adapter-{}-{label}", std::process::id()));
        fs::create_dir(&root).expect("unique fixture");
        // Host programs name roots in their resolved spelling.
        let root = session_core::host::resolved(&root).expect("resolve fixture root");
        let project = root.join("project");
        fs::create_dir_all(project.join(".git")).expect("project");
        fs::create_dir_all(root.join(".claude")).expect("instance directory");
        fs::write(root.join(".claude/permission-triage.env"), INSTANCE).expect("instance");
        let helper = root.join(format!(
            ".local/libexec/superloop/hooks/permission-triage-hook{EXE_SUFFIX}"
        ));
        fs::create_dir_all(helper.parent().expect("helper parent")).expect("private hooks");
        fs::copy(
            std::env::current_exe().expect("fixture executable"),
            &helper,
        )
        .expect("program fixture");
        let state = root.join(".local/state/superloop-tools/hook");
        Self {
            root,
            project,
            state,
            helper,
        }
    }

    fn enabled(&self) {
        fs::create_dir_all(&self.state).expect("state");
        fs::write(
            self.state
                .join(format!("heartbeat{}", project_key(&self.project))),
            "",
        )
        .expect("toggle");
    }

    fn payload(&self, event: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"hook_event_name":event,"cwd":self.project,"session_id":"fixture","source":"startup","tool_name":"ScheduleWakeup","transcript_path":self.root.join("transcript")})).expect("payload")
    }

    fn run(&self, command: &str, payload: &[u8], response: &str, code: &str) -> Output {
        self.run_fault(command, payload, response, code, "none")
    }

    fn run_fault(
        &self,
        command: &str,
        payload: &[u8],
        response: &str,
        code: &str,
        fault: &str,
    ) -> Output {
        let mut process = Command::new(env!("CARGO_BIN_EXE_superloop-claude-hook"));
        process
            .arg(command)
            .env_clear()
            .envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)))
            .user_root(&self.root)
            .working_root(&self.project)
            .env(
                "PERMISSION_TRIAGE_HOOK_BIN",
                self.root.join("redirected-helper"),
            )
            .env(
                "PERMISSION_TRIAGE_INSTANCE",
                self.root.join("redirected-instance"),
            )
            .env("FIXTURE_RESPONSE", response)
            .env("FIXTURE_CODE", code)
            .env("FIXTURE_CAPTURE", self.root.join("capture"))
            .env("ENTER_LOOP_REGISTRY", self.root.join("registry.toml"))
            .env("ORCHESTRATION_FILE", self.root.join("rulebook"))
            .env("PERMISSION_TRIAGE_ISOLATION", "inherited-must-be-cleared")
            .env("PERMISSION_TRIAGE_MODE", "enforce")
            .current_dir(&self.project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if fault == "panic" {
            process.env("SUPERLOOP_CLAUDE_HOOK_TEST_PANIC", "1");
        }
        if fault == "hang" {
            process.env("FIXTURE_HANG", "1");
        }
        if fault == "leave" {
            process.env("FIXTURE_LEAVE", self.root.join("left"));
        }
        if fault == "unreadable" {
            process.stdin(unreadable_input(&self.root));
        }
        let mut child = process.spawn().expect("adapter");
        if let Some(mut stdin) = child.stdin.take()
            && let Err(error) = stdin.write_all(payload)
        {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        child.wait_with_output().expect("adapter output")
    }

    fn contexts(&self, rulebook: bool, letters: bool) {
        if rulebook {
            fs::write(
                self.root.join("rulebook"),
                "# Fixture rules\n\nKeep evidence exact.\n",
            )
            .expect("rulebook");
            fs::File::options()
                .write(true)
                .open(self.root.join("rulebook"))
                .expect("rulebook file")
                .set_modified(UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_789))
                .expect("mtime");
        }
        if letters {
            fs::write(self.root.join("registry.toml"), format!("namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\n[[loops]]\nname = \"alpha\"\n{LOOP_IDENTITY}\nlaunch = \"project\"\n")).expect("registry");
            fs::create_dir_all(self.root.join(".local/bin")).expect("entry directory");
            let entry = self.root.join(format!(".local/bin/superloop{EXE_SUFFIX}"));
            fs::copy(&self.helper, entry).expect("entry fixture");
            #[cfg(unix)]
            fs::copy(&self.helper, self.root.join(".local/bin/superloop-lane")).expect("lane");
        }
    }
}

/// A directory opens, and reading it fails.
#[cfg(unix)]
fn unreadable_input(root: &Path) -> fs::File {
    fs::File::open(root).expect("directory stdin")
}

/// A directory does not open here; a handle without read access fails to read.
#[cfg(windows)]
fn unreadable_input(root: &Path) -> fs::File {
    fs::File::create(root.join("write-only-input")).expect("write-only stdin")
}

/// Make every state write fail, or allow it again: the directory mode decides.
#[cfg(unix)]
fn allow_state_writes(state: &Path, allowed: bool) {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = if allowed { 0o700 } else { 0o500 };
    fs::set_permissions(state, fs::Permissions::from_mode(mode)).expect("state directory mode");
}

/// Make the state write of a prompt fail, or allow it again: a directory in the
/// place of the prompt marker cannot be replaced by a file.
#[cfg(windows)]
fn allow_state_writes(state: &Path, allowed: bool) {
    let marker = state.join("guard-prompt-fixture");
    if !allowed {
        fs::create_dir(marker).expect("marker occupant");
    } else if marker.is_dir() {
        fs::remove_dir(marker).expect("remove marker occupant");
    }
}

fn input_faults_and_panics() {
    for (command, event) in [
        ("stop", "Stop"),
        ("pre-tool-use", "PreToolUse"),
        ("session-start", "SessionStart"),
        ("user-prompt-submit", "UserPromptSubmit"),
    ] {
        for fault in ["unreadable", "oversized", "panic"] {
            if fault == "panic" && !cfg!(debug_assertions) {
                continue;
            }
            let fixture = Fixture::new(&format!("fault-{command}-{fault}"));
            let payload = if fault == "oversized" {
                vec![b' '; 1_048_577]
            } else {
                fixture.payload(event)
            };
            let output = fixture.run_fault(command, &payload, ALLOW, "0", fault);
            assert_eq!(
                output.status.code(),
                Some(if event == "PreToolUse" { 2 } else { 0 }),
                "{command} {fault}"
            );
            assert!(!fixture.root.join("capture").exists());
            if event != "PreToolUse" {
                assert_eq!(output.stdout, b"");
                assert_eq!(output.stderr, b"");
                let log = fs::read_to_string(fixture.state.join("orchestrator.log"))
                    .expect("redacted fault record");
                assert!(
                    log.contains(if fault == "panic" { "Panic" } else { "Payload" }),
                    "{log}"
                );
                assert!(!log.contains("injected adapter panic"));
            }
        }
    }
}

fn runtime_environment_cannot_redirect_permission() {
    let fixture = Fixture::new("runtime-redirection");
    fs::write(fixture.root.join("redirected-instance"), INSTANCE).expect("alternate instance");
    fs::copy(&fixture.helper, fixture.root.join("redirected-helper")).expect("alternate ELF");
    fs::remove_file(&fixture.helper).expect("remove configured helper");
    let output = fixture.run("pre-tool-use", &fixture.payload("PreToolUse"), ALLOW, "0");
    assert_eq!(output.status.code(), Some(2));
    assert!(!fixture.root.join("capture").exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("hook binary missing"));
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("remove fixture");
    }
}

fn helper() -> i32 {
    assert_eq!(
        std::env::var("PERMISSION_TRIAGE_MODE").expect("instance mode"),
        "audit"
    );
    assert!(std::env::var_os("PERMISSION_TRIAGE_ISOLATION").is_none());
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("helper input");
    fs::write(std::env::var_os("FIXTURE_CAPTURE").expect("capture"), input).expect("capture input");
    #[cfg(windows)]
    if let Some(left) = std::env::var_os("FIXTURE_LEAVE") {
        leave_program_behind(Path::new(&left));
    }
    std::io::stdout()
        .write_all(
            std::env::var("FIXTURE_RESPONSE")
                .expect("response")
                .as_bytes(),
        )
        .expect("helper response");
    std::env::var("FIXTURE_CODE")
        .expect("code")
        .parse()
        .expect("numeric code")
}

fn mismatch_has_no_effects() {
    for (command, event) in [
        ("stop", "Stop"),
        ("pre-tool-use", "PreToolUse"),
        ("session-start", "SessionStart"),
        ("user-prompt-submit", "UserPromptSubmit"),
    ] {
        let fixture = Fixture::new(command);
        let mut inputs = vec![
            b"{".to_vec(),
            b"{\"hook_event_name\":\"Other\"}".to_vec(),
            b"{}".to_vec(),
            b"{\"hook_event_name\":7}".to_vec(),
        ];
        for other in ["Stop", "PreToolUse", "SessionStart", "UserPromptSubmit"] {
            if event != other {
                inputs.push(fixture.payload(other));
            }
        }
        for input in inputs {
            let output = fixture.run(command, &input, ALLOW, "0");
            assert_eq!(output.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&output.stderr).contains("hook-event-mismatch"));
            assert!(!fixture.state.exists());
            assert!(!fixture.root.join("capture").exists());
        }
    }
}

fn refusal_matrix() {
    for mode in ["off", "on", "prompted", "fail-open"] {
        for (name, response, code) in [
            ("allow", ALLOW, "0"),
            ("deny", DENY, "0"),
            ("audit", "", "0"),
            ("infrastructure", DENY, "2"),
            ("crash", "", "9"),
        ] {
            let fixture = Fixture::new(&format!("matrix-{mode}-{name}"));
            if matches!(mode, "on" | "prompted") {
                fixture.enabled();
            }
            if mode == "prompted" {
                fs::write(fixture.root.join("transcript"), "").expect("transcript");
                assert_eq!(
                    fixture
                        .run("stop", &fixture.payload("Stop"), "", "0")
                        .status
                        .code(),
                    Some(2)
                );
            }
            if mode == "fail-open" {
                fs::create_dir_all(fixture.state.parent().expect("state parent")).expect("parent");
                fs::write(&fixture.state, "unreadable state directory").expect("failed state");
            }
            let payload = fixture.payload("PreToolUse");
            let output = fixture.run("pre-tool-use", &payload, response, code);
            assert_eq!(
                fs::read(fixture.root.join("capture")).expect("both logic paths ran"),
                payload
            );
            if code != "0" || mode == "on" {
                assert_eq!(output.status.code(), Some(2), "{mode} {name}");
            } else if name == "deny" {
                assert_eq!(output.status.code(), Some(0));
                assert_eq!(output.stdout, DENY.as_bytes());
            } else if name == "allow" && mode == "off" {
                assert_eq!(output.status.code(), Some(0));
                let expected = json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"},"systemMessage":String::from_utf8_lossy(superloop_claude_hook::heartbeat::pre_tool::OFF_WARNING)});
                assert_eq!(
                    output.stdout,
                    format!(
                        "{}\n",
                        serde_json::to_string(&expected).expect("warning reply")
                    )
                    .as_bytes()
                );
            } else {
                assert_eq!(output.status.code(), Some(i32::from(mode == "off")));
                assert_eq!(output.stdout, response.as_bytes());
            }
            if mode == "on" && code == "0" {
                assert_eq!(
                    output.stderr,
                    superloop_claude_hook::heartbeat::pre_tool::REFUSAL_REASON
                );
                assert_eq!(output.stdout, [] as [u8; 0]);
            }
        }
    }
}

fn isolated_and_combined_contexts() {
    for (command, event) in [
        ("session-start", "SessionStart"),
        ("user-prompt-submit", "UserPromptSubmit"),
    ] {
        for (rulebook, letters) in [(true, false), (false, true), (true, true)] {
            let fixture = Fixture::new(&format!("context-{command}-{rulebook}-{letters}"));
            fixture.contexts(rulebook, letters);
            let output = fixture.run(command, &fixture.payload(event), "", "0");
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(output.stderr, [] as [u8; 0]);
            let steps = if event == "SessionStart" {
                HOST_STEPS
            } else {
                ""
            };
            let notice = format!("{LETTERS}{steps}");
            let expected = if rulebook {
                let mut text = host_support::recorded(RULEBOOK);
                if letters {
                    text = format!("{text}\n\n{notice}");
                }
                format!(
                    "{{\"hookSpecificOutput\":{{\"hookEventName\":\"{event}\",\"additionalContext\":{}}}}}",
                    serde_json::to_string(&text).expect("quoted context")
                )
            } else {
                format!(
                    "{{\"hookSpecificOutput\":{{\"additionalContext\":{},\"hookEventName\":\"{event}\"}}}}",
                    serde_json::to_string(&notice).expect("quoted notice")
                )
            };
            assert_eq!(
                output.stdout,
                expected.as_bytes(),
                "{command} {rulebook} {letters}"
            );
        }
    }
}

fn isolated_stop() {
    let fixture = Fixture::new("stop");
    let silent = fixture.run("stop", &fixture.payload("Stop"), "", "0");
    assert_eq!(silent.status.code(), Some(0));
    assert_eq!(silent.stdout, [] as [u8; 0]);
    assert_eq!(silent.stderr, [] as [u8; 0]);
    fixture.enabled();
    fs::write(fixture.root.join("transcript"), "").expect("transcript");
    let stop = fixture.run("stop", &fixture.payload("Stop"), "", "0");
    assert_eq!(stop.status.code(), Some(2));
    assert_eq!(stop.stdout, [] as [u8; 0]);
    assert_eq!(stop.stderr, b"HEARTBEAT GUARD: no wakeup is currently armed and the heartbeat toggle is ON. did you use ListAgents, are all your watchers happy? Please set the ScheduleWakeup now (the turn then ends naturally on its result), or - if this turn genuinely ends blocked on the user with nothing in flight - run `superloop heartbeat off --harness claude` first, then end the turn.");
}

fn isolated_permission() {
    let fixture = Fixture::new("permission");
    fixture.enabled();
    let mut payload: Value =
        serde_json::from_slice(&fixture.payload("PreToolUse")).expect("payload");
    payload["tool_name"] = json!("Read");
    for response in [ALLOW, DENY, ""] {
        let result = fixture.run(
            "pre-tool-use",
            &serde_json::to_vec(&payload).expect("payload"),
            response,
            "0",
        );
        assert_eq!(result.status.code(), Some(0));
        assert_eq!(result.stdout, response.as_bytes());
        assert_eq!(result.stderr, [] as [u8; 0]);
    }
}

fn pinned_unprompted_message() {
    let fixture = Fixture::new("unprompted-message");
    fixture.enabled();
    let entries = [
        json!({"type":"user","message":{"content":"invented task"}}),
        json!({"type":"assistant","timestamp":"2099-01-01T00:00:00Z","message":{"content":[{"type":"tool_use","name":"ScheduleWakeup","id":"timer","input":{"delaySeconds":1200}}]}}),
        json!({"type":"user","timestamp":"2099-01-01T00:00:01Z","message":{"content":[{"type":"tool_result","tool_use_id":"timer","is_error":false}]}}),
    ];
    fs::write(
        fixture.root.join("transcript"),
        entries
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .expect("transcript");
    let output = fixture.run("stop", &fixture.payload("Stop"), "", "0");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stderr, b"HEARTBEAT GUARD EXCEPTION (unprompted arm): ScheduleWakeup was armed UNPROMPTED this turn (before any guard block). Protocol: never arm unprompted - work, reply in text, and arm only when this hook prompts (or run `superloop heartbeat off --harness claude` when genuinely blocked on the user).");
}

fn heartbeat_oracle_fixtures() {
    let oracle_root =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/heartbeat/fixtures/expected");
    for name in [
        "spec-block-stderr",
        "spec-invalid-field-fail-open",
        "spec-unreadable-state-fail-open",
        "spec-state-write-fail-open",
        "spec-nonnumeric-delay",
        "spec-list-feedback-turn-marker",
    ] {
        let oracle: Value = serde_json::from_slice(
            &fs::read(oracle_root.join(format!("{name}.json"))).expect("existing heartbeat oracle"),
        )
        .expect("oracle JSON");
        let fixture = Fixture::new(name);
        fixture.enabled();
        let mut payload: Value =
            serde_json::from_slice(&fixture.payload("Stop")).expect("Stop payload");
        let mut entries = vec![json!({"type":"user","message":{"content":"question"}})];
        match name {
            "spec-invalid-field-fail-open" => payload["session_id"] = json!(7),
            "spec-unreadable-state-fail-open" => fs::create_dir(fixture.state.join("guard-count-fixture")).expect("unreadable counter"),
            "spec-state-write-fail-open" => allow_state_writes(&fixture.state, false),
            "spec-nonnumeric-delay" => entries.extend([
                json!({"type":"assistant","timestamp":"2099-01-01T00:00:00Z","message":{"content":[{"type":"tool_use","name":"ScheduleWakeup","id":"timer","input":{"delaySeconds":"1800"}}]}}),
                json!({"type":"user","timestamp":"2099-01-01T00:00:01Z","message":{"content":[{"type":"tool_result","tool_use_id":"timer","is_error":false}]}}),
            ]),
            "spec-list-feedback-turn-marker" => entries.push(json!({"type":"user","message":{"content":[{"type":"text","text":"Stop hook feedback: retry"}]}})),
            _ => {}
        }
        let mut transcript = String::new();
        for entry in &entries {
            writeln!(transcript, "{entry}").expect("transcript string");
        }
        fs::write(fixture.root.join("transcript"), transcript).expect("oracle transcript");
        let output = fixture.run(
            "stop",
            &serde_json::to_vec(&payload).expect("oracle payload"),
            "",
            "0",
        );
        allow_state_writes(&fixture.state, true);
        if let Some(status) = oracle["specified"]["status"].as_i64() {
            assert_eq!(output.status.code().map(i64::from), Some(status), "{name}");
            assert_eq!(
                output.stdout,
                oracle["specified"]["stdout"]
                    .as_str()
                    .expect("oracle stdout")
                    .as_bytes(),
                "{name}"
            );
            if let Some(stderr) = oracle["specified"]["stderr"].as_str() {
                assert_eq!(output.stderr, stderr.as_bytes(), "{name}");
            } else {
                assert!(output.stderr.starts_with(b"HEARTBEAT GUARD:"));
            }
        } else {
            assert_eq!(output.status.code(), Some(2), "{name}");
            assert_eq!(output.stdout, b"");
            if name == "spec-list-feedback-turn-marker" {
                assert_eq!(
                    fs::read(fixture.state.join("guard-count-fixture")).expect("turn marker"),
                    b"b0 1"
                );
            }
        }
    }
}

fn instance_and_elf_refusals() {
    for (label, instance) in [
        (
            "duplicate",
            "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_MODE=enforce\n",
        ),
        ("shell", "PERMISSION_TRIAGE_MODE=$(echo audit)\n"),
        ("missing", ""),
    ] {
        let fixture = Fixture::new(label);
        fs::write(fixture.root.join(".claude/permission-triage.env"), instance)
            .expect("bad instance");
        let result = fixture.run("pre-tool-use", &fixture.payload("PreToolUse"), ALLOW, "0");
        assert_eq!(result.status.code(), Some(2));
        assert!(!fixture.root.join("capture").exists());
    }
    let fixture = Fixture::new("non-elf");
    fs::write(&fixture.helper, "#!/bin/sh\nexit 0\n").expect("script");
    let result = fixture.run("pre-tool-use", &fixture.payload("PreToolUse"), ALLOW, "0");
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("hook binary missing"));

    for (index, extra, accepted) in [
        (
            0,
            "PERMISSION_TRIAGE_HOOK_CEILING_MS=60000\nPERMISSION_TRIAGE_MODEL_DEADLINE_MS=55000\n",
            true,
        ),
        (1, "PERMISSION_TRIAGE_HOOK_CEILING_MS=60001\n", false),
        (2, "PERMISSION_TRIAGE_MODEL_DEADLINE_MS=55001\n", false),
        (3, "PERMISSION_TRIAGE_HOOK_CEILING_MS=0\n", false),
        (4, "PERMISSION_TRIAGE_MODEL_DEADLINE_MS=+1\n", false),
        (5, "PERMISSION_TRIAGE_MODEL=\"quoted\"\n", false),
        (6, "PERMISSION_TRIAGE_ISOLATION=classifier\n", false),
        (7, "\n", false),
    ] {
        let fixture = Fixture::new(&format!("instance-bound-{index}"));
        fs::write(
            fixture.root.join(".claude/permission-triage.env"),
            format!("{INSTANCE}{extra}"),
        )
        .expect("instance grammar fixture");
        let result = fixture.run("pre-tool-use", &fixture.payload("PreToolUse"), ALLOW, "0");
        assert_eq!(
            result.status.code(),
            Some(if accepted { 0 } else { 2 }),
            "{index}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(fixture.root.join("capture").exists(), accepted);
    }
}

/// A registry without a loop for this project attempts no entry, whose answer would be
/// mail: Stop keeps the plain heartbeat contract.
#[cfg(windows)]
fn stop_outside_a_loop_attempts_no_entry() {
    let fixture = Fixture::new("stop-outside-loop");
    fixture.contexts(false, true);
    let registry = fixture.root.join("registry.toml");
    let source = fs::read_to_string(&registry).expect("registry");
    fs::write(&registry, source.replace("project", "another-project"))
        .expect("registry without a loop for the project");
    let off = fixture.run("stop", &fixture.payload("Stop"), "", "0");
    assert_eq!(off.status.code(), Some(0));
    assert_eq!(off.stdout, [] as [u8; 0]);
    assert_eq!(off.stderr, [] as [u8; 0]);
    fixture.enabled();
    fs::write(fixture.root.join("transcript"), "").expect("transcript");
    let on = fixture.run("stop", &fixture.payload("Stop"), "", "0");
    assert_eq!(on.status.code(), Some(2));
    assert_eq!(on.stdout, [] as [u8; 0]);
    let reason = String::from_utf8(on.stderr).expect("heartbeat reason");
    assert!(reason.starts_with("HEARTBEAT GUARD:"), "{reason}");
    assert!(!reason.contains(LETTERS), "{reason}");
}

/// The deadline of the mail check ends a program that the entry started and that holds
/// the entry's output open, and the heartbeat prompt survives it.
#[cfg(windows)]
fn listing_deadline_ends_the_whole_entry_chain() {
    let fixture = Fixture::new("entry-chain");
    fixture.contexts(false, true);
    fixture.enabled();
    fs::write(fixture.root.join("transcript"), "").expect("transcript");
    let started = std::time::Instant::now();
    let output = fixture.run_fault("stop", &fixture.payload("Stop"), "", "0", "hang");
    assert!(started.elapsed() >= Duration::from_secs(5));
    assert_eq!(output.status.code(), Some(0));
    let reply: Value = serde_json::from_slice(&output.stdout).expect("Stop reply");
    assert_eq!(reply["decision"], "block", "{reply}");
    assert!(
        reply["systemMessage"]
            .as_str()
            .is_some_and(|text| text.contains("listing timed out after 5 s")),
        "{reply}"
    );
    // The host releases both files only with the end of the processes that hold them.
    for held in ["capture", ".local/bin/superloop.exe"] {
        while let Err(error) = fs::remove_file(fixture.root.join(held)) {
            assert_ne!(error.kind(), std::io::ErrorKind::NotFound, "{held}");
            assert!(started.elapsed() < HANG / 2, "{held}: {error}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// A program that the permission helper leaves behind holds the helper's output open. It
/// has ended when the answer arrives, so its file is free without a wait.
#[cfg(windows)]
fn permission_answer_follows_the_end_of_the_helpers_programs() {
    let fixture = Fixture::new("left-behind");
    let mut payload: Value =
        serde_json::from_slice(&fixture.payload("PreToolUse")).expect("payload");
    payload["tool_name"] = json!("Read");
    let payload = serde_json::to_vec(&payload).expect("payload");
    let output = fixture.run_fault("pre-tool-use", &payload, ALLOW, "0", "leave");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, ALLOW.as_bytes());
    fs::remove_file(fixture.root.join("left")).expect("released file");
}

/// Start a program that nobody awaits, and return once it holds its file.
#[cfg(windows)]
#[expect(clippy::zombie_processes, reason = "the adapter has to end it")]
fn leave_program_behind(held: &Path) {
    let _left = holding_program()
        .env("FIXTURE_CAPTURE", held)
        .spawn()
        .expect("program left behind");
    while !held.exists() {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Another process of this fixture, which holds the capture file.
#[cfg(windows)]
fn holding_program() -> Command {
    let mut program = Command::new(std::env::current_exe().expect("fixture executable"));
    program.arg("hold");
    program
}

/// Lifetime of a hanging entry, far beyond every deadline of the adapter.
#[cfg(windows)]
const HANG: Duration = Duration::from_secs(60);

/// Hold the capture file without sharing it, as a program that the entry started.
#[cfg(windows)]
fn hold_capture() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let path = std::env::var_os("FIXTURE_CAPTURE").expect("capture");
    let _held = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(path)
        .expect("held capture");
    std::thread::sleep(HANG);
}

/// Whether the entry is asked for its inbox listing.
#[cfg(unix)]
fn asks_listing(args: &[String]) -> bool {
    args.len() == 8 && args[..5] == ["enter", "alpha", "--", "/bin/sh", "-c"]
}

/// Whether the entry is asked for its inbox listing.
#[cfg(windows)]
fn asks_listing(args: &[String]) -> bool {
    args.len() == 6 && args[..3] == ["enter", "alpha", "--"] && args[4] == "_list-inbox"
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["hook"] {
        std::process::exit(helper());
    }
    #[cfg(windows)]
    if args == ["hold"] {
        return hold_capture();
    }
    #[cfg(unix)]
    if args == ["waits", "alpha", "--summary"] {
        // A registered loop without a waits directory adds no session line.
        return;
    }
    if asks_listing(&args) {
        #[cfg(windows)]
        if std::env::var_os("FIXTURE_HANG").is_some() {
            holding_program().status().expect("holding program");
        }
        std::io::stdout().write_all(b"1\n").expect("listing");
        return;
    }
    mismatch_has_no_effects();
    input_faults_and_panics();
    runtime_environment_cannot_redirect_permission();
    refusal_matrix();
    isolated_and_combined_contexts();
    isolated_permission();
    instance_and_elf_refusals();
    #[cfg(windows)]
    {
        stop_outside_a_loop_attempts_no_entry();
        listing_deadline_ends_the_whole_entry_chain();
        permission_answer_follows_the_end_of_the_helpers_programs();
    }
    isolated_stop();
    pinned_unprompted_message();
    heartbeat_oracle_fixtures();
    std::io::stdout().write_all(PASSED).expect("fixture result");
}
