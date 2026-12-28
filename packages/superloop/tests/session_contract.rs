use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};

/// Clear the environment and name the fixture as user and working root.
#[cfg(unix)]
fn isolate<'a>(command: &'a mut Command, home: &std::path::Path) -> &'a mut Command {
    command.env_clear().env("HOME", home).env("PWD", home)
}

/// Clear the environment and name the fixture as profile directory. Without
/// `USERPROFILE` the child would write into the profile of the account.
#[cfg(windows)]
fn isolate<'a>(command: &'a mut Command, home: &std::path::Path) -> &'a mut Command {
    command.env_clear().env("USERPROFILE", home).env(
        "SystemRoot",
        std::env::var_os("SystemRoot").expect("SystemRoot"),
    )
}

fn command(home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_superloop"));
    isolate(&mut command, home).current_dir(home);
    command
}

/// Status reads both session toggles without creating their absent state.
/// ´claim:session:status-keeps-absent-state-absent´
/// ´test:integration:session-status-does-not-create-absent-state´
#[test]
fn session_status_does_not_create_absent_state() {
    let home = tempfile::tempdir().expect("fixture");
    for subject in ["heartbeat", "orchestrator"] {
        let output = command(home.path()).arg(subject).output().expect("status");
        assert!(
            output.status.success(),
            "{subject}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status = String::from_utf8_lossy(&output.stdout);
        assert!(status.contains("[claude]"));
        assert!(status.contains("[antigravity]"));
        assert!(!home.path().join(".local").exists());
    }
}

/// A later failed timer result wins in the neutral decision, and malformed delays remain violations.
/// ´claim:session:repeated-timer-result-and-unprompted-arm´
/// ´test:integration:neutral-heartbeat-repeated-result-and-missing-delay´
#[test]
fn neutral_heartbeat_repeated_result_and_missing_delay() {
    let home = tempfile::tempdir().expect("fixture");
    assert!(
        command(home.path())
            .args(["heartbeat", "on", "--harness", "claude"])
            .output()
            .expect("enable")
            .status
            .success()
    );
    let transcript = home.path().join("observations.jsonl");
    let input = home.path().join("decision.json");
    fs::write(&input, serde_json::to_vec(&serde_json::json!({"schema":1,"cwd":home.path(),"session":"fixture","observations":transcript,"retry":false,"letters":{"kind":"empty"}})).expect("record")).expect("input");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs_f64();
    for (delay, expected) in [
        (Some(1200.0), "BlockPrompt"),
        (None, "BlockViolationAndPrompt"),
    ] {
        let mut rows = vec![
            serde_json::json!({"sidechain":false,"timestamp":now,"role":"user","real_user":true,"feedback":false,"results":[],"timers":[]}),
        ];
        if delay.is_some() {
            rows.push(serde_json::json!({"sidechain":false,"timestamp":now,"role":"user","real_user":false,"feedback":true,"results":[],"timers":[]}));
        }
        rows.push(serde_json::json!({"sidechain":false,"timestamp":now,"role":"assistant","real_user":false,"feedback":false,"results":[],"timers":[["timer-a",false,delay]]}));
        rows.push(serde_json::json!({"sidechain":false,"timestamp":now,"role":"user","real_user":false,"feedback":false,"results":[["timer-a",true]],"timers":[]}));
        if delay.is_some() {
            rows.push(serde_json::json!({"sidechain":false,"timestamp":now,"role":"user","real_user":false,"feedback":false,"results":[["timer-a",false]],"timers":[]}));
        }
        fs::write(
            &transcript,
            rows.iter()
                .map(serde_json::Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("transcript");
        let output = command(home.path())
            .args(["heartbeat", "decide"])
            .arg(&input)
            .output()
            .expect("decide");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).expect("decision");
        assert_eq!(result["terminal"], expected);
    }
}

/// Harness selection isolates flags and labels every status.
/// ´claim:session:harness-selection-isolates-flags´
/// ´test:integration:session-harness-selection-isolates-flags´
#[test]
fn session_harness_selection_isolates_flags() {
    let home = tempfile::tempdir().expect("fixture");
    let on = command(home.path())
        .args(["heartbeat", "on", "--harness", "antigravity"])
        .output()
        .expect("enable");
    assert!(on.status.success());
    assert!(String::from_utf8_lossy(&on.stdout).contains("ON [antigravity]"));
    let all = command(home.path())
        .args(["heartbeat", "status", "--all"])
        .output()
        .expect("both statuses");
    assert!(all.status.success());
    let text = String::from_utf8(all.stdout).expect("UTF-8");
    assert!(text.contains("OFF [claude]"));
    assert!(text.contains("ON [antigravity]"));
    let invalid = command(home.path())
        .args(["heartbeat", "off", "--all"])
        .output()
        .expect("invalid combination");
    assert_eq!(invalid.status.code(), Some(2));
}

/// Ambiguous automatic mutation refuses before creating state.
/// ´claim:session:ambiguous-auto-refuses-mutation´
/// ´test:integration:session-ambiguous-auto-refuses-mutation´
#[test]
fn session_ambiguous_auto_refuses_mutation() {
    let home = tempfile::tempdir().expect("fixture");
    for action in ["on", "off"] {
        let output = command(home.path())
            .args(["heartbeat", action])
            .output()
            .expect("ambiguous toggle");
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("--harness claude"));
        assert!(!home.path().join(".local").exists());
    }
    let selected = command(home.path())
        .args(["heartbeat", "on"])
        .env("ANTIGRAVITY_AGENT", "agent")
        .output()
        .expect("automatic selection");
    assert!(selected.status.success());
    assert!(String::from_utf8_lossy(&selected.stdout).contains("[antigravity]"));
}

/// Conflicting harness markers remain ambiguous even with a Claude state override.
/// ´claim:session:conflicting-auto-refuses-override´
/// ´test:integration:session-conflicting-auto-refuses-override´
#[test]
fn session_conflicting_auto_refuses_override() {
    let home = tempfile::tempdir().expect("fixture");
    let custom = home.path().join("configured-state");
    for action in ["on", "off"] {
        let output = command(home.path())
            .args(["orchestrator", action])
            .env("ANTIGRAVITY_AGENT", "agent")
            .env("CLAUDECODE", "active")
            .env("ORCHESTRATOR_STATE_DIR", &custom)
            .output()
            .expect("conflicting toggle");
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("--harness claude"));
        assert!(!custom.exists());
        assert!(!home.path().join(".local").exists());
    }
}

/// Orchestrator selection respects its explicit Claude directory and Antigravity root.
/// ´claim:session:orchestrator-harness-state-is-isolated´
/// ´test:integration:orchestrator-harness-state-is-isolated´
#[test]
fn orchestrator_harness_state_is_isolated() {
    let home = tempfile::tempdir().expect("fixture");
    let custom = home.path().join("configured-state");
    let explicit = command(home.path())
        .args(["orchestrator", "off", "--harness", "antigravity"])
        .env("ORCHESTRATOR_STATE_DIR", &custom)
        .output()
        .expect("Antigravity toggle");
    assert!(explicit.status.success());
    assert!(String::from_utf8_lossy(&explicit.stdout).contains("[antigravity]"));
    assert!(!custom.exists());
    assert!(
        home.path()
            .join(".local/state/superloop-tools/hook/antigravity")
            .exists()
    );
    let all = command(home.path())
        .args(["orchestrator", "status", "--all"])
        .env("ORCHESTRATOR_STATE_DIR", &custom)
        .output()
        .expect("both statuses");
    assert!(all.status.success());
    let text = String::from_utf8(all.stdout).expect("UTF-8");
    assert!(text.contains("ON [claude]"));
    assert!(text.contains("harness: claude"));
    assert!(text.contains("OFF [antigravity]"));
    assert!(text.contains("harness: antigravity"));
    let auto = command(home.path())
        .args(["orchestrator", "on"])
        .env("ORCHESTRATOR_STATE_DIR", &custom)
        .output()
        .expect("configured Claude selection");
    assert!(auto.status.success());
    assert!(custom.exists());
    let invalid = command(home.path())
        .args(["orchestrator", "status", "--all", "--harness", "auto"])
        .output()
        .expect("invalid all selection");
    assert_eq!(invalid.status.code(), Some(2));
}

/// Equivalent neutral and harness observations reach the same heartbeat verdict.
/// ´claim:session:neutral-heartbeat-agrees-with-adapter´
/// ´test:integration:neutral-heartbeat-decisions-agree-with-adapter-verdicts´
#[test]
fn neutral_heartbeat_decisions_agree_with_adapter_verdicts() {
    let adapter = std::env::var_os("SUPERLOOP_TEST_CLAUDE_HOOK")
        .expect("SUPERLOOP_TEST_CLAUDE_HOOK must bind the built adapter");
    for enabled in [false, true] {
        let home = tempfile::tempdir().expect("fixture");
        let transcript = home.path().join("observations.jsonl");
        fs::write(&transcript, b"").expect("empty observations");
        if enabled {
            assert!(
                command(home.path())
                    .args(["heartbeat", "on", "--harness", "claude"])
                    .output()
                    .expect("toggle")
                    .status
                    .success()
            );
        }
        let input = home.path().join("decision.json");
        fs::write(&input,serde_json::to_vec(&serde_json::json!({"schema":1,"cwd":home.path(),"session":"neutral","observations":transcript,"retry":false,"letters":{"kind":"empty"}})).expect("record")).expect("input");
        for kind in ["unread", "history"] {
            let legacy = home.path().join("legacy.json");
            fs::write(&legacy, serde_json::to_vec(&serde_json::json!({"schema":1,"cwd":home.path(),"session":"legacy","observations":transcript,"retry":false,"letters":{"kind":kind,"text":"private correspondence metadata"}})).expect("legacy record")).expect("legacy input");
            let refused = command(home.path())
                .args(["heartbeat", "decide"])
                .arg(&legacy)
                .output()
                .expect("retired metadata form");
            assert!(
                !refused.status.success(),
                "retired {kind} metadata must not remain reachable"
            );
            assert!(!String::from_utf8_lossy(&refused.stdout).contains("private correspondence"));
        }
        let output = command(home.path())
            .args(["heartbeat", "decide"])
            .arg(&input)
            .output()
            .expect("decision");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("neutral decision");
        let terminal = result["terminal"].as_str().expect("terminal");
        if !enabled {
            assert_eq!(terminal, "AllowSilent");
        }
        let mut hook = isolate(Command::new(&adapter).arg("stop"), home.path())
            .current_dir(home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("adapter");
        let payload=serde_json::to_vec(&serde_json::json!({"hook_event_name":"Stop","cwd":home.path(),"session_id":"adapter","transcript_path":transcript})).expect("harness input");
        hook.stdin
            .take()
            .expect("stdin")
            .write_all(&payload)
            .expect("payload");
        let reply = hook.wait_with_output().expect("reply");
        assert_eq!(
            terminal.starts_with("Block"),
            reply.status.code() == Some(2),
            "terminal={terminal} status={} stdout={} stderr={}",
            reply.status,
            String::from_utf8_lossy(&reply.stdout),
            String::from_utf8_lossy(&reply.stderr)
        );
    }
}

/// Equivalent neutral and harness observations publish the same rulebook injection.
/// ´claim:session:neutral-rulebook-agrees-with-adapter´
/// ´test:integration:neutral-orchestrator-and-adapter-publish-the-same-rulebook-decision´
#[test]
fn neutral_orchestrator_and_adapter_publish_the_same_rulebook_decision() {
    let home = tempfile::tempdir().expect("fixture");
    let rulebook = home.path().join("rules.md");
    fs::write(&rulebook, "# Rules\nKeep the measured evidence.\n").expect("rules");
    let input = home.path().join("decision.json");
    fs::write(&input, serde_json::to_vec(&serde_json::json!({"schema":1,"kind":"start","class":"fresh","session":"neutral","cwd":home.path(),"source":"startup"})).expect("record")).expect("input");
    let output = command(home.path())
        .args(["orchestrator", "decide"])
        .arg(&input)
        .env("ORCHESTRATION_FILE", &rulebook)
        .env("ORCHESTRATOR_STATE_DIR", home.path().join("neutral-state"))
        .output()
        .expect("neutral decision");
    assert!(output.status.success(), "{output:?}");
    let neutral: serde_json::Value = serde_json::from_slice(&output.stdout).expect("decision");
    let mut child = isolate(
        Command::new(
            std::env::var_os("SUPERLOOP_TEST_CLAUDE_HOOK").expect("SUPERLOOP_TEST_CLAUDE_HOOK"),
        )
        .arg("session-start"),
        home.path(),
    )
    .env("ORCHESTRATION_FILE", &rulebook)
    .env("ORCHESTRATOR_STATE_DIR", home.path().join("adapter-state"))
    .env("ENTER_LOOP_REGISTRY", home.path().join("absent-registry"))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("adapter");
    child.stdin.take().expect("stdin").write_all(&serde_json::to_vec(&serde_json::json!({"hook_event_name":"SessionStart","session_id":"adapter","cwd":home.path(),"source":"startup"})).expect("payload")).expect("write");
    let output = child.wait_with_output().expect("reply");
    assert!(output.status.success(), "{output:?}");
    let adapter: serde_json::Value = serde_json::from_slice(&output.stdout).expect("adapter reply");
    assert!(neutral["injection"].is_string(), "{neutral}");
    assert_eq!(
        neutral["injection"],
        adapter["hookSpecificOutput"]["additionalContext"]
    );
}

/// The public session interface rejects harness-shaped records and advertises its subjects.
/// ´claim:session:neutral-session-rejects-harness-shapes´
/// ´test:integration:neutral-session-rejects-harness-payload-and-help-lists-subjects´
#[test]
fn neutral_session_rejects_harness_payload_and_help_lists_subjects() {
    let home = tempfile::tempdir().expect("fixture");
    let input = home.path().join("harness.json");
    fs::write(&input, b"{\"hook_event_name\":\"Stop\"}").expect("input");
    for subject in ["heartbeat", "orchestrator"] {
        let output = command(home.path())
            .args([subject, "decide"])
            .arg(&input)
            .output()
            .expect("refusal");
        assert_eq!(output.status.code(), Some(2));
        assert!(!home.path().join(".local").exists());
    }
    let output = command(home.path()).arg("--help").output().expect("help");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).expect("help text");
    for word in [
        "enter",
        "provision",
        "verify",
        "show",
        "run-bridge",
        "account",
        "heartbeat",
        "orchestrator",
    ] {
        assert!(help.contains(word), "missing {word}");
    }
}

/// Private bridges copy the root bytes, repeat unchanged and select bridge dispatch before version handling.
/// ´claim:session:bridges-copy-root-and-dispatch-by-name´
/// ´test:integration:bridge-install-copies-the-root-and-repeats-without-changes´
#[cfg(unix)]
#[test]
fn bridge_install_copies_the_root_and_repeats_without_changes() {
    let home = tempfile::tempdir().expect("fixture");
    let registry = home.path().join("registry.toml");
    fs::write(&registry,"namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{name = \"alpha\", uid = 41001, launch = \"dev/alpha\"}]\n").expect("registry");
    let destination = home.path().join("libexec/superloop");
    for changed in [2, 0] {
        let output = command(home.path())
            .arg("_install-bridges")
            .arg(&registry)
            .arg(&destination)
            .output()
            .expect("install");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
        assert_eq!(result["changed"], changed);
        for kind in ["gpg", "ssh"] {
            assert_eq!(
                fs::read(destination.join(format!("alpha-{kind}"))).expect("bridge"),
                fs::read(env!("CARGO_BIN_EXE_superloop")).expect("binary")
            );
        }
    }
    let output = Command::new(destination.join("alpha-gpg"))
        .arg("--version")
        .env_clear()
        .env("HOME", home.path())
        .env("ENTER_LOOP_REGISTRY", &registry)
        .output()
        .expect("bridge dispatch");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("\"kind\":\"version\""),
        "bridge must dispatch before root version handling"
    );
}

/// Names in a state directory as the filesystem stores them. Opening a file
/// ignores letter case, so only the listed name shows which key was derived.
#[cfg(windows)]
fn stored_names(state: &std::path::Path) -> Vec<String> {
    fs::read_dir(state)
        .expect("state")
        .map(|entry| {
            let name = entry.expect("state entry").file_name();
            name.into_string().expect("Unicode name")
        })
        .collect()
}

/// Every spelling of one directory switches and reads the same flag.
/// ´claim:session:windows-spellings-of-one-directory-share-one-flag´
/// ´test:integration:windows-session-switches-share-one-flag-per-directory´
#[cfg(windows)]
#[test]
fn windows_session_switches_share_one_flag_per_directory() {
    let home = tempfile::tempdir().expect("fixture");
    let project = home.path().join("Project Folder");
    fs::create_dir(&project).expect("project");
    let text = project.to_str().expect("Unicode fixture");
    let spellings = [
        text.to_owned(),
        text.to_ascii_uppercase(),
        text.replace('\\', "/"),
        format!("{text}\\"),
    ];
    let state = home.path().join(".local/state/superloop-tools/hook");
    let run = |subject: &str, action: &str, spelling: &str| {
        let output = command(home.path())
            .args([subject, action, "--harness", "claude"])
            .current_dir(spelling)
            .output()
            .expect("toggle");
        assert!(output.status.success(), "{subject} {action}: {output:?}");
        String::from_utf8(output.stdout).expect("UTF-8")
    };
    for (subject, set, clear, status) in [
        ("heartbeat", "on", "off", "ON [claude]"),
        ("orchestrator", "off", "on", "OFF [claude]"),
    ] {
        run(subject, set, text);
        let expected = stored_names(&state);
        assert_eq!(expected.len(), 1, "{expected:?}");
        assert!(expected[0].ends_with("-Project Folder"), "{expected:?}");
        for writer in &spellings {
            // An existing file would keep its name whatever key the writer derives.
            run(subject, clear, text);
            assert!(stored_names(&state).is_empty(), "{writer}");
            run(subject, set, writer);
            assert_eq!(stored_names(&state), expected, "{writer}");
            for reader in &spellings {
                let shown = run(subject, "status", reader);
                assert!(shown.starts_with(status), "{writer} {reader}: {shown}");
            }
        }
        for writer in &spellings {
            run(subject, set, text);
            run(subject, clear, writer);
            assert!(stored_names(&state).is_empty(), "{writer}");
        }
    }
}

/// A directory whose key exceeds one file name refuses by name without state.
/// ´claim:session:windows-overlong-project-key-refuses-without-state´
/// ´test:integration:windows-session-refuses-an-unrepresentable-directory´
#[cfg(windows)]
#[test]
fn windows_session_refuses_an_unrepresentable_directory() {
    // Longer than a key may be, yet short enough for a working directory.
    const LENGTH: usize = 240;
    let home = tempfile::tempdir().expect("fixture");
    let base = home.path().to_str().expect("Unicode fixture");
    let project = home
        .path()
        .join("p".repeat(LENGTH - 1 - base.encode_utf16().count()));
    fs::create_dir(&project).expect("project");
    for (subject, action) in [
        ("heartbeat", "on"),
        ("heartbeat", "off"),
        ("heartbeat", "status"),
        ("orchestrator", "on"),
        ("orchestrator", "off"),
    ] {
        let output = command(home.path())
            .args([subject, action, "--harness", "claude"])
            .current_dir(&project)
            .output()
            .expect("toggle");
        assert_eq!(output.status.code(), Some(2), "{subject} {action}");
        assert_eq!(output.stdout, b"", "{subject} {action}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!("superloop {subject}: project-key-unrepresentable\n")
        );
        assert!(!home.path().join(".local").exists(), "{subject} {action}");
    }
}

/// The profile directory is the user root, also behind a leading tilde; `HOME`
/// and `PWD` select nothing.
/// ´claim:session:windows-state-follows-the-profile-and-not-home-or-pwd´
/// ´test:integration:windows-session-state-lies-below-the-profile´
#[cfg(windows)]
#[test]
fn windows_session_state_lies_below_the_profile() {
    let home = tempfile::tempdir().expect("fixture");
    let foreign = tempfile::tempdir().expect("foreign root");
    for (configured, directory) in [
        (None, ".local/state/superloop-tools/hook"),
        (Some("~/slash"), "slash"),
        (Some(r"~\backslash"), "backslash"),
    ] {
        let mut switch = command(home.path());
        switch
            .args(["orchestrator", "off", "--global", "--harness", "claude"])
            .env("HOME", foreign.path())
            .env("PWD", foreign.path());
        if let Some(configured) = configured {
            switch.env("ORCHESTRATOR_STATE_DIR", configured);
        }
        let output = switch.output().expect("toggle");
        assert!(output.status.success(), "{output:?}");
        assert!(
            home.path()
                .join(directory)
                .join("orchestrator-disabled-GLOBAL")
                .is_file(),
            "{directory}"
        );
    }
    assert_eq!(
        fs::read_dir(foreign.path()).expect("foreign root").count(),
        0
    );
}

/// The adapter sees a switch that was set from another spelling of its project.
/// ´claim:session:windows-adapter-reads-a-switch-set-under-another-spelling´
/// ´test:integration:windows-switch-and-adapter-share-one-project-state´
#[cfg(windows)]
#[test]
fn windows_switch_and_adapter_share_one_project_state() {
    let adapter = std::env::var_os("SUPERLOOP_TEST_CLAUDE_HOOK")
        .expect("SUPERLOOP_TEST_CLAUDE_HOOK must bind the built adapter");
    let home = tempfile::tempdir().expect("fixture");
    let project = home.path().join("Project Folder");
    fs::create_dir(&project).expect("project");
    let transcript = home.path().join("transcript.jsonl");
    fs::write(&transcript, b"").expect("empty transcript");
    let switched = project
        .to_str()
        .expect("Unicode fixture")
        .to_ascii_uppercase();
    for (action, blocks) in [("on", true), ("off", false)] {
        let toggle = command(home.path())
            .args(["heartbeat", action, "--harness", "claude"])
            .current_dir(&switched)
            .output()
            .expect("toggle");
        assert!(toggle.status.success(), "{toggle:?}");
        if blocks {
            let names = stored_names(&home.path().join(".local/state/superloop-tools/hook"));
            assert_eq!(names.len(), 1, "{names:?}");
            assert!(names[0].ends_with("-Project Folder"), "{names:?}");
        }
        let mut hook = isolate(Command::new(&adapter).arg("stop"), home.path())
            .current_dir(&project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("adapter");
        let payload = serde_json::json!({"hook_event_name":"Stop","cwd":project,"session_id":"adapter","transcript_path":transcript});
        hook.stdin
            .take()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("payload");
        let reply = hook.wait_with_output().expect("reply");
        assert_eq!(
            reply.status.code() == Some(2),
            blocks,
            "{action}: {reply:?}"
        );
    }
}
