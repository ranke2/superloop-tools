//! The direct command entry of the built program on Windows: a caller without an
//! attested loop identity gets a named refusal, whatever its environment says.
#![cfg(windows)]

use serde_json::{Value, json};
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// Refuse one call whose environment names `profile` and return its record.
fn refused(profile: &Path, arguments: &[&str], input: &Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_superloop"))
        .arg("command")
        .args(arguments)
        .current_dir(profile)
        .env("USERPROFILE", profile)
        .env("HOME", profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("built entry");
    // A refused argument form ends the entry before it reads its input.
    let _written = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.to_string().as_bytes());
    let output = child.wait_with_output().expect("entry result");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, b"");
    serde_json::from_slice(&output.stderr).expect("named refusal")
}

/// A profile below a folder tree that looks entered, with a policy beside it.
fn entered_looking_profile(root: &Path) -> std::path::PathBuf {
    let area = root.join(".var").join("loops").join("alpha");
    for tier in ["private", "policy", "direct"] {
        fs::create_dir_all(area.join(tier)).expect("tier");
    }
    fs::write(area.join("policy").join("snapshot.json"), "{}").expect("snapshot");
    area.join("private")
}

/// Neither the profile path nor a policy that the caller wrote stands in for the
/// token's marker, and nothing is created.
/// ´claim:command:windows-caller-environment-attests-no-loop-and-creates-nothing´
/// ´test:integration:windows-command-caller-environment-attests-no-loop´
#[test]
fn windows_command_caller_environment_attests_no_loop() {
    let root = tempfile::tempdir().expect("fixture root");
    let profile = entered_looking_profile(root.path());
    let binding = json!({"request_id":"fixture","context_digest":"fixture"});
    for (action, input) in [
        ("status", json!({"schema":1,"binding":null,"resolve":null})),
        ("claim", json!({"schema":1,"binding":binding})),
        ("answer", json!({"schema":1,"answer":{"binding":binding}})),
        (
            "complete",
            json!({"schema":1,"binding":binding,"outcome":null}),
        ),
    ] {
        let refusal = refused(&profile, &[action, "alpha"], &input);
        assert_eq!(
            refusal["rule"], "identity-strength-insufficient",
            "{action}: {refusal}"
        );
    }
    assert_eq!(fs::read_dir(&profile).expect("profile").count(), 0);
    let journal = profile.with_file_name("direct");
    assert_eq!(fs::read_dir(journal).expect("journal").count(), 0);
}

/// The envelope is checked before the identity, so a wrong one keeps its own rule.
/// ´claim:command:windows-command-checks-the-envelope-before-the-identity´
/// ´test:integration:windows-command-refuses-a-wrong-envelope-first´
#[test]
fn windows_command_refuses_a_wrong_envelope_first() {
    let root = tempfile::tempdir().expect("fixture root");
    let status = json!({"schema":1,"binding":null,"resolve":null});
    for (arguments, input) in [
        (&[][..], &status),
        (&["status"], &status),
        (&["other", "alpha"], &status),
        (
            &["status", "alpha"],
            &json!({"schema":2,"binding":null,"resolve":null}),
        ),
        (&["judge", "alpha"], &json!({"schema":1,"request":{}})),
    ] {
        let refusal = refused(root.path(), arguments, input);
        assert_eq!(
            refusal["rule"], "execute-command-request-shape",
            "{arguments:?}: {refusal}"
        );
    }
    assert_eq!(fs::read_dir(root.path()).expect("profile").count(), 0);
}
