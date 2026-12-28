//! Every Windows command refuses by name with status 2 and touches no file.
#![cfg(windows)]

use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const OBSERVER: &str = "superloop-credential-custody";
const FIXTURE: &str = "credential-fixture";
const RECORD: &[u8] = b"not a record";

fn observer() -> Command {
    Command::new(env!("CARGO_BIN_EXE_superloop-credential-custody"))
}

fn fixture() -> Command {
    Command::new(env!("CARGO_BIN_EXE_credential-fixture"))
}

/// Require exactly one JSON diagnostic line, empty standard output and status 2.
fn assert_refused(output: &Output, program: &str, command: &str, property: &str) {
    assert_eq!(output.status.code(), Some(2), "{command}");
    assert_eq!(output.stdout, b"", "{command}");
    let text = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        json!({
            "schema": 1,
            "command": program,
            "kind": "diagnostic",
            "message": format!("host-unsupported: {command} requires {property}"),
        })
    );
}

/// Run the arguments in a directory holding one malformed record and require
/// that the directory is left as it was.
fn run_beside_record(mut command: Command, arguments: &str) -> Output {
    let directory = tempfile::tempdir().unwrap();
    let record = directory.path().join("record.json");
    fs::write(&record, RECORD).unwrap();
    let output = command
        .args(arguments.split_whitespace())
        .current_dir(directory.path())
        .output()
        .unwrap();
    let entries: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, [Path::new("record.json").as_os_str()]);
    assert_eq!(fs::read(&record).unwrap(), RECORD);
    output
}

/// A malformed and an absent record meet the same refusal, so neither is read.
///
/// ´test:integration:windows-commands-refuse-before-any-file-access´
#[test]
fn windows_commands_refuse_before_any_file_access() {
    for (command, operands, property) in [
        (
            "length-observe",
            "--case sample --receipt result",
            "systemd-sealed-files",
        ),
        (
            "format-discover",
            "--case sample --receipt result",
            "systemd-sealed-files",
        ),
        (
            "identity-check",
            "--calibration absent-calibration --receipt result",
            "systemd-sealed-files",
        ),
        (
            "calibration-run",
            "--campaign sample",
            "systemd-launcher-confinement",
        ),
        (
            "descriptors",
            "--case sample",
            "systemd-launcher-confinement",
        ),
        (
            "barrier-release",
            "--case sample",
            "systemd-launcher-confinement",
        ),
        (
            "completion",
            "--case sample",
            "systemd-launcher-confinement",
        ),
    ] {
        for record in ["record.json", "absent.json"] {
            let arguments = format!("{command} --parameters {record} {operands}");
            assert_refused(
                &run_beside_record(observer(), &arguments),
                OBSERVER,
                command,
                property,
            );
        }
    }
}

/// ´test:integration:windows-fixture-refuses-before-any-file-access´
#[test]
fn windows_fixture_refuses_before_any_file_access() {
    for record in ["record.json", "absent.json"] {
        assert_refused(
            &run_beside_record(fixture(), &format!("emit --case-record {record}")),
            FIXTURE,
            "emit",
            "supervisor-descriptor-passing",
        );
    }
}

/// ´test:integration:windows-control-plane-keeps-its-classes´
#[test]
fn windows_control_plane_keeps_its_classes() {
    for (make, program) in [
        (observer as fn() -> Command, OBSERVER),
        (fixture as fn() -> Command, FIXTURE),
    ] {
        for (argument, status, kind) in [
            ("--help", 0, "help"),
            ("--version", 0, "version"),
            ("--unknown=SENSITIVE_SENTINEL", 2, "usage_error"),
        ] {
            let output = make().arg(argument).output().unwrap();
            assert_eq!(output.status.code(), Some(status), "{program} {argument}");
            assert_eq!(output.stdout, b"");
            assert!(!String::from_utf8_lossy(&output.stderr).contains("SENSITIVE_SENTINEL"));
            let record: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(record["command"], program);
            assert_eq!(record["kind"], kind);
        }
    }
}

/// A recognized command with a malformed call is a usage error, not a refusal.
///
/// ´test:integration:windows-command-usage-errors-precede-the-refusal´
#[test]
fn windows_command_usage_errors_precede_the_refusal() {
    for (make, program, arguments) in [
        (
            observer as fn() -> Command,
            OBSERVER,
            "calibration-run --parameters record.json --case sample",
        ),
        (
            observer,
            OBSERVER,
            "completion --parameters record.json --campaign sample",
        ),
        (
            observer,
            OBSERVER,
            "descriptors --parameters record.json --campaign sample",
        ),
        (
            observer,
            OBSERVER,
            "barrier-release --parameters record.json --campaign sample",
        ),
        (
            observer,
            OBSERVER,
            "length-observe --parameters record.json --case sample",
        ),
        (fixture, FIXTURE, "emit"),
        (fixture, FIXTURE, "emit --case-record record.json --unknown"),
    ] {
        let output = run_beside_record(make(), arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments}");
        assert_eq!(output.stdout, b"", "{arguments}");
        let record: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(record["command"], program, "{arguments}");
        assert_eq!(record["kind"], "usage_error", "{arguments}");
    }
}
