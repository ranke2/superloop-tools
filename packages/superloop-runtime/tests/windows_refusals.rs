#![cfg(windows)]

use std::fs;
use std::process::{Command, Output};

use serde_json::Value;

/// Run in an empty directory with an engine selector and an agent that any
/// reader would report by name, and require that nothing was created.
fn run(args: &[&str]) -> Output {
    let directory = tempfile::tempdir().expect("fixture");
    let output = Command::new(env!("CARGO_BIN_EXE_superloop-runtime"))
        .args(args)
        .current_dir(directory.path())
        .env("HOME", directory.path())
        .env("SUPERLOOP_RUNTIME_ENGINE_ARGV", "malformed")
        .env("CODEX_REAL_BIN", directory.path().join("absent-agent"))
        .env_remove("CLAUDE_TOOLBOX")
        .output()
        .expect("runtime");
    assert_eq!(
        fs::read_dir(directory.path())
            .expect("fixture listing")
            .count(),
        0
    );
    output
}

fn record(output: &Output, status: i32) -> Value {
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    let record: Value = serde_json::from_slice(&output.stderr).expect("one JSON record");
    assert_eq!(record["command"], "superloop-runtime");
    record
}

/// # Panics
/// Panics only if a verb misses its named refusal, status or empty stdout.
/// ´test:integration:windows-verbs-refuse-by-name-before-any-effect´
#[test]
fn windows_verbs_refuse_by_name_before_any_effect() {
    for (args, refusal) in [
        (
            &["create"][..],
            "host-unsupported: create requires a Podman container engine",
        ),
        (
            &["status"],
            "host-unsupported: status requires a Podman container engine",
        ),
        (
            &["exec", "--", "--version"],
            "host-unsupported: exec requires a Podman container engine",
        ),
        (
            &["run-toolbox", "--", "--version"],
            "host-unsupported: run-toolbox requires a Toolbox container",
        ),
    ] {
        let record = record(&run(args), 2);
        assert_eq!(record["kind"], "diagnostic");
        assert_eq!(record["message"], refusal);
    }
}

/// # Panics
/// Panics only if version, help or usage output differs from its record.
/// ´test:integration:windows-version-help-and-usage-need-no-runtime´
#[test]
fn windows_version_help_and_usage_need_no_runtime() {
    assert_eq!(
        record(&run(&["--version"]), 0)["fields"]["version"],
        concat!("superloop-runtime ", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(record(&run(&["--help"]), 0)["kind"], "help");
    for args in [&["create", "unexpected"][..], &["unknown"], &[]] {
        assert_eq!(record(&run(args), 2)["kind"], "usage_error");
    }
}
