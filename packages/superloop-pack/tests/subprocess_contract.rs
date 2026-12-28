//! # `superloop-pack` subprocess contract matrix
//!
//! | Matrix | Tests | Contract |
//! |---|---:|---|
//! | Control paths | 2 | Help and usage end in one status-matching agent-text report |
//! | Windows host | 1 | Commands that need Unix file modes or a device identity refuse by name |

use std::process::{Command, Output};

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_superloop-pack"))
}

fn report_count(output: &Output) -> usize {
    output
        .stdout
        .windows(b"RUN-REPORT".len())
        .filter(|window| *window == b"RUN-REPORT")
        .count()
}

/// ´test:integration:help-is-agent-text-success-with-one-terminal-report´
#[test]
fn help_is_agent_text_success_with_one_terminal_report() {
    let output = command().arg("--help").output().expect("help subprocess");

    assert_eq!(output.status.code(), Some(0));
    assert!(
        output
            .stdout
            .starts_with(b"Build and verify provenance-bound")
    );
    assert!(output.stdout.ends_with(b"verdict=ok\n"));
    assert_eq!(report_count(&output), 1);
    assert_eq!(output.stderr, [] as [u8; 0]);
    assert!(String::from_utf8_lossy(&output.stdout).contains("stage-verify"));
    let old_form = command().arg("verify").output().expect("retired form");
    assert_eq!(old_form.status.code(), Some(2));
}

/// ´test:integration:usage-refusal-is-path-free-and-status-matched´
#[test]
fn usage_refusal_is_path_free_and_status_matched() {
    let output = command()
        .arg("--unknown=SHOULD_NOT_APPEAR")
        .output()
        .expect("usage subprocess");
    let text = String::from_utf8(output.stdout).expect("UTF-8 usage report");

    assert_eq!(output.status.code(), Some(2));
    assert!(text.starts_with("superloop-pack: usage_error:"));
    assert!(!text.contains("SHOULD_NOT_APPEAR"));
    assert!(text.ends_with("verdict=FAILED\n"));
    assert_eq!(text.matches("RUN-REPORT").count(), 1);
    assert_eq!(output.stderr, [] as [u8; 0]);
}

/// Each command that Windows cannot carry refuses by name with status 2 and creates nothing.
///
/// ´test:integration:windows-commands-refuse-by-name-and-create-nothing´
#[cfg(windows)]
#[test]
fn windows_commands_refuse_by_name_and_create_nothing() {
    let modes = "exact source bytes and file modes";
    for (arguments, property) in [
        (
            "cut --tag v1 --manifest set.toml --out out --author Fixture",
            modes,
        ),
        (
            "release --repository out --version 1.0.0 --manifest set.toml --author Fixture --check",
            modes,
        ),
        (
            "replay --since v0 --tag v1 --manifest set.toml --out out --previous out --public-root root --burn-register burn.toml --linter linter",
            modes,
        ),
        (
            "stage-verify --pack pack.zip --burn-register burn.toml --linter linter --staging out",
            "a filesystem device identity",
        ),
    ] {
        let directory = tempfile::tempdir().expect("empty working directory");
        let output = command()
            .args(arguments.split(' '))
            .current_dir(directory.path())
            .output()
            .expect("refused subprocess");
        let name = arguments.split(' ').next().expect("command name");
        let text = String::from_utf8(output.stdout.clone()).expect("UTF-8 refusal");

        assert_eq!(output.status.code(), Some(2), "{text}");
        assert_eq!(
            text.lines().next(),
            Some(format!("host-unsupported: {name} requires {property}").as_str())
        );
        assert!(text.ends_with("verdict=refused\n"));
        assert_eq!(report_count(&output), 1);
        assert_eq!(output.stderr, [] as [u8; 0]);
        assert_eq!(
            std::fs::read_dir(directory.path())
                .expect("working directory listing")
                .count(),
            0
        );
    }
}
