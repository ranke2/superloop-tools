#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const BINARY: &str = env!("CARGO_BIN_EXE_superloop-run-report");
const REFUSAL: &str = "host-unsupported: superloop-run-report requires a Linux compute node\n";

fn invoke(args: &[&str], directory: &Path) -> Output {
    Command::new(BINARY)
        .args(args)
        .current_dir(directory)
        .output()
        .expect("superloop-run-report subprocess")
}

fn assert_refused(output: &Output) {
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(String::from_utf8_lossy(&output.stderr), REFUSAL);
}

/// ´test:integration:windows-refuses-without-starting-the-command´
#[test]
fn windows_refuses_without_starting_the_command() {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("run-report-refusal-{}", std::process::id()));
    fs::create_dir(&directory).expect("fresh fixture directory");

    let output = invoke(
        &["cmd.exe", "/d", "/c", "type", "nul", ">", "child-ran"],
        &directory,
    );

    assert_refused(&output);
    // Removal succeeds only while the directory is empty, so it also proves that no marker exists.
    fs::remove_dir(&directory).expect("the refused command left no file");
}

/// ´test:integration:windows-refuses-an-empty-command´
#[test]
fn windows_refuses_an_empty_command() {
    assert_refused(&invoke(&[], Path::new(env!("CARGO_TARGET_TMPDIR"))));
}

/// ´test:integration:windows-answers-a-sole-version-argument´
#[test]
fn windows_answers_a_sole_version_argument() {
    let output = invoke(&["--version"], Path::new(env!("CARGO_TARGET_TMPDIR")));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    assert!(stderr.contains(concat!("superloop-run-report ", env!("CARGO_PKG_VERSION"))));
    assert!(!stderr.contains("host-unsupported"));
}
