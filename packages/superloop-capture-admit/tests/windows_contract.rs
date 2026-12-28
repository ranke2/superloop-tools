#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(arguments: &[&str], directory: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_superloop-capture-admit"))
        .args(arguments)
        .current_dir(directory)
        .output()
        .unwrap()
}

const fn admit<'a>(store: &'a str, name: &'a str) -> [&'a str; 9] {
    [
        "admit",
        "--store",
        store,
        "--source",
        "source",
        "--manifest",
        "manifest",
        "--name",
        name,
    ]
}

fn assert_refused(output: &Output, diagnostic: &str) {
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("superloop-capture-admit: {diagnostic}\n")
    );
    let report = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(report.lines().count(), 1);
    assert!(report.starts_with("RUN-REPORT exit=2 wall="));
    assert!(report.ends_with("s verdict=failed\n"));
}

/// Valid operands reach the host refusal and leave the store empty.
///
/// # Panics
/// Panics when fixture setup, the refusal or the untouched store differs.
/// ´test:integration:windows-operations-refuse-and-leave-the-store-empty´
#[test]
fn windows_operations_refuse_and_leave_the_store_empty() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("store");
    fs::create_dir(&store).unwrap();
    fs::create_dir(root.path().join("source")).unwrap();
    fs::write(root.path().join("manifest"), b"format=fictional\n").unwrap();
    assert_refused(
        &run(&admit("store", "first"), root.path()),
        "host-unsupported: admit requires store-account-confinement",
    );
    assert_refused(
        &run(&["prune", "--store", "store"], root.path()),
        "host-unsupported: prune requires store-account-confinement",
    );
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
}

/// Absent operands give the same refusal, so nothing is opened before it, and nothing is created.
///
/// # Panics
/// Panics when fixture setup, the refusal or the empty directory differs.
/// ´test:integration:windows-operations-refuse-before-any-file-access´
#[test]
fn windows_operations_refuse_before_any_file_access() {
    let root = tempfile::tempdir().unwrap();
    assert_refused(
        &run(&admit("absent", "first"), root.path()),
        "host-unsupported: admit requires store-account-confinement",
    );
    assert_refused(
        &run(&["prune", "--store", "absent"], root.path()),
        "host-unsupported: prune requires store-account-confinement",
    );
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

/// An argument refusal precedes the host refusal and does not echo the rejected name.
///
/// # Panics
/// Panics when fixture setup or the argument refusal differs.
/// ´test:integration:windows-invalid-name-stays-a-usage-error´
#[test]
fn windows_invalid_name_stays_a_usage_error() {
    let root = tempfile::tempdir().unwrap();
    assert_refused(
        &run(&admit("store", "../escape"), root.path()),
        "usage-error: invalid-name",
    );
}

/// The version record answers without a host refusal or a run report.
///
/// # Panics
/// Panics when fixture setup or the version record differs.
/// ´test:integration:windows-version-answers-as-on-linux´
#[test]
fn windows_version_answers_as_on_linux() {
    let root = tempfile::tempdir().unwrap();
    let output = run(&["--version"], root.path());
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, [] as [u8; 0]);
    let record = String::from_utf8(output.stderr).unwrap();
    assert!(record.contains(concat!(
        "superloop-capture-admit ",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(!record.contains("host-unsupported"));
}
