//! End-to-end refusal tests on Windows: the built binary against empty fixture roots.
#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

/// Run the built binary with `root` as profile and working directory and another
/// folder as `HOME`.
fn run(root: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_superloop-claude-desktop"))
        .args(arguments)
        .current_dir(root)
        .env("HOME", root.join("unread-home"))
        .env("USERPROFILE", root)
        .env("CCD_LEVELDB_DIR", root.join("leveldb"))
        .env("CCD_SESSIONS_ROOT", root.join("sessions"))
        .env("CCD_SESSIONS_REGISTRY", root.join("registry"))
        .output()
        .expect("run client")
}

/// Build an application state that holds one session store, one log and a lock file.
fn populate(root: &Path) {
    for (name, bytes) in [
        ("application/Local Storage/leveldb/LOCK", ""),
        ("application/Local Storage/leveldb/000001.log", ""),
        (
            "application/claude-code-sessions/a/org/local_one.json",
            r#"{"cliSessionId":"first","lastActivityAt":10}"#,
        ),
        (
            "application/claude-code-sessions/b/org/local_two.json",
            "{}",
        ),
        ("registry/active.json", "{}"),
        ("projects/project/first.jsonl", ""),
    ] {
        let path = root.join(name);
        fs::create_dir_all(path.parent().expect("parent folder")).expect("fixture folder");
        fs::write(path, bytes).expect("fixture file");
    }
}

/// Describe every object below `root` without opening any file, which would
/// disturb the access times under comparison.
fn snapshot(root: &Path) -> Vec<String> {
    let mut pending = vec![root.to_path_buf()];
    let mut objects = Vec::new();
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(folder).expect("fixture folder") {
            let path = entry.expect("fixture entry").path();
            let metadata = fs::metadata(&path).expect("fixture metadata");
            if metadata.is_dir() {
                objects.push(path.display().to_string());
                pending.push(path);
            } else {
                objects.push(format!(
                    "{} {} {:?} {:?}",
                    path.display(),
                    metadata.len(),
                    metadata.modified().expect("write time"),
                    metadata.accessed().expect("access time")
                ));
            }
        }
    }
    objects.sort();
    objects
}

/// Assert the named refusal of one command form on a populated state.
fn assert_refused(command: &str, options: &[&str], property: &str) {
    let root = tempfile::tempdir().expect("fixture root");
    populate(root.path());
    let before = snapshot(root.path());
    let fixture_root = root.path().to_str().expect("UTF-8 fixture root");
    let arguments = [&["--fixture-root", fixture_root, command], options].concat();
    let output = run(root.path(), &arguments);
    assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    assert_eq!(
        String::from_utf8(output.stderr).expect("UTF-8 diagnostic"),
        format!("CCD-FAILED host-unsupported: {command} requires {property}\n"),
        "{arguments:?}"
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 report");
    assert!(
        stdout.starts_with("CCD-DURATION-MS ") && stdout.lines().count() == 1,
        "{arguments:?}: {stdout}"
    );
    assert_eq!(snapshot(root.path()), before, "{arguments:?}");
}

const LOCK_PROBE: &str = "a measured application-lock probe";

/// ´test:integration:windows-sync-groups-refuses-a-present-lock-and-changes-nothing´
#[test]
fn windows_sync_groups_refuses_a_present_lock_and_changes_nothing() {
    for options in [&[][..], &["--dry-run"], &["--migrate"]] {
        assert_refused("sync-groups", options, LOCK_PROBE);
    }
}

/// ´test:integration:windows-merge-sessions-refuses-a-present-lock-and-changes-nothing´
#[test]
fn windows_merge_sessions_refuses_a_present_lock_and_changes_nothing() {
    for options in [
        &[][..],
        &["--dry-run"],
        &["--check"],
        &["--allow-live"],
        &["--prefer-successor"],
    ] {
        assert_refused("merge-sessions", options, LOCK_PROBE);
    }
}

/// ´test:integration:windows-help-version-and-usage-errors-stay-available´
#[test]
fn windows_help_version_and_usage_errors_stay_available() {
    let root = tempfile::tempdir().expect("fixture root");

    let version = run(root.path(), &["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(version.stdout, b"");
    let record = String::from_utf8(version.stderr).expect("UTF-8 record");
    assert!(
        record.contains("superloop-claude-desktop") && record.contains(env!("CARGO_PKG_VERSION")),
        "{record}"
    );

    let help = run(root.path(), &["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert_eq!(help.stderr, b"");
    let text = String::from_utf8(help.stdout).expect("UTF-8 help");
    assert!(
        text.contains("sync-groups") && text.contains("merge-sessions"),
        "{text}"
    );

    for arguments in [&[][..], &["unknown"], &["sync-groups", "--check"]] {
        let usage = run(root.path(), arguments);
        assert_eq!(usage.status.code(), Some(2), "{arguments:?}");
        assert_eq!(usage.stdout, b"", "{arguments:?}");
        let text = String::from_utf8(usage.stderr).expect("UTF-8 usage");
        assert!(
            text.contains("Usage:") && !text.contains("host-unsupported"),
            "{arguments:?}: {text}"
        );
    }
}
