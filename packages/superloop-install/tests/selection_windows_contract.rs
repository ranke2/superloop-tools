//! The establishment of the selection directory through the built program on Windows.
#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const NO_CHANGE: &str =
    "limits: no store selection, lock file or participant registration was created or changed\n";

fn establish(profile: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_superloop-install"))
        .arg("selection-root-establish")
        .args(arguments)
        .env("USERPROFILE", profile)
        // An unusable value shows that the profile folder alone decides.
        .env("HOME", "relative")
        .output()
        .expect("establish command")
}

fn assert_exit(output: &Output, status: i32, needles: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(status), "{stdout}");
    for needle in needles {
        assert!(stdout.contains(needle), "{needle} in {stdout}");
    }
    assert_eq!(output.stderr, [] as [u8; 0]);
}

/// ´test:integration:windows-selection-root-establish-creates-once´
#[test]
fn windows_selection_root_establish_creates_once() {
    let home = tempfile::tempdir().expect("home");
    for outcome in ["outcome=created\n", "outcome=already-valid\n"] {
        assert_exit(
            &establish(home.path(), &[]),
            0,
            &[
                "selection-root-establish path=",
                "owner=caller rule=public-read",
                outcome,
                "RUN-REPORT exit=0",
            ],
        );
    }
    let target = home.path().join(".config").join("loops");
    let target = target.join("program-selections.d");
    assert_eq!(fs::read_dir(target).expect("selections").count(), 0);
}

/// ´test:integration:windows-selection-root-establish-names-home-and-custody´
#[test]
fn windows_selection_root_establish_names_home_and_custody() {
    let fixture = tempfile::tempdir().expect("fixture");
    let absent = fixture.path().join("absent");
    for (profile, cause) in [
        (Path::new("relative"), "path must be absolute"),
        (&absent, "owner home ancestor is absent"),
    ] {
        assert_exit(
            &establish(profile, &[]),
            1,
            &[
                "selection_root_establish_refused: ",
                cause,
                "correct the profile folder before trying again",
                NO_CHANGE,
            ],
        );
    }
    assert!(!absent.exists());

    // An ordinary folder carries the rule of its parent and not the exact one.
    let target = fixture
        .path()
        .join(".config")
        .join("loops")
        .join("program-selections.d");
    fs::create_dir_all(&target).expect("ordinary folder");
    assert_exit(
        &establish(fixture.path(), &[]),
        1,
        &[
            "must carry its exact shared access rule",
            "examine and correct custody",
            NO_CHANGE,
        ],
    );
}

/// ´test:integration:windows-selection-root-establish-has-no-root-override´
#[test]
fn windows_selection_root_establish_has_no_root_override() {
    let home = tempfile::tempdir().expect("home");
    assert_exit(
        &establish(home.path(), &["--root", r"C:\elsewhere"]),
        2,
        &["usage_error"],
    );
    assert_eq!(fs::read_dir(home.path()).expect("home").count(), 0);
}
