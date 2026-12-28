//! The last Codex reading of a loop on Windows, asked of the built command below an
//! invented profile.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output};

use superloop_cli_common::platform::access::{AccessPolicy, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;

fn file(parent: &Path, name: &str, text: &str) {
    let held = Dir::open_root(parent).expect("held folder");
    let policy = AccessPolicy::owner_only(Principal::current().expect("own identity"));
    create_new_with(&held, OsStr::new(name), &policy)
        .expect("file")
        .write_all(text.as_bytes())
        .expect("content");
}

fn pool_state(profile: &Path, operands: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_superloop-lane"))
        .arg("pool-state")
        .args(operands)
        .env("USERPROFILE", profile)
        .env_remove("ENTER_LOOP_REGISTRY")
        .output()
        .expect("lane entry")
}

fn table(profile: &Path) -> String {
    let output = pool_state(profile, &["--backend", "codex", "alpha"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).expect("UTF-8 table")
}

fn assert_refused(profile: &Path, operands: &[&str], refusal: &str) {
    let output = pool_state(profile, operands);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
    assert!(text.starts_with(refusal), "{operands:?}: {text}");
}

/// # Panics
/// Panics if a reading is lost or invented, an unknown loop is answered, or a form of the
/// command is refused for another reason than its own.
/// ´test:integration:windows-pool-state-shows-the-last-codex-reading´
#[test]
fn windows_pool_state_shows_the_last_codex_reading() {
    let fixture = tempfile::tempdir().expect("profile");
    let profile = fixture.path();
    let loops = profile.join(r".config\loops");
    fs::create_dir_all(&loops).expect("configuration");
    file(
        &loops,
        "registry.toml",
        "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{ name = 'alpha', launch = 'work', boundary = 'owner' }]\n",
    );

    let absent = table(profile);
    let rows = absent.lines().skip(1).collect::<Vec<_>>();
    assert_eq!(rows.len(), 2, "{absent}");
    for (row, window) in rows.iter().zip(["seven_day", "five_hour"]) {
        assert_eq!(
            row.split_whitespace().collect::<Vec<_>>(),
            ["alpha", "active", window, "unknown", "unknown", "unknown"]
        );
    }
    assert!(
        !loops.join("alpha").exists(),
        "the question creates nothing"
    );

    let home = loops.join(r"alpha\codex");
    fs::create_dir_all(&home).expect("Codex home");
    file(
        &home,
        "codex-reading.json",
        r#"{"windows":[{"window_minutes":300,"used_percent":41.5,"observed_at":"2024-01-01T00:00:00.000Z","resets_at":1704070800}]}"#,
    );
    let measured = table(profile);
    let rows = measured.lines().skip(1).collect::<Vec<_>>();
    assert_eq!(rows.len(), 2, "{measured}");
    assert!(rows[0].contains("unknown"), "{measured}");
    assert_eq!(
        rows[1].split_whitespace().collect::<Vec<_>>(),
        [
            "alpha",
            "active",
            "five_hour",
            "41.5%",
            "2024-01-01T00:00:00.000Z",
            "2024-01-01T01:00:00Z",
            "(expired)"
        ]
    );

    assert_refused(profile, &["--backend", "codex", "beta"], "pool-state: ");
    for malformed in [
        &["--backend", "codex"][..],
        &["--backend", "codex", "alpha", "extra"],
    ] {
        assert_refused(profile, malformed, "usage: ");
    }
    for claude in [&["alpha"][..], &["--backend", "claude", "alpha"]] {
        assert_refused(
            profile,
            claude,
            "host-unsupported: pool-state requires a private Claude pool",
        );
    }
}
