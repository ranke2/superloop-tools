#![cfg(windows)]

use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

fn steward() -> Command {
    Command::new(env!("CARGO_BIN_EXE_superloop-steward"))
}

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("config"), "Host alpha-steward\n").unwrap();
    fs::write(root.path().join("keys"), "fixture host key\n").unwrap();
    root
}

fn inspection(root: &Path, verb: &str) -> Command {
    let mut command = steward();
    command
        .args(["transcript", verb, "alpha"])
        .arg("--ssh-config")
        .arg(root.join("config"))
        .arg("--known-hosts")
        .arg(root.join("keys"))
        .arg("--state-dir")
        .arg(root.join("state"));
    command
}

/// Point the alias at a listener whose backlog connects but never answers.
fn silent_server(root: &Path) -> TcpListener {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    fs::write(
        root.join("config"),
        format!("Host alpha-steward\nHostName 127.0.0.1\nPort {port}\nIdentityFile none\n"),
    )
    .unwrap();
    listener
}

fn assert_refused(output: &Output, word: &str) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains(word), "{text}");
}

/// The second caller also shows that an ended holder leaves the lock free.
///
/// ´test:integration:windows-failed-transport-acknowledges-nothing´
#[test]
fn windows_failed_transport_acknowledges_nothing() {
    let root = fixture();
    let _listener = silent_server(root.path());
    for verb in ["poll", "watch"] {
        let output = inspection(root.path(), verb)
            .arg("--advance-cursor")
            .env("STEWARD_TRANSCRIPT_WATCH_DEADLINE_MS", "180000")
            .env("STEWARD_TRANSCRIPT_READ_TIMEOUT_MS", "1000")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("STEWARD-TRANSCRIPT-FAILED list server=alpha status=124"),
            "{output:?}"
        );
        assert!(root.path().join("state/.cursor-alpha.lock").exists());
        assert!(!root.path().join("state/cursor-alpha").exists());
    }
}

/// ´test:integration:windows-advance-refuses-a-state-directory-off-local-drives´
#[test]
fn windows_advance_refuses_a_state_directory_off_local_drives() {
    let root = fixture();
    for verb in ["poll", "watch"] {
        let output = steward()
            .args(["transcript", verb, "alpha", "--advance-cursor"])
            .arg("--ssh-config")
            .arg(root.path().join("config"))
            .arg("--known-hosts")
            .arg(root.path().join("keys"))
            .args(["--state-dir", r"\\server.invalid\share\state"])
            .output()
            .unwrap();
        assert_refused(
            &output,
            "STEWARD-TRANSCRIPT-FAILED host-unsupported: transcript --advance-cursor requires a state directory below an existing folder on a local drive",
        );
    }
}

/// ´test:integration:windows-server-name-with-a-final-dot-refuses-every-inspection´
#[test]
fn windows_server_name_with_a_final_dot_refuses_every_inspection() {
    let root = fixture();
    fs::write(root.path().join("config"), "Host alpha.-steward\n").unwrap();
    for verb in ["poll", "watch"] {
        for advance in [false, true] {
            let mut command = steward();
            command
                .args(["transcript", verb, "alpha."])
                .arg("--ssh-config")
                .arg(root.path().join("config"))
                .arg("--known-hosts")
                .arg(root.path().join("keys"))
                .arg("--state-dir")
                .arg(root.path().join("state"));
            if advance {
                command.arg("--advance-cursor");
            }
            assert_refused(
                &command.output().unwrap(),
                "STEWARD-TRANSCRIPT-FAILED name-not-representable: ",
            );
            assert!(!root.path().join("state").exists());
        }
    }
}

/// The list step that expires follows the reading of the cursor.
///
/// ´test:integration:windows-bare-inspection-takes-a-present-cursor-and-keeps-it´
#[test]
fn windows_bare_inspection_takes_a_present_cursor_and_keeps_it() {
    let root = fixture();
    let _listener = silent_server(root.path());
    let cursor = root.path().join("state/cursor-alpha");
    fs::create_dir(root.path().join("state")).unwrap();
    for (saved, text) in [
        ("V1\tcanary=1\n", "list server=alpha status=124"),
        ("V2\n", "invalid cursor header"),
    ] {
        fs::write(&cursor, saved).unwrap();
        for verb in ["poll", "watch"] {
            let output = inspection(root.path(), verb)
                .env("STEWARD_TRANSCRIPT_WATCH_DEADLINE_MS", "180000")
                .env("STEWARD_TRANSCRIPT_READ_TIMEOUT_MS", "1000")
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let text = format!("STEWARD-TRANSCRIPT-FAILED {text}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(&text),
                "{output:?}"
            );
            assert_eq!(fs::read(&cursor).unwrap(), saved.as_bytes());
            assert_eq!(fs::read_dir(root.path().join("state")).unwrap().count(), 1);
        }
    }
}

/// ´test:integration:windows-system-client-ignores-the-callers-system-root´
#[test]
fn windows_system_client_ignores_the_callers_system_root() {
    let root = fixture();
    let _listener = silent_server(root.path());
    let output = inspection(root.path(), "poll")
        .env("STEWARD_TRANSCRIPT_READ_TIMEOUT_MS", "1000")
        .env("SystemRoot", root.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // The started client may fail by itself without its own SystemRoot.
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("STEWARD-TRANSCRIPT-FAILED list server=alpha status="),
        "{output:?}"
    );
}
/// ´test:integration:windows-state-directory-below-a-file-fails-by-name´
#[test]
fn windows_state_directory_below_a_file_fails_by_name() {
    let root = fixture();
    for state in ["keys", "keys/absent/deeper"] {
        for verb in ["poll", "watch"] {
            let state = root.path().join(state);
            let mut command = steward();
            command
                .args(["transcript", verb, "alpha"])
                .arg("--ssh-config")
                .arg(root.path().join("config"))
                .arg("--known-hosts")
                .arg(root.path().join("keys"))
                .arg("--state-dir")
                .arg(&state);
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(output.stdout, [] as [u8; 0]);
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("STEWARD-TRANSCRIPT-FAILED cursor parent is not a directory: "),
                "{output:?}"
            );
            let output = command.arg("--advance-cursor").output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("STEWARD-TRANSCRIPT-FAILED cursor state directory: "),
                "{output:?}"
            );
        }
    }
}

/// The read limit stays below the five seconds after which `ssh` itself gives
/// up on a silent server, so status 124 can only come from the client's limit. The
/// stop event stands for a client that runs in a unit itself.
///
/// ´test:integration:windows-silent-server-ends-reads-as-124´
#[test]
fn windows_silent_server_ends_reads_as_124() {
    let root = fixture();
    let _listener = silent_server(root.path());
    for verb in ["poll", "watch"] {
        let output = inspection(root.path(), verb)
            .env("STEWARD_TRANSCRIPT_WATCH_DEADLINE_MS", "180000")
            .env("STEWARD_TRANSCRIPT_READ_TIMEOUT_MS", "1000")
            .env("SUPERLOOP_STOP_EVENT", "1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("STEWARD-TRANSCRIPT-FAILED list server=alpha status=124"),
            "{output:?}"
        );
    }
}

/// ´test:integration:windows-watch-expiry-during-transport-is-quiet´
#[test]
fn windows_watch_expiry_during_transport_is_quiet() {
    let root = fixture();
    let _listener = silent_server(root.path());
    let output = inspection(root.path(), "watch")
        .env("STEWARD_TRANSCRIPT_WATCH_DEADLINE_MS", "1000")
        .env("STEWARD_TRANSCRIPT_READ_TIMEOUT_MS", "120000")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("STEWARD-TRANSCRIPT-DURATION-MS "));
    assert_eq!(output.stderr, [] as [u8; 0]);
    assert!(!root.path().join("state").exists());
}

/// The failure of a cursor below the profile shows which root was used.
///
/// ´test:integration:windows-user-root-is-the-profile-and-ignores-home´
#[test]
fn windows_user_root_is_the_profile_and_ignores_home() {
    let root = fixture();
    let state = root
        .path()
        .join("dev/superloop-tools/steward-transcript-watch");
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("cursor-alpha"), "V2\n").unwrap();
    fs::create_dir(root.path().join(".ssh")).unwrap();
    fs::rename(
        root.path().join("config"),
        root.path().join(".ssh").join("config"),
    )
    .unwrap();
    let output = steward()
        .args(["transcript", "poll", "alpha", "--known-hosts"])
        .arg(root.path().join("keys"))
        .env("USERPROFILE", root.path())
        .env("HOME", root.path().join("elsewhere"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("FAILED invalid cursor header"), "{text}");
}

/// ´test:integration:windows-unrepresentable-known-hosts-refuses-every-command´
#[test]
fn windows_unrepresentable_known_hosts_refuses_every_command() {
    let root = fixture();
    let keys = root.path().join("${KEYS}");
    fs::write(&keys, "fixture host key\n").unwrap();
    for words in [
        vec!["send", "alpha", "message"],
        vec!["transcript", "poll", "alpha"],
        vec!["transcript", "watch", "alpha"],
    ] {
        let output = steward()
            .args(words)
            .arg("--ssh-config")
            .arg(root.path().join("config"))
            .arg("--known-hosts")
            .arg(&keys)
            .output()
            .unwrap();
        assert_refused(&output, "-FAILED name-not-representable: known-hosts ");
    }
}

/// ´test:integration:windows-usage-refuses-without-measuring-and-help-succeeds´
#[test]
fn windows_usage_refuses_without_measuring_and_help_succeeds() {
    for args in [
        vec!["transcript", "watch"],
        vec!["transcript", "watch", "alpha"],
        vec!["transcript", "watch", "--known-hosts", "fixture"],
        vec!["transcript", "watch", "--known-hosts"],
        vec!["transcript", "watch", "--unknown"],
    ] {
        let output = steward().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_ne!(output.stderr, [] as [u8; 0]);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("DURATION"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("DURATION"));
    }
    for flag in ["--help", "--version"] {
        let output = steward().arg(flag).output().unwrap();
        assert_eq!(output.status.code(), Some(0));
    }
}
