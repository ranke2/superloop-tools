use std::cell::Cell;
use std::ffi::OsString;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use superloop_cli_common::platform::identity::IdentityError;

use super::super::form::fixtures::claude_document;
use super::super::{open_dir, try_lock_dir};
use super::{
    CHARTER, LEASE_FILE, MODE_FILE, SIGN_IN_FILE, WORKER_BACKUP, acknowledge_lease,
    claude_provider, entry_refusal, inspect_source, issue_lease, lease_state, prepare, project,
    publish_claude_worker, publish_execution_home, source_dir, source_state,
    withdraw_worker_projection,
};
use crate::error::LaneError;
use crate::held::LockMode;
use crate::pinned::fixtures::{file, folder, image, private, shared};
use crate::settings::BoxBackend;

const NOW_MS: u64 = 1_800_000_000_000;
const HOUR_MS: u64 = 3_600_000;
const NOW: super::Clock<'static> = &|| Ok(NOW_MS);

fn refusal<T>(result: Result<T, LaneError>) -> LaneError {
    let error = result.err().expect("named refusal");
    assert_eq!(error.status, 2, "{error}");
    error
}

/// A prepared private home whose source expires at this time.
fn home(expires_ms: u64) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().expect("fixture");
    let home = folder(root.path(), "private", &private());
    prepare(&home).expect("prepared home");
    let document = claude_document(expires_ms).to_string();
    file(
        &source_dir(&home),
        SIGN_IN_FILE,
        &private(),
        document.as_bytes(),
    );
    (root, home)
}

/// A run home with an empty state folder.
fn run_home(home: &Path) -> (PathBuf, PathBuf) {
    let run = folder(home, "run-r", &private());
    let state = folder(&run, ".claude", &private());
    (run, state)
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).expect("file")
}

fn names(dir: &Path) -> Vec<String> {
    let mut names = std::fs::read_dir(dir)
        .expect("folder")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.into_string().expect("name")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

/// ´test:unit:windows-claude-projection-lacks-the-refresh-token´
#[test]
fn windows_claude_projection_lacks_the_refresh_token() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let (_run, state) = run_home(&home);
    let held = open_dir(&state).expect("state folder");
    let project =
        |budget, clock: super::Clock<'_>| project(&source_dir(&home), &held, budget, clock);
    assert_eq!(
        project(60, NOW).expect("projection"),
        json!({"expires_at_ms": NOW_MS + 2 * HOUR_MS})
    );
    let path = state.join(SIGN_IN_FILE);
    let published = text(&path);
    assert!(!published.contains("refreshToken") && !published.contains(&"R".repeat(108)));
    assert!(!published.contains("mcpOAuth"));
    let value: Value = serde_json::from_str(&published).expect("projection JSON");
    let oauth = value["claudeAiOauth"].as_object().expect("fields");
    assert_eq!(oauth.len(), 6);
    assert_eq!(oauth["accessToken"], "A".repeat(108));

    // The budget and the lead time have to fit, and a refusal keeps the first file.
    std::fs::write(&path, "kept").expect("marker");
    for (budget, at, kind) in [
        (2 * HOUR_MS / 1000 - 600, NOW_MS, "credential-lifetime"),
        (1, NOW_MS + 2 * HOUR_MS - 600_000, "credential-read-due"),
        (1, NOW_MS + 2 * HOUR_MS, "credential-read-expired"),
    ] {
        assert_eq!(refusal(project(budget, &|| Ok(at))).kind, kind);
        assert_eq!(text(&path), "kept");
    }
}

/// A holder that ends without an answer leaves its lease to the deadline.
///
/// ´test:unit:windows-claude-lease-ends-without-its-holder´
#[test]
fn windows_claude_lease_ends_without_its_holder() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let deadline = NOW_MS + 30_000;
    let first = issue_lease(&home, "r1", 60, deadline, NOW).expect("first lease");
    assert!(!first.to_string().contains("refreshToken"));
    assert!(!text(&source_dir(&home).join(LEASE_FILE)).contains(&"A".repeat(108)));
    let before = || Ok(deadline - 1);
    assert_eq!(
        lease_state(&home, &before).expect("state"),
        json!({"state": "live", "run": "r1", "deadline_ms": deadline})
    );
    let error = refusal(issue_lease(&home, "r2", 60, deadline + 10, &before));
    assert_eq!(error.kind, "credential-lease-live");

    let after = || Ok(deadline);
    assert_eq!(
        lease_state(&home, &after).expect("state")["state"],
        "expired"
    );
    let second = issue_lease(&home, "r2", 60, deadline + 10, &after).expect("second lease");
    assert_ne!(first["lease_id"], second["lease_id"]);
    // The first holder can no longer end what belongs to the second.
    let id = first["lease_id"].as_str().expect("id");
    let error = refusal(acknowledge_lease(&home, "r1", id, &"0".repeat(64), &after));
    assert_eq!(error.kind, "credential-lease-identity");
    assert_eq!(lease_state(&home, &after).expect("state")["run"], "r2");

    let id = second["lease_id"].as_str().expect("id");
    let late = || Ok(deadline + 10);
    let error = refusal(acknowledge_lease(&home, "r2", id, &"0".repeat(64), &late));
    assert_eq!(error.kind, "credential-lease-expired");
    assert_eq!(
        lease_state(&home, &late).expect("state"),
        json!({"state": "absent"})
    );
}

/// Run an action while another holder has the source's lock. It has to wait for the
/// release and leave the folder as it is until then.
fn after_the_holder<T: Send>(source: &Path, action: impl FnOnce() -> T + Send) -> T {
    let dir = open_dir(source).expect("source folder");
    let held = try_lock_dir(&dir, LockMode::Exclusive).expect("free lock");
    let before = names(source);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(action);
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished(), "acted under a foreign lock");
        assert_eq!(names(source), before);
        drop(held);
        waiting.join().expect("waiting action")
    })
}

/// ´test:unit:windows-claude-lease-observation-creates-no-lock´
#[test]
fn windows_claude_lease_observation_creates_no_lock() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let lock = source_dir(&home).join(super::LOCK_FILE);
    assert!(lock.exists(), "the preparation provides the lock");
    std::fs::remove_file(&lock).expect("removed lock");
    assert_eq!(refusal(lease_state(&home, NOW)).kind, "credential-lock");
    assert!(!lock.exists());
}

/// ´test:unit:windows-claude-member-pool-gives-no-authority´
#[test]
fn windows_claude_member_pool_gives_no_authority() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let source = source_dir(&home);
    let (_run, state) = run_home(&home);
    let held = open_dir(&state).expect("state folder");
    for name in super::POOL_RECORDS {
        std::fs::write(source.join(name), "{}").expect("pool record");
        for refused in [
            refusal(inspect_source(&home, NOW)),
            refusal(issue_lease(&home, "r", 60, NOW_MS + 30_000, NOW)),
            refusal(project(&source, &held, 60, NOW)),
        ] {
            assert_eq!(refused.kind, "host-unsupported", "{name}");
        }
        assert_eq!(
            lease_state(&home, NOW).expect("state"),
            json!({"state": "absent", "selection": {"error": "host-unsupported"}})
        );
        std::fs::remove_file(source.join(name)).expect("removed record");
    }
    assert!(names(&state).is_empty() && !source.join(LEASE_FILE).exists());
    inspect_source(&home, NOW).expect("single source");
    for request in [
        "pool-state",
        "pool-place",
        "pool-init",
        "pool-retire",
        "pool-switch",
        "pool-reconcile",
    ] {
        let words = [request, "alpha"].map(OsString::from);
        assert_eq!(refusal(claude_provider(&words)).kind, "host-unsupported");
    }
}

/// ´test:unit:windows-claude-lease-waits-for-the-holder-of-its-lock´
#[test]
fn windows_claude_lease_waits_for_the_holder_of_its_lock() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let source = source_dir(&home);
    let issued = after_the_holder(&source, || {
        issue_lease(&home, "r", 60, NOW_MS + 30_000, NOW).expect("lease")
    });
    assert!(source.join(LEASE_FILE).exists());
    let state = after_the_holder(&source, || lease_state(&home, NOW).expect("state"));
    assert_eq!(state["state"], "live");
    let id = issued["lease_id"].as_str().expect("id");
    let answer = after_the_holder(&source, || {
        acknowledge_lease(&home, "r", id, &"0".repeat(64), NOW)
    });
    assert_eq!(refusal(answer).kind, "credential-lease-mismatch");
    assert!(!source.join(LEASE_FILE).exists());
}

/// ´test:unit:windows-claude-lease-refuses-times-outside-its-bounds´
#[test]
fn windows_claude_lease_refuses_times_outside_its_bounds() {
    let (_root, home) = home(NOW_MS + HOUR_MS);
    let issue = |run, budget, deadline| issue_lease(&home, run, budget, deadline, NOW);
    for (run, budget, deadline, kind) in [
        ("../r", 60, NOW_MS + 1, "credential-selector"),
        ("r", 0, NOW_MS + 1, "credential-lifetime"),
        ("r", 86_401, NOW_MS + 1, "credential-lifetime"),
        ("r", 3000, NOW_MS + 1, "credential-lifetime"),
        ("r", 60, NOW_MS, "credential-lease-deadline"),
        ("r", 60, NOW_MS + 30_001, "credential-lease-deadline"),
    ] {
        assert_eq!(refusal(issue(run, budget, deadline)).kind, kind);
    }
    let times = Cell::new(0);
    let slow = || {
        times.set(times.get() + 1);
        Ok(if times.get() > 2 { NOW_MS + 5 } else { NOW_MS })
    };
    let error = refusal(issue_lease(&home, "r", 60, NOW_MS + 5, &slow));
    assert_eq!(error.kind, "credential-lease-expired");
    let source = source_dir(&home);
    assert!(!source.join(LEASE_FILE).exists());

    file(&source, MODE_FILE, &private(), b"refresh\n");
    let error = refusal(issue("r", 60, NOW_MS + 1));
    assert_eq!(error.kind, "credential-cutover-gate");
    std::fs::write(source.join(MODE_FILE), "other").expect("mode");
    assert_eq!(refusal(issue("r", 60, NOW_MS + 1)).kind, "credential-mode");
}

/// ´test:unit:windows-claude-worker-file-needs-its-acknowledgement´
#[test]
fn windows_claude_worker_file_needs_its_acknowledgement() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let (run, state) = run_home(&home);
    let lease = || issue_lease(&home, "r", 60, NOW_MS + 30_000, NOW).expect("lease");
    let answer = |lease: &Value, digest: &str| {
        let id = lease["lease_id"].as_str().expect("id");
        acknowledge_lease(&home, "r", id, digest, NOW).map(drop)
    };

    // Without a previous file, a refused acknowledgement leaves none.
    let issued = lease();
    let refused = publish_claude_worker(&run, &issued["authority"], |_| {
        answer(&issued, &"0".repeat(64))
    });
    assert_eq!(refusal(refused).kind, "credential-lease-mismatch");
    assert_eq!(names(&state), Vec::<String>::new());

    let issued = lease();
    publish_claude_worker(&run, &issued["authority"], |digest| answer(&issued, digest))
        .expect("acknowledged worker file");
    assert_eq!(names(&state), [SIGN_IN_FILE]);
    assert!(!text(&state.join(SIGN_IN_FILE)).contains("refreshToken"));

    std::fs::write(state.join(SIGN_IN_FILE), "previous").expect("previous file");
    let refused = publish_claude_worker(&run, &issued["authority"], |_| {
        assert_eq!(names(&state), [SIGN_IN_FILE, WORKER_BACKUP]);
        Err(LaneError::input("fixture-refusal", "no answer"))
    });
    assert_eq!(refusal(refused).kind, "fixture-refusal");
    assert_eq!(names(&state), [SIGN_IN_FILE]);
    assert_eq!(text(&state.join(SIGN_IN_FILE)), "previous");

    // An interrupted call left the acknowledged file aside and its own in place.
    file(&state, WORKER_BACKUP, &private(), b"acknowledged");
    let refused = publish_claude_worker(&run, &issued["authority"], |_| {
        Err(LaneError::input("fixture-refusal", "no answer"))
    });
    assert_eq!(refusal(refused).kind, "fixture-refusal");
    assert_eq!(names(&state), [SIGN_IN_FILE]);
    assert_eq!(text(&state.join(SIGN_IN_FILE)), "acknowledged");
}

/// A program that opened the new file without sharing deletion keeps it in place.
///
/// ´test:unit:windows-claude-held-worker-file-returns-with-the-next-call´
#[test]
fn windows_claude_held_worker_file_returns_with_the_next_call() {
    const SHARE_READ: u32 = 0x1;
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let (run, state) = run_home(&home);
    let issued = issue_lease(&home, "r", 60, NOW_MS + 30_000, NOW).expect("lease");
    let sign_in = file(&state, SIGN_IN_FILE, &private(), b"previous");
    let mut holder = None;
    let error = refusal(publish_claude_worker(&run, &issued["authority"], |_| {
        holder = Some(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(SHARE_READ)
                .open(&sign_in)
                .expect("holder"),
        );
        Err(LaneError::input("fixture-refusal", "no answer"))
    }));
    assert_eq!(error.kind, "fixture-refusal");
    assert!(
        error
            .detail
            .starts_with("no answer; credential-lease-destination: "),
        "{error}"
    );
    assert_eq!(names(&state), [SIGN_IN_FILE, WORKER_BACKUP]);
    assert_eq!(text(&state.join(WORKER_BACKUP)), "previous");
    assert!(text(&sign_in).contains("accessToken"));

    drop(holder);
    let refused = publish_claude_worker(&run, &issued["authority"], |_| {
        Err(LaneError::input("fixture-refusal", "no answer"))
    });
    assert_eq!(refusal(refused).detail, "no answer");
    assert_eq!(names(&state), [SIGN_IN_FILE]);
    assert_eq!(text(&sign_in), "previous");
}

/// ´test:unit:windows-claude-worker-file-refuses-renewable-authority´
#[test]
fn windows_claude_worker_file_refuses_renewable_authority() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let (run, state) = run_home(&home);
    let mut renewable = claude_document(NOW_MS);
    let mut two_roots = renewable.clone();
    renewable
        .as_object_mut()
        .expect("document")
        .remove("mcpOAuth");
    let oauth = two_roots["claudeAiOauth"].as_object_mut().expect("fields");
    oauth.remove("refreshToken");
    oauth.remove("refreshTokenExpiresAt");
    for authority in [renewable, two_roots, json!({}), json!(null)] {
        let error = refusal(publish_claude_worker(&run, &authority, |_| {
            panic!("acknowledged refused authority")
        }));
        assert_eq!(error.kind, "credential-lease-projection");
        assert!(!error.detail.contains("RRRR"));
    }
    assert_eq!(names(&state), Vec::<String>::new());
}

/// ´test:unit:windows-claude-withdrawal-removes-only-its-own-file´
#[test]
fn windows_claude_withdrawal_removes_only_its_own_file() {
    let root = tempfile::tempdir().expect("fixture");
    let (run, state) = run_home(root.path());
    let codex = folder(&run, ".codex", &private());
    for (dir, name) in [
        (&state, SIGN_IN_FILE),
        (&state, "settings.json"),
        (&state, "auth.json"),
        (&codex, "auth.json"),
    ] {
        file(dir, name, &private(), b"fixture");
    }
    // The second withdrawal finds nothing and is no failure.
    for _ in 0..2 {
        withdraw_worker_projection(&run, BoxBackend::Claude).expect("withdrawn");
        assert_eq!(names(&state), ["auth.json", "settings.json"]);
        assert_eq!(names(&codex), ["auth.json"]);
    }
    withdraw_worker_projection(&run, BoxBackend::Codex).expect("withdrawn");
    assert_eq!(names(&codex), Vec::<String>::new());
    assert_eq!(names(&state), ["auth.json", "settings.json"]);

    file(&state, SIGN_IN_FILE, &shared(), b"foreign rule");
    let error = refusal(withdraw_worker_projection(&run, BoxBackend::Claude));
    assert_eq!(error.kind, "credential-withdraw");
    assert_eq!(text(&state.join(SIGN_IN_FILE)), "foreign rule");
    folder(&codex, "auth.json", &private());
    let error = refusal(withdraw_worker_projection(&run, BoxBackend::Codex));
    assert_eq!(error.kind, "credential-withdraw");
}

/// ´test:unit:windows-loop-word-tells-a-wrong-name-from-an-absent-entry´
#[test]
fn windows_loop_word_tells_a_wrong_name_from_an_absent_entry() {
    let absent = "identity-strength-insufficient: word requires the entry into loop alpha: ";
    for (error, start) in [
        (
            IdentityError::RoleName,
            "name-not-representable: word requires a loop name ",
        ),
        (IdentityError::RoleUnavailable("loop"), absent),
        (IdentityError::EntryNotInForce, absent),
        (
            IdentityError::EntryAbsent {
                command: "word".into(),
                loop_name: "alpha".into(),
            },
            absent,
        ),
    ] {
        let refused = entry_refusal("word", "alpha", &error);
        assert_eq!(refused.status, 2);
        assert!(refused.line().starts_with(start), "{refused}");
    }
}

/// ´test:unit:windows-claude-provider-requires-the-entry´
#[test]
fn windows_claude_provider_requires_the_entry() {
    let call = |words: &[&str]| {
        let words = words.iter().map(OsString::from).collect::<Vec<_>>();
        refusal(claude_provider(&words))
    };
    let digest = "0".repeat(64);
    let requests: [&[&str]; 7] = [
        &["prepare", "alpha"],
        &["inspect", "alpha"],
        &["state", "alpha"],
        &["lease-state", "alpha"],
        &["issue", "alpha", "r", "boxed", "60", "1"],
        &["ack", "alpha", "r", &digest[..32], &digest],
        &["publish", "alpha", "r", "pure", "60"],
    ];
    for words in requests {
        let error = call(words);
        assert_eq!(error.kind, "identity-strength-insufficient", "{words:?}");
        assert!(
            error
                .detail
                .starts_with("_claude-provider requires the entry into loop alpha: "),
            "{error}"
        );
    }
    let malformed: [&[&str]; 6] = [
        &[],
        &["state"],
        &["unknown", "alpha"],
        &["issue", "alpha", "r", "ordinary", "60", "1"],
        &["issue", "alpha", "r", "boxed", "-1", "1"],
        &["publish", "alpha", "r", "pure", "soon"],
    ];
    for words in malformed {
        assert_eq!(call(words).kind, "usage", "{words:?}");
    }
}

/// ´test:unit:windows-claude-source-state-follows-its-marker´
#[test]
fn windows_claude_source_state_follows_its_marker() {
    let root = tempfile::tempdir().expect("fixture");
    let bare = folder(root.path(), "bare", &private());
    let legacy = json!({"state": "legacy"});
    assert_eq!(source_state(&bare).expect("state"), legacy);

    let (_root, home) = home(NOW_MS + 600_000);
    assert_eq!(source_state(&home).expect("state"), legacy);
    assert_eq!(
        inspect_source(&home, NOW).expect("expiry"),
        json!({"expires_at_ms": NOW_MS + 600_000, "source": "loop-private", "due": true})
    );
    assert_eq!(
        inspect_source(&home, &|| Ok(NOW_MS - 1000)).expect("expiry")["due"],
        false
    );
    let lanes = home.join("lanes");
    let marker = file(&lanes, ".claude-private-active", &shared(), b"");
    let error = refusal(source_state(&home));
    assert_eq!(error.kind, "credential-cutover-marker");
    std::fs::remove_file(marker).expect("removed marker");
    file(&lanes, ".claude-private-active", &private(), b"");
    assert_eq!(
        source_state(&home).expect("state"),
        json!({"state": "private"})
    );
    // A second preparation keeps what is there.
    let charter = home
        .join(super::TOOLS.iter().collect::<PathBuf>())
        .join(CHARTER);
    std::fs::write(&charter, "charter").expect("charter");
    prepare(&home).expect("prepared again");
    assert_eq!(text(&charter), "charter");
}

/// ´test:unit:windows-claude-execution-home-needs-a-reviewed-program´
#[test]
fn windows_claude_execution_home_needs_a_reviewed_program() {
    let (_root, home) = home(NOW_MS + 2 * HOUR_MS);
    let executions = home.join("lanes").join("claude-execution");
    let publish =
        |run, purpose, reviewed| publish_execution_home(&home, run, purpose, 60, reviewed, NOW);
    for (run, purpose, kind) in [
        ("r", "pure", "unmeasured-combination"),
        ("R", "pure", "name-not-representable"),
        ("r", "boxed", "credential-selector"),
    ] {
        assert_eq!(refusal(publish(run, purpose, None)).kind, kind);
    }

    let program = image(0x8664, 0x0002);
    let mut folder_path = home.join(".local");
    for name in ["lib", "claude-pinned", "1.0.0"] {
        folder_path = folder(&folder_path, name, &private());
    }
    file(&folder_path, "claude.exe", &private(), &program);
    let digest = crate::build::hex_digest(&program);
    let settings: fn(&Path) -> Result<String, LaneError> = |_| Ok("{\"fixture\":true}".into());
    let other = "0".repeat(64);
    let error = refusal(publish("r", "pure", Some(("1.0.0", &other, settings))));
    assert_eq!(error.kind, "credential-program-pin");
    let reviewed = Some(("1.0.0", &*digest, settings));
    assert_eq!(
        refusal(publish("r", "pure", reviewed)).kind,
        "credential-charter"
    );
    assert!(!executions.exists());

    let tools = home.join(super::TOOLS.iter().collect::<PathBuf>());
    std::fs::write(tools.join(CHARTER), "charter").expect("charter");
    let report = publish("r", "pure", reviewed).expect("execution home");
    let destination = executions.join("pure-r");
    assert_eq!(report["home"], json!(destination));
    assert_eq!(
        report["charter_sha256"],
        crate::build::hex_digest(b"charter")
    );
    assert_eq!(
        names(&destination),
        [".claude", "cwd", "session-settings.json"]
    );
    let state = destination.join(".claude");
    assert_eq!(names(&state), [SIGN_IN_FILE, "CLAUDE.md", "settings.json"]);
    assert!(!text(&state.join(SIGN_IN_FILE)).contains("refreshToken"));

    file(&tools, "ssh_config", &private(), b"route");
    let error = refusal(publish("r2", "ordinary", reviewed));
    assert_eq!(error.kind, "unmeasured-combination");
    assert!(!executions.join("ordinary-r2").exists());
}
