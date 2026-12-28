use std::io::{ErrorKind, Read as _};
use std::net::{TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::form::fixtures::{
    claude_document, encoded, fixture_endpoint, fixture_endpoint_with, source, token,
};
use super::form::{ClaudeSource, Source, refresh_if_due_with};
use super::{
    door_authority_under_lock, lock, now_seconds, preflight, preflight_at, prepare_run,
    publish_projection_at, read_source, refresh_if_due, run_bounded, sign_in_dir, token_client,
    try_lock,
};
use crate::held::{holds, within_hold_limit};
use crate::pinned::fixtures::{file, folder, junction, private, shared, system_program};
use crate::route_child::RouteCommand;
use crate::settings::BoxBackend;

const NOW: u64 = 1_800_000_000;
/// An endpoint that no test may reach.
const UNUSED: &str = "http://127.0.0.1:1/unused";

/// A home whose sign-in folder carries the owner's private rule on every level.
fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("fixture");
    let mut path = home.path().to_path_buf();
    for name in [".config", "loops", "alpha", "lanes", "codex"] {
        path = folder(&path, name, &private());
    }
    assert_eq!(path, sign_in_dir(home.path(), "alpha"));
    home
}

fn signed_in(document: &Value) -> tempfile::TempDir {
    let home = home();
    let dir = sign_in_dir(home.path(), "alpha");
    file(
        &dir,
        "auth.json",
        &private(),
        document.to_string().as_bytes(),
    );
    home
}

/// What a second sign-in by the owner does: another file under the same name.
fn replace_sign_in(home: &Path, document: &Value) {
    let dir = sign_in_dir(home, "alpha");
    let staged = file(
        &dir,
        "owner-login.tmp",
        &private(),
        document.to_string().as_bytes(),
    );
    std::fs::rename(staged, dir.join("auth.json")).expect("owner login replaces source");
}

fn run_home(home: &Path) -> PathBuf {
    let run = folder(home, "run-R", &private());
    folder(&run, ".codex", &private());
    run
}

fn stored(home: &Path) -> Value {
    let bytes = std::fs::read(sign_in_dir(home, "alpha").join("auth.json")).expect("source file");
    serde_json::from_slice(&bytes).expect("source JSON")
}

fn names(dir: &Path) -> Vec<String> {
    let mut names = std::fs::read_dir(dir)
        .expect("folder")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn refusal<T>(result: Result<T, crate::error::LaneError>) -> crate::error::LaneError {
    result.err().expect("named refusal")
}

/// ´test:unit:windows-credential-projection-carries-no-renewing-secret´
#[test]
fn windows_credential_projection_carries_no_renewing_secret() {
    let home = signed_in(&source(NOW + 7200, "kept"));
    let run = run_home(home.path());
    // A second publication replaces the first one.
    for _ in 0..2 {
        let receipt = publish_projection_at(home.path(), "alpha", &run, UNUSED, NOW)
            .expect("published projection");
        assert!(receipt["published_unix_ns"].is_u64());
        assert!(
            receipt["source_identity"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
    }
    let dir = run.join(".codex");
    assert_eq!(names(&dir), ["auth.json"]);
    let text = std::fs::read_to_string(dir.join("auth.json")).expect("projection");
    assert!(!text.contains("fixture-refresh"));
    let projection: Value = serde_json::from_str(&text).expect("projection JSON");
    assert_eq!(projection["auth_mode"], "chatgptAuthTokens");
    assert_eq!(projection["tokens"]["refresh_token"], "");
    assert_eq!(projection["tokens"]["access_token"], token(NOW + 7200));
    crate::pinned::read_private(
        home.path(),
        &dir.join("auth.json"),
        crate::account::Account::Owner,
        0o600,
        65_536,
    )
    .expect("projection under the owner's private rule");
}

/// The recorded structure is owner authority; its worker encoding leaves the secret out.
///
/// ´test:unit:windows-credential-claude-encoding-carries-no-renewing-secret´
#[test]
fn windows_credential_claude_encoding_carries_no_renewing_secret() {
    let parsed = ClaudeSource::parse(&claude_document(NOW * 1000)).expect("recorded schema");
    assert!(parsed.needs_refresh(NOW));
    assert!(!parsed.needs_refresh(NOW - 601));
    assert!(parsed.stamp.is_none());
    let text = String::from_utf8(parsed.worker_file()).expect("text");
    assert!(text.contains(&"A".repeat(108)));
    assert!(!text.contains(&"R".repeat(108)));
}

/// The endpoint answers one connection, so a second request would fail its caller.
///
/// ´test:unit:windows-credential-two-renewals-send-one-request´
#[test]
fn windows_credential_two_renewals_send_one_request() {
    let home = signed_in(&source(NOW + 300, "due"));
    let (endpoint, server) = fixture_endpoint_with(
        "200 OK",
        json!({"access_token": token(NOW + 3600), "refresh_token": "fixture-next"}),
        || std::thread::sleep(Duration::from_millis(300)),
    );
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                preflight_at(home.path(), "alpha", &endpoint, NOW).expect("renewed or adopted");
            });
        }
    });
    let request = server.join().expect("one request");
    assert_eq!(request["refresh_token"], "fixture-refresh-due");
    assert_eq!(request["grant_type"], "refresh_token");
    let renewed = stored(home.path());
    assert_eq!(renewed["tokens"]["refresh_token"], "fixture-next");
    assert_eq!(renewed["tokens"]["access_token"], token(NOW + 3600));
    assert_eq!(renewed["tokens"]["id_token"], token(NOW + 300));
    assert_ne!(renewed["last_refresh"], "2026-10-05T00:00:00Z");
    assert_eq!(
        names(&sign_in_dir(home.path(), "alpha")),
        [".refresh.lock", "auth.json"]
    );
}

/// ´test:unit:windows-credential-owner-login-wins-both-renewal-windows´
#[test]
fn windows_credential_owner_login_wins_both_renewal_windows() {
    for during_request in [true, false] {
        let home = signed_in(&source(NOW + 300, "old"));
        let replacement = source(NOW + 7200, "owner-login");
        let (path, document) = (home.path().to_path_buf(), replacement.clone());
        let (endpoint, server) = fixture_endpoint_with(
            "200 OK",
            json!({"access_token": token(NOW + 3600), "refresh_token": "fixture-rotated"}),
            move || {
                if during_request {
                    replace_sign_in(&path, &document);
                }
            },
        );
        let adopted = refresh_if_due_with(home.path(), "alpha", &endpoint, NOW, || {
            if !during_request {
                replace_sign_in(home.path(), &replacement);
            }
        })
        .expect("adopted owner login");
        server.join().expect("one request");
        assert_eq!(adopted.document, replacement);
        assert_eq!(stored(home.path()), replacement);
        assert_eq!(names(&sign_in_dir(home.path(), "alpha")), ["auth.json"]);
    }
}

/// ´test:unit:windows-credential-stamp-tells-a-rewrite-in-place´
#[test]
fn windows_credential_stamp_tells_a_rewrite_in_place() {
    let home = signed_in(&source(NOW, "one"));
    let path = sign_in_dir(home.path(), "alpha").join("auth.json");
    // Longer than a tick of the host's clock, which the change time follows.
    let rewrite = |document: &Value| {
        std::thread::sleep(Duration::from_millis(100));
        std::fs::write(&path, document.to_string()).expect("rewrite that keeps the rule");
    };
    let read = || {
        read_source(home.path(), "alpha")
            .expect("source")
            .stamp
            .expect("stamp")
    };
    let first = read();
    assert!(first == read());
    // Same length, so that only the change time tells the two apart.
    rewrite(&source(NOW, "two"));
    let second = read();
    assert!(first.identity == second.identity && first.size == second.size);
    assert!(first != second);

    let login = source(NOW + 7200, "new");
    let (endpoint, server) = fixture_endpoint(
        "200 OK",
        json!({"access_token": token(NOW + 3600), "refresh_token": "fixture-rotated"}),
    );
    let adopted = refresh_if_due_with(home.path(), "alpha", &endpoint, NOW, || rewrite(&login))
        .expect("adopted rewrite");
    server.join().expect("one request");
    assert_eq!(adopted.document, login);
    assert_eq!(stored(home.path()), login);
    let third = read();
    assert!(second.identity == third.identity && second.size == third.size);
}

/// The provider may already refuse the old secret, so the new one has to survive a
/// program that opens the source during the request and excludes its replacement.
///
/// ´test:unit:windows-credential-renewal-survives-a-holder-of-the-source´
#[test]
fn windows_credential_renewal_survives_a_holder_of_the_source() {
    const SHARE_NOTHING: u32 = 0;
    const SHARE_WITHOUT_DELETION: u32 = 0x1 | 0x2;
    let now = now_seconds().expect("clock");
    for share in [SHARE_WITHOUT_DELETION, SHARE_NOTHING] {
        for leaves in [true, false] {
            let home = signed_in(&source(now + 300, "due"));
            let dir = sign_in_dir(home.path(), "alpha");
            let holder = Arc::new(Mutex::new(None));
            let (path, slot) = (dir.join("auth.json"), Arc::clone(&holder));
            let (endpoint, server) = fixture_endpoint_with(
                "200 OK",
                json!({"access_token": token(now + 3600), "refresh_token": "fixture-next"}),
                move || {
                    let held = std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(share)
                        .open(path)
                        .expect("excluding holder");
                    *slot.lock().expect("slot") = Some(held);
                },
            );
            let kept = || {
                names(&dir)
                    .into_iter()
                    .find(|name| name.starts_with(".auth.json-"))
            };
            // The first look at a waiting publication ends the holder or the wait.
            let stopped = || {
                let waiting = kept().is_some();
                if waiting && leaves {
                    drop(holder.lock().expect("slot").take());
                }
                waiting && !leaves
            };
            let result = door_authority_under_lock(
                home.path(),
                "alpha",
                &endpoint,
                Instant::now() + Duration::from_secs(60),
                &stopped,
            );
            server.join().expect("one request");
            if leaves {
                assert!(result.expect("renewed authority").refreshed);
                assert_eq!(names(&dir), ["auth.json"]);
                assert_eq!(
                    stored(home.path())["tokens"]["refresh_token"],
                    "fixture-next"
                );
                continue;
            }
            let error = refusal(result);
            assert_eq!((error.status, error.kind), (2, "credential-publish"));
            assert!(!format!("{error} {error:?}").contains("fixture-next"));
            drop(holder.lock().expect("slot").take());
            assert_eq!(stored(home.path()), source(now + 300, "due"));
            let name = kept().expect("kept sign-in");
            assert!(error.detail.contains(&name), "{error}");
            let bytes = crate::pinned::read_private(
                home.path(),
                &dir.join(&name),
                crate::account::Account::Owner,
                0o600,
                65_536,
            )
            .expect("kept sign-in under the owner's private rule");
            let renewed: Value = serde_json::from_slice(&bytes).expect("kept JSON");
            assert_eq!(renewed["tokens"]["refresh_token"], "fixture-next");
        }
    }
}

/// An owner who signs out during the request leaves no secret behind.
///
/// ´test:unit:windows-credential-sign-out-during-a-renewal-leaves-no-rest´
#[test]
fn windows_credential_sign_out_during_a_renewal_leaves_no_rest() {
    let home = signed_in(&source(NOW + 300, "due"));
    let dir = sign_in_dir(home.path(), "alpha");
    let path = dir.join("auth.json");
    let (endpoint, server) = fixture_endpoint_with(
        "200 OK",
        json!({"access_token": token(NOW + 3600), "refresh_token": "fixture-next"}),
        move || std::fs::remove_file(path).expect("sign-out"),
    );
    let error = refusal(refresh_if_due(home.path(), "alpha", &endpoint, NOW));
    server.join().expect("one request");
    assert_eq!((error.status, error.kind), (2, "credential-publish"));
    assert_eq!(names(&dir), Vec::<String>::new());
}

/// ´test:unit:windows-credential-lock-serves-one-holder´
#[test]
fn windows_credential_lock_serves_one_holder() {
    let home = signed_in(&source(NOW, "due"));
    let held = try_lock(home.path(), "alpha").expect("free lock");
    assert_eq!(
        refusal(try_lock(home.path(), "alpha")).kind,
        "credential-lock-busy"
    );
    let released = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let _guard = lock(home.path(), "alpha").expect("lock after its holder");
            released.load(Ordering::Acquire)
        });
        std::thread::sleep(Duration::from_millis(200));
        released.store(true, Ordering::Release);
        drop(held);
        assert!(waiting.join().expect("waiting holder"));
    });
}

/// ´test:unit:windows-credential-lock-refuses-an-open-lock-file´
#[test]
fn windows_credential_lock_refuses_an_open_lock_file() {
    let home = signed_in(&source(NOW, "due"));
    let dir = sign_in_dir(home.path(), "alpha");
    file(&dir, ".refresh.lock", &shared(), b"");
    assert_eq!(
        refusal(try_lock(home.path(), "alpha")).kind,
        "credential-lock"
    );
}

/// ´test:unit:windows-credential-refuses-a-source-others-can-reach´
#[test]
fn windows_credential_refuses_a_source_others_can_reach() {
    let document = source(NOW + 7200, "kept").to_string();
    let read = |home: &Path| refusal(read_source(home, "alpha"));

    let absent = home();
    assert_eq!(read(absent.path()).kind, "credential-sign-in");

    let open = home();
    let dir = sign_in_dir(open.path(), "alpha");
    file(&dir, "auth.json", &shared(), document.as_bytes());
    let error = read(open.path());
    assert_eq!((error.status, error.kind), (2, "credential-sign-in"));
    assert!(error.detail.contains("access-policy-mismatch"), "{error}");

    let named = signed_in(&source(NOW + 7200, "kept"));
    read_source(named.path(), "alpha").expect("private source");
    std::fs::hard_link(
        sign_in_dir(named.path(), "alpha").join("auth.json"),
        named.path().join("second"),
    )
    .expect("second name");
    assert_eq!(read(named.path()).kind, "credential-sign-in");

    let large = home();
    let mut bytes = document.into_bytes();
    bytes.resize(65_537, b' ');
    file(
        &sign_in_dir(large.path(), "alpha"),
        "auth.json",
        &private(),
        &bytes,
    );
    assert_eq!(read(large.path()).kind, "credential-sign-in");
}

/// ´test:unit:windows-credential-refuses-a-folder-others-can-reach´
#[test]
fn windows_credential_refuses_a_folder_others_can_reach() {
    let document = source(NOW + 7200, "kept").to_string();
    let base = tempfile::tempdir().expect("fixture");
    let mut lanes = base.path().to_path_buf();
    for name in [".config", "loops", "alpha", "lanes"] {
        lanes = folder(&lanes, name, &private());
    }
    let dir = folder(&lanes, "codex", &shared());
    file(&dir, "auth.json", &private(), document.as_bytes());
    let error = refusal(read_source(base.path(), "alpha"));
    assert_eq!((error.status, error.kind), (2, "credential-path"));

    let real = signed_in(&source(NOW + 7200, "kept"));
    let linked = tempfile::tempdir().expect("fixture");
    junction(&linked.path().join(".config"), &real.path().join(".config"));
    read_source(real.path(), "alpha").expect("source by its own path");
    refusal(read_source(linked.path(), "alpha"));
}

/// ´test:unit:windows-credential-failed-publication-leaves-no-rest´
#[test]
fn windows_credential_failed_publication_leaves_no_rest() {
    let home = signed_in(&source(NOW + 7200, "kept"));
    let run = run_home(home.path());
    let dir = run.join(".codex");
    // A folder under the final name cannot be replaced by a file.
    folder(&dir, "auth.json", &private());
    let error = refusal(publish_projection_at(
        home.path(),
        "alpha",
        &run,
        UNUSED,
        NOW,
    ));
    assert_eq!((error.status, error.kind), (2, "credential-publish"));
    assert_eq!(names(&dir), ["auth.json"]);
    assert!(dir.join("auth.json").is_dir());
}

/// ´test:unit:windows-credential-projection-waits-for-the-end-of-a-hold´
#[test]
fn windows_credential_projection_waits_for_the_end_of_a_hold() {
    let home = signed_in(&source(NOW + 7200, "kept"));
    let run = run_home(home.path());
    let dir = run.join(".codex");
    let path = file(&dir, "auth.json", &private(), b"earlier");
    let publish = || publish_projection_at(home.path(), "alpha", &run, UNUSED, NOW);
    holds::hold(&path, holds::Until::GivenUp(1));
    let error = refusal(within_hold_limit(Duration::ZERO, publish));
    assert_eq!((error.status, error.kind), (2, "credential-publish"));
    assert_eq!(std::fs::read(&path).expect("old file"), b"earlier");
    assert_eq!(names(&dir), ["auth.json"]);

    holds::hold(&path, holds::Until::Refused(1));
    publish().expect("projection after the hold");
    assert!(!holds::holding());
    assert_ne!(std::fs::read(&path).expect("projection"), b"earlier");
    assert_eq!(names(&dir), ["auth.json"]);
}

/// The endpoint repeats the secret, as a hostile or careless one could.
///
/// ´test:unit:windows-credential-secret-stays-out-of-arguments-and-errors´
#[test]
fn windows_credential_secret_stays_out_of_arguments_and_errors() {
    let secret = "fixture-refresh-hidden";
    let system = std::env::var_os("SystemRoot").expect("system folder");
    let command = token_client(Path::new(&system), UNUSED, None);
    assert_eq!(command.arguments[0], "--disable");
    assert_eq!(command.environment.len(), 1);
    let parsed = Source::parse(source(NOW + 300, "hidden")).expect("source");
    assert!(
        String::from_utf8(parsed.refresh_body())
            .expect("body")
            .contains(secret)
    );
    assert!(!format!("{command:?}").contains(secret));

    let home = signed_in(&source(NOW + 300, "hidden"));
    for (status, response) in [
        ("400 Bad Request", json!({"error": secret})),
        ("200 OK", json!({"access_token": secret})),
    ] {
        let (endpoint, server) = fixture_endpoint(status, response);
        let error = refusal(refresh_if_due(home.path(), "alpha", &endpoint, NOW));
        assert_eq!(
            server.join().expect("request")["refresh_token"],
            secret,
            "the body carries it"
        );
        assert!(!format!("{error} {error:?}").contains(secret));
        assert_eq!(stored(home.path()), source(NOW + 300, "hidden"));
    }

    std::fs::write(
        sign_in_dir(home.path(), "alpha").join("auth.json"),
        format!("{{\"tokens\": {secret}}}"),
    )
    .expect("broken source");
    let error = refusal(read_source(home.path(), "alpha"));
    assert_eq!(error.kind, "credential-sign-in");
    assert!(!format!("{error} {error:?}").contains(secret));
}

/// ´test:unit:windows-credential-rejects-malformed-fields´
#[test]
fn windows_credential_rejects_malformed_fields() {
    Source::parse(source(NOW, "good")).expect("well-formed source");
    let claims = |value: Value| {
        json!(format!(
            "header.{}.signature",
            encoded(value.to_string().as_bytes())
        ))
    };
    for (pointer, value) in [
        ("/auth_mode", json!("apikey")),
        ("/last_refresh", json!("2026-02-30T00:00:00Z")),
        ("/tokens/refresh_token", json!("")),
        ("/tokens/id_token", json!("not-a-token")),
        ("/tokens/id_token", json!("header.e31.signature")),
        ("/tokens/id_token", claims(json!({"email": 7}))),
        ("/tokens/access_token", claims(json!({}))),
    ] {
        let mut document = source(NOW, "bad");
        *document.pointer_mut(pointer).expect("field") = value;
        assert!(Source::parse(document).is_err(), "{pointer}");
    }
}

/// Reads until the peer is gone; a peer that stays is a failed test.
fn await_departure(mut client: TcpStream) {
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("bounded wait");
    let mut buffer = [0; 1024];
    loop {
        match client.read(&mut buffer) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return,
            Err(error) => panic!("the client outlived its bound: {error}"),
        }
    }
}

/// The client is a child of the started program, so the end of that program alone
/// would leave it connected.
///
/// ´test:unit:windows-credential-bounds-end-the-process-tree´
#[test]
fn windows_credential_bounds_end_the_process_tree() {
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("silent endpoint");
        let url = format!("http://{}/", listener.local_addr().expect("address"));
        let accepted = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let (client, _) = listener.accept().expect("connected descendant");
                accepted.store(true, Ordering::Release);
                await_departure(client);
            });
            let program = system_program("cmd.exe");
            let directory = program.parent().expect("system folder").to_path_buf();
            let command = RouteCommand {
                arguments: ["/D", "/C", "curl.exe", "--disable", "--silent", &url]
                    .map(Into::into)
                    .to_vec(),
                environment: vec![
                    (
                        "SystemRoot".into(),
                        std::env::var_os("SystemRoot").expect("system folder"),
                    ),
                    ("PATH".into(), directory.clone().into()),
                ],
                program,
                directory,
            };
            let bound = Duration::from_secs(if cancel { 60 } else { 10 });
            let result = run_bounded(
                command,
                b"",
                Instant::now() + bound,
                &|| cancel && accepted.load(Ordering::Acquire),
                1024,
            );
            assert_eq!(
                result.expect_err("bounded program"),
                if cancel { "cancelled" } else { "deadline" }
            );
            peer.join().expect("descendant ended");
        });
    }
}

/// ´test:unit:windows-credential-bounded-run-passes-input-and-limits-output´
#[test]
fn windows_credential_bounded_run_passes_input_and_limits_output() {
    let run = |limit| {
        let program = system_program("sort.exe");
        run_bounded(
            RouteCommand {
                directory: program.parent().expect("system folder").to_path_buf(),
                program,
                arguments: Vec::new(),
                environment: vec![(
                    "SystemRoot".into(),
                    std::env::var_os("SystemRoot").expect("system folder"),
                )],
            },
            b"one line\r\n",
            Instant::now() + Duration::from_secs(60),
            &|| false,
            limit,
        )
    };
    let (status, output) = run(10).expect("output at the limit");
    assert!(status.success());
    assert_eq!(output, b"one line\r\n");
    assert_eq!(run(9).expect_err("one byte over"), "output-limit");
}

/// ´test:unit:windows-credential-door-authority-renews-within-its-deadline´
#[test]
fn windows_credential_door_authority_renews_within_its_deadline() {
    let now = now_seconds().expect("clock");
    let home = signed_in(&source(now + 300, "due"));
    let _guard = try_lock(home.path(), "alpha").expect("door guard");
    let select = |endpoint: &str, seconds, stopped: &dyn Fn() -> bool| {
        door_authority_under_lock(
            home.path(),
            "alpha",
            endpoint,
            Instant::now() + Duration::from_secs(seconds),
            stopped,
        )
    };

    let silent = TcpListener::bind("127.0.0.1:0").expect("silent endpoint");
    let endpoint = format!("http://{}/", silent.local_addr().expect("address"));
    let calls = std::cell::Cell::new(0_u32);
    let stop_later = || calls.replace(calls.get() + 1) > 20;
    assert_eq!(
        refusal(select(&endpoint, 60, &stop_later)).kind,
        "credential-door-timeout"
    );
    assert_eq!(
        refusal(select(UNUSED, 60, &|| true)).kind,
        "credential-door-timeout"
    );
    assert_eq!(stored(home.path()), source(now + 300, "due"));

    let (endpoint, server) = fixture_endpoint(
        "200 OK",
        json!({"access_token": token(now + 3600), "refresh_token": "fixture-next"}),
    );
    let selected = select(&endpoint, 60, &|| false).expect("renewed authority");
    server.join().expect("one request");
    assert!(selected.refreshed);
    assert_eq!(selected.expires_unix, now + 3600);
    assert_eq!(selected.refresh_due_unix, now + 3000);
    assert!(!String::from_utf8_lossy(&selected.bytes).contains("fixture-next"));
    assert_eq!(
        refusal(select(UNUSED, 3700, &|| false)).kind,
        "credential-door-lifetime"
    );
}

/// ´test:unit:windows-credential-run-refuses-the-unmeasured-projection´
#[test]
fn windows_credential_run_refuses_the_unmeasured_projection() {
    let home = signed_in(&source(NOW + 7200, "kept"));
    let run = run_home(home.path());
    for (backend, kind) in [
        (BoxBackend::Codex, "unmeasured-combination"),
        (BoxBackend::Claude, "backend-unavailable"),
    ] {
        let error = refusal(prepare_run(home.path(), "alpha", &run, backend));
        assert_eq!((error.status, error.kind), (2, kind));
    }
    let error = refusal(preflight(home.path(), "alpha", BoxBackend::Claude));
    assert_eq!((error.status, error.kind), (2, "backend-unavailable"));
    assert_eq!(names(&run.join(".codex")), Vec::<String>::new());
    assert_eq!(names(&sign_in_dir(home.path(), "alpha")), ["auth.json"]);
}
