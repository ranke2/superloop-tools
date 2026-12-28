//! The helper's process on Windows. This test program stands in for the helper.

use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;
use crate::pinned::fixtures;

/// What the stand-in does: a role, a tab and the role's operand.
const ROLE: &str = "SUPERLOOP_TEST_REQUESTS_HELPER_ROLE";
const STAND_IN: &str = "requests::channel_client::windows_tests::windows_helper_stand_in";
/// `ERROR_SHARING_VIOLATION`: another process holds the file without sharing it.
const SHARING_VIOLATION: i32 = 32;

/// Without a role this test does nothing. With one it is the helper of another test.
///
/// ´test:unit:windows-helper-stand-in´
#[test]
fn windows_helper_stand_in() {
    use std::io::{Read as _, Write as _};

    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let (role, operand) = role.split_once('\t').expect("role");
    let hang = || std::thread::sleep(Duration::from_secs(120));
    match role {
        "hang-with-descendant" => {
            let descendant = stand_in("hold", operand);
            Command::new(&descendant.program)
                .args(&descendant.arguments)
                .envs(descendant.environment)
                .status()
                .expect("descendant");
        }
        "hold" => {
            let _held = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(operand)
                .expect("held marker");
            hang();
        }
        "flood" => {
            std::io::stdout()
                .write_all(&vec![b'x'; 1024 * 1024])
                .expect("flood");
            hang();
        }
        "echo" => {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).expect("input");
            std::io::stdout().write_all(&input).expect("output");
            std::io::stderr()
                .write_all(operand.as_bytes())
                .expect("diagnostic");
        }
        other => panic!("unknown role {other}"),
    }
}

fn stand_in(role: &str, operand: &str) -> RouteCommand {
    let program = std::env::current_exe().expect("test program");
    RouteCommand {
        directory: program.parent().expect("test folder").to_path_buf(),
        program,
        arguments: ["--exact", STAND_IN, "--nocapture"].map(Into::into).into(),
        environment: std::env::vars_os()
            .filter(|(name, _)| name != ROLE && !name.eq_ignore_ascii_case(STOP_EVENT_ENV))
            .chain([(ROLE.into(), format!("{role}\t{operand}").into())])
            .collect(),
    }
}

/// The start refuses the caller's stop event, and another spelling of the registry's name
/// could hide the client's registry.
///
/// ´test:unit:windows-helper-environment-replaces-registry-and-drops-stop-event´
#[test]
fn windows_helper_environment_replaces_registry_and_drops_stop_event() {
    let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
    let environment = helper_environment(
        [
            pair(STOP_EVENT_ENV, "4"),
            pair(&STOP_EVENT_ENV.to_lowercase(), "8"),
            pair(INHERITED_ENV, "12"),
            pair(&INHERITED_ENV.to_lowercase(), "16"),
            pair("Permission_Triage_Loop_Registry", r"D:\other"),
            pair("PERMISSION_TRIAGE_LOOP_REGISTRY", r"D:\former"),
            pair("KEPT", "value"),
        ]
        .into_iter(),
        Path::new(r"D:\registry"),
    );
    assert_eq!(
        environment,
        [
            pair("KEPT", "value"),
            pair("PERMISSION_TRIAGE_LOOP_REGISTRY", r"D:\registry"),
        ]
    );
}

fn refusal(helper: PathBuf) -> LaneError {
    let registry = helper.with_file_name("registry");
    let error = Client { helper, registry }
        .call(
            "--owner-rows",
            "",
            "alpha",
            Some(&serde_json::json!({"schema":1})),
        )
        .expect_err("refused helper");
    assert_eq!((error.status, error.kind), (2, "requests-helper-refusal"));
    error
}

/// The descendant holds a file that no one else can open while it runs. That the file
/// opens afterwards shows that the deadline ended the descendant too. The host closes
/// the files of an ended process shortly after it counts the unit as empty, so the test
/// waits, for far less than the descendant would run by itself.
///
/// ´test:unit:windows-owner-read-deadline-ends-the-helper-and-its-descendants´
#[test]
fn windows_owner_read_deadline_ends_the_helper_and_its_descendants() {
    let fixture = tempfile::tempdir().expect("fixture");
    let marker = fixture.path().join("marker");
    let command = stand_in("hang-with-descendant", marker.to_str().expect("marker"));
    let limit = Duration::from_secs(10);
    let started = Instant::now();
    let error = run_helper(command, b"{}".to_vec(), Some(limit), CAP).expect_err("deadline");
    assert!(started.elapsed() >= limit);
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_eq!((error.status, error.kind), (2, "requests-helper-refusal"));
    assert!(
        error.detail.contains("did not complete within 10 seconds"),
        "{error}"
    );
    let ended = Instant::now();
    while let Err(error) = std::fs::File::open(&marker) {
        assert_eq!(error.raw_os_error(), Some(SHARING_VIOLATION), "{error}");
        assert!(ended.elapsed() < Duration::from_secs(10), "{error}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The helper writes more than the bound and keeps running. The bound ends it without a
/// deadline.
///
/// ´test:unit:windows-helper-answer-beyond-its-bound-is-refused´
#[test]
fn windows_helper_answer_beyond_its_bound_is_refused() {
    let started = Instant::now();
    let error =
        run_helper(stand_in("flood", ""), Vec::new(), None, 65_536).expect_err("excess answer");
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_eq!(error.kind, "requests-helper-refusal");
    assert_eq!(error.detail, "helper output exceeds cap");
}

/// The input exceeds every pipe buffer, so a helper that answers while it reads needs
/// both directions at once.
///
/// ´test:unit:windows-helper-exchanges-input-answer-and-diagnostic´
#[test]
fn windows_helper_exchanges_input_answer_and_diagnostic() {
    let input = vec![b'y'; 4 * 1024 * 1024];
    let reply = run_helper(
        stand_in("echo", "noted"),
        input.clone(),
        Some(Duration::from_secs(60)),
        CAP,
    )
    .expect("reply");
    assert!(reply.success);
    reply.written.expect("complete input");
    // The test program writes its own lines around the answer.
    assert!(
        reply
            .output
            .windows(input.len())
            .any(|bytes| bytes == input)
    );
    assert!(String::from_utf8_lossy(&reply.diagnostic).contains("noted"));
}

/// ´test:unit:windows-helper-reply-is-judged-by-status-input-and-form´
#[test]
fn windows_helper_reply_is_judged_by_status_input_and_form() {
    let reply = |success, output: &[u8], diagnostic: &[u8]| Reply {
        success,
        output: output.to_vec(),
        diagnostic: diagnostic.to_vec(),
        written: Ok(()),
    };
    let accepted = interpret(true, reply(true, br#"{"schema":1}"#, b"")).expect("answer");
    assert_eq!(accepted["schema"], 1);

    let uncertain = br#"{"class":"requests-commit-uncertain","detail":"unknown end"}"#;
    let error = interpret(false, reply(false, b"", uncertain)).expect_err("uncertain commit");
    assert_eq!(
        (error.kind, error.detail.as_str()),
        ("requests-commit-uncertain", "unknown end")
    );
    let error = interpret(true, reply(false, b"{}", b"busy")).expect_err("failed read");
    assert_eq!(
        (error.kind, error.detail.as_str()),
        ("requests-helper-refusal", "busy")
    );

    let error = interpret(true, reply(true, b"no JSON", b"")).expect_err("damaged answer");
    assert!(error.detail.contains("invalid helper reply"), "{error}");
    let excess = vec![b'z'; DIAGNOSTIC_CAP + 1];
    interpret(true, reply(true, b"{}", &excess)).expect_err("excess diagnostic");
    let mut unread = reply(true, b"{}", b"");
    unread.written = Err(io::ErrorKind::BrokenPipe.into());
    let error = interpret(false, unread).expect_err("unread input");
    assert!(error.detail.contains("helper input"), "{error}");
}

/// A program that another identity may change could answer for the helper.
///
/// ´test:unit:windows-helper-that-others-can-replace-is-refused´
#[test]
fn windows_helper_that_others_can_replace_is_refused() {
    let fixture = tempfile::tempdir().expect("fixture");
    let program = std::fs::read(fixtures::system_program("whoami.exe")).expect("program");
    let place = |name| fixtures::file(fixture.path(), name, &fixtures::private(), &program);
    let open = place("open.exe");
    fixtures::open_to_stranger(&open);
    let error = refusal(open);
    assert!(error.detail.contains("open.exe"), "{error}");

    // The same program under the owner's rule starts and answers with its own failure.
    let error = refusal(place("closed.exe"));
    assert!(!error.detail.contains("closed.exe"), "{error}");
}

/// ´test:unit:windows-helper-script-and-absent-helper-are-refused´
#[test]
fn windows_helper_script_and_absent_helper_are_refused() {
    let fixture = tempfile::tempdir().expect("fixture");
    for name in ["helper.cmd", "helper.BAT"] {
        let script = fixtures::file(
            fixture.path(),
            name,
            &fixtures::private(),
            b"@echo {\"schema\":1}\r\n",
        );
        let error = refusal(script);
        assert!(error.detail.contains("command script"), "{error}");
    }
    let error = refusal(fixture.path().join("absent.exe"));
    assert!(error.detail.contains("absent.exe"), "{error}");
    refusal(Path::new("helper.exe").to_path_buf());
}
