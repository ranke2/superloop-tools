//! Windows admission of the private gateway commands.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`windows_gateway_serve_without_a_stop_event_refuses_by_name`] |  | — |
//! | [`windows_gateway_serve_runs_until_its_stop_event`] |  | — |
//! | [`console_break_role`] |  | — |
//! | [`windows_gateway_serve_stops_on_a_console_break`] |  | — |
//! | [`windows_gateway_status_reads_without_creating_state`] |  | — |
//! | [`windows_gateway_refuses_a_state_that_others_can_replace`] |  | — |
//! | [`windows_gateway_help_and_version_answer`] |  | — |

#![cfg(windows)]

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::unit::{
    Limits, Priority, STOP_EVENT_ENV, StartRecord, StopRequest, Stream, Unit, Wait, spawn,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_gateway-service");

/// Start option of the host for a process without a console.
const DETACHED_PROCESS: u32 = 8;

/// The helper is absent, so a command that needs the request journal fails. The process has
/// neither a stop event nor a console.
fn gateway(arguments: &[&str], state: &Path) -> Output {
    Command::new(PROGRAM)
        .args(arguments)
        .env("LANE_GATEWAY_STATE", state)
        .env(
            "SUPERLOOP_GATEWAY_REQUESTS_HELPER",
            state.with_extension("helper"),
        )
        .env(
            "PERMISSION_TRIAGE_LOOP_REGISTRY",
            state.with_extension("registry"),
        )
        .env("SUPERLOOP_GATEWAY_LOOP", "fixture")
        .env_remove(STOP_EVENT_ENV)
        .creation_flags(DETACHED_PROCESS)
        .output()
        .expect("private CLI")
}

/// Without a supervising unit and without a console no stop reaches the loop. The refusal names the property with
/// status 2, and the state directory stays absent.
///
/// ´test:integration:windows-gateway-serve-without-a-stop-event-refuses-by-name´
#[test]
fn windows_gateway_serve_without_a_stop_event_refuses_by_name() {
    let state = std::env::temp_dir().join(format!("gateway-refusal-{}", std::process::id()));
    let output = gateway(&["serve"], &state);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    let record: serde_json::Value =
        serde_json::from_slice(&output.stderr).expect("one diagnostic record");
    assert_eq!(record["command"], "gateway-service");
    let expected = "host-unsupported: serve requires accepted console stop events";
    assert!(record.to_string().contains(expected), "{record}");
    assert!(!state.exists());
}

fn start(
    program: OsString,
    arguments: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    stop_event: bool,
) -> Unit {
    spawn(StartRecord {
        program: program.into(),
        arguments,
        environment,
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Null,
        stderr: Stream::Pipe,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event,
        name: None,
    })
    .expect("start")
}

/// End what is left of a unit, and return its diagnostic stream.
///
/// A process that ignored a stop would hold the stream and the fixture open.
fn finished(mut unit: Unit) -> String {
    assert!(unit.end(1, Duration::from_secs(30)).expect("end"));
    let mut stderr = unit.stderr.take().expect("diagnostic stream");
    let mut diagnostic = String::new();
    stderr.read_to_string(&mut diagnostic).expect("diagnostic");
    diagnostic
}

/// Serve an empty request journal, a batch file here, until the first heartbeat, and request a
/// stop. The service ends with status 0 and a stopped heartbeat.
fn serve_until_stopped(stop_event: bool, request: StopRequest) {
    let root = std::env::temp_dir().join(format!("gateway-serve-{}", std::process::id()));
    std::fs::create_dir(&root).expect("fixture folder");
    let helper = root.join("requests.cmd");
    // It waits a second for a signal that nobody sends, so the stop meets it at work. The wait
    // ends with 1, and with another status when a console signal ends it.
    let reply = format!(
        "@set /p input=\r\n\
         @\"%SystemRoot%\\System32\\waitfor.exe\" /t 1 gateway{} >nul 2>nul\r\n\
         @if not %errorlevel%==1 exit /b 3\r\n\
         @echo {{\"rows\":[]}}\r\n@exit /b 0\r\n",
        std::process::id()
    );
    std::fs::write(&helper, reply).expect("request helper");
    let runner = serde_json::json!([PROGRAM]).to_string();
    let mut environment = vec![
        ("LANE_GATEWAY_STATE".into(), root.join("state").into()),
        ("LANE_GATEWAY_RUNNER_ARGV".into(), runner.into()),
        ("SUPERLOOP_GATEWAY_REQUESTS_HELPER".into(), helper.into()),
        (
            "PERMISSION_TRIAGE_LOOP_REGISTRY".into(),
            root.join("registry").into(),
        ),
        ("SUPERLOOP_GATEWAY_LOOP".into(), "fixture".into()),
    ];
    for kept in ["PATH", "SystemRoot", "TEMP"] {
        if let Some(value) = std::env::var_os(kept) {
            environment.push((kept.into(), value));
        }
    }
    let unit = start(
        PROGRAM.into(),
        vec!["serve".into()],
        environment,
        stop_event,
    );
    let heartbeat = root.join("state").join("serve-heartbeat.json");
    let mut ended = Wait::DeadlineReached;
    for _ in 0..600 {
        ended = unit.wait(Some(Duration::from_millis(50))).expect("wait");
        if heartbeat.exists() || ended != Wait::DeadlineReached {
            break;
        }
    }
    if ended == Wait::DeadlineReached {
        assert_eq!(unit.request_stop().expect("stop request"), request);
        ended = unit.wait(Some(Duration::from_secs(30))).expect("wait");
    }
    let diagnostic = finished(unit);
    let last = std::fs::read(&heartbeat);
    std::fs::remove_dir_all(&root).expect("fixture cleanup");
    assert_eq!(ended, Wait::Exited(0), "{diagnostic}");
    let last: serde_json::Value =
        serde_json::from_slice(&last.expect("heartbeat")).expect("heartbeat JSON");
    assert_eq!(last["process_state"], "stopped");
    assert_eq!(last["stop_reason"], "signal_terminate");
}

/// A supervising unit supplies the stop path.
///
/// ´test:integration:windows-gateway-serve-runs-until-its-stop-event´
#[test]
fn windows_gateway_serve_runs_until_its_stop_event() {
    serve_until_stopped(true, StopRequest::EventSet);
}

/// Child side of the console test. A unit always gives its first process a console, so the
/// service that this process starts shares one with it and has a group of its own.
///
/// ´test:integration:console-break-role´
#[test]
#[ignore = "the console test starts it as its child process"]
fn console_break_role() {
    serve_until_stopped(false, StopRequest::ConsoleBreakOnly);
    writeln!(std::io::stderr(), "[stopped]").expect("report");
}

/// Without an event the console is the stop path: a break ends the service in order, and not by
/// the default of the host. The request helper at work does not receive it and finishes.
///
/// ´test:integration:windows-gateway-serve-stops-on-a-console-break´
#[test]
fn windows_gateway_serve_stops_on_a_console_break() {
    let program = std::env::current_exe().expect("test program");
    let environment = std::env::vars_os()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(STOP_EVENT_ENV))
        .collect();
    let unit = start(
        program.into(),
        ["console_break_role", "--exact", "--ignored", "--nocapture"]
            .map(Into::into)
            .into(),
        environment,
        false,
    );
    let ended = unit.wait(Some(Duration::from_secs(120))).expect("wait");
    let diagnostic = finished(unit);
    assert_eq!(ended, Wait::Exited(0), "{diagnostic}");
    // A name that matches no test would end well too.
    assert!(diagnostic.contains("[stopped]"), "{diagnostic}");
}

/// Status and a request check answer for an absent state, and a registration that cannot be
/// read ends with status 1. None of them creates the state.
///
/// ´test:integration:windows-gateway-status-reads-without-creating-state´
#[test]
fn windows_gateway_status_reads_without_creating_state() {
    let state = std::env::temp_dir().join(format!("gateway-status-{}", std::process::id()));
    let output = gateway(&["status"], &state);
    assert!(output.status.success(), "{output:?}");
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).expect("status JSON");
    assert_eq!(status["lanes"], serde_json::json!([]));
    let request = state.with_extension("json");
    std::fs::write(&request, r#"{"schema":1,"seq":1,"op":"push"}"#).expect("request");
    let arguments = [
        "check-request",
        "lane",
        request.to_str().expect("text path"),
    ];
    let output = gateway(&arguments, &state);
    std::fs::remove_file(&request).expect("fixture cleanup");
    assert!(output.status.success(), "{output:?}");
    let checked = String::from_utf8_lossy(&output.stdout);
    assert!(checked.contains("unregistered_lane"), "{checked}");
    let absent = state.with_extension("toml");
    let output = gateway(&["register", absent.to_str().expect("text path")], &state);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!state.exists());
}

/// Every admitted command refuses a state directory in which another identity may create
/// files, and leaves it empty.
///
/// ´test:integration:windows-gateway-refuses-a-state-that-others-can-replace´
#[test]
fn windows_gateway_refuses_a_state_that_others_can_replace() {
    let name = format!("gateway-open-state-{}", std::process::id());
    let state = std::env::temp_dir().join(&name);
    let parent = Dir::open_root(&std::env::temp_dir()).expect("temporary folder");
    let owner = Principal::current().expect("own identity");
    let other = Principal::for_role("fixture", Role::Run("one")).expect("derived identity");
    let policy = AccessPolicy::drop_box(owner, other);
    drop(create_dir_with(&parent, name.as_ref(), &policy).expect("open state"));
    let outputs = [
        &["register", "absent.toml"][..],
        &["deregister", "lane"],
        &["status"],
        &["check-request", "lane", "absent.json"],
        &["migrate-proposals"],
    ]
    .map(|arguments| gateway(arguments, &state));
    let left = std::fs::read_dir(&state).expect("listing").count();
    std::fs::remove_dir_all(&state).expect("fixture cleanup");
    assert_eq!(left, 0);
    for output in outputs {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let refusal = String::from_utf8_lossy(&output.stderr);
        assert!(
            refusal.contains("host-unsupported: gateway state requires "),
            "{refusal}"
        );
    }
}

/// Help and version need no host property and keep their contract.
///
/// ´test:integration:windows-gateway-help-and-version-answer´
#[test]
fn windows_gateway_help_and_version_answer() {
    let state = std::env::temp_dir().join(format!("gateway-help-{}", std::process::id()));
    for (argument, text) in [
        ("--help", "migrate-proposals"),
        ("--version", env!("CARGO_PKG_VERSION")),
    ] {
        let output = gateway(&[argument], &state);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        let record: serde_json::Value =
            serde_json::from_slice(&output.stderr).expect("one control record");
        assert!(record.to_string().contains(text), "{record}");
        assert!(!state.exists());
    }
}
