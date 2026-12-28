#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use superloop_cli_common::host_priority;
use superloop_cli_common::platform::unit::{
    self, Limits, Priority, STOP_EVENT_ENV, StartRecord, StopRequest, StopSignal, Stream, Wait,
};
use superloop_test_support::stand_in::{Case, StandIn};

/// Selects the inner half of a test that runs its own image again.
const FIXTURE: &str = "SUPERLOOP_RUNTIME_WINDOWS_FIXTURE";
/// `CREATE_NO_WINDOW`: the child gets a console of its own without a window.
const NO_WINDOW: u32 = 0x0800_0000;
/// `NORMAL_PRIORITY_CLASS`: the child does not inherit a class lowered before.
const NORMAL_CLASS: u32 = 0x20;
/// Exit code `STATUS_ACCESS_VIOLATION` of a crashed program.
const ACCESS_VIOLATION: i32 = 0xc000_0005_u32.cast_signed();
const PATIENCE: Duration = Duration::from_secs(30);
/// A carried niceness that requests no lowering. Tests with a time limit use it: a
/// lowered agent gets no processor time while others keep every core busy. The value
/// does not raise a class, so these tests also start the runtime in the normal class.
const NO_LOWERING: (&str, &str) = ("SUPERLOOP_NICE_TARGET", "0");

/// Settings of the calling environment that would change a run.
const CLEARED: [&str; 5] = [
    "CODEX_REAL_BIN",
    "HOST_NICENESS_CHAIN",
    "SUPERLOOP_NICE_TARGET",
    STOP_EVENT_ENV,
    FIXTURE,
];

/// A `run-host` call without a terminal on any stream.
fn run_host(agent: Option<&OsStr>, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_superloop-runtime"));
    for name in CLEARED {
        command.env_remove(name);
    }
    if let Some(agent) = agent {
        command.env("CODEX_REAL_BIN", agent);
    }
    command
        .args(["run-host", "--"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn system(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
        .join("System32")
        .join(name)
}

/// The one record of a call that published nothing else.
fn refusal(output: &Output, status: i32) -> String {
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    let record: Value = serde_json::from_slice(&output.stderr).expect("one JSON record");
    assert_eq!(record["command"], "superloop-runtime");
    assert_eq!(record["kind"], "diagnostic");
    record["message"].as_str().expect("message").to_owned()
}

/// # Panics
/// Panics only if the fixture fails or the agent sees another argument or stream.
/// ´test:integration:windows-host-agent-keeps-arguments-streams-and-exit-status´
#[test]
fn windows_host_agent_keeps_arguments_streams_and_exit_status() {
    let stand_in = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
        .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
    let directory = tempfile::tempdir().expect("fixture");
    let words = [
        "--version",
        "two words",
        "",
        "say \"hello\"",
        r"C:\ending in a separator\",
        r#"slashes \\" before a mark"#,
        "%PATH% & ^ |",
    ];
    // The stand-in answers only a call whose arguments equal these exactly.
    let agent = StandIn {
        record: Some(directory.path().join("calls")),
        cases: vec![Case {
            arguments: words.map(str::to_owned).to_vec(),
            read_stdin: true,
            stdout: b"agent output\n\xff".to_vec(),
            stderr: b"agent error\n".to_vec(),
            status: 19,
            ..Case::default()
        }],
    }
    .publish(Path::new(&stand_in), directory.path(), "agent")
    .expect("publish agent");
    let input = directory.path().join("input");
    fs::write(&input, b"letter\n").expect("input");
    let output = run_host(Some(agent.as_os_str()), &words)
        .stdin(File::open(input).expect("input stream"))
        .output()
        .expect("runtime");
    assert_eq!(output.status.code(), Some(19), "{output:?}");
    assert_eq!(output.stdout, b"agent output\n\xff");
    assert_eq!(output.stderr, b"agent error\n");
    let calls = fs::read_to_string(directory.path().join("calls")).expect("calls");
    assert!(calls.contains("\nSTDIN\tletter\\n\nEXIT\t19\n"), "{calls}");
}

/// A shortened 256 would read as success. The invalid niceness makes the runtime write a
/// message of its own, which must be complete before the runtime ends.
///
/// # Panics
/// Panics only if a status is changed or a message is cut short.
/// ´test:integration:windows-host-agent-status-is-carried-in-full´
#[test]
fn windows_host_agent_status_is_carried_in_full() {
    let agent = system("cmd.exe");
    for status in [0, 1, 255, 256, 65536, ACCESS_VIOLATION] {
        let script = format!("echo out& echo err>&2& exit {status}");
        let output = run_host(Some(agent.as_os_str()), &["/d", "/c", &script])
            .env("SUPERLOOP_NICE_TARGET", "none")
            .output()
            .expect("runtime");
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(output.stdout, b"out\r\n", "{status}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "host priority: invalid carried niceness target; using inherited chain\nerr\r\n",
            "{status}"
        );
    }
}

/// The agent's arguments write a file, so a wrongly accepted program is seen.
///
/// # Panics
/// Panics only if a program starts that must not, or its refusal differs.
/// ´test:integration:windows-host-agent-program-is-refused-before-start´
#[test]
fn windows_host_agent_program_is_refused_before_start() {
    const IMAGE: &str = "host-unsupported: run-host requires an executable image at an absolute path in CODEX_REAL_BIN; ";
    let directory = tempfile::tempdir().expect("fixture");
    let path = |name: &str| directory.path().join(name).into_os_string();
    let started = directory.path().join("started");
    fs::copy(system("cmd.exe"), path("agent.exe")).expect("agent");
    fs::write(path("agent.cmd"), "@echo started>started\r\n").expect("batch agent");
    fs::write(path("text.exe"), "@echo started>started\r\n").expect("text agent");
    fs::create_dir(path("folder.exe")).expect("directory");
    let run = |agent: Option<&OsStr>| {
        run_host(agent, &["/d", "/c", "echo started>started"])
            .current_dir(directory.path())
            .output()
            .expect("runtime")
    };
    for (agent, status, expected, reason) in [
        (
            None,
            2,
            "host-unsupported: run-host requires the agent program in CODEX_REAL_BIN",
            "",
        ),
        (Some(OsString::new()), 1, "CODEX_REAL_BIN is empty", ""),
        (Some("agent.exe".into()), 2, IMAGE, "is not absolute"),
        (
            Some(path("agent.cmd")),
            2,
            IMAGE,
            "needs a command interpreter",
        ),
        (Some(path("absent.exe")), 2, IMAGE, "does not exist"),
        (Some(path("text.exe")), 2, IMAGE, "is no executable image"),
        (Some(path("folder.exe")), 2, IMAGE, "is a directory"),
    ] {
        let message = refusal(&run(agent.as_deref()), status);
        assert!(message.starts_with(expected), "{message}");
        assert!(message.ends_with(reason), "{message}");
        assert!(!started.exists(), "{agent:?} started");
    }
    let accepted = run(Some(&path("agent.exe")));
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
    assert!(started.exists());
}

/// The agent and its child hold the output stream, so its end proves their end.
/// Without the unit it would stay open for two minutes.
///
/// # Panics
/// Panics only if a process of the agent outlives the killed runtime.
/// ´test:integration:windows-runtime-death-ends-the-agent-and-its-descendants´
#[test]
fn windows_runtime_death_ends_the_agent_and_its_descendants() {
    let agent = system("cmd.exe");
    let ping = system("PING.EXE");
    let mut runtime = run_host(
        Some(agent.as_os_str()),
        &[
            "/d",
            "/c",
            ping.to_str().expect("system path"),
            "-n",
            "120",
            "127.0.0.1",
        ],
    )
    .env(NO_LOWERING.0, NO_LOWERING.1)
    .creation_flags(NORMAL_CLASS)
    .spawn()
    .expect("runtime");
    let mut stdout = runtime.stdout.take().expect("output stream");
    let (sender, events) = mpsc::channel();
    thread::spawn(move || {
        let mut first = [0];
        sender
            .send(stdout.read_exact(&mut first))
            .expect("descendant started");
        let mut rest = Vec::new();
        sender
            .send(stdout.read_to_end(&mut rest).map(drop))
            .expect("stream ended");
    });
    let descendant = events.recv_timeout(PATIENCE);
    runtime.kill().expect("runtime death");
    runtime.wait().expect("reap runtime");
    descendant
        .expect("descendant in time")
        .expect("descendant output");
    events
        .recv_timeout(PATIENCE)
        .expect("every holder of the stream ended")
        .expect("end of stream");
}

/// # Panics
/// Panics only if a descendant holds the output open after the agent's own end.
/// ´test:integration:windows-agent-end-ends-its-remaining-descendants´
#[test]
fn windows_agent_end_ends_its_remaining_descendants() {
    let agent = system("cmd.exe");
    let ping = system("PING.EXE");
    let begun = Instant::now();
    let output = run_host(
        Some(agent.as_os_str()),
        &[
            "/d",
            "/c",
            "start",
            "/b",
            ping.to_str().expect("system path"),
            "-n",
            "120",
            "127.0.0.1",
        ],
    )
    .env(NO_LOWERING.0, NO_LOWERING.1)
    .creation_flags(NORMAL_CLASS)
    .output()
    .expect("runtime");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(begun.elapsed() < Duration::from_secs(60));
}

/// Start the runtime in the normal class with a stop event and the named test of this
/// image as its agent. Request the stop once the agent has written the file that
/// `FIXTURE` names, and await a successful end. Without a limit only an early end of
/// the runtime fails the wait. Returns that file and the diagnostics.
fn stop_ready_agent(
    test: &str,
    carried: Option<(&str, &str)>,
    limit: Option<Duration>,
) -> (String, String) {
    let directory = tempfile::tempdir().expect("fixture");
    let ready = directory.path().join("ready");
    let output = directory.path().join("output");
    let diagnostics = directory.path().join("diagnostics");
    let read = |path: &Path| fs::read_to_string(path).expect("written file");
    let mut environment: Vec<_> = std::env::vars_os()
        .filter(|(name, _)| !CLEARED.iter().any(|other| name.eq_ignore_ascii_case(other)))
        .collect();
    environment.push((
        "CODEX_REAL_BIN".into(),
        std::env::current_exe().expect("test executable").into(),
    ));
    environment.push((FIXTURE.into(), ready.clone().into()));
    environment.extend(carried.map(|(name, value)| (name.into(), value.into())));
    let runtime = unit::spawn(StartRecord {
        program: env!("CARGO_BIN_EXE_superloop-runtime").into(),
        arguments: ["run-host", "--", "--exact", test]
            .map(OsString::from)
            .to_vec(),
        environment,
        directory: directory.path().to_owned(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Handle(File::create(&output).expect("output").into()),
        stderr: Stream::Handle(File::create(&diagnostics).expect("diagnostics").into()),
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: true,
        name: None,
    })
    .expect("runtime");
    let begun = Instant::now();
    while !ready.exists() {
        let state = runtime.wait(Some(Duration::from_millis(20))).expect("wait");
        assert!(
            state == Wait::DeadlineReached && limit.is_none_or(|limit| begun.elapsed() < limit),
            "{state:?} after {:?}: {}{}",
            begun.elapsed(),
            read(&output),
            read(&diagnostics)
        );
    }
    assert_eq!(
        runtime.request_stop().expect("stop request"),
        StopRequest::EventSet
    );
    assert_eq!(
        runtime.wait(limit).expect("end"),
        Wait::Exited(0),
        "{}{}",
        read(&output),
        read(&diagnostics)
    );
    (read(&ready), read(&diagnostics))
}

/// The agent's own stop event, which no request has set before the agent is ready.
fn unset_stop_event() -> StopSignal {
    let stop = StopSignal::from_environment()
        .expect("stop event")
        .expect("stop event setting");
    assert!(!stop.wait(Duration::ZERO).expect("unset stop event"));
    stop
}

/// The agent is this test's own image.
///
/// # Panics
/// Panics only if the agent misses the stop request or sees one too early.
/// ´test:integration:windows-stop-request-reaches-the-agent´
#[test]
fn windows_stop_request_reaches_the_agent() {
    if let Some(ready) = std::env::var_os(FIXTURE) {
        let stop = unset_stop_event();
        fs::write(ready, b"ready").expect("ready");
        assert!(stop.wait(PATIENCE).expect("stop event"));
        return;
    }
    stop_ready_agent(
        "windows_stop_request_reaches_the_agent",
        Some(NO_LOWERING),
        Some(PATIENCE),
    );
}

/// Without a carried niceness. The agent is this test's own image and writes the
/// priority it runs at. No time limit applies on either side, because its class gets
/// processor time after all others.
///
/// # Panics
/// Panics only if the agent misses the class or the marker of the host chain, or sees
/// a stop request too early. A lost request leaves the test waiting.
/// ´test:integration:windows-host-chain-and-stop-request-reach-the-agent´
#[test]
fn windows_host_chain_and_stop_request_reach_the_agent() {
    if let Some(ready) = std::env::var_os(FIXTURE) {
        let stop = unset_stop_event();
        let niceness = host_priority::current_niceness().expect("class");
        let marker = host_priority::inherited_marker();
        fs::write(ready, format!("{niceness} {marker:?}")).expect("reached priority");
        while !stop.wait(PATIENCE).expect("stop event") {}
        return;
    }
    let (reached, diagnostics) = stop_ready_agent(
        "windows_host_chain_and_stop_request_reach_the_agent",
        None,
        None,
    );
    assert_eq!(reached, "10 Some(\"1:*:10\")");
    assert_eq!(diagnostics, "");
}

/// No class stands for a niceness above 10. The agent is this test's own image and
/// writes the niceness that stands for its class.
///
/// # Panics
/// Panics only if the agent keeps the normal class or the refused value is not named.
/// ´test:integration:windows-unreachable-niceness-lowers-the-class-and-is-named´
#[test]
fn windows_unreachable_niceness_lowers_the_class_and_is_named() {
    if let Some(reached) = std::env::var_os(FIXTURE) {
        let niceness = host_priority::current_niceness().expect("class");
        fs::write(reached, niceness.to_string()).expect("reached niceness");
        return;
    }
    let directory = tempfile::tempdir().expect("fixture");
    let reached = directory.path().join("reached");
    let agent = std::env::current_exe().expect("test executable");
    let output = run_host(
        Some(agent.as_os_str()),
        &[
            "--exact",
            "windows_unreachable_niceness_lowers_the_class_and_is_named",
        ],
    )
    .env("SUPERLOOP_NICE_TARGET", "15")
    .env(FIXTURE, &reached)
    .creation_flags(NORMAL_CLASS)
    .output()
    .expect("runtime");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "host priority: could not adopt driver niceness 15: host-unsupported: host priority requires niceness 15; continuing\n"
    );
    assert_eq!(fs::read_to_string(reached).expect("reached niceness"), "10");
}

/// The inner half runs with a console of its own, so the outcome does not depend on
/// the caller's terminal.
///
/// # Panics
/// Panics only if the agent starts with a terminal on one of its streams.
/// ´test:integration:windows-terminal-streams-are-refused-before-start´
#[test]
fn windows_terminal_streams_are_refused_before_start() {
    if std::env::var_os(FIXTURE).is_none() {
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "windows_terminal_streams_are_refused_before_start",
            ])
            .env(FIXTURE, "console")
            .creation_flags(NO_WINDOW)
            .stdin(Stdio::null())
            .output()
            .expect("inner test");
        assert!(output.status.success(), "{output:?}");
        return;
    }
    let console = |name: &str| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .expect("console")
    };
    let agent = system("cmd.exe");
    let call = || run_host(Some(agent.as_os_str()), &["/d", "/c", "exit", "7"]);
    let output = call().output().expect("runtime without terminal");
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    let output = call()
        .stdin(console("CONIN$"))
        .output()
        .expect("terminal input");
    assert!(
        refusal(&output, 2)
            .starts_with("host-unsupported: run-host requires redirected standard streams")
    );
    let output = call()
        .stdout(console("CONOUT$"))
        .output()
        .expect("terminal output");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let output = call()
        .stderr(console("CONOUT$"))
        .output()
        .expect("terminal diagnostics");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}
