//! `gateway` and `launch --host` run their configured programs on Windows.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use superloop_cli_common::host_priority;
use superloop_cli_common::platform::unit::{
    self, Limits, Priority, STOP_EVENT_ENV, StartRecord, StopRequest, StopSignal, Stream, Wait,
};
use superloop_test_support::stand_in::{Case, StandIn};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const GATEWAY: &str = "SUPERLOOP_GATEWAY_SERVICE_BIN";
const WORKER: &str = "SUPERLOOP_WORKER_RUN_BIN";
/// Selects the inner half of the test that runs its own image again.
const FIXTURE: &str = "SUPERLOOP_LANE_WINDOWS_DISPATCH_FIXTURE";
const PATIENCE: Duration = Duration::from_secs(30);

/// Settings of the calling environment that would change a run.
const CLEARED: [&str; 5] = [
    GATEWAY,
    WORKER,
    "HOST_NICENESS_CHAIN",
    STOP_EVENT_ENV,
    FIXTURE,
];

/// A call without a terminal whose setting names `program`.
fn lane(setting: &str, program: &OsStr, words: &[&str]) -> Command {
    let mut command = Command::new(LANE);
    for name in CLEARED {
        command.env_remove(name);
    }
    command
        .env(setting, program)
        .args(words)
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

/// # Panics
/// Panics if the program sees another argument or stream, or its status is lost.
/// ´test:integration:windows-dispatch-keeps-arguments-streams-and-status´
#[test]
fn windows_dispatch_keeps_arguments_streams_and_status() {
    let stand_in = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
        .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
    let words = [
        "two words",
        "",
        "a\nb",
        "say \"hello\"",
        r"C:\ending in a separator\",
        r#"slashes \\" before a mark"#,
        "%PATH% & ^ |",
    ];
    for (setting, command, received) in [
        (GATEWAY, &["gateway", "check-request"][..], "check-request"),
        (WORKER, &["launch", "--host"], "launch"),
    ] {
        let directory = tempfile::tempdir().expect("fixture");
        // The stand-in answers only a call whose arguments equal these exactly.
        let program = StandIn {
            record: Some(directory.path().join("calls")),
            cases: vec![Case {
                arguments: std::iter::once(received)
                    .chain(words)
                    .map(str::to_owned)
                    .collect(),
                read_stdin: true,
                stdout: b"helper output\n\xff".to_vec(),
                stderr: b"helper error\n".to_vec(),
                status: 37,
                ..Case::default()
            }],
        }
        .publish(Path::new(&stand_in), directory.path(), "private helper")
        .expect("publish helper");
        let input = directory.path().join("input");
        fs::write(&input, b"letter\n").expect("input");
        // The setting names the same file with and without its extension.
        for program in [program.clone(), program.with_extension("")] {
            let output = lane(setting, program.as_os_str(), &[command, &words].concat())
                .stdin(File::open(&input).expect("input stream"))
                .output()
                .expect("dispatch");
            assert_eq!(output.status.code(), Some(37), "{output:?}");
            assert_eq!(output.stdout, b"helper output\n\xff");
            assert_eq!(output.stderr, b"helper error\n");
        }
        let calls = fs::read_to_string(directory.path().join("calls")).expect("calls");
        assert_eq!(
            calls.matches("\nSTDIN\tletter\\n\nEXIT\t37\n").count(),
            2,
            "{calls}"
        );
    }
}

/// A shortened 256 would read as success.
///
/// # Panics
/// Panics if a status is changed or a wide one is not named.
/// ´test:integration:windows-dispatch-status-is-carried-or-named´
#[test]
fn windows_dispatch_status_is_carried_or_named() {
    for (status, own, line) in [
        ("0", 0, ""),
        ("255", 255, ""),
        ("256", 1, "gateway-service: exit status 256 exceeds 255\n"),
    ] {
        let output = lane(
            GATEWAY,
            system("cmd.exe").as_os_str(),
            &["gateway", "/d", "/c", "exit", status],
        )
        .output()
        .expect("dispatch");
        assert_eq!(output.status.code(), Some(own), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), line);
    }
}

/// The arguments write a file, so a wrongly accepted program is seen.
///
/// # Panics
/// Panics if a program starts that must not, or its refusal differs.
/// ´test:integration:windows-dispatch-refuses-an-unusable-program-before-start´
#[test]
fn windows_dispatch_refuses_an_unusable_program_before_start() {
    let directory = tempfile::tempdir().expect("fixture");
    let path = |name: &str| directory.path().join(name).into_os_string();
    let started = directory.path().join("started");
    fs::copy(system("cmd.exe"), path("helper.exe")).expect("helper");
    fs::write(path("batch.cmd"), "@echo started>started\r\n").expect("batch helper");
    fs::write(path("text.exe"), "@echo started>started\r\n").expect("text helper");
    fs::create_dir(path("folder.exe")).expect("folder helper");
    let run = |setting: &str, program: &OsStr, words: &[&str]| {
        lane(setting, program, words)
            .current_dir(directory.path())
            .output()
            .expect("dispatch")
    };
    for (setting, helper, name, words) in [
        (
            GATEWAY,
            "gateway-service",
            "gateway",
            &["gateway", "/d", "/c", "echo started>started"][..],
        ),
        (
            WORKER,
            "worker-run",
            "launch --host",
            &["launch", "--host", "/d", "/c", "echo started>started"],
        ),
    ] {
        for program in [
            "",
            "helper.exe",
            r".\helper.exe",
            r"\helper.exe",
            "C:helper.exe",
        ] {
            let output = run(setting, OsStr::new(program), words);
            assert_eq!(output.status.code(), Some(2), "{program}: {output:?}");
            assert_eq!(output.stdout, [] as [u8; 0]);
            assert_eq!(
                String::from_utf8_lossy(&output.stderr),
                format!("{setting} must name the configured absolute private {helper} helper\n"),
            );
            assert!(!started.exists(), "{program} started");
        }
        for (program, reason) in [
            ("batch.cmd", "needs a command interpreter"),
            ("text.exe", "is no executable image"),
            ("absent.exe", "does not exist"),
            ("folder.exe", "is a directory"),
        ] {
            let program = path(program);
            let output = run(setting, &program, words);
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert_eq!(output.stdout, [] as [u8; 0]);
            assert_eq!(
                String::from_utf8_lossy(&output.stderr),
                format!(
                    "host-unsupported: {name} requires an executable image at an absolute path in {setting}; {} {reason}\n",
                    program.display()
                ),
            );
            assert!(!started.exists(), "{} started", program.display());
        }
    }
    let accepted = run(
        GATEWAY,
        &path("helper.exe"),
        &["gateway", "/d", "/c", "echo started>started"],
    );
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
    assert!(started.exists());
}

/// The program and its child hold the output stream, so its end proves their end.
/// Without the unit it would stay open for two minutes.
///
/// # Panics
/// Panics if a process of the program outlives the killed caller.
/// ´test:integration:windows-dispatch-death-ends-the-program-and-its-descendants´
#[test]
fn windows_dispatch_death_ends_the_program_and_its_descendants() {
    let ping = system("PING.EXE");
    let mut caller = lane(
        GATEWAY,
        system("cmd.exe").as_os_str(),
        &[
            "gateway",
            "/d",
            "/c",
            ping.to_str().expect("system path"),
            "-n",
            "120",
            "127.0.0.1",
        ],
    )
    .spawn()
    .expect("dispatch");
    let mut stdout = caller.stdout.take().expect("output stream");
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
    caller.kill().expect("caller death");
    caller.wait().expect("reap caller");
    descendant
        .expect("descendant in time")
        .expect("descendant output");
    events
        .recv_timeout(PATIENCE)
        .expect("every holder of the stream ended")
        .expect("end of stream");
}

/// The program is this test's own image. It writes the priority it runs at and ends
/// only on the passed stop request. The test harness reads the words before
/// `--exact` as further test names, which match none.
///
/// # Panics
/// Panics if the program misses the stop request, or its class or marker differs.
/// ´test:integration:windows-dispatch-passes-stop-request-and-priority´
#[test]
fn windows_dispatch_passes_stop_request_and_priority() {
    const NAME: &str = "windows_dispatch_passes_stop_request_and_priority";
    if let Some(ready) = std::env::var_os(FIXTURE) {
        let stop = StopSignal::from_environment()
            .expect("stop event")
            .expect("stop event setting");
        assert!(!stop.wait(Duration::ZERO).expect("unset stop event"));
        let niceness = host_priority::current_niceness().expect("class");
        let marker = host_priority::inherited_marker();
        fs::write(ready, format!("{niceness} {marker:?}")).expect("ready");
        assert!(stop.wait(PATIENCE).expect("stop event"));
        return;
    }
    for (setting, words, priority) in [
        (GATEWAY, &["gateway", "--exact", NAME][..], "0 None"),
        (
            WORKER,
            &["launch", "--host", "alpha", "--exact", NAME],
            "10 Some(\"1:alpha:10\")",
        ),
    ] {
        let directory = tempfile::tempdir().expect("fixture");
        let ready = directory.path().join("ready");
        let report = directory.path().join("report");
        let mut environment: Vec<_> = std::env::vars_os()
            .filter(|(name, _)| !CLEARED.iter().any(|other| name.eq_ignore_ascii_case(other)))
            .collect();
        environment.push((
            setting.into(),
            std::env::current_exe().expect("test executable").into(),
        ));
        environment.push((FIXTURE.into(), ready.clone().into()));
        let caller = unit::spawn(StartRecord {
            program: LANE.into(),
            arguments: words.iter().map(OsString::from).collect(),
            environment,
            directory: directory.path().to_owned(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Handle(File::create(&report).expect("report").into()),
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: true,
            name: None,
        })
        .expect("dispatch");
        let begun = Instant::now();
        while !ready.exists() {
            assert!(
                begun.elapsed() < PATIENCE
                    && caller.wait(Some(Duration::from_millis(20))).expect("wait")
                        == Wait::DeadlineReached,
                "{}",
                fs::read_to_string(&report).expect("report")
            );
        }
        assert_eq!(
            caller.request_stop().expect("stop request"),
            StopRequest::EventSet
        );
        assert_eq!(
            caller.wait(Some(PATIENCE)).expect("end"),
            Wait::Exited(0),
            "{}",
            fs::read_to_string(&report).expect("report")
        );
        assert_eq!(fs::read_to_string(&ready).expect("priority"), priority);
    }
}
