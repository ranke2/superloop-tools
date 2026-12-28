//! Runner starts with real processes.
//!
//! The runner is the command interpreter where only an exit code or an echo is needed, and
//! this test program in [`runner_role`] where processes must live, nest or listen. The gateway
//! appends the checkout and the roster words to the runner's arguments; the test harness takes
//! them for further test names that match nothing, and the last one names the role.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`runner_role`] |  | — |
//! | [`windows_runner_exit_codes_keep_their_verdicts`] |  | — |
//! | [`windows_runner_receives_the_operands_and_the_authored_environment`] |  | — |
//! | [`windows_runner_environment_replaces_names_in_any_case`] |  | — |
//! | [`windows_runner_timeout_ends_descendants_and_keeps_partial_output`] |  | — |
//! | [`windows_runner_stop_request_precedes_the_forced_end`] |  | — |
//! | [`windows_runner_output_held_by_a_descendant_ends_with_the_deadline`] |  | — |
//! | [`windows_runner_descendant_does_not_outlive_a_completed_run`] |  | — |
//! | [`windows_runner_inner_unit_does_not_outlive_a_completed_run`] |  | — |
//! | [`windows_runner_without_a_record_has_ended_on_return`] |  | — |
//! | [`windows_runner_without_an_executable_image_is_refused`] |  | — |
//! | [`windows_runner_ends_with_its_killed_service`] |  | — |
//! | [`windows_runner_record_with_another_stamp_is_discarded_without_an_end`] |  | — |
//! | [`windows_runner_record_of_a_live_or_unknown_process_keeps_the_lane_busy`] |  | — |
//! | [`windows_runner_record_names_the_survivors_of_an_unconfirmed_end`] |  | — |
//! | [`windows_runner_survivor_is_judged_by_its_own_number_and_stamp`] |  | — |
//! | [`windows_approved_proposal_of_a_live_runner_stops_neither_startup_nor_service`] |  | — |
//! | [`windows_runner_records_of_another_shape_are_refused`] |  | — |

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_cli_common::platform::unit::StopSignal;

use super::*;

const LANE: &str = "lane-031";
const PATIENCE: Duration = Duration::from_secs(30);

struct Fixture {
    root: PathBuf,
    gateway: Gateway,
}

impl Fixture {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "lane-gateway-windows-runner-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("fixture root");
        Self::at(root)
    }

    fn at(root: PathBuf) -> Self {
        let gateway = Gateway::new(&root);
        Self { root, gateway }
    }

    fn config(&self, prefix: Vec<String>) -> ServeConfig {
        ServeConfig::for_gateway(&self.gateway).with_runner_prefix(prefix)
    }

    fn record(&self) -> PathBuf {
        self.root.join("runner-groups").join(LANE).join("2.json")
    }

    fn write_record(&self, record: &serde_json::Value) {
        let path = self.record();
        fs::create_dir_all(path.parent().expect("parent")).expect("record directory");
        fs::write(path, record.to_string()).expect("record");
    }

    fn clean(self) {
        fs::remove_dir_all(self.root).expect("fixture cleanup");
    }
}

fn command(wall_budget_seconds: u64, words: &[&str]) -> CommandSpec {
    CommandSpec {
        argv: words.iter().map(|word| (*word).to_owned()).collect(),
        wall_budget_seconds,
    }
}

fn registration(lane: &str) -> Registration {
    let test = ["cargo", "test", "--package", "lane-gateway"];
    let commands: BTreeMap<_, _> = [
        "fmt-check",
        "fmt-diff",
        "clippy",
        "test",
        "corpus-names",
        "clippy-fix-diff",
    ]
    .map(|name| (name.to_owned(), command(60, &test)))
    .into();
    Registration {
        schema: 1,
        lane: lane.to_owned(),
        worktree: std::env::temp_dir().join("unused"),
        packages: vec!["lane-gateway".to_owned()],
        base_commit: "0".repeat(40),
        mirror_remote: "node:/srv/lane 031.git".to_owned(),
        mirror_checkout: "/srv/lane".into(),
        commands,
        budgets: crate::BudgetPolicy::default(),
        proposal_timeout_seconds: 1,
    }
}

fn run(config: &ServeConfig, wall_budget_seconds: u64, word: &str) -> RunnerOutcome {
    execute_runner(
        &registration(LANE),
        &command(wall_budget_seconds, &[word]),
        "commit",
        Path::new("/srv/lane/target"),
        config,
        2,
    )
}

/// A runner prefix that lets the command interpreter run `line`.
fn interpreter(line: &str) -> Vec<String> {
    let program = process::system_directory()
        .expect("system folder")
        .join("cmd.exe");
    let mut prefix = vec![
        program.to_str().expect("text").to_owned(),
        "/d".to_owned(),
        "/c".to_owned(),
    ];
    prefix.extend(line.split(' ').map(str::to_owned));
    prefix
}

fn role_arguments() -> Vec<String> {
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    [
        &format!("{module}::runner_role"),
        "--exact",
        "--ignored",
        "--nocapture",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// A runner prefix that starts this test program in the role of the roster word.
fn role_prefix() -> Vec<String> {
    let program = std::env::current_exe().expect("test program");
    let mut prefix = vec![program.to_str().expect("text").to_owned()];
    prefix.extend(role_arguments());
    prefix
}

/// Start this test program in a role, with the caller's output streams.
fn start_role(words: &[&str]) -> std::process::Child {
    Command::new(std::env::current_exe().expect("test program"))
        .args(role_arguments())
        .args(words)
        .stdin(Stdio::null())
        .spawn()
        .expect("role starts")
}

/// The number and the stamp that a role reported for its own child.
fn reported_child(outcome: &RunnerOutcome) -> (u32, u64) {
    outcome
        .stdout
        .split_once("[child=")
        .and_then(|(_, rest)| rest.split_once(']'))
        .and_then(|(child, _)| child.split_once(':'))
        .and_then(|(number, stamp)| Some((number.parse().ok()?, stamp.parse().ok()?)))
        .unwrap_or_else(|| panic!("no child in {:?} {:?}", outcome.stdout, outcome.stderr))
}

/// Whether the process has ended at this moment. The look is not repeated, because the run
/// promises the end for its return.
fn has_ended((process_id, stamp): (u32, u64)) -> bool {
    match process_identity(process_id) {
        ProcessState::Dead => true,
        ProcessState::Live(found) => found.as_raw() != stamp,
        ProcessState::Unknown(_) => false,
    }
}

fn stamp_of(process_id: u32) -> u64 {
    match process_identity(process_id) {
        ProcessState::Live(stamp) => stamp.as_raw(),
        state => panic!("process {process_id}: {state:?}"),
    }
}

fn own_stamp() -> u64 {
    stamp_of(std::process::id())
}

fn windows_record(pid: u32, stamp: u64) -> serde_json::Value {
    serde_json::json!({"schema": 1, "platform": "windows", "pid": pid, "stamp": stamp})
}

/// Child side of the tests in this module.
///
/// ´test:unit:runner-role´
#[test]
#[ignore = "the other tests of this module start it as their child process"]
fn runner_role() {
    let words: Vec<_> = std::env::args().collect();
    let report = |line: &str| {
        // The harness can leave an unfinished line before the report.
        writeln!(io::stdout(), "\n[{line}]").expect("report");
    };
    match words.last().map(String::as_str) {
        Some("sleep") => thread::sleep(PATIENCE * 4),
        Some("tree") => {
            let mut child = start_role(&["sleep"]);
            report(&format!("child={}:{}", child.id(), stamp_of(child.id())));
            child.wait().expect("child end");
        }
        Some("leave") => {
            let child = start_role(&["sleep"]);
            report(&format!("child={}:{}", child.id(), stamp_of(child.id())));
            // It stays behind and holds the output.
            drop(child);
        }
        Some("nested") => {
            let mut arguments: Vec<OsString> =
                role_arguments().into_iter().map(Into::into).collect();
            arguments.push("sleep".into());
            let inner = unit::spawn(StartRecord {
                program: std::env::current_exe().expect("test program"),
                arguments,
                environment: runner_environment(std::env::vars_os(), Vec::new()),
                directory: std::env::temp_dir(),
                inherited: Vec::new(),
                stdin: Stream::Null,
                stdout: Stream::Null,
                stderr: Stream::Null,
                priority: process::priority().expect("priority"),
                limits: Limits::default(),
                stop_event: false,
                name: None,
            })
            .expect("inner unit");
            report(&format!(
                "child={}:{}",
                inner.process_id(),
                inner.stamp().as_raw()
            ));
            // The outer unit looks at its processes meanwhile.
            thread::sleep(Duration::from_millis(500));
            // The host closes the unit with this process and awaits none of its processes.
            std::mem::forget(inner);
        }
        Some("stop") => {
            let signal = StopSignal::from_environment()
                .expect("event")
                .expect("variable");
            report("ready");
            assert!(signal.wait(PATIENCE * 2).expect("wait"));
            report("stopped");
        }
        Some("service") => {
            let fixture = Fixture::at(words[words.len() - 2].clone().into());
            run(&fixture.config(role_prefix()), 300, "sleep");
        }
        _ => {}
    }
}

/// Only the transport's reserved code changes the verdict. Both streams arrive, and a
/// finished run leaves no record.
///
/// ´test:unit:windows-runner-exit-codes-keep-their-verdicts´
#[test]
fn windows_runner_exit_codes_keep_their_verdicts() {
    let fixture = Fixture::new();
    for (code, state) in [
        (0, RunnerState::Completed),
        (7, RunnerState::Completed),
        (124, RunnerState::Completed),
        (255, RunnerState::ConnectionLost),
    ] {
        let line = format!("echo out&echo err 1>&2&exit {code}&rem");
        let outcome = run(&fixture.config(interpreter(&line)), 60, "lint");
        assert_eq!(outcome.state, state, "{code}: {}", outcome.stderr);
        assert_eq!(outcome.exit_code, code);
        assert_eq!(outcome.stdout.trim(), "out");
        assert_eq!(outcome.stderr.trim(), "err");
        assert!(!fixture.record().exists());
    }
    fixture.clean();
}

/// ´test:unit:windows-runner-receives-the-operands-and-the-authored-environment´
#[test]
fn windows_runner_receives_the_operands_and_the_authored_environment() {
    let fixture = Fixture::new();
    let outcome = run(&fixture.config(interpreter("set&echo")), 60, "lint");
    assert_eq!(outcome.state, RunnerState::Completed, "{}", outcome.stderr);
    let lines: Vec<_> = outcome.stdout.lines().map(str::trim_end).collect();
    for expected in [
        "LANE_GATEWAY_WALL_BUDGET_SECONDS=60",
        "LANE_GATEWAY_MIRROR_COMMIT=commit",
        "LANE_GATEWAY_MIRROR_REMOTE=node:/srv/lane 031.git",
        "CARGO_TARGET_DIR=/srv/lane/target",
        "/srv/lane lint",
    ] {
        assert!(lines.contains(&expected), "{expected} in {lines:?}");
    }
    fixture.clean();
}

/// ´test:unit:windows-runner-environment-replaces-names-in-any-case´
#[test]
fn windows_runner_environment_replaces_names_in_any_case() {
    let entry = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
    let environment = runner_environment(
        [
            entry("Cargo_Target_Dir", "shared"),
            entry("superloop_stop_event", "4"),
            entry("Path", "kept"),
        ]
        .into_iter(),
        vec![(CARGO_TARGET_DIR_ENVIRONMENT, "/srv/lane/target".into())],
    );
    assert_eq!(
        environment,
        [
            entry("Path", "kept"),
            entry("CARGO_TARGET_DIR", "/srv/lane/target"),
        ]
    );
}

/// While the runner lives, its record names it. The end of the budget reaches a descendant,
/// and the output written before it stays.
///
/// ´test:unit:windows-runner-timeout-ends-descendants-and-keeps-partial-output´
#[test]
fn windows_runner_timeout_ends_descendants_and_keeps_partial_output() {
    let fixture = Fixture::new();
    let config = fixture
        .config(role_prefix())
        .with_runner_termination_grace(Duration::from_millis(200));
    let (outcome, record) = thread::scope(|scope| {
        let runner = scope.spawn(|| run(&config, 10, "tree"));
        while !fixture.record().exists() && !runner.is_finished() {
            thread::sleep(Duration::from_millis(5));
        }
        let record = fs::read_to_string(fixture.record()).map(|source| {
            let record: RunnerRecord = serde_json::from_str(&source).expect("record");
            (process_identity(record.pid), record.stamp)
        });
        (runner.join().expect("runner"), record)
    });
    let (state, stamp) = record.expect("record beside the running runner");
    assert_eq!(state, ProcessState::Live(ProcessStamp::from_raw(stamp)));
    assert_eq!(outcome.state, RunnerState::OverBudget, "{}", outcome.stderr);
    assert_eq!(outcome.exit_code, 1);
    assert!(has_ended(reported_child(&outcome)), "descendant survived");
    assert!(!fixture.record().exists());
    fixture.clean();
}

/// A runner that listens for the stop event ends inside the grace with its last words.
///
/// ´test:unit:windows-runner-stop-request-precedes-the-forced-end´
#[test]
fn windows_runner_stop_request_precedes_the_forced_end() {
    let fixture = Fixture::new();
    let config = fixture
        .config(role_prefix())
        .with_runner_termination_grace(PATIENCE);
    let outcome = run(&config, 10, "stop");
    assert_eq!(outcome.state, RunnerState::OverBudget, "{}", outcome.stderr);
    assert_eq!(outcome.exit_code, 0, "{}", outcome.stderr);
    assert!(outcome.stdout.contains("[stopped]"), "{}", outcome.stdout);
    fixture.clean();
}

/// The runner exits at once and its child keeps the output open for minutes. With and without
/// an approval deadline the run ends as over budget, and the child ends with it.
///
/// ´test:unit:windows-runner-output-held-by-a-descendant-ends-with-the-deadline´
#[test]
fn windows_runner_output_held_by_a_descendant_ends_with_the_deadline() {
    let fixture = Fixture::new();
    let config = fixture
        .config(role_prefix())
        .with_approve_deadline_margin_seconds(1)
        .with_runner_termination_grace(Duration::from_millis(200));
    for approved in [false, true] {
        let started = Instant::now();
        let config = if approved {
            config.for_approve(started, 10)
        } else {
            config.clone()
        };
        let outcome = run(&config, 10, "leave");
        assert_eq!(outcome.state, RunnerState::OverBudget, "{}", outcome.stderr);
        assert_eq!(outcome.exit_code, 0);
        assert!(started.elapsed() < PATIENCE);
        assert!(has_ended(reported_child(&outcome)), "descendant survived");
        assert!(!fixture.record().exists());
    }
    fixture.clean();
}

/// The child has a console of its own and none of the runner's streams, so the output ends with
/// the runner. The run is complete, and the child, which would live for minutes, is ended.
///
/// ´test:unit:windows-runner-descendant-does-not-outlive-a-completed-run´
#[test]
fn windows_runner_descendant_does_not_outlive_a_completed_run() {
    let fixture = Fixture::new();
    let system = process::system_directory().expect("system folder");
    // A child of the standard library's Command would inherit the runner's output in spite of
    // its own streams. Start-Process without redirection passes no handle on. The appended
    // operands become a comment.
    let script = format!(
        "$c = Start-Process -PassThru -WindowStyle Hidden -FilePath '{}' \
         -ArgumentList '-n 120 127.0.0.1'; \
         '[child=' + $c.Id + ':' + $c.StartTime.ToFileTimeUtc() + ']' #",
        system.join("PING.EXE").display()
    );
    let program = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
    let prefix = [
        program.to_str().expect("text"),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &script,
    ]
    .map(str::to_owned)
    .to_vec();
    let outcome = run(&fixture.config(prefix), 60, "lint");
    assert_eq!(outcome.state, RunnerState::Completed, "{}", outcome.stderr);
    assert_eq!(outcome.exit_code, 0, "{}", outcome.stderr);
    assert!(has_ended(reported_child(&outcome)), "descendant survived");
    assert!(!fixture.record().exists());
    fixture.clean();
}

/// The runner ends a unit of its own without waiting, and the host takes the processes of that
/// unit out of its list before they are gone. The run returns only after their end.
///
/// ´test:unit:windows-runner-inner-unit-does-not-outlive-a-completed-run´
#[test]
fn windows_runner_inner_unit_does_not_outlive_a_completed_run() {
    let fixture = Fixture::new();
    let config = fixture.config(role_prefix());
    for round in 0..5 {
        let outcome = run(&config, 60, "nested");
        let child = reported_child(&outcome);
        assert!(has_ended(child), "round {round}: descendant survived");
        assert_eq!(outcome.state, RunnerState::Completed, "{}", outcome.stderr);
        assert!(!fixture.record().exists());
    }
    fixture.clean();
}

/// The folder of the records is a link, so the start cannot be recorded. The run fails, and the
/// runner, which would live for minutes, has ended with it.
///
/// ´test:unit:windows-runner-without-a-record-has-ended-on-return´
#[test]
fn windows_runner_without_a_record_has_ended_on_return() {
    let fixture = Fixture::new();
    let outside = fixture.root.join("outside");
    fs::create_dir(&outside).expect("outside folder");
    let records = fixture.root.join("runner-groups");
    fs::create_dir(&records).expect("record folder");
    crate::windows::junction(&records.join(LANE), &outside);
    // The copy cannot be deleted while a process runs it.
    let program = fixture.root.join("runner.exe");
    fs::copy(std::env::current_exe().expect("test program"), &program).expect("program copy");
    let mut prefix = role_prefix();
    program.to_str().expect("text").clone_into(&mut prefix[0]);
    let outcome = run(&fixture.config(prefix), 60, "sleep");
    fs::remove_file(&program).expect("nothing runs the copy");
    assert_eq!(outcome.state, RunnerState::Failed);
    assert!(
        outcome.stderr.contains("gateway state requires"),
        "{}",
        outcome.stderr
    );
    assert_eq!(fs::read_dir(&outside).expect("listing").count(), 0);
    fixture.clean();
}

/// A batch file, a text file under an image name, a relative path and an absent file start
/// nothing and record nothing.
///
/// ´test:unit:windows-runner-without-an-executable-image-is-refused´
#[test]
fn windows_runner_without_an_executable_image_is_refused() {
    let fixture = Fixture::new();
    let marker = fixture.root.join("ran");
    for (name, exists) in [
        ("runner.cmd", true),
        ("runner.exe", true),
        ("absent.exe", false),
    ] {
        let path = fixture.root.join(name);
        if exists {
            let script = format!("@echo ran>\"{}\"\r\n", marker.display());
            fs::write(&path, script).expect("script");
        }
        for program in [path.to_str().expect("text"), name] {
            let outcome = run(&fixture.config(vec![program.to_owned()]), 60, "lint");
            assert_eq!(outcome.state, RunnerState::Failed, "{program}");
            assert!(
                outcome.stderr.starts_with("program rejected: "),
                "{}",
                outcome.stderr
            );
        }
    }
    assert!(!marker.exists());
    assert!(!fixture.record().exists());
    fixture.clean();
}

/// A service that is killed beside its running runner leaves the record and no runner.
///
/// ´test:unit:windows-runner-ends-with-its-killed-service´
#[test]
fn windows_runner_ends_with_its_killed_service() {
    let fixture = Fixture::new();
    let root = fixture.root.to_str().expect("text");
    let mut service = start_role(&[root, "service"]);
    let started = Instant::now();
    while !fixture.record().exists() && started.elapsed() < PATIENCE {
        thread::sleep(Duration::from_millis(5));
    }
    let observed = fs::read_to_string(fixture.record());
    service.kill().expect("service is killed");
    service.wait().expect("service end");
    let record: RunnerRecord =
        serde_json::from_str(&observed.expect("record")).expect("record shape");
    assert!(fixture.record().exists(), "the record outlives the service");
    fixture
        .gateway
        .reconcile_runner_groups()
        .expect("ended runner is settled");
    assert_ne!(
        process_identity(record.pid),
        ProcessState::Live(ProcessStamp::from_raw(record.stamp))
    );
    assert!(!fixture.record().exists());
    fixture.clean();
}

/// The record names this test process under another stamp. Ending by number alone would end
/// the test.
///
/// ´test:unit:windows-runner-record-with-another-stamp-is-discarded-without-an-end´
#[test]
fn windows_runner_record_with_another_stamp_is_discarded_without_an_end() {
    let fixture = Fixture::new();
    fixture.write_record(&windows_record(std::process::id(), own_stamp() + 1));
    fixture
        .gateway
        .reap_runner_group(LANE, 2)
        .expect("reused number is settled");
    assert!(!fixture.record().exists());
    fixture.clean();
}

/// Startup keeps the record of a live or unobservable process and goes on; the lane starts no
/// second runner. The process, here the test itself, is not ended.
///
/// ´test:unit:windows-runner-record-of-a-live-or-unknown-process-keeps-the-lane-busy´
#[test]
fn windows_runner_record_of_a_live_or_unknown_process_keeps_the_lane_busy() {
    let fixture = Fixture::new();
    let own = std::process::id();
    fixture.write_record(&windows_record(own, own_stamp()));
    let path = fixture.record();
    let unknown = |_: u32| ProcessState::Unknown("access denied".to_owned());

    assert!(matches!(
        settle_record(&path, Duration::ZERO, &process_identity),
        Err(GatewayError::LaneBusy { pid: Some(pid), path: named }) if pid == own && named == path
    ));
    assert!(matches!(
        settle_record(&path, Duration::ZERO, &unknown),
        Err(GatewayError::ProcessUnknown { pid, cause, .. })
            if pid == own && cause == "access denied"
    ));
    for reconciled in [
        fixture
            .gateway
            .reconcile_runner_groups_with(Duration::ZERO, &process_identity),
        fixture
            .gateway
            .reconcile_runner_groups_with(Duration::ZERO, &unknown),
    ] {
        reconciled.expect("one busy lane does not stop the service");
        assert!(path.exists());
    }

    let config = fixture.config(interpreter("echo started&rem"));
    let refused = run(&config, 60, "lint");
    assert_eq!(refused.state, RunnerState::Failed);
    assert_eq!(refused.stdout, "");
    assert!(refused.stderr.contains(&format!("held by pid {own}")));

    fixture
        .gateway
        .reconcile_runner_groups_with(Duration::ZERO, &|_: u32| ProcessState::Dead)
        .expect("ended runner is settled");
    assert!(!path.exists());
    let admitted = run(&config, 60, "lint");
    assert_eq!(admitted.stdout.trim(), "started");
    fixture.clean();
}

/// The runner has ended and its child lives, as after an end that stayed unconfirmed. The record
/// written for that case keeps the lane busy until the child is gone.
///
/// ´test:unit:windows-runner-record-names-the-survivors-of-an-unconfirmed-end´
#[test]
fn windows_runner_record_names_the_survivors_of_an_unconfirmed_end() {
    let fixture = Fixture::new();
    let record = start_record(
        &registration(LANE),
        &command(60, &["leave"]),
        "commit",
        Path::new("/srv/lane/target"),
        &fixture.config(role_prefix()),
    )
    .expect("start record");
    let unit = unit::spawn(record).expect("runner");
    assert!(matches!(unit.wait(Some(PATIENCE)), Ok(Wait::Exited(0))));
    assert_eq!(process_identity(unit.process_id()), ProcessState::Dead);
    record_survivors(&unit, &fixture.record()).expect("record");

    let config = fixture.config(interpreter("echo started&rem"));
    let refused = run(&config, 60, "lint");
    assert_eq!(refused.state, RunnerState::Failed);
    assert_eq!(refused.stdout, "");
    assert!(refused.stderr.contains("held by pid"), "{}", refused.stderr);
    assert!(fixture.record().exists());

    assert!(unit.end(1, PATIENCE).expect("end"));
    settle_record(&fixture.record(), Duration::ZERO, &process_identity).expect("nothing survives");
    let admitted = run(&config, 60, "lint");
    assert_eq!(admitted.stdout.trim(), "started");
    fixture.clean();
}

/// The first process is gone in every case, and the test itself has the survivor's number.
///
/// ´test:unit:windows-runner-survivor-is-judged-by-its-own-number-and-stamp´
#[test]
fn windows_runner_survivor_is_judged_by_its_own_number_and_stamp() {
    let fixture = Fixture::new();
    let own = std::process::id();
    for (stamp, busy) in [
        (Some(own_stamp()), true),
        (None, true),
        (Some(own_stamp() + 1), false),
    ] {
        let mut record = windows_record(own, own_stamp() + 1);
        record["survivors"] = serde_json::json!([{"pid": own, "stamp": stamp}]);
        fixture.write_record(&record);
        let settled = settle_record(&fixture.record(), Duration::ZERO, &process_identity);
        if busy {
            assert!(
                matches!(settled, Err(GatewayError::LaneBusy { pid: Some(pid), .. }) if pid == own),
                "{stamp:?}"
            );
        } else {
            settled.expect("reused number is settled");
        }
        assert_eq!(fixture.record().exists(), busy);
    }
    fixture.clean();
}

/// Two lanes have an approved proposal without a result and a runner that lives, here the test
/// itself. Startup passes both, and a service pass leaves the claimed requests open.
///
/// The request helper is a batch file that answers each phase from the file of that name.
///
/// ´test:unit:windows-approved-proposal-of-a-live-runner-stops-neither-startup-nor-service´
#[test]
fn windows_approved_proposal_of_a_live_runner_stops_neither_startup_nor_service() {
    let fixture = Fixture::new();
    let root = &fixture.root;
    let put = |path: PathBuf, content: &str| {
        fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        fs::write(path, content).expect("fixture file");
    };
    let lanes = [LANE, "lane-032"];
    // The host names the state directory, not the spelling of the temporary folder.
    let named = fixture.gateway.identity_path().expect("held state");
    let gateway_id = request_core::request_id(named.as_os_str().as_encoded_bytes());
    let mut rows = Vec::new();
    for lane in lanes {
        let registration = registration(lane);
        put(
            root.join("registrations").join(format!("{lane}.toml")),
            &toml::to_string_pretty(&registration).expect("registration"),
        );
        let record = windows_record(std::process::id(), own_stamp());
        let verdict = serde_json::json!({
            "schema": 1, "actor": "orchestrator", "resolved_unix_ms": 1,
            "verdict": {"seq": 2, "decision": "approved", "wall_millis": 0}
        });
        for (folder, value) in [("runner-groups", record), ("proposal-verdicts", verdict)] {
            put(
                root.join(folder).join(lane).join("2.json"),
                &value.to_string(),
            );
        }
        let argv = vec!["cargo".to_owned(), "metadata".to_owned()];
        let proposal = crate::ParkedProposal::new(lane, 2, argv, "fixture".to_owned(), 1, 1);
        let request = request_core::Request::filed(
            fixture.gateway.common_proposal_id(lane, 2).expect("id"),
            "gateway-proposal".to_owned(),
            serde_json::json!({
                "schema": 1,
                "loop_name": "fixture",
                "gateway_id": gateway_id,
                "registration_digest": "0".repeat(64),
                "proposal": proposal,
            }),
            lane.to_owned(),
            "2".to_owned(),
            1,
        );
        let mut row = serde_json::to_value(request).expect("request");
        row["state"] = "service-pending".into();
        row["decision"] =
            serde_json::json!({"answer": {"outcome": "approve"}, "reason": "fixture"});
        rows.push(row);
    }
    let helper = root.join("helper");
    let claimed = serde_json::json!({"rows": [{"record": rows[0]}]});
    let rows = serde_json::json!({ "rows": rows });
    for (phase, reply) in [
        ("--owner-gateway-rows", &rows),
        ("--owner-gateway-pending", &rows),
        ("--owner-scoped-preview", &serde_json::json!({})),
        ("--owner-scoped-commit", &claimed),
    ] {
        put(helper.join(format!("{phase}.json")), &reply.to_string());
    }
    let program = helper.join("requests.cmd");
    put(
        program.clone(),
        "@\"%SystemRoot%\\System32\\find.exe\" /c \"x\" >nul\r\n\
         @type \"%~dp0%~1.json\"\r\n@exit /b 0\r\n",
    );
    let channel = crate::RequestChannel::new(program, helper.join("registry"), "fixture".into());
    let gateway = Gateway::new(root).with_request_channel(channel.expect("channel"));

    let unsettled = gateway.reconcile_proposals(1024).expect("every lane");
    let named: Vec<_> = unsettled
        .iter()
        .map(|(proposal, error)| {
            assert!(matches!(error, GatewayError::LaneBusy { .. }), "{error}");
            proposal.lane.as_str()
        })
        .collect();
    assert_eq!(named, lanes);
    gateway
        .reconcile_open_proposals(1024)
        .expect("startup goes on");
    gateway
        .service_common_proposals(&ServeConfig::for_gateway(&gateway))
        .expect("the service goes on");
    for lane in lanes {
        let audit = gateway.audit_records(lane).expect("audit");
        assert_eq!(audit, [] as [crate::AuditRecord; 0]);
        assert!(
            root.join("runner-groups")
                .join(lane)
                .join("2.json")
                .exists()
        );
    }
    fixture.clean();
}

/// A Unix record and every other shape stay in place and stop the recovery by name.
///
/// ´test:unit:windows-runner-records-of-another-shape-are-refused´
#[test]
fn windows_runner_records_of_another_shape_are_refused() {
    let fixture = Fixture::new();
    let mut other_platform = windows_record(1, 1);
    other_platform["platform"] = "linux".into();
    let mut other_schema = windows_record(1, 1);
    other_schema["schema"] = 2.into();
    let mut extended = windows_record(1, 1);
    extended["group"] = 1.into();
    for record in [
        serde_json::json!({"group": 1, "start_ticks": 1, "boot_id": "boot"}),
        other_platform,
        other_schema,
        extended,
    ] {
        fixture.write_record(&record);
        for refused in [
            fixture.gateway.reap_runner_group(LANE, 2),
            fixture.gateway.reconcile_runner_groups(),
        ] {
            assert!(
                matches!(refused, Err(GatewayError::CorruptState("runner_group"))),
                "{record}"
            );
        }
        assert!(fixture.record().exists());
    }
    fixture.clean();
}
