//! Records, recorded states and restart rules, without a running service. The built
//! command with real services is tested in `tests/windows_supervise.rs`.

use std::fs;
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use superloop_cli_common::platform::access::{
    AccessPolicy, create_dir_with, create_new_with, verify_exact,
};
use superloop_cli_common::platform::channel::listen;
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{IdentityError, Principal, Role, Strength};
use superloop_cli_common::platform::process::{ProcessStamp, ProcessState, process_identity};
use superloop_cli_common::platform::unit::{
    Limits, Priority, StartRecord, StopSignal, Stream, Unit, spawn,
};

use super::windows::{
    Next, STOP_GRACE, Slot, State, after_end, check_record, identity_refusal, judge, read_record,
    start_service, stop_request,
};
use super::{
    Condition, Process, Service, ServicePhase, Services, record_path, run, start, status, stop,
    take_lock,
};
use crate::error::LaneError;

type Change = fn(&mut Services);

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SUPERVISOR: u32 = 101;
const PROXY: u32 = 202;
const STAMP: u64 = 7;
const DESCENDANTS: usize = 4;
const IDLE: [&str; 3] = [
    "supervise::windows_tests::idle_service",
    "--exact",
    "--ignored",
];
const IDLE_TREE: [&str; 3] = [
    "supervise::windows_tests::idle_service_tree",
    "--exact",
    "--ignored",
];

/// The line of [`obedient_service`] after the forced end of its units.
const UNITS_ENDED: &str = "units ended";
const OBEDIENT: [&str; 3] = [
    "supervise::windows_tests::obedient_service",
    "--exact",
    "--ignored",
];

fn record() -> Services {
    let service = |name: &str| Service {
        name: name.to_owned(),
        program: PathBuf::from(r"C:\fixture\service.exe"),
        arguments: vec!["alpha".to_owned()],
        sha256: DIGEST.to_owned(),
        channel: format!("superloop-lane-fixture-{name}"),
        restart_pause_seconds: 2,
    };
    Services {
        schema: 1,
        loop_name: "alpha".to_owned(),
        services: vec![service("proxy"), service("door")],
    }
}

fn state(condition: &str) -> State {
    serde_json::from_value(json!({
        "schema": 1,
        "loop": "alpha",
        "state": condition,
        "detail": "recorded",
        "supervisor": {"id": SUPERVISOR, "stamp": STAMP},
        "control": "superloop-lane-supervise-alpha-fixture",
        "record_sha256": DIGEST,
        "services": [
            {
                "name": "proxy",
                "program": r"C:\fixture\service.exe",
                "sha256": DIGEST,
                "state": "ready",
                "process": {"id": PROXY, "stamp": STAMP},
                "left": null,
            },
            {
                "name": "door",
                "program": r"C:\fixture\service.exe",
                "sha256": DIGEST,
                "state": "waiting",
                "process": null,
                "left": null,
            },
        ],
    }))
    .expect("strict state")
}

fn write_state(home: &Path, state: &State) {
    // The lock creates the state folder with its rule.
    drop(take_lock(home, "alpha").expect("free lock"));
    fs::write(
        home.join(r".local\state\superloop\lane\alpha\supervise.json"),
        serde_json::to_vec(state).expect("state text"),
    )
    .expect("state file");
}

/// Exit code of a service that failed without refusing, such as a panicking one.
const FAILED: Option<u32> = Some(101);

/// Without the hold the open writer would not matter, and the digest would refuse first.
///
/// ´test:unit:windows-supervise-starts-no-program-that-somebody-writes´
#[test]
fn windows_supervise_starts_no_program_that_somebody_writes() {
    let fixture = tempfile::tempdir().expect("fixture");
    let mut service = record().services.remove(0);
    service.program = fixture.path().join("service.exe");
    fs::write(&service.program, b"content").expect("program");
    let start = || start_service(fixture.path(), &service).expect_err("refused program");
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(&service.program)
        .expect("writer");
    let error = start();
    assert_eq!((error.status, error.kind), (1, "supervise-program"));
    drop(writer);
    let error = start();
    assert_eq!((error.status, error.kind), (2, "supervise-program"));
    assert!(error.detail.contains("sha256 is "), "{error}");
}

/// Five failures in a row give a service up, and steady readiness starts a new count.
///
/// ´test:unit:windows-supervise-limits-quick-failures´
#[test]
fn windows_supervise_limits_quick_failures() {
    let mut failures = 0;
    for expected in 1..5 {
        assert_eq!(after_end(FAILED, false, failures), Next::Restart(expected));
        failures = expected;
    }
    assert!(matches!(
        after_end(FAILED, false, failures),
        Next::GiveUp(_)
    ));
    assert!(matches!(after_end(None, false, failures), Next::GiveUp(_)));
    assert_eq!(after_end(FAILED, true, failures), Next::Restart(1));
}

/// Neither a refusal nor an end without a failure is repeated, even at the first time.
///
/// ´test:unit:windows-supervise-never-restarts-a-refusal´
#[test]
fn windows_supervise_never_restarts_a_refusal() {
    for code in [0, 2] {
        for steady in [false, true] {
            assert!(matches!(after_end(Some(code), steady, 0), Next::GiveUp(_)));
        }
    }
    assert_eq!(after_end(Some(1), false, 0), Next::Restart(1));
}

/// ´test:unit:windows-supervise-record-faults-are-refused´
#[test]
fn windows_supervise_record_faults_are_refused() {
    check_record(&record(), "alpha").expect("complete record");
    let faults: [(&str, Change); 10] = [
        ("schema", |record| record.schema = 2),
        ("belongs to loop", |record| record.loop_name = "beta".into()),
        ("services", |record| record.services.clear()),
        ("services", |record| {
            let service = record.services[0].clone();
            record.services = vec![service; 5];
        }),
        ("lower-case letters", |record| {
            record.services[0].name = "Proxy".into();
        }),
        ("twice", |record| record.services[1].name = "proxy".into()),
        ("not absolute", |record| {
            record.services[1].program = "service.exe".into();
        }),
        ("digest", |record| {
            record.services[1].sha256 = DIGEST.to_uppercase();
        }),
        ("not representable", |record| {
            record.services[1].channel = r"other\name".into();
        }),
        ("restart_pause_seconds", |record| {
            record.services[1].restart_pause_seconds = 0;
        }),
    ];
    for (expected, change) in faults {
        let mut changed = record();
        change(&mut changed);
        let error = check_record(&changed, "alpha").expect_err(expected);
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

/// The record decides which program runs, so another principal that may add files to
/// its folder closes the command, and nothing is created.
///
/// ´test:unit:windows-supervise-refuses-a-record-that-others-can-replace´
#[test]
fn windows_supervise_refuses_a_record_that_others_can_replace() {
    let home = tempfile::tempdir().expect("home");
    let folder = home.path().join(r".config\loops");
    fs::create_dir_all(&folder).expect("configuration");
    let owner = Principal::current().expect("own identity");
    // A container identity that the test derives and never creates.
    let stranger = Principal::for_role("fixture", Role::Run("one")).expect("derived identity");
    let parent = Dir::open_root(&folder).expect("held configuration");
    for (loop_name, policy, admitted) in [
        (
            "alpha",
            AccessPolicy::owner_and_readers(owner.clone(), stranger.clone()),
            true,
        ),
        (
            "beta",
            AccessPolicy::drop_box(owner.clone(), stranger),
            false,
        ),
    ] {
        let held = create_dir_with(&parent, loop_name.as_ref(), &policy).expect("loop folder");
        drop(
            create_new_with(
                &held,
                "lane-services.json".as_ref(),
                &AccessPolicy::owner_only(owner.clone()),
            )
            .expect("private record"),
        );
        let mut written = record();
        written.loop_name = loop_name.to_owned();
        fs::write(
            record_path(home.path(), loop_name),
            serde_json::to_vec(&written).expect("record text"),
        )
        .expect("record");
        let read = read_record(home.path(), loop_name);
        if admitted {
            assert_eq!(read.expect("private record").0, written);
        } else {
            let error = read.expect_err("a foreign depositor");
            assert_eq!((error.status, error.kind), (2, "supervise-record"));
            assert!(error.detail.contains("untrusted-replacer"), "{error}");
            let error = start(home.path(), loop_name).expect_err("no start");
            assert_eq!(error.kind, "supervise-record");
        }
    }
    assert!(!home.path().join(".local").exists());
}

/// A private folder does not protect the record below a folder that others can write.
///
/// ´test:unit:windows-supervise-checks-the-folders-above-the-record´
#[test]
fn windows_supervise_checks_the_folders_above_the_record() {
    let root = tempfile::tempdir().expect("root");
    let owner = Principal::current().expect("own identity");
    let stranger = Principal::for_role("fixture", Role::Run("one")).expect("derived identity");
    let parent = Dir::open_root(root.path()).expect("held root");
    let private = AccessPolicy::owner_only(owner.clone()).for_subtree();
    for (name, policy, admitted) in [
        ("own", private.clone(), true),
        ("shared", AccessPolicy::drop_box(owner, stranger), false),
    ] {
        let home = root.path().join(name);
        let held = create_dir_with(&parent, name.as_ref(), &policy).expect("home");
        drop(create_dir_with(&held, ".config".as_ref(), &private).expect("private folder"));
        let path = record_path(&home, "alpha");
        fs::create_dir_all(path.parent().expect("loop folder")).expect("loop folder");
        fs::write(&path, serde_json::to_vec(&record()).expect("record text")).expect("record");
        let read = read_record(&home, "alpha");
        if admitted {
            read.expect("private record");
        } else {
            let error = read.expect_err("a foreign depositor above");
            assert_eq!((error.status, error.kind), (2, "supervise-record"));
            assert!(
                error.detail.contains(r"\shared: untrusted-replacer"),
                "{error}"
            );
        }
    }
}

/// ´test:unit:windows-supervise-refuses-unknown-record-fields´
#[test]
fn windows_supervise_refuses_unknown_record_fields() {
    let home = tempfile::tempdir().expect("home");
    let path = record_path(home.path(), "alpha");
    fs::create_dir_all(path.parent().expect("loop folder")).expect("configuration");
    let mut value = serde_json::to_value(record()).expect("record value");
    fs::write(&path, value.to_string()).expect("record");
    read_record(home.path(), "alpha").expect("known fields");
    value["services"][0]["shell"] = json!(true);
    fs::write(&path, value.to_string()).expect("record");
    let error = read_record(home.path(), "alpha").expect_err("unknown field");
    assert!(error.detail.contains("shell"), "{error}");
    fs::write(&path, vec![b' '; 65_537]).expect("record");
    let error = read_record(home.path(), "alpha").expect_err("oversized record");
    assert!(error.detail.contains("exceeds"), "{error}");
}

/// The recorded phase counts only while the recorded process lives, and a refused
/// observation is never an end.
///
/// ´test:unit:windows-supervise-tells-live-dead-and-unknown-apart´
#[test]
fn windows_supervise_tells_live_dead_and_unknown_apart() {
    let live = |stamp| ProcessState::Live(ProcessStamp::from_raw(stamp));
    let unknown = || ProcessState::Unknown("denied".to_owned());
    for (recorded, supervisor, proxy, expected, holds) in [
        ("ready", live(STAMP), live(STAMP), Condition::Ready, true),
        (
            "starting",
            live(STAMP),
            live(STAMP),
            Condition::Starting,
            true,
        ),
        // The identifier belongs to a later process.
        (
            "ready",
            live(STAMP + 1),
            ProcessState::Dead,
            Condition::Stopped,
            false,
        ),
        (
            "ready",
            ProcessState::Dead,
            live(STAMP + 1),
            Condition::Stopped,
            false,
        ),
        (
            "failed",
            ProcessState::Dead,
            ProcessState::Dead,
            Condition::Failed,
            false,
        ),
        (
            "ready",
            unknown(),
            ProcessState::Dead,
            Condition::Unknown,
            true,
        ),
        // A service that is left over or cannot be observed is not an end either.
        (
            "ready",
            ProcessState::Dead,
            live(STAMP),
            Condition::Unknown,
            false,
        ),
        (
            "failed",
            ProcessState::Dead,
            unknown(),
            Condition::Unknown,
            false,
        ),
    ] {
        let judged = judge(state(recorded), &|id| {
            if id == SUPERVISOR {
                supervisor.clone()
            } else {
                assert_eq!(id, PROXY);
                proxy.clone()
            }
        });
        let case = format!("{recorded} {supervisor:?} {proxy:?}");
        assert_eq!(judged.state, expected, "{case}");
        assert_eq!(judged.supervisor.is_some(), holds, "{case}");
        assert_eq!(
            judged.detail.is_none(),
            expected == Condition::Stopped,
            "{case}"
        );
    }
}

/// ´test:unit:idle-service´
#[test]
#[ignore = "the process that a failed end leaves"]
fn idle_service() {
    thread::sleep(Duration::from_secs(120));
}

/// Name a process to the test that started this one. The harness can leave an unfinished
/// line before the report.
fn report(id: u32, stamp: u64) {
    writeln!(io::stdout(), "\nprocess {id} {stamp}").expect("report");
}

/// ´test:unit:idle-service-tree´
#[test]
#[ignore = "a service with descendants"]
fn idle_service_tree() {
    let descendants = [(); DESCENDANTS].map(|()| {
        Command::new(std::env::current_exe().expect("test executable"))
            .args(IDLE)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("descendant")
    });
    for descendant in &descendants {
        let ProcessState::Live(stamp) = process_identity(descendant.id()) else {
            panic!("a descendant ended");
        };
        report(descendant.id(), stamp.as_raw());
    }
    idle_service();
}

/// Ends units of its own at the stop event or, without one, at a line of input, and does
/// not await them.
///
/// ´test:unit:obedient-service´
#[test]
#[ignore = "a service that ends units of its own at a stop"]
#[expect(clippy::exit, reason = "the drop of the units would await their end")]
fn obedient_service() {
    let stop = StopSignal::from_environment().expect("readable stop event");
    let units = [(); DESCENDANTS].map(|()| stand_in(IDLE, false));
    for unit in &units {
        report(unit.process_id(), unit.stamp().as_raw());
    }
    if let Some(stop) = stop {
        assert!(stop.wait(Duration::from_secs(120)).expect("stop event"));
    } else {
        io::stdin().read_line(&mut String::new()).expect("go");
    }
    for unit in &units {
        unit.kill_all(1).expect("end");
    }
    writeln!(io::stdout(), "{UNITS_ENDED}").expect("report");
    std::process::exit(0);
}

fn stand_in(role: [&str; 3], stop_event: bool) -> Unit {
    spawn(StartRecord {
        program: std::env::current_exe().expect("test executable"),
        arguments: role.map(Into::into).to_vec(),
        environment: ["PATH", "SystemRoot", "TEMP"]
            .into_iter()
            .filter_map(|name| Some((name.into(), std::env::var_os(name)?)))
            .collect(),
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin: Stream::Pipe,
        stdout: Stream::Pipe,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event,
        name: None,
    })
    .expect("service")
}

/// The count of a unit reaches zero before the host reports its processes as ended, so
/// an end that trusts the count alone fails some of these rounds.
///
/// ´test:unit:windows-supervise-end-outlasts-every-process´
#[test]
fn windows_supervise_end_outlasts_every_process() {
    for round in 0..20 {
        end_service(round, IDLE_TREE, false);
    }
}

/// The service obeys the stop by ending units of its own, without awaiting them. Their
/// processes leave the list of the service's unit before the host reports them as ended, so
/// an end that looks at the list only after the service's end can return while they live.
/// The rounds repeat the attempt to meet that moment.
///
/// ´test:unit:windows-supervise-polite-end-outlasts-every-process´
#[test]
fn windows_supervise_polite_end_outlasts_every_process() {
    for round in 0..100 {
        let took = end_service(round, OBEDIENT, true);
        assert!(took < STOP_GRACE, "round {round}: the stop was not obeyed");
    }
}

/// The wait for a client calls the look repeatedly and passes its failure on. The look
/// itself is tested below.
///
/// ´test:unit:windows-supervise-wait-repeats-the-look´
#[test]
fn windows_supervise_wait_repeats_the_look() {
    let name = format!("superloop-lane-fixture-looks-{}", std::process::id());
    let listener = listen(&name, &[]).expect("channel");
    let mut looks = 0;
    let client = stop_request(&listener, || {
        looks += 1;
        Ok(())
    })
    .expect("no client");
    assert!(client.is_none());
    assert!(looks > 1, "{looks} looks");
    let error = stop_request(&listener, || Err(LaneError::operation("fixture", "look")))
        .expect_err("a failed look");
    assert_eq!(error.kind, "fixture");
}

/// The service ends units of its own while the supervisor waits for a client, and the end
/// of the service follows at once. Only the look during the wait meets their processes on
/// the list, so without it the end can return while they live. The rounds repeat the
/// attempt to meet that moment.
///
/// ´test:unit:windows-supervise-look-lets-the-end-await-units-of-a-service´
#[test]
fn windows_supervise_look_lets_the_end_await_units_of_a_service() {
    let name = format!("superloop-lane-fixture-slot-{}", std::process::id());
    let listener = listen(&name, &[]).expect("channel");
    for round in 0..40 {
        let (mut slot, mut output, processes) = reporting_service(OBEDIENT, false);
        let unit = slot.unit.as_mut().expect("unit");
        let mut input = unit.stdin.take().expect("input pipe");
        let error = stop_request(&listener, || {
            slot.look()?;
            input.write_all(b"\n").expect("go");
            let mut line = String::new();
            while line.trim_end() != UNITS_ENDED {
                line.clear();
                assert_ne!(output.read_line(&mut line).expect("line"), 0, "no report");
            }
            // A failure ends the wait without another look.
            Err(LaneError::operation("fixture", "units ended"))
        })
        .expect_err("the end of the wait");
        assert_eq!(error.kind, "fixture", "{error}");
        slot.end().expect("confirmed end");
        assert_ended(round, &processes);
    }
}

/// Start a service and return its slot, its output, and the identifier and stamp of the
/// service and of each process that it reports. The test does not ask the unit for them,
/// because the unit would remember them and hide a missing look.
fn reporting_service(
    role: [&str; 3],
    stop_event: bool,
) -> (Slot, BufReader<fs::File>, Vec<(u32, u64)>) {
    let mut unit = stand_in(role, stop_event);
    let mut output = BufReader::new(unit.stdout.take().expect("output pipe"));
    let mut processes = vec![(unit.process_id(), unit.stamp().as_raw())];
    processes.extend(
        output
            .by_ref()
            .lines()
            .filter_map(|line| {
                let line = line.expect("line");
                let (id, stamp) = line.strip_prefix("process ")?.split_once(' ')?;
                Some((id.parse().expect("id"), stamp.parse().expect("stamp")))
            })
            .take(DESCENDANTS),
    );
    assert_eq!(processes.len(), DESCENDANTS + 1, "missing reports");
    let mut slot = Slot::new(record().services.remove(0));
    slot.unit = Some(unit);
    (slot, output, processes)
}

fn assert_ended(round: u32, processes: &[(u32, u64)]) {
    for (id, stamp) in processes {
        let state = process_identity(*id);
        let reused = matches!(state, ProcessState::Live(other) if other.as_raw() != *stamp);
        assert!(
            state == ProcessState::Dead || reused,
            "round {round}, process {id}: {state:?}"
        );
    }
}

/// End a service with descendants, check each process and return the time of the end.
fn end_service(round: u32, role: [&str; 3], stop_event: bool) -> Duration {
    // The output stays open, because the service still writes to it.
    let (mut slot, _output, processes) = reporting_service(role, stop_event);
    let begun = Instant::now();
    slot.end().expect("confirmed end");
    let took = begun.elapsed();
    assert_ended(round, &processes);
    took
}

/// A slot keeps the unit whose end failed, and its processes keep the state unknown
/// until they are gone.
///
/// ´test:unit:windows-supervise-failed-end-stays-unknown´
#[test]
fn windows_supervise_failed_end_stays_unknown() {
    let unit = stand_in(IDLE, false);
    let process = Process {
        id: unit.process_id(),
        stamp: unit.stamp().as_raw(),
    };
    let mut slot = Slot::new(record().services.remove(0));
    slot.unit = Some(unit);
    slot.settle(Err(LaneError::operation("supervise-end", "fixture")))
        .expect_err("the failure is passed on");
    let left = slot.state();
    assert_eq!(left.state, ServicePhase::Ending);
    assert_eq!(left.process, Some(process));
    assert!(left.left.as_ref().expect("list").contains(&process));

    let judged = |service| {
        let mut state = state("failed");
        state.services = vec![service];
        judge(state, &|id| {
            if id == SUPERVISOR {
                ProcessState::Dead
            } else {
                process_identity(id)
            }
        })
        .state
    };
    assert_eq!(judged(left.clone()), Condition::Unknown);
    // The first process has ended and a descendant is left.
    let mut descendant = left.clone();
    descendant.process = None;
    assert_eq!(judged(descendant), Condition::Unknown);

    let unit = slot.unit.as_ref().expect("the unit is kept");
    unit.kill_all(1).expect("end");
    let begun = Instant::now();
    while !unit.is_empty().expect("count") || process_identity(process.id) != ProcessState::Dead {
        assert!(begun.elapsed() < Duration::from_secs(30), "no end");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(judged(left.clone()), Condition::Failed);
    // Nothing shows the end of processes that the host did not name.
    let mut unnamed = left;
    unnamed.left = Some(Vec::new());
    assert_eq!(judged(unnamed), Condition::Unknown);

    slot.settle(Ok(())).expect("confirmed end");
    let ended = slot.state();
    assert_eq!(ended.state, ServicePhase::Waiting);
    assert_eq!((ended.process, &ended.left), (None, &None));
    assert_eq!(judged(ended), Condition::Failed);
}

/// ´test:unit:windows-supervise-names-an-insufficient-identity´
#[test]
fn windows_supervise_names_an_insufficient_identity() {
    let error = identity_refusal(&IdentityError::StrengthInsufficient {
        command: "supervise start".to_owned(),
        accepted: vec![Strength::Owner],
        actual: Strength::Container,
    });
    assert_eq!(
        (error.status, error.line().as_str()),
        (
            2,
            "identity-strength-insufficient: supervise start accepts [Owner], found Container"
        )
    );
}

/// A ready state whose identifier now belongs to another process is not ready, and a
/// stop then changes nothing. The same state with the true stamp is ready.
///
/// ´test:unit:windows-supervise-stale-state-is-not-ready´
#[test]
fn windows_supervise_stale_state_is_not_ready() {
    let home = tempfile::tempdir().expect("home");
    let id = std::process::id();
    let ProcessState::Live(stamp) = process_identity(id) else {
        panic!("the test observes itself");
    };
    let mut recorded = state("ready");
    recorded.services.clear();
    recorded.supervisor.id = id;
    recorded.supervisor.stamp = stamp.as_raw();
    write_state(home.path(), &recorded);
    let observed = status(home.path(), "alpha").expect("status");
    assert_eq!(observed.state, Condition::Ready);

    recorded.supervisor.stamp -= 1;
    write_state(home.path(), &recorded);
    let observed = status(home.path(), "alpha").expect("status");
    assert_eq!(observed.state, Condition::Stopped);
    assert_eq!(observed.supervisor, None);
    let stopped = stop(home.path(), "alpha").expect("nothing to stop");
    assert_eq!(stopped["changed"], false);
}

/// An unreadable state is an error and never a stopped supervisor.
///
/// ´test:unit:windows-supervise-malformed-state-is-an-error´
#[test]
fn windows_supervise_malformed_state_is_an_error() {
    let home = tempfile::tempdir().expect("home");
    let mut foreign = state("ready");
    foreign.loop_name = "beta".to_owned();
    write_state(home.path(), &foreign);
    let path = home
        .path()
        .join(r".local\state\superloop\lane\alpha\supervise.json");
    for text in [fs::read(&path).expect("foreign state"), b"{}".to_vec()] {
        fs::write(&path, text).expect("state");
        for error in [
            status(home.path(), "alpha").expect_err("no status"),
            stop(home.path(), "alpha").expect_err("no stop"),
        ] {
            assert_eq!((error.status, error.kind), (2, "supervise-state"));
        }
    }
}

/// The state folder is private from its first moment, and its lock has one holder.
///
/// ´test:unit:windows-supervise-lock-has-one-holder´
#[test]
fn windows_supervise_lock_has_one_holder() {
    let home = tempfile::tempdir().expect("home");
    let first = take_lock(home.path(), "alpha").expect("free lock");
    let folder = Dir::open_root(&home.path().join(r".local\state\superloop\lane\alpha"))
        .expect("state folder");
    let owner = Principal::current().expect("own identity");
    verify_exact(
        folder.as_handle(),
        &AccessPolicy::owner_only(owner).for_subtree(),
    )
    .expect("private rule");
    let error = take_lock(home.path(), "alpha").expect_err("second holder");
    assert_eq!((error.status, error.kind), (2, "supervise-busy"));
    // Without a published state a stop cannot tell a start from an installation.
    let error = stop(home.path(), "alpha").expect_err("unnamed holder");
    assert_eq!(error.kind, "supervise-busy");
    take_lock(home.path(), "beta").expect("the lock of another loop");
    drop(first);
    take_lock(home.path(), "alpha").expect("released lock");
}

/// ´test:unit:windows-supervise-usage-is-checked-before-any-path´
#[test]
fn windows_supervise_usage_is_checked_before_any_path() {
    for (words, kind) in [
        (&[][..], "supervise-usage"),
        (&["start"], "supervise-usage"),
        (&["restart", "alpha"], "supervise-usage"),
        (&["start", "alpha", "--now"], "supervise-usage"),
        (&["status", r"..\alpha"], "loop-name"),
        (&["status", ""], "loop-name"),
    ] {
        let error = run(words).expect_err("bad words");
        assert_eq!((error.status, error.kind), (2, kind), "{words:?}");
    }
}
