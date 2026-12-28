//! Tests of the Windows helper. Channels, kill units, records and files are real. A system
//! program stands for the worker, and the container itself is only in the ignored test.

use std::cell::RefCell;
use std::ffi::OsString;
use std::fs;
use std::io::BufRead as _;
use std::os::windows::io::AsHandle as _;
use std::sync::mpsc;

use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, Reach, Rights, grant, revoke_principal,
};
use superloop_cli_common::platform::confine::{Confinement, Network, PathGrant};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, spawn};

use super::*;
use crate::engine::Engine;
use crate::engine_gate::fixtures::{CLAUDE, document, starter};
use crate::held::holds;
use crate::launch::rounds::record_helper_parent;
use crate::pinned::fixtures::{accept_program, file, folder, private, system_program};
use crate::program_start::inherited_record;

const RUN: &str = "r1";
const LONG: Duration = Duration::from_secs(30);
const PROBE: &str = "SUPERLOOP_HELPER_TEST_PROBE";
const LISTENER: &str = "SUPERLOOP_HELPER_TEST_LISTENER";
const STOP_CHILD: &str = "SUPERLOOP_HELPER_TEST_STOP_CHILD";
const WAITING: &str = "waiting for a stop request";
/// Events of a vendor program that name its thread and end for want of capacity.
const THREAD_EVENT: &str = "{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n";
const CAPACITY_EVENT: &str = "{\"type\":\"error\",\"message\":\"Selected model is at capacity\"}\n";

/// A worker outside any container.
struct Plain(Unit);

impl Worker for Plain {
    fn unit(&mut self) -> &mut Unit {
        &mut self.0
    }

    fn close(self) -> Result<(), LaneError> {
        end_worker(&self.0)
    }
}

/// A worker that ends but is not shown to be removed.
struct Unremoved(Plain);

impl Worker for Unremoved {
    fn unit(&mut self) -> &mut Unit {
        self.0.unit()
    }

    fn close(self) -> Result<(), LaneError> {
        self.0.close()?;
        Err(LaneError::operation("container-remove", "an entry stayed"))
    }
}

/// Start `cmd /c` with these words as a worker.
fn plain(words: &[&str]) -> Plain {
    let arguments = ["/d", "/c"].iter().chain(words).map(Into::into).collect();
    let mut start =
        inherited_record(&system_program("cmd.exe"), arguments, true).expect("start record");
    start.stdin = Stream::Pipe;
    start.stdout = Stream::Pipe;
    start.stderr = Stream::Pipe;
    Plain(spawn(start).expect("worker"))
}

/// This process with its creation stamp.
fn own() -> (u32, u64) {
    let pid = std::process::id();
    (pid, launch_process_start(pid).expect("own stamp"))
}

/// A checked request with this plan document.
fn request(document: Value, record: Value) -> Request {
    let Ok(Engine::Confined(confined)) = Engine::from_plan(&document) else {
        panic!("the plan is not confined");
    };
    let (pid, start) = own();
    Request {
        plan: Plan {
            home: confined.home.clone(),
            driver_dir: PathBuf::new(),
            letter: confined.home.join("brief.txt"),
            document,
        },
        confined: *confined,
        starter: starter(),
        record,
        launcher: LauncherIdentity { pid, start },
    }
}

/// What the client of one attempt saw.
struct Answer {
    status: Result<i32, LaneError>,
    output: String,
    errors: String,
    wall: Option<lane_lifecycle::AttemptWall>,
}

/// A saved run whose launcher, helper and driver are this process.
struct Stage {
    root: tempfile::TempDir,
    runs: PathBuf,
    run_dir: PathBuf,
    record: Value,
    bounds: Bounds,
    launcher: LauncherIdentity,
    retry_thread: Option<&'static str>,
    unsettled: Cell<bool>,
}

impl Stage {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture");
        let runs = folder(root.path(), "runs", &private());
        let run_dir = folder(&runs, RUN, &private());
        folder(&runs, ".launch-r1", &private());
        let (pid, start) = own();
        let record = json!({
            "schema": 1, "host": "windows", "phase": "preparing", "loop": "alpha", "run": RUN,
            "worker_profile": run_profile("alpha", RUN).expect("profile"),
            "plan": {"loop": "alpha", "run": RUN, "backend": "codex",
                "letter": r"C:\fixture\home\brief.txt"},
            "active_round": "dispatch",
            "rounds": [{"reply_designation": {"state": "unmeasured"},
                "step": "dispatch", "budget_seconds": 60}],
            "launcher_pid": pid, "launcher_start": start,
            "driver_entry_pid": pid, "driver_entry_start": start,
        });
        let stage = Self {
            root,
            runs,
            run_dir,
            record,
            bounds: Bounds {
                polite: Duration::from_millis(100),
                ..Bounds::SERVICE
            },
            launcher: LauncherIdentity { pid, start },
            retry_thread: None,
            unsettled: Cell::new(false),
        };
        stage.save();
        stage
    }

    fn save(&self) {
        publish_reservation(&self.reservation(), &self.record).expect("reservation");
    }

    fn reservation(&self) -> PathBuf {
        reservation_path(&self.runs, RUN)
    }

    fn saved(&self) -> Value {
        read_record(&self.reservation(), RUN).expect("saved record")
    }

    /// A channel name of this stage alone.
    fn profile(&self) -> String {
        let folder = self.root.path().file_name().and_then(|name| name.to_str());
        let folder = folder.expect("fixture name").trim_start_matches('.');
        format!("superloop-helper-test-{}-{folder}", std::process::id())
    }

    fn attempt(&self) -> (Attempt<'_>, PathBuf) {
        let reservation = Box::leak(Box::new(self.reservation()));
        let attempt = Attempt {
            number: 1,
            name: "superloop-lane-alpha-r1-attempt-1".into(),
            driver_dir: &self.run_dir,
            reservation,
            record: &self.record,
            launcher: self.launcher,
            level: "owner",
            retry_thread: self.retry_thread,
            bounds: self.bounds,
            unsettled: &self.unsettled,
        };
        (attempt, reservation.clone())
    }

    /// Hand one prompt from a second thread to an attempt with this worker.
    fn run<W: Worker>(
        &self,
        prompt: &[u8],
        cancelled: &Cancellation,
        start: impl FnOnce(Option<&str>) -> Result<W, LaneError>,
    ) -> (Result<AttemptOutcome, LaneError>, Answer) {
        self.run_prepared(prompt, cancelled, |thread| {
            let thread = thread.map(str::to_owned);
            Ok(move || start(thread.as_deref()))
        })
    }

    /// Hand one prompt to an attempt whose worker is checked before its start.
    fn run_prepared<W: Worker, S: FnOnce() -> Result<W, LaneError>>(
        &self,
        prompt: &[u8],
        cancelled: &Cancellation,
        prepare: impl FnOnce(Option<&str>) -> Result<S, LaneError>,
    ) -> (Result<AttemptOutcome, LaneError>, Answer) {
        let profile = self.profile();
        let listener = serve_channel(&profile).expect("channel");
        std::thread::scope(|scope| {
            let client = scope.spawn(|| {
                let (mut output, mut errors, mut wall) = (Vec::new(), Vec::new(), None);
                let status = connect_helper(&request_channel(&profile), own()).and_then(|server| {
                    exchange(server, prompt, &mut output, &mut errors, |end| {
                        wall = Some(end);
                        Ok(())
                    })
                });
                Answer {
                    status,
                    // The host's programs answer in its language and its console code page.
                    output: String::from_utf8_lossy(&output).into_owned(),
                    errors: String::from_utf8_lossy(&errors).into_owned(),
                    wall,
                }
            });
            let (pid, start_stamp) = own();
            let alive = LauncherIdentity {
                pid,
                start: start_stamp,
            };
            let peer = next_client(&listener, &Cancellation::by(None), alive)
                .expect("channel")
                .expect("client");
            let (attempt, reservation) = self.attempt();
            assert_eq!(
                authorize_peer(&peer.peer, &reservation).expect("own process"),
                "owner"
            );
            let outcome = attempt.run(peer, cancelled, prepare);
            (outcome, client.join().expect("client"))
        })
    }

    fn service(&self) -> Service {
        Service::new([&self.run_dir, self.root.path(), &self.runs]).expect("own runs root")
    }

    /// Let the service answer this many clients with the workers that `start` gives for
    /// the number of earlier ones. Return its result and the thread of each worker.
    fn serve_clients<W: Worker>(
        &self,
        clients: u32,
        start: impl Fn(usize) -> W,
    ) -> (Result<(), LaneError>, Vec<Option<String>>) {
        let profile = self.profile();
        let listener = serve_channel(&profile).expect("channel");
        let threads = RefCell::new(Vec::new());
        let start = &start;
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..clients {
                    // The service judges the attempt; a refused client sees a closed channel.
                    let _status =
                        connect_helper(&request_channel(&profile), own()).and_then(|server| {
                            exchange(server, b"", &mut io::sink(), &mut io::sink(), |_| Ok(()))
                        });
                }
            });
            let result = self.service().serve_attempts(
                &listener,
                &Cancellation::by(None),
                self.launcher,
                &self.unsettled,
                |record| Ok(request(document(CLAUDE), record)),
                |_, name, thread| {
                    let mut threads = threads.borrow_mut();
                    let earlier = threads.len();
                    assert!(
                        name.ends_with(&format!("-attempt-{}", earlier + 1)),
                        "{name}"
                    );
                    threads.push(thread.map(str::to_owned));
                    Ok(move || Ok(start(earlier)))
                },
            );
            // A client without an answer ends with the channel.
            drop(listener);
            result
        });
        (result, threads.into_inner())
    }

    fn evidence(&self) -> Value {
        let read = |folder: &Path| {
            let bytes = fs::read(folder.join("container-attempt-1.status.json"));
            serde_json::from_slice::<Value>(&bytes.expect("evidence")).expect("JSON")
        };
        let public = read(&self.run_dir);
        assert_eq!(public, read(&identity_dir(&self.run_dir).expect("custody")));
        public
    }

    /// Whether nobody holds this file any more, within a bound.
    fn released(path: &Path) -> bool {
        use std::os::windows::fs::OpenOptionsExt as _;
        let began = Instant::now();
        while began.elapsed() < LONG {
            if File::options().write(true).share_mode(0).open(path).is_ok() {
                return true;
            }
            std::thread::sleep(POLL);
        }
        false
    }
}

/// ´test:unit:windows-helper-carries-one-attempt-to-its-end´
#[test]
fn windows_helper_carries_one_attempt_to_its_end() {
    let stage = Stage::new();
    let (outcome, answer) = stage.run(b"carry out\n", &Cancellation::by(None), |thread| {
        assert_eq!(thread, None);
        assert_eq!(stage.saved()["phase"], "started");
        Ok(plain(&[
            "findstr", ".", "&", "echo", "warned", "1>&2", "&", "exit", "7",
        ]))
    });
    let outcome = outcome.expect("attempt");
    assert_eq!((outcome.code, outcome.capacity), (7, false));
    assert_eq!(answer.status.expect("status"), 7);
    assert_eq!(answer.output.trim(), "carry out");
    assert_eq!(answer.errors.trim(), "warned");
    let evidence = stage.evidence();
    assert_eq!(evidence["status"], 7);
    assert_eq!(evidence["peer_identity"], "owner");
    assert_eq!(evidence["crash_reports"], "not-suppressed");
    assert_eq!(evidence["removal"], json!({"state": "removed"}));
    assert_eq!(evidence["stream_errors"], json!([]));
    assert_eq!(evidence["attempt_end"], Value::Null);
}

/// The descendant holds the output streams for a minute, so without the end of the unit
/// the attempt would fail at its drain bound.
///
/// ´test:unit:windows-helper-ends-the-descendants-of-an-ended-worker´
#[test]
fn windows_helper_ends_the_descendants_of_an_ended_worker() {
    let stage = Stage::new();
    let held = stage.root.path().join("held");
    let path = held.to_str().expect("UTF-8 path");
    let (outcome, answer) = stage.run(b"", &Cancellation::by(None), |_| {
        Ok(plain(&[
            "start",
            "/b",
            "ping",
            "-n",
            "60",
            "127.0.0.1",
            ">",
            path,
            "&",
            "exit",
            "3",
        ]))
    });
    assert_eq!(outcome.expect("attempt").code, 3);
    assert_eq!(answer.status.expect("status"), 3);
    assert!(Stage::released(&held), "the descendant still runs");
}

/// ´test:unit:windows-helper-stops-a-worker-at-its-wall´
#[test]
fn windows_helper_stops_a_worker_at_its_wall() {
    let mut stage = Stage::new();
    stage.record["plan"]["attempt_wall_seconds"] = json!(1);
    stage.save();
    let (outcome, answer) = stage.run(b"", &Cancellation::by(None), |_| {
        Ok(plain(&["ping", "-n", "60", "127.0.0.1"]))
    });
    let outcome = outcome.expect("attempt");
    let end = outcome.attempt_wall.expect("wall");
    assert_eq!((outcome.code, end.bound_seconds), (1, 1));
    assert!(!retry_after(&outcome));
    assert_eq!(answer.wall, Some(end));
    assert_eq!(answer.status.expect("status"), 1);
    assert_eq!(
        stage.saved()["rounds"][0]["attempt_end"],
        attempt_wall_record(end)
    );
    assert_eq!(stage.evidence()["attempt_end"], attempt_wall_record(end));
}

/// ´test:unit:windows-helper-stops-a-worker-on-request´
#[test]
fn windows_helper_stops_a_worker_on_request() {
    let stage = Stage::new();
    let held = stage.root.path().join("held");
    let path = held.to_str().expect("UTF-8 path");
    let cancelled = Cancellation::by(None);
    let (outcome, answer) = stage.run(b"", &cancelled, |_| {
        let worker = plain(&["ping", "-n", "60", "127.0.0.1", ">", path]);
        let began = Instant::now();
        while !held.exists() && began.elapsed() < LONG {
            std::thread::sleep(POLL);
        }
        cancelled.set();
        Ok(worker)
    });
    let outcome = outcome.expect("attempt");
    assert_eq!((outcome.code, outcome.attempt_wall), (1, None));
    assert_eq!(answer.status.expect("status"), 1);
    assert!(Stage::released(&held), "the worker still runs");
}

/// ´test:unit:windows-helper-stops-a-worker-without-its-launcher´
#[test]
fn windows_helper_stops_a_worker_without_its_launcher() {
    let mut stage = Stage::new();
    // The number is in use by a process with another stamp, so the launcher has ended.
    stage.launcher.start += 1;
    let cancelled = Cancellation::by(None);
    let (outcome, _) = stage.run(b"", &cancelled, |_| {
        Ok(plain(&["ping", "-n", "60", "127.0.0.1"]))
    });
    assert_eq!(outcome.expect("attempt").code, 1);
    assert!(cancelled.requested());

    let listener = serve_channel(&stage.profile()).expect("channel");
    let next = next_client(&listener, &Cancellation::by(None), stage.launcher);
    assert!(next.expect("ended wait").is_none());
}

/// ´test:unit:windows-helper-reaps-a-worker-after-its-driver´
#[test]
fn windows_helper_reaps_a_worker_after_its_driver() {
    let stage = Stage::new();
    let (outcome, _) = stage.run(b"", &Cancellation::by(None), |_| {
        let mut record = stage.saved();
        record["driver_end"] = json!({"state": "completed"});
        publish_reservation(&stage.reservation(), &record).expect("ended driver");
        Ok(plain(&["ping", "-n", "60", "127.0.0.1"]))
    });
    assert_eq!(outcome.err().expect("ended").kind, "survivors-reaped");
    assert_eq!(stage.evidence()["reaping"]["state"], "survivors-reaped");
}

/// The client closes both directions once the worker runs.
///
/// ´test:unit:windows-helper-stops-a-worker-without-its-client´
#[test]
fn windows_helper_stops_a_worker_without_its_client() {
    let stage = Stage::new();
    let profile = stage.profile();
    let listener = serve_channel(&profile).expect("channel");
    let (started, wait) = mpsc::channel();
    std::thread::scope(|scope| {
        let name = request_channel(&profile);
        scope.spawn(move || {
            let mut server = connect_helper(&name, own()).expect("own helper");
            server
                .outgoing
                .write_all(&0_u32.to_le_bytes(), LONG)
                .expect("empty prompt");
            wait.recv_timeout(LONG).expect("started worker");
        });
        let client = next_client(&listener, &Cancellation::by(None), stage.launcher)
            .expect("channel")
            .expect("client");
        let cancelled = Cancellation::by(None);
        let outcome = stage.attempt().0.run(client, &cancelled, |_| {
            Ok(|| {
                let worker = plain(&["ping", "-n", "60", "127.0.0.1", ">", "NUL"]);
                started.send(()).expect("waiting client");
                Ok(worker)
            })
        });
        assert_eq!(outcome.expect("attempt").code, 1);
        assert!(cancelled.requested());
    });
}

/// ´test:unit:windows-helper-retries-capacity-with-the-captured-thread´
#[test]
fn windows_helper_retries_capacity_with_the_captured_thread() {
    let mut stage = Stage::new();
    let events = [THREAD_EVENT, CAPACITY_EVENT].concat();
    let events = file(stage.root.path(), "events", &private(), events.as_bytes());
    let words = ["type", events.to_str().expect("path"), "&", "exit", "1"];
    let (outcome, _) = stage.run(b"", &Cancellation::by(None), |_| Ok(plain(&words)));
    let outcome = outcome.expect("attempt");
    assert!(retry_after(&outcome));
    assert_eq!(outcome.thread.as_deref(), Some("thread-1"));
    assert_eq!(stage.evidence()["thread_id_source"], "captured");

    stage.retry_thread = Some("thread-1");
    let (outcome, _) = stage.run(b"", &Cancellation::by(None), |thread| {
        assert_eq!(thread, Some("thread-1"));
        Ok(plain(&["exit", "0"]))
    });
    assert!(!retry_after(&outcome.expect("second attempt")));
    assert_eq!(stage.evidence()["resume_thread"], "thread-1");
    // The same words of another vendor are no capacity event.
    stage.record["plan"]["backend"] = json!("claude");
    stage.save();
    let (outcome, _) = stage.run(b"", &Cancellation::by(None), |_| Ok(plain(&words)));
    assert!(!retry_after(&outcome.expect("another vendor")));
}

/// ´test:unit:windows-helper-serves-further-attempts-after-capacity-only´
#[test]
fn windows_helper_serves_further_attempts_after_capacity_only() {
    let thread = || Some("thread-1".to_owned());
    let capacity = |stage: &Stage, events: &[&str]| {
        let path = file(
            stage.root.path(),
            "events",
            &private(),
            events.concat().as_bytes(),
        );
        path.to_str().expect("UTF-8 path").to_owned()
    };
    let exhausted = |events: &str| plain(&["type", events, "&", "exit", "1"]);

    let stage = Stage::new();
    let events = capacity(&stage, &[THREAD_EVENT, CAPACITY_EVENT]);
    let (result, threads) = stage.serve_clients(MAX_ATTEMPTS, |_| exhausted(&events));
    result.expect("the last attempt ends the service");
    assert_eq!(threads, [None, thread(), thread(), thread()]);

    let stage = Stage::new();
    let events = capacity(&stage, &[THREAD_EVENT, CAPACITY_EVENT]);
    let (result, threads) = stage.serve_clients(2, |earlier| {
        if earlier == 0 {
            exhausted(&events)
        } else {
            plain(&["exit", "0"])
        }
    });
    result.expect("a completed attempt ends the service");
    assert_eq!(threads, [None, thread()]);

    let stage = Stage::new();
    let events = capacity(&stage, &[CAPACITY_EVENT]);
    let (result, threads) = stage.serve_clients(2, |_| exhausted(&events));
    assert_eq!(result.expect_err("no thread").kind, "round-thread");
    assert_eq!(threads, [None]);
    assert!(!stage.unsettled.get());
}

/// ´test:unit:windows-helper-ends-with-a-worker-that-was-not-removed´
#[test]
fn windows_helper_ends_with_a_worker_that_was_not_removed() {
    let stage = Stage::new();
    let events = [THREAD_EVENT, CAPACITY_EVENT].concat();
    let events = file(stage.root.path(), "events", &private(), events.as_bytes());
    let words = ["type", events.to_str().expect("path"), "&", "exit", "1"];
    let (result, threads) = stage.serve_clients(1, |_| Unremoved(plain(&words)));
    assert_eq!(result.expect_err("not removed").kind, "container-remove");
    assert_eq!(threads, [None]);
    assert!(stage.unsettled.get());
    assert_eq!(stage.evidence()["removal"]["state"], "failed");

    // The client has its answer, and an earlier failure goes first.
    let mut stage = Stage::new();
    let (outcome, answer) = stage.run(b"", &Cancellation::by(None), |_| {
        Ok(Unremoved(plain(&["exit", "0"])))
    });
    assert_eq!(outcome.err().expect("not removed").kind, "container-remove");
    assert_eq!(answer.status.expect("status"), 0);
    stage.bounds.stream = 4;
    let (outcome, _) = stage.run(b"", &Cancellation::by(None), |_| {
        Ok(Unremoved(plain(&["echo", "longer"])))
    });
    let error = outcome.err().expect("limit");
    assert!(error.detail.contains("stream limit reached"), "{error}");
    assert!(stage.unsettled.get());
}

/// ´test:unit:windows-helper-keeps-the-profile-of-an-unremoved-worker´
#[test]
fn windows_helper_keeps_the_profile_of_an_unremoved_worker() {
    let failed = || Err(LaneError::operation("container-stream", "first"));
    let stayed = || Err(ConfineError::ProfileUnavailable("second".into()));
    finish_service(Ok(()), false, || Ok(())).expect("removed");
    let error = finish_service(Ok(()), false, stayed).expect_err("profile");
    assert_eq!(error.kind, "worker-profile");
    let error = finish_service(failed(), false, || Ok(())).expect_err("attempt");
    assert_eq!(error.line(), "container-stream: first");
    let error = finish_service(failed(), false, stayed).expect_err("both");
    assert_eq!(error.kind, "container-stream");
    assert!(error.detail.starts_with("first; cleanup "), "{error}");
    assert!(error.detail.contains("second"), "{error}");
    let error = finish_service(failed(), true, || panic!("a profile in use was removed"));
    let error = error.expect_err("unremoved worker");
    assert_eq!(error.kind, "container-stream");
    assert!(error.detail.contains("the profile stays"), "{error}");
}

/// The checks of the worker precede its start record and the phase of the reservation.
///
/// ´test:unit:windows-helper-records-no-start-that-its-checks-refuse´
#[test]
fn windows_helper_records_no_start_that_its_checks_refuse() {
    const PROGRAM: &[u8] = b"program of the plan";
    let mut stage = Stage::new();
    stage.record["active_round"] = json!("review");
    stage.record["rounds"] = json!([{"reply_designation": {"state": "unmeasured"},
        "step": "review", "budget_seconds": 60}]);
    // The gate refuses a short name in a path.
    let root = fs::canonicalize(stage.root.path()).expect("long name");
    let root = root.to_str().expect("fixture path");
    let root = Path::new(root.strip_prefix(r"\\?\").unwrap_or(root));
    let tools = folder(root, "tools", &private());
    let programs = folder(&tools, "bin", &private());
    let program = file(&programs, "claude.exe", &private(), PROGRAM);
    accept_program(program.clone());
    let word = |path: &Value| path.to_string().trim_matches('"').to_owned();
    let planned = word(&document(CLAUDE)["confinement"]["tools"]);
    let moved = CLAUDE.replace(&planned, &word(&json!(tools)));
    let mut fit = document(&moved);
    fit["confinement"]["program"]["sha256"] =
        json!(build::read_digest(&mut &PROGRAM[..]).expect("digest"));

    let mut judge = |thread: &str, document: &Value| {
        stage.record["thread_id"] = json!(thread);
        stage.save();
        let request = request(document.clone(), stage.record.clone());
        let prompt = format!("\0{thread}\0go");
        let (outcome, answer) =
            stage.run_prepared(prompt.as_bytes(), &Cancellation::by(None), |thread| {
                prepare_worker(&request, "unit", thread).map(|_worker| {
                    || panic!("a refused worker was started") as Result<Plain, LaneError>
                })
            });
        assert!(answer.status.is_err());
        assert_eq!(stage.saved()["phase"], "preparing");
        let custody = identity_dir(&stage.run_dir).expect("custody");
        assert!(!custody.join("container-attempt-1.start.json").exists());
        outcome.err().expect("refused").kind
    };
    assert_eq!(judge("-option", &fit), "round-thread");
    // The fixture names the digest of another program.
    assert_eq!(judge("thread-1", &document(&moved)), "helper-pin");
    let writer = File::options().write(true).open(&program).expect("writer");
    assert_eq!(judge("thread-1", &fit), "owner-program");
    drop(writer);

    let request = request(fit, stage.record.clone());
    let worker = prepare_worker(&request, "unit", Some("thread-1")).expect("fit request");
    assert_eq!(worker.start.name.as_deref(), Some("unit"));
    assert!(
        worker
            .start
            .arguments
            .ends_with(&["--resume".into(), "thread-1".into()])
    );
    // A plan without a vendor connection gives the worker no network capability.
    assert_eq!(worker.confinement.network, Network::None);
    File::options()
        .write(true)
        .open(&program)
        .expect_err("held program");
}

/// The service checks its request before it serves the channel and names itself.
///
/// ´test:unit:windows-helper-serves-no-run-without-a-living-launcher´
#[test]
fn windows_helper_serves_no_run_without_a_living_launcher() {
    let mut stage = Stage::new();
    let (_, start) = own();
    for changed in [Value::Null, json!(start + 1)] {
        stage.record["launcher_start"] = changed;
        stage.save();
        let ready = || panic!("the service became ready");
        let error = stage.service().serve(&Cancellation::by(None), ready);
        assert_eq!(error.expect_err("no launcher").status, 2);
        assert!(recorded_process(&stage.saved(), "helper").is_none());
    }
}

/// Child side of the stop test: wait for a client until the stop event ends the wait.
///
/// ´test:unit:windows-helper-stop-child´
#[test]
#[ignore = "the stop test of this module starts it"]
fn windows_helper_stop_child() {
    if std::env::var_os(STOP_CHILD).is_none() {
        return;
    }
    let stop = StopSignal::from_environment().expect("readable stop event");
    let cancelled = Cancellation::by(Some(stop.expect("stop event")));
    assert!(!cancelled.requested());
    let (pid, start) = own();
    let listener = serve_channel(&format!("superloop-helper-test-stop-{pid}")).expect("channel");
    writeln!(io::stdout(), "\n{WAITING}").expect("report");
    let next = next_client(&listener, &cancelled, LauncherIdentity { pid, start });
    assert!(next.expect("ended wait").is_none());
    assert!(cancelled.requested());
}

/// ´test:unit:windows-helper-ends-its-wait-at-the-stop-event´
#[test]
fn windows_helper_ends_its_wait_at_the_stop_event() {
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    let program = std::env::current_exe().expect("test program");
    let arguments = [
        format!("{module}::windows_helper_stop_child").into(),
        "--exact".into(),
        "--ignored".into(),
        "--nocapture".into(),
    ];
    let mut start = inherited_record(&program, arguments.into(), true).expect("start record");
    start.environment.push((STOP_CHILD.into(), "1".into()));
    start.stdin = Stream::Null;
    start.stdout = Stream::Pipe;
    let mut unit = spawn(start).expect("child");
    let output = unit.stdout.take().expect("output");
    let mut lines = io::BufReader::new(output).lines();
    assert!(lines.any(|line| line.expect("line").contains(WAITING)));
    let before = unit.wait(Some(5 * POLL)).expect("wait");
    assert_eq!(before, Wait::DeadlineReached);
    let request = unit.request_stop().expect("stop request");
    assert_eq!(request, StopRequest::EventSet);
    let after = unit.wait(Some(LONG)).expect("wait");
    assert_eq!(after, Wait::Exited(0));
}

/// ´test:unit:windows-helper-ends-a-worker-above-the-stream-limit´
#[test]
fn windows_helper_ends_a_worker_above_the_stream_limit() {
    let mut stage = Stage::new();
    stage.bounds.stream = 16;
    let (outcome, answer) = stage.run(b"", &Cancellation::by(None), |_| {
        Ok(plain(&[
            "echo",
            "longer-than-sixteen-bytes",
            "&",
            "ping",
            "-n",
            "60",
            "127.0.0.1",
            ">",
            "NUL",
        ]))
    });
    let error = outcome.err().expect("limit");
    assert!(error.detail.contains("stream limit reached"), "{error}");
    assert_eq!(answer.status.expect("status"), 1);
    assert_eq!(answer.output, "");
    assert_eq!(stage.evidence()["stream_errors"][0]["stream"], "stdout");
}

/// ´test:unit:windows-helper-starts-nothing-for-an-unfit-request´
#[test]
fn windows_helper_starts_nothing_for_an_unfit_request() {
    let stage = Stage::new();
    let long = vec![b'a'; PROMPT_LIMIT + 1];
    for (prompt, kind) in [
        (long.as_slice(), "helper-channel"),
        (b"\0foreign\0go".as_slice(), "round-thread"),
    ] {
        let (outcome, answer) = stage.run(prompt, &Cancellation::by(None), |_| {
            panic!("a worker was started") as Result<Plain, LaneError>
        });
        assert_eq!(outcome.err().expect("refused").kind, kind);
        assert!(answer.status.is_err());
    }
    assert_eq!(stage.saved()["phase"], "preparing");
}

/// ´test:unit:windows-helper-channel-has-one-server´
#[test]
fn windows_helper_channel_has_one_server() {
    let profile = Stage::new().profile();
    let first = serve_channel(&profile).expect("first helper");
    let error = serve_channel(&profile).expect_err("second helper");
    assert_eq!((error.status, error.kind), (2, "helper-socket"));
    drop(first);
    serve_channel(&profile).expect("later helper");
}

/// The recorded driver is a living process that did not start the client.
///
/// ´test:unit:windows-helper-refuses-a-peer-outside-the-driver´
#[test]
fn windows_helper_refuses_a_peer_outside_the_driver() {
    let mut stage = Stage::new();
    let mut child = std::process::Command::new(system_program("ping.exe"))
        .args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("other driver");
    let stamp = launch_process_start(child.id()).expect("stamp");
    let profile = stage.profile();
    let listener = serve_channel(&profile).expect("channel");
    let mut judge = |pid: Value, start: Value| {
        stage.record["driver_entry_pid"] = pid;
        stage.record["driver_entry_start"] = start;
        stage.save();
        std::thread::scope(|scope| {
            let (done, wait) = mpsc::channel::<()>();
            let name = request_channel(&profile);
            scope.spawn(move || {
                let _server = connect_helper(&name, own()).expect("own helper");
                let _ended = wait.recv_timeout(LONG);
            });
            let client = next_client(&listener, &Cancellation::by(None), stage.launcher)
                .expect("channel")
                .expect("client");
            let judged = authorize_peer(&client.peer, &stage.reservation());
            drop(done);
            judged.map_err(|error| error.kind)
        })
    };
    let (pid, start) = own();
    let judged = [
        judge(json!(child.id()), json!(stamp)),
        judge(json!(pid), json!(start + 1)),
        judge(Value::Null, Value::Null),
        judge(json!(pid), json!(start)),
    ];
    let (own_child, own_stamp) = (child.id(), ProcessStamp::from_raw(stamp));
    let below = in_driver_session((own_child, own_stamp), own());
    child.kill().expect("end of the other driver");
    child.wait().expect("ended driver");
    assert_eq!(
        judged,
        [
            Err("helper-peer"),
            Err("helper-peer"),
            Err("helper-session"),
            Ok("owner")
        ]
    );
    assert!(below.expect("own child"));
}

/// Container identities stand for the marks of two loops, whose form is not registered.
///
/// ´test:unit:windows-helper-names-an-entry-into-its-own-loop-only´
#[test]
fn windows_helper_names_an_entry_into_its_own_loop_only() {
    let mark = |name: &str| Principal::for_role(name, Role::Workers).expect("identity");
    let unavailable = || IdentityError::RoleUnavailable("loop");
    let (own, foreign) = (mark("alpha"), mark("beta"));
    let level = |marked, active: &[Principal]| {
        admission_level(marked, || Ok(mark("alpha")), active).map_err(|error| error.kind)
    };
    assert_eq!(level(Ok(true), std::slice::from_ref(&own)), Ok("entered"));
    assert_eq!(
        level(Ok(true), &[foreign.clone(), own.clone()]),
        Ok("entered")
    );
    assert_eq!(level(Ok(true), &[foreign]), Err("helper-peer"));
    // A mark that is switched off or only refuses is no active group.
    assert_eq!(level(Ok(true), &[]), Err("helper-peer"));
    assert_eq!(level(Ok(false), &[]), Ok("owner"));
    let unmeasured = Err(ChannelError::Identity(unavailable()));
    assert_eq!(level(unmeasured, &[]), Ok("owner"));
    assert_eq!(level(Err(ChannelError::Closed), &[own]), Err("helper-peer"));

    let error = admission_level(Ok(true), || Err(unavailable()), &[]).expect_err("unnamed mark");
    assert_eq!((error.status, error.kind), (2, "helper-peer"));
    assert!(error.detail.contains("entry service"), "{error}");
}

/// ´test:unit:windows-helper-client-refuses-an-unrecorded-server´
#[test]
fn windows_helper_client_refuses_an_unrecorded_server() {
    let profile = Stage::new().profile();
    let listener = serve_channel(&profile).expect("channel");
    let (pid, start) = own();
    std::thread::scope(|scope| {
        let client = scope.spawn(|| connect_helper(&request_channel(&profile), (pid, start + 1)));
        // The server's side may see the client leave before it is attested.
        let _peer = listener.accept(LONG);
        let error = client.join().expect("client").expect_err("other server");
        assert_eq!((error.status, error.kind), (2, "helper-peer"));
    });
}

/// ´test:unit:windows-helper-client-refuses-malformed-answers´
#[test]
fn windows_helper_client_refuses_malformed_answers() {
    let frame = |channel: u8, length: usize, bytes: &[u8]| {
        let length = u32::try_from(length).expect("length");
        [&[channel], length.to_le_bytes().as_slice(), bytes].concat()
    };
    let profile = Stage::new().profile();
    let listener = serve_channel(&profile).expect("channel");
    let (pid, start) = own();
    for (answer, reason) in [
        (frame(b'O', 2, b"ok"), "status absent"),
        (frame(b'O', 9, b"ok"), "ended its input early"),
        (frame(b'O', FRAME_LIMIT + 1, b""), "frame exceeds"),
        (frame(b'X', 2, b"ok"), "bad status"),
        (frame(b'W', 2, b"ok"), "bad attempt-wall frame"),
        (frame(b'Z', 2, b"ok"), "unknown frame channel"),
    ] {
        let error = std::thread::scope(|scope| {
            let client = scope.spawn(|| {
                let server = connect_helper(&request_channel(&profile), own())?;
                let end = |_| panic!("no wall was sent");
                exchange(server, b"go", &mut Vec::new(), &mut Vec::new(), end)
            });
            let launcher = LauncherIdentity { pid, start };
            let mut peer = next_client(&listener, &Cancellation::by(None), launcher)
                .expect("channel")
                .expect("client");
            assert_eq!(receive_request(&mut peer.incoming).expect("request"), b"go");
            peer.outgoing.write_all(&answer, LONG).expect("answer");
            drop(peer);
            client.join().expect("client").expect_err(reason)
        });
        assert!(error.detail.contains(reason), "{error}");
    }
}

/// ´test:unit:windows-helper-client-knows-the-first-prompt-of-its-run´
#[test]
fn windows_helper_client_knows_the_first_prompt_of_its_run() {
    let stage = Stage::new();
    let prompt = |letter: &str| format!("{FIRST_PROMPT_START}{letter}{FIRST_PROMPT_END}\n");
    let letter = stage.record["plan"]["letter"].as_str().expect("letter");
    let thread = requested_thread(&stage.run_dir, prompt(letter).as_bytes());
    assert_eq!(thread.expect("first prompt"), None);
    let foreign = prompt(r"C:\fixture\other\brief.txt");
    requested_thread(&stage.run_dir, foreign.as_bytes()).expect_err("letter of another run");
}

/// ´test:unit:windows-helper-records-itself-for-a-preparing-run-only´
#[test]
fn windows_helper_records_itself_for_a_preparing_run_only() {
    let mut stage = Stage::new();
    let service = stage.service();
    let error = service.publish_identity("beta").expect_err("other loop");
    assert_eq!(error.kind, "helper-pin");
    assert!(recorded_process(&stage.saved(), "helper").is_none());
    service.publish_identity("alpha").expect("identity");
    assert_eq!(recorded_process(&stage.saved(), "helper"), Some(own()));
    stage.record["phase"] = json!("started");
    stage.save();
    let error = service.publish_identity("alpha").expect_err("started run");
    assert_eq!(error.kind, "helper-pin");
    assert!(recorded_process(&stage.saved(), "helper").is_none());
}

/// The launcher and its helper write into one record while it is held. The second writer
/// reads the record only after the first one has replaced it, so neither entry is lost.
///
/// ´test:unit:windows-held-record-keeps-the-entries-of-both-writers´
#[test]
fn windows_held_record_keeps_the_entries_of_both_writers() {
    let stage = Stage::new();
    let service = stage.service();
    let path = stage.reservation();
    let staged = || {
        let entries = fs::read_dir(&stage.runs).expect("runs root");
        entries
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name.to_string_lossy().ends_with(".tmp"))
            .count()
    };
    let holder = holds::open(&path);
    std::thread::scope(|scope| {
        let launcher = scope.spawn(|| record_helper_parent(&path, 91, 92));
        let helper = scope.spawn(|| service.publish_identity("alpha"));
        let began = Instant::now();
        while staged() == 0 && began.elapsed() < LONG {
            std::thread::sleep(POLL);
        }
        // Time for a second writer that no lock keeps out.
        let mut most = 0;
        for _ in 0..50 {
            most = most.max(staged());
            std::thread::sleep(POLL);
        }
        drop(holder);
        launcher.join().expect("launcher").expect("parent entry");
        helper.join().expect("helper").expect("own entry");
        assert_eq!(most, 1, "one writer at a time");
    });
    let saved = stage.saved();
    assert_eq!(recorded_process(&saved, "helper"), Some(own()));
    assert_eq!(recorded_process(&saved, "helper_parent"), Some((91, 92)));
}

/// A worker that notes whether its end came while the evidence was held.
struct Noted<'a>(Plain, &'a Cell<bool>);

impl Worker for Noted<'_> {
    fn unit(&mut self) -> &mut Unit {
        self.0.unit()
    }

    fn close(self) -> Result<(), LaneError> {
        self.1.set(holds::holding());
        self.0.close()
    }
}

/// The evidence of an earlier round has the same name. The first two refusals belong to
/// the publications before the answer, the later ones to the wait after it.
///
/// ´test:unit:windows-held-evidence-delays-no-withdrawal-and-is-replaced-later´
#[test]
fn windows_held_evidence_delays_no_withdrawal_and_is_replaced_later() {
    let mut stage = Stage::new();
    stage.record["plan"]["attempt_wall_seconds"] = json!(1);
    stage.save();
    let custody = identity_dir(&stage.run_dir).expect("custody");
    let status = file(
        &custody,
        "container-attempt-1.status.json",
        &private(),
        b"{}",
    );
    let closed = Cell::new(false);
    holds::hold(&status, holds::Until::Refused(4));
    let (outcome, answer) = stage.run(b"", &Cancellation::by(None), |_| {
        Ok(Noted(plain(&["ping", "-n", "60", "127.0.0.1"]), &closed))
    });
    let end = outcome.expect("attempt").attempt_wall.expect("wall");
    assert!(closed.get(), "the withdrawal waited for the evidence");
    assert!(!holds::holding());
    assert_eq!(answer.wall, Some(end));
    assert_eq!(stage.evidence()["removal"], json!({"state": "removed"}));
    assert_eq!(
        stage.saved()["rounds"][0]["attempt_end"],
        attempt_wall_record(end)
    );
}

/// The driver waits for the start, so its wait for a held file is short and ends by name.
///
/// ´test:unit:windows-held-start-evidence-starts-no-worker´
#[test]
fn windows_held_start_evidence_starts_no_worker() {
    let stage = Stage::new();
    let custody = identity_dir(&stage.run_dir).expect("custody");
    let start = file(
        &custody,
        "container-attempt-1.start.json",
        &private(),
        b"{}",
    );
    holds::hold(&start, holds::Until::GivenUp(1));
    let (outcome, answer) = stage.run(b"", &Cancellation::by(None), |_| {
        panic!("a worker was started") as Result<Plain, LaneError>
    });
    assert!(!holds::holding());
    assert_eq!(outcome.err().expect("held evidence").kind, "build-publish");
    assert!(answer.status.is_err());
    assert_eq!(stage.saved()["phase"], "preparing");
    assert_eq!(fs::read(&start).expect("old evidence"), b"{}");

    holds::hold(&start, holds::Until::Refused(2));
    let (outcome, _) = stage.run(b"", &Cancellation::by(None), |_| Ok(plain(&["exit", "0"])));
    assert_eq!(outcome.expect("attempt after a short hold").code, 0);
}

/// ´test:unit:windows-helper-command-refuses-other-words´
#[test]
fn windows_helper_command_refuses_other_words() {
    let stage = Stage::new();
    let path = |path: &Path| path.to_str().expect("UTF-8 path").to_owned();
    let (run, home) = (path(&stage.run_dir), path(stage.root.path()));
    let kind = |run: &str, root: &str, rest: &[&str]| {
        let words = [
            "--run-dir",
            run,
            "--owner-home",
            &home,
            "--verified-runs-root",
            root,
        ];
        let words = words.iter().chain(rest).map(|word| (*word).to_owned());
        command(&words.collect::<Vec<_>>())
            .expect_err("refused")
            .kind
    };
    let runs = path(&stage.runs);
    assert_eq!(command(&[]).expect_err("no words").kind, "helper-usage");
    assert_eq!(kind("relative", &runs, &[]), "helper-usage");
    assert_eq!(kind(&run, &runs, &["--other"]), "helper-usage");
    let preflight = ["--preflight-round", "review", "--budget"];
    assert_eq!(kind(&run, &runs, &preflight), "helper-usage");
    let budget = [preflight.as_slice(), &["soon"]].concat();
    assert_eq!(kind(&run, &runs, &budget), "helper-usage");
    assert_eq!(kind(&run, &home, &[]), "helper-pin");
    // The launcher passes a stop event; this test program has none.
    assert_eq!(kind(&run, &runs, &[]), "helper-control");
}

/// ´test:unit:windows-helper-names-each-attempt-unit´
#[test]
fn windows_helper_names_each_attempt_unit() {
    let first = "superloop-lane-alpha-r-attempt-1-attempt-1";
    assert_eq!(attempt_name(first, 1).expect("first"), first);
    assert_eq!(
        attempt_name(first, 3).expect("third"),
        "superloop-lane-alpha-r-attempt-1-attempt-3"
    );
    assert!(attempt_name("superloop-lane-alpha-r", 2).is_err());
}

/// The home of a run names it from its creation, and a helper that ended by force leaves
/// the grants of its attempt. A start gives each planned entry anew.
///
/// ´test:unit:windows-helper-clears-the-granted-objects-before-a-start´
#[test]
fn windows_helper_clears_the_granted_objects_before_a_start() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let run = |name| Principal::for_role("alpha", Role::Run(name)).expect("identity");
    let me = Principal::current().expect("own identity");
    let created = AccessPolicy::owner_and_readers(me.clone(), run("r"));
    let home = folder(root, "home", &created);
    file(&home, "beside", &created, b"kept");
    let shared = AccessPolicy::owner_and_readers(me, run("s"));
    let program = file(root, "program", &shared, b"program");
    let read = |path: &Path| PathGrant {
        path: path.to_owned(),
        rights: Rights::Read,
        reach: Reach::Object,
    };
    let confinement = Confinement {
        profile: run_profile("alpha", "r").expect("profile"),
        network: Network::None,
        grants: vec![read(&home), read(&program), read(&root.join("absent"))],
    };
    let place = |path: &Path| {
        let folder = Dir::open_root(root).expect("folder");
        let name = Path::new(path.file_name().expect("name"));
        let entry = AccessEntry {
            principal: run("r"),
            rights: Rights::Read,
            reach: Reach::Object,
        };
        if path.is_dir() {
            let object = folder.open_dir(name, Access::Manage).expect("object");
            grant(object.as_handle(), entry).map(|_mark| ())
        } else {
            let object = folder.open_file(name, Access::Manage).expect("object");
            grant(object.as_handle(), entry).map(|_mark| ())
        }
    };
    place(&program).expect("grant of an ended helper");
    // The second round finds what the first one placed.
    for _ in 0..2 {
        for path in [&home, &program] {
            let present = place(path).expect_err("present entry");
            assert!(matches!(present, AccessError::EntryPresent), "{present}");
        }
        withdraw_earlier(&run("r"), root, &confinement).expect("withdrawal");
        for path in [&home, &program] {
            place(path).expect("planned entry");
        }
    }
    let held = Dir::open_root(&home).expect("home");
    let kept = held
        .open_file(Path::new("beside"), Access::Manage)
        .expect("file");
    assert_eq!(
        revoke_principal(kept.as_handle(), &run("r")).expect("entries"),
        1
    );
    let object = Dir::open_root(root)
        .expect("folder")
        .open_file(Path::new("program"), Access::Manage)
        .expect("program");
    assert_eq!(
        revoke_principal(object.as_handle(), &run("s")).expect("entries"),
        1
    );
}

/// # Panics
/// Panics if a start runs although its reservation was not written, or if a record of
/// a live process reads as an end.
/// ´test:unit:windows-helper-start-follows-its-reservation´
#[test]
fn windows_helper_start_follows_its_reservation() {
    let fixture = tempfile::tempdir().expect("fixture");
    let path = reservation_path(fixture.path(), "r");
    let (pid, stamp) = own();
    let mut record = json!({
        "schema": 1, "host": "windows", "phase": "preparing", "loop": "alpha", "run": "r",
        "worker_profile": run_profile("alpha", "r").expect("profile"),
        "plan": {"loop": "alpha", "run": "r"},
        "driver_entry_pid": pid, "driver_entry_start": stamp,
    });
    let start = |record: &Value| start_after_reservation(&path, record, || Ok(()));
    assert_eq!(start(&record).expect_err("no record").kind, "helper-pin");
    publish_reservation(&path, &record).expect("record");
    start(&record).expect("written record");
    let saved = read_reservation(&path).expect("record");
    assert_eq!(saved.expect("record")["phase"], "started");
    assert_eq!(
        measured_driver_end(&path, &record).expect("live driver"),
        None
    );

    record["driver_entry_start"] = json!(1);
    publish_reservation(&path, &record).expect("other stamp");
    let end = measured_driver_end(&path, &record).expect("ended driver");
    assert_eq!(end.expect("end")["state"], "absent");
    record["plan"]["run"] = json!("s");
    assert_eq!(start(&record).expect_err("other plan").kind, "helper-pin");
}

/// The number zero never names a recorded process and would read as ended.
///
/// ´test:unit:windows-unknown-launcher-is-neither-gone-nor-admitted´
#[test]
fn windows_unknown_launcher_is_neither_gone_nor_admitted() {
    let launcher = LauncherIdentity { pid: 0, start: 1 };
    assert!(launcher_alive(launcher));
    let error = admit_launcher(launcher, &process_presence).expect_err("unknown");
    assert!(error.detail.contains("cannot be identified"), "{error}");
}

/// Child side of the container test: try what the worker must not reach, then repeat the
/// prompt, so that the attempt shows both.
///
/// The host closes its loopback address to a container in every network form, so that
/// probe does not show the absence of the network capability.
///
/// ´test:unit:windows-helper-contained-child´
#[test]
#[ignore = "the container test of this module starts it"]
fn windows_helper_contained_child() {
    let (Some(foreign), Some(address)) = (std::env::var_os(PROBE), std::env::var_os(LISTENER))
    else {
        return;
    };
    let address = address.to_str().expect("address").parse().expect("address");
    let closed = [
        ("file", fs::read(&foreign).is_err()),
        (
            "folder",
            fs::read_dir(Path::new(&foreign).parent().expect("folder")).is_err(),
        ),
        (
            "loopback",
            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(5)).is_err(),
        ),
    ];
    let mut prompt = String::new();
    io::stdin().read_to_string(&mut prompt).expect("prompt");
    writeln!(io::stdout(), "\n{closed:?} {prompt}").expect("report");
}

/// A worker in a real container carries out one attempt. A file of a neighbouring run and
/// a loopback listener that this process reaches stay closed to it, and its entries are gone
/// afterwards, because a second attempt with the same ones starts.
///
/// ´test:unit:windows-helper-runs-a-contained-attempt´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_helper_runs_a_contained_attempt() {
    let stage = Stage::new();
    let run = format!("helper-{}", std::process::id());
    let profile = run_profile("fixture", &run).expect("profile name");
    let program = stage.root.path().join("program.exe");
    fs::copy(std::env::current_exe().expect("test program"), &program).expect("program");
    let neighbour = folder(stage.root.path(), "neighbour", &private());
    let secret = file(&neighbour, "record", &private(), b"other run");
    let server = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("listener");
    let address = server.local_addr().expect("address");
    std::net::TcpStream::connect_timeout(&address, LONG).expect("reachable outside");
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    let start = |_: Option<&str>| {
        let read = |path: &Path| PathGrant {
            path: path.to_owned(),
            rights: Rights::Read,
            reach: Reach::Object,
        };
        let arguments: [OsString; 4] = [
            format!("{module}::windows_helper_contained_child").into(),
            "--exact".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ];
        let system = std::env::var_os("SystemRoot").expect("system root");
        start_confined(
            StartRecord {
                program: program.clone(),
                arguments: arguments.into(),
                environment: vec![
                    ("SystemRoot".into(), system),
                    (PROBE.into(), secret.clone().into()),
                    (LISTENER.into(), address.to_string().into()),
                ],
                directory: stage.root.path().to_owned(),
                inherited: Vec::new(),
                stdin: Stream::Pipe,
                stdout: Stream::Pipe,
                stderr: Stream::Pipe,
                priority: Priority::Normal,
                limits: Limits::default(),
                stop_event: true,
                name: None,
            },
            &Confinement {
                profile: profile.clone(),
                network: Network::None,
                grants: vec![read(stage.root.path()), read(&program)],
            },
        )
        .map_err(|error| LaneError::operation("container-start", detail(&error)))
    };
    ensure_profile(&profile).expect("profile");
    // Nothing before the removal of the profile ends the test.
    let attempts = [(); 2].map(|()| stage.run(b"go on", &Cancellation::by(None), start));
    remove_profile(&profile).expect("removed profile");
    for (outcome, answer) in attempts {
        assert_eq!(outcome.expect("attempt").code, 0, "{}", answer.errors);
        let expected = r#"[("file", true), ("folder", true), ("loopback", true)] go on"#;
        assert!(answer.output.contains(expected), "{}", answer.output);
    }
    assert_eq!(stage.evidence()["removal"], json!({"state": "removed"}));
}
