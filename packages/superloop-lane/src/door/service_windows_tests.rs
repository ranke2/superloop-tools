//! The service of a completed installation. The marker of a loop needs the entry service
//! and a container needs a confined process, so the parts behind them are called with
//! named values, and the peers of the channel are this process.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_cli_common::platform::channel::{connect, listen};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity};

use super::*;
use crate::door::{RequestGuard, Scope, frame_read_until, restart_probe, transport::Operation};
use crate::engine::run_profile;
use crate::held::{LockFile, LockMode};
use crate::launch::RECORD_HOST;
use crate::pinned::fixtures::{file, folder, image, private, shared};

const LONG: Duration = Duration::from_secs(20);

/// A completed installation below a profile of its own, with a channel of its own.
struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    config: PathBuf,
    program: PathBuf,
    channel: String,
}

impl Fixture {
    fn new(label: &str, boundary: &str) -> Self {
        let root = tempfile::tempdir().expect("fixture");
        // The host's own spelling: a short name is no configured path.
        let resolved = std::fs::canonicalize(root.path()).expect("resolved fixture");
        let home = PathBuf::from(
            resolved
                .to_str()
                .and_then(|text| text.strip_prefix(r"\\?\"))
                .expect("verbatim form"),
        );
        let loops = folder(&folder(&home, ".config", &private()), "loops", &private());
        let config = folder(&loops, "alpha", &private());
        let runs = folder(&home, "runs", &private());
        let sockets = folder(&home, "sockets", &private());
        let mut template = home.clone();
        for name in [".var", "loops", "alpha", "runner-templates", "codex", "one"] {
            template = folder(&template, name, &private());
        }
        let machine = if cfg!(target_arch = "aarch64") {
            0xAA64
        } else {
            0x8664
        };
        let bytes = image(machine, 0x0022);
        let program = file(&home, "door.exe", &private(), &bytes);
        file(
            &loops,
            "registry.toml",
            &private(),
            format!(
                "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = '{boundary}', runs_root = '{}' }}]\n",
                runs.display()
            )
            .as_bytes(),
        );
        file(
            &config,
            "workers.toml",
            &private(),
            format!(
                "vendor_hosts = {{ codex = [] }}\nretention = \"keep\"\ntemplate_dir = '{}'\nentry_bin = '{}'\nsocket_dir = '{}'\n",
                template.display(),
                program.display(),
                sockets.display(),
            )
            .as_bytes(),
        );
        let mut agent = config::parse(
            b"rubric_root = 'D:\\rubric'\nexecutable = 'D:\\programs\\codex.exe'\nmodel = 'fixture'\n",
        )
        .expect("agent configuration");
        for key in ["source", "entry", "loop_home"] {
            agent[key] = json!(r"D:\loops\alpha");
        }
        let channel = format!("superloop-lane-door-test-{}-{label}", std::process::id());
        let generation = json!({
            "schema": 3, "platform": "windows", "phase": "complete", "loop": "alpha",
            "template_dir": template, "stub_sha256": "0", "registered": ["ssh"], "agent": agent,
            "service": {
                "name": "door", "program": program, "arguments": ["alpha"],
                "sha256": crate::build::hex_digest(&bytes), "channel": channel,
                "restart_pause_seconds": 2,
            },
        });
        file(
            &config,
            "door-install-generation.json",
            &private(),
            generation.to_string().as_bytes(),
        );
        Self {
            _root: root,
            home,
            config,
            program,
            channel,
        }
    }

    fn open(&self) -> Result<(Door, Listener), LaneError> {
        Door::open(&self.home, "alpha", &self.program, Boundary::EntryService)
    }

    /// Leave the private record of a run in this phase.
    fn run(&self, run: &str, phase: &str) {
        self.run_with(run, phase, &private());
    }

    fn run_with(&self, run: &str, phase: &str, rule: &AccessPolicy) {
        let record = json!({
            "schema": 1, "host": RECORD_HOST, "phase": phase, "loop": "alpha", "run": run,
            "worker_profile": run_profile("alpha", run).expect("profile"),
            "plan": {"loop": "alpha", "run": run, "backend": "codex"},
        });
        file(
            &self.home.join("runs"),
            &format!(".reservation-{run}.json"),
            rule,
            record.to_string().as_bytes(),
        );
    }
}

fn container(loop_name: &str, run: &str) -> Principal {
    Principal::for_role(loop_name, Role::Run(run)).expect("container")
}

fn registration() -> Registration {
    Registration {
        loop_name: "alpha".into(),
        run: "r".into(),
        worker_uid: 3000,
        loop_uid: 2001,
        scope: Scope::Work,
        mirror_ref: "refs/heads/lane/r".into(),
    }
}

/// The refusal of an operation whose value has no text form.
fn refused_with<T>(result: Result<T, LaneError>) -> (u8, &'static str, String) {
    let error = result.err().expect("refusal");
    (error.status, error.kind, error.detail)
}

/// Neither the owner's level nor a loop whose entry service does not answer starts a
/// service. The program's test shows that nothing is created before.
///
/// ´test:unit:windows-door-service-requires-the-marker-of-its-loop´
#[test]
fn windows_door_service_requires_the_marker_of_its_loop() {
    for boundary in ["owner", "entry-service"] {
        let fixture = Fixture::new(boundary, boundary);
        let (status, kind, detail) = refused_with(require_marker(
            &fixture.home,
            "alpha",
            crate::credential::answers::no,
        ));
        assert_eq!((status, kind), (2, "identity-strength-insufficient"));
        assert!(detail.starts_with("door-service requires"), "{detail}");
    }
}

/// ´test:unit:windows-door-service-runs-as-the-installed-program-only´
#[test]
fn windows_door_service_runs_as_the_installed_program_only() {
    let mut fixture = Fixture::new("program", "entry-service");
    let installed = fixture.program.clone();
    let bytes = std::fs::read(&installed).expect("program");
    // The same bytes in another place, then other bytes in the installed place.
    fixture.program = file(&fixture.home, "copy.exe", &private(), &bytes);
    let expected = (
        2,
        "door-install",
        "service differs from the completed generation".to_owned(),
    );
    assert_eq!(refused_with(fixture.open()), expected);
    fixture.program = installed;
    std::fs::write(&fixture.program, [&bytes[..], b"changed"].concat()).expect("changed program");
    assert_eq!(refused_with(fixture.open()), expected);
    std::fs::write(&fixture.program, &bytes).expect("installed program");
    fixture.open().expect("service of the installation");

    std::fs::remove_file(fixture.config.join("door-install-generation.json")).expect("record");
    let (status, kind, detail) = refused_with(fixture.open());
    assert_eq!((status, kind), (2, "door-install"));
    assert!(detail.contains("run install-door"), "{detail}");
}

/// The second service meets the lock before the channel, and a repetition would meet it
/// again. With the lock free, a foreign server of the name is found by the channel itself,
/// and a later start may succeed.
///
/// ´test:unit:windows-door-service-runs-once´
#[test]
fn windows_door_service_runs_once() {
    let fixture = Fixture::new("once", "entry-service");
    let first = fixture.open().expect("first service");
    let (status, kind, detail) = refused_with(fixture.open());
    assert_eq!((status, kind), (2, "door-socket-busy"));
    assert_eq!(detail, LockError::Busy.to_string());
    // The commands that need an idle door look up the same lock.
    let door = || Dir::open_root(&fixture.home.join(r"sockets\door")).expect("door folder");
    assert!(matches!(hold_idle_door(door()), Err(LockError::Busy)));
    drop(first);
    drop(hold_idle_door(door()).expect("idle door"));

    let _foreign = listen(&fixture.channel, &[]).expect("foreign server");
    let (status, kind, detail) = refused_with(fixture.open());
    assert_eq!((status, kind), (1, "door-socket-busy"));
    assert_ne!(detail, LockError::Busy.to_string());
}

/// A peer that outlives its service may keep the name taken. The next start is then a
/// failure that the supervisor repeats, never a final refusal, and succeeds without the
/// peer.
///
/// ´test:unit:windows-door-service-returns-after-a-peer-that-stayed´
#[test]
fn windows_door_service_returns_after_a_peer_that_stayed() {
    let fixture = Fixture::new("stayed", "entry-service");
    let (door, listener) = fixture.open().expect("first service");
    let peer = connect(&fixture.channel, LONG).expect("peer");
    let served = listener.accept(LONG).expect("door's end");
    drop((served, listener, door));
    if let Err(error) = fixture.open() {
        assert_eq!(
            (error.status, error.kind),
            (1, "door-socket-busy"),
            "{error}"
        );
    }
    drop(peer);
    fixture.open().expect("service without the peer");
}

/// The identity of a process outside every container is no worker, whatever else its
/// token carries, and neither is a container of another account.
///
/// ´test:unit:windows-door-peer-needs-a-container-of-the-owner´
#[test]
fn windows_door_peer_needs_a_container_of_the_owner() {
    let worker = container("alpha", "r");
    let mut peer = TokenIdentity {
        user: Principal::current().expect("owner"),
        container: Some(worker.clone()),
        groups: Vec::new(),
    };
    assert_eq!(confined_peer(&peer).expect("worker"), &worker);
    peer.user = Principal::system().expect("another account");
    let (status, kind, detail) = refused_with(confined_peer(&peer));
    assert_eq!((status, kind), (2, "door-peer"));
    assert!(detail.contains("another account"), "{detail}");
    peer.user = Principal::current().expect("owner");
    peer.container = None;
    peer.groups = vec![worker];
    let (status, kind, detail) = refused_with(confined_peer(&peer));
    assert_eq!((status, kind), (2, "door-peer"));
    assert!(detail.contains("no worker container"), "{detail}");
}

/// ´test:unit:windows-door-peer-gets-the-run-of-its-own-container´
#[test]
fn windows_door_peer_gets_the_run_of_its_own_container() {
    let fixture = Fixture::new("runs", "entry-service");
    for (run, phase) in [("r", "started"), ("s", "started"), ("t", "settled")] {
        fixture.run(run, phase);
    }
    let runs = fixture.home.join("runs");
    let find = |peer: &Principal, probe| peer_run(&runs, "alpha", peer, probe);
    for run in ["r", "s"] {
        assert_eq!(find(&container("alpha", run), None).expect("run"), run);
    }
    // An ended run, a run without a record, and the same run name of another loop.
    for peer in [
        container("alpha", "t"),
        container("alpha", "u"),
        container("beta", "r"),
    ] {
        let (status, kind, _) = refused_with(find(&peer, None));
        assert_eq!((status, kind), (2, "door-peer"));
    }
    // A probe may name a run that is not started, but only the peer's own.
    assert_eq!(
        find(&container("alpha", "t"), Some("t")).expect("probed run"),
        "t"
    );
    let (_, kind, _) = refused_with(find(&container("alpha", "s"), Some("r")));
    assert_eq!(kind, "door-peer");
}

/// A silent container is turned away at once unless a run of this loop has it. The run
/// need not be started, because a shape probe may still name it.
///
/// ´test:unit:windows-door-stranger-is-refused-before-the-read´
#[test]
fn windows_door_stranger_is_refused_before_the_read() {
    let fixture = Fixture::new("stranger", "entry-service");
    fixture.run("t", "settled");
    let (door, listener) = fixture.open().expect("service");
    let serve_as = |container: Principal, silent: bool| {
        let worker = Socket::from(connect(&fixture.channel, LONG).expect("worker's end"));
        let mut stream = Socket::from(listener.accept(LONG).expect("door's end"));
        if !silent {
            worker.shutdown_write().expect("end of input");
        }
        let peer = TokenIdentity {
            user: Principal::current().expect("owner"),
            container: Some(container),
            groups: Vec::new(),
        };
        let start = lifetime::Start::now().expect("clock");
        let began = start.awake;
        let error = serve_peer(&door, &mut stream, &peer, start).expect_err("refused peer");
        (error.to_string(), began.elapsed())
    };
    for stranger in [container("alpha", "u"), container("beta", "t")] {
        let (error, elapsed) = serve_as(stranger, true);
        assert!(error.contains("no run of the loop"), "{error}");
        assert!(elapsed < PEER_DEADLINE / 2, "{elapsed:?}");
    }
    // The container of a run gets as far as the read, which finds the end of input.
    let (error, _) = serve_as(container("alpha", "t"), false);
    assert!(!error.contains("no run of the loop"), "{error}");
}

/// The record of another run that others can open stops every binding, as on Linux.
///
/// ´test:unit:windows-door-peer-is-refused-beside-an-unprotected-record´
#[test]
fn windows_door_peer_is_refused_beside_an_unprotected_record() {
    let fixture = Fixture::new("unprotected", "entry-service");
    fixture.run("r", "started");
    let runs = fixture.home.join("runs");
    let worker = container("alpha", "r");
    peer_run(&runs, "alpha", &worker, None).expect("run");
    fixture.run_with("s", "started", &shared());
    peer_run(&runs, "alpha", &worker, None).expect_err("unprotected record");
}

/// The binding refuses only after it found the run: a peer without one hears the other
/// reason.
///
/// ´test:unit:windows-door-registration-refuses-without-a-worker-number´
#[test]
fn windows_door_registration_refuses_without_a_worker_number() {
    let fixture = Fixture::new("number", "entry-service");
    fixture.run("r", "started");
    let (door, _listener) = fixture.open().expect("service");
    let error = register(&door, &container("alpha", "r"), None).expect_err("named refusal");
    assert_eq!(error.status, 2);
    assert_eq!(
        error.line(),
        "host-unsupported: door-service requires a run record that names its worker"
    );
    let error = register(&door, &container("alpha", "s"), None).expect_err("unknown peer");
    assert_eq!(error.kind, "door-peer");
}

/// This process is no worker, so each connection ends with the refusal, and the service
/// goes on to the next. The silent first peer holds nobody up. A stop ends the loop.
///
/// ´test:unit:windows-door-service-refuses-a-foreign-peer-and-goes-on´
#[test]
fn windows_door_service_refuses_a_foreign_peer_and_goes_on() {
    let fixture = Fixture::new("peers", "entry-service");
    let (door, listener) = fixture.open().expect("service");
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&stop);
    let service = std::thread::spawn(move || {
        serve(&Arc::new(door), &listener, &|| {
            Ok(seen.load(Ordering::Acquire))
        })
    });
    let _silent = connect(&fixture.channel, LONG).expect("silent peer");
    for _ in 0..2 {
        let mut peer = Socket::from(connect(&fixture.channel, LONG).expect("peer"));
        // A service that read first would refuse this silent peer too, but only after
        // its own time limit.
        let reply =
            frame_read_until(&mut peer, Instant::now() + PEER_DEADLINE / 2).expect("refusal");
        assert_eq!(reply["reason"], "door-request-refusal");
        assert_eq!(reply["status"], 125);
        assert_eq!(reply["ref_check"], "not-reached");
        assert!(reply.get("registration").is_none(), "{reply}");
    }
    stop.store(true, Ordering::Release);
    service.join().expect("service").expect("requested stop");
}

/// The door sees that the peer waits for its answer, so the request reaches the route,
/// which this installation lacks. A peer taken for departed would read no final.
///
/// ´test:unit:windows-door-request-of-a-waiting-peer-reaches-the-route´
#[test]
fn windows_door_request_of_a_waiting_peer_reaches_the_route() {
    let fixture = Fixture::new("departure", "entry-service");
    let (door, listener) = fixture.open().expect("service");
    let mut worker = Socket::from(connect(&fixture.channel, LONG).expect("worker's end"));
    let mut stream = Socket::from(listener.accept(LONG).expect("door's end"));
    let request: Value = json!({"schema":2,"argv":[b"fixture"],"deadline_ms":10_000});
    // The refusal reads the rest of the peer's input, so the peer ends it first.
    worker.shutdown_write().expect("end of input");
    let start = lifetime::Start::now().expect("clock");
    serve_registered(&door, &mut stream, &registration(), &request, b"", start)
        .expect("answered request");
    let reply = frame_read_until(&mut worker, Instant::now() + LONG).expect("final");
    assert_eq!(reply["type"], "final");
    assert_eq!(reply["reason"], "door-compute-unregistered");
    assert_eq!(reply["status"], 125);
}

/// A compute call and a git receive run side by side, two of a kind do not, and any other
/// request runs alone. The probe names each held lock.
///
/// ´test:unit:windows-door-admission-locks-exclude-by-class´
#[test]
fn windows_door_admission_locks_exclude_by_class() {
    let fixture = Fixture::new("admission", "entry-service");
    let registration = registration();
    let acquire = |operation| {
        RequestGuard::acquire_operation(&fixture.home, &registration, operation).expect("lock file")
    };
    let probe = || restart_probe(&fixture.home, "alpha").expect("probe");
    assert_eq!(probe()["checked_locks"], 0);

    let compute = acquire(Some(Operation::Compute)).expect("compute call");
    let receive = acquire(Some(Operation::GitReceive)).expect("git receive");
    assert!(acquire(Some(Operation::Compute)).is_none());
    assert!(acquire(None).is_none());
    let busy = probe();
    assert_eq!(busy["status"], "request-in-flight");
    assert_eq!(
        busy["busy_locks"],
        json!([
            "door-admission-3000-compute.lock",
            "door-admission-3000-receive.lock",
            "door-admission-3000.lock"
        ])
    );
    drop((compute, receive));
    let idle = probe();
    assert_eq!(idle["status"], "admission-idle");
    assert_eq!(
        (&idle["busy_locks"], &idle["checked_locks"]),
        (&json!([]), &json!(3))
    );

    let _alone = acquire(None).expect("exclusive request");
    assert!(acquire(Some(Operation::Compute)).is_none());
}

/// A lock file that others can open would let them hold the door up.
///
/// ´test:unit:windows-door-admission-refuses-an-unprotected-lock-file´
#[test]
fn windows_door_admission_refuses_an_unprotected_lock_file() {
    let fixture = Fixture::new("lock-rule", "entry-service");
    file(&fixture.config, "door-admission-3000.lock", &shared(), b"");
    RequestGuard::acquire_operation(&fixture.home, &registration(), None)
        .err()
        .expect("refused lock file");
    let error = restart_probe(&fixture.home, "alpha").expect_err("refused probe");
    assert_eq!((error.status, error.kind), (2, "door-restart-refusal"));
}

/// Waiting requests are counted beside the admission, and the probe does not count them.
///
/// ´test:unit:windows-door-admits-two-waiting-workspace-requests´
#[test]
fn windows_door_admits_two_waiting_workspace_requests() {
    let fixture = Fixture::new("waiting", "entry-service");
    let registration = registration();
    let wait = || {
        crate::door::WorkspaceWaitSlot::acquire(&fixture.home, &registration).expect("slot file")
    };
    let first = wait().expect("first slot");
    let _second = wait().expect("second slot");
    assert!(wait().is_none());
    assert_eq!(
        restart_probe(&fixture.home, "alpha").expect("probe")["checked_locks"],
        0
    );
    drop(first);
    assert!(wait().is_some());
}

/// The folder of the door's lock lists the owner alone, also when the service finds it.
///
/// ´test:unit:windows-door-lock-folder-belongs-to-the-owner-alone´
#[test]
fn windows_door_lock_folder_belongs_to_the_owner_alone() {
    let fixture = Fixture::new("folder", "entry-service");
    let sockets = fixture.home.join("sockets");
    for _ in 0..2 {
        let door = door_folder(&sockets).expect("created, then found");
        crate::held::open_child(
            &Dir::open_root(&sockets).expect("socket folder"),
            "door",
            &Principal::current().expect("owner"),
        )
        .expect("private folder");
        LockFile::open_or_create(
            &door,
            crate::held::DOOR_SERVICE_LOCK,
            &Principal::current().expect("owner"),
        )
        .expect("lock file")
        .try_lock(LockMode::Exclusive)
        .expect("free lock");
    }
    refused_with(door_folder(Path::new(r"sockets")));

    let fixture = Fixture::new("shared-folder", "entry-service");
    let sockets = fixture.home.join("sockets");
    folder(&sockets, "door", &shared());
    let (status, kind, _) = refused_with(door_folder(&sockets));
    assert_eq!((status, kind), (2, "door-install"));
}
