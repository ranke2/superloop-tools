//! The built `supervise` command with real service processes.
//!
//! The services are ignored tests of this program, copied into the fixture's home. A
//! service runs in that home, so its role and its channel name come from files there.
#![cfg(windows)]

use std::cell::Cell;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with};
use superloop_cli_common::platform::channel::{ChannelError, listen};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::process::{ProcessState, process_identity};
use superloop_cli_common::platform::unit::StopSignal;

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
static SEQUENCE: AtomicU32 = AtomicU32::new(0);

/// A home with a supervision record, and the supervisor that the test started in it.
struct Fixture {
    home: tempfile::TempDir,
    supervisor: Option<Child>,
}

impl Fixture {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("home");
        fs::create_dir_all(home.path().join(r".config\loops\alpha")).expect("configuration");
        fs::create_dir(home.path().join("bin")).expect("program folder");
        Self {
            home,
            supervisor: None,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    fn write_record(&self, services: &[Value]) {
        let record = json!({"schema": 1, "loop": "alpha", "services": services});
        fs::write(
            self.path(r".config\loops\alpha\lane-services.json"),
            record.to_string(),
        )
        .expect("record");
    }

    /// Give a stand-in its role and return its entry in the record.
    fn stand_in(&self, name: &str, role: &str) -> Value {
        let program = self.path(r"bin\service.exe");
        if !program.exists() {
            fs::copy(std::env::current_exe().expect("test program"), &program)
                .expect("service program");
        }
        let channel = format!(
            "superloop-lane-test-{}-{}-{name}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        fs::write(self.path(&format!("{name}.role")), role).expect("role");
        fs::write(self.path(&format!("{name}.channel")), &channel).expect("channel name");
        let test = format!("stand_in_{name}");
        service(name, &program, &["--exact", &test, "--ignored"], &channel)
    }

    fn command(&self, action: &str) -> Command {
        let mut command = Command::new(LANE);
        command
            .args(["supervise", action, "alpha"])
            .env("USERPROFILE", self.home.path())
            .stdin(Stdio::null());
        command
    }

    fn ask(&self, action: &str) -> Output {
        self.command(action).output().expect("lane entry")
    }

    fn status(&self) -> Value {
        report(&self.ask("status"))
    }

    fn start(&mut self) {
        let file = |name| File::create(self.path(name)).expect("output file");
        let child = self
            .command("start")
            .stdout(file("stdout"))
            .stderr(file("stderr"))
            .spawn()
            .expect("supervisor");
        self.supervisor = Some(child);
    }

    /// Wait for the supervisor's own end and return its status and outputs.
    fn finish(&mut self) -> (Option<i32>, String, String) {
        let mut child = self.supervisor.take().expect("started supervisor");
        let begun = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("supervisor status") {
                break status;
            }
            if begun.elapsed() > PATIENCE {
                drop(child.kill());
                panic!("the supervisor does not end: {}", self.read("stderr"));
            }
            thread::sleep(POLL);
        };
        (status.code(), self.read("stdout"), self.read("stderr"))
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    fn events(&self) -> Vec<String> {
        self.read("events").lines().map(str::to_owned).collect()
    }

    fn wait_for(&self, what: &str, reached: impl Fn(&Self) -> bool) {
        let begun = Instant::now();
        while !reached(self) {
            assert!(
                begun.elapsed() < PATIENCE,
                "{what} not reached: {:?} {}",
                self.events(),
                self.read("stderr")
            );
            thread::sleep(POLL);
        }
    }

    fn wait_ready(&self) -> Value {
        self.wait_for("ready", |fixture| fixture.status()["state"] == "ready");
        self.status()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.supervisor.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}

fn service(name: &str, program: &Path, arguments: &[&str], channel: &str) -> Value {
    let digest = Sha256::digest(fs::read(program).expect("program"))
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").expect("digest text");
            text
        });
    json!({
        "name": name,
        "program": program,
        "arguments": arguments,
        "sha256": digest,
        "channel": channel,
        "restart_pause_seconds": 1,
    })
}

fn report(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("one report")
}

fn refusal(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    String::from_utf8(output.stderr.clone()).expect("UTF-8 refusal")
}

fn is_live(process: &Value) -> bool {
    let id = u32::try_from(process["id"].as_u64().expect("identifier")).expect("identifier");
    match process_identity(id) {
        ProcessState::Live(stamp) => Some(stamp.as_raw()) == process["stamp"].as_u64(),
        ProcessState::Dead => false,
        ProcessState::Unknown(reason) => panic!("process {id}: {reason}"),
    }
}

fn count(events: &[String], event: &str) -> usize {
    events.iter().filter(|found| *found == event).count()
}

/// Start a process that outlives every test, and record it for the test.
fn start_descendant(name: &str) -> Child {
    let child = Command::new(std::env::current_exe().expect("own program"))
        .args(["--exact", "stand_in_descendant", "--ignored"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("descendant");
    let ProcessState::Live(stamp) = process_identity(child.id()) else {
        panic!("the descendant runs");
    };
    let process = json!({"id": child.id(), "stamp": stamp.as_raw()});
    fs::write(format!("{name}.descendant"), process.to_string()).expect("descendant record");
    child
}

/// Play one service in the current directory. The role `serve` accepts late, so that
/// an unordered start would show; `fail` ends at once; `mute` never serves its channel;
/// `stubborn` serves it, starts a descendant and ignores the stop event.
fn play(name: &str) {
    let note = |event: &str| {
        let mut events = OpenOptions::new()
            .create(true)
            .append(true)
            .open("events")
            .expect("event file");
        events
            .write_all(format!("{name} {event}\n").as_bytes())
            .expect("event");
    };
    note("start");
    let role = fs::read_to_string(format!("{name}.role")).expect("role");
    assert_ne!(role, "fail", "the role asks for a failure");
    thread::sleep(Duration::from_millis(500));
    let channel = fs::read_to_string(format!("{name}.channel")).expect("channel name");
    let stop = StopSignal::from_environment()
        .expect("readable stop event")
        .expect("a stop event");
    if role == "mute" {
        while !stop.wait(POLL).expect("stop event") {}
        return;
    }
    let mut descendant = (role == "stubborn").then(|| start_descendant(name));
    // Before the channel, because the next service can start as soon as it exists.
    note("serve");
    let listener = listen(&channel, &[]).expect("channel");
    let order = Path::new(name).with_extension("fail");
    while descendant.as_mut().map_or_else(
        || !stop.wait(Duration::ZERO).expect("stop event"),
        |child| child.try_wait().expect("descendant").is_none(),
    ) {
        drop(listener.accept(POLL));
        if order.exists() {
            fs::remove_file(&order).expect("consumed order");
            panic!("the test asks for a failure");
        }
    }
    note("stop");
}

/// ´test:integration:stand-in-proxy´
#[test]
#[ignore = "a service of the supervised tests"]
fn stand_in_proxy() {
    play("proxy");
}

/// ´test:integration:stand-in-door´
#[test]
#[ignore = "a service of the supervised tests"]
fn stand_in_door() {
    play("door");
}

/// ´test:integration:stand-in-descendant´
#[test]
#[ignore = "a descendant of a supervised service"]
fn stand_in_descendant() {
    thread::sleep(PATIENCE * 2);
}

/// The door starts after the proxy accepts, a second supervisor is refused, and a stop
/// returns when both have ended by themselves, the door first.
///
/// ´test:integration:windows-supervise-orders-start-and-stop´
#[test]
fn windows_supervise_orders_start_and_stop() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[
        fixture.stand_in("proxy", "serve"),
        fixture.stand_in("door", "serve"),
    ]);
    fixture.start();
    let ready = fixture.wait_ready();
    let started = ["proxy start", "proxy serve", "door start", "door serve"];
    assert_eq!(fixture.events(), started);

    let second = refusal(&fixture.ask("start"));
    assert!(second.starts_with("supervise-busy: "), "{second}");
    assert!(
        second.contains(&ready["supervisor"]["id"].to_string()),
        "{second}"
    );
    assert_eq!(fixture.status(), ready, "the refused start changed nothing");

    let stopped = report(&fixture.ask("stop"));
    assert_eq!(stopped["changed"], true);
    for service in ready["services"].as_array().expect("services") {
        assert!(!is_live(&service["process"]), "{service}");
    }
    assert_eq!(fixture.events()[4..], ["door stop", "proxy stop"]);
    let (code, stdout, stderr) = fixture.finish();
    assert_eq!(code, Some(0), "{stderr}");
    let own: Value = serde_json::from_str(&stdout).expect("only the report");
    assert_eq!(own["command"], "supervise start");
    assert_eq!(fixture.status()["state"], "stopped");
    assert_eq!(report(&fixture.ask("stop"))["changed"], false);
}

/// The door ends with a failed proxy and starts again after the proxy accepts again.
///
/// ´test:integration:windows-supervise-ends-the-door-with-the-proxy´
#[test]
fn windows_supervise_ends_the_door_with_the_proxy() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[
        fixture.stand_in("proxy", "serve"),
        fixture.stand_in("door", "serve"),
    ]);
    fixture.start();
    let before = fixture.wait_ready();
    fs::write(fixture.path("proxy.fail"), "").expect("order");
    fixture.wait_for("second start", |fixture| {
        count(&fixture.events(), "door serve") == 2
    });
    assert_eq!(
        fixture.events()[4..],
        [
            "door stop",
            "proxy start",
            "proxy serve",
            "door start",
            "door serve"
        ]
    );
    let after = fixture.wait_ready();
    assert_eq!(before["supervisor"], after["supervisor"]);
    for index in 0..2 {
        assert_ne!(
            before["services"][index]["process"],
            after["services"][index]["process"]
        );
    }
    assert_eq!(report(&fixture.ask("stop"))["changed"], true);
    assert_eq!(fixture.finish().0, Some(0));
}

/// A killed supervisor takes its services along, its ready state no longer counts, and
/// its lock is free for the next one.
///
/// ´test:integration:windows-supervise-hard-end-leaves-no-service´
#[test]
fn windows_supervise_hard_end_leaves_no_service() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[fixture.stand_in("proxy", "serve")]);
    fixture.start();
    let ready = fixture.wait_ready();
    let proxy = &ready["services"][0]["process"];
    assert!(is_live(proxy));
    let mut child = fixture.supervisor.take().expect("supervisor");
    child.kill().expect("hard end");
    child.wait().expect("ended supervisor");
    fixture.wait_for("end of the service", |_| !is_live(proxy));
    assert_eq!(count(&fixture.events(), "proxy stop"), 0);
    let status = fixture.status();
    assert_eq!(status["state"], "stopped");
    assert_eq!(status["supervisor"], Value::Null);
    assert_eq!(report(&fixture.ask("stop"))["changed"], false);

    fixture.start();
    let next = fixture.wait_ready();
    assert_ne!(next["supervisor"], ready["supervisor"]);
    assert_eq!(report(&fixture.ask("stop"))["changed"], true);
    assert_eq!(fixture.finish().0, Some(0));
}

/// The built door service refuses on this host with status 2, and is started once.
///
/// ´test:integration:windows-supervise-does-not-restart-status-two´
#[test]
fn windows_supervise_does_not_restart_status_two() {
    let mut fixture = Fixture::new();
    let program = fixture.path(r"bin\door.exe");
    fs::copy(env!("CARGO_BIN_EXE_superloop-lane-door-service"), &program).expect("door program");
    fixture.write_record(&[service(
        "door",
        &program,
        &["alpha"],
        "superloop-lane-test-refusing-door",
    )]);
    fixture.start();
    let (code, stdout, stderr) = fixture.finish();
    assert_eq!((code, stdout.as_str()), (Some(1), ""), "{stderr}");
    assert_eq!(stderr.matches("state=starting").count(), 1, "{stderr}");
    assert!(
        stderr.contains("supervise-service: door refused"),
        "{stderr}"
    );
    let status = fixture.status();
    assert_eq!(status["state"], "failed");
    let detail = status["detail"].as_str().expect("cause");
    assert!(detail.contains("status 2"), "{detail}");
}

/// ´test:integration:windows-supervise-gives-a-failing-service-up´
#[test]
fn windows_supervise_gives_a_failing_service_up() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[
        fixture.stand_in("proxy", "fail"),
        fixture.stand_in("door", "serve"),
    ]);
    fixture.start();
    let (code, _, stderr) = fixture.finish();
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("proxy failed repeatedly"), "{stderr}");
    assert_eq!(fixture.events(), ["proxy start"; 5]);
}

/// A program that differs from the record does not start; the recorded one does.
///
/// ´test:integration:windows-supervise-refuses-a-changed-program´
#[test]
fn windows_supervise_refuses_a_changed_program() {
    let mut fixture = Fixture::new();
    let entry = fixture.stand_in("proxy", "serve");
    fixture.write_record(&[entry]);
    let program = fixture.path(r"bin\service.exe");
    let original = fs::metadata(&program).expect("program").len();
    let append = OpenOptions::new().append(true).open(&program);
    append
        .expect("program")
        .write_all(b"changed")
        .expect("changed program");
    let refused = refusal(&fixture.ask("start"));
    assert!(refused.contains("supervise-program: "), "{refused}");
    assert!(refused.contains("the record names"), "{refused}");
    assert_eq!(fixture.events(), [""; 0]);

    let restored = OpenOptions::new().write(true).open(&program);
    restored
        .expect("program")
        .set_len(original)
        .expect("restored program");
    fixture.start();
    fixture.wait_ready();
    assert_eq!(report(&fixture.ask("stop"))["changed"], true);
}

/// ´test:integration:windows-supervise-without-a-record-creates-nothing´
#[test]
fn windows_supervise_without_a_record_creates_nothing() {
    let fixture = Fixture::new();
    let refused = refusal(&fixture.ask("start"));
    assert!(refused.starts_with("supervise-record: "), "{refused}");
    assert_eq!(fixture.status()["state"], "stopped");
    assert_eq!(report(&fixture.ask("stop"))["changed"], false);
    assert!(!fixture.path(".local").exists());
}

/// A foreign process on the proxy's channel does not make the proxy ready.
///
/// ´test:integration:windows-supervise-ignores-a-foreign-channel-server´
#[test]
fn windows_supervise_ignores_a_foreign_channel_server() {
    let mut fixture = Fixture::new();
    let proxy = fixture.stand_in("proxy", "mute");
    let listener =
        listen(proxy["channel"].as_str().expect("channel name"), &[]).expect("foreign server");
    fixture.write_record(&[proxy, fixture.stand_in("door", "serve")]);
    fixture.start();
    let probes = Cell::new(0);
    fixture.wait_for("three probes", |fixture| {
        assert_eq!(count(&fixture.events(), "door start"), 0);
        match listener.accept(POLL) {
            Err(ChannelError::Timeout(_)) => {}
            // A probe that has already left can no longer be attested.
            Ok(_) | Err(ChannelError::PeerNotAttested(_)) => probes.set(probes.get() + 1),
            Err(error) => panic!("foreign server: {error}"),
        }
        probes.get() == 3
    });
    assert_eq!(fixture.status()["state"], "starting");
    assert_eq!(fixture.events(), ["proxy start"]);
    assert_eq!(report(&fixture.ask("stop"))["changed"], true);
    assert_eq!(fixture.finish().0, Some(0));
}

/// A stop returns after the forced end of a service that ignores it, and of the
/// service's descendant.
///
/// ´test:integration:windows-supervise-kills-what-ignores-the-stop´
#[test]
fn windows_supervise_kills_what_ignores_the_stop() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[fixture.stand_in("proxy", "stubborn")]);
    fixture.start();
    let ready = fixture.wait_ready();
    let proxy = &ready["services"][0]["process"];
    let descendant: Value =
        serde_json::from_str(&fixture.read("proxy.descendant")).expect("descendant record");
    assert!(is_live(proxy) && is_live(&descendant));
    assert_eq!(report(&fixture.ask("stop"))["changed"], true);
    assert!(!is_live(proxy), "{proxy}");
    assert!(!is_live(&descendant), "{descendant}");
    assert_eq!(count(&fixture.events(), "proxy stop"), 0);
    assert_eq!(fixture.finish().0, Some(0));
}

/// The lane is not ready while a door that ignores the stop outlives its proxy.
///
/// ´test:integration:windows-supervise-is-not-ready-while-services-end´
#[test]
fn windows_supervise_is_not_ready_while_services_end() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[
        fixture.stand_in("proxy", "serve"),
        fixture.stand_in("door", "stubborn"),
    ]);
    fixture.start();
    let ready = fixture.wait_ready();
    let door = &ready["services"][1]["process"];
    fs::write(fixture.path("proxy.fail"), "").expect("order");
    fixture.wait_for("end of readiness", |fixture| {
        fixture.status()["state"] != "ready"
    });
    let status = fixture.status();
    assert!(is_live(door), "the change came only after the end");
    assert_eq!(status["state"], "starting");
    assert_eq!(status["services"][1]["state"], "ending");
    let mut child = fixture.supervisor.take().expect("supervisor");
    child.kill().expect("hard end");
    child.wait().expect("ended supervisor");
    fixture.wait_for("end of the door", |_| !is_live(door));
}

/// A program file that another process holds at a restart delays the service and does
/// not end the supervisor.
///
/// ´test:integration:windows-supervise-repeats-a-start-that-the-host-refused´
#[test]
fn windows_supervise_repeats_a_start_that_the_host_refused() {
    let mut fixture = Fixture::new();
    fixture.write_record(&[fixture.stand_in("proxy", "serve")]);
    fixture.start();
    fixture.wait_ready();
    fs::write(fixture.path("proxy.fail"), "").expect("order");
    // The host refuses the writer while the program runs. The pause before the restart
    // leaves it a second.
    let begun = Instant::now();
    let writer = loop {
        let opened = OpenOptions::new()
            .write(true)
            .open(fixture.path(r"bin\service.exe"));
        if let Ok(writer) = opened {
            break writer;
        }
        assert!(begun.elapsed() < PATIENCE, "the program stays in use");
        thread::sleep(Duration::from_millis(5));
    };
    fixture.wait_for("refused start", |fixture| {
        fixture.read("stderr").contains("supervise-program: ")
    });
    drop(writer);
    fixture.wait_for("second start", |fixture| {
        count(&fixture.events(), "proxy serve") == 2
    });
    fixture.wait_ready();
    assert_eq!(report(&fixture.ask("stop"))["changed"], true);
    assert_eq!(fixture.finish().0, Some(0));
}

/// A program does not start from a folder that others can write, nor from a private
/// folder below one.
///
/// ´test:integration:windows-supervise-refuses-a-program-that-others-can-replace´
#[test]
fn windows_supervise_refuses_a_program_that_others_can_replace() {
    let fixture = Fixture::new();
    let owner = Principal::current().expect("own identity");
    // A container identity that the test derives and never creates.
    let stranger = Principal::for_role("fixture", Role::Run("one")).expect("derived identity");
    let home = Dir::open_root(fixture.home.path()).expect("held home");
    let private = AccessPolicy::owner_only(owner.clone()).for_subtree();
    let shared = create_dir_with(
        &home,
        "shared".as_ref(),
        &AccessPolicy::drop_box(owner, stranger),
    )
    .expect("shared folder");
    drop(create_dir_with(&shared, "own".as_ref(), &private).expect("private folder"));
    for program in [r"shared\service.exe", r"shared\own\service.exe"] {
        let program = fixture.path(program);
        fs::copy(std::env::current_exe().expect("test program"), &program)
            .expect("service program");
        fixture.write_record(&[service(
            "proxy",
            &program,
            &["--exact", "stand_in_proxy", "--ignored"],
            "superloop-lane-test-replaceable-program",
        )]);
        let refused = refusal(&fixture.ask("start"));
        assert!(refused.contains("supervise-program: "), "{refused}");
        assert!(
            refused.contains(r"\shared: untrusted-replacer"),
            "{refused}"
        );
        assert_eq!(fixture.events(), [""; 0]);
    }
}
