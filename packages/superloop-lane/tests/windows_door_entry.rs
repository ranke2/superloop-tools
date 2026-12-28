//! The door's programs and its transport between real processes.
//!
//! The worker and the node are ignored tests of this program, started in the fixture's
//! folder. Both are the owner's processes without a container. What depends on two
//! identities is an ignored test that names what it needs and counts as not executed.
#![cfg(windows)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use superloop_cli_common::platform::channel::{
    ChannelError, Connection, Listener, connect, listen,
};
use superloop_cli_common::platform::identity::{
    Principal, Role, Strength, TokenIdentity, require_strength,
};
use superloop_cli_common::platform::process::{
    ProcessState, process_identity, program_files_directory,
};
use superloop_lane::door_peer::PeerStream;
use superloop_lane::route_child::{RouteChild, RouteCommand};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const DOOR: &str = env!("CARGO_BIN_EXE_superloop-lane-door-service");
const DOOR_SSH: &str = env!("CARGO_BIN_EXE_superloop-lane-door-ssh");
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// Larger than one buffer of the channel, so that a lost part shows.
const REQUEST_BYTES: usize = 200_000;
/// The test harness writes its own lines around the node's answer.
const ANSWER: (&str, &str) = ("<answer>", "</answer>");

/// Run one start of a process at a time. A child of [`Command`] inherits every handle that
/// is inheritable at that moment, also the pipe ends of a node that starts meanwhile.
fn in_turn<T>(start: impl FnOnce() -> T) -> T {
    static STARTS: Mutex<()> = Mutex::new(());
    let _turn = STARTS.lock().unwrap_or_else(PoisonError::into_inner);
    start()
}

/// Whether this machine has the installed entry program. The host names the program folder,
/// and no environment hides it, so a case that rests on its absence is left out here.
fn installed() -> bool {
    let programs = program_files_directory().expect("program folder");
    programs
        .join(r"superloop-entry\superloop-entry.exe")
        .exists()
}

/// A folder with a channel name of its own, and the test's end of that channel.
struct Fixture {
    root: tempfile::TempDir,
    listener: Listener,
}

impl Fixture {
    fn new(label: &str) -> Self {
        Self::serving(&format!(
            "superloop-lane-test-{}-{label}",
            std::process::id()
        ))
    }

    fn serving(channel: &str) -> Self {
        let root = tempfile::tempdir().expect("fixture");
        fs::write(root.path().join("channel"), channel).expect("channel name");
        Self {
            root,
            listener: listen(channel, &[]).expect("channel"),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    /// Start the worker and accept its connection.
    fn worker(&self) -> (Worker, Connection) {
        let worker = in_turn(|| {
            Command::new(std::env::current_exe().expect("own program"))
                .args(["--exact", "windows_door_stand_in_worker", "--ignored"])
                .current_dir(self.root.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
        });
        let worker = Worker(worker.expect("worker"));
        let connection = self.listener.accept(PATIENCE).expect("worker's connection");
        (worker, connection)
    }

    /// Start the node as the door starts a route.
    fn node(&self) -> RouteChild {
        let system = std::env::var_os("SystemRoot").expect("system folder");
        let command = RouteCommand {
            program: std::env::current_exe().expect("own program"),
            arguments: [
                "--exact",
                "windows_door_stand_in_node",
                "--ignored",
                "--nocapture",
            ]
            .map(OsString::from)
            .to_vec(),
            environment: vec![("SystemRoot".into(), system)],
            directory: self.root.path().to_owned(),
        };
        in_turn(|| RouteChild::spawn(command)).expect("node")
    }
}

/// A process that does not outlive the test.
struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// Read until the end of a stream.
fn read_all(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        match read(&mut buffer).expect("stream") {
            0 => return bytes,
            count => bytes.extend_from_slice(&buffer[..count]),
        }
    }
}

fn wait_for(what: &str, reached: impl Fn() -> bool) {
    let begun = Instant::now();
    while !reached() {
        assert!(begun.elapsed() < PATIENCE, "{what} not reached");
        thread::sleep(POLL);
    }
}

fn request() -> Vec<u8> {
    (b'a'..=b'z').cycle().take(REQUEST_BYTES).collect()
}

/// Send the request, end this direction, and keep the answer. With the file `stay` the
/// worker keeps the connection open without reading until the test ends it.
///
/// ´test:integration:windows-door-stand-in-worker´
#[test]
#[ignore = "the worker of the transport tests"]
fn windows_door_stand_in_worker() {
    let channel = fs::read_to_string("channel").expect("channel name");
    let stream = PeerStream::from(connect(&channel, PATIENCE).expect("door"));
    stream.write_all(&request(), PATIENCE).expect("request");
    stream.shutdown_write().expect("end of the request");
    if Path::new("stay").exists() {
        thread::sleep(PATIENCE * 2);
        return;
    }
    let answer = read_all(|buffer| stream.read(buffer, PATIENCE));
    fs::write("answer", answer).expect("kept answer");
}

/// Answer the whole input in upper case. With the file `stay` the node then runs on.
///
/// ´test:integration:windows-door-stand-in-node´
#[test]
#[ignore = "the node of the transport tests"]
fn windows_door_stand_in_node() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).expect("request");
    input.make_ascii_uppercase();
    let mut output = io::stdout().lock();
    for part in [ANSWER.0.as_bytes(), &input, ANSWER.1.as_bytes()] {
        output.write_all(part).expect("answer");
    }
    output.flush().expect("answer");
    drop(output);
    if Path::new("stay").exists() {
        thread::sleep(PATIENCE * 2);
    }
}

/// The parts that the door uses carry a request from one process to another and its
/// answer back. The judgement of a registered worker is not part of this path.
///
/// ´test:integration:windows-door-transport-carries-a-request-to-the-node-and-back´
#[test]
fn windows_door_transport_carries_a_request_to_the_node_and_back() {
    let fixture = Fixture::new("round-trip");
    let (mut worker, connection) = fixture.worker();
    let stream = PeerStream::from(connection);
    let peer = stream.attested();
    assert_eq!(peer.process_id, worker.0.id());
    assert!(
        matches!(process_identity(worker.0.id()), ProcessState::Live(stamp) if stamp == peer.stamp)
    );
    // This is why the door refuses the same process: no container confines it.
    assert_eq!(peer.token.container, None);

    let received = read_all(|buffer| stream.read(buffer, PATIENCE));
    assert_eq!(received, request());
    let mut node = fixture.node();
    let mut input = node.input.take().expect("node input");
    input.write_all(&received, PATIENCE).expect("node request");
    drop(input);
    let mut output = node.output.take().expect("node output");
    let answer = read_all(|buffer| output.read(buffer, PATIENCE));
    stream.write_all(&answer, PATIENCE).expect("answer");
    drop(stream);

    assert!(worker.0.wait().expect("worker").success());
    let kept = fs::read_to_string(fixture.path("answer")).expect("kept answer");
    let (_, rest) = kept.split_once(ANSWER.0).expect("start of the answer");
    let (body, _) = rest.split_once(ANSWER.1).expect("end of the answer");
    assert_eq!(body.as_bytes(), request().to_ascii_uppercase());
    wait_for("end of the node", || node.is_empty().expect("node unit"));
}

/// At the channel of the platform layer, the end of the worker's request is no departure
/// and its hard end is one. Neither touches the node that still runs, so the test ends it.
/// How the door judges a departure is not part of this path.
///
/// ´test:integration:windows-door-channel-tells-a-finished-request-from-a-dead-worker´
#[test]
fn windows_door_channel_tells_a_finished_request_from_a_dead_worker() {
    let fixture = Fixture::new("departure");
    fs::write(fixture.path("stay"), "").expect("order");
    let (mut worker, mut connection) = fixture.worker();
    let received = read_all(|buffer| {
        connection
            .incoming
            .read(buffer, PATIENCE)
            .map_err(io::Error::other)
    });
    assert_eq!(received, request());
    assert!(!connection.outgoing.peer_gone().expect("waiting worker"));

    let mut node = fixture.node();
    drop(node.input.take());
    let mut output = node.output.take().expect("node output");
    let mut answer = Vec::new();
    while !String::from_utf8_lossy(&answer).contains(ANSWER.1) {
        let mut buffer = [0; 256];
        let count = output.read(&mut buffer, PATIENCE).expect("node answer");
        assert_ne!(count, 0, "the node ended early");
        answer.extend_from_slice(&buffer[..count]);
    }
    assert!(!node.is_empty().expect("node unit"));

    worker.0.kill().expect("hard end");
    worker.0.wait().expect("ended worker");
    wait_for("departure", || {
        connection.outgoing.peer_gone().expect("departed worker")
    });
    node.kill_all().expect("end of the node");
    wait_for("end of the node", || node.is_empty().expect("node unit"));
}

/// Every path below a folder.
fn listing(root: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(root).expect("listing") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("type").is_dir() {
            found.extend(listing(&entry.path()));
        }
        found.insert(entry.path());
    }
    found
}

/// A process of the owner's account serves the name of the loop's door first. Without the
/// entry service the door service refuses before it asks for that name, connects to nobody
/// and creates no lock.
///
/// The door client is not told a loop here, so its part shows only that it refuses before
/// it changes the profile, not that it would recognize a foreign server.
///
/// ´test:integration:windows-door-programs-refuse-beside-a-foreign-server´
#[test]
fn windows_door_programs_refuse_beside_a_foreign_server() {
    let name = format!("test-{}", std::process::id());
    let fixture = Fixture::serving(&format!("superloop-lane-door-{name}"));
    let home = fixture.root.path();
    let loops = home.join(r".config\loops");
    fs::create_dir_all(loops.join(&name)).expect("configuration");
    let folder = |name: &str| {
        fs::create_dir(home.join(name)).expect("folder");
        home.join(name).display().to_string()
    };
    fs::write(
        loops.join("registry.toml"),
        format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = '{name}', launch = 'work', boundary = 'entry-service', runs_root = '{}' }}]\n",
            folder("runs")
        ),
    )
    .expect("registry");
    fs::write(
        loops.join(&name).join("workers.toml"),
        format!(
            "vendor_hosts = {{ codex = [] }}\nretention = \"keep\"\nsocket_dir = '{}'\n",
            folder("sockets")
        ),
    )
    .expect("settings");
    let before = listing(home);
    let refuses = |command: &mut Command, refusal: &str| {
        command
            .current_dir(home)
            .env("USERPROFILE", home)
            .env("ProgramFiles", home)
            // The host copies this value over the other one at every start.
            .env("ProgramW6432", home)
            .env_remove("ENTER_LOOP_REGISTRY")
            .stdin(Stdio::null());
        let output = in_turn(|| command.output()).expect("built program");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        // A line about the host priority can come first.
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(
            text.lines().any(|line| line.starts_with(refusal)),
            "{refusal}{text}"
        );
        assert_eq!(listing(home), before, "{refusal}");
    };
    if !installed() {
        refuses(
            Command::new(DOOR).arg(&name),
            "identity-strength-insufficient: door-service requires the entry service",
        );
        assert!(matches!(
            fixture.listener.accept(Duration::ZERO),
            Err(ChannelError::Timeout(_))
        ));
    }
    refuses(
        Command::new(DOOR_SSH).args(["node", "true"]),
        "host-unsupported: ",
    );
}

/// The profile of a completed door installation, which only its owner can provide.
fn installed_home() -> PathBuf {
    std::env::var_os("SUPERLOOP_TEST_DOOR_HOME")
        .expect("name the profile of an installed door in SUPERLOOP_TEST_DOOR_HOME")
        .into()
}

/// Start the installed lane of the loop `alpha` and wait until it is ready.
fn installed_lane(home: &Path) -> Worker {
    let lane = |action: &str| {
        let mut command = Command::new(LANE);
        command
            .args(["supervise", action, "alpha"])
            .env("USERPROFILE", home)
            .stdin(Stdio::null());
        command
    };
    let supervisor = Worker(in_turn(|| lane("start").spawn()).expect("supervisor"));
    wait_for("ready lane", || {
        let output = in_turn(|| lane("status").output()).expect("lane entry");
        serde_json::from_slice::<Value>(&output.stdout)
            .is_ok_and(|status| status["state"] == "ready")
    });
    supervisor
}

/// The recorded door service.
fn installed_door(home: &Path) -> Value {
    let record = fs::read(home.join(r".config\loops\alpha\lane-services.json")).expect("record");
    let record: Value = serde_json::from_slice(&record).expect("JSON record");
    record["services"]
        .as_array()
        .expect("services")
        .iter()
        .find(|service| service["name"] == "door")
        .expect("door service")
        .clone()
}

/// The supervisor and the service admit the owner only, so this process must not have
/// entered a loop. The service itself needs a host that can name the loop's marker.
///
/// ´test:integration:windows-door-installed-service-runs-once-and-refuses-strangers´
#[test]
#[ignore = "requires an installed entry service, the profile of an installed door, and an owner's process that entered no loop"]
fn windows_door_installed_service_runs_once_and_refuses_strangers() {
    require_strength("door-service", &[Strength::Owner]).expect("a process that entered no loop");
    Principal::for_role("alpha", Role::Loop).expect("the marker of the loop alpha");
    let home = installed_home();
    let _supervisor = installed_lane(&home);
    let door = installed_door(&home);
    let program = door["program"].as_str().expect("door program");
    let second = in_turn(|| {
        Command::new(program)
            .arg("alpha")
            .env("USERPROFILE", &home)
            .output()
    })
    .expect("second service");
    assert_eq!(second.status.code(), Some(2), "{second:?}");
    let text = String::from_utf8(second.stderr).expect("UTF-8 refusal");
    assert!(text.contains("door-socket-busy: "), "{text}");

    // This process has no container, so it is turned away without a request.
    let channel = door["channel"].as_str().expect("door channel");
    let mut stranger = connect(channel, PATIENCE).expect("first service");
    let answer = read_all(|buffer| {
        stranger
            .incoming
            .read(buffer, PATIENCE)
            .map_err(io::Error::other)
    });
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.contains("door-request-refusal"), "{answer}");
}

/// The case with two identities: a worker in the container of its run asks the installed
/// door, and the registered node answers.
///
/// ´test:integration:windows-door-confined-worker-reaches-the-node´
#[test]
#[ignore = "requires the entry service, a ready door with a registered node, and the container of a run"]
fn windows_door_confined_worker_reaches_the_node() {
    let own = TokenIdentity::current().expect("own identity");
    assert!(own.container.is_some(), "the worker needs its container");
    let node = std::env::var("SUPERLOOP_TEST_DOOR_NODE")
        .expect("name the registered node in SUPERLOOP_TEST_DOOR_NODE");
    let answered = in_turn(|| {
        Command::new(DOOR_SSH)
            .args([node.as_str(), "true"])
            .stdin(Stdio::null())
            .output()
    })
    .expect("door client");
    assert!(answered.status.success(), "{answered:?}");
}
