//! The built vendor proxy as a process of its own, alone and below the built supervisor.
//!
//! The test process has the owner's account and no container, so it stands for every
//! process that is not the worker of the run.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with};
use superloop_cli_common::platform::channel::{ChannelError, connect, listen};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::process::{ProcessState, process_identity};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const PROXY: &str = env!("CARGO_BIN_EXE_superloop-lane-vendor-proxy");
const DOOR: &str = env!("CARGO_BIN_EXE_superloop-lane-door-service");
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const FORBIDDEN: &str = "HTTP/1.1 403 Forbidden\r\n\r\n";
static SEQUENCE: AtomicU32 = AtomicU32::new(0);

/// A run name that no other test and no parallel test run uses.
fn unique_run() -> String {
    format!(
        "t{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn channel_of(run: &str) -> String {
    format!("superloop.alpha.run.{run}.proxy")
}

fn evidence_of(runs: &Path, run: &str) -> PathBuf {
    runs.join(format!(".observed-{run}.txt"))
}

fn observing(run: &str) -> String {
    format!("mode=observing run={run} enforcing=false\n")
}

fn wait_for(what: &str, reached: impl Fn() -> bool) {
    let begun = Instant::now();
    while !reached() {
        assert!(begun.elapsed() < PATIENCE, "{what} not reached");
        thread::sleep(POLL);
    }
}

/// A started program that ends with the test, and the file that takes its reports.
struct Started {
    child: Child,
    reports: PathBuf,
}

impl Started {
    fn new(command: &mut Command, reports: PathBuf) -> Self {
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&reports).expect("report file"))
            .spawn()
            .expect("built program");
        Self { child, reports }
    }

    fn reports(&self) -> String {
        fs::read_to_string(&self.reports).expect("reports")
    }

    fn finish(&mut self) -> Option<i32> {
        let begun = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("program status") {
                return status.code();
            }
            assert!(begun.elapsed() < PATIENCE, "no end: {}", self.reports());
            thread::sleep(POLL);
        }
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

fn proxy(run: &str) -> Command {
    let mut command = Command::new(PROXY);
    command.args(["--loop", "alpha", "--run", run]);
    command
}

fn observing_proxy(run: &str, evidence: &Path) -> Command {
    let mut command = proxy(run);
    command.arg("--observed-file").arg(evidence);
    command
}

/// Start a proxy and wait until it serves its channel.
fn serving(command: &mut Command, reports: PathBuf) -> Started {
    let started = Started::new(command, reports);
    wait_for("ready proxy", || started.reports().contains("proxy-ready "));
    started
}

/// Connect as a process that is not the run and return the server's process and answer.
fn ask_as_stranger(channel: &str) -> (u32, String) {
    let mut client = connect(channel, PATIENCE).expect("client");
    let mut answer = Vec::new();
    let mut buffer = [0; 256];
    loop {
        match client
            .incoming
            .read(&mut buffer, PATIENCE)
            .expect("complete answer")
        {
            0 => break,
            count => answer.extend_from_slice(&buffer[..count]),
        }
    }
    (
        client.peer.process_id,
        String::from_utf8(answer).expect("UTF-8 answer"),
    )
}

/// A client that sends nothing is refused at once, because the proxy compares its
/// container before it reads. A proxy without the comparison would wait for a header.
///
/// ´test:integration:windows-vendor-proxy-turns-strangers-away-and-goes-on´
#[test]
fn windows_vendor_proxy_turns_strangers_away_and_goes_on() {
    let fixture = tempfile::tempdir().expect("fixture");
    let run = unique_run();
    let mut started = serving(
        proxy(&run).args(["--host", "api.example.com"]),
        fixture.path().join("reports"),
    );
    for _ in 0..2 {
        assert_eq!(
            ask_as_stranger(&channel_of(&run)),
            (started.child.id(), FORBIDDEN.to_owned())
        );
    }
    assert!(started.child.try_wait().expect("proxy status").is_none());
    let reports = started.reports();
    let refusals = reports.matches("proxy-refuse reason=peer-not-the-run");
    assert_eq!(refusals.count(), 2, "{reports}");
    assert!(reports.contains("sole_egress=refused"), "{reports}");
}

/// ´test:integration:windows-vendor-proxy-of-a-served-run-leaves-the-first-alone´
#[test]
fn windows_vendor_proxy_of_a_served_run_leaves_the_first_alone() {
    let fixture = tempfile::tempdir().expect("fixture");
    let run = unique_run();
    let evidence = evidence_of(fixture.path(), &run);
    let first = serving(
        &mut observing_proxy(&run, &evidence),
        fixture.path().join("first"),
    );
    assert_eq!(
        fs::read_to_string(&evidence).expect("evidence"),
        observing(&run)
    );
    fs::write(&evidence, "evidence of the first proxy").expect("marked evidence");

    let mut second = Started::new(
        &mut observing_proxy(&run, &evidence),
        fixture.path().join("second"),
    );
    assert_eq!(second.finish(), Some(1));
    assert!(
        second
            .reports()
            .contains("proxy-fail: the channel name is already served"),
        "{}",
        second.reports()
    );
    assert_eq!(
        fs::read_to_string(&evidence).expect("evidence"),
        "evidence of the first proxy"
    );
    assert_eq!(ask_as_stranger(&channel_of(&run)).0, first.child.id());
}

/// A process that took the name before the proxy keeps it from serving, and no evidence
/// claims that the run was observed.
///
/// ´test:integration:windows-vendor-proxy-refuses-a-name-taken-before´
#[test]
fn windows_vendor_proxy_refuses_a_name_taken_before() {
    let fixture = tempfile::tempdir().expect("fixture");
    let run = unique_run();
    let evidence = evidence_of(fixture.path(), &run);
    let foreign = listen(&channel_of(&run), &[]).expect("foreign server");
    let mut refused = Started::new(
        &mut observing_proxy(&run, &evidence),
        fixture.path().join("refused"),
    );
    assert_eq!(refused.finish(), Some(1));
    assert!(!refused.reports().contains("proxy-ready"));
    assert!(!evidence.exists());
    drop(foreign);
    serving(
        &mut observing_proxy(&run, &evidence),
        fixture.path().join("served"),
    );
    assert!(evidence.exists());
}

/// ´test:integration:windows-vendor-proxy-refuses-unprotected-evidence-folders´
#[test]
fn windows_vendor_proxy_refuses_unprotected_evidence_folders() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let owner = Principal::current().expect("own identity");
    // A container identity that the test derives and never creates.
    let stranger = Principal::for_role("alpha", Role::Workers).expect("derived identity");
    let held = Dir::open_root(root).expect("held folder");
    for (name, rule) in [
        ("private", AccessPolicy::owner_only(owner.clone())),
        ("open", AccessPolicy::drop_box(owner, stranger)),
    ] {
        drop(create_dir_with(&held, OsStr::new(name), &rule).expect("runs folder"));
    }
    let private = root.join("private");
    let linked = root.join("linked");
    let link = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&linked)
        .arg(&private)
        .output()
        .expect("junction command");
    assert!(link.status.success(), "{link:?}");
    let share = private
        .to_str()
        .expect("Unicode path")
        .replacen(':', "$", 1);
    let share = PathBuf::from(format!(r"\\localhost\{share}"));

    let run = unique_run();
    for runs in [root.join("open"), linked, share] {
        let mut refused = Started::new(
            &mut observing_proxy(&run, &evidence_of(&runs, &run)),
            root.join("refused"),
        );
        assert_eq!(refused.finish(), Some(2), "{}", runs.display());
        let reports = refused.reports();
        assert!(
            reports.contains("host-unsupported: vendor-proxy --observed-file requires"),
            "{}: {reports}",
            runs.display()
        );
        for folder in ["open", "private"] {
            let mut entries = fs::read_dir(root.join(folder)).expect("runs folder");
            assert!(entries.next().is_none(), "{}", runs.display());
        }
    }
    let evidence = evidence_of(&private, &run);
    serving(&mut observing_proxy(&run, &evidence), root.join("served"));
    assert_eq!(
        fs::read_to_string(evidence).expect("evidence"),
        observing(&run)
    );
}

/// A profile whose supervision record names copies of the built programs.
struct Lane {
    home: tempfile::TempDir,
    run: String,
}

impl Lane {
    /// Record the proxy of one run and, on request, the door after it.
    fn new(with_door: bool) -> Self {
        let home = tempfile::tempdir().expect("home");
        let run = unique_run();
        let config = home.path().join(r".config\loops\alpha");
        fs::create_dir_all(&config).expect("configuration");
        fs::create_dir(home.path().join("bin")).expect("program folder");
        let evidence = evidence_of(home.path(), &run);
        let mut services = vec![service(
            home.path(),
            "proxy",
            PROXY,
            &json!(["--loop", "alpha", "--run", run, "--observed-file", evidence]),
            &channel_of(&run),
        )];
        if with_door {
            let channel = format!("superloop-lane-test-door-{run}");
            services.push(service(
                home.path(),
                "door",
                DOOR,
                &json!(["alpha"]),
                &channel,
            ));
        }
        let record = json!({"schema": 1, "loop": "alpha", "services": services});
        fs::write(config.join("lane-services.json"), record.to_string()).expect("record");
        Self { home, run }
    }

    fn command(&self, action: &str) -> Command {
        let mut command = Command::new(LANE);
        command
            .args(["supervise", action, "alpha"])
            .env("USERPROFILE", self.home.path())
            .env_remove("ENTER_LOOP_REGISTRY");
        command
    }

    fn start(&self) -> Started {
        Started::new(&mut self.command("start"), self.home.path().join("reports"))
    }

    fn ask(&self, action: &str) -> Value {
        let output: Output = self.command(action).output().expect("lane entry");
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).expect("one report")
    }

    /// Wait until the lane is ready and return the recorded process of the proxy.
    fn ready_proxy(&self) -> Value {
        wait_for("ready lane", || self.ask("status")["state"] == "ready");
        self.ask("status")["services"][0]["process"].clone()
    }

    fn assert_name_free(&self) {
        let channel = channel_of(&self.run);
        assert!(matches!(connect(&channel, POLL), Err(ChannelError::Absent)));
        drop(listen(&channel, &[]).expect("free channel name"));
    }
}

/// Copy a built program into the profile and return its entry in the record.
fn service(home: &Path, name: &str, built: &str, arguments: &Value, channel: &str) -> Value {
    let program = home.join("bin").join(format!("{name}.exe"));
    fs::copy(built, &program).expect("service program");
    let digest = Sha256::digest(fs::read(&program).expect("program"))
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

fn is_live(process: &Value) -> bool {
    let id = u32::try_from(process["id"].as_u64().expect("identifier")).expect("identifier");
    match process_identity(id) {
        ProcessState::Live(stamp) => Some(stamp.as_raw()) == process["stamp"].as_u64(),
        ProcessState::Dead => false,
        ProcessState::Unknown(reason) => panic!("process {id}: {reason}"),
    }
}

/// The real proxy passes the supervisor's readiness check although it refuses the
/// supervisor as a client. An orderly stop and a killed supervisor both end it.
///
/// ´test:integration:windows-vendor-proxy-ends-with-its-supervisor´
#[test]
fn windows_vendor_proxy_ends_with_its_supervisor() {
    let lane = Lane::new(false);
    let mut supervisor = lane.start();
    let proxy = lane.ready_proxy();
    assert!(is_live(&proxy));
    let (server, answer) = ask_as_stranger(&channel_of(&lane.run));
    assert_eq!(
        (json!(server), answer.as_str()),
        (proxy["id"].clone(), FORBIDDEN)
    );
    assert_eq!(lane.ask("stop")["changed"], true);
    assert!(!is_live(&proxy));
    assert_eq!(supervisor.finish(), Some(0), "{}", supervisor.reports());
    lane.assert_name_free();

    let mut killed = lane.start();
    let proxy = lane.ready_proxy();
    killed.child.kill().expect("hard end");
    killed.child.wait().expect("ended supervisor");
    wait_for("end of the proxy", || !is_live(&proxy));
    lane.assert_name_free();
}

/// The built door refuses on a host without the entry service. The lane then ends as a
/// whole and does not go on with a proxy alone.
///
/// ´test:integration:windows-vendor-proxy-does-not-outlive-a-refused-door´
#[test]
fn windows_vendor_proxy_does_not_outlive_a_refused_door() {
    let lane = Lane::new(true);
    let mut supervisor = lane.start();
    assert_eq!(supervisor.finish(), Some(1), "{}", supervisor.reports());
    let reports = supervisor.reports();
    assert!(
        reports.contains("supervise-service: door refused"),
        "{reports}"
    );
    // The evidence shows that the proxy served before the door was started.
    assert_eq!(
        fs::read_to_string(evidence_of(lane.home.path(), &lane.run)).expect("evidence"),
        observing(&lane.run)
    );
    assert_eq!(lane.ask("status")["state"], "failed");
    lane.assert_name_free();
}
