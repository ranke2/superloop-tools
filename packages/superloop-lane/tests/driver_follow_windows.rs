//! `driver follow` as a Windows process: a live writer, the end of a run and the
//! refusal of storage that cannot open the delivery cursor without links.
#![cfg(windows)]

#[path = "driver_follow/support/mod.rs"]
#[allow(dead_code, reason = "the support also serves the Unix contract")]
mod support;
#[path = "support/windows_refusal.rs"]
mod windows_refusal;

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use support::TestDir;
use windows_refusal::assert_refused;

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");

/// Longest wait for a release, far below the bounce window of the held case.
const RELEASE_DEADLINE: Duration = Duration::from_secs(20);

/// Two poll intervals without an exit are a hold.
const HOLD: Duration = Duration::from_secs(2);

/// A running follower that ends with its scope.
struct Follower(Option<Child>);

impl Follower {
    fn spawn(directory: &TestDir, words: &[&str]) -> Self {
        let child = Command::new(LANE)
            .args(["driver", "follow"])
            .arg(directory.path())
            .args(words)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("follower starts");
        Self(Some(child))
    }

    fn exits_within(&mut self, window: Duration) -> bool {
        let start = Instant::now();
        let child = self.0.as_mut().expect("held follower");
        while child.try_wait().expect("follower state").is_none() {
            if start.elapsed() >= window {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }

    fn output(mut self) -> Output {
        assert!(self.exits_within(RELEASE_DEADLINE), "the follower holds");
        let child = self.0.take().expect("held follower");
        child.wait_with_output().expect("follower output")
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _killed = child.kill();
            let _reaped = child.wait();
        }
    }
}

/// The records of one successful capture, which is one line that ends in LF.
fn records(output: &Output) -> Vec<Value> {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(output.stdout.ends_with(b"}\n"), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).expect("JSON document");
    assert_eq!(document["schema"], 2);
    document["records"].as_array().expect("records").clone()
}

/// The writer keeps its handle open for the whole test, as the driver's child does.
///
/// # Panics
/// Panics if growth under an open writer is missed, repeated or not accepted.
/// ´test:integration:windows-follow-serves-each-growth-of-an-open-log-once´
#[test]
fn windows_follow_serves_each_growth_of_an_open_log_once() {
    let directory = TestDir::new("windows-open-writer");
    let mut writer = OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(directory.path().join("events.jsonl"))
        .expect("event writer");
    for (line, offset) in [("{\"n\":1}\n", "8\n"), ("{\"n\":2}\n", "16\n")] {
        let mut follower = Follower::spawn(&directory, &["--save-offset", "--bounce=0"]);
        assert!(!follower.exits_within(HOLD), "nothing is unread");
        writer.write_all(line.as_bytes()).expect("event");
        let records = records(&follower.output());
        assert_eq!(records.len(), 2);
        let event: Value = serde_json::from_str(line).expect("event line");
        assert_eq!(
            records[1],
            json!({"kind":"delta","bytes":8,"truncated":false,"events":[event]})
        );
        assert_eq!(directory.read(".feed-offset"), offset.as_bytes());
    }
}

/// # Panics
/// Panics if the report does not release a held delta, or a bare follower writes.
/// ´test:integration:windows-follow-ends-with-the-run-it-waits-for´
#[test]
fn windows_follow_ends_with_the_run_it_waits_for() {
    let directory = TestDir::new("windows-end-of-run");
    directory.write("events.jsonl", b"{\"n\":1}\n");
    let mut follower = Follower::spawn(&directory, &["--bounce=600"]);
    assert!(!follower.exits_within(HOLD), "the fresh log is held");
    directory.write("run-report.txt", b"RUN-REPORT exit=0\n");
    let records = records(&follower.output());
    let kinds = records
        .iter()
        .map(|record| record["kind"].as_str().expect("kind"))
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["state", "delta", "finished"]);
    assert_eq!(records[2]["report"], "RUN-REPORT exit=0\n");
    let entries = std::fs::read_dir(directory.path()).expect("run directory");
    assert_eq!(entries.count(), 2, "a bare follower writes nothing");
}

/// Without the refusal the same call ends as a damaged delivery cursor with status one.
///
/// # Panics
/// Panics if a drive root is followed or refused under another name.
/// ´test:integration:windows-follow-refuses-a-drive-root-by-name´
#[test]
fn windows_follow_refuses_a_drive_root_by_name() {
    let directory = TestDir::new("windows-drive-root");
    let root = directory.path().ancestors().last().expect("drive root");
    assert_refused(
        LANE,
        &["driver", "follow", root.to_str().expect("root text")],
        "driver follow",
        "a run directory below the root of a local drive",
        false,
    );
}

/// An absent run directory is a failure of the run with its own name; a file in its place
/// is a malformed call.
///
/// # Panics
/// Panics if a refused call loses its status, its envelope or its control record.
/// ´test:integration:windows-follow-usage-errors-keep-their-envelope´
#[test]
fn windows_follow_usage_errors_keep_their_envelope() {
    let directory = TestDir::new("windows-usage");
    directory.write("file", b"");
    let [missing, file] = ["absent", "file"].map(|name| directory.path().join(name));
    for (operand, status, kind) in [
        (None, 2, "usage_error"),
        (Some(file.as_os_str()), 2, "usage_error"),
        (Some(OsStr::new("--cap=x")), 2, "usage_error"),
        (Some(missing.as_os_str()), 1, "run_missing"),
    ] {
        let output = Command::new(LANE)
            .args(["driver", "follow"])
            .args(operand)
            .output()
            .expect("refused call");
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        let document: Value = serde_json::from_slice(&output.stdout).expect("envelope");
        assert_eq!(document["records"][0]["kind"], kind);
        let control: Value = serde_json::from_slice(&output.stderr).expect("control record");
        assert_eq!(control["command"], "superloop-lane");
    }
}
