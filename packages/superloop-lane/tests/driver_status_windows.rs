//! `driver status` on Windows: settled, fresh, silent and ended runs through the built program.
#![cfg(windows)]

#[path = "driver_status/support/mod.rs"]
mod support;

use std::io::{Seek as _, Write as _};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use support::TestDir;

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const UNMEASURED: &str =
    "host-unsupported: driver status requires connection evidence of the recorded producer\n";
const UNREAD_LOCK: &str = "host-unsupported: driver status requires a readable driver lock\n";

/// Observe one run with `profile` as the caller's profile directory.
fn status(profile: &Path, run: &Path) -> Output {
    Command::new(LANE)
        .args(["driver", "status"])
        .arg(run)
        .env("USERPROFILE", profile)
        .env_remove("ENTER_LOOP_REGISTRY")
        .output()
        .expect("lane entry")
}

/// Assert the status, the evidence without its age and seconds, and the diagnostics.
fn assert_answer(output: &Output, code: i32, stdout: &str, stderr: &str) {
    let text = String::from_utf8(output.stdout.clone()).expect("UTF-8 evidence");
    let normalized = text
        .split_inclusive([' ', '\n'])
        .map(|field| {
            let end = &field[field.len() - 1..];
            match field.split_once('=') {
                Some((name @ ("age" | "wall"), value)) if value.trim_end().ends_with('s') => {
                    format!("{name}=Ns{end}")
                }
                Some(("io_delta", value)) if value.trim_end() != "0" => format!("io_delta=N{end}"),
                _ => field.to_owned(),
            }
        })
        .collect::<String>();
    assert_eq!(normalized, stdout, "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), stderr);
    assert_eq!(output.status.code(), Some(code));
}

/// A run whose event source has been silent for ten minutes.
fn silent_run(label: &str) -> TestDir {
    let run = TestDir::new(label);
    run.write("events.jsonl", b"{\"type\":\"quiet\"}\n");
    run.set_modified("events.jsonl", SystemTime::now() - Duration::from_secs(600));
    run
}

/// # Panics
/// Panics if an observation without a live driver differs from the Unix evidence
/// or changes the run directory.
/// ´test:integration:windows-status-reads-runs-without-a-live-driver´
#[test]
fn windows_status_reads_runs_without_a_live_driver() {
    let settled = TestDir::new("windows-settled");
    let report = "RUN-REPORT lane=x exit=0 budget=2s verdict=ok dir=x\n";
    settled.write("run-report.txt", report.as_bytes());
    assert_answer(
        &status(settled.path(), settled.path()),
        0,
        &format!("{report}RUN-REPORT exit=0 wall=Ns verdict=completed\n"),
        "",
    );

    let empty = TestDir::new("windows-empty");
    assert_answer(
        &status(empty.path(), empty.path()),
        42,
        "STALLED age=unknown events=0 last=none\nRUN-REPORT exit=42 wall=Ns verdict=stalled\n",
        "",
    );
    empty.mkdir("events.jsonl");
    assert_answer(
        &status(empty.path(), empty.path()),
        1,
        "superloop-lane: event_source_failure: event source inspection failed\nRUN-REPORT exit=1 wall=Ns verdict=FAILED\n",
        "",
    );

    let run = silent_run("windows-silent");
    let before = (run.entry_names(), run.modified("events.jsonl"));
    assert_answer(
        &status(run.path(), run.path()),
        42,
        "STALLED age=Ns events=1 last=quiet pid=none established=0 io_delta=0\n{\"type\":\"quiet\"}\nRUN-REPORT exit=42 wall=Ns verdict=stalled\n",
        "",
    );
    assert_eq!((run.entry_names(), run.modified("events.jsonl")), before);
    assert_eq!(run.read("events.jsonl"), b"{\"type\":\"quiet\"}\n");

    run.write("events.jsonl", b"{\"type\":\"fresh\"}\n");
    assert_answer(
        &status(run.path(), run.path()),
        0,
        "ALIVE age=Ns events=1 last=fresh\nRUN-REPORT exit=0 wall=Ns verdict=running\n",
        "",
    );
}

/// # Panics
/// Panics if a live driver without a measurable producer is reported as stalled, or
/// if an ended driver or a reused identifier is taken for a live one.
/// ´test:integration:windows-status-refuses-a-silent-live-driver-by-name´
#[test]
fn windows_status_refuses_a_silent_live_driver_by_name() {
    let run = silent_run("windows-live-driver");
    let own = std::process::id();
    run.write(".codex-lane.lock", format!("{own}\n").as_bytes());
    assert_answer(&status(run.path(), run.path()), 2, "", UNMEASURED);

    let stalled = |pid: u32| {
        format!(
            "STALLED age=Ns events=1 last=quiet pid={pid} established=0 io_delta=0\n{{\"type\":\"quiet\"}}\nRUN-REPORT exit=42 wall=Ns verdict=stalled\n"
        )
    };
    // This process cannot have written a lock that is older than itself.
    run.set_modified(
        ".codex-lane.lock",
        SystemTime::now() - Duration::from_secs(31_536_000),
    );
    assert_answer(&status(run.path(), run.path()), 42, &stalled(own), "");

    let mut ended = Command::new(LANE)
        .arg("--version")
        .spawn()
        .expect("short process");
    ended.wait().expect("ended process");
    run.write(".codex-lane.lock", format!("{}\n", ended.id()).as_bytes());
    assert_answer(
        &status(run.path(), run.path()),
        42,
        &stalled(ended.id()),
        "",
    );
}

/// # Panics
/// Panics if a lock that is empty or closed to readers is reported as a stalled run.
/// ´test:integration:windows-status-refuses-an-unread-driver-lock-by-name´
#[test]
fn windows_status_refuses_an_unread_driver_lock_by_name() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let run = silent_run("windows-unread-lock");
    run.write(".codex-lane.lock", b"");
    assert_answer(&status(run.path(), run.path()), 2, "", UNREAD_LOCK);

    run.write(
        ".codex-lane.lock",
        format!("{}\n", std::process::id()).as_bytes(),
    );
    let _held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(run.path().join(".codex-lane.lock"))
        .expect("exclusive reader");
    assert_answer(&status(run.path(), run.path()), 2, "", UNREAD_LOCK);
}

/// # Panics
/// Panics if moving bytes do not prove the producer or the unmeasured connection
/// count reads as a number.
/// ´test:integration:windows-status-reports-a-moving-producer´
#[test]
fn windows_status_reports_a_moving_producer() {
    let run = silent_run("windows-moving-producer");
    let own = std::process::id();
    run.write(".codex-lane.lock", format!("{own}\n{own}\n").as_bytes());
    let done = AtomicBool::new(false);
    let output = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut scratch = tempfile::tempfile().expect("scratch file");
            while !done.load(Ordering::Relaxed) {
                scratch.rewind().expect("rewind scratch file");
                scratch.write_all(&[7; 4096]).expect("write scratch file");
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let output = status(run.path(), run.path());
        done.store(true, Ordering::Relaxed);
        output
    });
    assert_answer(
        &output,
        0,
        &format!(
            "GENERATING age=Ns events=1 last=quiet pid={own} established=unmeasured io_delta=N\n{{\"type\":\"quiet\"}}\nRUN-REPORT exit=0 wall=Ns verdict=running\n"
        ),
        "",
    );
}

/// # Panics
/// Panics if a registered run hides an unreadable marker directory or that its lease was
/// not read, reports a grant without a marker, or an unregistered run claims evidence.
/// ´test:integration:windows-status-names-unmeasured-claude-custody´
#[test]
fn windows_status_names_unmeasured_claude_custody() {
    const EVIDENCE: &str =
        "STALLED age=unknown events=0 last=none\nRUN-REPORT exit=42 wall=Ns verdict=stalled\n";
    let profile = TestDir::new("windows-registered");
    let run = profile.path().join(".var/loops/alpha/runs/R");
    let other = profile.path().join("other/R");
    let config = profile.path().join(".config/loops");
    for directory in [&run, &other, &config] {
        std::fs::create_dir_all(directory).expect("fixture directory");
    }
    std::fs::write(
        config.join("registry.toml"),
        "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"src\", boundary = \"owner\" }]\n",
    )
    .expect("registry");
    for (backend, stderr) in [
        ("claude", "claude-provider-lease: unmeasured\n"),
        ("codex", ""),
    ] {
        for directory in [&run, &other] {
            std::fs::write(
                directory.join("backend-settings.json"),
                format!("{{\"backend\":\"{backend}\"}}"),
            )
            .expect("backend evidence");
        }
        assert_answer(&status(profile.path(), &run), 42, EVIDENCE, stderr);
        assert_answer(&status(profile.path(), &other), 42, EVIDENCE, "");
    }

    // Markers below a directory that lacks the owner's private rule prove nothing.
    let markers = profile
        .path()
        .join(".cache/loops/alpha/tmp/lanes/.claude-workspace-grants");
    std::fs::create_dir_all(&markers).expect("marker directory with another rule");
    let output = status(profile.path(), &run);
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(
        refusal.starts_with(
            "claude-workspace-grant: .claude-workspace-grants: access-policy-mismatch"
        ),
        "{refusal}"
    );
    assert_eq!(output.status.code(), Some(42));
    assert_answer(&status(profile.path(), &other), 42, EVIDENCE, "");
}
