//! Public host waits against real driver output, using the existing Codex oracle.
#![cfg(unix)]

#[path = "driver_codex/support/mod.rs"]
#[allow(dead_code)]
mod support;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use serde_json::Value;
use support::Harness;

struct Host {
    harness: Harness,
    waits: PathBuf,
    log: PathBuf,
}

fn private(directory: &Path) {
    fs::create_dir_all(directory).expect("fixture directory");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).expect("owner directory");
}

impl Host {
    fn new(label: &str) -> Self {
        let harness = Harness::new(label);
        let home = harness.home();
        let config = home.join(".config/loops");
        let loops = config.join("alpha");
        let waits = home.join(".var/loops/alpha/waits");
        for path in [
            home,
            &home.join(".config"),
            &config,
            &loops,
            &loops.join("codex"),
            &waits,
        ] {
            private(path);
        }
        let repo = harness.repo();
        private(&repo.join("runs"));
        let backend = harness.root().join("bin/codex");
        let driver = harness.command();
        let settings = format!(
            "driver_argv = [\"{}\", \"driver\", \"start\", \"--backend\", \"codex\", \"--ignore-pool\"]\nbackend_argv = {{codex = [\"/image/codex\"], claude = [\"/image/claude\"]}}\nruns_root = \"{}\"\n",
            Path::new(driver.get_program()).display(),
            repo.join("runs").display(),
        );
        let host = format!(
            "backend_argv.codex = [\"{}\"]\nbackend_argv.claude = [\"{}\"]\n",
            backend.display(),
            backend.display()
        );
        for (path, text) in [
            (loops.join("workers.toml"), settings),
            (config.join("host-workers.toml"), host),
        ] {
            fs::write(&path, text).expect("fixture settings");
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("settings mode");
        }
        fs::copy(home.join(".codex/auth.json"), loops.join("codex/auth.json"))
            .expect("oracle identity");
        let log = harness.root().join("dispatch.out");
        Self {
            harness,
            waits,
            log,
        }
    }

    fn call(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().expect("lane command")
    }
    fn command(&self, arguments: &[&str]) -> Command {
        let command = self.harness.command();
        // Keep the oracle environment but replace its driver action.
        let mut caller = Command::new(env!("CARGO_BIN_EXE_superloop-lane"));
        caller
            .env_clear()
            .envs(
                command
                    .get_envs()
                    .filter_map(|(key, value)| value.map(|v| (key, v))),
            )
            .args(arguments);
        caller
    }

    fn record(&self, step: &str) -> PathBuf {
        self.waits.join("open").join(format!("build.ash.{step}"))
    }

    fn launch(&self, step: &str, model: &str, resume: Option<&Path>) -> PathBuf {
        let template = self.harness.command();
        let mut command =
            Command::new(std::env::var_os("SUPERLOOP_TEST_BINARY").expect("workspace owner entry"));
        command
            .env_clear()
            .envs(
                template
                    .get_envs()
                    .filter_map(|(key, value)| value.map(|v| (key, v))),
            )
            .env("TMPDIR", self.harness.root())
            .env("ORACLE_EXIT", "0")
            .current_dir(self.harness.repo())
            .args([
                "driver-host",
                "alpha",
                "--backend",
                "codex",
                "--lane",
                "build",
                "--worker",
                "ash",
                "--log",
            ])
            .arg(&self.log)
            .arg("--");
        if let Some(run) = resume {
            command.args(["-r", "session-1", "-d"]).arg(run);
        }
        let start = fs::metadata(&self.log).map_or(0, |meta| meta.len());
        let reply = command
            .args(["-n", step, "-m", model, "-t60", "hello"])
            .output()
            .expect("launch");
        assert!(reply.status.success(), "{reply:?}");
        let record = fs::read(self.record(step)).expect("launch record");
        let wait: loop_home::waits::Wait = serde_json::from_slice(&record).expect("wait");
        assert_eq!(wait.start_bytes, start);
        let limit = Instant::now() + Duration::from_secs(60);
        loop {
            let bytes = fs::read(&self.log).expect("driver log");
            let tail = String::from_utf8_lossy(&bytes[usize::try_from(start).expect("offset")..]);
            if tail
                .lines()
                .any(|line| line.starts_with(&format!("RUN-REPORT lane={step} ")))
                && tail.ends_with('\n')
            {
                assert!(
                    resume.is_some() || wait.run.join("run-report.txt").exists(),
                    "fresh driver {tail}"
                );
                return wait.run;
            }
            assert!(Instant::now() < limit, "driver evidence: {tail}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn list(&self) -> String {
        let reply = self.call(&["waits", "alpha"]);
        assert!(reply.status.success(), "{reply:?}");
        String::from_utf8(reply.stdout).expect("listing")
    }

    fn change(&self, action: &str, step: &str, allowed: bool) -> String {
        let reply = self.call(&[action, "alpha", "build", "ash", step]);
        assert_eq!(reply.status.success(), allowed, "{reply:?}");
        String::from_utf8(reply.stdout).expect("reply")
    }
}

/// # Panics
/// Panics if the prior success hides a refusal, or a later step takes its evidence.
/// ´claim:superlooplane:refusal-belongs-to-the-new-driver-step´
/// ´test:integration:refused-resume-keeps-the-prior-success´
#[test]
fn refused_resume_keeps_the_prior_success() {
    let host = Host::new("waits-resume");
    let run = host.launch("first", "original", None);
    let path = run.join("model-selection.json");
    let mut model: Value =
        serde_json::from_slice(&fs::read(&path).expect("driver selection")).expect("selection");
    model["model"] = "concrete".into();
    fs::write(path, model.to_string()).expect("resolve prior spelling");
    host.launch("mismatch", "different", Some(&run));
    let listing = host.list();
    std::io::stdout()
        .lock()
        .write_all(listing.as_bytes())
        .expect("observed listing");
    assert!(listing.contains("model-resume-mismatch"), "{listing}");
    assert!(listing.contains("first   ok"), "{listing}");
    let later = host.call(&["later", "alpha", "build", "ash", "mismatch", "30m"]);
    assert_eq!(later.status.code(), Some(2));
    host.change("close", "mismatch", false);
    assert!(
        host.change("seen", "mismatch", true)
            .contains("Taken: build ash mismatch, refused")
    );
    assert_eq!(host.change("close", "mismatch", true), "Closed.\n");
    assert!(host.change("seen", "mismatch", true).contains("done"));
    host.launch("next", "concrete", Some(&run));
    let archived = host.list();
    assert!(
        archived.contains("steps/first/last-message.txt"),
        "{archived}"
    );
    assert!(!archived.contains("mismatch"), "{archived}");
    assert!(host.record("first").is_file());
}

/// # Panics
/// Panics if a broken neighbour hides the cut or an unknown start can be consumed.
/// ´claim:superlooplane:one-broken-record-does-not-hide-its-neighbour´
/// ´test:integration:pre-boot-cut-beside-a-broken-record´
#[test]
fn pre_boot_cut_beside_a_broken_record() {
    review_rows();
    let host = Host::new("waits-boot");
    let run = host.launch("cut", "original", None);
    let path = host.record("cut");
    let mut wait: Value =
        serde_json::from_slice(&fs::read(&path).expect("launch")).expect("record");
    wait["boot_id"] = "00000000-0000-0000-0000-000000000001".into();
    wait["launch"] = "2001-01-01T00:00:00.000Z".into();
    wait["deadline"] = "2001-01-01T00:01:00.000Z".into();
    fs::write(path, wait.to_string()).expect("pre-boot record");
    // Retain the real driver's trace up to the point just before its two
    // terminal publications. A complete log with a missing report is ambiguous.
    fs::remove_file(run.join("run-report.txt")).expect("interrupted publication");
    let copy = host.record("broken").with_file_name("editor~");
    fs::write(&copy, b"{").expect("stray");
    assert!(host.list().contains("editor~"));
    assert!(
        host.call(&["seen", "alpha", "editor~", "--confirm-uncertain"])
            .status
            .success()
    );
    assert!(host.call(&["close", "alpha", "editor~"]).status.success());
    assert!(host.list().contains("cut by a restart"));
    fs::write(&host.log, []).expect("no terminal bytes at interruption");
    fs::write(host.record("broken"), b"{").expect("broken neighbour");
    let listing = host.list();
    assert!(listing.contains("cut by a restart"), "{listing}");
    assert!(listing.contains("unknown"), "{listing}");
    host.change("seen", "broken", false);
    assert!(
        host.call(&["seen", "alpha", "build.ash.broken", "--confirm-uncertain"])
            .status
            .success()
    );
    assert!(
        host.call(&["close", "alpha", "build.ash.broken"])
            .status
            .success()
    );
    host.change("seen", "cut", true);
    assert!(host.list().contains("seen"));
    host.change("close", "cut", true);
    assert!(!host.list().contains("build ash cut"));
}

/// # Panics
/// Panics if the listing includes a broken closed step or loses a live wait.
/// ´claim:superlooplane:history-stays-out-of-the-host-list´
/// ´test:integration:closed-history-is-absent-from-the-list´
#[test]
fn closed_history_is_absent_from_the_list() {
    let host = Host::new("waits-cost");
    let run = host.launch("live", "original", None);
    fs::remove_file(run.join("run-report.txt")).expect("retain live evidence");
    host.change("seen", "live", false);
    fs::write(&host.log, []).expect("no terminal publication");
    check_start(&host, &run);
    fs::write(
        run.join(".codex-lane.lock"),
        format!("{}\n", std::process::id()),
    )
    .expect("live driver");
    assert!(host.list().contains("running"));
    fs::write(
        run.join(".codex-lane.lock"),
        format!("{}:0\n", std::process::id()),
    )
    .expect("reused pid");
    assert!(host.list().contains("no driver seen"));
    fs::write(
        run.join(".codex-lane.lock"),
        format!("{}\n", std::process::id()),
    )
    .expect("legacy lock");
    let attempt = host.call(&[
        "seen",
        "alpha",
        "build",
        "ash",
        "live",
        "--confirm-uncertain",
    ]);
    assert_eq!(attempt.status.code(), Some(2));
    let later = host.call(&["later", "alpha", "build", "ash", "live", "30m"]);
    validate_later(&host, &later);
    host.change("seen", "live", false);
    fs::write(run.join(".codex-lane.lock"), b"4294967295\n").expect("stale driver");
    assert!(host.list().contains("no driver seen"), "{}", host.list());
    check_visibility(&host, &run);

    check_deadline(&host);

    assert!(
        host.call(&[
            "seen",
            "alpha",
            "build",
            "ash",
            "live",
            "--confirm-uncertain"
        ])
        .status
        .success()
    );
    let quiet = host.list();
    assert!(quiet.contains("live   unknown"), "{quiet}");
    fs::write(host.waits.join("done/build.ash.item"), b"{").expect("broken retired row");
    assert_eq!(host.list().lines().count(), quiet.lines().count());
    assert!(!host.list().contains("item"));
}

/// # Panics
/// Panics if one reply consumes the next look or loses a neighbouring result.
/// ´claim:superlooplane:a-wake-leaves-the-result-open´
/// ´test:integration:a-wait-groups-two-and-replays-after-loss´
#[test]
fn a_wait_groups_two_and_replays_after_loss() {
    let host = Host::new("waits-batch");
    let empty = host.waits.with_file_name("backup");
    fs::rename(&host.waits, &empty).expect("before provisioning");
    let missing = host.call(&["waits", "alpha"]);
    assert!(!missing.status.success());
    let message = String::from_utf8_lossy(&missing.stderr);
    assert!(
        message.contains("superloop enter alpha -- /bin/true"),
        "{message}"
    );
    let disabled = host.call(&["waits", "alpha", "--summary"]);
    assert!(
        disabled.status.success() && disabled.stdout.is_empty(),
        "{disabled:?}"
    );
    fs::rename(empty, &host.waits).expect("ready");

    assert_eq!(
        host.list(),
        "alpha awaits nothing.
"
    );
    let opening = host.call(&["waits", "alpha", "--summary"]);
    assert_eq!(
        String::from_utf8_lossy(&opening.stdout),
        "Host steps: none open.\n"
    );
    let child = host
        .command(&["wait", "alpha", "--timeout", "15s"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("waiter");
    host.launch("one", "original", None);
    host.launch("two", "original", None);
    let result = child.wait_with_output().expect("batch");
    let body = String::from_utf8(result.stdout).expect("reply");
    assert!(
        result.status.success() && body.contains("one   ok") && body.contains("two   ok"),
        "{body}"
    );
    let line = host.call(&["waits", "alpha", "--summary"]);
    assert_eq!(
        String::from_utf8_lossy(&line.stdout),
        "Host steps: 2 open, 2 need you, nobody waits. See: superloop-lane waits alpha. Then: superloop-lane wait alpha\n"
    );
    writeln!(
        std::io::stdout().lock(),
        "{}wait alpha\n{body}{}",
        String::from_utf8_lossy(&opening.stdout),
        String::from_utf8_lossy(&line.stdout)
    )
    .expect("morning");
    let replay = host.call(&["wait", "alpha", "--timeout", "1"]);
    assert_eq!(body.as_bytes(), replay.stdout);
    assert!(body.contains("seen alpha"));
    host.change("seen", "one", true);
    host.change("seen", "two", true);
    let timeout = host.call(&["wait", "alpha", "--timeout", "1"]);
    assert_eq!(timeout.status.code(), Some(3));
    assert!(host.list().contains("seen"));
}

/// # Panics
/// Panics if a reader inherits coverage or an abandoned lease cannot be reclaimed.
/// ´claim:superlooplane:the-session-owns-the-only-waiter´
/// ´test:integration:the-reader-survives-without-holding-coverage´
#[test]
fn the_reader_survives_without_holding_coverage() {
    let host = Host::new("waits-lock");
    let mut near = host
        .command(&["wait", "alpha", "--timeout", "30"])
        .env("CLAUDE_CODE_SESSION_ID", "8f22")
        .spawn()
        .expect("waiter");
    let limit = Instant::now() + Duration::from_secs(8);
    loop {
        if host.waits.join(".waiter").exists()
            && host
                .call(&["wait", "alpha", "--timeout", "1"])
                .status
                .code()
                == Some(2)
        {
            break;
        }
        assert!(Instant::now() < limit, "lease unavailable");
        std::thread::sleep(Duration::from_millis(10));
    }
    let held = host.call(&["waits", "alpha", "--summary"]);
    assert!(
        String::from_utf8_lossy(&held.stdout).contains("session 8f22 waits")
            && String::from_utf8_lossy(&held.stdout).contains("last look"),
        "{held:?}"
    );
    near.kill().expect("kill caller");
    near.wait().expect("reap");
    let retry = host.call(&["wait", "alpha", "--timeout", "1"]);
    assert_eq!(retry.status.code(), Some(3));
    bridge_answers_or_loses_coverage(&host);
    check_changes(&host);
}

fn check_changes(host: &Host) {
    let run = host.launch("changed", "original", None);
    let path = run.join("run-report.txt");
    let bytes = fs::read(&path).expect("terminal");
    fs::remove_file(&path).expect("remove evidence");
    fs::write(
        run.join(".codex-lane.lock"),
        format!("{}\n", std::process::id()),
    )
    .expect("live");
    let later = host.call(&["later", "alpha", "build", "ash", "changed", "1h"]);
    assert!(later.status.success(), "{later:?}");
    fs::write(path, bytes).expect("new evidence");
    let wake = host.call(&["wait", "alpha", "--timeout", "1"]);
    assert!(
        wake.status.success() && String::from_utf8_lossy(&wake.stdout).contains("changed   ok"),
        "{wake:?}"
    );
    host.change("seen", "changed", true);
}

fn review_rows() {
    let host = Host::new("waits-eight");

    let run = host.launch("success", "original", None);
    let base: Value =
        serde_json::from_slice(&fs::read(host.record("success")).expect("registration"))
            .expect("json");
    for step in [
        "refusal",
        "never",
        "late",
        "ambiguous",
        "missing",
        "exec",
        "failed",
    ] {
        let mut row = base.clone();
        let source = run.with_file_name(step);
        let path = source.with_extension("out");
        fs::write(&path, []).expect("log");
        row["step"] = step.into();
        row["run"] = source.display().to_string().into();
        row["log"] = path.display().to_string().into();
        row["start_bytes"] = 0.into();
        row["budget_seconds"] = 60.into();
        row["launch"] = "2001-01-01T00:00:00.000Z".into();
        row["deadline"] = "2001-01-01T00:01:00.000Z".into();
        row["driver"] = Value::Null;
        match step {
            "refusal" | "ambiguous" => {
                let line = "RUN-REPORT lane=unknown exit=2 wall=0s budget=60s verdict=FAILED dir=unknown\n";
                fs::write(
                    path,
                    if step == "refusal" {
                        line.to_owned()
                    } else {
                        line.repeat(2)
                    },
                )
                .expect("early");
            }
            "never" => row["boot_id"] = "00000000-0000-0000-0000-000000000001".into(),
            "exec" => row["refusal"] = "could not execute /p: No such file or directory".into(),
            "late" => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("epoch")
                    .as_secs();
                let stamp = |seconds| lane_lifecycle::iso8601_utc(seconds).replace('Z', ".000Z");
                row["launch"] = stamp(now - 1483).into();
                row["budget_seconds"] = 600.into();
                row["deadline"] = stamp(now - 883).into();
                private(&source);
                fs::write(source.join(".step-name"), step).expect("marker");
                fs::write(
                    source.join(".codex-lane.lock"),
                    format!("{}\n", std::process::id()),
                )
                .expect("live");
            }
            "failed" => {
                private(&source);
                fs::write(source.join(".step-name"), step).expect("marker");
                fs::write(source.join("run-report.txt"),format!("RUN-REPORT lane=failed exit=1 wall=2983s budget=60s verdict=FAILED dir={} cause=client-ended-without-turn-result\n",source.display())).expect("failed publication");
            }
            _ => fs::remove_file(path).expect("lost log"),
        }
        let dest = host.record(step);
        fs::write(&dest, row.to_string()).expect("publication");
        fs::set_permissions(dest, fs::Permissions::from_mode(0o600)).expect("mode");
    }
    inspect_review_rows(&host, &run);
    let gone = run.with_file_name("failed");
    fs::remove_dir_all(&gone).expect("lost folder");
    for (exit, status) in [(1, "FAILED"), (0, "ok")] {
        let line = format!(
            "RUN-REPORT lane=failed exit={exit} wall=2983s budget=60s verdict={status} dir={}\n",
            gone.display()
        );
        fs::write(run.with_file_name("failed.out"), line).expect("matching report");
        let list = host.list();
        let wanted = format!("failed   {status}   50 min of 1 min   run folder is gone");
        assert!(list.contains(&wanted), "{list}");
    }
}

fn inspect_review_rows(host: &Host, run: &Path) {
    let listing = host.list();
    writeln!(std::io::stdout().lock(), "eight rows\n{listing}").expect("listing");
    for word in [
        "refusal   refused",
        "never   never started",
        "late   running",
        "overdue since",
        "ambiguous   unknown",
        "exec   not started",
        "failed   FAILED",
        "client-ended-without-turn-result",
        "success   ok",
    ] {
        assert!(listing.contains(word), "missing {word}: {listing}");
    }
    let success = listing.find("success   ok").expect("successful result");
    assert!(listing.find("refusal   refused").expect("refusal") < success);
    assert!(listing.find("failed   FAILED").expect("failure") < success);
    assert!(listing.contains("50 min of 1 min"));
    assert!(listing.contains("refused   driver exit 2"));
    let refusal = run.with_file_name("refusal.out");
    fs::write(
        &refusal,
        b"RUN-REPORT lane=refusal exit=1 wall=0s budget=60s verdict=FAILED dir=unknown\n",
    )
    .expect("lock refusal");
    assert!(host.list().contains("refusal   refused"));
    let wake = host.call(&["wait", "alpha", "--timeout", "1"]);
    assert!(String::from_utf8_lossy(&wake.stdout).contains("refusal   refused"));

    let log = run.with_file_name("ambiguous.out");
    let pair = fs::read(&log).expect("pair");
    let key = host.record("ambiguous");
    let mut row: Value = serde_json::from_slice(&fs::read(&key).expect("wait")).expect("row");
    row["start_bytes"] = 1.into();
    fs::write(&key, row.to_string()).expect("shared log");
    let mut shared = vec![b'\n'];
    shared.extend_from_slice(&pair[pair.len() / 2..]);
    fs::write(log, shared).expect("previous bytes");
    assert!(host.list().contains("ambiguous   unknown"));
    host.change("seen", "ambiguous", false);
    assert!(
        host.call(&[
            "seen",
            "alpha",
            "build",
            "ash",
            "ambiguous",
            "--confirm-uncertain"
        ])
        .status
        .success()
    );
    host.change("seen", "refusal", true);
    fs::remove_file(run.with_file_name("refusal.out")).expect("rotate");
    host.change("close", "refusal", true);
    host.change("seen", "missing", false);
    host.change("seen", "never", true);
    let path = run.join("run-report.txt");
    let bytes = fs::read_to_string(&path).expect("earlier report");
    fs::write(
        path,
        bytes.replace(run.to_str().expect("path"), "/elsewhere"),
    )
    .expect("other identity");
    host.change("seen", "success", false);
    assert!(
        host.call(&["later", "alpha", "build", "ash", "success", "1m"])
            .status
            .success()
    );
    assert!(host.list().contains("unknown"));
}

fn check_deadline(host: &Host) {
    let delay = host.call(&["later", "alpha", "build", "ash", "live", "2s"]);
    assert!(delay.status.success(), "{delay:?}");
    let answer = String::from_utf8_lossy(&delay.stdout);
    assert!(
        answer.contains("no driver seen") && answer.contains("was "),
        "{answer}"
    );
    let start = Instant::now();
    let result = host.call(&["wait", "alpha", "--timeout", "3"]);
    assert!(
        start.elapsed() >= Duration::from_secs(2),
        "check fired before it was due"
    );
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("live"));
}

fn bridge_answers_or_loses_coverage(host: &Host) {
    let missing = host
        .command(&["wait", "alpha", "--bridge", "--timeout", "1"])
        .env("PATH", &host.waits)
        .output()
        .expect("missing bridge");
    assert!(String::from_utf8_lossy(&missing.stdout).contains("flatpak-spawn"));
    let bin = host.waits.join("flatpak-spawn");
    superloop_test_support::publish_new(
        &bin,
        br#"#!/bin/sh
test "$1" = --host || exit 1
shift
case "$1" in --env=ENTER_LOOP_REGISTRY=*) shift;; esac
case "$ANSWER" in
partial|changed) if [ ! -e "$MARK" ];then : > "$MARK";echo '{"open":1,"due":["first driver stopped"],"foreign":false}';exit 0;fi
if [ "$ANSWER" = changed ];then echo '{"open":1,"due":["second driver stopped"],"foreign":false}';exit 0;fi
exit 3;;
retry) if [ ! -e "$MARK" ];then : > "$MARK";exit 5;fi;;
fail) exit 3;;
hang) if [ ! -e "$MARK" ];then : > "$MARK";exec /bin/sleep 120;fi
exit 4;;
esac
exec "$@"
"#,
        0o700,
    )
    .expect("stand-in bridge");
    for (mode, code) in [
        ("reply", 3),
        ("retry", 3),
        ("fail", 1),
        ("partial", 1),
        ("changed", 0),
        ("hang", 1),
    ] {
        let start = Instant::now();
        let reply = host
            .command(&[
                "wait",
                "alpha",
                "--bridge",
                "--timeout",
                if matches!(mode, "partial" | "changed") {
                    "6"
                } else {
                    "1"
                },
            ])
            .env("PATH", &host.waits)
            .env("ANSWER", mode)
            .env("MARK", host.waits.join(mode))
            .output()
            .expect("bridge");
        assert_eq!(reply.status.code(), Some(code), "{reply:?}");
        if matches!(mode, "partial" | "changed") {
            assert!(
                String::from_utf8_lossy(&reply.stdout).contains("first driver stopped"),
                "{reply:?}"
            );
        }
        if mode == "changed" {
            assert!(String::from_utf8_lossy(&reply.stdout).contains("second driver stopped"));
        }
        if mode == "hang" {
            assert!((30..45).contains(&start.elapsed().as_secs()));
        }
    }
}

fn validate_later(host: &Host, later: &Output) {
    assert!(later.status.success(), "{later:?}");
    let wait: Value = serde_json::from_slice(&fs::read(host.record("live")).expect("read renewed"))
        .expect("record");
    assert_eq!(wait["budget_seconds"], 60);
    assert_eq!(wait["deferred"], "running");
    assert_eq!(wait["postponements"], 1);
    let stamp = |field: &str| {
        loop_home::mail::instant::Instant::parse(wait[field].as_str().expect("instant"))
            .expect("UTC")
            .millis()
    };
    let delta = stamp("deadline").saturating_sub(stamp("first_due"));
    assert!((1_800_000..1_860_000).contains(&delta), "{wait}");
    assert!(host.list().contains("first due"));
    assert!(
        !host
            .call(&["later", "alpha", "build", "ash", "live", "25h"])
            .status
            .success()
    );
}

fn check_visibility(host: &Host, run: &Path) {
    let lock = run.join(".codex-lane.lock");
    fs::write(&lock, format!("4294967295\n{}\n", std::process::id())).expect("orphan");
    assert!(host.list().contains("driver gone, its worker still runs"));
    assert!(
        host.call(&["later", "alpha", "build", "ash", "live", "1m"])
            .status
            .success()
    );
    assert_eq!(
        host.call(&["wait", "alpha", "--timeout", "1"])
            .status
            .code(),
        Some(3)
    );
    fs::write(lock, b"4294967295\n").expect("gone");
    let path = host.record("live");
    let bytes = fs::read(&path).expect("record");
    let mut row: Value = serde_json::from_slice(&bytes).expect("row");
    row["pid_space"] = "pid:[7]".into();
    fs::write(&path, row.to_string()).expect("different space");
    let listing = host.list();
    assert!(listing.contains("ask on the host"));
    let running = Path::new(env!("CARGO_BIN_EXE_superloop-lane"))
        .canonicalize()
        .expect("lane path");
    let program = running.display();
    assert!(listing.contains(&format!("--host '{program}' waits alpha")));
    let later = host.call(&["later", "alpha", "build", "ash", "live", "1m"]);
    assert!(
        String::from_utf8_lossy(&later.stderr).contains("flatpak-spawn"),
        "{later:?}"
    );
    let summary = host.call(&["waits", "alpha", "--summary"]);
    assert!(String::from_utf8_lossy(&summary.stdout).contains("nobody waits"));
    assert!(String::from_utf8_lossy(&summary.stdout).contains("1 out of view"));
    let quiet = host.call(&["wait", "alpha", "--timeout", "1"]);
    assert_eq!(quiet.status.code(), Some(2), "{quiet:?}");
    assert!(String::from_utf8_lossy(&quiet.stderr).contains("--bridge"));
    host.change("seen", "live", false);
    assert!(
        !host
            .call(&[
                "seen",
                "alpha",
                "build",
                "ash",
                "live",
                "--confirm-uncertain"
            ])
            .status
            .success()
    );
    let denied = host.call(&["later", "alpha", "build", "ash", "live", "1m"]);
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("--host"),
        "{denied:?}"
    );
    row["deferred"] = Value::Null;
    row["postponements"] = 0.into();
    row["first_due"] = Value::Null;
    row["budget_seconds"] = 60.into();
    row["launch"] = "2001-01-01T00:00:00.000Z".into();
    row["deadline"] = "2001-01-01T00:01:00.000Z".into();
    fs::write(&path, row.to_string()).expect("overdue in other space");
    let due = host.call(&["waits", "alpha", "--summary"]);
    assert!(
        String::from_utf8_lossy(&due.stdout).contains("1 needs you, 1 out of view"),
        "{due:?}"
    );
    host.change("seen", "live", false);
    assert!(
        host.call(&[
            "seen",
            "alpha",
            "build",
            "ash",
            "live",
            "--confirm-uncertain"
        ])
        .status
        .success()
    );
    let taken = host.call(&["waits", "alpha", "--summary"]);
    assert!(String::from_utf8_lossy(&taken.stdout).contains("taken, not closed"));
    fs::rename(host.waits.join("seen/build.ash.live"), &path).expect("restore place");
    fs::write(path, bytes).expect("restore");
}

fn check_start(host: &Host, run: &Path) {
    let record = host.record("live");
    let bytes = fs::read(&record).expect("record");
    let mut row: Value = serde_json::from_slice(&bytes).expect("row");
    row["driver"] = Value::Null;
    let other = run.with_file_name("new-start");
    row["run"] = other.display().to_string().into();
    fs::write(&record, row.to_string()).expect("fresh");
    assert!(host.list().contains("live   starting"));
    assert!(!host.list().contains("then seen"));
    assert!(
        !host
            .call(&[
                "seen",
                "alpha",
                "build",
                "ash",
                "live",
                "--confirm-uncertain"
            ])
            .status
            .success()
    );
    let mut old: Value = serde_json::from_slice(&bytes).expect("base");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("epoch")
        .as_secs();
    let stamp = |seconds| lane_lifecycle::iso8601_utc(seconds).replace('Z', ".000Z");
    old["launch"] = stamp(now - 61).into();
    old["deadline"] = stamp(now - 1).into();
    old["driver"] = Value::Null;
    fs::write(&record, old.to_string()).expect("age");
    let other = run.join(".step-name");
    let before = fs::read(&other).expect("marker");
    fs::write(&other, b"earlier").expect("old name during resume");
    fs::write(
        run.join(".codex-lane.lock"),
        format!("{}\n", std::process::id()),
    )
    .expect("lock held during continuation");
    let rejected = host.call(&[
        "seen",
        "alpha",
        "build",
        "ash",
        "live",
        "--confirm-uncertain",
    ]);
    assert!(!rejected.status.success(), "{rejected:?}");
    fs::write(other, before).expect("marker restored");
}
