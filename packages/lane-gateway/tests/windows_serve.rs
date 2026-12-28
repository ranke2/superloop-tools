//! The service process on Windows, from a request file to its result file.
//!
//! The mirror is a local bare repository, and the runner is this test program in
//! [`mirror_runner_role`]. It stands for the Linux node: it maps the node's checkout path to a
//! local clone. The request helper is a batch file with fixed answers, because the built one
//! refuses every change on Windows. No proposal is therefore served here.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`mirror_runner_role`] |  | — |
//! | [`windows_gateway_carries_a_request_from_snapshot_to_result`] |  | — |
//! | [`windows_gateway_restart_replays_nothing_and_survives_a_bad_request_path`] |  | — |
//! | [`windows_gateway_names_a_refusing_request_helper`] |  | — |
//! | [`windows_gateway_names_a_helper_that_only_reads`] |  | — |
//! | [`windows_gateway_admits_a_journal_only_by_its_conflict`] |  | — |

#![cfg(windows)]

use std::ffi::OsString;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use superloop_cli_common::platform::unit::{
    Limits, Priority, StartRecord, StopRequest, Stream, Unit, Wait, spawn,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_gateway-service");
const NODE_CHECKOUT: &str = "/srv/lane";
const LANE_REF: &str = "refs/lanes/gateway/lane-a";
/// Ends a hung test and measures nothing. A push starts more than twenty processes one after
/// another, which can take almost three minutes while every processor is occupied.
const PATIENCE: Duration = Duration::from_secs(600);
/// Wall budget of the registered commands: enough for a busy host, below [`PATIENCE`].
const BUDGET_SECONDS: u64 = 300;
/// Answers without a proposal and records the phase of each call.
const EMPTY_JOURNAL: &str = "@set /p input=\r\n\
    @echo %~1>>\"%~dp0calls.txt\"\r\n\
    @echo {\"rows\":[]}\r\n\
    @exit /b 0\r\n";
const PUSH: &str = r#"{"schema":1,"seq":1,"op":"push"}"#;

/// A helper that reads an empty journal and ends every commit with this diagnostic.
fn refusing_commits(class: &str, detail: &str) -> String {
    format!(
        "@set /p input=\r\n\
         @if \"%~1\"==\"--owner-scoped-commit\" goto refuse\r\n\
         @echo {{\"rows\":[]}}\r\n\
         @exit /b 0\r\n\
         :refuse\r\n\
         @echo {{\"class\":\"{class}\",\"detail\":\"{detail}\"}}>&2\r\n\
         @exit /b 2\r\n"
    )
}

/// A registered lane whose worktree has one commit and one edit after it.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str, helper: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("gateway-windows-{name}-{}", std::process::id()));
        let fixture = Self { root };
        let worktree = fixture.path("worktree");
        let package = worktree.join("packages").join("part");
        fs::create_dir_all(&package).expect("package");
        fs::create_dir(worktree.join(".lane")).expect("protocol directory");
        fs::write(fixture.path("requests.cmd"), helper).expect("request helper");
        git(&fixture.root, &["init", "--bare", "--quiet", "mirror.git"]);
        git(&fixture.root, &["init", "--quiet", "checkout"]);
        git(&worktree, &["init", "--quiet"]);
        fs::write(package.join("Cargo.toml"), "[package]\nname = \"part\"\n").expect("manifest");
        fs::write(package.join("tracked.txt"), "base\n").expect("tracked file");
        git(&worktree, &["add", "--all"]);
        git(
            &worktree,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@localhost",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "-m",
                "base",
            ],
        );
        fs::write(package.join("tracked.txt"), "changed\n").expect("tracked edit");

        let source = fixture.path("lane-a.toml");
        fs::write(&source, fixture.registration()).expect("registration source");
        let output = fixture.command(&["register", source.to_str().expect("text path")]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        fixture
    }

    fn registration(&self) -> String {
        let commands = [
            "fmt-check",
            "fmt-diff",
            "clippy",
            "test",
            "corpus-names",
            "clippy-fix-diff",
        ]
        .map(|name| {
            let argv = if name == "test" {
                r#"["cargo", "test", "--package", "part"]"#
            } else {
                r#"["show", "packages/part/tracked.txt"]"#
            };
            format!("[commands.{name}]\nargv = {argv}\nwall_budget_seconds = {BUDGET_SECONDS}\n")
        })
        .concat();
        format!(
            "schema = 1\nlane = \"lane-a\"\nworktree = '{}'\npackages = [\"part\"]\n\
             base_commit = \"{}\"\nmirror_remote = '{}'\nmirror_checkout = \"{NODE_CHECKOUT}\"\n\
             {commands}",
            self.path("worktree").display(),
            git(&self.path("worktree"), &["rev-parse", "HEAD"]),
            self.path("mirror.git").display(),
        )
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn state(&self, name: &str) -> PathBuf {
        self.path("state").join(name)
    }

    fn lane_file(&self, name: &str) -> PathBuf {
        self.path("worktree").join(".lane").join(name)
    }

    /// The complete environment of the service. It names no stop event of the test itself.
    fn environment(&self) -> Vec<(OsString, OsString)> {
        let program = std::env::current_exe().expect("test program");
        let runner = serde_json::json!([
            program,
            "mirror_runner_role",
            "--exact",
            "--ignored",
            "--nocapture",
            self.path("checkout"),
        ]);
        let mut environment: Vec<(OsString, OsString)> = vec![
            ("LANE_GATEWAY_STATE".into(), self.path("state").into()),
            ("LANE_GATEWAY_RUNNER_ARGV".into(), runner.to_string().into()),
            ("LANE_GATEWAY_POLL_MILLIS".into(), "20".into()),
            ("LANE_GATEWAY_HEARTBEAT_MILLIS".into(), "100".into()),
            (
                "SUPERLOOP_GATEWAY_REQUESTS_HELPER".into(),
                self.path("requests.cmd").into(),
            ),
            (
                "PERMISSION_TRIAGE_LOOP_REGISTRY".into(),
                self.path("registry").into(),
            ),
            ("SUPERLOOP_GATEWAY_LOOP".into(), "fixture".into()),
        ];
        for kept in ["PATH", "SystemRoot", "TEMP", "USERPROFILE"] {
            if let Some(value) = std::env::var_os(kept) {
                environment.push((kept.into(), value));
            }
        }
        environment
    }

    fn command(&self, arguments: &[&str]) -> Output {
        Command::new(PROGRAM)
            .args(arguments)
            .env_clear()
            .envs(self.environment())
            .output()
            .expect("private CLI")
    }

    fn serve(&self) -> Unit {
        spawn(StartRecord {
            program: PROGRAM.into(),
            arguments: vec!["serve".into()],
            environment: self.environment(),
            directory: std::env::temp_dir(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Pipe,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: true,
            name: None,
        })
        .expect("supervised service")
    }

    /// Publish a request as a worker does: write a sibling and rename it over the file.
    fn request(&self, source: &str) {
        let staged = self.lane_file("request.tmp");
        fs::write(&staged, source).expect("staged request");
        wait_for("the request file stays in use", || {
            fs::rename(&staged, self.lane_file("request.json")).ok()
        });
    }

    fn result(&self, accepts: impl Fn(&Value) -> bool) -> Value {
        wait_for("no expected result", || {
            json(&self.lane_file("result.json")).filter(&accepts)
        })
    }

    /// Store two predecessor proposals and return their folder. The first is resolved and needs no
    /// journal. It stays with the unresolved one when a migration is refused.
    fn parked_proposals(&self) -> PathBuf {
        let proposals = self.state("proposals").join("lane-a");
        let verdicts = self.state("proposal-verdicts").join("lane-a");
        fs::create_dir_all(&proposals).expect("proposals");
        fs::create_dir_all(&verdicts).expect("verdicts");
        for seq in [1, 2] {
            let proposal = serde_json::json!({
                "schema": 1,
                "lane": "lane-a",
                "seq": seq,
                "argv": ["cargo"],
                "reason": "fixture",
                "queued_unix_ms": 0,
                "timeout_seconds": 60,
            });
            fs::write(proposals.join(format!("{seq}.json")), proposal.to_string())
                .expect("proposal");
        }
        fs::write(
            verdicts.join("1.json"),
            r#"{"schema":1,"actor":"orchestrator","verdict":{"seq":1,"decision":"denied","reason":"fixture","wall_millis":0},"resolved_unix_ms":1}"#,
        )
        .expect("verdict");
        proposals
    }

    /// Require that no migration moved a proposal, and that the service passes the refusal on
    /// with this status before it creates an absent state directory.
    #[track_caller]
    fn refuses_unchanged(&self, proposals: &Path, status: u32, refusal: &str) {
        assert!(proposals.join("1.json").exists());
        assert!(proposals.join("2.json").exists());
        assert!(!self.state("migrated-proposals").exists());
        // Without a state directory every write of the service would show.
        fs::remove_dir_all(self.path("state")).expect("state removed");
        let diagnostic = exited(self.serve(), status);
        assert!(diagnostic.contains(refusal), "{diagnostic}");
        assert!(!self.path("state").exists());
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.state("audit").join("lane-a.jsonl")).expect("audit")
    }

    /// The queries for decided proposals so far. The service sends one at the beginning of every
    /// pass.
    fn pending_queries(&self) -> Option<usize> {
        let calls = fs::read_to_string(self.path("calls.txt")).ok()?;
        Some(calls.matches("--owner-gateway-pending").count())
    }

    /// Require an end by itself with status 0, and return the last heartbeat.
    fn ended(&self, unit: Unit) -> Value {
        exited(unit, 0);
        let heartbeat = json(&self.state("serve-heartbeat.json")).expect("heartbeat");
        assert_eq!(heartbeat["process_state"], "stopped");
        heartbeat
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

/// Require an end by itself, and return the diagnostic stream.
#[track_caller]
fn exited(mut unit: Unit, status: u32) -> String {
    let ended = unit.wait(Some(PATIENCE)).expect("wait");
    // A service that goes on would hold the diagnostic stream and the fixture open.
    assert!(unit.end(1, PATIENCE).expect("end"));
    let mut diagnostic = String::new();
    let mut stderr = unit.stderr.take().expect("diagnostic stream");
    stderr.read_to_string(&mut diagnostic).expect("diagnostic");
    assert_eq!(ended, Wait::Exited(status), "{diagnostic}");
    diagnostic
}

#[track_caller]
fn wait_for<T>(missing: &str, mut observe: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = observe() {
            return value;
        }
        assert!(started.elapsed() < PATIENCE, "{missing}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn git(directory: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env("LC_ALL", "C")
        .output()
        .expect("git starts");
    assert!(output.status.success(), "{arguments:?}: {output:?}");
    String::from_utf8(output.stdout)
        .expect("text output")
        .trim()
        .to_owned()
}

/// Child side of the runs: fetch the lane's snapshot from its mirror, check out the commit the
/// gateway names, and print one file of it.
///
/// ´test:integration:mirror-runner-role´
#[test]
#[ignore = "the service of the other tests starts it as its runner"]
fn mirror_runner_role() {
    let words: Vec<_> = std::env::args().collect();
    let [.., checkout, node, command, file] = words.as_slice() else {
        return;
    };
    if (node.as_str(), command.as_str()) != (NODE_CHECKOUT, "show") {
        return;
    }
    let setting = |name: &str| std::env::var(name).expect(name);
    let checkout = Path::new(checkout);
    let remote = setting("LANE_GATEWAY_MIRROR_REMOTE");
    git(checkout, &["fetch", "--quiet", &remote, LANE_REF]);
    let commit = setting("LANE_GATEWAY_MIRROR_COMMIT");
    git(checkout, &["reset", "--hard", "--quiet", &commit]);
    let content = fs::read_to_string(checkout.join(file)).expect("checked-out file");
    // The harness can leave an unfinished line before the report.
    write!(
        std::io::stdout(),
        "\n[head={}]\n[content={}]\n[budget={}]\n",
        git(checkout, &["rev-parse", "HEAD"]),
        content.trim(),
        setting("LANE_GATEWAY_WALL_BUDGET_SECONDS"),
    )
    .expect("report");
}

/// The edit after the base commit comes back through snapshot, mirror and checkout. The stop
/// file ends the service with status 0.
///
/// ´test:integration:windows-gateway-carries-a-request-from-snapshot-to-result´
#[test]
fn windows_gateway_carries_a_request_from_snapshot_to_result() {
    let fixture = Fixture::new("serve", EMPTY_JOURNAL);
    let unit = fixture.serve();

    fixture.request(PUSH);
    let pushed = fixture.result(|result| result["seq"] == 1);
    assert_eq!(pushed["verdict"], "success", "{pushed}");
    let commit = pushed["commit_id"].as_str().expect("snapshot");
    assert_eq!(
        git(&fixture.path("mirror.git"), &["rev-parse", LANE_REF]),
        commit
    );

    fixture.request(r#"{"schema":1,"seq":2,"op":"run","command":"clippy"}"#);
    let run = fixture.result(|result| result["seq"] == 2);
    assert_eq!(run["verdict"], "success", "{run}");
    assert_eq!(run["exit_code"], 0, "{run}");
    assert_eq!(run["commit_id"], commit);
    assert_eq!(run["cargo_target_dir"], "/srv/lane/target");
    let stdout = run["stdout"].as_str().expect("output");
    for line in [
        format!("[head={commit}]"),
        "[content=changed]".to_owned(),
        format!("[budget={BUDGET_SECONDS}]"),
    ] {
        assert!(stdout.lines().any(|found| found == line), "{line}: {run}");
    }

    fs::write(fixture.state("shutdown"), "stop\n").expect("stop file");
    let heartbeat = fixture.ended(unit);
    assert_eq!(heartbeat["stop_reason"], "shutdown_flag");
    assert_eq!(heartbeat["activity"], "clean_shutdown");
    assert!(!fixture.state("serve-crash.json").exists());
    assert_eq!(fixture.audit().lines().count(), 4);

    let output = fixture.command(&["deregister", "lane-a"]);
    assert!(output.status.success(), "{output:?}");
    let output = fixture.command(&["status"]);
    let status: Value = serde_json::from_slice(&output.stdout).expect("status");
    assert_eq!(status["lanes"], serde_json::json!([]));
}

/// The accepted request file still lies there when the second service starts. A directory in its
/// place is refused once, and the lane is served again afterwards.
///
/// ´test:integration:windows-gateway-restart-replays-nothing-and-survives-a-bad-request-path´
#[test]
fn windows_gateway_restart_replays_nothing_and_survives_a_bad_request_path() {
    let fixture = Fixture::new("restart", EMPTY_JOURNAL);
    let stop = |unit: Unit| {
        assert_eq!(unit.request_stop().expect("stop"), StopRequest::EventSet);
        let heartbeat = fixture.ended(unit);
        assert_eq!(heartbeat["stop_reason"], "signal_terminate");
        assert_eq!(heartbeat["activity"], "signal_stop");
    };
    let unit = fixture.serve();
    fixture.request(PUSH);
    fixture.result(|result| result["seq"] == 1);
    stop(unit);
    let served = fixture.audit();
    let queries = fixture.pending_queries().expect("journal queries");

    let unit = fixture.serve();
    // The beginning of a third pass: two passes are complete.
    wait_for("the second service makes no third pass", || {
        fixture.pending_queries().filter(|&now| now >= queries + 3)
    });
    assert_eq!(fixture.audit(), served);

    let request = fixture.lane_file("request.json");
    wait_for("the request file stays in use", || {
        fs::remove_file(&request).ok()
    });
    fs::create_dir(&request).expect("directory in place of the request");
    let refused = fixture.result(|result| result["seq"].is_null());
    assert_eq!(refused["refusal"]["rule"], "request_path_invalid");
    assert_eq!(refused["stderr"], "directory");
    // The service holds the directory for a moment in every pass.
    wait_for("the directory stays in use", || {
        fs::remove_dir(&request).ok()
    });

    fixture.request(r#"{"schema":1,"seq":2,"op":"run","command":"shell"}"#);
    let refused = fixture.result(|result| result["seq"] == 2);
    assert_eq!(refused["refusal"]["rule"], "unknown_roster_command");
    stop(unit);
    let audit = fixture.audit();
    assert!(audit.starts_with(&served), "{audit}");
    assert!(!audit.contains("sequence_replay"), "{audit}");
    assert_eq!(audit.matches("request_path_invalid").count(), 1, "{audit}");
}

/// The helper refuses every call. Every command that reads the journal passes the refusal on with
/// status 2 and leaves what it found.
///
/// ´test:integration:windows-gateway-names-a-refusing-request-helper´
#[test]
fn windows_gateway_names_a_refusing_request_helper() {
    const REFUSAL: &str = "host-unsupported: requests-helper requires a request store";
    let fixture = Fixture::new(
        "helper",
        &format!(
            "@set /p input=\r\n\
             @echo {{\"class\":\"host-unsupported\",\"detail\":\"{REFUSAL}\"}}>&2\r\n\
             @exit /b 2\r\n"
        ),
    );
    let withdrawal = fixture.path("withdraw.json");
    fs::write(
        &withdrawal,
        r#"{"schema":1,"seq":3,"op":"withdraw","proposal_lane":"lane-a","proposal_seq":2}"#,
    )
    .expect("withdrawal");
    let proposals = fixture.parked_proposals();

    for arguments in [
        &[
            "check-request",
            "lane-a",
            withdrawal.to_str().expect("text path"),
        ][..],
        &["deregister", "lane-a"],
        &["migrate-proposals"],
    ] {
        let output = fixture.command(arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains(REFUSAL), "{diagnostic}");
    }
    assert!(fixture.state("registrations").join("lane-a.toml").exists());
    fixture.refuses_unchanged(&proposals, 2, REFUSAL);
}

/// The helper answers as the built one does on Windows: it reads the journal and refuses a commit.
/// The commands that change the journal end with that refusal, and one that only reads it works.
///
/// ´test:integration:windows-gateway-names-a-helper-that-only-reads´
#[test]
fn windows_gateway_names_a_helper_that_only_reads() {
    const DETAIL: &str = "request publication requires a declared durability for directory entries";
    let refusal = format!("durability-undeclared: {DETAIL}");
    let fixture = Fixture::new("reader", &refusing_commits("durability-undeclared", DETAIL));
    let output = fixture.command(&["deregister", "lane-a"]);
    assert!(output.status.success(), "{output:?}");

    let source = fixture.path("lane-a.toml");
    let output = fixture.command(&["register", source.to_str().expect("text path")]);
    assert!(output.status.success(), "{output:?}");
    let proposals = fixture.parked_proposals();
    let output = fixture.command(&["migrate-proposals"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(diagnostic.contains(&refusal), "{diagnostic}");
    fixture.refuses_unchanged(&proposals, 2, &refusal);
}

/// Only the conflict of the impossible stored state shows that a commit reaches the journal. After
/// it the migration moves the resolved proposal and ends at the commit of the other one. A failure
/// of a general class ends both commands with status 1 before an effect.
///
/// ´test:integration:windows-gateway-admits-a-journal-only-by-its-conflict´
#[test]
fn windows_gateway_admits_a_journal_only_by_its_conflict() {
    const DETAIL: &str = "scoped owner envelope fields";
    let fixture = Fixture::new("envelope", &refusing_commits("requests-helper", DETAIL));
    let proposals = fixture.parked_proposals();
    let refused_migration = |detail: &str| {
        let output = fixture.command(&["migrate-proposals"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(diagnostic.contains(detail), "{diagnostic}");
    };
    refused_migration(DETAIL);
    fixture.refuses_unchanged(&proposals, 1, DETAIL);

    let source = fixture.path("lane-a.toml");
    let output = fixture.command(&["register", source.to_str().expect("text path")]);
    assert!(output.status.success(), "{output:?}");
    fixture.parked_proposals();
    let conflict = refusing_commits("requests-conflict", "stored state");
    fs::write(fixture.path("requests.cmd"), conflict).expect("request helper");
    refused_migration("requests-conflict");
    assert!(!proposals.join("1.json").exists());
    assert!(proposals.join("2.json").exists());
}
