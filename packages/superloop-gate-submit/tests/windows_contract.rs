//! End-to-end contract tests on Windows: real Git against a local bare hub, and this
//! test binary copied to `ssh.exe` as the SSH double, below a fixture directory that a
//! debug build of the verifier takes for the system directory. No test can address a real
//! remote.
#![cfg(windows)]

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_gate_submit::{
    DETACHED_HEAD_DIAGNOSTIC, DIRTY_CHECKOUT_DIAGNOSTIC, HEAD_MISMATCH_DIAGNOSTIC,
    HOST_UNSUPPORTED_DIAGNOSTIC, INTERNAL_DIAGNOSTIC, MISSING_CLONE_PATH_DIAGNOSTIC,
    MISSING_REMOTE_RUNNER_DIAGNOSTIC, MISSING_RUST_ENV_DIAGNOSTIC, MISSING_SSH_ALIAS_DIAGNOSTIC,
    NAME_NOT_REPRESENTABLE_DIAGNOSTIC, PUSH_DIAGNOSTIC, REMOTE_DIAGNOSTIC,
    SEED_ANCESTRY_DIAGNOSTIC, SNAPSHOT_DIAGNOSTIC, USAGE_DIAGNOSTIC,
};

const RECORD: &str = "SUBMIT_SSH_DOUBLE_RECORD";
const STATUS: &str = "SUBMIT_SSH_DOUBLE_STATUS";
/// Last output of the double, with `{token}` in place of the invocation token.
const EVIDENCE: &str = "SUBMIT_SSH_DOUBLE_EVIDENCE";
const EARLY_LINE: &str = "early remote output\n";
const LAST_LINES: &str = "remote standard output\nremote standard error\n";
const LANE_REF: &str = "refs/heads/lane/R";

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    worktree: PathBuf,
    hub: PathBuf,
    temporary: PathBuf,
    ssh_client: PathBuf,
    ssh_record: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "superloop-gate-submit-windows-{}-{sequence}",
            std::process::id()
        ));
        let fixture = Self {
            worktree: root.join("worktree"),
            hub: root.join("hub.git"),
            temporary: root.join("temporary"),
            ssh_client: root.join(r"System32\OpenSSH\ssh.exe"),
            ssh_record: root.join("ssh.stdin"),
            root,
        };
        let tools = fixture.root.join("bin");
        let system = fixture.ssh_client.parent().expect("client directory");
        for directory in [
            &fixture.worktree,
            &fixture.hub,
            &fixture.temporary,
            &tools,
            system,
        ] {
            fs::create_dir_all(directory).expect("create fixture directory");
        }
        fs::write(fixture.root.join("gitconfig"), []).expect("write empty Git configuration");
        fs::copy(
            std::env::current_exe().expect("test executable"),
            &fixture.ssh_client,
        )
        .expect("place SSH double");
        fixture.git(&fixture.hub, &["init", "-q", "--bare"]);
        fixture.git(&fixture.worktree, &["init", "-q", "-b", "lane/R"]);
        fs::write(fixture.worktree.join("tracked.txt"), b"tracked\n").expect("write tracked file");
        fixture.git(&fixture.worktree, &["add", "tracked.txt"]);
        fixture.git(&fixture.worktree, &["commit", "-q", "-m", "base"]);
        fixture
    }

    fn isolate(&self, command: &mut Command) {
        for variable in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
            command.env_remove(variable);
        }
        command
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@invalid");
    }

    fn git(&self, repository: &Path, arguments: &[&str]) -> String {
        let mut command = Command::new("git");
        self.isolate(&mut command);
        let output = command
            .arg("-C")
            .arg(repository)
            .args(arguments)
            .output()
            .expect("fixture Git starts");
        assert!(
            output.status.success(),
            "fixture Git failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("fixture Git output")
            .trim()
            .to_owned()
    }

    fn verifier(&self) -> Command {
        let debug_build = cfg!(debug_assertions);
        assert!(
            debug_build,
            "only a debug build takes the SSH double; another would start the real client"
        );
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let path: OsString = std::env::join_paths(
            std::iter::once(self.root.join("bin")).chain(std::env::split_paths(&inherited)),
        )
        .expect("tool path");
        let mut command = Command::new(env!("CARGO_BIN_EXE_superloop-gate-submit"));
        self.isolate(&mut command);
        command
            .env("PATH", path)
            .env(
                "LANE_VERIFY_TEST_SYSTEM_DIRECTORY",
                self.root.join("System32"),
            )
            .env("TMP", &self.temporary)
            .env("TEMP", &self.temporary)
            .env(RECORD, &self.ssh_record)
            .env("LANE_VERIFY_SSH", "windows_ssh_double")
            .env("LANE_VERIFY_REMOTE_RUNNER", "--ignored")
            .env("LANE_VERIFY_CLONE", "/srv/orchestration-pack/worktree")
            .env(
                "LANE_VERIFY_RUST_ENV",
                "/srv/orchestration-pack/env/rust.sh",
            )
            .env("LANE_VERIFY_REMOTE", &self.hub)
            .env_remove("LANE_VERIFY_TARGET_DIR")
            .env_remove("LANE_VERIFY_TEST_PANIC")
            .env_remove("LANE_VERIFY_TEST_PANIC_AFTER_PARSE")
            .env_remove(STATUS)
            .env_remove(EVIDENCE);
        command
    }

    fn submit(&self, arguments: &[&str]) -> Output {
        self.submit_as(&mut self.verifier(), arguments)
    }

    fn submit_as(&self, verifier: &mut Command, arguments: &[&str]) -> Output {
        verifier
            .args(["-p", "alpha", "-n", "R"])
            .args(arguments)
            .arg(&self.worktree)
            .output()
            .expect("run verifier")
    }

    /// Put a file Windows cannot execute where the verifier looks first, so the real
    /// tool is never reached.
    fn break_tool(path: &Path) {
        fs::write(path, b"not a program\n").expect("place broken tool");
    }

    fn add_remote(&self, name: &str) -> PathBuf {
        let repository = self.root.join(format!("{name}.git"));
        let path = repository.to_str().expect("fixture path is Unicode");
        self.git(&self.worktree, &["remote", "add", name, path]);
        repository
    }

    fn add_reachable_remote(&self, name: &str) -> PathBuf {
        let repository = self.add_remote(name);
        fs::create_dir(&repository).expect("create remote directory");
        self.git(&repository, &["init", "-q", "--bare"]);
        repository
    }

    fn assert_nothing_left_the_host(&self) {
        assert_eq!(self.git(&self.hub, &["for-each-ref"]), "");
        assert!(!self.ssh_record.exists(), "SSH was started");
    }

    fn assert_temporary_index_is_gone(&self) {
        assert_eq!(
            fs::read_dir(&self.temporary)
                .expect("list temporary directory")
                .count(),
            0
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

/// Check the status and the one final report, and return everything printed before it.
fn before_report(output: &Output, status: i32, verdict: &str, name: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(status), "{stdout}");
    assert_eq!(output.stderr, b"");
    assert_eq!(
        stdout.matches("RUN-REPORT lane=verify-").count(),
        1,
        "{stdout}"
    );
    let start = stdout.find("RUN-REPORT lane=verify-").expect("one report");
    let (evidence, report) = stdout.split_at(start);
    assert!(
        report.starts_with(&format!(
            "RUN-REPORT lane=verify-{name} exit={status} wall="
        )),
        "{stdout}"
    );
    assert!(
        report.ends_with(&format!(
            "s verdict={verdict} ref=refs/lanes/verify-{name}\n"
        )),
        "{stdout}"
    );
    evidence.to_owned()
}

fn assert_ends(output: &Output, status: i32, diagnostic: &[u8], name: &str) {
    assert_eq!(
        before_report(output, status, "FAILED", name).as_bytes(),
        diagnostic
    );
}

/// The last sixty lines the SSH double prints.
fn relayed_tail() -> String {
    EARLY_LINE.repeat(58) + LAST_LINES
}

/// The invocation token that a committed-head script names.
fn probe_token(script: &str) -> Option<&str> {
    script
        .lines()
        .find_map(|line| line.strip_prefix("# superloop-gate-submit probe token="))
}

/// The SSH double: the verifier starts this binary as `ssh windows_ssh_double --ignored`,
/// which the test harness reads as a request for this one case. Like a node that prints a
/// long greeting, it writes more than the output pipe holds before it reads the script. It
/// exits itself, so the harness adds nothing after its last line and the status is chosen.
///
/// ´test:integration:windows-ssh-double´
#[test]
#[ignore = "runs only as the SSH double of the submission tests"]
#[expect(clippy::exit, reason = "the double returns the status under test")]
fn windows_ssh_double() {
    let Some(record) = std::env::var_os(RECORD) else {
        return;
    };
    let status = std::env::var(STATUS).map_or(0, |status| status.parse().expect("double status"));
    let (first, second) = LAST_LINES
        .split_once('\n')
        .expect("one line for each stream");
    let mut stdout = io::stdout();
    stdout
        .write_all(EARLY_LINE.repeat(16_384).as_bytes())
        .expect("write early output");
    let mut script = Vec::new();
    io::stdin()
        .read_to_end(&mut script)
        .expect("read remote script");
    let evidence = std::env::var(EVIDENCE).map_or_else(
        |_absent| String::new(),
        |evidence| {
            let script = std::str::from_utf8(&script).expect("script text");
            evidence.replace("{token}", probe_token(script).expect("probe line"))
        },
    );
    fs::write(record, script).expect("record remote script");
    writeln!(stdout, "{first}").expect("write standard output");
    stdout.flush().expect("flush standard output");
    io::stderr()
        .write_all(second.as_bytes())
        .expect("write standard error");
    stdout
        .write_all(evidence.as_bytes())
        .expect("write server evidence");
    stdout.flush().expect("flush server evidence");
    std::process::exit(status);
}

/// ´test:integration:windows-snapshot-reaches-hub-and-merges-remote-streams´
#[test]
fn windows_snapshot_reaches_hub_and_merges_remote_streams() {
    let fixture = Fixture::new();
    fs::write(fixture.worktree.join("untracked.txt"), b"untracked\n")
        .expect("write untracked file");
    let index = fixture.worktree.join(".git").join("index");
    let index_before = fs::read(&index).expect("read index");

    let output = fixture.submit(&[]);

    assert_eq!(before_report(&output, 0, "ok", "R"), relayed_tail());
    let script = fs::read(&fixture.ssh_record).expect("read recorded script");
    assert!(script.starts_with(
        b"set -e; . /srv/orchestration-pack/env/rust.sh; cd /srv/orchestration-pack/worktree\n"
    ));
    assert!(
        !script.contains(&b'\r'),
        "the Linux node receives LF line ends"
    );
    assert_eq!(
        fixture.git(&fixture.hub, &["rev-parse", "refs/lanes/verify-R^"]),
        fixture.git(&fixture.worktree, &["rev-parse", "HEAD"])
    );
    assert_eq!(
        fixture.git(
            &fixture.hub,
            &["ls-tree", "--name-only", "refs/lanes/verify-R"]
        ),
        "tracked.txt\nuntracked.txt"
    );
    assert_eq!(fs::read(&index).expect("read index again"), index_before);
    fixture.assert_temporary_index_is_gone();
}

/// ´test:integration:windows-committed-head-binds-the-server-object´
#[test]
fn windows_committed_head_binds_the_server_object() {
    let fixture = Fixture::new();
    let seed = fixture.git(&fixture.worktree, &["rev-parse", "HEAD"]);
    fixture.git(
        &fixture.worktree,
        &["commit", "-q", "--allow-empty", "-m", "lane"],
    );
    let head = fixture.git(&fixture.worktree, &["rev-parse", "HEAD"]);
    let checked_out = format!("CHECKED-OUT object={head} ref={LANE_REF} token={{token}}\n");
    let seeded = format!(
        "SEED-ANCESTRY object={head} seed={seed} token={{token}} result=descendant\n{checked_out}"
    );
    let mut tokens = Vec::new();
    for (arguments, evidence) in [
        (&["--committed-head", LANE_REF][..], &checked_out),
        (
            &["--committed-head", LANE_REF, "--seed-object", &seed][..],
            &seeded,
        ),
    ] {
        let output = fixture.submit_as(fixture.verifier().env(EVIDENCE, evidence), arguments);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{stdout}");
        assert_eq!(output.stderr, b"");
        assert!(
            stdout.ends_with(&format!(
                "s verdict=ok ref=refs/lanes/verify-R object={head}\n"
            )),
            "{stdout}"
        );
        assert_eq!(
            fixture.git(&fixture.hub, &["rev-parse", "refs/lanes/verify-R"]),
            head
        );
        let script = fs::read_to_string(&fixture.ssh_record).expect("read recorded script");
        tokens.push(probe_token(&script).expect("probe line").to_owned());
    }
    assert_ne!(tokens[0], tokens[1], "each run draws its own token");
}

/// ´test:integration:windows-committed-head-rejects-a-line-with-another-token´
#[test]
fn windows_committed_head_rejects_a_line_with_another_token() {
    let fixture = Fixture::new();
    let head = fixture.git(&fixture.worktree, &["rev-parse", "HEAD"]);
    let forged = format!(
        "CHECKED-OUT object={head} ref={LANE_REF} token={}\n",
        "0".repeat(32)
    );
    let output = fixture.submit_as(
        fixture.verifier().env(EVIDENCE, forged),
        &["--committed-head", LANE_REF],
    );
    let evidence = before_report(&output, 1, "FAILED", "R");
    assert!(
        evidence.contains("superloop-gate-submit: checked_out_unbound: "),
        "{evidence}"
    );
}

/// The double stays on the tool path, so a search would find it and push.
///
/// ´test:integration:windows-missing-system-client-refuses-before-transport´
#[test]
fn windows_missing_system_client_refuses_before_transport() {
    let fixture = Fixture::new();
    fs::rename(
        &fixture.ssh_client,
        fixture.root.join("bin").join("ssh.exe"),
    )
    .expect("move SSH double to the tool path");
    for arguments in [&[][..], &["--committed-head", LANE_REF]] {
        let output = fixture.submit(arguments);
        assert_ends(&output, 2, HOST_UNSUPPORTED_DIAGNOSTIC, "R");
        fixture.assert_nothing_left_the_host();
        fixture.assert_temporary_index_is_gone();
    }
}

/// ´test:integration:windows-committed-head-names-a-foreign-seed´
#[test]
fn windows_committed_head_names_a_foreign_seed() {
    let fixture = Fixture::new();
    let foreign = fixture.git(
        &fixture.worktree,
        &["commit-tree", "HEAD^{tree}", "-m", "foreign"],
    );
    let output = fixture.submit(&["--committed-head", LANE_REF, "--seed-object", &foreign]);
    assert_ends(&output, 1, SEED_ANCESTRY_DIAGNOSTIC, "R");
    fixture.assert_nothing_left_the_host();
}

/// ´test:integration:windows-push-remote-refuses-a-branch-outside-unicode´
#[test]
fn windows_push_remote_refuses_a_branch_outside_unicode() {
    let fixture = Fixture::new();
    fs::write(
        fixture.worktree.join(".git").join("HEAD"),
        b"ref: refs/heads/lane/\xe9\n",
    )
    .expect("select branch with a non-Unicode name");
    let output = fixture.submit(&["--push-remote", "mirror"]);
    assert_ends(&output, 2, NAME_NOT_REPRESENTABLE_DIAGNOSTIC, "unknown");
    fixture.assert_nothing_left_the_host();
}

/// ´test:integration:windows-usage-errors-return-two-with-one-report´
#[test]
fn windows_usage_errors_return_two_with_one_report() {
    let fixture = Fixture::new();
    let worktree = fixture.worktree.to_str().expect("fixture path is Unicode");
    for arguments in [
        &[][..],
        &["-p", "alpha"],
        &[worktree],
        &["-p", "", worktree],
        &["-p", "alpha", worktree, "extra"],
        &["-p", "alpha", "-Z", worktree],
        &["-p", "alpha", "--unknown", worktree],
        &["-p", "alpha,,beta", worktree],
        &["-p", "alpha", "-n", "bad name", worktree],
        &["-p", "alpha", "--seed-object", "a", worktree],
    ] {
        let output = fixture
            .verifier()
            .args(arguments)
            .output()
            .expect("run verifier");
        assert_ends(&output, 2, USAGE_DIAGNOSTIC, "unknown");
    }
    fixture.assert_nothing_left_the_host();
}

/// ´test:integration:windows-missing-profile-fields-are-named´
#[test]
fn windows_missing_profile_fields_are_named() {
    let fixture = Fixture::new();
    for (variable, diagnostic) in [
        ("LANE_VERIFY_SSH", MISSING_SSH_ALIAS_DIAGNOSTIC),
        ("LANE_VERIFY_CLONE", MISSING_CLONE_PATH_DIAGNOSTIC),
        (
            "LANE_VERIFY_REMOTE_RUNNER",
            MISSING_REMOTE_RUNNER_DIAGNOSTIC,
        ),
        ("LANE_VERIFY_RUST_ENV", MISSING_RUST_ENV_DIAGNOSTIC),
    ] {
        let output = fixture.submit_as(fixture.verifier().env_remove(variable), &[]);
        assert_ends(&output, 2, diagnostic, "unknown");
    }
    fixture.assert_nothing_left_the_host();
}

/// ´test:integration:windows-panics-are-suppressed-into-one-failed-report´
#[test]
fn windows_panics_are_suppressed_into_one_failed_report() {
    let fixture = Fixture::new();
    for variable in [
        "LANE_VERIFY_TEST_PANIC",
        "LANE_VERIFY_TEST_PANIC_AFTER_PARSE",
    ] {
        let output = fixture.submit_as(fixture.verifier().env(variable, "secret-payload"), &[]);
        assert_ends(&output, 1, INTERNAL_DIAGNOSTIC, "unknown");
    }
    fixture.assert_nothing_left_the_host();
}

/// ´test:integration:windows-unsuitable-checkouts-refuse-before-transport´
#[test]
fn windows_unsuitable_checkouts_refuse_before_transport() {
    let fixture = Fixture::new();
    let other = fixture.submit(&["--committed-head", "refs/heads/lane/other"]);
    assert_ends(&other, 2, HEAD_MISMATCH_DIAGNOSTIC, "unknown");

    fixture.git(&fixture.worktree, &["checkout", "-q", "--detach"]);
    let detached = fixture.submit(&["--push-remote", "mirror"]);
    assert_ends(&detached, 2, DETACHED_HEAD_DIAGNOSTIC, "unknown");

    fs::write(fixture.worktree.join("untracked.txt"), b"untracked\n")
        .expect("write untracked file");
    let dirty = fixture.submit(&["--committed-head", LANE_REF]);
    assert_ends(&dirty, 2, DIRTY_CHECKOUT_DIAGNOSTIC, "unknown");
    fixture.assert_nothing_left_the_host();
}

/// ´test:integration:windows-remote-statuses-map-to-declared-verdicts´
#[test]
fn windows_remote_statuses_map_to_declared_verdicts() {
    let fixture = Fixture::new();
    let mirror = fixture.add_reachable_remote("mirror");
    let undeclared = std::str::from_utf8(REMOTE_DIAGNOSTIC).expect("ASCII diagnostic");
    for (remote, status, diagnostic) in [
        ("1", 1, ""),
        ("2", 2, ""),
        ("7", 1, undeclared),
        ("255", 1, undeclared),
    ] {
        let output = fixture.submit_as(
            fixture.verifier().env(STATUS, remote),
            &["--push-remote", "mirror"],
        );
        assert_eq!(
            before_report(&output, status, "FAILED", "R"),
            relayed_tail() + diagnostic,
            "remote status {remote}"
        );
        assert_eq!(fixture.git(&mirror, &["for-each-ref"]), "");
    }
}

/// ´test:integration:windows-green-gates-push-each-remote-despite-a-failure´
#[test]
fn windows_green_gates_push_each_remote_despite_a_failure() {
    let fixture = Fixture::new();
    fixture.add_remote("absent");
    let mirror = fixture.add_reachable_remote("mirror");
    for (remotes, status, verdict) in [
        (
            &[("absent", "FAILED"), ("mirror", "ok")][..],
            3,
            "PUSH-FAILED",
        ),
        (&[("mirror", "ok")][..], 0, "ok"),
    ] {
        let arguments = remotes
            .iter()
            .flat_map(|(remote, _)| ["--push-remote", remote])
            .collect::<Vec<_>>();
        let output = fixture.submit(&arguments);
        let evidence = before_report(&output, status, verdict, "R");
        let reports = evidence
            .strip_prefix(&relayed_tail())
            .expect("push reports follow the remote tail")
            .lines()
            .collect::<Vec<_>>();
        assert_eq!(reports.len(), remotes.len(), "{evidence}");
        for (report, (remote, pushed)) in reports.iter().zip(remotes) {
            assert!(
                report.starts_with(&format!("PUSH-REPORT remote={remote} wall="))
                    && report.ends_with(&format!("s verdict={pushed}")),
                "{report}"
            );
        }
        assert_eq!(
            fixture.git(&mirror, &["rev-parse", LANE_REF]),
            fixture.git(&fixture.worktree, &["rev-parse", "HEAD"])
        );
    }
}

/// ´test:integration:windows-local-failures-name-the-step-and-clean-the-index´
#[test]
fn windows_local_failures_name_the_step_and_clean_the_index() {
    let push = Fixture::new();
    let absent = push.root.join("absent.git");
    let output = push.submit_as(push.verifier().env("LANE_VERIFY_REMOTE", absent), &[]);
    assert_local_failure(&push, &output, "git push", PUSH_DIAGNOSTIC);

    let snapshot = Fixture::new();
    fs::write(
        snapshot.worktree.join(".git").join("index"),
        b"not an index\n",
    )
    .expect("damage index");
    let output = snapshot.submit(&[]);
    assert_local_failure(&snapshot, &output, "git add -A .", SNAPSHOT_DIAGNOSTIC);

    let tool = Fixture::new();
    Fixture::break_tool(&tool.root.join("bin").join("git.exe"));
    let output = tool.submit(&[]);
    assert_local_failure(&tool, &output, "git rev-parse HEAD", SNAPSHOT_DIAGNOSTIC);
}

fn assert_local_failure(fixture: &Fixture, output: &Output, step: &str, diagnostic: &[u8]) {
    let evidence = before_report(output, 1, "FAILED", "R");
    let diagnostic = std::str::from_utf8(diagnostic).expect("ASCII diagnostic");
    let reason = evidence
        .strip_prefix(&format!("superloop-gate-submit: {step} failed\n"))
        .and_then(|rest| rest.strip_suffix(diagnostic));
    assert!(
        reason.is_some_and(|reason| !reason.trim().is_empty()),
        "{evidence}"
    );
    fixture.assert_nothing_left_the_host();
    fixture.assert_temporary_index_is_gone();
}

/// ´test:integration:windows-ssh-that-cannot-start-is-a-remote-failure´
#[test]
fn windows_ssh_that_cannot_start_is_a_remote_failure() {
    let fixture = Fixture::new();
    Fixture::break_tool(&fixture.ssh_client);
    let output = fixture.submit(&[]);
    assert_ends(&output, 1, REMOTE_DIAGNOSTIC, "R");
    fixture.assert_temporary_index_is_gone();
}
