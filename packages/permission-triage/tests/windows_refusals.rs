#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use permission_triage::role::local_path;
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;

const MARKER: &str = "caller-supplied-marker";

fn hook() -> Command {
    Command::new(env!("CARGO_BIN_EXE_permission-triage-hook"))
}

fn helper() -> Command {
    Command::new(env!("CARGO_BIN_EXE_requests-helper"))
}

fn assemble() -> Command {
    Command::new(env!("CARGO_BIN_EXE_permission-triage-assemble"))
}

fn topology() -> Command {
    Command::new(env!("CARGO_BIN_EXE_permission-triage-topology"))
}

struct Profile(PathBuf);

impl Drop for Profile {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// Run with an empty directory as profile, temporary and working directory, and
/// require that it stays empty and that no caller text returns.
fn run(name: &str, mut command: Command, arguments: &[&str], input: &[u8]) -> Output {
    let profile =
        Profile(std::env::temp_dir().join(format!("triage-refusal-{name}-{}", std::process::id())));
    let root = &profile.0;
    fs::create_dir(root).expect("fresh profile");
    command
        .args(arguments)
        .current_dir(root)
        .env("PERMISSION_TRIAGE_MODE", MARKER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
    ] {
        command.env(key, root);
    }
    for key in [
        "PERMISSION_TRIAGE_STATE_ROOT",
        "PERMISSION_TRIAGE_OWNER_RUBRIC",
        "PERMISSION_TRIAGE_LOOP_REGISTRY",
    ] {
        command.env(key, root.join(MARKER));
    }
    let mut child = command.spawn().expect("program");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input)
        .expect("the program accepts its whole input");
    let output = child.wait_with_output().expect("program output");
    assert_eq!(fs::read_dir(root).expect("profile listing").count(), 0);
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(MARKER));
    }
    output
}

/// ´test:integration:windows-hook-without-a-mode-denies-closed´
#[test]
fn windows_hook_without_a_mode_denies_closed() {
    // More than a pipe holds: an undrained input would fail the writer.
    let input = MARKER.repeat(20_000);
    let output = run("hook", hook(), &["hook"], input.as_bytes());
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let response = decision(&output);
    assert_eq!(response["hookEventName"], "PreToolUse");
    assert_eq!(response["permissionDecision"], "deny");
    assert_eq!(
        response["permissionDecisionReason"],
        "infrastructure-failure: permission triage mode is missing or malformed; no policy judgment was made"
    );
}

/// The decision of one response on standard output.
fn decision(output: &Output) -> Value {
    let response: Value = serde_json::from_slice(&output.stdout).expect("one response");
    response["hookSpecificOutput"].clone()
}

/// One registered loop below an own profile without a ledger. Every object is private.
struct Loop(Profile);

impl Loop {
    fn new(label: &str) -> Self {
        // The canonical form has no link and no short name in it.
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let root = local_path(&base)
            .expect("local temporary directory")
            .join(format!("triage-hook-{label}-{}", std::process::id()));
        fs::create_dir(&root).expect("fresh fixture");
        let own = Self(Profile(root));
        for name in ["registry", "state", "work"] {
            let parent = Dir::open_root(own.path()).expect("held fixture");
            create_dir_with(&parent, OsStr::new(name), &private()).expect("directory");
        }
        let work = own.path().join("work");
        let permissions = work.join("local").join("permissions");
        fs::create_dir_all(&permissions).expect("rubric directory");
        fs::write(permissions.join("domain.md"), "domain\n").expect("domain rubric");
        let registry = Dir::open_root(&own.path().join("registry")).expect("held registry");
        create_new_with(&registry, OsStr::new("alpha.env"), &private())
            .expect("row")
            .write_all(
                format!(
                    "LOOP_NAME=alpha\nLOOP_SID=main\nLOOP_CWD={}\nLOOP_STATE_ROOT={}\nLOOP_BOUNDARY=owner\n",
                    work.display(),
                    own.path().join("state").display()
                )
                .as_bytes(),
            )
            .expect("row content");
        own
    }

    fn path(&self) -> &Path {
        &self.0.0
    }

    fn judge(&self, mode: &str, command: &str, changes: &[(&str, &str)]) -> Output {
        self.judge_tool("Bash", mode, command, changes)
    }

    fn judge_tool(
        &self,
        tool: &str,
        mode: &str,
        command: &str,
        changes: &[(&str, &str)],
    ) -> Output {
        let input = json!({
            "session_id": "main", "cwd": self.path().join("work"),
            "permission_mode": "default", "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_use_id": "use", "tool_input": {"command": command},
        });
        let mut child = hook()
            .arg("hook")
            .env("USERPROFILE", self.path())
            .env("PERMISSION_TRIAGE_MODE", mode)
            .env("PERMISSION_TRIAGE_STATE_ROOT", self.path().join("state"))
            .env(
                "PERMISSION_TRIAGE_LOOP_REGISTRY",
                self.path().join("registry"),
            )
            .env_remove("PERMISSION_TRIAGE_OWNER_RUBRIC")
            .env_remove("PERMISSION_TRIAGE_ESTATE_LOOP")
            .env_remove("PERMISSION_TRIAGE_NESTED")
            // A native program that refuses the classifier's arguments with status two.
            .env("PERMISSION_TRIAGE_CLI", hook().get_program())
            .envs(changes.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hook");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.to_string().as_bytes())
            .expect("the hook reads its whole input");
        child.wait_with_output().expect("hook output")
    }

    fn records(&self, journal: &str) -> usize {
        fs::read_to_string(self.path().join("state").join(journal))
            .map_or(0, |journal| journal.lines().count())
    }
}

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// ´test:integration:windows-hook-judges-and-journals-a-registered-call´
#[test]
fn windows_hook_judges_and_journals_a_registered_call() {
    const UNTIMED: &str = "cargo test -p fixture";
    const LOOP: &str = "escalations.jsonl";
    let own = Loop::new("judge");
    let denies = |output: &Output, reason: &str| {
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let response = decision(output);
        assert_eq!(response["permissionDecision"], "deny");
        let found = response["permissionDecisionReason"]
            .as_str()
            .expect("reason");
        assert!(found.starts_with(reason), "{found}");
    };
    // A rule decides, so no classifier starts.
    denies(&own.judge("enforce", UNTIMED, &[]), "correction: ");
    assert_eq!(own.records(LOOP), 1);
    let audit = own.judge("audit", UNTIMED, &[]);
    assert_eq!(audit.status.code(), Some(0), "{audit:?}");
    assert_eq!((audit.stdout.len(), audit.stderr.len()), (0, 0));
    assert_eq!(own.records(LOOP), 2);

    // Everything that keeps the classifier from an answer ends in a denial.
    let classified = "printf fixture";
    denies(
        &own.judge("enforce", classified, &[]),
        "infrastructure-failure: model runner failed: ",
    );
    assert!(own.path().join("state").join("classifier-cwd").is_dir());
    denies(
        &own.judge(
            "enforce",
            classified,
            &[("PERMISSION_TRIAGE_CLI", "claude")],
        ),
        "infrastructure-failure: model runner failed: ",
    );
    denies(
        &own.judge(
            "enforce",
            classified,
            &[("PERMISSION_TRIAGE_NESTED", "1:1")],
        ),
        "infrastructure-failure: nesting guard failed: host-unsupported: ",
    );
    // An unproven caller's call belongs to the estate, whose root is this loop's.
    assert_eq!(own.records(LOOP), 4);
    assert_eq!(own.records("estate-escalations.jsonl"), 1);
}

/// ´test:integration:windows-hook-refuses-the-powershell-tool-before-its-classifier´
#[test]
fn windows_hook_refuses_the_powershell_tool_before_its_classifier() {
    const REASON: &str = "infrastructure-failure: non-Bash action reducer failed: host-unsupported: permission-triage-hook requires a check of PowerShell commands; no policy judgment was made";
    let own = Loop::new("powershell");
    let enforce = own.judge_tool("PowerShell", "enforce", "Get-Date", &[]);
    assert_eq!(enforce.status.code(), Some(0), "{enforce:?}");
    let response = decision(&enforce);
    assert_eq!(response["permissionDecision"], "deny");
    assert_eq!(response["permissionDecisionReason"], REASON);
    let audit = own.judge_tool("PowerShell", "audit", "Get-Date", &[]);
    assert_eq!(audit.status.code(), Some(0), "{audit:?}");
    assert_eq!((audit.stdout.len(), audit.stderr.len()), (0, 0));

    // A call of this tool belongs to the estate, whose root is this loop's.
    let state = own.path().join("state");
    let journal = fs::read_to_string(state.join("estate-escalations.jsonl")).expect("journal");
    let records = journal
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("record"))
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    for (record, emitted) in records.iter().zip([json!("deny"), Value::Null]) {
        assert_eq!(record["tool"], "PowerShell");
        assert_eq!(record["reason"], REASON);
        assert_eq!(record["would_be_decision"], "deny");
        assert_eq!(record["emitted_decision"], emitted);
        assert_eq!(record["model_wall_ms"], Value::Null);
    }
    // Control: the same hook starts its classifier for a shell command.
    assert!(!state.join("classifier-cwd").exists());
    own.judge("enforce", "printf fixture", &[]);
    assert!(state.join("classifier-cwd").is_dir());
}

/// ´test:integration:windows-topology-refuses-by-name-before-any-effect´
#[test]
fn windows_topology_refuses_by_name_before_any_effect() {
    let arguments = ["--fixture-root", MARKER, "--verdict", MARKER];
    let output = run("topology", topology(), &arguments, b"");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "host-unsupported: permission-triage-topology requires a measured harness topology\n"
    );
}

/// ´test:integration:windows-version-requests-answer-on-every-program´
#[test]
fn windows_version_requests_answer_on_every_program() {
    for (name, command) in [
        ("permission-triage-hook", hook()),
        ("requests-helper", helper()),
        ("permission-triage-assemble", assemble()),
        ("permission-triage-topology", topology()),
    ] {
        let output = run(name, command, &["--version"], b"");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        let record: Value = serde_json::from_slice(&output.stderr).expect("version record");
        assert_eq!(record["command"], name);
        assert_eq!(record["kind"], "version");
    }
}
