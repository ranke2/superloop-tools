//! The Claude driver on a Windows host: every step is refused by name.
//!
//! No test starts Claude. The unit tests of the driver compose its command, and those
//! of the shared lifecycle exercise the child, the budget and the step lock.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const CLAUDE_HOME: &str = ".config/loops/alpha/claude";
const CHARTER: &str = ".local/share/orchestration-instance/docs/tools/worker-charter.md";
const UNCONFINED_REFUSAL: &str =
    "unmeasured-combination: the effect of the Claude sandbox mode danger-full-access ";
const UNCONFINED: [&str; 4] = ["-t60", "-s", "danger-full-access", "prompt"];

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// A profile whose registry names the runs root and whose loop has a private Claude
/// home with a current charter copy.
struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().expect("fixture"),
        };
        for directory in ["runs", "Arbeit für Claude", ".config/loops/alpha"] {
            fs::create_dir_all(fixture.path(directory)).expect("fixture directory");
        }
        fs::write(
            fixture.path(".config/loops/registry.toml"),
            format!(
                "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{name = 'alpha', boundary = 'owner', launch = 'work/alpha', runs_root = '{}'}}]\n",
                fixture.path("runs").display()
            ),
        )
        .expect("registry");
        let charter = fixture.path(CHARTER);
        fs::create_dir_all(charter.parent().expect("charter folder")).expect("charter folder");
        fs::write(charter, "charter").expect("charter");
        let folder = Dir::open_root(&fixture.path(".config/loops/alpha")).expect("loop folder");
        let home = create_dir_with(&folder, OsStr::new("claude"), &private()).expect("Claude home");
        create_new_with(&home, OsStr::new("CLAUDE.md"), &private())
            .expect("charter copy")
            .write_all(b"charter")
            .expect("charter copy text");
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn configure(&self, command: &mut Command, program: &str) {
        let driver = serde_json::json!([LANE]);
        let backend = serde_json::json!({"claude": [self.path(program), "--feste", "zwei Worte"]});
        let evidence = serde_json::json!({
            "path": self.path("workers.toml"),
            "driver_argv": driver,
            "backend_argv": backend,
        });
        command
            .env("LANE_DRIVER_ARGV", driver.to_string())
            .env("LANE_BACKEND_ARGV", backend.to_string())
            .env("LANE_SETTINGS_EVIDENCE", evidence.to_string())
            .env("LANE_RUNS_ROOT", self.path("runs"))
            .env("USERPROFILE", self.root.path())
            .env("HOME", self.path("foreign"))
            .current_dir(self.path("Arbeit für Claude"))
            .stdin(Stdio::null());
        for name in [
            "CLAUDE_CONFIG_DIR",
            "LANE_RUN_DIR",
            "LANE_BOXED_RUNTIME",
            "LANE_CLAUDE_CUSTODY",
            "LANE_CLAUDE_LOOP",
            "ENTER_LOOP_REGISTRY",
        ] {
            command.env_remove(name);
        }
    }

    fn driver(&self, action: &str, program: &str, operands: &[&OsStr]) -> Command {
        let mut command = Command::new(LANE);
        command
            .args(["driver", action, "--backend", "claude"])
            .args(operands);
        self.configure(&mut command, program);
        command
    }

    fn start(&self, program: &str, operands: &[&str]) -> Command {
        let operands = operands.iter().map(OsStr::new).collect::<Vec<_>>();
        self.driver("start", program, &operands)
    }

    /// Entries of the profile, which a refusal leaves as they are.
    fn entries(&self) -> [usize; 3] {
        [".", "runs", CLAUDE_HOME]
            .map(|name| fs::read_dir(self.path(name)).expect("folder").count())
    }
}

/// Assert status two, the refusal as only diagnostic and the failed report alone on
/// standard output.
fn assert_refused(command: &mut Command, refusal: &str) {
    let output = command.output().expect("driver");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let error = std::str::from_utf8(&output.stderr).expect("UTF-8 standard error");
    assert!(
        error.starts_with(&format!("claude-lane: {refusal}")),
        "{error}"
    );
    assert_eq!(error.lines().count(), 1, "{error}");
    let report = std::str::from_utf8(&output.stdout).expect("UTF-8 report");
    assert!(report.starts_with("RUN-REPORT "), "{report}");
    assert!(report.contains(" exit=2 "), "{report}");
    assert!(report.contains(" verdict=FAILED "), "{report}");
    assert_eq!(report.lines().count(), 1, "{report}");
}

/// # Panics
/// Panics if a step in an unmeasured mode or through a wrapper passes, answers under
/// another name or leaves a trace.
/// ´test:integration:windows-claude-refuses-unmeasured-modes-and-wrappers´
#[test]
fn windows_claude_refuses_unmeasured_modes_and_wrappers() {
    let fixture = Fixture::new();
    let before = fixture.entries();
    for (operands, refusal) in [
        (
            &["-t60", "prompt"][..],
            "unmeasured-combination: the effect of the Claude sandbox mode workspace-write ",
        ),
        (
            &["-t60", "-sread-only", "prompt"],
            "unmeasured-combination: the effect of the Claude sandbox mode read-only ",
        ),
        (
            &["-t60", "-P", "prompt"],
            "unmeasured-combination: whether Claude on Windows runs with a sign-in that lacks its renewing secret ",
        ),
    ] {
        assert_refused(&mut fixture.start("claude.exe", operands), refusal);
    }
    for wrapper in ["claude.cmd", "claude.ps1", "claude"] {
        assert_refused(
            &mut fixture.start(wrapper, &UNCONFINED),
            "host-unsupported: claude-lane requires a native Claude program",
        );
    }
    assert_eq!(fixture.entries(), before);
}

/// # Panics
/// Panics if the entered or the boxed form passes or is taken for the open one.
/// ´test:integration:windows-claude-refuses-the-entered-and-the-boxed-form´
#[test]
fn windows_claude_refuses_the_entered_and_the_boxed_form() {
    let fixture = Fixture::new();
    let before = fixture.entries();
    for mode in [&UNCONFINED[..], &["-t60", "-P", "prompt"]] {
        assert_refused(
            fixture
                .start("claude.exe", mode)
                .env("LANE_CLAUDE_CUSTODY", "private")
                .env("LANE_CLAUDE_LOOP", "alpha"),
            "identity-strength-insufficient: claude-lane requires the entry into loop alpha ",
        );
    }
    // The selection of a run that is no child of the runs root changes nothing.
    for selected in ["runs/one", "runs"] {
        for operands in [&UNCONFINED[..], &["-t60", "-P", "prompt"], &["prompt"]] {
            assert_refused(
                fixture
                    .start("claude.exe", operands)
                    .env("LANE_RUN_DIR", fixture.path(selected)),
                "host-unsupported: claude-lane requires a container runtime",
            );
        }
    }
    assert_eq!(fixture.entries(), before);

    let contract = fixture
        .start("claude.exe", &["--runtime-contract"])
        .output()
        .expect("driver");
    assert_eq!(contract.status.code(), Some(2), "{contract:?}");
    assert!(contract.stdout.is_empty(), "{contract:?}");
    assert_eq!(
        String::from_utf8(contract.stderr)
            .expect("UTF-8 refusal")
            .trim_end(),
        "host-unsupported: claude-lane --runtime-contract requires a container runtime"
    );
}

/// The other checks of this backend pass, so the answer is the open measurement of its
/// sandbox.
///
/// # Panics
/// Panics if a step without confinement passes, a start allocates a run or a resume
/// changes the interrupted one.
/// ´test:integration:windows-claude-refuses-the-unmeasured-sandbox-of-every-step´
#[test]
fn windows_claude_refuses_the_unmeasured_sandbox_of_every_step() {
    let fixture = Fixture::new();
    let before = fixture.entries();
    assert_refused(
        &mut fixture.start("claude.exe", &UNCONFINED),
        UNCONFINED_REFUSAL,
    );
    assert_eq!(fixture.entries(), before);

    let run = fixture.path("runs").join("prior");
    fs::create_dir(&run).expect("prior run");
    let files = [
        (".claude-lane.lock", "2147483640\n"),
        (".step-name", "first\n"),
        (".event-start", "0\n"),
        ("events.jsonl", "{\"type\":\"system\"}\n"),
    ];
    for (name, text) in files {
        fs::write(run.join(name), text).expect("prior run file");
    }
    for (mode, refusal) in [
        ("danger-full-access", UNCONFINED_REFUSAL),
        (
            "read-only",
            "unmeasured-combination: the effect of the Claude sandbox mode read-only ",
        ),
    ] {
        let operands = ["-t60", "-s", mode, "-rsession", "-d"].map(OsStr::new);
        let operands = [&operands[..], &[run.as_os_str(), OsStr::new("prompt")]].concat();
        assert_refused(
            &mut fixture.driver("resume", "claude.exe", &operands),
            refusal,
        );
        for (name, text) in files {
            assert_eq!(
                fs::read(run.join(name)).expect("kept file"),
                text.as_bytes(),
                "{name}"
            );
        }
        assert_eq!(fs::read_dir(&run).expect("prior run").count(), files.len());
    }
}

/// # Panics
/// Panics if a step takes another home than the one of the loop that owns the runs root.
/// ´test:integration:windows-claude-selects-only-the-registered-home´
#[test]
fn windows_claude_selects_only_the_registered_home() {
    let fixture = Fixture::new();
    let start = || fixture.start("claude.exe", &UNCONFINED);
    assert_refused(
        start().env("CLAUDE_CONFIG_DIR", fixture.path(CLAUDE_HOME)),
        UNCONFINED_REFUSAL,
    );
    assert_refused(
        start().env("CLAUDE_CONFIG_DIR", fixture.path("other")),
        "claude-home-mismatch",
    );
    assert_refused(
        start().env("LANE_RUNS_ROOT", fixture.path("Arbeit für Claude")),
        "claude-home-unregistered-loop",
    );
    fs::remove_dir_all(fixture.path(CLAUDE_HOME)).expect("removed home");
    assert_refused(&mut start(), "claude-home-absent");
}

/// # Panics
/// Panics if a step passes the record of a pool import or return, or changes the home.
/// ´test:integration:windows-claude-refuses-a-home-with-a-pool-record´
#[test]
fn windows_claude_refuses_a_home_with_a_pool_record() {
    let fixture = Fixture::new();
    for name in [".pool-rollback.json", ".pool-import.json"] {
        let record = fixture.path(CLAUDE_HOME).join(name);
        fs::write(&record, "{}").expect("pool record");
        let before = fixture.entries();
        assert_refused(
            &mut fixture.start("claude.exe", &UNCONFINED),
            &format!(
                "host-unsupported: claude-lane requires a Claude home without the pool record {name}"
            ),
        );
        assert_eq!(fixture.entries(), before);
        fs::remove_file(record).expect("removed record");
    }
}

/// # Panics
/// Panics if a malformed invocation is refused as a host property.
/// ´test:integration:windows-claude-keeps-usage-answers´
#[test]
fn windows_claude_keeps_usage_answers() {
    let fixture = Fixture::new();
    for operands in [&["prompt"][..], &["-t60", "-sunknown", "prompt"]] {
        let Output {
            status,
            stdout,
            stderr,
        } = fixture
            .start("claude.cmd", operands)
            .output()
            .expect("driver");
        assert_eq!(status.code(), Some(2));
        let text = String::from_utf8([stdout, stderr].concat()).expect("UTF-8 answer");
        assert!(text.contains("usage_error"), "{text}");
        assert!(!text.contains("host-unsupported"), "{text}");
        assert!(!text.contains("unmeasured-combination"), "{text}");
    }
}
