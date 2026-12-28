//! The Agy driver on a Windows host: its refusals by name.
//!
//! No test starts Agy. No version is measured on this host, so every complete step is
//! refused before a program starts.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const UNMEASURED: &str = "unmeasured-combination: no Agy version is measured on Windows";

/// A profile whose registry names the runs root and whose loop has an Agy home.
struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().expect("fixture"),
        };
        fs::create_dir(fixture.path("runs")).expect("runs root");
        fs::create_dir_all(fixture.path(".config/loops/alpha/agy")).expect("Agy home");
        fs::write(
            fixture.path(".config/loops/registry.toml"),
            format!(
                "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{name = 'alpha', boundary = 'owner', launch = 'work/alpha', runs_root = '{}'}}]\n",
                fixture.path("runs").display()
            ),
        )
        .expect("registry");
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn driver(&self, action: &str, program: &str, operands: &[&OsStr]) -> Command {
        let driver = serde_json::json!([LANE]);
        let backend = serde_json::json!({"agy": [self.path(program)]});
        let evidence = serde_json::json!({
            "path": self.path("workers.toml"),
            "driver_argv": driver,
            "backend_argv": backend,
        });
        let mut command = Command::new(LANE);
        command
            .args(["driver", action, "--backend", "agy"])
            .args(operands)
            .env("LANE_DRIVER_ARGV", driver.to_string())
            .env("LANE_BACKEND_ARGV", backend.to_string())
            .env("LANE_SETTINGS_EVIDENCE", evidence.to_string())
            .env("LANE_RUNS_ROOT", self.path("runs"))
            .env("USERPROFILE", self.root.path())
            .current_dir(self.root.path())
            .stdin(Stdio::null());
        for name in [
            "AGY_HOME",
            "LANE_RUN_DIR",
            "LANE_BOXED_RUNTIME",
            "ENTER_LOOP_REGISTRY",
        ] {
            command.env_remove(name);
        }
        command
    }

    fn start(&self, program: &str, operands: &[&str]) -> Command {
        let operands = operands.iter().map(OsStr::new).collect::<Vec<_>>();
        self.driver("start", program, &operands)
    }

    /// Names of the profile, which a refusal leaves as they are.
    fn entries(&self) -> (usize, usize, usize) {
        let count = |name: &str| fs::read_dir(self.path(name)).expect("folder").count();
        (count("."), count("runs"), count(".config/loops/alpha/agy"))
    }
}

/// Assert status two, the refusal as only diagnostic and the failed report alone on
/// standard output.
fn assert_refused(output: &Output, refusal: &str) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let error = std::str::from_utf8(&output.stderr).expect("UTF-8 standard error");
    assert!(
        error.starts_with(&format!("agy-lane: {refusal}")),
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
/// Panics if a step in any mode passes, answers under another name or leaves a trace.
/// ´test:integration:windows-agy-refuses-unmeasured-versions-and-wrappers´
#[test]
fn windows_agy_refuses_unmeasured_versions_and_wrappers() {
    let fixture = Fixture::new();
    let before = fixture.entries();
    for mode in [
        &["-t60", "prompt"][..],
        &["-t60", "-s", "danger-full-access", "prompt"],
        &["-t60", "-P", "prompt"],
    ] {
        let output = fixture.start("agy.exe", mode).output().expect("driver");
        assert_refused(&output, UNMEASURED);
        for wrapper in ["agy.cmd", "agy"] {
            let output = fixture.start(wrapper, mode).output().expect("driver");
            assert_refused(
                &output,
                "host-unsupported: agy-lane requires a native Agy program",
            );
        }
    }
    assert_eq!(fixture.entries(), before);
}

/// # Panics
/// Panics if a refused resume recovers or changes the interrupted run.
/// ´test:integration:windows-agy-refused-resume-keeps-the-interrupted-run´
#[test]
fn windows_agy_refused_resume_keeps_the_interrupted_run() {
    let fixture = Fixture::new();
    let run = fixture.path("runs").join("prior");
    fs::create_dir(&run).expect("prior run");
    let files = [
        (".agy-lane.lock", "2147483640\n"),
        (".step-name", "first\n"),
        (".event-start", "0\n"),
        ("events.jsonl", "{\"event\":\"init\"}\n"),
    ];
    for (name, text) in files {
        fs::write(run.join(name), text).expect("prior run file");
    }
    let operands = ["-t60", "-rsession", "-d"].map(OsStr::new);
    let operands = [&operands[..], &[run.as_os_str(), OsStr::new("prompt")]].concat();
    let output = fixture
        .driver("resume", "agy.exe", &operands)
        .output()
        .expect("driver");
    assert_refused(&output, UNMEASURED);
    for (name, text) in files {
        assert_eq!(
            fs::read(run.join(name)).expect("kept file"),
            text.as_bytes(),
            "{name}"
        );
    }
    assert_eq!(fs::read_dir(&run).expect("prior run").count(), files.len());
}

/// # Panics
/// Panics if the boxed form loses its own refusal.
/// ´test:integration:windows-agy-keeps-the-boxed-refusal´
#[test]
fn windows_agy_keeps_the_boxed_refusal() {
    let fixture = Fixture::new();
    for name in ["LANE_RUN_DIR", "LANE_BOXED_RUNTIME"] {
        let output = fixture
            .start("agy.exe", &["-t60", "prompt"])
            .env(name, "1")
            .output()
            .expect("driver");
        assert_refused(
            &output,
            "backend-unavailable: agy boxed driver is not available",
        );
    }
}

/// # Panics
/// Panics if a malformed invocation is refused as a host property.
/// ´test:integration:windows-agy-keeps-usage-answers´
#[test]
fn windows_agy_keeps_usage_answers() {
    let fixture = Fixture::new();
    for operands in [&["prompt"][..], &["-t60", "-sunknown", "prompt"]] {
        let output = fixture.start("agy.cmd", operands).output().expect("driver");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let text = [output.stdout.as_slice(), &output.stderr].concat();
        let text = String::from_utf8(text).expect("UTF-8 answer");
        assert!(text.contains("usage_error"), "{text}");
        assert!(!text.contains("host-unsupported"), "{text}");
        assert!(!text.contains("unmeasured-combination"), "{text}");
    }
}
