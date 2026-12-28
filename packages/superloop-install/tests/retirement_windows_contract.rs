//! Inventory and retained-set commands through the built program on Windows.
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use serde_json::Value;
use superloop_install::retirement::{
    RetainedInvocation, RetainedSetArgs, RetainedSetReport, stage_retained_set,
};

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().expect("fixture root"),
        };
        let bin = fixture.path("stage").join("tools").join("bin");
        fs::create_dir_all(&bin).expect("stage");
        fs::create_dir(fixture.path("sets")).expect("retained root");
        // The smallest content that reads as a program image.
        let mut program = vec![0_u8; 64];
        program[..2].copy_from_slice(b"MZ");
        program[60] = 64;
        program.extend_from_slice(b"PE\0\0");
        fs::write(bin.join("hook.exe"), program).expect("program");
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_superloop-install"))
            .current_dir(self.root.path())
            .args(arguments)
            .output()
            .expect("installer")
    }

    fn inventory(&self, stage: &Path) -> Output {
        self.run(&[
            "inventory",
            "--stage",
            text(stage),
            "--prefix",
            r"C:\tools",
            "--repository",
            "fixture",
            "--source-commit",
            &"a".repeat(40),
            "--report",
            text(&self.path("inventory.json")),
        ])
    }

    fn stage_set(&self) -> RetainedSetReport {
        stage_retained_set(&RetainedSetArgs {
            inventory: &self.path("inventory.json"),
            stage: &self.path("stage"),
            retained_root: &self.path("sets"),
            report: &self.path("report.json"),
            build_identity: "fixture-build",
            invocations: &[RetainedInvocation {
                arguments: Vec::new(),
                program: "bin/hook.exe".into(),
            }],
            store_format: "serial_v1",
            protocol: "fixture-v1",
            runtime_prerequisites: &[],
            lock_timeout: Duration::from_secs(1),
        })
        .expect("staged set")
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("text path")
}

fn assert_exit(output: &Output, status: i32, needle: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(status), "{stdout}");
    assert!(stdout.contains(needle), "{stdout}");
    assert_eq!(output.stderr, [] as [u8; 0]);
}

/// ´test:integration:windows-inventory-command-records-programs-below-the-stage´
#[test]
fn windows_inventory_command_records_programs_below_the_stage() {
    let fixture = Fixture::new();
    assert_exit(
        &fixture.inventory(&fixture.path("stage")),
        0,
        "destinations=1\n",
    );
    let bytes = fs::read(fixture.path("inventory.json")).expect("inventory");
    let inventory: Value = serde_json::from_slice(&bytes).expect("inventory JSON");
    assert_eq!(inventory["prefix"], r"C:\tools");
    assert_eq!(inventory["files"][0]["mode"], 0o755);
}

/// ´test:integration:windows-inventory-command-refuses-share-and-verbatim-paths´
#[test]
fn windows_inventory_command_refuses_share_and_verbatim_paths() {
    let fixture = Fixture::new();
    let verbatim = PathBuf::from(format!(r"\\?\{}", text(&fixture.path("stage"))));
    for stage in [Path::new(r"\\server.invalid\share\stage"), &verbatim] {
        assert_exit(&fixture.inventory(stage), 1, "retirement_refused: ");
        assert!(!fixture.path("inventory.json").exists());
    }
}

/// ´test:integration:windows-retained-commands-report-verified-and-damaged-sets´
#[test]
fn windows_retained_commands_report_verified_and_damaged_sets() {
    let fixture = Fixture::new();
    assert_exit(&fixture.inventory(&fixture.path("stage")), 0, "verdict=ok");
    let report = fixture.stage_set();
    let sets = fixture.path("sets");
    let set = report.set_identity.as_str();
    let list = ["retained-list", "--retained-root", text(&sets)];
    let verify = [
        "retained-verify",
        "--retained-root",
        text(&sets),
        "--set",
        set,
    ];
    let install_verify = [
        "retained-install-verify",
        "--retained-root",
        text(&sets),
        "--set",
        set,
        "--inventory-sha256",
        &report.inventory_sha256,
    ];

    assert_exit(&fixture.run(&list), 0, "published=1 incomplete=0 damaged=0");
    assert_exit(&fixture.run(&verify), 0, "byte_verification=verified");
    assert_exit(&fixture.run(&install_verify), 0, r#""outcome":"verified""#);

    let payload = sets.join(set).join("payload").join("bin").join("hook.exe");
    fs::write(&payload, b"damaged").expect("damage payload");
    assert_exit(&fixture.run(&verify), 1, "retained_verify_refused: ");
    assert_exit(
        &fixture.run(&install_verify),
        1,
        r#""failed_phase":"retained-closure""#,
    );
    assert_eq!(fs::read(&payload).expect("payload"), b"damaged");
}

/// ´test:integration:windows-retire-command-moves-once-and-reports-its-refusals´
#[test]
fn windows_retire_command_moves_once_and_reports_its_refusals() {
    let fixture = Fixture::new();
    let old = fixture.path("inventory.json");
    let new = fixture.path("new.json");
    let retired = fixture.path("stage").join("tools").join("bin");
    let retired = retired.join("retired.txt");
    assert_exit(&fixture.inventory(&fixture.path("stage")), 0, "verdict=ok");
    fs::copy(&old, &new).expect("inventory of the new release");
    fs::write(&retired, b"old\n").expect("old file");
    let output = fixture.inventory(&fixture.path("stage"));
    assert_exit(&output, 0, "destinations=2\n");

    let retire = |destination: &[&str]| {
        let (stage, recovery) = (fixture.path("stage"), fixture.path("recovery"));
        let report = fixture.path("retired.json");
        let mut arguments = vec!["retire", "--old-inventory", text(&old)];
        arguments.extend(["--new-inventory", text(&new), "--prefix", r"C:\tools"]);
        arguments.extend(["--destdir", text(&stage), "--recovery", text(&recovery)]);
        arguments.extend(["--report", text(&report)]);
        arguments.extend(destination);
        fixture.run(&arguments)
    };
    assert_exit(
        &retire(&["--destination", "bin/hook.exe"]),
        1,
        "retirement_refused: new release owns destination",
    );
    assert!(retired.exists());
    assert_exit(&retire(&[]), 0, "destinations=1\n");
    assert!(!retired.exists());
    assert_exit(&retire(&[]), 0, "destinations=0\n");

    let bytes = fs::read(fixture.path("retired.json")).expect("report");
    let report: Value = serde_json::from_slice(&bytes).expect("report JSON");
    let recovered = report["already_retired"][0]["recovery"].as_str();
    assert_eq!(fs::read(recovered.expect("path")).expect("bytes"), b"old\n");
}
