//! The assembler program on Windows: worker checks, assembly checks and refusals.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use permission_triage::role::{DIRECTORY_LOCK, local_path};
use permission_triage::rubric::sha256_digest;
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;

const LEDGER: &str = "[alpha]\nworkers = [\"one\"]\n";
const TOPOLOGY_REFUSAL: &str =
    "host-unsupported: permission-triage-assemble requires a measured harness topology\n";

/// One registered loop with a worker, its instance, classifier and profile. Every object is
/// private to the calling account.
struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        // The canonical form has no link and no short name in it.
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let base = local_path(&base).expect("local temporary directory");
        let fixture = Self(base.join(format!("triage-assembler-{label}-{}", std::process::id())));
        for directory in [
            "",
            "profile",
            "profile/.config",
            "profile/.config/loops",
            "repo",
            "repo/local",
            "repo/local/permissions",
            "repo/local/permissions/state",
            "registries",
            "registries/loops.d",
            "home",
            "home/runs",
            "home/shared",
            "home/shared/permissions",
        ] {
            fixture.directory(directory);
        }
        fixture.write("profile/.config/loops/allocations.toml", LEDGER);
        fixture.write("repo/local/permissions/owner.md", "");
        fixture.write("repo/local/permissions/domain.md", "domain\n");
        fixture.write("repo/local/permissions/orchestrator.md", "`/domain/`\n");
        fixture.write("home/shared/permissions/domain.md", "`/domain/sub/`\n");
        fixture.write("verdict.json", &verdict().to_string());
        // The check reads the program's header and never starts it.
        let mut program = vec![0; 0x3c];
        program.splice(..2, *b"MZ");
        program.extend_from_slice(b"\x40\0\0\0PE\0\0");
        fixture.write("claude.exe", &program);
        fixture.write(
            "registries/loops.d/alpha.env",
            &format!(
                "LOOP_NAME=alpha\nLOOP_SID=main\nLOOP_CWD={}\nLOOP_STATE_ROOT={}\nLOOP_HOME={}\nLOOP_BOUNDARY=owner\nLOOP_WORKERS=one\nLOOP_ALLOCATIONS_SHA256={}\nLOOP_ALLOCATIONS_COPIED_AT=2026-01-01T00:00:00.000000000Z\nLOOP_ORCHESTRATOR_RUBRIC={}\n",
                fixture.path("repo").display(),
                fixture.path("repo/local/permissions/state").display(),
                fixture.path("home").display(),
                sha256_digest(LEDGER.as_bytes()),
                fixture
                    .path("repo/local/permissions/orchestrator.md")
                    .display(),
            ),
        );
        fixture.write_instance("claude.exe", "");
        fixture
    }

    fn path(&self, relative: &str) -> PathBuf {
        let mut path = self.0.clone();
        path.extend(relative.split('/').filter(|name| !name.is_empty()));
        path
    }

    fn directory(&self, relative: &str) {
        let path = self.path(relative);
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        create_dir_with(
            &parent,
            path.file_name().expect("directory name"),
            &private(),
        )
        .expect("directory");
    }

    fn write(&self, relative: &str, content: &(impl AsRef<[u8]> + ?Sized)) {
        let path = self.path(relative);
        if path.exists() {
            fs::write(path, content).expect("rewritten file");
            return;
        }
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        create_new_with(&parent, path.file_name().expect("file name"), &private())
            .expect("file")
            .write_all(content.as_ref())
            .expect("content");
    }

    fn write_instance(&self, classifier: &str, suffix: &str) {
        let path = |relative: &str| self.path(relative).display().to_string().replace('\\', "/");
        self.write(
            "repo/local/permissions/instance.env",
            &format!(
                "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_STATE_ROOT={}\nPERMISSION_TRIAGE_OWNER_RUBRIC={}\nPERMISSION_TRIAGE_CLI={}\nPERMISSION_TRIAGE_LOOP_REGISTRY={}\n{suffix}",
                path("repo/local/permissions/state"),
                path("repo/local/permissions/owner.md"),
                path(classifier),
                path("registries/loops.d"),
            ),
        );
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_permission-triage-assemble"));
        command
            .env("USERPROFILE", self.path("profile"))
            .env("PERMISSION_TRIAGE_ADAPTER_BIN", "C:\\adapter\\hook.exe")
            .env(
                "PERMISSION_TRIAGE_HOOK_BIN",
                env!("CARGO_BIN_EXE_permission-triage-hook"),
            )
            .env_remove("HOME");
        command
    }

    fn worker_check(&self) -> Output {
        self.command()
            .args(["--worker-rubric-check", "--instance"])
            .arg(self.path("repo/local/permissions/instance.env"))
            .args(["--loop", "alpha"])
            .output()
            .expect("worker check")
    }

    fn assembly(&self, options: &[&str]) -> Output {
        self.command()
            .arg("--verdict")
            .arg(self.path("verdict.json"))
            .arg("--repo")
            .arg(self.path("repo"))
            .arg("--instance")
            .arg(self.path("repo/local/permissions/instance.env"))
            .arg("--out")
            .arg(self.path("out"))
            .args(options)
            .output()
            .expect("assembly")
    }

    /// Every path of the fixture with its content.
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(path: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(path).expect("listing") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    visit(&path, found);
                    found.insert(path, Vec::new());
                } else {
                    let content = fs::read(&path).expect("content");
                    found.insert(path, content);
                }
            }
        }
        let mut found = BTreeMap::new();
        visit(&self.0, &mut found);
        found
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// A verdict of the right shape. No Windows harness has been measured, so its versions are invented.
fn verdict() -> Value {
    json!({
        "schema": 2, "audit": [], "bypass": [], "settings_deny_wins": [], "infrastructure": [],
        "table_confirmation": [], "friction": {}, "deployment_blocked": false,
        "selected_topology": "bypass", "roster_selection": "full",
        "harness_version": "1.0.0", "harness_binary": "C:\\harness\\claude.exe",
        "harness_provenance": {
            "kind": "real", "path": "C:\\harness\\claude.exe", "version": "1.0.0",
            "sha256": "0".repeat(64), "fake_name_match": false, "fake_bytes_match": false,
        },
    })
}

fn assert_refusal(output: &Output, status: i32, reason: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(status), "{error}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(error.contains(reason), "{error}");
}

/// ´test:integration:windows-worker-check-publishes-its-verdict´
#[test]
fn windows_worker_check_publishes_its_verdict() {
    let fixture = Fixture::new("worker");
    let published = || -> Value {
        let path = fixture.path("home/runs/worker-rubric-verdict.json");
        serde_json::from_slice(&fs::read(path).expect("published verdict")).expect("verdict JSON")
    };
    let output = fixture.worker_check();
    assert!(output.status.success(), "{output:?}");
    let verdict = published();
    assert_eq!(verdict["loop"], "alpha");
    assert_eq!(verdict["verdict"], "contained");
    assert_eq!(
        verdict["worker_rubric_digest"],
        sha256_digest(b"`/domain/sub/`\n")
    );

    fixture.write("home/shared/permissions/domain.md", "`/outside/`\n");
    let output = fixture.worker_check();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let verdict = published();
    assert_eq!(verdict["verdict"], "refused");
    assert_eq!(verdict["refused_roots"], json!(["/outside/"]));

    let before = fixture.snapshot();
    fixture.write_instance("claude.exe", "PERMISSION_TRIAGE_ESTATE_UID=1000\n");
    let output = fixture.worker_check();
    assert_refusal(&output, 2, "host-unsupported: PERMISSION_TRIAGE_ESTATE_UID");
    fixture.write_instance("claude.exe", "");
    assert_eq!(fixture.snapshot(), before);
}

/// ´test:integration:windows-assembler-refuses-workers-behind-a-lock´
#[test]
fn windows_assembler_refuses_workers_behind_a_lock() {
    const WORKERS: &str = "host-unsupported: LOOP_WORKERS with LOOP_BOUNDARY=lock requires run directories outside the lock for alpha\n";
    const CHECK: &str = "host-unsupported: permission-triage-assemble --worker-rubric-check requires a worker rubric outside the lock for alpha\n";
    let fixture = Fixture::new("lock");
    let refuses = |output: &Output, reason: &str| {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert_eq!(String::from_utf8_lossy(&output.stderr), reason);
    };
    let row = "registries/loops.d/alpha.env";
    let staffed = fs::read_to_string(fixture.path(row))
        .expect("row")
        .replace("LOOP_BOUNDARY=owner", "LOOP_BOUNDARY=lock");
    let unstaffed: String = staffed
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("LOOP_WORKERS=") && !line.starts_with("LOOP_ALLOCATIONS_"))
        .collect();

    // The ledger names a worker, so the planned row has one even where the live row has none.
    for (content, check) in [(&staffed, WORKERS), (&unstaffed, CHECK)] {
        fixture.write(row, content);
        let mut expected = fixture.snapshot();
        refuses(&fixture.worker_check(), check);
        assert_eq!(fixture.snapshot(), expected);
        for options in [&["--check"][..], &[]] {
            refuses(&fixture.assembly(options), WORKERS);
        }
        let lock = fixture.path("registries").join(DIRECTORY_LOCK);
        expected.insert(lock, Vec::new());
        assert_eq!(fixture.snapshot(), expected);
    }
}

/// ´test:integration:windows-assembly-checks-its-inputs-then-refuses-an-unmeasured-harness´
#[test]
fn windows_assembly_checks_its_inputs_then_refuses_an_unmeasured_harness() {
    let fixture = Fixture::new("assembly");
    let mut expected = fixture.snapshot();
    let output = fixture.assembly(&["--check"]);
    assert_refusal(&output, 1, "worker rubric verdict for alpha is unreadable");
    // The empty lock file beside the registry is all that a refused assembly leaves.
    let lock = fixture.path("registries").join(DIRECTORY_LOCK);
    assert_eq!(expected.insert(lock, Vec::new()), None);
    assert_eq!(fixture.snapshot(), expected);

    assert!(fixture.worker_check().status.success());
    let before = fixture.snapshot();
    for options in [&["--check"][..], &[]] {
        let output = fixture.assembly(options);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert_eq!(String::from_utf8_lossy(&output.stderr), TOPOLOGY_REFUSAL);
        assert_eq!(fixture.snapshot(), before);
    }

    fixture.write("repo/local/permissions/orchestrator.md", "`/domain/x/`\n");
    let output = fixture.assembly(&["--check"]);
    assert_refusal(&output, 1, "different orchestrator rubric digest");
}

/// ´test:integration:windows-assembly-refuses-bad-inputs-before-the-harness´
#[test]
fn windows_assembly_refuses_bad_inputs_before_the_harness() {
    let fixture = Fixture::new("inputs");
    assert!(fixture.worker_check().status.success());

    let mut fake = verdict();
    fake["harness_provenance"]["kind"] = json!("fake");
    fixture.write("verdict.json", &fake.to_string());
    assert_refusal(
        &fixture.assembly(&["--check"]),
        3,
        "deployment blocked: harness: fake",
    );
    fixture.write("verdict.json", &verdict().to_string());

    fixture.write("claude.cmd", "@exit /b 0\r\n");
    fixture.write_instance("claude.cmd", "");
    assert_refusal(
        &fixture.assembly(&["--check"]),
        2,
        "requires a native .exe program",
    );
    fixture.write("script.exe", "@exit /b 0\r\n");
    fixture.write_instance("script.exe", "");
    assert_refusal(
        &fixture.assembly(&["--check"]),
        1,
        "classifier binary is not a native program",
    );
    fixture.write_instance("claude file.exe", "");
    assert_refusal(
        &fixture.assembly(&["--check"]),
        2,
        "name-not-representable: PERMISSION_TRIAGE_CLI",
    );
    fixture.write_instance("claude.exe", "");

    fixture.write(
        "profile/.config/loops/allocations.toml",
        "[alpha]\nworkers = [\"two\"]\n",
    );
    // The row's copy time lies before the ledger's change, so the names are refreshed.
    assert_refusal(
        &fixture.assembly(&["--check"]),
        2,
        "a measured harness topology",
    );
    fs::remove_file(fixture.path("profile/.config/loops/allocations.toml"))
        .expect("removed ledger");
    assert_refusal(
        &fixture.assembly(&["--check"]),
        1,
        "allocation snapshot has no ledger",
    );
}

/// ´test:integration:windows-assembly-refuses-a-row-under-another-spelling-of-its-name´
#[test]
fn windows_assembly_refuses_a_row_under_another_spelling_of_its_name() {
    let fixture = Fixture::new("spelling");
    assert!(fixture.worker_check().status.success());
    let row = |name: &str| fixture.path("registries/loops.d").join(name);
    fs::rename(row("alpha.env"), row("Alpha.env")).expect("renamed row");
    assert_refusal(
        &fixture.assembly(&["--check"]),
        1,
        "allocation row alpha.env has no file of that exact name",
    );
}

/// ´test:integration:windows-assembly-judges-the-configured-registry-place´
#[test]
fn windows_assembly_judges_the_configured_registry_place() {
    let fixture = Fixture::new("place");
    // Without a ledger no generation is planned, and the name `generations` has no meaning here.
    fs::remove_file(fixture.path("profile/.config/loops/allocations.toml"))
        .expect("removed ledger");
    fixture.directory("registries/generations");
    fixture.directory("registries/generations/loops.d");
    let slashes = |relative: &str| {
        fixture
            .path(relative)
            .display()
            .to_string()
            .replace('\\', "/")
    };
    for (state, home, refusal) in [
        (
            "registries/generations",
            "home",
            "loop state root contains an authorization source",
        ),
        (
            "repo/local/permissions/state",
            "registries/generations",
            "estate tree is inside registered LOOP_HOME",
        ),
    ] {
        fixture.write(
            "registries/generations/loops.d/alpha.env",
            &format!(
                "LOOP_NAME=alpha\nLOOP_SID=main\nLOOP_CWD={}\nLOOP_STATE_ROOT={}\nLOOP_HOME={}\nLOOP_BOUNDARY=owner\n",
                fixture.path("repo").display(),
                fixture.path(state).display(),
                fixture.path(home).display(),
            ),
        );
        fixture.write(
            "repo/local/permissions/instance.env",
            &format!(
                "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_STATE_ROOT={}\nPERMISSION_TRIAGE_CLI={}\nPERMISSION_TRIAGE_LOOP_REGISTRY={}\n",
                slashes(state),
                slashes("claude.exe"),
                slashes("registries/generations/loops.d"),
            ),
        );
        assert_refusal(&fixture.assembly(&["--check"]), 1, refusal);
    }
}

/// ´test:integration:windows-assembly-output-cannot-overlap-its-inputs´
#[test]
fn windows_assembly_output_cannot_overlap_its_inputs() {
    let fixture = Fixture::new("overlap");
    let instance = fixture.path("repo/local/permissions/instance.env");
    let upper = PathBuf::from(fixture.path("repo/out").to_string_lossy().to_uppercase());
    for out in [upper, fixture.path("registries/out")] {
        let output = fixture
            .command()
            .arg("--verdict")
            .arg(fixture.path("verdict.json"))
            .arg("--repo")
            .arg(fixture.path("repo"))
            .arg("--instance")
            .arg(&instance)
            .arg("--out")
            .arg(&out)
            .output()
            .expect("assembly");
        assert_refusal(&output, 3, "output overlaps a protected input");
        assert!(!out.exists());
    }
}
