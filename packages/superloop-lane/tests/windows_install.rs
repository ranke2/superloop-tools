//! The built `install` and `repair` commands on Windows, below an invented profile.
//!
//! The programs are bare image headers: an installation copies and compares them and
//! starts none.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::lock::{FileLock, LockMode};
use superloop_cli_common::platform::process::{ProcessState, process_identity};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const SETTINGS: &str = "vendor_hosts = { codex = [], claude = [] }\nretention = \"keep\"\n";
const STATE: &str = r".local\state\superloop\lane\alpha";
const CONFIGURATION: &str = r".config\loops\alpha";
const PROGRAMS: [&str; 3] = ["claude.exe", "codex-code-mode-host.exe", "codex.exe"];
const SHARE_READ_ONLY: u32 = 1;

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").expect("text");
            text
        })
}

/// The header of a program for this processor, followed by a text.
fn program(text: &str) -> Vec<u8> {
    let mut bytes = vec![0_u8; 88];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60] = 64;
    bytes[64..68].copy_from_slice(b"PE\0\0");
    let machine: u16 = if cfg!(target_arch = "aarch64") {
        0xAA64
    } else {
        0x8664
    };
    bytes[68..70].copy_from_slice(&machine.to_le_bytes());
    bytes[86] = 0x22;
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

/// Create the missing folders of a relative path with the owner's rule.
fn folder(root: &Path, relative: &str) -> PathBuf {
    let mut path = root.to_owned();
    for name in relative.split('\\') {
        let parent = Dir::open_root_with(&path, Access::Write).expect("held parent");
        path.push(name);
        if !path.exists() {
            create_dir_with(&parent, OsStr::new(name), &private()).expect("folder");
        }
    }
    path
}

/// Create or replace a file with the owner's rule.
fn file(parent: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = parent.join(name);
    drop(fs::remove_file(&path));
    let held = Dir::open_root_with(parent, Access::Write).expect("held parent");
    create_new_with(&held, OsStr::new(name), &private())
        .expect("file")
        .write_all(bytes)
        .expect("content");
    path
}

/// A profile with one prepared loop and the result of a build.
struct Fixture {
    home: tempfile::TempDir,
    image: String,
}

impl Fixture {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("home");
        let root = home.path();
        let loops = folder(root, r".config\loops");
        file(
            &loops,
            "registry.toml",
            b"namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }]\n",
        );
        file(
            &loops,
            "allocations.toml",
            b"[alpha]\nworkers = ['a', 'b']\n",
        );
        file(
            &folder(root, CONFIGURATION),
            "workers.toml",
            SETTINGS.as_bytes(),
        );
        folder(root, r".var\loops\alpha\private");
        file(&folder(root, "bin"), "proxy.exe", &program("proxy"));
        let mut fixture = Self {
            home,
            image: String::new(),
        };
        fixture.build("first");
        fixture
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.home.path().join(relative)
    }

    fn configuration(&self, name: &str) -> PathBuf {
        self.path(CONFIGURATION).join(name)
    }

    /// Leave what a build of programs with this content leaves.
    fn build(&mut self, text: &str) {
        let contents = PROGRAMS.map(|name| program(&format!("{text} {name}")));
        let listing = PROGRAMS
            .iter()
            .zip(&contents)
            .map(|(name, bytes)| format!("{name} {} {}\n", bytes.len(), digest(bytes)))
            .collect::<Vec<_>>();
        self.image = digest(listing.concat().as_bytes());
        let tools = folder(
            self.home.path(),
            &format!(r"{STATE}\tool-folders\{}", self.image),
        );
        for (name, bytes) in PROGRAMS.iter().zip(&contents) {
            file(&tools, name, bytes);
        }
        let [claude, host, codex] = contents.map(|bytes| digest(&bytes));
        let image = format!("sha256:{}", self.image);
        let report = json!({
            "schema": 1, "image_kind": "tool-folder", "image_digest": image,
            "tools_commit": "0", "codex_sha256": codex, "codex_host_sha256": host,
            "claude_sha256": claude,
        });
        file(
            &self.path(CONFIGURATION),
            "image-build.json",
            report.to_string().as_bytes(),
        );
        let settings = self.settings();
        let kept = settings
            .lines()
            .filter(|line| !line.starts_with("image_digest"))
            .collect::<Vec<_>>()
            .join("\n");
        // A key at the start belongs to no table.
        self.write_settings(&format!("image_digest = \"{image}\"\n{kept}\n"));
    }

    fn settings(&self) -> String {
        fs::read_to_string(self.configuration("workers.toml")).expect("settings")
    }

    fn write_settings(&self, text: &str) {
        file(&self.path(CONFIGURATION), "workers.toml", text.as_bytes());
    }

    fn lane(&self) -> Command {
        let mut command = Command::new(LANE);
        command
            .env("USERPROFILE", self.home.path())
            .env("ProgramFiles", self.home.path())
            // The host copies this value over the other one at every start.
            .env("ProgramW6432", self.home.path())
            .env_remove("ENTER_LOOP_REGISTRY")
            .stdin(Stdio::null());
        command
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = self.lane();
        command
            .args(["install", "--pilot", "alpha", "--proxy-bin"])
            .arg(self.path(r"bin\proxy.exe"))
            .args(words);
        command
    }

    /// Require that a plan of this loop refuses with a line that has this start and part.
    fn assert_no_plan(&self, kind: &str, part: &str) {
        let output = self
            .lane()
            .args(["plan", "alpha", "r1"])
            .output()
            .expect("lane entry");
        let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{line}");
        assert!(line.starts_with(&format!("{kind}: ")), "{line}");
        assert!(line.contains(part), "{line}");
    }

    fn install(&self) -> Value {
        report(&self.command(&[]).output().expect("lane entry"))
    }

    fn preview(&self) -> Value {
        report(&self.command(&["--dry-run"]).output().expect("lane entry"))
    }

    fn repair(&self, words: &[&str]) -> Command {
        let mut command = self.lane();
        command.args(["repair", "alpha"]).args(words);
        command
    }

    /// Require a refusal that names its kind and leaves every file as it was.
    fn assert_refused(&self, kind: &str, part: &str) {
        self.assert_command_refused(&mut self.command(&[]), kind, part);
    }

    fn assert_command_refused(&self, command: &mut Command, kind: &str, part: &str) {
        let before = self.files();
        let output = command.output().expect("lane entry");
        let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{line}");
        assert!(output.stdout.is_empty(), "{line}");
        assert!(line.starts_with(&format!("{kind}: ")), "{line}");
        assert!(line.contains(part), "{line}");
        assert_eq!(self.files(), before, "{line}");
    }

    /// Every file with its content, without the empty lock files.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut folders = vec![self.home.path().to_owned()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).expect("listing") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_none_or(|extension| extension != "lock") {
                    let bytes = fs::read(&path).expect("content");
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    fn template(&self, vendor: &str) -> PathBuf {
        self.path(r".var\loops\alpha\runner-templates")
            .join(vendor)
            .join(&self.image)
    }

    fn generation(&self) -> Value {
        let bytes = fs::read(self.configuration("install-generation.json")).expect("record");
        serde_json::from_slice(&bytes).expect("JSON record")
    }

    /// Check the complete installation of the last build.
    fn assert_installed(&self, text: &str) {
        for (vendor, names) in [
            ("claude", &["claude.exe"][..]),
            ("codex", &["codex-code-mode-host.exe", "codex.exe"]),
        ] {
            let programs = self.template(vendor).join("bin");
            let mut found = fs::read_dir(&programs)
                .expect("program folder")
                .map(|entry| entry.expect("entry").file_name())
                .collect::<Vec<_>>();
            found.sort();
            assert_eq!(found, names);
            for name in names {
                assert_eq!(
                    fs::read(programs.join(name)).expect("program"),
                    program(&format!("{text} {name}"))
                );
            }
        }
        let record = self.generation();
        assert_eq!(record["phase"], "complete");
        assert_eq!(record["image_digest"], format!("sha256:{}", self.image));
        assert!(record.get("previous_template_dir").is_none());
        let settings: toml::Table = toml::from_str(&self.settings()).expect("settings");
        assert_eq!(
            settings["template_dir"].as_str(),
            self.template("codex").to_str()
        );
        assert_eq!(settings["retention"].as_str(), Some("keep"));
    }
}

fn report(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

fn hold(folder: &Path, name: &str) -> FileLock {
    let folder = Dir::open_root_with(folder, Access::Write).expect("held folder");
    FileLock::try_acquire(&folder, OsStr::new(name), LockMode::Exclusive).expect("free lock")
}

/// # Panics
/// Panics if a preview changes a file, the installation lacks a part, or a second one
/// changes anything.
/// ´test:integration:windows-install-previews-installs-and-repeats-without-a-change´
#[test]
fn windows_install_previews_installs_and_repeats_without_a_change() {
    let fixture = Fixture::new();
    let before = fixture.files();
    let preview = fixture.preview();
    assert_eq!(fixture.files(), before);
    assert!(!fixture.configuration("loop-config.lock").exists());
    assert!(!fixture.path(STATE).join("supervise.lock").exists());

    let installed = fixture.install();
    fixture.assert_installed("first");
    assert_eq!(installed["changed"], preview["changed"]);
    assert_eq!(installed["destinations"], preview["destinations"]);
    // Two program folders, three texts for each vendor, the record and the pointer.
    assert_eq!(installed["changed"], 10);
    assert_eq!(installed["unit_activation_performed"], false);
    assert_eq!(installed["supervision_record_written"], false);
    assert_eq!(installed["activation"], json!([]));
    assert!(!fixture.configuration("lane-services.json").exists());
    assert_eq!(
        fs::read(fixture.template("claude").join("CLAUDE.md")).expect("charter"),
        include_bytes!("../data/worker-AGENTS-confined.md")
    );

    let before = fixture.files();
    assert_eq!(fixture.install()["changed"], 0);
    assert_eq!(fixture.preview()["changed"], 0);
    assert_eq!(fixture.files(), before);
}

/// # Panics
/// Panics if a new build replaces a program of the earlier template.
/// ´test:integration:windows-install-gives-other-programs-their-own-folder´
#[test]
fn windows_install_gives_other_programs_their_own_folder() {
    let mut fixture = Fixture::new();
    fixture.install();
    let earlier = fixture.template("codex");
    // A held program stands for one that runs.
    let running = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_ONLY)
        .open(earlier.join(r"bin\codex.exe"))
        .expect("held program");
    fixture.build("second");
    fixture.install();
    fixture.assert_installed("second");
    drop(running);
    assert_ne!(fixture.template("codex"), earlier);
    assert_eq!(
        fs::read(earlier.join(r"bin\codex.exe")).expect("earlier program"),
        program("first codex.exe")
    );
}

/// # Panics
/// Panics if an installation that ended after its unfinished record is not continued.
/// ´test:integration:windows-install-continues-an-interrupted-one´
#[test]
fn windows_install_continues_an_interrupted_one() {
    let mut fixture = Fixture::new();
    fixture.install();
    let earlier = fixture.template("codex");
    fixture.build("second");
    let settings = fixture.settings();
    fixture.install();

    let mut record = fixture.generation();
    record["phase"] = json!("preparing");
    record["previous_template_dir"] = json!(earlier);
    let configuration = fixture.path(CONFIGURATION);
    // The end came before the pointer, and an unfinished copy lies beside the programs.
    file(
        &configuration,
        "install-generation.json",
        record.to_string().as_bytes(),
    );
    fixture.write_settings(&settings);
    let codex = fixture.template("codex");
    fs::remove_dir_all(codex.join("bin")).expect("removed programs");
    let staged = folder(&codex, "staged-earlier");
    file(&staged, "codex.exe", b"half");
    let preview = fixture.preview();
    assert_eq!(preview["changed"], 3);
    fixture.install();
    fixture.assert_installed("second");
    assert!(!staged.exists());

    // Another programs' unfinished installation is not taken over.
    record["image_digest"] = json!(format!("sha256:{}", digest(b"other")));
    file(
        &configuration,
        "install-generation.json",
        record.to_string().as_bytes(),
    );
    fixture.assert_refused("install-generation", "an unfinished installation names");
}

/// # Panics
/// Panics if a program that differs from its pins, or a changed installed one, passes.
/// ´test:integration:windows-install-refuses-a-changed-program´
#[test]
fn windows_install_refuses_a_changed_program() {
    let fixture = Fixture::new();
    let source = fixture
        .path(STATE)
        .join("tool-folders")
        .join(&fixture.image);
    file(&source, "claude.exe", &program("other"));
    fixture.assert_refused("install-source", "claude program sha256 differs");
    // A report that follows the change still differs from the digest of the folder.
    let path = fixture.configuration("image-build.json");
    let original = fs::read(&path).expect("report");
    let mut changed: Value = serde_json::from_slice(&original).expect("JSON report");
    changed["claude_sha256"] = json!(digest(&program("other")));
    let configuration = fixture.path(CONFIGURATION);
    file(
        &configuration,
        "image-build.json",
        changed.to_string().as_bytes(),
    );
    fixture.assert_refused("install-source", "run build again");
    assert!(!fixture.path(r".var\loops\alpha\runner-templates").exists());

    file(&configuration, "image-build.json", &original);
    file(&source, "claude.exe", &program("first claude.exe"));
    fixture.install();
    file(
        &fixture.template("codex").join("bin"),
        "codex.exe",
        &program("other"),
    );
    fixture.assert_refused("tool-folder", "remove this folder and repeat the command");
}

/// # Panics
/// Panics if an installation proceeds beside a supervisor or another installation.
/// ´test:integration:windows-install-refuses-beside-a-supervisor-or-an-installation´
#[test]
fn windows_install_refuses_beside_a_supervisor_or_an_installation() {
    let fixture = Fixture::new();
    let state = fixture.path(STATE);
    let configuration = fixture.path(CONFIGURATION);

    file(&configuration, "loop-config.lock", b"");
    let held = hold(&configuration, "loop-config.lock");
    let holders = "another prepare, build, install, install-door, repair, launch, record-hosts, rotate, register-door-node, pause, resume or rewrite-launch-reports of this loop";
    fixture.assert_refused("install-busy", holders);
    let preview = fixture.preview();
    assert_eq!(
        (&preview["blocked"], &preview["changed"]),
        (&json!(true), &json!(0))
    );
    assert!(
        preview["busy"][0]
            .as_str()
            .is_some_and(|holder| holder.contains(holders))
    );
    drop(held);

    // A start that has not published its state holds only its lock.
    let held = hold(&state, "supervise.lock");
    fixture.assert_refused("install-busy", "supervise stop alpha");
    assert_eq!(fixture.preview()["blocked"], true);
    drop(held);

    let ProcessState::Live(stamp) = process_identity(std::process::id()) else {
        panic!("the test cannot observe itself");
    };
    let running = json!({
        "schema": 1, "loop": "alpha", "state": "ready", "detail": null,
        "supervisor": {"id": std::process::id(), "stamp": stamp.as_raw()},
        "control": "superloop-lane-supervise-alpha-fixture",
        "record_sha256": digest(b"record"), "services": [],
    });
    let path = file(&state, "supervise.json", running.to_string().as_bytes());
    fixture.assert_refused("install-busy", "supervise stop alpha");
    let preview = fixture.preview();
    assert_eq!(preview["blocked"], true);
    assert!(
        preview["busy"][0]
            .as_str()
            .is_some_and(|holder| holder.contains(&std::process::id().to_string()))
    );
    fs::remove_file(path).expect("ended supervisor");
    fixture.install();
    fixture.assert_installed("first");
}

/// # Panics
/// Panics if two installations at once fail otherwise than as busy or leave a part.
/// ´test:integration:windows-install-admits-one-of-two-at-once´
#[test]
fn windows_install_admits_one_of_two_at_once() {
    let fixture = Fixture::new();
    let started = [(); 2].map(|()| {
        fixture
            .command(&[])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("lane entry")
    });
    let outputs = started.map(|child| child.wait_with_output().expect("lane end"));
    assert!(outputs.iter().any(|output| output.status.success()));
    for output in outputs.iter().filter(|output| !output.status.success()) {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.starts_with(b"install-busy: "), "{output:?}");
    }
    fixture.assert_installed("first");
}

/// # Panics
/// Panics if a text that another program holds is replaced, if the record vouches for a
/// folder with some new texts, or if a failure in a new folder changes the record.
/// ´test:integration:windows-install-records-a-held-text-as-unfinished´
#[test]
fn windows_install_records_a_held_text_as_unfinished() {
    let mut fixture = Fixture::new();
    fixture.install();
    let data = folder(fixture.home.path(), "data");
    file(&data, "codex-config.toml", b"approval_policy = \"never\"\n");
    file(&data, "claude-settings.json", b"{}\n");
    file(&data, "worker-AGENTS-confined.md", b"Another charter.\n");
    let charter = fixture.template("codex").join("AGENTS.md");
    let before = (fixture.generation(), fixture.settings());
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_ONLY)
        .open(&charter)
        .expect("held charter");
    let words = ["--data-dir", data.to_str().expect("Unicode path")];
    let output = fixture.command(&words).output().expect("lane entry");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.starts_with(b"build-publish: "), "{output:?}");
    let unfinished = fixture.generation();
    assert_eq!(unfinished["phase"], "preparing");
    assert_eq!(unfinished["template_dir"], before.0["template_dir"]);
    assert_eq!(fixture.settings(), before.1);
    drop(held);
    let output = fixture.command(&words).output().expect("lane entry");
    assert_ne!(report(&output)["changed"], 0);
    assert_eq!(fs::read(&charter).expect("charter"), b"Another charter.\n");
    assert_ne!(fixture.generation(), before.0);
    fixture.assert_installed("first");

    // The record of the first programs stays valid while the folder of others is made.
    fixture.build("second");
    let before = (fixture.generation(), fixture.settings());
    let template = folder(
        fixture.home.path(),
        &format!(r".var\loops\alpha\runner-templates\codex\{}", fixture.image),
    );
    let charter = file(&template, "AGENTS.md", b"held");
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_ONLY)
        .open(&charter)
        .expect("held charter");
    let output = fixture.command(&[]).output().expect("lane entry");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!((fixture.generation(), fixture.settings()), before);
    drop(held);
    fixture.install();
    fixture.assert_installed("second");
}

/// # Panics
/// Panics if a plan joins the programs of one build with the digest of another, or reads
/// an unfinished installation.
/// ´test:integration:windows-plan-requires-the-installation-of-the-last-build´
#[test]
fn windows_plan_requires_the_installation_of_the_last_build() {
    let mut fixture = Fixture::new();
    fixture.write_settings(&format!(
        "backend_argv = {{ codex = ['C:\\fixture\\codex.exe'] }}\n{}",
        fixture.settings()
    ));
    fixture.install();
    // The next check after that of the installation.
    fixture.assert_no_plan("missing-setting", "entry_bin");
    fixture.build("second");
    fixture.assert_no_plan("install-generation", "run install --pilot alpha first");
    fixture.install();
    fixture.assert_no_plan("missing-setting", "entry_bin");

    let mut record = fixture.generation();
    record["phase"] = json!("preparing");
    file(
        &fixture.path(CONFIGURATION),
        "install-generation.json",
        record.to_string().as_bytes(),
    );
    fixture.assert_no_plan("install-generation", "is unfinished");
}

/// # Panics
/// Panics if a loop whose boundary is refused gets a lock file or another change.
/// ´test:integration:windows-install-refuses-a-separated-loop-before-its-lock´
#[test]
fn windows_install_refuses_a_separated_loop_before_its_lock() {
    let fixture = Fixture::new();
    let loops = fixture.path(r".config\loops");
    let registry = fs::read_to_string(loops.join("registry.toml")).expect("registry");
    for (boundary, kind) in [
        ("lock", "host-unsupported"),
        ("entry-service", "identity-strength-insufficient"),
    ] {
        let changed = registry.replace("\"owner\"", &format!("\"{boundary}\""));
        file(&loops, "registry.toml", changed.as_bytes());
        fixture.assert_refused(kind, "install");
        for words in [&["--dry-run"][..], &[]] {
            fixture.assert_command_refused(&mut fixture.repair(words), kind, ": repair ");
        }
        assert!(!fixture.configuration("loop-config.lock").exists());
    }
}

/// # Panics
/// Panics if a missing input or a foreign pointer does not refuse by its name.
/// ´test:integration:windows-install-names-what-is-absent-or-foreign´
#[test]
fn windows_install_names_what_is_absent_or_foreign() {
    let fixture = Fixture::new();
    let settings = fixture.settings();
    fixture.write_settings(&format!("template_dir = 'C:\\elsewhere'\n{settings}"));
    fixture.assert_refused("install-conflict", "no installation of this loop recorded");
    fixture.write_settings(SETTINGS);
    fixture.assert_refused("missing-setting", "run build first");
    fixture.write_settings(&settings);
    fs::remove_dir(fixture.path(r".var\loops\alpha\private")).expect("unprepared area");
    fixture.assert_refused("loop-home", "loop-home provision alpha");
    folder(fixture.home.path(), r".var\loops\alpha\private");
    fs::remove_file(fixture.path(r"bin\proxy.exe")).expect("removed proxy");
    fixture.assert_refused("owner-program", "proxy.exe");
    file(&fixture.path("bin"), "proxy.exe", b"@echo off\r\n");
    fixture.assert_refused("owner-program", "no executable image");
    fs::remove_file(fixture.configuration("image-build.json")).expect("removed report");
    fixture.assert_refused("build-report", "run build first");
}

/// # Panics
/// Panics if an option of another host's form does more than refuse by its name.
/// ´test:integration:windows-install-refuses-options-of-other-hosts´
#[test]
fn windows_install_refuses_options_of_other_hosts() {
    let fixture = Fixture::new();
    let before = fixture.files();
    for (words, line) in [
        (
            &["--podman-bin", "x"][..],
            "host-unsupported: install --podman-bin requires a container runtime",
        ),
        (
            &["--unit-dir", "x"],
            "host-unsupported: install --unit-dir requires user units of a service manager",
        ),
        (
            &["--refresh-proxy"],
            "host-unsupported: install --refresh-proxy requires a vendor proxy that serves the whole loop",
        ),
        (
            &["--move-proxy", "--dry-run"],
            "host-unsupported: install --move-proxy requires a vendor proxy that serves the whole loop",
        ),
    ] {
        let output = fixture.command(words).output().expect("lane entry");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{text}");
        assert!(text.starts_with(line), "{text}");
    }
    assert_eq!(fixture.files(), before);
}

/// # Panics
/// Panics if a repair leaves a damaged part, changes anything in a preview, or changes
/// anything in a repetition.
/// ´test:integration:windows-repair-restores-templates-pointer-and-pins´
#[test]
fn windows_repair_restores_templates_pointer_and_pins() {
    let fixture = Fixture::new();
    fixture.install();
    let record = fixture.generation();
    let configuration = fixture.path(CONFIGURATION);
    let path = fixture.configuration("image-build.json");
    let mut build: Value =
        serde_json::from_slice(&fs::read(path).expect("report")).expect("JSON report");
    build["codex_image_program"] = json!(r"C:\fixture\codex.exe");
    file(
        &configuration,
        "image-build.json",
        build.to_string().as_bytes(),
    );
    let codex = fixture.template("codex");
    fs::remove_dir_all(codex.join("bin")).expect("removed programs");
    file(&codex, "AGENTS.md", b"Another charter.\n");
    let settings = fixture
        .settings()
        .replace(&fixture.image, &"c".repeat(64))
        .lines()
        .filter(|line| !line.starts_with("template_dir"))
        .collect::<Vec<_>>()
        .join("\n");
    fixture.write_settings(&settings);

    let before = fixture.files();
    let preview = report(&fixture.repair(&["--dry-run"]).output().expect("lane entry"));
    assert_eq!(fixture.files(), before);
    let repaired = report(&fixture.repair(&[]).output().expect("lane entry"));
    fixture.assert_installed("first");
    assert_eq!(
        fs::read(codex.join("AGENTS.md")).expect("charter"),
        include_bytes!("../data/worker-AGENTS-confined.md")
    );
    let restored: toml::Table = toml::from_str(&fixture.settings()).expect("settings");
    assert_eq!(
        restored["image_digest"].as_str(),
        build["image_digest"].as_str()
    );
    assert_eq!(
        restored["backend_argv"]["codex"][0].as_str(),
        Some(r"C:\fixture\codex.exe")
    );
    assert_eq!(fixture.generation(), record);
    // The programs, the charter and the settings.
    assert_eq!(repaired["changed"], 3);
    assert_eq!(repaired["image"]["action"], "repair-pin");
    assert_eq!(repaired["boundary"]["basis"], "unmeasured");
    assert_eq!(preview["changed"], repaired["changed"]);
    assert_eq!(preview["would_change"], repaired["would_change"]);
    assert_eq!(
        repaired["would_change"].as_array().map(Vec::len),
        Some(5),
        "{repaired}"
    );

    let before = fixture.files();
    for words in [&[][..], &["--dry-run"]] {
        let repeat = report(&fixture.repair(words).output().expect("lane entry"));
        assert_eq!(repeat["changed"], 0);
        assert_eq!(repeat["would_change"], json!([]));
    }
    assert_eq!(fixture.files(), before);
}

/// # Panics
/// Panics if a repair makes another installation than the recorded one.
/// ´test:integration:windows-repair-refuses-another-installation´
#[test]
fn windows_repair_refuses_another_installation() {
    let mut fixture = Fixture::new();
    let refuse = |fixture: &Fixture, kind: &str, part: &str| {
        for words in [&["--dry-run"][..], &[]] {
            fixture.assert_command_refused(&mut fixture.repair(words), kind, part);
        }
    };
    refuse(&fixture, "repair-generation", "no installation is recorded");
    fixture.install();

    let source = fixture
        .path(STATE)
        .join("tool-folders")
        .join(&fixture.image);
    file(&source, "claude.exe", &program("other"));
    refuse(&fixture, "install-source", "claude program sha256 differs");
    file(&source, "claude.exe", &program("first claude.exe"));

    file(&fixture.path("bin"), "proxy.exe", &program("other"));
    refuse(&fixture, "repair-generation", "the vendor proxy differ");
    file(&fixture.path("bin"), "proxy.exe", &program("proxy"));

    // The texts of a named data folder are not replaced by those of the program.
    let data = folder(fixture.home.path(), "data");
    file(&data, "codex-config.toml", b"approval_policy = \"never\"\n");
    file(&data, "claude-settings.json", b"{}\n");
    file(&data, "worker-AGENTS-confined.md", b"Another charter.\n");
    let words = ["--data-dir", data.to_str().expect("Unicode path")];
    report(&fixture.command(&words).output().expect("lane entry"));
    refuse(&fixture, "repair-generation", "the texts of this program");
    fixture.install();

    let mut record = fixture.generation();
    let complete = record.to_string();
    record["phase"] = json!("preparing");
    let configuration = fixture.path(CONFIGURATION);
    file(
        &configuration,
        "install-generation.json",
        record.to_string().as_bytes(),
    );
    refuse(&fixture, "repair-generation", "is unfinished");
    file(
        &configuration,
        "install-generation.json",
        complete.as_bytes(),
    );
    fixture.build("second");
    refuse(
        &fixture,
        "repair-generation",
        "the last build is not the installed one",
    );
}

/// # Panics
/// Panics if a repair accepts or replaces a program that the build report does not name.
/// ´test:integration:windows-repair-refuses-a-program-that-the-build-does-not-name´
#[test]
fn windows_repair_refuses_a_program_that_the_build_does_not_name() {
    let fixture = Fixture::new();
    fixture.write_settings(&format!(
        "backend_argv = {{ codex = ['C:\\fixture\\codex.exe', '--kept'] }}\n{}",
        fixture.settings()
    ));
    fixture.install();
    let refuse = |part: &str| {
        for words in [&["--dry-run"][..], &[]] {
            fixture.assert_command_refused(&mut fixture.repair(words), "backend-program", part);
        }
    };
    refuse("the build report names no program");
    let mut build: Value = serde_json::from_slice(
        &fs::read(fixture.configuration("image-build.json")).expect("report"),
    )
    .expect("JSON report");
    let mut name_program = |program: &str| {
        build["codex_image_program"] = json!(program);
        file(
            &fixture.path(CONFIGURATION),
            "image-build.json",
            build.to_string().as_bytes(),
        );
    };
    name_program(r"C:\fixture\other.exe");
    refuse(r"names C:\fixture\codex.exe, and the build report names C:\fixture\other.exe");
    name_program(r"C:\fixture\codex.exe");
    let before = fixture.files();
    let repaired = report(&fixture.repair(&[]).output().expect("lane entry"));
    assert_eq!(repaired["changed"], 0);
    assert_eq!(fixture.files(), before);
}

/// # Panics
/// Panics if a repair changes anything while a supervisor holds the loop.
/// ´test:integration:windows-repair-refuses-beside-a-supervisor´
#[test]
fn windows_repair_refuses_beside_a_supervisor() {
    let fixture = Fixture::new();
    fixture.install();
    file(
        &fixture.template("codex"),
        "AGENTS.md",
        b"Another charter.\n",
    );
    let held = hold(&fixture.path(STATE), "supervise.lock");
    fixture.assert_command_refused(
        &mut fixture.repair(&[]),
        "install-busy",
        "supervise stop alpha",
    );
    let before = fixture.files();
    let preview = report(&fixture.repair(&["--dry-run"]).output().expect("lane entry"));
    assert_eq!(preview["command"], "repair");
    assert_eq!(preview["blocked"], true);
    assert!(
        preview["busy"][0]
            .as_str()
            .is_some_and(|holder| holder.contains("supervise stop alpha"))
    );
    assert_eq!(fixture.files(), before);
    drop(held);
    let repaired = report(&fixture.repair(&[]).output().expect("lane entry"));
    assert_eq!(repaired["changed"], 1);
}

/// # Panics
/// Panics if the entry does not read the operands of both commands or a refusal changes a
/// file.
/// ´test:integration:windows-prepare-and-repair-check-their-operands´
#[test]
fn windows_prepare_and_repair_check_their_operands() {
    let fixture = Fixture::new();
    for (words, kind, part) in [
        (&["prepare"][..], "usage", "prepare LOOP [--dry-run]"),
        (
            &["prepare", "alpha", "--pilot"],
            "usage",
            "prepare LOOP [--dry-run]",
        ),
        // The row of this fixture names no folder for its runs.
        (&["prepare", "alpha"], "registry-row", "runs_root is absent"),
        (&["repair"], "repair-usage", "repair LOOP [--dry-run]"),
        (
            &["repair", "alpha", "--pilot"],
            "repair-usage",
            "repair LOOP [--dry-run]",
        ),
    ] {
        fixture.assert_command_refused(fixture.lane().args(words), kind, part);
    }
}
