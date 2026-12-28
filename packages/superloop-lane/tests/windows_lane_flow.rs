//! The built lane commands in the order of one run on Windows, below an invented profile.
//!
//! `superloop-test-stand-in` takes the place of the vendor programs, the entry and the
//! driver. No vendor program, container or service is involved, and every refusal is the
//! program's own.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;
use superloop_test_support::stand_in::{Case, StandIn};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
/// An empty folder that the caller owns below folders that only the host can replace.
const PROFILE: &str = "SUPERLOOP_TEST_LANE_PROFILE";
const CONFIGURATION: &str = r".config\loops\alpha";
/// Where git searches its own commands, relative to its installation.
const GIT_COMMANDS: &str = r"libexec\git-core";
const VERSION: &str = "1.0.0";
/// Container profiles belong to the account and not to the temporary profile, so the last
/// command must not name a run that the account has.
static RUN: LazyLock<String> = LazyLock::new(|| format!("r-{}", std::process::id()));
const LETTER: &[u8] = b"Model: fixture-model\nEffort: high\n\nCarry out the work.\n";
const CODEX_HELP: &str = "  -c, --config\n  -m, --model\n  --effort\n  --json\n  --sandbox\n  --add-dir\n  --skip-git-repo-check\n  -C, --cd\n  -o, --output-last-message\n";
const CLAUDE_HELP: &str = "  -p, --print\n  --output-format\n  --input-format\n  --verbose\n  --permission-mode\n  --dangerously-skip-permissions\n  --model\n  --effort\n  --resume\n  --help\n";
/// No process has this number.
const DEAD: u32 = 2_147_483_640;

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

fn stand_in() -> PathBuf {
    std::env::var_os("SUPERLOOP_TEST_STAND_IN")
        .expect("SUPERLOOP_TEST_STAND_IN names the built stand-in")
        .into()
}

fn word(path: &Path) -> &str {
    path.to_str().expect("fixture path")
}

/// Run git in a repository with this input and return its answer.
fn git(repository: &Path, words: &[&str], input: &str) -> String {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@invalid",
            "-c",
            "core.autocrlf=false",
        ])
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("git");
    let mut stdin = child.stdin.take().expect("input");
    stdin.write_all(input.as_bytes()).expect("input");
    drop(stdin);
    let output = child.wait_with_output().expect("git");
    assert!(output.status.success(), "{words:?}: {output:?}");
    let answer = String::from_utf8(output.stdout).expect("UTF-8 answer");
    answer.trim_end().to_owned()
}

/// Copy the host's git with its libraries, so that the flow does not depend on where the
/// host keeps it.
fn copy_git(repository: &Path, target: &Path) {
    let commands = PathBuf::from(git(repository, &["--exec-path"], ""));
    let programs = commands
        .ancestors()
        .nth(2)
        .expect("installation of git")
        .join("bin");
    fs::create_dir_all(target).expect("folder");
    for entry in fs::read_dir(programs).expect("programs of git") {
        let path = entry.expect("entry").path();
        let name = path.file_name().expect("name");
        if name == "git.exe" || path.extension().is_some_and(|extension| extension == "dll") {
            fs::copy(&path, target.join(name)).expect("copy");
        }
    }
}

/// A profile with the loop `alpha`, its programs and a letter.
struct Stage {
    /// Beside the profile: one line for each call to the entry or the driver, and the git of
    /// the lane.
    aside: tempfile::TempDir,
    _fixture: Option<tempfile::TempDir>,
    home: PathBuf,
}

impl Stage {
    fn new() -> Self {
        let fixture = tempfile::tempdir().expect("home");
        // The settings refuse a short name, which can name the temporary folder.
        let long = fs::canonicalize(fixture.path()).expect("long name");
        let long = word(&long);
        let home = PathBuf::from(long.strip_prefix(r"\\?\").unwrap_or(long));
        Self::below(home, Some(fixture))
    }

    fn below(home: PathBuf, fixture: Option<tempfile::TempDir>) -> Self {
        let runs = folder(&home, "runs");
        folder(&home, r".cache\tmp");
        folder(&home, r".var\loops\alpha\private");
        let loops = folder(&home, r".config\loops");
        let registry = format!(
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{}' }}]\n",
            word(&runs)
        );
        file(&loops, "registry.toml", registry.as_bytes());
        file(&loops, "allocations.toml", b"[alpha]\nworkers = ['a']\n");

        let programs = folder(&home, "programs");
        let stage = Self {
            aside: tempfile::tempdir().expect("folder"),
            _fixture: fixture,
            home,
        };
        // A launch holds its own program and refuses one with a second name, which the
        // build output has.
        file(&programs, "lane.exe", &fs::read(LANE).expect("built lane"));
        stage.publish(
            "entry",
            vec![Case {
                arguments: ["driver-launch", "--interface-version"]
                    .map(str::to_owned)
                    .into(),
                stdout: format!(
                    "superloop-driver-entry {} {}\n",
                    env!("CARGO_PKG_VERSION"),
                    loop_home::DRIVER_ENTRY_INTERFACE_VERSION
                )
                .into_bytes(),
                ..Case::default()
            }],
        );
        let contract = |backend: &str| {
            [
                "driver",
                "start",
                "--backend",
                backend,
                "--runtime-contract",
            ]
            .map(str::to_owned)
            .into()
        };
        stage.publish(
            "driver",
            vec![
                Case {
                    arguments: contract("codex"),
                    stdout: b"boxed-runtime 1\n".to_vec(),
                    ..Case::default()
                },
                Case {
                    arguments: contract("claude"),
                    stderr: b"host-unsupported: fixture\n".to_vec(),
                    status: 2,
                    ..Case::default()
                },
            ],
        );
        let program = fs::read(stand_in()).expect("built stand-in");
        let sources = folder(&stage.home, "sources");
        for name in ["codex", "host", "claude", "proxy"] {
            // Bytes behind the image change its digest and not its behaviour.
            let bytes = [&program, name.as_bytes()].concat();
            file(&sources, &format!("{name}.exe"), &bytes);
        }
        let tools = folder(&stage.home, "tools");
        for name in ["git", "node", "python", "rg"] {
            file(&tools, &format!("{name}.exe"), &program);
        }
        file(&stage.home, "letter.md", LETTER);
        folder(&stage.home, CONFIGURATION);
        stage.configure(&sources.join("codex.exe"), &sources.join("claude.exe"), "");
        stage
    }

    fn publish(&self, name: &str, cases: Vec<Case>) {
        StandIn {
            record: Some(self.aside.path().join(name)),
            cases,
        }
        .publish(&stand_in(), &self.home.join("programs"), name)
        .expect("published stand-in");
    }

    /// Write the settings of the loop with these vendor programs and further lines.
    fn configure(&self, codex: &Path, claude: &Path, more: &str) {
        let programs = self.home.join("programs");
        let settings = format!(
            "{more}runs_root = '{runs}'\ndriver_argv = ['{programs}\\driver.exe']\nentry_bin = '{programs}\\entry.exe'\nresources = {{ memory_bytes = 2147483648, pids_max = 128, cpu_shares = 512 }}\nbackend_argv = {{ codex = ['{}'], claude = ['{}'] }}\n",
            word(codex),
            word(claude),
            programs = word(&programs),
            runs = word(&self.home.join("runs")),
        );
        file(
            &self.home.join(CONFIGURATION),
            "workers.toml",
            settings.as_bytes(),
        );
    }

    fn lane(&self, words: &[&str]) -> Command {
        let mut command = Command::new(self.home.join(r"programs\lane.exe"));
        command
            .args(words)
            .env("PATH", self.aside.path().join(GIT_COMMANDS))
            .env("USERPROFILE", &self.home)
            .env("ProgramFiles", &self.home)
            // The host copies this value over the other one at every start.
            .env("ProgramW6432", &self.home)
            .env_remove("ENTER_LOOP_REGISTRY")
            .stdin(Stdio::null());
        command
    }

    fn report(&self, words: &[&str]) -> Value {
        accepted(&mut self.lane(words))
    }

    /// Require a refusal that leaves these new lock files and no other change, and return
    /// its line.
    fn refused(&self, words: &[&str], start: &str, locks: &[&str]) -> String {
        let before = self.files();
        let line = refusal(&mut self.lane(words), 2, start);
        self.assert_files(&before, &line, locks);
        line
    }

    fn build(&self, words: &[&str]) -> Command {
        let sources = self.home.join("sources");
        let mut command = self.lane(&["build", "alpha"]);
        command.env("PATH", self.home.join("tools"));
        for (option, name) in [
            ("codex", "codex"),
            ("codex-host", "host"),
            ("claude", "claude"),
        ] {
            let source = sources.join(format!("{name}.exe"));
            let bytes = fs::read(&source).expect("source");
            command.arg(format!("--{option}-bin")).arg(source);
            command
                .arg(format!("--{option}-sha256"))
                .arg(digest(&bytes));
        }
        for vendor in ["codex", "claude"] {
            command.args([&format!("--{vendor}-version"), VERSION]);
            command.args([
                &format!("--{vendor}-source"),
                "https://vendor.invalid/program",
            ]);
        }
        command.args(words);
        command
    }

    /// Every path with the content of its file. A lock file must be empty.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut folders = vec![self.home.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).expect("listing") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    folders.push(path.clone());
                    found.insert(path, Vec::new());
                } else if path
                    .extension()
                    .is_some_and(|extension| extension == "lock")
                {
                    // The host can release the lock of an ended process late, which would
                    // refuse a read.
                    let length = fs::metadata(&path).expect("lock file").len();
                    assert_eq!(length, 0, "{}", path.display());
                    found.insert(path, Vec::new());
                } else {
                    let content = fs::read(&path).expect("content");
                    found.insert(path, content);
                }
            }
        }
        found
    }

    /// Require the same files as before and exactly these new lock files of the runs root.
    /// The message names the paths and not their content.
    fn assert_files(&self, before: &BTreeMap<PathBuf, Vec<u8>>, step: &str, locks: &[&str]) {
        let after = self.files();
        let changed = before
            .keys()
            .chain(after.keys())
            .filter(|path| before.get(*path) != after.get(*path))
            .cloned()
            .collect::<Vec<_>>();
        let runs = self.home.join("runs");
        let expected = locks.iter().map(|name| runs.join(name)).collect::<Vec<_>>();
        assert_eq!(changed, expected, "{step}");
    }

    /// The calls that a stand-in received, each without its exit line.
    fn calls(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.aside.path().join(name))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.strip_prefix("CALL\t"))
            .map(|call| call.replace('\t', " "))
            .collect()
    }

    /// Preview the build, start it, and leave what a build with answering vendor programs
    /// leaves.
    ///
    /// The stand-in reads its answers from a file beside it. The tool folder holds the
    /// listed programs only, so a copy there cannot answer.
    fn built(&self) {
        let before = self.files();
        let mut report = accepted(&mut self.build(&["--dry-run"]));
        self.assert_files(&before, "preview", &[]);
        assert_eq!(report["action"], "build");
        assert_eq!(report["children"].as_array().map(Vec::len), Some(5));

        let line = refusal(&mut self.build(&[]), 1, "codex-version: ");
        assert!(line.contains("codex.exe"), "{line}");
        let tools = PathBuf::from(report["tool_folder"].as_str().expect("tool folder"));
        assert!(tools.join("codex.exe").exists());
        let after = self.files();
        for (path, bytes) in &before {
            assert!(after.get(path) == Some(bytes), "{}", path.display());
        }
        let report_path = self.home.join(CONFIGURATION).join("image-build.json");
        assert!(!report_path.exists());

        let fields = report.as_object_mut().expect("report");
        for preview in ["dry_run", "action", "children", "would_write_settings"] {
            fields.remove(preview).expect("field of a preview");
        }
        let host = report["codex_host_sha256"].clone();
        report["codex_host_probe"] = json!({"argv":["--help"],"stdout":"help\n","sha256":host});
        let codex = report["codex_sha256"].clone();
        for (key, value) in [
            ("argv", json!(["exec", "--help"])),
            ("stdout", json!(CODEX_HELP)),
            (
                "required_options",
                json!([
                    "--json",
                    "--sandbox",
                    "--add-dir",
                    "--skip-git-repo-check",
                    "-C",
                    "-o"
                ]),
            ),
            ("codex_sha256", codex),
        ] {
            report["codex_exec_probe"][key] = value;
        }
        report["claude_exec_probe"] = json!({
            "argv": ["--help"], "stdout": CLAUDE_HELP,
            "required_options": ["-p", "--print", "--output-format", "--verbose",
                "--permission-mode", "--dangerously-skip-permissions", "--model", "--effort",
                "--resume", "--help"],
            "claude_sha256": report["claude_sha256"], "image_digest": report["image_digest"],
            "companions": [],
        });
        file(
            &self.home.join(CONFIGURATION),
            "image-build.json",
            report.to_string().as_bytes(),
        );
        let image = report["image_digest"].as_str().expect("digest");
        self.configure(
            &tools.join("codex.exe"),
            &tools.join("claude.exe"),
            &format!("image_digest = '{image}'\n"),
        );
    }

    fn installed(&self) {
        self.built();
        let proxy = self.home.join(r"sources\proxy.exe");
        let words = ["install", "--pilot", "alpha", "--proxy-bin", word(&proxy)];
        let before = self.files();
        let preview = self.report(&[&words[..], &["--dry-run"]].concat());
        self.assert_files(&before, "preview", &[]);
        let installed = self.report(&words);
        assert_eq!(installed["changed"], preview["changed"]);
        assert_ne!(installed["changed"], 0);
    }

    fn reservation(&self) -> PathBuf {
        self.home.join(format!(r"runs\.reservation-{}.json", *RUN))
    }

    fn record(&self) -> Value {
        serde_json::from_slice(&fs::read(self.reservation()).expect("record")).expect("JSON")
    }

    /// Make the home of the run and give it a repository and a failed round with its
    /// evidence and reply. Return the repository's object.
    fn failed_round(&self) -> String {
        let mut plan = self.report(&["plan", "alpha", &RUN]);
        let letter = self.home.join("letter.md");
        self.report(&["make-home", "alpha", &RUN, "--letter", word(&letter)]);
        let home = PathBuf::from(plan["home"].as_str().expect("home"));
        fs::write(home.join(r".local\outbox\reply.md"), b"done").expect("outbox");
        let bare = home.join(r".local\sources\tool.git");
        fs::create_dir(&bare).expect("bare");
        copy_git(&bare, &self.aside.path().join(GIT_COMMANDS));
        git(&bare, &["init", "-q", "--bare", "--template="], "");
        let blob = git(&bare, &["hash-object", "-w", word(&letter)], "");
        let entry = format!("100644 blob {blob}\tletter.md\n");
        let tree = git(&bare, &["mktree"], &entry);
        let object = git(&bare, &["commit-tree", &tree, "-m", "work"], "");
        let branch = format!("refs/heads/lane/{}", *RUN);
        git(&bare, &["update-ref", &branch, &object], "");
        let driver_dir = PathBuf::from(plan["driver_dir"].as_str().expect("driver directory"));
        file(&driver_dir, "reply-work.txt", b"done");
        let step = folder(&driver_dir, "1-1-1-work");
        let line = format!(
            "RUN-REPORT lane=work exit=0 verdict=ok dir={}\n",
            word(&step)
        );
        file(&step, "run-report.txt", line.as_bytes());
        file(&step, ".event-start", b"0\n");
        file(
            &step,
            "events.jsonl",
            b"{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n",
        );
        // A launch binds the model of its letter to the plan.
        let selection = json!({"model": "fixture-model", "effort": "high"});
        plan["model_selection"] = selection.clone();
        let arguments = plan["confinement"]["arguments"]
            .as_array_mut()
            .expect("arguments");
        let exec = arguments
            .iter()
            .position(|word| word == "exec")
            .expect("exec");
        let model = ["-m", "fixture-model", "--effort", "high"];
        arguments.splice(exec + 1..=exec, model.map(Value::from));
        let profile = format!("superloop.alpha.run.{}", *RUN);
        let record = json!({
            "schema": 1, "host": "windows", "phase": "failed", "loop": "alpha", "run": *RUN,
            "worker_profile": profile, "plan": plan, "active_round": "work",
            "launcher_pid": DEAD, "launcher_start": 1,
            "driver_entry_pid": DEAD, "driver_entry_start": 1,
            "helper_parent_pid": DEAD, "helper_parent_start": 1,
            "helper_spawn_state": "running",
            "driver_end": {"state": "completed", "successful": true},
            "helper_end": {"state": "completed"},
            "observation_end": "completed", "observer_state": "not-started",
            "observer_end": {"state": "not-started", "socket": {"state": "not-applicable"}},
            "settlement_uncertain": false,
            "reaping": {"state": "verified-empty", "container_payload": {"state": "absent"}},
            "readback_end": "settle-evidence: old refusal",
            "thread_id": "thread-1", "model_selection": selection,
            "mail": [{"step": "next", "delivery": "2026-01-01T00:00:00.000Z", "inbox_name": "next.md"}],
            "mail_replies": [{"step": "work", "worker_profile": profile, "bytes": 4,
                "evidence_digest": digest(b"done")}],
            "rounds": [{"step": "work", "phase": "failed", "driver_dir": step,
                "reply_designation": {"state": "unmeasured"}}],
            "declared_sources": [], "imports": [],
            "checkouts": [], "checkouts_omitted": 0, "checkout_attempts": [],
            "checkout_next_index": 1,
            "harvest_agreement": null, "collection": null,
        });
        file(
            &self.home.join("runs"),
            &format!(".reservation-{}.json", *RUN),
            record.to_string().as_bytes(),
        );
        object
    }
}

fn launch<'a>(letter: &'a Path, words: &[&'a str]) -> Vec<&'a str> {
    [&["launch", "alpha", &RUN, "--letter", word(letter)], words].concat()
}

fn accepted(command: &mut Command) -> Value {
    let output = command.output().expect("lane");
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

/// Require this status and a line with this start without a report, and return the line.
fn refusal(command: &mut Command, status: i32, start: &str) -> String {
    let output = command.output().expect("lane");
    let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
    assert_eq!(output.status.code(), Some(status), "{line}");
    assert!(output.stdout.is_empty(), "{line}");
    assert!(line.starts_with(start), "{line}");
    line
}

/// The temporary profile lies below folders of the owner, so both forms of a Codex launch
/// end where the host's folders are judged, after every check of programs, letter and
/// installation. The ignored test below shows what follows.
///
/// # Panics
/// Panics if a step of the preparation fails, or a launch ends elsewhere or leaves a file
/// other than its named lock.
/// ´test:integration:windows-lane-builds-installs-plans-and-refuses-a-launch´
#[test]
fn windows_lane_builds_installs_plans_and_refuses_a_launch() {
    let stage = Stage::new();
    stage.installed();
    let before = stage.files();
    let plan = stage.report(&["plan", "alpha", &RUN]);
    stage.assert_files(&before, "preview", &[]);
    assert_eq!(plan["backend"], "codex");

    let letter = stage.home.join("letter.md");
    let probes = ["entry", "driver"].map(|name| stage.calls(name));
    assert!(probes.iter().all(Vec::is_empty), "{probes:?}");
    // The start alone takes the lock of the runs root, whose file stays.
    for (words, locks) in [(&["--dry-run"][..], &[][..]), (&[], &[".runs.lock"])] {
        let line = stage.refused(&launch(&letter, words), "unsafe-path: ", locks);
        assert!(line.contains("host ancestor"), "{line}");
    }
    assert_eq!(
        stage.calls("entry"),
        ["driver-launch --interface-version"; 2]
    );
    assert_eq!(
        stage.calls("driver"),
        ["driver start --backend codex --runtime-contract"; 2]
    );

    let claude = ["--backend", "claude"];
    stage.refused(&launch(&letter, &claude), "backend-unavailable: ", &[]);
    assert_eq!(stage.calls("driver").len(), 2, "no question to the driver");
    let words = [&claude[..], &["--dry-run"]].concat();
    stage.refused(&launch(&letter, &words), "driver-contract: ", &[]);
    assert_eq!(
        stage.calls("driver")[2..],
        ["driver start --backend claude --runtime-contract"]
    );
}

/// The folder is made by an administrator, because an ordinary account can make none whose
/// parents only the host can replace. Its content stays.
///
/// # Panics
/// Panics if the dry run does not name the missing sign-in, or a launch leaves a file
/// other than its named lock.
/// ´test:integration:windows-lane-launch-names-the-missing-sign-in´
#[test]
#[ignore = "needs an empty folder of the caller below folders of the host"]
fn windows_lane_launch_names_the_missing_sign_in() {
    let home = PathBuf::from(std::env::var_os(PROFILE).expect(PROFILE));
    assert_eq!(fs::read_dir(&home).expect("prepared folder").count(), 0);
    let stage = Stage::below(home, None);
    stage.installed();
    let letter = stage.home.join("letter.md");
    let missing = "unmeasured-combination: Codex on Windows";

    let before = stage.files();
    let report = stage.report(&launch(&letter, &["--dry-run"]));
    stage.assert_files(&before, "preview", &[]);
    assert_eq!(report["changed"], false);
    let refusals = report["start_refusals"].as_array().expect("refusals");
    assert!(
        matches!(&refusals[..], [Value::String(line)] if line.starts_with(missing)),
        "{refusals:?}"
    );
    stage.refused(&launch(&letter, &[]), missing, &[".runs.lock"]);
}

/// # Panics
/// Panics if a command refuses the record that the one before it left, a preview leaves a
/// change other than its named locks, or the next round does not end at the absent mail store.
/// ´test:integration:windows-lane-settles-preserves-harvests-and-retires-one-run´
#[test]
fn windows_lane_settles_preserves_harvests_and_retires_one_run() {
    let stage = Stage::new();
    stage.installed();
    let object = stage.failed_round();
    let home = PathBuf::from(stage.record()["plan"]["home"].as_str().expect("home"));

    let preview = |words: &[&str], locks: &[&str]| {
        let before = stage.files();
        let report = stage.report(&[words, &["--dry-run"]].concat());
        stage.assert_files(&before, words[0], locks);
        report
    };
    // The previews of settle and retire take their locks, whose empty files stay.
    let settle = ["settle", "alpha", &RUN, "--round", "work"];
    let locks = ["letter", "prepare"].map(|name| format!(".{name}-{}.lock", *RUN));
    let report = preview(&settle, &[&locks[0], &locks[1]]);
    let expected = report["preview_sha256"].as_str().expect("digest");
    stage.report(&[&settle[..], &["--expect-digest", expected]].concat());
    let settled = stage.record();
    assert_eq!(settled["phase"], "settled");
    assert_eq!(settled["rounds"][0]["ended_by"], "by-report");

    let round = ["launch", "alpha", &RUN, "--round", "next"];
    let absent = "host-unsupported: launch --round requires a mail store";
    for words in [&["--dry-run"][..], &[]] {
        stage.refused(&[&round, words].concat(), absent, &[]);
    }
    assert_eq!(stage.calls("entry").len(), 2);

    let checkpoint = ["checkpoint", "alpha", &RUN];
    stage.report(&checkpoint);
    preview(&checkpoint, &[]);
    assert_eq!(
        stage.record()["checkpoints"][0]["bares"][0]["object"],
        object
    );

    let into = stage.home.join("work");
    let checkout = [
        "checkout",
        "alpha",
        &RUN,
        "--repo",
        "tool",
        "--into",
        word(&into),
    ];
    assert_eq!(preview(&checkout, &[])["object"], object);
    stage.report(&checkout);
    assert_eq!(fs::read(into.join("letter.md")).expect("work"), LETTER);

    let harvest = ["harvest", "alpha", &RUN, "--gate-object", &object];
    preview(&harvest, &[]);
    assert!(home.exists());
    stage.report(&harvest);
    assert!(!home.exists());

    let retire = ["retire", "alpha", &RUN];
    let report = preview(&retire, &[".runs.lock"]);
    let expected = report["preview_sha256"].as_str().expect("digest");
    let report = stage.report(&[&retire[..], &["--expect-digest", expected]].concat());
    assert!(!stage.reservation().exists());
    let archive = report["retirement"]["record"].as_str().expect("archive");
    let archive: Value =
        serde_json::from_slice(&fs::read(archive).expect("archive")).expect("JSON");
    assert_eq!(archive["phase"], "retired");
    assert_eq!(archive["collection"]["state"], "collected");
}
