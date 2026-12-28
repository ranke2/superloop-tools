//! The Codex driver on a Windows host: its refusals by name, the composed step and a
//! complete one.
//!
//! No test starts Codex; an ignored test of this program takes its place. For a boxed step
//! this program serves the channel of the run in place of its helper. The scripted steps
//! show capacity retries, budget readings, stops and resumes through the whole driver.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::windows::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use superloop_cli_common::platform::access::{AccessPolicy, create_new_with};
use superloop_cli_common::platform::channel::{Connection, listen};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role, profile_name};
use superloop_cli_common::platform::process::{ProcessState, process_identity};
use superloop_cli_common::platform::unit::{
    self, INHERITED_ENV, Limits, Priority, STOP_EVENT_ENV, StartRecord, StopRequest, Stream, Unit,
    Wait,
};
use superloop_lane::driver::codex::{Backend as _, CodexBackend, parse_args};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const FIXTURE_ENV: &str = "SUPERLOOP_CODEX_COMMAND_FIXTURE";
const UNCONFINED: [&str; 2] = ["-s", "danger-full-access"];
/// The model of every host step; a fresh one names it.
const MODEL: &str = "model-v1";

/// Settings, a Codex home and a runs root beneath one directory with a space and
/// an umlaut in its name. The runs root itself has no space, as reports require.
struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture");
        for directory in ["runs", "Profil für Codex", "Arbeit für Codex"] {
            fs::create_dir(root.path().join(directory)).expect("fixture directory");
        }
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn configure(&self, command: &mut Command, program: &Path) {
        self.configure_words(command, program, &["--profile", "feste Wahl"]);
    }

    fn configure_words(&self, command: &mut Command, program: &Path, words: &[&str]) {
        let driver = serde_json::json!([LANE]);
        let argv = [&[program.to_str().expect("UTF-8 program")], words].concat();
        let backend = serde_json::json!({"codex": argv});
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
            .env("CODEX_HOME", self.path("Profil für Codex"))
            .env("USERPROFILE", self.root.path())
            .current_dir(self.path("Arbeit für Codex"));
        for name in ["LANE_RUN_DIR", "LANE_BOXED_RUNTIME", "ENTER_LOOP_REGISTRY"] {
            command.env_remove(name);
        }
    }

    fn driver(&self, action: &str, program: &Path, operands: &[&OsStr]) -> Command {
        let mut command = Command::new(LANE);
        command
            .args(["driver", action, "--backend", "codex"])
            .args(operands);
        self.configure(&mut command, program);
        command
    }

    fn start(&self, program: &str, operands: &[&str]) -> Command {
        let operands = operands.iter().map(OsStr::new).collect::<Vec<_>>();
        self.driver("start", &self.path(program), &operands)
    }

    /// A run whose lock names no live process; a recovery would replace the lock.
    fn interrupted_run(&self) -> PathBuf {
        let run = self.path("runs").join("prior");
        fs::create_dir(&run).expect("prior run");
        for (name, text) in [
            (".codex-lane.lock", "2147483640\n"),
            (".step-name", "first\n"),
            (".event-start", "0\n"),
            ("events.jsonl", "{\"type\":\"turn.completed\"}\n"),
        ] {
            fs::write(run.join(name), text).expect("prior run file");
        }
        run
    }

    fn run_count(&self) -> usize {
        fs::read_dir(self.path("runs")).expect("runs root").count()
    }
}

fn standard_error(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).expect("UTF-8 standard error")
}

/// Run a driver whose standard input stays open and empty until it has answered.
fn output_with_open_input(command: &mut Command) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("driver");
    let input = child.stdin.take().expect("driver input");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(child.wait_with_output()));
    let answer = receiver.recv_timeout(Duration::from_secs(60));
    drop(input);
    answer
        .expect("the driver waits for its input")
        .expect("driver output")
}

/// Assert status two, the refusal as only diagnostic and the failed report alone
/// on standard output.
fn assert_refused(output: &Output, refusal: &str) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let error = standard_error(output);
    assert!(
        error.starts_with(&format!("codex-lane: {refusal}")),
        "{error}"
    );
    assert_eq!(error.lines().count(), 1, "{error}");
    let report = std::str::from_utf8(&output.stdout).expect("UTF-8 report");
    assert!(
        report.starts_with("RUN-REPORT lane=second exit=2 "),
        "{report}"
    );
    assert!(report.contains(" verdict=FAILED "), "{report}");
    assert_eq!(report.lines().count(), 1, "{report}");
}

/// Both default and explicit modes that rest on the Codex sandbox are refused, and
/// so is every program that is no native executable. A refused resume leaves the
/// interrupted run as it was.
///
/// # Panics
/// Panics if a step passes, answers under another name or changes a run.
/// ´test:integration:windows-codex-refuses-unmeasured-modes-and-wrappers´
#[test]
fn windows_codex_refuses_unmeasured_modes_and_wrappers() {
    let fixture = Fixture::new();
    for (mode, operands) in [
        ("workspace-write", &["-t60", "-nsecond", "prompt"][..]),
        (
            "workspace-write",
            &["-t60", "-nsecond", "-s", "workspace-write", "prompt"],
        ),
        ("read-only", &["-t60", "-nsecond", "-sread-only", "prompt"]),
    ] {
        let output = fixture
            .start("codex.exe", operands)
            .output()
            .expect("driver");
        assert_refused(
            &output,
            &format!("unmeasured-combination: the effect of the Codex sandbox mode {mode} "),
        );
    }
    let unconfined = ["-t60", "-nsecond", UNCONFINED[0], UNCONFINED[1], "prompt"];
    for wrapper in ["codex.cmd", "codex.bat", "codex"] {
        let output = fixture
            .start(wrapper, &unconfined)
            .output()
            .expect("driver");
        assert_refused(
            &output,
            "host-unsupported: codex-lane requires a native Codex program",
        );
        assert!(standard_error(&output).contains("npm wrapper codex.cmd"));
    }
    assert_eq!(fixture.run_count(), 0, "a refused start allocated a run");

    let run = fixture.interrupted_run();
    let operands = ["-t60", "-nsecond", "-rsession", "-d"].map(OsStr::new);
    let operands = [&operands[..], &[run.as_os_str(), OsStr::new("prompt")]].concat();
    let output = fixture
        .driver("resume", &fixture.path("codex.exe"), &operands)
        .output()
        .expect("driver");
    assert_refused(&output, "unmeasured-combination: ");
    assert_eq!(
        fs::read(run.join(".codex-lane.lock")).expect("kept lock"),
        b"2147483640\n"
    );
    assert_eq!(fs::read_dir(&run).expect("prior run").count(), 4);
}

/// # Panics
/// Panics if the contract query has another answer or more words pass as the query.
/// ´test:integration:windows-codex-answers-the-runtime-contract´
#[test]
fn windows_codex_answers_the_runtime_contract() {
    let fixture = Fixture::new();
    let query = |words: &[&str]| fixture.start("codex.exe", words).output().expect("driver");
    let contract = query(&["--runtime-contract"]);
    assert!(contract.status.success(), "{contract:?}");
    assert_eq!(contract.stdout, b"boxed-runtime 1\n");
    assert!(contract.stderr.is_empty(), "{contract:?}");

    let other = query(&["--runtime-contract", "extra"]);
    assert_eq!(other.status.code(), Some(2), "{other:?}");
    assert_ne!(other.stdout, contract.stdout);
}

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

fn write_with(path: &Path, policy: &AccessPolicy, bytes: &[u8]) {
    let folder = Dir::open_root(path.parent().expect("folder")).expect("held folder");
    create_new_with(&folder, path.file_name().expect("name"), policy)
        .expect("fixture file")
        .write_all(bytes)
        .expect("fixture content");
}

/// Words as the launcher frames them.
fn framed(words: &[&str]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|word| [word.as_bytes(), b"\0"].concat())
        .collect()
}

/// A run of the loop `alpha` whose recorded helper is this process, and a driver program
/// with one name, which the build's own file does not have.
struct Boxed {
    fixture: Fixture,
    lane: PathBuf,
    run: String,
    run_dir: PathBuf,
}

impl Boxed {
    fn new(run: &str) -> Self {
        let fixture = Fixture::new();
        let lane = fixture.path("lane.exe");
        write_with(&lane, &private(), &fs::read(LANE).expect("built program"));
        // The channel is known to the whole host, so the run is named after this process.
        let own = std::process::id();
        let run = format!("{run}-{own}");
        let run_dir = fixture.path("runs").join(&run);
        fs::create_dir_all(run_dir.join("launch")).expect("run directory");
        let ProcessState::Live(stamp) = process_identity(own) else {
            panic!("this process has no creation stamp");
        };
        let record = serde_json::json!({
            "schema": 1, "host": "windows", "phase": "preparing", "loop": "alpha", "run": run,
            "worker_profile": profile_name("alpha", Role::Run(&run)).expect("profile"),
            "plan": {"loop": "alpha", "run": run, "backend": "codex",
                "letter": fixture.path("brief.txt")},
            "active_round": "dispatch",
            "rounds": [{"reply_designation": {"state": "unmeasured"},
                "step": "dispatch", "budget_seconds": 60}],
            "helper_pid": own, "helper_start": stamp.as_raw(),
        });
        write_with(
            &fixture
                .path("runs")
                .join(format!(".reservation-{run}.json")),
            &private(),
            record.to_string().as_bytes(),
        );
        fs::write(fixture.path("brief.txt"), "Carry out the work.\n").expect("letter");
        Self {
            fixture,
            lane,
            run,
            run_dir,
        }
    }

    fn client_words(&self) -> [&str; 4] {
        [
            self.lane.to_str().expect("program"),
            "_container-client",
            "--run-dir",
            self.run_dir.to_str().expect("run directory"),
        ]
    }

    fn environment(&self) -> String {
        format!("HOME={}", self.run_dir.display())
    }

    /// Replace one file of the launcher.
    fn place(&self, name: &str, policy: &AccessPolicy, bytes: &[u8]) {
        let path = self.run_dir.join("launch").join(name);
        if path.exists() {
            fs::remove_file(&path).expect("earlier file");
        }
        write_with(&path, policy, bytes);
    }

    fn place_client(&self) {
        self.place("runtime.argv", &private(), &framed(&self.client_words()));
        self.place("runtime.env", &private(), &framed(&[&self.environment()]));
    }

    fn prompt(&self) -> String {
        let letter = self.fixture.path("brief.txt");
        format!(
            "Read {} and carry out the work it describes, reporting as the brief asks.",
            letter.display()
        )
    }

    /// The driver as the entry starts it for a first round.
    fn driver(&self, step: &str) -> Command {
        self.driver_within(step, "-t60")
    }

    fn driver_within(&self, step: &str, budget: &str) -> Command {
        let mut command = Command::new(&self.lane);
        command
            .args(["driver", "start", "--backend", "codex", budget, "-nsecond"])
            .args(["-s", "workspace-write", "-C"])
            .arg(&self.run_dir)
            .arg("-d")
            .arg(self.run_dir.join(step))
            .arg("--step-letter")
            .arg(self.fixture.path("brief.txt"))
            .arg(self.prompt());
        let program = self.fixture.path("codex.exe");
        self.fixture.configure(&mut command, &program);
        command
            .env("LANE_BOXED_RUNTIME", "1")
            .env("LANE_RUN_DIR", &self.run_dir)
            .env("LANE_ATTEMPT_END", self.fixture.path("foreign-end"));
        command
    }
}

/// Answer one client with these frames and return the prompt that it sent.
fn answer(client: Connection, frames: &[(u8, &[u8])]) -> String {
    const LIMIT: Duration = Duration::from_secs(60);
    let Connection {
        mut incoming,
        mut outgoing,
        ..
    } = client;
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        match incoming.read(&mut buffer, LIMIT).expect("request") {
            0 => break,
            count => request.extend_from_slice(&buffer[..count]),
        }
    }
    let (length, prompt) = request.split_at(4);
    assert_eq!(
        length,
        u32::try_from(prompt.len()).expect("length").to_le_bytes()
    );
    for (channel, bytes) in frames {
        let length = u32::try_from(bytes.len()).expect("length").to_le_bytes();
        let frame = [&[*channel], length.as_slice(), bytes].concat();
        outgoing.write_all(&frame, LIMIT).expect("answer");
    }
    String::from_utf8(prompt.to_vec()).expect("prompt")
}

/// The whole way from the driver to the recorded helper of the run and back. The client
/// starts with two variables, `HOME` and the driver's own `LANE_ATTEMPT_END`: it writes the
/// end of the attempt into the step, not where the driver's caller points.
///
/// # Panics
/// Panics if the prompt, an event, the status or the end of the attempt is lost.
/// ´test:integration:windows-codex-boxed-step-reaches-the-recorded-helper´
#[test]
fn windows_codex_boxed_step_reaches_the_recorded_helper() {
    let boxed = Boxed::new("reach");
    boxed.place_client();
    let profile = profile_name("alpha", Role::Run(&boxed.run)).expect("profile");
    let listener = listen(&format!("{profile}.helper"), &[]).expect("channel of the run");
    let events = concat!(
        "{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n",
        "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"done\"}}\n",
        "{\"type\":\"turn.completed\"}\n",
    );
    let end = "attempt-wall wall_seconds=61 bound_seconds=60\n";
    let (success, failure) = (0_i32.to_le_bytes(), 1_i32.to_le_bytes());
    let served = |step: &str, frames: &[(u8, &[u8])]| {
        let driver = boxed
            .driver(step)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("driver");
        // A driver that starts no client ends by itself, so its output names the reason.
        let prompt = match listener.accept(Duration::from_secs(60)) {
            Ok(client) => answer(client, frames),
            Err(error) => panic!("{error}: {:?}", driver.wait_with_output()),
        };
        assert_eq!(prompt.trim_end(), boxed.prompt());
        driver.wait_with_output().expect("driver output")
    };

    let output = served("first", &[(b'O', events.as_bytes()), (b'X', &success)]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = String::from_utf8(output.stdout).expect("report");
    assert!(report.contains(" verdict=ok "), "{report}");
    let step = boxed.run_dir.join("first");
    let message = fs::read_to_string(step.join("last-message.txt")).expect("last message");
    assert_eq!(message.trim_end(), "done");
    assert!(!step.join(".attempt-end").exists());

    let output = served("later", &[(b'W', end.as_bytes()), (b'X', &failure)]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = String::from_utf8(output.stdout).expect("report");
    assert!(report.contains(" verdict=FAILED "), "{report}");
    let written = fs::read_to_string(boxed.run_dir.join("later").join(".attempt-end"));
    assert_eq!(written.expect("end of the attempt"), end);
    assert!(!boxed.fixture.path("foreign-end").exists());
}

/// The variables that select the boxed form are the caller's, so the content of both files
/// decides. Each case changes one thing of the files that the other test runs with.
///
/// # Panics
/// Panics if the driver starts something else than its own client of its own run, creates a
/// step, or answers under another name.
/// ´test:integration:windows-codex-boxed-step-starts-only-its-own-client´
#[test]
fn windows_codex_boxed_step_starts_only_its_own_client() {
    let boxed = Boxed::new("refuse");
    let other_run = boxed.fixture.path("runs").join("other");
    let other_program = boxed.fixture.path("other.exe");
    fs::create_dir(&other_run).expect("other run");
    fs::copy(&boxed.lane, &other_program).expect("other program");
    let words = boxed.client_words();
    let environment = boxed.environment();
    let changed = |index: usize, word: &Path| {
        let mut words = words;
        words[index] = word.to_str().expect("path");
        framed(&words)
    };
    let refused = |refusal: &str| {
        let output = boxed.driver("first").output().expect("driver");
        assert_refused(&output, refusal);
        assert_eq!(fs::read_dir(&boxed.run_dir).expect("run").count(), 1);
    };

    refused("protected-file: ");
    for (argv, refusal) in [
        (
            changed(0, &other_program),
            "runtime-client: runtime.argv does not name ",
        ),
        (
            changed(3, &other_run),
            "runtime-client: runtime.argv does not name ",
        ),
        (
            framed(&[&words[..], &["--more"]].concat()),
            "runtime-client: runtime.argv does not name ",
        ),
        (
            framed(&words[..3]),
            "runtime-client: runtime.argv does not name ",
        ),
        (
            framed(&words[..1]),
            "runtime-client: runtime.argv does not name ",
        ),
        (
            b"no final end".to_vec(),
            "runtime-client: runtime.argv is empty",
        ),
        (vec![b'w'; 65_537], "protected-file: "),
    ] {
        boxed.place_client();
        boxed.place("runtime.argv", &private(), &argv);
        refused(refusal);
    }
    for (entries, refusal) in [
        (
            vec![environment.as_str(), "RUST_BACKTRACE=1"],
            "runtime-client: runtime.env does not name ",
        ),
        (
            vec![r"HOME=C:\elsewhere"],
            "runtime-client: runtime.env does not name ",
        ),
        (
            vec!["PATH=C:\\tools"],
            "runtime-client: runtime.env lacks HOME",
        ),
    ] {
        boxed.place_client();
        boxed.place("runtime.env", &private(), &framed(&entries));
        refused(refusal);
    }
    let stranger = Principal::for_role("alpha", Role::Workers).expect("worker identity");
    let writable =
        AccessPolicy::owner_and_writer(Principal::current().expect("own identity"), stranger);
    for (name, bytes) in [
        ("runtime.argv", framed(&words)),
        ("runtime.env", framed(&[&environment])),
    ] {
        boxed.place_client();
        boxed.place(name, &writable, &bytes);
        refused("protected-file: ");
    }

    boxed.place_client();
    // Without a selected run, a step directory is valid directly below the runs root only;
    // an absolute step replaces the run directory that it is joined to.
    let step = boxed.fixture.path("runs").join("unselected");
    let entries = boxed.fixture.run_count();
    let output = boxed
        .driver(step.to_str().expect("step"))
        .env_remove("LANE_RUN_DIR")
        .output()
        .expect("driver");
    assert_refused(&output, "runtime-client: LANE_RUN_DIR is absent ");
    assert_eq!(boxed.fixture.run_count(), entries);
    assert_eq!(fs::read_dir(&boxed.run_dir).expect("run").count(), 1);

    fs::hard_link(&boxed.lane, boxed.fixture.path("second.exe")).expect("second name");
    refused("owner-program: ");
}

/// A working directory that the record of bound roots cannot name is refused
/// before a run directory exists.
///
/// # Panics
/// Panics if the driver allocates a run or answers under another name.
/// ´test:integration:windows-codex-refuses-an-unrepresentable-working-directory´
#[test]
fn windows_codex_refuses_an_unrepresentable_working_directory() {
    let fixture = Fixture::new();
    let unpaired = OsString::from_wide(&[u16::from(b'w'), 0xd800]);
    let workdir = fixture.root.path().join(unpaired);
    fs::create_dir(&workdir).expect("working directory");
    let operands = ["-t60", "-nsecond", UNCONFINED[0], UNCONFINED[1], "prompt"];
    let output = fixture
        .start("codex.exe", &operands)
        .current_dir(&workdir)
        .output()
        .expect("driver");
    assert_refused(&output, "name-not-representable: ");
    assert_eq!(fixture.run_count(), 0);
}

/// # Panics
/// Panics if a configured or recorded root that no scan could place reaches a step or
/// changes a run.
/// ´test:integration:windows-codex-refuses-a-root-without-a-drive-path´
#[test]
fn windows_codex_refuses_a_root_without_a_drive_path() {
    let fixture = Fixture::new();
    fs::write(
        fixture.path("Profil für Codex").join("config.toml"),
        "[sandbox_workspace_write]\nwritable_roots = ['\\\\localhost\\share\\clone']\n",
    )
    .expect("Codex configuration");
    let operands = ["-t60", "-nsecond", UNCONFINED[0], UNCONFINED[1], "prompt"];
    let output = fixture
        .start("codex.exe", &operands)
        .output()
        .expect("driver");
    let refusal = "host-unsupported: codex-lane requires roots that resolve to a path on a drive";
    assert_refused(&output, refusal);
    assert_eq!(fixture.run_count(), 0);

    fs::remove_file(fixture.path("Profil für Codex").join("config.toml")).expect("next case");
    let run = fixture.interrupted_run();
    let record = serde_json::json!({"schema": 1, "roots": [r"\\localhost\share\clone"]});
    let record = record.to_string();
    fs::write(run.join("bound-roots.json"), &record).expect("earlier record");
    let operands = [&operands[..4], &["-rsession", "-d"]].concat();
    let mut operands = operands.into_iter().map(OsStr::new).collect::<Vec<_>>();
    operands.extend([run.as_os_str(), OsStr::new("prompt")]);
    let output = fixture
        .driver("resume", &fixture.path("codex.exe"), &operands)
        .output()
        .expect("driver");
    assert_refused(&output, refusal);
    for (name, text) in [
        (".codex-lane.lock", "2147483640\n"),
        ("bound-roots.json", record.as_str()),
    ] {
        assert_eq!(fs::read_to_string(run.join(name)).expect("kept file"), text);
    }
    assert_eq!(fs::read_dir(&run).expect("prior run").count(), 5);
}

/// The host checks of this backend pass, so the answer is the lifecycle's own: no report
/// can carry a run directory with a space, and a drive root holds no run. It comes while
/// the prompt is still awaited, and a resume keeps the interrupted run.
///
/// # Panics
/// Panics if the driver reads its input, allocates or changes a run, or hides the
/// missing property.
/// ´test:integration:windows-codex-steps-name-the-missing-lifecycle-property´
#[test]
fn windows_codex_steps_name_the_missing_lifecycle_property() {
    let fixture = Fixture::new();
    let spaced = fixture.path("zwei Worte");
    fs::create_dir(&spaced).expect("runs root with a space");
    let operands = ["-t60", "-nsecond", UNCONFINED[0], UNCONFINED[1], "-"];
    let mut start = fixture.start("codex.exe", &operands);
    let output = output_with_open_input(start.env("LANE_RUNS_ROOT", &spaced));
    let unreportable = "a Unicode run directory path without ASCII white space";
    assert_refused(
        &output,
        &format!("host-unsupported: codex-lane requires {unreportable}"),
    );
    assert_eq!(fs::read_dir(&spaced).expect("runs root").count(), 0);

    let resume = |run: &Path| {
        let operands = [
            "-t60",
            "-nsecond",
            UNCONFINED[0],
            UNCONFINED[1],
            "-rsession",
            "-d",
        ]
        .map(OsStr::new);
        let operands = [&operands[..], &[run.as_os_str(), OsStr::new("-")]].concat();
        output_with_open_input(&mut fixture.driver("resume", &fixture.path("codex.exe"), &operands))
    };
    let drive = fixture.root.path().ancestors().last().expect("drive root");
    assert_refused(
        &resume(drive),
        "host-unsupported: codex-lane requires a run directory below the root of a local drive",
    );
    let run = spaced.join("prior");
    fs::rename(fixture.interrupted_run(), &run).expect("interrupted run");
    let output = resume(&run);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        standard_error(&output),
        format!("codex-lane: host-unsupported: lane-lifecycle requires {unreportable}\n")
    );
    let report = std::str::from_utf8(&output.stdout).expect("UTF-8 report");
    assert!(
        report.starts_with("RUN-REPORT lane=unknown exit=2 "),
        "{report}"
    );
    assert!(report.contains(" verdict=FAILED "), "{report}");
    assert!(report.trim_end().ends_with(" dir=unknown"), "{report}");
    assert_eq!(report.lines().count(), 1, "{report}");
    assert_eq!(
        fs::read(run.join(".codex-lane.lock")).expect("kept lock"),
        b"2147483640\n"
    );
    assert_eq!(fs::read_dir(&run).expect("prior run").count(), 4);
}

/// Takes the place of Codex: answers a prompt with its own text.
///
/// # Panics
/// Panics if the prompt cannot be read or the events cannot be written.
/// ´test:integration:stand-in-codex´
#[test]
#[ignore = "the complete step of this program starts it as Codex"]
fn stand_in_codex() {
    let mut prompt = String::new();
    std::io::stdin()
        .read_to_string(&mut prompt)
        .expect("prompt");
    let text = format!("answer to {}", prompt.trim_end());
    let mut output = std::io::stdout().lock();
    for event in [
        serde_json::json!({"type": "thread.started", "thread_id": "session-1"}),
        serde_json::json!({"type": "item.completed", "item": {"type": "agent_message", "text": text}}),
    ] {
        writeln!(output, "\n{event}").expect("event");
    }
}

/// The driver observes its parent, this test, so nothing is missing: it awaits the prompt,
/// runs the program and settles the step, and a second step resumes the run directory.
///
/// # Panics
/// Panics if a step is refused, loses its prompt or answer, or leaves its lock.
/// ´test:integration:windows-codex-runs-and-resumes-a-complete-step´
#[test]
fn windows_codex_runs_and_resumes_a_complete_step() {
    let fixture = Fixture::new();
    let program = fixture.path("codex.exe");
    fs::copy(std::env::current_exe().expect("test program"), &program).expect("stand-in");
    let step = |action: &str, operands: &[&OsStr], prompt: &str| {
        let mut command = fixture.driver(action, &program, operands);
        // The words that the driver adds follow the end of the options as further filters.
        let words = [
            "--exact",
            "--ignored",
            "--nocapture",
            "stand_in_codex",
            "--",
        ];
        fixture.configure_words(&mut command, &program, &words);
        let mut driver = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("driver");
        let mut input = driver.stdin.take().expect("driver input");
        input.write_all(prompt.as_bytes()).expect("prompt");
        drop(input);
        let output = driver.wait_with_output().expect("driver output");
        let report = std::str::from_utf8(&output.stdout).expect("UTF-8 report");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(report.contains(" verdict=ok "), "{report}");
        assert_eq!(fixture.run_count(), 1);
        let run = fs::read_dir(fixture.path("runs"))
            .expect("runs root")
            .next()
            .expect("one run")
            .expect("run")
            .path();
        assert_eq!(
            fs::read_to_string(run.join("last-message.txt"))
                .expect("last message")
                .trim_end(),
            format!("answer to {prompt}")
        );
        assert!(!run.join(".codex-lane.lock").exists());
        run
    };
    let options = [&["-t60", "-nfirst", "-m", MODEL], &UNCONFINED[..], &["-"]].concat();
    let options = options.into_iter().map(OsStr::new).collect::<Vec<_>>();
    let run = step("start", &options, "erste Frage für Codex");
    let options = [
        "-t60",
        "-nsecond",
        UNCONFINED[0],
        UNCONFINED[1],
        "-rsession-1",
        "-d",
    ]
    .map(OsStr::new);
    let options = [&options[..], &[run.as_os_str(), OsStr::new("-")]].concat();
    assert_eq!(step("resume", &options, "zweite Frage"), run);
    assert!(run.join("steps").join("first").is_dir());
}

/// # Panics
/// Panics if a malformed invocation is refused as a host property.
/// ´test:integration:windows-codex-keeps-usage-answers´
#[test]
fn windows_codex_keeps_usage_answers() {
    let fixture = Fixture::new();
    for (operands, answer) in [
        (&["prompt"][..], "usage_error"),
        (&["-t60", "-sunknown", "prompt"], "usage_error"),
        (
            &["-t60", "-rsession", "-dLäufe eins", "prompt"],
            "-d received \"Läufe eins\"",
        ),
    ] {
        let output = fixture
            .start("codex.cmd", operands)
            .output()
            .expect("driver");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let text = [output.stdout.as_slice(), &output.stderr].concat();
        let text = String::from_utf8(text).expect("UTF-8 answer");
        assert!(text.contains(answer), "{text}");
        assert!(!text.contains("host-unsupported"), "{text}");
        assert!(!text.contains("unmeasured-combination"), "{text}");
    }
}

/// An existing directory whose path no report can carry is refused for the host. The
/// same spelling without a directory is a usage error.
///
/// # Panics
/// Panics if the usage answer for `-d` hides the refusal of an existing directory.
/// ´test:integration:windows-codex-refuses-an-existing-resume-directory-with-a-space´
#[test]
fn windows_codex_refuses_an_existing_resume_directory_with_a_space() {
    let fixture = Fixture::new();
    let directory = fixture.path("runs").join("Lauf eins");
    let answer = || {
        let operands = ["-t60", "-nsecond", UNCONFINED[0], UNCONFINED[1]];
        let operands = [&operands[..], &["-rsession", "-d"]].concat();
        let operands = operands.into_iter().map(OsStr::new).collect::<Vec<_>>();
        let operands = [
            &operands[..],
            &[directory.as_os_str(), OsStr::new("prompt")],
        ]
        .concat();
        let output = fixture
            .driver("resume", &fixture.path("codex.exe"), &operands)
            .output()
            .expect("driver");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        standard_error(&output).to_owned()
    };
    let absent = answer();
    assert!(
        absent.starts_with("codex-lane: usage_error: -d received "),
        "{absent}"
    );
    fs::create_dir(&directory).expect("prior run");
    assert_eq!(
        answer(),
        "codex-lane: host-unsupported: lane-lifecycle requires a Unicode run directory path without ASCII white space\n"
    );
    assert_eq!(fs::read_dir(&directory).expect("prior run").count(), 0);
}

/// Runs in the child process, whose environment carries the fixture settings.
fn compose_command(fixture: &Path) {
    let run = fixture.join("runs").join("one");
    fs::create_dir(&run).expect("run directory");
    let config = |mode: &str| {
        let operands = ["-t60", "-nsecond", "-m", MODEL, "-ehigh", "-s", mode, "-"];
        parse_args(operands).expect("step operands")
    };
    let workdir = std::env::current_dir().expect("working directory");
    let resolved = fs::canonicalize(fixture).expect("canonical fixture");
    let resolved = resolved.to_str().expect("UTF-8 fixture");
    let resolved = Path::new(resolved.strip_prefix(r"\\?\").expect("verbatim form"));
    // Both configured roots lie behind a link, the second one does not exist.
    let target = resolved.join("erste Wurzel");
    fs::create_dir(&target).expect("first root");
    let first = fixture.join("Verweis");
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&first)
        .arg(&target)
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
    let second = first.join("zweite Wurzel");
    let home = CodexBackend.config_dir().expect("Codex home");
    let configure = |roots: &Path| {
        let text = format!(
            "[sandbox_workspace_write]\nwritable_roots = ['{}']\n",
            roots.display()
        );
        fs::write(home.join("config.toml"), text).expect("Codex configuration");
    };
    let recorded = || {
        let bytes = fs::read(run.join("bound-roots.json")).expect("bound roots");
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("bound roots record")
    };

    configure(&first);
    let refusal = CodexBackend
        .command(&config("read-only"), &run)
        .expect_err("a library caller meets the same refusal");
    assert!(refusal.starts_with("unmeasured-combination: "), "{refusal}");
    assert!(!run.join("bound-roots.json").exists());

    let step = config("danger-full-access");
    let command = CodexBackend.command(&step, &run).expect("command");
    assert_eq!(command.get_program(), fixture.join("codex.exe").as_os_str());
    let last_message = run.join("last-message.txt");
    let expected = [
        "--profile",
        "feste Wahl",
        "exec",
        "--json",
        "--skip-git-repo-check",
        "-C",
        workdir.to_str().expect("UTF-8 directory"),
        "-s",
        "danger-full-access",
        "-o",
        last_message.to_str().expect("UTF-8 run"),
        "-m",
        MODEL,
        "--effort",
        "high",
        "-",
    ];
    assert_eq!(command.get_args().collect::<Vec<_>>(), expected);

    // A later step keeps the earlier roots, so the record is replaced, not reset.
    configure(&second);
    CodexBackend.command(&step, &run).expect("second command");
    let mut roots = [
        resolved.join("Arbeit für Codex"),
        target.clone(),
        target.join("zweite Wurzel"),
    ]
    .map(|root| root.to_str().expect("root").to_owned());
    roots.sort_unstable();
    assert_eq!(recorded(), serde_json::json!({"schema": 1, "roots": roots}));
    assert_eq!(fs::read_dir(&run).expect("run directory").count(), 1);

    // The scan places the live run at the target of the link.
    let lock = run.join(".codex-lane.lock");
    fs::write(&lock, format!("{}\n", std::process::id())).expect("live lock");
    let scan = Command::new(LANE)
        .args(["bound-roots", "--runs-root"])
        .arg(resolved.join("runs"))
        .arg(&target)
        .output()
        .expect("bound-roots");
    assert_eq!(scan.status.code(), Some(3), "{scan:?}");
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).expect("scan report");
    let live = serde_json::json!({"kind": "bound-roots-live", "runs": ["one"]});
    assert_eq!(report["refusal"], live);

    // A root without a drive names another directory on each drive.
    fs::write(
        home.join("config.toml"),
        "[sandbox_workspace_write]\nwritable_roots = ['\\srv']\n",
    )
    .expect("Codex configuration");
    assert_eq!(
        CodexBackend.command(&step, &run).err().as_deref(),
        Some("bound-roots-config-relative")
    );
    fs::write(run.join("bound-roots.json"), b"{\"schema\":2}").expect("foreign record");
    assert_eq!(
        CodexBackend.command(&step, &run).err().as_deref(),
        Some("bound-roots-shape")
    );
}

/// The settings are set in a child process only, never in the test process.
///
/// # Panics
/// Panics if an operand, a path with a space or an umlaut, or a root is lost.
/// ´test:integration:windows-codex-command-carries-its-operands-and-roots´
#[test]
fn windows_codex_command_carries_its_operands_and_roots() {
    if let Some(fixture) = std::env::var_os(FIXTURE_ENV) {
        return compose_command(Path::new(&fixture));
    }
    let fixture = Fixture::new();
    let mut child = Command::new(std::env::current_exe().expect("test program"));
    child.args([
        "--exact",
        "windows_codex_command_carries_its_operands_and_roots",
        "--nocapture",
    ]);
    fixture.configure(&mut child, &fixture.path("codex.exe"));
    let output = child
        .env(FIXTURE_ENV, fixture.root.path())
        .output()
        .expect("composing child");
    assert!(output.status.success(), "{output:?}");
}

/// Name of the case that [`scripted_codex`] plays, and the directory of its records.
const CASE_ENV: &str = "SUPERLOOP_CODEX_CASE";
const RECORDS_ENV: &str = "SUPERLOOP_CODEX_RECORDS";
/// UTC stamp of every scripted step, which fixes its run directory.
const STAMP: &str = "20260828T120000Z";
const PATIENCE: Duration = Duration::from_secs(120);
/// Reset of the used windows in the session file: 2100-01-01T00:00:00Z.
const RESET: u64 = 4_102_444_800;

/// Look again until `find` has an answer.
fn awaited<T>(what: &str, mut find: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(found) = find() {
            return found;
        }
        assert!(Instant::now() < deadline, "{what} did not arrive");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Takes the place of Codex: records its call and plays the case that the test names.
/// It ends the process itself, so its last event is the last line of the stream.
///
/// # Panics
/// Panics if the case is unknown, or its records, input or events fail.
/// ´test:integration:scripted-codex´
#[test]
#[ignore = "the scripted steps of this program start it as Codex"]
#[expect(clippy::exit, reason = "the stand-in returns the status of its case")]
fn scripted_codex() {
    const THREAD: &str = r#"{"type":"thread.started","thread_id":"session-1"}"#;
    const BUSY: &str = r#"{"type":"error","message":"The selected model is at capacity"}"#;
    const BUSY_TURN: &str =
        r#"{"type":"turn.failed","error":{"message":"The selected model is at capacity"}}"#;
    const FAILED: &str = r#"{"type":"turn.failed","error":{"message":"failed turn"}}"#;
    const ANSWER: &str =
        r#"{"type":"item.completed","item":{"type":"agent_message","text":"final answer"}}"#;
    const COMPLETED: &str = r#"{"type":"turn.completed","usage":{}}"#;
    const NOTICE: &str = r#"{"type":"notice","text":"padding"}"#;
    const LIMIT: &str = r#"{"type":"turn.failed","error":{"message":"You’ve hit your usage limit. Try again at 9:58 PM."}}"#;

    let records = PathBuf::from(std::env::var_os(RECORDS_ENV).expect("records"));
    let case = std::env::var(CASE_ENV).expect("case");
    let words = std::env::args().skip_while(|word| word != "exec");
    let words = words.collect::<Vec<_>>();
    let mut prompt = String::new();
    std::io::stdin()
        .read_to_string(&mut prompt)
        .expect("prompt");
    let mut output = std::io::stdout().lock();
    // The test harness leaves an unfinished line.
    writeln!(output).expect("line end");
    let call = serde_json::json!({
        "words": words, "prompt": prompt, "process": std::process::id(),
    });
    let mut calls = OpenOptions::new()
        .append(true)
        .create(true)
        .open(records.join("calls"))
        .expect("record of calls");
    calls
        .write_all(format!("{call}\n").as_bytes())
        .expect("call");
    let attempt = text(&records.join("calls")).lines().count();

    // Events, whether the case then waits for its release, later events and the status.
    let (events, waits, later, status) = match (case.as_str(), attempt) {
        ("busy-once" | "busy-then-failed", 1) | ("busy", _) => {
            (vec![THREAD, BUSY, BUSY_TURN], false, None, 1)
        }
        ("busy-once-after-much-output", 1) => {
            let mut events = vec![THREAD];
            events.resize(70_000, NOTICE);
            events.push(BUSY);
            (events, false, None, 1)
        }
        ("busy-without-thread", _) => (vec![BUSY], false, None, 1),
        ("busy-then-failed", _) => (vec![THREAD, FAILED], false, None, 0),
        ("busy-once" | "busy-once-after-much-output" | "answer", _) => {
            (vec![THREAD, ANSWER, COMPLETED], false, None, 0)
        }
        ("late", _) => (vec![THREAD], true, Some(ANSWER), 0),
        ("late-failure", _) => (vec![THREAD], true, Some(FAILED), 0),
        ("finished-and-idle", _) => (vec![THREAD, ANSWER, COMPLETED], true, None, 0),
        ("usage-limit", _) => {
            write_session_file();
            (vec![THREAD, LIMIT], false, None, 1)
        }
        (unknown, _) => panic!("unknown case {unknown}"),
    };
    let mut lines = events.join("\n");
    lines.push('\n');
    output.write_all(lines.as_bytes()).expect("events");
    output.flush().expect("events");
    if waits {
        fs::write(records.join("waiting"), b"").expect("mark of the wait");
        awaited("release of the stand-in", || {
            records.join("release").exists().then_some(())
        });
    }
    if let Some(event) = later {
        writeln!(output, "{event}").expect("later event");
        output.flush().expect("later event");
    }
    std::process::exit(status);
}

/// Write the session file of a turn that used up the weekly window, as Codex keeps it.
fn write_session_file() {
    let home = PathBuf::from(std::env::var_os("CODEX_HOME").expect("Codex home"));
    let sessions = home.join("sessions").join("2026").join("08").join("28");
    fs::create_dir_all(&sessions).expect("session folder");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let stamp = lane_lifecycle::iso8601_utc(now.as_secs());
    let stamp = format!(
        "{}.{:03}Z",
        stamp.trim_end_matches('Z'),
        now.subsec_millis()
    );
    let window = |minutes: u64, used: f64| {
        serde_json::json!({
            "window_minutes": minutes, "used_percent": used, "resets_at": RESET,
        })
    };
    let turn = [
        serde_json::json!({"type": "task_started", "turn_id": "turn-1"}),
        serde_json::json!({"type": "token_count", "rate_limits": {
            "limit_id": "codex", "limit_name": null,
            "primary": window(300, 40.0), "secondary": window(10080, 100.0),
        }}),
        serde_json::json!({"type": "task_complete", "turn_id": "turn-1"}),
    ];
    let mut lines = serde_json::json!({
        "type": "session_meta", "payload": {"id": "session-1", "session_id": "session-1"},
    })
    .to_string();
    for payload in turn {
        let event =
            serde_json::json!({"timestamp": stamp, "type": "event_msg", "payload": payload});
        lines.push('\n');
        lines.push_str(&event.to_string());
    }
    lines.push('\n');
    let file = sessions.join("rollout-2026-08-28T12-00-00-session-1.jsonl");
    fs::write(file, lines).expect("session file");
}

/// One call that [`scripted_codex`] recorded.
struct Call {
    words: Vec<String>,
    prompt: String,
    process: u32,
}

impl Fixture {
    /// A step of a controlled clock whose Codex is [`scripted_codex`].
    fn scripted(&self, case: &str, action: &str, operands: &[&OsStr]) -> Command {
        let program = self.path("codex.exe");
        if !program.exists() {
            fs::copy(std::env::current_exe().expect("test program"), &program).expect("stand-in");
        }
        let operands = [&UNCONFINED.map(OsStr::new)[..], operands].concat();
        let mut command = self.driver(action, &program, &operands);
        let words = [
            "--exact",
            "--ignored",
            "--nocapture",
            "scripted_codex",
            "--",
        ];
        self.configure_words(&mut command, &program, &words);
        command
            .env(CASE_ENV, case)
            .env(RECORDS_ENV, self.root.path())
            .env("CODEX_LANE_TEST_UTC_STAMP", STAMP)
            .env("CODEX_LANE_TEST_CLOCK", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn scripted_start(&self, case: &str, operands: &[&str]) -> Command {
        let operands = [&["-m", MODEL], operands].concat();
        let operands = operands.into_iter().map(OsStr::new).collect::<Vec<_>>();
        self.scripted(case, "start", &operands)
    }

    /// The run directory of a scripted start without a name.
    fn scripted_run(&self) -> PathBuf {
        self.path("runs").join(format!("{STAMP}-lane"))
    }

    /// A resume of `run` as the step `work`.
    fn scripted_resume(&self, case: &str, run: &Path, session: &str) -> Command {
        let session = format!("-r{session}");
        let mut operands = ["-t600", "-nwork", &session, "-d"].map(OsStr::new).to_vec();
        operands.extend([run.as_os_str(), OsStr::new("go on")]);
        self.scripted(case, "resume", &operands)
    }

    fn calls(&self) -> Vec<Call> {
        fs::read_to_string(self.path("calls"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let call = serde_json::from_str::<serde_json::Value>(line).expect("call");
                let words = call["words"].as_array().expect("words").iter();
                Call {
                    words: words
                        .map(|word| word.as_str().expect("word").to_owned())
                        .collect(),
                    prompt: call["prompt"].as_str().expect("prompt").to_owned(),
                    process: u32::try_from(call["process"].as_u64().expect("process"))
                        .expect("process identifier"),
                }
            })
            .collect()
    }

    /// Set the clock file whole, so that a reading driver never meets half of it.
    fn set_clock(&self, seconds: u64) -> String {
        let clock = self.path("clock");
        lane_lifecycle::atomic_write(&clock, seconds.to_string().as_bytes()).expect("clock");
        format!("@{}", clock.display())
    }

    /// Start a waiting case at zero seconds and return once the driver has read all that
    /// the stand-in wrote before its wait, with the size of the stream.
    fn waiting_step(&self, command: &mut Command) -> (Unit, u64) {
        command.env("CODEX_LANE_TEST_CLOCK", self.set_clock(0));
        let driver = start_unit(command, Stream::Null);
        awaited("wait of the stand-in", || {
            self.path("waiting").exists().then_some(())
        });
        let events = self.scripted_run().join("events.jsonl");
        let size = fs::metadata(events).expect("events").len();
        await_monitor(&self.scripted_run(), &format!(" event_size={size} "));
        (driver, size)
    }

    /// A run with one settled step `gate` of the thread `session-1`.
    fn settled_run(&self) -> PathBuf {
        let run = self.path("runs").join("prior");
        fs::create_dir(&run).expect("prior run");
        let report = format!(
            "RUN-REPORT lane=gate exit=0 wall=0s budget=60s verdict=ok dir={}\n",
            run.display()
        );
        let model = serde_json::json!({"model": MODEL, "requested": MODEL,
            "basis": "driver", "catalogue": null});
        for (name, text) in [
            ("model-selection.json", model.to_string().as_str()),
            (
                "events.jsonl",
                "{\"type\":\"thread.started\",\"thread_id\":\"session-1\"}\n",
            ),
            ("last-message.txt", "first"),
            ("run-report.txt", &report),
            (".step-name", "gate\n"),
            (".event-start", "0\n"),
        ] {
            fs::write(run.join(name), text).expect("prior run file");
        }
        run
    }
}

/// Start a driver that can receive a stop request by its event.
fn start_unit(command: &Command, stdout: Stream) -> Unit {
    let mut environment = Vec::<(OsString, OsString)>::new();
    let inherited = std::env::vars_os().map(|(name, value)| (name, Some(value)));
    let own = command
        .get_envs()
        .map(|(name, value)| (name.to_owned(), value.map(OsStr::to_owned)));
    for (name, value) in inherited.chain(own) {
        environment.retain(|(earlier, _)| !earlier.eq_ignore_ascii_case(&name));
        environment.extend(value.map(|value| (name, value)));
    }
    environment.retain(|(name, _)| {
        ![STOP_EVENT_ENV, INHERITED_ENV]
            .iter()
            .any(|owned| name.eq_ignore_ascii_case(owned))
    });
    unit::spawn(StartRecord {
        program: command.get_program().into(),
        arguments: command.get_args().map(OsStr::to_owned).collect(),
        environment,
        directory: command.get_current_dir().expect("directory").into(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: true,
        name: None,
    })
    .expect("driver start")
}

/// Wait for a driver and return the report that it published.
fn settled(driver: &Unit, status: u32, run: &Path) -> String {
    let end = driver.wait(Some(PATIENCE)).expect("driver end");
    let report = text(&run.join("run-report.txt"));
    assert_eq!(end, Wait::Exited(status), "{report}");
    assert!(!run.join(".codex-lane.lock").exists());
    report
}

fn await_monitor(run: &Path, expected: &str) -> String {
    awaited(expected, || {
        fs::read_dir(run)
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".monitor-"))
            .filter_map(|entry| fs::read_to_string(entry.path()).ok())
            .find(|line| line.contains(expected))
    })
}

/// Name and content of each entry; a directory has no content.
fn contents(directory: &Path) -> BTreeMap<OsString, Option<Vec<u8>>> {
    fs::read_dir(directory)
        .expect("listing")
        .map(|entry| {
            let entry = entry.expect("entry");
            (entry.file_name(), fs::read(entry.path()).ok())
        })
        .collect()
}

/// The second attempt continues the thread of the first with the saved prompt, also after
/// more output than one read of the stream takes. A failed turn stays a failure although
/// its Codex exits with zero.
///
/// # Panics
/// Panics if an attempt, its wait, the prompt or the verdict is lost.
/// ´test:integration:windows-codex-capacity-retry-continues-the-thread´
#[test]
fn windows_codex_capacity_retry_continues_the_thread() {
    for (case, status, result) in [
        ("busy-once", 0, "completed"),
        ("busy-once-after-much-output", 0, "completed"),
        ("busy-then-failed", 1, "failed"),
    ] {
        let fixture = Fixture::new();
        let letter = fixture.path("letter.md");
        fs::write(&letter, "The complete letter.\n").expect("letter");
        let letter = letter.to_str().expect("letter path");
        let output = fixture
            .scripted_start(case, &["-t600", "--step-letter", letter, "read back"])
            .output()
            .expect("driver");
        assert_eq!(output.status.code(), Some(status), "{case}: {output:?}");
        let run = fixture.scripted_run();
        assert_eq!(
            text(&run.join("capacity-attempts.txt")),
            format!(
                "attempt=1 result=model-at-capacity retry_in=60s\nattempt=1 waited=60s\nattempt=2 result={result}\ncapacity_attempts=2 capacity_waits=60s\n"
            )
        );
        let report = String::from_utf8(output.stdout).expect("report");
        assert!(
            report.contains(" capacity_attempts=2 capacity_waits=60s "),
            "{report}"
        );
        assert!(report.contains(" wall=60s "), "{report}");
        let verdict = if status == 0 { "ok" } else { "FAILED" };
        assert!(
            report.contains(&format!(" verdict={verdict} ")),
            "{case}: {report}"
        );
        assert_eq!(text(&run.join("thread-id.txt")), "session-1\n");
        assert_eq!(text(&run.join("step-lane.txt")), "The complete letter.\n");

        let calls = fixture.calls();
        assert_eq!(calls.len(), 2, "{case}");
        assert!(!calls[0].words.contains(&"resume".to_owned()));
        assert!(
            calls[1]
                .words
                .ends_with(&["resume", "session-1", "-"].map(str::to_owned))
        );
        for call in calls {
            assert_eq!(call.prompt, "read back\n");
        }
        if status == 0 {
            assert_eq!(text(&run.join("last-message.txt")), "final answer");
        }
    }
}

/// The waits end with the fourth attempt or before they would spend the budget, and a step
/// without a thread is never started afresh.
///
/// # Panics
/// Panics if the driver starts another number of attempts or records another end.
/// ´test:integration:windows-codex-capacity-retry-keeps-its-bounds´
#[test]
fn windows_codex_capacity_retry_keeps_its_bounds() {
    for (case, budget, attempts, waits, wall, end) in [
        ("busy", 600, 4, "60,120,240", 420, "bound-reached"),
        ("busy", 60, 1, "0", 0, "budget-exhausted"),
        ("busy", 180, 2, "60", 60, "budget-exhausted"),
        ("busy", 420, 3, "60,120", 180, "budget-exhausted"),
        ("busy-without-thread", 600, 1, "0", 0, "thread-unavailable"),
    ] {
        let fixture = Fixture::new();
        let output = fixture
            .scripted_start(case, &[&format!("-t{budget}"), "read back"])
            .output()
            .expect("driver");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let run = fixture.scripted_run();
        let record = text(&run.join("capacity-attempts.txt"));
        assert!(
            record.ends_with(&format!(
                "attempt={attempts} result=model-at-capacity; {end}\ncapacity_attempts={attempts} capacity_waits={waits}s\n"
            )),
            "{record}"
        );
        let report = format!(
            "RUN-REPORT lane=lane exit=1 wall={wall}s budget={budget}s verdict=FAILED dir={} capacity_attempts={attempts} capacity_waits={waits}s cause=model-at-capacity backend_program=",
            run.display()
        );
        assert!(output.stdout.starts_with(report.as_bytes()), "{output:?}");
        assert_eq!(output.stdout, text(&run.join("run-report.txt")).as_bytes());
        assert_eq!(fixture.calls().len(), attempts);
    }
}

/// A capacity retry inside a resumed step belongs to that step: the attempts of the earlier
/// one are archived with it.
///
/// # Panics
/// Panics if the steps share a record or the retry loses its step or prompt.
/// ´test:integration:windows-codex-capacity-retry-keeps-the-resumed-step´
#[test]
fn windows_codex_capacity_retry_keeps_the_resumed_step() {
    let fixture = Fixture::new();
    let run = fixture.settled_run();
    fs::write(run.join("capacity-attempts.txt"), "earlier attempts\n").expect("earlier record");
    let output = fixture
        .scripted_resume("busy-once", &run, "session-1")
        .output()
        .expect("driver");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = String::from_utf8(output.stdout).expect("report");
    assert!(report.starts_with("RUN-REPORT lane=work "), "{report}");
    assert_eq!(text(&run.join(".step-name")), "work\n");
    let archive = run.join("steps").join("gate");
    assert_eq!(
        text(&archive.join("capacity-attempts.txt")),
        "earlier attempts\n"
    );
    assert!(text(&run.join("capacity-attempts.txt")).contains("attempt=2 result=completed\n"));
    let calls = fixture.calls();
    assert_eq!(calls.len(), 2);
    for call in calls {
        assert!(
            call.words
                .ends_with(&["resume", "session-1", "-"].map(str::to_owned))
        );
        assert_eq!(call.prompt, "go on\n");
    }
}

/// The driver meets the test at a boundary of its first retry. What happens there ends the
/// step under its own cause, and no second attempt starts.
///
/// # Panics
/// Panics if a wait is published late, a cause is misnamed, a failure is not shown or
/// another attempt starts.
/// ´test:integration:windows-codex-interrupted-capacity-retry-names-its-cause´
#[test]
fn windows_codex_interrupted_capacity_retry_names_its_cause() {
    const PLANNED: &str = "attempt=1 result=model-at-capacity retry_in=60s\n";
    const WAITED: &str = "attempt=1 result=model-at-capacity retry_in=60s\nattempt=1 waited=60s\n";
    const LOST: &str = "clock sample failed";
    for (boundary, published, fault, end) in [
        (
            "capacity-before-retry",
            None,
            "stop",
            "model-at-capacity; retry-stopped",
        ),
        (
            "capacity-waiting",
            Some(PLANNED),
            "stop",
            "model-at-capacity; retry-stopped",
        ),
        ("capacity-before-retry", None, "clock", LOST),
        ("capacity-waiting", Some(PLANNED), "clock", LOST),
        ("capacity-wait-recorded", Some(WAITED), "clock", LOST),
        (
            "capacity-before-retry",
            None,
            "brief.txt",
            "capacity resume brief: ",
        ),
        (
            "capacity-before-retry",
            None,
            "step-lane.txt",
            "capacity resume input: ",
        ),
        ("capacity-wait-recorded", Some(WAITED), "none", "completed"),
    ] {
        let fixture = Fixture::new();
        let run = fixture.scripted_run();
        let meeting = fixture.path("meeting");
        let mut command = fixture.scripted_start("busy-once", &["-t600", "read back"]);
        command
            .env("CODEX_LANE_TEST_CLOCK", fixture.set_clock(0))
            .env("CODEX_LANE_TEST_BOUNDARY", boundary)
            .env("CODEX_LANE_TEST_BOUNDARY_FILE", &meeting);
        let printed = fixture.path("printed");
        let stdout = Stream::Handle(File::create(&printed).expect("output").into());
        let driver = start_unit(&command, stdout);
        awaited(boundary, || {
            fixture.path("meeting.ready").exists().then_some(())
        });
        let attempts = run.join("capacity-attempts.txt");
        assert_eq!(
            fs::read_to_string(&attempts).ok().as_deref(),
            published,
            "{boundary}"
        );
        assert_eq!(fixture.calls().len(), 1);
        match fault {
            "stop" => assert_eq!(
                driver.request_stop().expect("request"),
                StopRequest::EventSet
            ),
            "clock" => fs::remove_file(fixture.path("clock")).expect("clock"),
            "brief.txt" => fs::remove_file(run.join(fault)).expect("saved prompt"),
            "step-lane.txt" => fs::create_dir(run.join(fault)).expect("obstacle"),
            _ => {}
        }
        // With "s" the driver goes on once it has seen the stop request.
        let release = if fault == "stop" { "s" } else { "r" };
        fs::write(&meeting, release).expect("release");

        let completed = fault == "none";
        let report = settled(&driver, u32::from(!completed), &run);
        let last = if completed { 2 } else { 1 };
        let record = text(&attempts);
        assert!(
            record.contains(&format!("attempt={last} result={end}")),
            "{fault} at {boundary}: {record}"
        );
        assert_eq!(fixture.calls().len(), last, "{fault} at {boundary}");
        assert!(
            report.contains(&format!(" capacity_attempts={last} ")),
            "{report}"
        );
        assert!(!report.contains(" cause=model-at-capacity"), "{report}");
        let cause = match fault {
            "none" => continue,
            "stop" => " cause=driver-signal-stop-request ",
            _ => {
                assert_failure_shown(&printed, &run, end);
                " cause=driver-error "
            }
        };
        assert!(report.contains(cause), "{fault} at {boundary}: {report}");
        if fault == "stop" && boundary == "capacity-waiting" {
            assert!(record.contains("attempt=1 waited=0s\n"), "{record}");
        }
    }
}

/// The driver prints the failure of its runtime and keeps it beside the step.
fn assert_failure_shown(printed: &Path, run: &Path, failure: &str) {
    let failure = format!("codex-lane: runtime_failure: {failure}");
    for place in [printed, &run.join("stderr.txt")] {
        let shown = text(place);
        assert!(shown.contains(&failure), "{}: {shown}", place.display());
    }
}

/// A stop request after the fourth attempt finds no retry to stop, so the spent bound stays
/// the recorded end.
///
/// # Panics
/// Panics if the request changes the end or an attempt is lost or added.
/// ´test:integration:windows-codex-stop-after-the-last-capacity-attempt-keeps-the-bound´
#[test]
fn windows_codex_stop_after_the_last_capacity_attempt_keeps_the_bound() {
    let fixture = Fixture::new();
    let meeting = fixture.path("meeting");
    let ready = fixture.path("meeting.ready");
    let mut command = fixture.scripted_start("busy", &["-t600", "read back"]);
    command
        .env("CODEX_LANE_TEST_BOUNDARY", "capacity-before-retry")
        .env("CODEX_LANE_TEST_BOUNDARY_FILE", &meeting);
    let driver = start_unit(&command, Stream::Null);
    for attempt in 1..=4 {
        awaited("end of the attempt", || ready.exists().then_some(()));
        fs::remove_file(&ready).expect("met boundary");
        assert_eq!(fixture.calls().len(), attempt);
        if attempt == 4 {
            assert_eq!(
                driver.request_stop().expect("request"),
                StopRequest::EventSet
            );
        }
        fs::write(&meeting, if attempt == 4 { "s" } else { "r" }).expect("release");
    }
    let run = fixture.scripted_run();
    let report = settled(&driver, 1, &run);
    assert!(
        report.contains(" capacity_attempts=4 capacity_waits=60,120,240s "),
        "{report}"
    );
    assert_eq!(
        text(&run.join("capacity-attempts.txt")),
        "attempt=1 result=model-at-capacity retry_in=60s\nattempt=1 waited=60s\nattempt=2 result=model-at-capacity retry_in=120s\nattempt=2 waited=120s\nattempt=3 result=model-at-capacity retry_in=240s\nattempt=3 waited=240s\nattempt=4 result=model-at-capacity; bound-reached\ncapacity_attempts=4 capacity_waits=60,120,240s\n"
    );
    assert_eq!(fixture.calls().len(), 4);
}

/// A boxed retry starts the client once more, which hands the same prompt to the recorded
/// helper; the helper chooses the thread. An attempt that the helper ended at its wall is
/// not repeated.
///
/// # Panics
/// Panics if the retry misses the helper, changes the prompt or follows an ended wall.
/// ´test:integration:windows-codex-boxed-capacity-retry-asks-the-helper-again´
#[test]
fn windows_codex_boxed_capacity_retry_asks_the_helper_again() {
    let boxed = Boxed::new("retry");
    boxed.place_client();
    let profile = profile_name("alpha", Role::Run(&boxed.run)).expect("profile");
    let listener = listen(&format!("{profile}.helper"), &[]).expect("channel of the run");
    let busy = concat!(
        "{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n",
        "{\"type\":\"error\",\"message\":\"The selected model is at capacity\"}\n",
    );
    let done = concat!(
        "{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n",
        "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"done\"}}\n",
        "{\"type\":\"turn.completed\"}\n",
    );
    let end = "attempt-wall wall_seconds=61 bound_seconds=60\n";
    let (success, failure) = (0_i32.to_le_bytes(), 1_i32.to_le_bytes());
    let served = |step: &str, attempts: &[&[(u8, &[u8])]]| {
        let driver = boxed
            .driver_within(step, "-t600")
            .env("CODEX_LANE_TEST_CLOCK", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("driver");
        for frames in attempts {
            let client = listener.accept(PATIENCE).expect("client of the attempt");
            assert_eq!(answer(client, frames).trim_end(), boxed.prompt());
        }
        // Nobody serves a further client, and its attempt would change the record.
        driver.wait_with_output().expect("driver output")
    };

    let output = served(
        "first",
        &[
            &[(b'O', busy.as_bytes()), (b'X', &failure)],
            &[(b'O', done.as_bytes()), (b'X', &success)],
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = String::from_utf8(output.stdout).expect("report");
    assert!(report.contains(" verdict=ok "), "{report}");
    let step = boxed.run_dir.join("first");
    assert_eq!(
        text(&step.join("capacity-attempts.txt")),
        "attempt=1 result=model-at-capacity retry_in=60s\nattempt=1 waited=60s\nattempt=2 result=completed\ncapacity_attempts=2 capacity_waits=60s\n"
    );
    assert_eq!(text(&step.join("last-message.txt")), "done");

    let ended: &[(u8, &[u8])] = &[
        (b'O', busy.as_bytes()),
        (b'W', end.as_bytes()),
        (b'X', &failure),
    ];
    let output = served("later", &[ended]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = String::from_utf8(output.stdout).expect("report");
    assert!(report.contains(" cause=attempt-wall"), "{report}");
    assert!(!report.contains("capacity_attempts="), "{report}");
    let step = boxed.run_dir.join("later");
    assert!(!step.join("capacity-attempts.txt").exists());
}

/// The spent budget is a reading and no order: a silent step is reported as stalled, one
/// past four budgets as runaway, and both end by themselves. The first reading past the
/// budget stays. A finished turn may idle past the budget, and one that fails there stays a
/// failure although its Codex exits with zero.
///
/// # Panics
/// Panics if a reading is lost or changed, the driver ends the step or its verdict is wrong.
/// ´test:integration:windows-codex-budget-expiry-leaves-the-step-running´
#[test]
fn windows_codex_budget_expiry_leaves_the_step_running() {
    for (case, budget, readings) in [
        ("late", 10, &[(131, "stalled")][..]),
        ("late", 10, &[(11, "growing"), (131, "stalled")]),
        ("late", 1, &[(5, "runaway")]),
        ("finished-and-idle", 10, &[(131, "stalled")]),
        ("late-failure", 10, &[(131, "stalled")]),
    ] {
        let fixture = Fixture::new();
        let run = fixture.scripted_run();
        let budget_word = format!("-t{budget}");
        let mut command = fixture.scripted_start(case, &[&budget_word, "wait"]);
        let (driver, size) = fixture.waiting_step(&mut command);
        let (first, first_state) = readings[0];
        for (wall, state) in readings {
            fixture.set_clock(*wall);
            let line = await_monitor(&run, &format!(" wall={wall}s "));
            let accounting = format!(
                "quiet={wall}s wall={wall}s event_size={size} boot={wall}s awake={wall}s context_state=unknown "
            );
            assert!(line.starts_with(&accounting), "{line}");
            let suffix = format!(
                " budget={budget}s last_growth=0s state={state} expired_wall={first}s expired_event_size={size} expired_last_growth=0s expired_quiet={first}s expired_state={first_state}\n"
            );
            assert!(line.ends_with(&suffix), "{line}");
        }
        assert_eq!(
            driver.wait(Some(Duration::ZERO)).expect("driver"),
            Wait::DeadlineReached
        );
        assert!(!run.join("kill-evidence.txt").exists());
        fs::write(fixture.path("release"), b"").expect("release");
        let failed = case == "late-failure";
        let report = settled(&driver, u32::from(failed), &run);
        let verdict = if failed { "FAILED" } else { "OVER-BUDGET" };
        assert!(
            report.contains(&format!(" verdict={verdict} ")),
            "{case}: {report}"
        );
        assert!(!run.join("kill-evidence.txt").exists());
        if !failed {
            assert_eq!(text(&run.join("last-message.txt")), "final answer");
        }
    }
}

/// An approved gateway run without a result explains the silence of its step; an audited
/// one and an open proposal explain nothing.
///
/// # Panics
/// Panics if the step is credited with another run or loses the credit it has.
/// ´test:integration:windows-codex-silence-is-explained-by-an-approved-run-only´
#[test]
fn windows_codex_silence_is_explained_by_an_approved_run_only() {
    for (approved, audited, quiet, state) in [
        (true, false, 0, "runaway"),
        (true, true, 131, "stalled"),
        (false, false, 131, "stalled"),
    ] {
        let fixture = Fixture::new();
        let gateway = fixture.path("gateway");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis();
        let worktree = fixture.path("Arbeit für Codex");
        let mut files = vec![
            (
                "registrations/gw.toml",
                format!("worktree = '{}'\n", worktree.display()),
            ),
            (
                "execution-budgets/gw/7.json",
                format!(
                    r#"{{"schema":1,"lane":"gw","seq":7,"argv":["true"],"reason":"r","queued_unix_ms":{now},"timeout_seconds":3600}}"#
                ),
            ),
            (
                "audit/gw.jsonl",
                if audited {
                    format!(
                        "{{\"schema\":2,\"timestamp_unix_ms\":{now},\"event\":{{\"kind\":\"result\",\"result\":{{\"seq\":7,\"operation\":\"run\",\"exit_code\":0,\"verdict\":\"ok\"}}}}}}\n"
                    )
                } else {
                    String::new()
                },
            ),
        ];
        if approved {
            files.push((
                "proposal-verdicts/gw/7.json",
                format!(
                    r#"{{"schema":1,"actor":"orchestrator","verdict":{{"seq":7,"decision":"approved","wall_millis":1}},"resolved_unix_ms":{now}}}"#
                ),
            ));
        }
        for (name, content) in files {
            let path = gateway.join(name);
            fs::create_dir_all(path.parent().expect("folder")).expect("gateway folder");
            fs::write(path, content).expect("gateway file");
        }

        let run = fixture.scripted_run();
        let worktree = worktree.to_str().expect("worktree");
        let operands = ["-C", worktree, "--gateway-lane", "gw", "-t10", "wait"];
        let mut command = fixture.scripted_start("late", &operands);
        command.env("LANE_GATEWAY_STATE", &gateway);
        let (driver, size) = fixture.waiting_step(&mut command);
        fixture.set_clock(131);
        let line = await_monitor(&run, " wall=131s ");
        let awaiting = if quiet == 0 { " awaiting=gw:7" } else { "" };
        let accounting = format!(
            "quiet={quiet}s wall=131s event_size={size} boot=131s awake=131s{awaiting} context_state="
        );
        assert!(line.starts_with(&accounting), "{line}");
        assert!(line.contains(&format!(" state={state} ")), "{line}");
        fs::write(fixture.path("release"), b"").expect("release");
        let report = settled(&driver, 0, &run);
        assert!(report.contains(" verdict=OVER-BUDGET "), "{report}");
    }
}

/// A stop request past the budget ends the driver and its Codex. A turn that had finished
/// keeps its result and message.
///
/// # Panics
/// Panics if Codex outlives its driver, or the result or the cause is lost.
/// ´test:integration:windows-codex-stop-past-the-budget-keeps-a-finished-turn´
#[test]
fn windows_codex_stop_past_the_budget_keeps_a_finished_turn() {
    for (case, status, settlement) in [
        ("finished-and-idle", 0, " verdict=OVER-BUDGET "),
        ("late", 1, " cause=driver-signal-stop-request "),
    ] {
        let fixture = Fixture::new();
        let run = fixture.scripted_run();
        let mut command = fixture.scripted_start(case, &["-t10", "wait"]);
        let (driver, _) = fixture.waiting_step(&mut command);
        fixture.set_clock(131);
        await_monitor(&run, " expired_wall=131s ");
        let codex = fixture.calls()[0].process;
        let ProcessState::Live(stamp) = process_identity(codex) else {
            panic!("the stand-in ended before the request");
        };
        assert_eq!(
            driver.request_stop().expect("request"),
            StopRequest::EventSet
        );
        let report = settled(&driver, status, &run);
        assert!(report.contains(settlement), "{report}");
        assert!(
            !matches!(process_identity(codex), ProcessState::Live(later) if later.as_raw() == stamp.as_raw()),
            "Codex outlived its driver"
        );
        let message = fs::read_to_string(run.join("last-message.txt")).ok();
        let expected = (status == 0).then_some("final answer");
        assert_eq!(message.as_deref(), expected);
    }
}

/// A series is resolved from the catalogue of the Codex home before a run exists. The run
/// keeps the resolved model when the catalogue is newer, and the report of a refused start
/// names the missing choice.
///
/// # Panics
/// Panics if a start without a model passes, a series is passed on or a resume changes it.
/// ´test:integration:windows-codex-series-start-keeps-its-resolved-model´
#[test]
fn windows_codex_series_start_keeps_its_resolved_model() {
    let fixture = Fixture::new();
    let catalogue = |models: &[&str]| {
        let rows = models
            .iter()
            .map(|slug| serde_json::json!({"slug": slug, "visibility": "list"}))
            .collect::<Vec<_>>();
        let cache = serde_json::json!({
            "fetched_at": "2026-08-28T11:00:00Z", "client_version": "1.0.0", "models": rows,
        });
        let path = fixture.path("Profil für Codex").join("models_cache.json");
        fs::write(path, cache.to_string()).expect("catalogue");
    };
    let start = |model: &[&str]| {
        let operands = [model, &["-t600", "first"]].concat();
        let operands = operands.into_iter().map(OsStr::new).collect::<Vec<_>>();
        let mut command = fixture.scripted("answer", "start", &operands);
        command.output().expect("driver")
    };
    for (model, refusal) in [
        (&[][..], "model-required: "),
        (&["-mseries:sol"], "model-catalogue: "),
    ] {
        let output = start(model);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        // Another line names the registry that the fixture lacks.
        let error = standard_error(&output);
        let refusal = format!("codex-lane: {refusal}");
        assert!(
            error.lines().any(|line| line.starts_with(&refusal)),
            "{error}"
        );
        assert_eq!(fixture.run_count(), 0);
    }

    catalogue(&["gpt-5.1-sol", "gpt-5.2-sol", "gpt-5.3-terra"]);
    let output = start(&["-mseries:sol"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    catalogue(&["gpt-6-sol"]);
    let run = fixture.scripted_run();
    let output = fixture
        .scripted_resume("answer", &run, "session-1")
        .output()
        .expect("driver");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let calls = fixture.calls();
    assert_eq!(calls.len(), 2);
    for call in calls {
        let model = ["-m", "gpt-5.2-sol"];
        assert!(
            call.words.windows(2).any(|pair| pair == model),
            "{:?}",
            call.words
        );
    }
}

/// A resume keeps the recorded model whether or not it names it. Another model needs
/// `change:`, and only the step that changes it reports the earlier one.
///
/// # Panics
/// Panics if another model passes unasked, a refusal changes the run or starts Codex, or a
/// report does not end with its model words after the run directory.
/// ´test:integration:windows-codex-resume-changes-its-model-only-on-request´
#[test]
fn windows_codex_resume_changes_its_model_only_on_request() {
    let fixture = Fixture::new();
    let run = fixture.settled_run();
    let resume = |step: &str, model: Option<&str>| {
        let step = format!("-n{step}");
        let mut operands = ["-t600", &step, "-rsession-1", "-d"]
            .map(OsStr::new)
            .to_vec();
        operands.push(run.as_os_str());
        operands.extend(
            model
                .into_iter()
                .flat_map(|model| ["-m", model])
                .map(OsStr::new),
        );
        operands.push(OsStr::new("go on"));
        let output = fixture
            .scripted("answer", "resume", &operands)
            .output()
            .expect("driver");
        let report = String::from_utf8(output.stdout.clone()).expect("UTF-8 report");
        let (_, end) = report.split_once(" dir=").expect("run directory");
        (output, end.to_owned())
    };
    let record = || {
        serde_json::from_str::<serde_json::Value>(&text(&run.join("model-selection.json")))
            .expect("model record")
    };

    // Every resume fills a missing thread record before its model is compared.
    fs::write(run.join("thread-id.txt"), "session-1\n").expect("thread record");
    let before = contents(&run);
    let (output, end) = resume("changed", Some("model-v2"));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        standard_error(&output)
            .lines()
            .any(|line| line.starts_with("codex-lane: model-resume-mismatch: ")),
        "{output:?}"
    );
    assert!(
        end.ends_with(" refusal=model-resume-mismatch model=model-v1\n"),
        "{end}"
    );
    assert_eq!(contents(&run), before);
    assert!(fixture.calls().is_empty());

    for (step, model, used, words) in [
        ("omitted", None, MODEL, " model=model-v1\n"),
        ("equal", Some(MODEL), MODEL, " model=model-v1\n"),
        // The refused step has not used up its name.
        (
            "changed",
            Some("change:model-v2"),
            "model-v2",
            " model=model-v2 model_changed_from=model-v1\n",
        ),
        (
            "repeated",
            Some("change:model-v2"),
            "model-v2",
            " model=model-v2\n",
        ),
    ] {
        let (output, end) = resume(step, model);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(end.ends_with(words), "{step}: {end}");
        assert_eq!(
            end.matches(" model").count(),
            words.matches(" model").count()
        );
        let call = fixture.calls().pop().expect("call");
        assert!(
            call.words.windows(2).any(|pair| pair == ["-m", used]),
            "{:?}",
            call.words
        );
    }
    assert_eq!(fixture.calls().len(), 4);
    let record = record();
    assert_eq!(record["model"], "model-v2");
    assert_eq!(record["changed_from"], MODEL);
    assert_eq!(record["changed_step"], "changed");
}

/// A step that ends at the usage limit reports it with the reset that the session file of
/// its own turn measured, and keeps that reading in the run and in the Codex home of the
/// loop, where the account state is read from.
///
/// # Panics
/// Panics if the verdict, the measured window, a reading or its display is lost.
/// ´test:integration:windows-codex-usage-stop-publishes-its-reading´
#[test]
fn windows_codex_usage_stop_publishes_its_reading() {
    let fixture = Fixture::new();
    let loops = fixture.path(".config").join("loops");
    let home = loops.join("alpha").join("codex");
    fs::create_dir_all(&home).expect("Codex home of the loop");
    fs::write(
        loops.join("registry.toml"),
        "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{ name = 'alpha', launch = 'work', boundary = 'owner' }]\n",
    )
    .expect("registry");
    let state = || {
        let output = Command::new(LANE)
            .args(["pool-state", "--backend", "codex", "alpha"])
            .env("USERPROFILE", fixture.root.path())
            .env_remove("ENTER_LOOP_REGISTRY")
            .output()
            .expect("account state");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        String::from_utf8(output.stdout).expect("UTF-8 account state")
    };
    assert!(!state().contains('%'), "{}", state());

    let output = fixture
        .scripted_start("usage-limit", &["-t600", "work"])
        .env("CODEX_HOME", &home)
        .output()
        .expect("driver");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = std::str::from_utf8(&output.stdout).expect("UTF-8 report");
    assert_eq!(report.lines().count(), 1, "{report}");
    let (verdict, end) = report.split_once(" dir=").expect("run directory");
    assert!(verdict.ends_with(" verdict=RATE-LIMITED"), "{report}");
    assert!(end.contains(" cause=rate-limit "), "{report}");
    assert!(end.ends_with(" model=model-v1\n"), "{report}");
    let reset = format!("seven_day resets at 2100-01-01T00:00:00Z ({RESET})");
    assert!(standard_error(&output).contains(&reset), "{output:?}");

    let run = fixture.scripted_run();
    let limit = text(&run.join("rate-limit.txt"));
    assert!(
        limit.starts_with(&format!(
            "status=rejected type=seven_day resets_at={RESET} "
        )),
        "{limit}"
    );
    assert!(limit.ends_with(" reset_hint=\"9:58 PM\"\n"), "{limit}");
    let reading = text(&run.join("codex-reading.json"));
    assert_eq!(text(&home.join("codex-reading.json")), reading);
    let reading = serde_json::from_str::<serde_json::Value>(&reading).expect("reading");
    let windows = reading["windows"].as_array().expect("windows");
    let used = windows
        .iter()
        .map(|row| (row["window_minutes"].as_u64(), row["used_percent"].as_f64()))
        .collect::<Vec<_>>();
    assert_eq!(used, [(Some(300), Some(40.0)), (Some(10080), Some(100.0))]);
    assert!(!home.join("lane-pool.json").exists());

    let state = state();
    for (window, used) in [("seven_day", "100%"), ("five_hour", "40%")] {
        assert!(
            state.lines().any(|line| {
                let words = line.split_whitespace().collect::<Vec<_>>();
                words.starts_with(&["alpha", "active", window, used])
                    && words.ends_with(&["2100-01-01T00:00:00Z"])
            }),
            "{state}"
        );
    }
}

/// The driver of a running step is ended without a chance to settle it. The next resume
/// settles that step from its events and then carries out its own.
///
/// # Panics
/// Panics if a live Codex is overtaken, an unfinished step gets a result, or a finished one
/// loses it.
/// ´test:integration:windows-codex-resume-settles-the-step-of-a-killed-driver´
#[test]
fn windows_codex_resume_settles_the_step_of_a_killed_driver() {
    for (case, recovery, settlement, message) in [
        (
            "late",
            "resume_crash_recovered: wrote a CRASHED report",
            "exit=1 wall=0s budget=0s verdict=CRASHED-HOST-EXIT ",
            None,
        ),
        (
            "finished-and-idle",
            "resume_finish_reconstructed: rebuilt the finished step report from the terminal result event",
            "exit=0 wall=0s budget=0s verdict=ok ",
            Some("final answer"),
        ),
    ] {
        let fixture = Fixture::new();
        let run = fixture.scripted_run();
        let mut driver = fixture
            .scripted_start(case, &["-t600", "first"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("driver");
        awaited("wait of the stand-in", || {
            fixture.path("waiting").exists().then_some(())
        });
        let lock = run.join(".codex-lane.lock");
        // Both processes are recorded with their creation times.
        let holders = [driver.id(), fixture.calls()[0].process].map(|process| {
            let ProcessState::Live(stamp) = process_identity(process) else {
                panic!("a process of the step ended early");
            };
            format!("{process}:{}\n", stamp.as_raw())
        });
        let holders = holders.concat();
        // The driver names its child shortly after the start.
        awaited("child in the lock", || {
            (fs::read_to_string(&lock).ok()? == holders).then_some(())
        });
        driver.kill().expect("hard end");
        driver.wait().expect("ended driver");
        assert!(!run.join("run-report.txt").exists());

        // The unit ends Codex with its driver, but nobody confirms when.
        let output = awaited("end of the child", || {
            let output = fixture
                .scripted_resume("answer", &run, "session-1")
                .output()
                .expect("driver");
            (!standard_error(&output).contains("resume_live_lock")).then_some(output)
        });
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        // A second line names the registry that the fixture lacks.
        assert_eq!(
            standard_error(&output).lines().next(),
            Some(
                format!(
                    "codex-lane: {recovery} for dead holder pid {} and cleared lock: {}",
                    driver.id(),
                    lock.display()
                )
                .as_str()
            )
        );
        assert!(!lock.exists());
        let archive = run.join("steps").join("lane");
        let report = text(&archive.join("run-report.txt"));
        assert!(
            report.starts_with(&format!("RUN-REPORT lane=lane {settlement}")),
            "{report}"
        );
        let archived = fs::read_to_string(archive.join("last-message.txt")).ok();
        assert_eq!(archived.as_deref(), message);
        let calls = fixture.calls();
        assert_eq!(calls.len(), 2);
        assert!(
            calls[1]
                .words
                .ends_with(&["resume", "session-1", "-"].map(str::to_owned))
        );
        assert_eq!(calls[1].prompt, "go on\n");
        assert_eq!(text(&run.join("last-message.txt")), "final answer");
    }
}

/// Each case makes one part of a settled run contradict the resume. The refusal names that
/// part, leaves the run as it is and starts no Codex; a live process counts, whether it is
/// the driver or its child.
///
/// # Panics
/// Panics if a contradiction passes, is named otherwise or changes the run.
/// ´test:integration:windows-codex-resume-refuses-a-contradicting-run´
#[test]
fn windows_codex_resume_refuses_a_contradicting_run() {
    const DEAD: u32 = 2_147_483_640;
    let live = std::process::id();
    let held = format!("resume_live_lock: holder pid {live} is still live");
    let thread = "resume_thread_mismatch: first thread id does not match resume session";
    for (session, name, change, refusal) in [
        ("session-2", "events.jsonl", None, thread),
        (
            "session-1",
            "thread-id.txt",
            Some("session-2\n".to_owned()),
            thread,
        ),
        (
            "session-1",
            ".codex-lane.lock",
            Some(format!("{live}\n")),
            held.as_str(),
        ),
        (
            "session-1",
            ".codex-lane.lock",
            Some(format!("{DEAD}\n{live}\n")),
            &held,
        ),
        (
            "session-1",
            "step-work.txt",
            Some("earlier\n".to_owned()),
            "resume_step_collision: step name is already used",
        ),
    ] {
        let fixture = Fixture::new();
        let run = fixture.settled_run();
        let part = run.join(name);
        if let Some(content) = change {
            fs::write(&part, content).expect("contradiction");
        }
        assert_resume_refused(&fixture, &run, session, &part, refusal);
    }
    for (name, directory, refusal) in [
        (
            "run-report.txt",
            false,
            "resume_missing_report: prior step report is missing",
        ),
        (
            "events.jsonl",
            false,
            "resume_thread_mismatch: event stream is missing",
        ),
        (
            "events.jsonl",
            true,
            "resume_thread_mismatch: event stream is unreadable",
        ),
    ] {
        let fixture = Fixture::new();
        let run = fixture.settled_run();
        let part = run.join(name);
        fs::remove_file(&part).expect("missing part");
        if directory {
            fs::create_dir(&part).expect("directory in its place");
        }
        assert_resume_refused(&fixture, &run, "session-1", &part, refusal);
    }
    let fixture = Fixture::new();
    let run = fixture.settled_run();
    let history = run.join("steps").join("work");
    fs::create_dir_all(&history).expect("earlier step");
    let refusal = "resume_step_collision: step name is already used";
    assert_resume_refused(&fixture, &run, "session-1", &history, refusal);
}

fn assert_resume_refused(fixture: &Fixture, run: &Path, session: &str, part: &Path, refusal: &str) {
    let before = contents(run);
    let output = fixture
        .scripted_resume("answer", run, session)
        .output()
        .expect("driver");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        standard_error(&output),
        format!("codex-lane: {refusal}: {}\n", part.display())
    );
    let report = std::str::from_utf8(&output.stdout).expect("report");
    assert!(
        report.starts_with("RUN-REPORT lane=unknown exit=2 "),
        "{report}"
    );
    assert!(
        report.ends_with(" verdict=FAILED dir=unknown\n"),
        "{report}"
    );
    assert_eq!(contents(run), before, "{refusal}");
    assert!(fixture.calls().is_empty(), "{refusal}");
}

/// A run without a recorded thread takes the one that its events and the resume agree on.
/// A record that cannot be written contradicts nothing.
///
/// # Panics
/// Panics if the thread is not recorded or a missing record stops the resume.
/// ´test:integration:windows-codex-resume-fills-a-missing-thread-record´
#[test]
fn windows_codex_resume_fills_a_missing_thread_record() {
    for occupied in [false, true] {
        let fixture = Fixture::new();
        let run = fixture.settled_run();
        let record = run.join("thread-id.txt");
        if occupied {
            fs::create_dir(&record).expect("directory in its place");
        }
        let output = fixture
            .scripted_resume("answer", &run, "session-1")
            .output()
            .expect("driver");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        if occupied {
            assert!(record.is_dir());
        } else {
            assert_eq!(text(&record), "session-1\n");
        }
        assert_eq!(fixture.calls().len(), 1);
    }
}
