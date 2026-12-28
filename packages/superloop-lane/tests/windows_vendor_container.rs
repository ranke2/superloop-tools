//! Whether a native vendor program and the host's tools start in a worker's container.
//!
//! The container has no network capability, and its environment and home hold no sign-in.
//! The test asks each program for its version or help only. The vendor program runs as a
//! copy, as the tool folder holds one, so that no entry reaches the installed file. The
//! tools run where the host has them, as a worker finds them, without an entry of their own.
//!
//! The caller names the programs by absolute paths in the variables below. A program that is
//! not named, or that did not run, is a failure of the measurement and never a pass.
#![cfg(windows)]

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::access::{Reach, Rights};
use superloop_cli_common::platform::confine::{
    Confinement, Network, PathGrant, ensure_profile, remove_profile, start_confined,
};
use superloop_cli_common::platform::identity::{Role, profile_name};
use superloop_cli_common::platform::process::windows_directory;
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, Wait};

const VENDOR: &str = "SUPERLOOP_TEST_CONTAINER_VENDOR";
const GIT: &str = "SUPERLOOP_TEST_CONTAINER_GIT";
const NODE: &str = "SUPERLOOP_TEST_CONTAINER_NODE";
const RG: &str = "SUPERLOOP_TEST_CONTAINER_RG";

const PATIENCE: Duration = Duration::from_secs(120);
/// Folders of the fixture that the worker writes.
const HOME: &str = "home";
const STATE: &str = "state";
const TEMPORARY: &str = "temporary";

/// Starts a program as a vendor program starts its tools: from inside the container and with
/// pipes for its output. The two streams stay apart, because only the first one is an answer.
const START_BY_NODE: &str = "const {spawnSync} = require('node:child_process'); \
const run = spawnSync(process.argv[1], ['--version'], {encoding: 'utf8'}); \
if (run.error) throw run.error; \
process.stdout.write(run.stdout); \
process.stderr.write(run.stderr); \
process.exitCode = run.status ?? 1;";

/// First line of a program's standard output, or why it is no answer.
type Outcome = Result<String, String>;

/// What the first line of the standard output has to say.
#[derive(Clone, Copy)]
enum Answer {
    /// Any text, for a help page.
    Text,
    /// A line with a number, for a vendor program of any name.
    Number,
    /// This beginning and then a number, for a tool whose version line is known.
    Version(&'static str),
}

impl Answer {
    fn accepts(self, line: &str) -> bool {
        let digit = |letter: char| letter.is_ascii_digit();
        match self {
            Self::Text => true,
            Self::Number => line.contains(digit),
            Self::Version(start) => line
                .strip_prefix(start)
                .is_some_and(|rest| rest.starts_with(digit)),
        }
    }
}

const GIT_ANSWER: Answer = Answer::Version("git version ");
const NODE_ANSWER: Answer = Answer::Version("v");
const RG_ANSWER: Answer = Answer::Version("ripgrep ");

/// A container profile that is gone again after a failure too.
struct Profile(String);

impl Profile {
    fn create(name: &str) -> Self {
        let profile = Self(name.to_owned());
        ensure_profile(name).expect("profile");
        profile
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // An absent profile is no error. The measurement checks the removal itself.
        let _removed = remove_profile(&self.0);
    }
}

/// The folder that holds everything of one measurement, and the copies made in it.
struct Fixture {
    root: tempfile::TempDir,
    profile: String,
    copies: Vec<PathBuf>,
}

impl Fixture {
    fn new(run: &str) -> Self {
        let root = tempfile::tempdir().expect("fixture");
        for name in [HOME, STATE, TEMPORARY] {
            fs::create_dir(root.path().join(name)).expect("folder");
        }
        let run = format!("{run}-{}", std::process::id());
        Self {
            root,
            profile: profile_name("fixture", Role::Run(&run)).expect("profile name"),
            copies: Vec::new(),
        }
    }

    /// Copy one program file into the fixture. Each later start grants it.
    fn copy(&mut self, program: &Path) -> Result<PathBuf, String> {
        let name = program
            .file_name()
            .ok_or_else(|| format!("{} names no file", program.display()))?;
        let copy = self.root.path().join(name);
        fs::copy(program, &copy).map_err(|error| format!("{}: {error}", program.display()))?;
        self.copies.push(copy.clone());
        Ok(copy)
    }

    /// Run one program to its end in the container.
    fn start(&self, program: &Path, arguments: &[&str], answer: Answer) -> Outcome {
        let below = |name| self.root.path().join(name);
        // A pipe would stay open in a descendant.
        let logs = [below("output"), below("errors")];
        let [output, errors] = logs.each_ref().map(|log| File::create(log).expect("log"));
        let system_root = windows_directory().expect("system folder");
        let environment = [
            ("HOME", below(HOME)),
            ("USERPROFILE", below(HOME)),
            ("CLAUDE_CONFIG_DIR", below(STATE)),
            ("CODEX_HOME", below(STATE)),
            ("TEMP", below(TEMPORARY)),
            ("TMP", below(TEMPORARY)),
            ("SystemRoot", system_root),
        ];
        let read = |path: &Path| PathGrant {
            path: path.to_owned(),
            rights: Rights::Read,
            reach: Reach::Object,
        };
        let write = |name| PathGrant {
            path: below(name),
            rights: Rights::Modify,
            reach: Reach::Subtree,
        };
        let worker = start_confined(
            StartRecord {
                program: program.to_owned(),
                arguments: arguments.iter().map(Into::into).collect(),
                environment: environment
                    .map(|(name, path)| (name.into(), path.into()))
                    .into(),
                directory: below(HOME),
                inherited: Vec::new(),
                stdin: Stream::Null,
                stdout: Stream::Handle(OwnedHandle::from(output)),
                stderr: Stream::Handle(OwnedHandle::from(errors)),
                priority: Priority::Normal,
                limits: Limits::default(),
                stop_event: false,
                name: None,
            },
            &Confinement {
                profile: self.profile.clone(),
                network: Network::None,
                grants: [HOME, STATE, TEMPORARY]
                    .map(write)
                    .into_iter()
                    .chain([read(self.root.path())])
                    .chain(self.copies.iter().map(|copy| read(copy)))
                    .collect(),
            },
        )
        .map_err(|error| format!("no start: {error:?}"))?;
        let waited = worker.unit.wait(Some(PATIENCE));
        worker.end().map_err(|error| format!("no end: {error}"))?;
        let waited = waited.map_err(|error| error.to_string())?;
        let [output, errors] = logs.map(|log| fs::read(log).expect("log"));
        judge(waited, answer, &output, &errors)
    }

    /// Start a tool where the host has it. If that fails, the answer also says whether a
    /// granted copy of the file alone starts, and it stays a failure.
    fn start_tool(&mut self, program: &Path, answer: Answer) -> Outcome {
        self.start(program, &["--version"], answer)
            .map_err(|in_place| {
                let copied = self
                    .copy(program)
                    .and_then(|copy| self.start(&copy, &["--version"], answer));
                format!("{in_place}; as a granted copy: {copied:?}")
            })
    }
}

/// A program counts as started only if it ended well and gave the expected answer on its
/// standard output. Its error output only explains a failure.
fn judge(waited: Wait, answer: Answer, output: &[u8], errors: &[u8]) -> Outcome {
    let output = String::from_utf8_lossy(output);
    let streams = format!(
        "output {output:?}, errors {:?}",
        String::from_utf8_lossy(errors)
    );
    match (waited, output.lines().find(|line| !line.trim().is_empty())) {
        (Wait::Exited(0), Some(line)) if answer.accepts(line) => Ok(line.to_owned()),
        (Wait::Exited(0), _) => Err(format!("ended without the expected answer: {streams}")),
        // The codes of a failed load are known in this form.
        (Wait::Exited(code), _) => Err(format!("exit code {code:#x}: {streams}")),
        (Wait::DeadlineReached, _) => Err(format!("still ran after {PATIENCE:?}: {streams}")),
    }
}

/// The program that a variable names.
fn named(variable: &str) -> Result<PathBuf, String> {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .ok_or_else(|| format!("not measured: {variable} names no program"))
}

/// Start every program and name each outcome.
fn measure(
    fixture: &mut Fixture,
    program: impl Fn(&str) -> Result<PathBuf, String>,
) -> Vec<(&'static str, Outcome)> {
    let vendor = program(VENDOR).and_then(|vendor| fixture.copy(&vendor));
    let mut outcomes = [
        ("vendor version", "--version", Answer::Number),
        ("vendor help", "--help", Answer::Text),
    ]
    .map(|(name, word, answer)| {
        let started = vendor
            .clone()
            .and_then(|copy| fixture.start(&copy, &[word], answer));
        (name, started)
    })
    .to_vec();
    for (name, variable, answer) in [
        ("git", GIT, GIT_ANSWER),
        ("node", NODE, NODE_ANSWER),
        ("rg", RG, RG_ANSWER),
    ] {
        let started = program(variable).and_then(|tool| fixture.start_tool(&tool, answer));
        outcomes.push((name, started));
    }
    for (name, variable, answer) in [
        ("git below node", GIT, GIT_ANSWER),
        ("rg below node", RG, RG_ANSWER),
    ] {
        let started = program(NODE).and_then(|node| {
            let tool = program(variable)?;
            let tool = tool.to_str().ok_or("a tool path is no text")?;
            fixture.start(&node, &["-e", START_BY_NODE, tool], answer)
        });
        outcomes.push((name, started));
    }
    outcomes
}

/// A missing program, a missing profile, an output of nothing, a mere error output, the
/// answer of another program and an unfinished run are each reported as a failure. The test
/// creates no profile, so the layer refuses every start.
///
/// ´test:integration:windows-vendor-container-measurement-never-passes-unmeasured-programs´
#[test]
fn windows_vendor_container_measurement_never_passes_unmeasured_programs() {
    let mut fixture = Fixture::new("absent");
    let unnamed = measure(&mut fixture, |variable| Err(format!("absent {variable}")));
    assert_eq!(unnamed.len(), 7);
    for (name, outcome) in unnamed {
        let reason = outcome.expect_err(name);
        assert!(reason.starts_with("absent SUPERLOOP_TEST_"), "{reason}");
    }

    let program = std::env::current_exe().expect("test program");
    for (name, outcome) in measure(&mut fixture, |_| Ok(program.clone())) {
        let reason = outcome.expect_err(name);
        assert!(reason.contains("ProfileUnavailable"), "{name}: {reason}");
        let tool = ["git", "node", "rg"].contains(&name);
        assert_eq!(reason.contains("as a granted copy: Err"), tool, "{reason}");
    }

    for (answer, line) in [
        (Answer::Text, "Usage: vendor"),
        (Answer::Number, "vendor-cli 1.2"),
        (GIT_ANSWER, "git version 1.2.windows.1"),
        (NODE_ANSWER, "v1.2"),
        (RG_ANSWER, "ripgrep 1.2"),
    ] {
        let output = format!("\r\n{line}\r\n");
        let judged = judge(Wait::Exited(0), answer, output.as_bytes(), b"warning 1");
        assert_eq!(judged, Ok(line.to_owned()));
        for (waited, output) in [
            (Wait::Exited(0), "\r\n"),
            (Wait::Exited(1), line),
            (Wait::DeadlineReached, line),
        ] {
            // The error output holds the very answer and still counts for nothing.
            judge(waited, answer, output.as_bytes(), line.as_bytes()).expect_err(line);
        }
    }
    for (answer, output) in [
        (Answer::Number, "warning"),
        (GIT_ANSWER, "v1.2"),
        (NODE_ANSWER, "vendor-cli 1.2"),
        (RG_ANSWER, "v1.2"),
        (RG_ANSWER, "ripgrep "),
    ] {
        judge(Wait::Exited(0), answer, output.as_bytes(), b"").expect_err(output);
    }
}

/// The vendor program, git, node and rg start in a container without network and sign-in, and
/// node starts git and rg from inside it. The output lists every outcome.
///
/// ´test:integration:windows-vendor-program-and-tools-start-in-a-container´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_vendor_program_and_tools_start_in_a_container() {
    let mut fixture = Fixture::new("vendor");
    let profile = Profile::create(&fixture.profile);
    let outcomes = measure(&mut fixture, named);
    remove_profile(&profile.0).expect("removed profile");
    let mut failed = 0;
    for (name, outcome) in &outcomes {
        failed += usize::from(outcome.is_err());
        writeln!(io::stdout(), "{name}: {outcome:?}").expect("report");
    }
    assert_eq!(failed, 0, "{outcomes:#?}");
}
