//! The classifier as one unit of processes in place of a Unix process group.
//!
//! Every descendant of the classifier belongs to the unit, also one that detaches itself, and the
//! unit ends as a whole. Held directories replace the paths beneath `/proc/self/fd`, and the unit's
//! name, which follows from the nesting proof, replaces the chain of parents.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::io::AsHandle as _;
use std::os::windows::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{self, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, verify_exact,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::process::{ProcessState, process_identity};
use superloop_cli_common::platform::unit::{
    Limits, Priority, STOP_EVENT_ENV, StartRecord, Stream, Unit, UnitError, Wait, spawn,
};

use super::{
    CLASSIFIER_CWD_NAME, CLEANUP_GRACE, CapturedStdout, Completion, ModelError, ModelResult,
    ModelRunner, NESTING_GUARD, finish_model_result, framed_prompt_bytes, join_stdin, join_stdout,
    spawn_stdin_writer, spawn_stdout_reader,
};
use crate::journal::establish_root;
use crate::role::{io_error, local_path, open_state_root};
use crate::rubric::Prompt;

/// Exit code that a forced end gives the classifier's processes.
const KILLED: u32 = 1;

/// What one classifier unit left behind.
struct Ended {
    completion: Completion,
    termination: Result<(), ModelError>,
    writer: Result<(), ModelError>,
    captured: Result<CapturedStdout, ModelError>,
}

impl ModelRunner {
    pub(super) fn run(&self, prompt: &Prompt) -> Result<ModelResult, ModelError> {
        let framed_prompt = framed_prompt_bytes(prompt).map_err(ModelError::PromptWrite)?;
        let ended = self.run_unit(self.arguments(), framed_prompt)?;
        finish_model_result(
            ended.completion,
            ended.termination,
            ended.writer,
            ended.captured,
        )
    }

    fn run_unit(&self, arguments: Vec<OsString>, input: Vec<u8>) -> Result<Ended, ModelError> {
        let total = self.deadline.saturating_add(CLEANUP_GRACE);
        let cleanup_limit = execute_command::triage::budget(total, total, CLEANUP_GRACE)
            .ok_or_else(|| ModelError::InvalidDeadline("0".to_owned()))?;
        let program = self.program()?;
        // The held directory keeps its name in place while the classifier works in it.
        let (_held_cwd, directory) = self.classifier_cwd()?;
        let token = nesting_guard_token()?;
        let name = unit_name(&token);
        let environment = child_environment(env::vars_os(), token);
        #[cfg(test)]
        let environment = [environment, self.fixture_environment.clone()].concat();
        let started = Instant::now();
        let mut unit = spawn(StartRecord {
            program,
            arguments,
            name: Some(name),
            environment,
            directory,
            inherited: Vec::new(),
            stdin: Stream::Pipe,
            stdout: Stream::Pipe,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
        })
        .map_err(launch_error)?;
        // An early return drops the unit, which ends every process in it and waits for that end.
        let stdin = unit.stdin.take().ok_or_else(|| {
            ModelError::PromptWrite(io::Error::other("model stdin pipe is unavailable"))
        })?;
        let stdout = unit.stdout.take().ok_or_else(|| {
            ModelError::StdoutRead(io::Error::other("model stdout pipe is unavailable"))
        })?;
        let exceeded = Arc::new(AtomicBool::new(false));
        let reader = spawn_stdout_reader(stdout, Arc::clone(&exceeded));
        let writer = spawn_stdin_writer(stdin, input);

        let mut exit_status = None;
        let completion = loop {
            if exit_status.is_none() {
                match unit.wait(Some(Duration::ZERO)) {
                    Ok(Wait::Exited(code)) => exit_status = Some(ExitStatus::from_raw(code)),
                    Ok(Wait::DeadlineReached) => {}
                    Err(error) => break Completion::WaitFailure(io::Error::other(error)),
                }
            }
            if writer.is_finished()
                && reader.is_finished()
                && let Some(status) = exit_status
            {
                break Completion::Natural(status);
            }
            if exceeded.load(Ordering::Acquire) {
                break Completion::StdoutTooLarge;
            }
            if let Some(deadline) = self.elapsed_deadline(started) {
                break Completion::Timeout(deadline);
            }
            thread::sleep(self.poll_pause(started));
        };
        let termination = if matches!(&completion, Completion::Natural(_)) {
            Ok(())
        } else {
            end_unit(&unit, started, cleanup_limit)
        };
        Ok(Ended {
            completion,
            termination,
            writer: join_stdin(writer, started, cleanup_limit),
            captured: join_stdout(reader, started, cleanup_limit),
        })
    }

    /// The configured program. The default name would need a search of `PATH`, which can find a
    /// script that a command interpreter reads, so only a complete local path is taken.
    ///
    /// A script and an absent file are refused here, before the working directory is made; the
    /// start checks both again on the file that it holds.
    fn program(&self) -> Result<PathBuf, ModelError> {
        let program = local_path(Path::new(&self.cli)).ok_or_else(|| {
            ModelError::Launch(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host-unsupported: permission-triage-hook requires an absolute local program path in PERMISSION_TRIAGE_CLI",
            ))
        })?;
        let reason = if program.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
        }) {
            "needs a command interpreter"
        } else if !program.is_file() {
            "is no existing file"
        } else {
            return Ok(program);
        };
        Err(launch_error(UnitError::ProgramRejected(format!(
            "{} {reason}",
            program.display()
        ))))
    }

    /// Hold the private, empty working directory beneath the caller's state root.
    fn classifier_cwd(&self) -> Result<(Dir, PathBuf), ModelError> {
        let opened;
        let state_root = if let Some(directory) = &self.state_root_handle {
            directory
        } else {
            let path = self.state_root.as_deref().ok_or_else(|| {
                ModelError::StateRoot(io::Error::new(
                    io::ErrorKind::NotFound,
                    "permission triage state root is unset",
                ))
            })?;
            establish_root(path, None)
                .map_err(|error| ModelError::StateRoot(io::Error::other(error)))?;
            opened = open_state_root(path)
                .map_err(|error| ModelError::StateRoot(io::Error::other(error)))?;
            &opened
        };
        establish_classifier_cwd(state_root).map_err(ModelError::StateRoot)
    }
}

/// Create the working directory with the owner's rule, or require that rule of an existing one.
fn establish_classifier_cwd(state_root: &Dir) -> io::Result<(Dir, PathBuf)> {
    let owner = Principal::current().map_err(io::Error::other)?;
    let policy = AccessPolicy::owner_only(owner);
    let name = OsStr::new(CLASSIFIER_CWD_NAME);
    let directory = match create_dir_with(state_root, name, &policy) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            let directory = state_root
                .open_dir(Path::new(name), Access::Read)
                .map_err(|error| io_error(&error))?;
            verify_exact(directory.as_handle(), &policy).map_err(io::Error::other)?;
            directory
        }
        created => created.map_err(io::Error::other)?,
    };
    if !directory
        .read_dir()
        .map_err(|error| io_error(&error))?
        .is_empty()
    {
        return Err(io::Error::other(
            "classifier working directory is not empty",
        ));
    }
    let path = directory.current_path().map_err(|error| io_error(&error))?;
    Ok((directory, path))
}

/// Mint `PID:STARTTIME` from this process; the start time is the host's creation time.
fn nesting_guard_token() -> Result<String, ModelError> {
    let pid = process::id();
    match process_identity(pid) {
        ProcessState::Live(stamp) => Ok(format!("{pid}:{}", stamp.as_raw())),
        ProcessState::Dead | ProcessState::Unknown(_) => Err(ModelError::NestingTokenMint),
    }
}

/// Name of the unit that a process with this nesting proof starts.
///
/// The name is created exclusively, so a unit of that name cannot take in the classifier. The name
/// is no secret and does not show who created the unit.
pub fn unit_name(token: &str) -> String {
    format!("superloop-permission-triage-{}", token.replace(':', "-"))
}

/// The complete environment with this process's own proof. An inherited proof and a stop event
/// belong to other processes.
fn child_environment(
    inherited: impl Iterator<Item = (OsString, OsString)>,
    token: String,
) -> Vec<(OsString, OsString)> {
    inherited
        .filter(|(name, _)| {
            !name.eq_ignore_ascii_case(NESTING_GUARD) && !name.eq_ignore_ascii_case(STOP_EVENT_ENV)
        })
        .chain([(NESTING_GUARD.into(), token.into())])
        .collect()
}

fn launch_error(error: UnitError) -> ModelError {
    ModelError::Launch(match error {
        UnitError::ProgramRejected(_) => io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "host-unsupported: permission-triage-hook requires a native program in PERMISSION_TRIAGE_CLI: {error}"
            ),
        ),
        error => io::Error::other(error),
    })
}

/// End every process of the unit and wait until each of them has ended, within what the cleanup
/// limit leaves.
fn end_unit(unit: &Unit, started: Instant, cleanup_limit: Duration) -> Result<(), ModelError> {
    match unit.end(KILLED, cleanup_limit.saturating_sub(started.elapsed())) {
        Ok(true) => Ok(()),
        Ok(false) => Err(ModelError::CleanupTimeout),
        Err(error) => Err(ModelError::Kill(io::Error::other(error))),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // Fixture JSON has fixed fields and an absent one must fail visibly.
mod tests {
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::process::Command;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use serde_json::{Value, json};
    use superloop_cli_common::platform::process::ProcessStamp;

    use super::*;
    use crate::hook::HOOK_CEILING_MS;
    use crate::model::{
        CLASSIFICATION_SCHEMA, MAX_STDOUT_BYTES, SETTINGS_OVERRIDE, configured_deadline,
    };
    use crate::role::{Fixture, junction};

    const CHILD: &str = "model::windows::tests::model_unit_child";
    const PART: &str = "PERMISSION_TRIAGE_UNIT_CHILD_PART";
    const RECORD: &str = "PERMISSION_TRIAGE_UNIT_CHILD_RECORD";
    const LONG: Duration = Duration::from_secs(120);

    /// The unit's name follows from this process, so its tests run one after the other.
    static UNIT: Mutex<()> = Mutex::new(());

    fn exclusive() -> MutexGuard<'static, ()> {
        UNIT.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A runner whose classifier is this test program, restricted to [`CHILD`].
    fn runner(fixture: &Fixture, part: &str, deadline: Duration) -> ModelRunner {
        let program = env::current_exe().expect("test program");
        let mut runner = ModelRunner::from_environment_source(|name| {
            (name == "PERMISSION_TRIAGE_CLI").then(|| program.clone().into_os_string())
        })
        .expect("configuration");
        runner.deadline = deadline;
        runner.state_root_handle = Some(Dir::open_root(fixture.path()).expect("held root"));
        runner.fixture_environment = vec![
            (PART.into(), part.into()),
            (
                RECORD.into(),
                fixture.path().join("record").into_os_string(),
            ),
        ];
        runner
    }

    /// Arguments that select [`CHILD`]. The words after its name select no test.
    fn child_arguments(words: &[&str]) -> Vec<OsString> {
        ["--exact", "--nocapture", "--", CHILD]
            .iter()
            .chain(words)
            .map(OsString::from)
            .collect()
    }

    fn launch_refusal(result: Result<Ended, ModelError>) -> String {
        match result {
            Err(ModelError::Launch(error)) => error.to_string(),
            Err(error) => panic!("other refusal: {error}"),
            Ok(_) => panic!("the unit started"),
        }
    }

    /// The process of a started unit; without its environment it does nothing.
    /// ´test:unit:model-unit-child´
    #[test]
    fn model_unit_child() {
        let Some(part) = env::var_os(PART) else {
            return;
        };
        let record = PathBuf::from(env::var_os(RECORD).expect("record path"));
        match part.to_str().expect("part name") {
            "record" => {
                let mut input = String::new();
                io::stdin().read_to_string(&mut input).expect("prompt");
                let words = env::args()
                    .skip_while(|word| word != CHILD)
                    .skip(1)
                    .collect::<Vec<_>>();
                let call = json!({
                    "words": words,
                    "input": input,
                    "directory": env::current_dir().expect("directory"),
                    "guard": env::var(NESTING_GUARD).expect("nesting proof"),
                });
                fs::write(record, call.to_string()).expect("record");
            }
            "tree" => {
                Command::new(env::current_exe().expect("test program"))
                    .args(child_arguments(&[]))
                    .env(PART, "wait")
                    .status()
                    .expect("descendant");
            }
            "wait" => {
                fs::write(record, nesting_guard_token().expect("own identity")).expect("record");
                thread::sleep(LONG);
            }
            "flood" => {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(&vec![b'x'; MAX_STDOUT_BYTES + 1])
                    .and_then(|()| stdout.flush())
                    .expect("output");
                thread::sleep(LONG);
            }
            "fail" => panic!("the classifier fails"),
            other => panic!("unknown part {other}"),
        }
    }

    /// ´test:unit:windows-classifier-gets-arguments-prompt-directory-and-proof-unchanged´
    #[test]
    fn windows_classifier_gets_arguments_prompt_directory_and_proof_unchanged() {
        let _unit = exclusive();
        let fixture = Fixture::new("model-record");
        let words = [
            "",
            SETTINGS_OVERRIDE,
            "",
            CLASSIFICATION_SCHEMA,
            "two \"words\" and a slash\\",
            "%PATH% & ^ |",
        ];
        let ended = runner(&fixture, "record", LONG)
            .run_unit(child_arguments(&words), b"first\r\nsecond\n".to_vec())
            .expect("started unit");
        assert!(matches!(ended.completion, Completion::Natural(status) if status.success()));
        ended.termination.expect("no forced end");
        ended.writer.expect("complete prompt");
        assert!(!ended.captured.expect("output").exceeded);
        let record = fs::read(fixture.path().join("record")).expect("record");
        let call: Value = serde_json::from_slice(&record).expect("record JSON");
        assert_eq!(call["words"], json!(words));
        assert_eq!(call["input"], "first\r\nsecond\n");
        assert_eq!(call["guard"], nesting_guard_token().expect("own identity"));
        let directory = Path::new(call["directory"].as_str().expect("directory"));
        assert_eq!(directory.file_name(), Some(OsStr::new(CLASSIFIER_CWD_NAME)));
        assert_eq!(
            fs::canonicalize(directory).expect("directory"),
            fs::canonicalize(fixture.path().join(CLASSIFIER_CWD_NAME)).expect("own directory")
        );
    }

    /// ´test:unit:windows-classifier-deadline-ends-the-whole-tree´
    #[test]
    fn windows_classifier_deadline_ends_the_whole_tree() {
        let _unit = exclusive();
        let fixture = Fixture::new("model-tree");
        let ended = runner(&fixture, "tree", Duration::from_secs(10))
            .run_unit(child_arguments(&[]), Vec::new())
            .expect("started unit");
        let descendant =
            fs::read_to_string(fixture.path().join("record")).expect("descendant started");
        let (pid, stamp) = descendant.split_once(':').expect("identity");
        let stamp = ProcessStamp::from_raw(stamp.parse().expect("stamp"));
        // The dropped unit waited beyond the cleanup limit, so no second look is needed.
        match process_identity(pid.parse().expect("identifier")) {
            ProcessState::Dead => {}
            ProcessState::Live(other) => assert_ne!(other, stamp, "the descendant escaped"),
            ProcessState::Unknown(reason) => panic!("unobserved end: {reason}"),
        }
        assert!(matches!(ended.completion, Completion::Timeout(10_000)));
        assert!(matches!(
            finish_model_result(
                ended.completion,
                ended.termination,
                ended.writer,
                ended.captured
            ),
            Err(ModelError::Timeout(10_000) | ModelError::CleanupTimeout)
        ));
    }

    /// ´test:unit:windows-classifier-deadline-leaves-time-for-the-dropped-unit´
    #[test]
    fn windows_classifier_deadline_leaves_time_for_the_dropped_unit() {
        // The host layer's own wait when a unit is dropped.
        const DROP_WAIT: Duration = Duration::from_secs(10);
        let deadline = |value: Option<&str>| {
            Duration::from_millis(configured_deadline(value.map(Into::into)).expect("deadline"))
        };
        for longest in [None, Some("55000"), Some("90000")] {
            assert!(
                deadline(longest) + CLEANUP_GRACE + DROP_WAIT
                    < Duration::from_millis(HOOK_CEILING_MS),
                "{longest:?}"
            );
            assert_eq!(deadline(longest), Duration::from_secs(45), "{longest:?}");
        }
        assert_eq!(deadline(Some("321")), Duration::from_millis(321));
    }

    /// ´test:unit:windows-classifier-oversize-output-ends-the-unit´
    #[test]
    fn windows_classifier_oversize_output_ends_the_unit() {
        let _unit = exclusive();
        let fixture = Fixture::new("model-flood");
        let started = Instant::now();
        let ended = runner(&fixture, "flood", LONG)
            .run_unit(child_arguments(&[]), Vec::new())
            .expect("started unit");
        assert!(started.elapsed() < LONG);
        assert!(matches!(
            finish_model_result(
                ended.completion,
                ended.termination,
                ended.writer,
                ended.captured
            ),
            Err(ModelError::StdoutTooLarge(MAX_STDOUT_BYTES))
        ));
    }

    /// ´test:unit:windows-classifier-failure-status-is-an-error´
    #[test]
    fn windows_classifier_failure_status_is_an_error() {
        let _unit = exclusive();
        let fixture = Fixture::new("model-fail");
        let ended = runner(&fixture, "fail", LONG)
            .run_unit(child_arguments(&[]), Vec::new())
            .expect("started unit");
        assert!(matches!(
            finish_model_result(
                ended.completion,
                ended.termination,
                ended.writer,
                ended.captured
            ),
            Err(ModelError::NonzeroExit(Some(code))) if code != 0
        ));
    }

    /// ´test:unit:windows-classifier-program-is-refused-before-a-start´
    #[test]
    fn windows_classifier_program_is_refused_before_a_start() {
        let _unit = exclusive();
        let fixture = Fixture::new("model-program");
        let mut runner = runner(&fixture, "record", LONG);
        for relative in [
            "claude",
            "claude.exe",
            r"C:claude.exe",
            r"\\host\share\c.exe",
        ] {
            runner.cli = relative.into();
            assert!(
                launch_refusal(runner.run_unit(child_arguments(&[]), Vec::new()))
                    .starts_with("host-unsupported: permission-triage-hook requires an absolute"),
                "{relative}"
            );
        }
        // A real program image under a script's name shows that the name alone is refused.
        let program = env::current_exe().expect("test program");
        for name in ["claude.cmd", "claude.BAT"] {
            let script = fixture.path().join(name);
            fs::copy(&program, &script).expect("script fixture");
            runner.cli = script.into_os_string();
            assert!(
                launch_refusal(runner.run_unit(child_arguments(&[]), Vec::new())).starts_with(
                    "host-unsupported: permission-triage-hook requires a native program"
                ),
                "{name}"
            );
        }
        runner.cli = fixture.path().join("absent.exe").into_os_string();
        assert!(
            launch_refusal(runner.run_unit(child_arguments(&[]), Vec::new()))
                .starts_with("host-unsupported: permission-triage-hook requires a native program")
        );
        // Every refusal above comes before the working directory is made.
        assert!(!fixture.path().join(CLASSIFIER_CWD_NAME).exists());
        assert!(!fixture.path().join("record").exists());
    }

    /// ´test:unit:windows-taken-unit-name-refuses-the-classifier´
    #[test]
    fn windows_taken_unit_name_refuses_the_classifier() {
        let _unit = exclusive();
        let fixture = Fixture::new("model-taken");
        let runner = runner(&fixture, "wait", LONG);
        let token = nesting_guard_token().expect("own identity");
        let occupant = spawn(StartRecord {
            program: env::current_exe().expect("test program"),
            arguments: child_arguments(&[]),
            name: Some(unit_name(&token)),
            environment: [
                child_environment(env::vars_os(), token),
                runner.fixture_environment.clone(),
            ]
            .concat(),
            directory: fixture.path().to_path_buf(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
        })
        .expect("occupant");
        launch_refusal(runner.run_unit(child_arguments(&[]), Vec::new()));
        assert!(occupant.end(KILLED, LONG).expect("occupant's end"));
    }

    /// ´test:unit:windows-classifier-directory-is-private-empty-and-no-link´
    #[test]
    fn windows_classifier_directory_is_private_empty_and_no_link() {
        let fixture = Fixture::new("model-directory");
        let root = Dir::open_root(fixture.path()).expect("held root");
        let path = fixture.path().join(CLASSIFIER_CWD_NAME);
        // Control: a new directory and its later use are both accepted.
        for _use in 0..2 {
            drop(establish_classifier_cwd(&root).expect("own directory"));
        }
        fs::write(path.join("settings"), "{}").expect("content");
        let refusal = establish_classifier_cwd(&root).expect_err("content");
        assert_eq!(
            refusal.to_string(),
            "classifier working directory is not empty"
        );
        fs::remove_dir_all(&path).expect("own directory");
        // A directory made without the rule inherits that of its parent.
        fs::create_dir(&path).expect("plain directory");
        establish_classifier_cwd(&root).expect_err("inherited rule");
        fs::remove_dir(&path).expect("plain directory");
        let elsewhere = fixture.path().join("elsewhere");
        fs::create_dir(&elsewhere).expect("target");
        junction(&path, &elsewhere);
        establish_classifier_cwd(&root).expect_err("link");
    }

    /// ´test:unit:windows-classifier-environment-carries-its-own-proof-only´
    #[test]
    fn windows_classifier_environment_carries_its_own_proof_only() {
        let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        let inherited = [
            pair("Path", r"C:\programs"),
            pair("permission_triage_nested", "1:2"),
            pair("superloop_stop_event", "4"),
            pair("SUPERLOOP_STOP_EVENT_LOG", "kept"),
        ];
        assert_eq!(
            child_environment(inherited.into_iter(), "7:8".to_owned()),
            [
                pair("Path", r"C:\programs"),
                pair("SUPERLOOP_STOP_EVENT_LOG", "kept"),
                pair(NESTING_GUARD, "7:8"),
            ]
        );
        assert_eq!(unit_name("7:8"), "superloop-permission-triage-7-8");
    }
}
