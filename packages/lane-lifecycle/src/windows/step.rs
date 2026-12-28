//! The child of one step, its descendants, the stop request and the clocks.
//!
//! The child runs in a process unit of the platform layer. When the first process of an
//! isolated step ends or the driver stops it, the driver ends the unit and confirms that
//! each process seen in it has ended, before it evaluates or releases the step. When the
//! driver itself dies, the unit ends with its last handle and nobody confirms it.
//!
//! An open step, one that is not isolated, consists of its first process alone, as under
//! Unix: its unit outlives the driver, and the descendants run on.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::io::OwnedHandle;
use std::os::windows::process::ExitStatusExt as _;
use std::process::{Command, ExitStatus};
use std::sync::OnceLock;
use std::time::Duration;

use superloop_cli_common::platform::clock;
use superloop_cli_common::platform::console::{ConsoleStop, StopReason};
use superloop_cli_common::platform::process::{self, ParentWatch};
use superloop_cli_common::platform::unit::{
    INHERITED_ENV, Limits, OwnerExit, STOP_EVENT_ENV, StartOptions, StartRecord, StopRequest,
    StopSignal, Stream, Unit, Wait, spawn_with_options,
};

use super::unsupported;

const PARENT_WATCH: &str = "a watch on its parent process";
const AWAKE_CLOCK: &str = "a clock that stops while the host sleeps";

/// Time that the processes of an ending step have to end. A finished step fails when
/// they take longer, so a loaded host gets ample time.
const END_LIMIT: Duration = Duration::from_secs(30);

/// Pause between two looks at a child that was asked to stop.
const LOOK_PAUSE: Duration = Duration::from_millis(50);

/// Exit code that only the driver's own stop gives a child.
const STOPPED: u32 = 0xE053_544F;

/// Exit code that the host's default handling of a console break gives a process.
const BROKEN_OFF: u32 = 0xC000_013A;

/// What asks this driver to stop, taken once.
static STOP_WATCH: OnceLock<Option<StopWatch>> = OnceLock::new();

/// Where a stop request reaches this driver.
enum StopWatch {
    /// The event that the starter gave it.
    Event(StopSignal),
    /// Its own console. The value is never dropped: a closing console waits for it, so
    /// the driver settles the step until it exits or the host's time runs out.
    Console(ConsoleStop),
}

/// The child of one step. Dropping an isolated one ends it with its descendants and
/// waits a while, but reports nothing; [`StepChild::end`] confirms the end. Dropping an
/// open one ends nothing.
#[derive(Debug)]
pub struct StepChild {
    unit: Unit,
    /// Whether the descendants belong to the step and end with it.
    isolated: bool,
}

impl StepChild {
    /// Identifier of the first process, which the step lock records.
    pub const fn id(&self) -> u32 {
        self.unit.process_id()
    }

    /// The exit status of the first process, or `None` when it still runs at `limit`.
    ///
    /// The status is reported only after the confirmed end of the step, so the files of an
    /// isolated one no longer change under the caller.
    pub fn wait(&self, limit: Duration) -> io::Result<Option<ExitStatus>> {
        match self.unit.wait(Some(limit)).map_err(host_error)? {
            Wait::Exited(code) => {
                self.end()?;
                Ok(Some(ExitStatus::from_raw(code)))
            }
            Wait::DeadlineReached => Ok(None),
        }
    }

    /// End every process of the step and confirm that each one seen has ended. Of an open
    /// step that is the first process alone, and its descendants run on.
    ///
    /// # Errors
    ///
    /// Fails when the host refuses, and when a process outlives the limit or cannot be
    /// observed.
    pub fn end(&self) -> io::Result<()> {
        let ended = if self.isolated {
            self.unit.end(STOPPED, END_LIMIT).map_err(host_error)?
        } else {
            self.unit.kill_first(STOPPED).map_err(host_error)?;
            let first = self.unit.wait(Some(END_LIMIT)).map_err(host_error)?;
            first != Wait::DeadlineReached
        };
        #[cfg(test)]
        let ended = ended && !tests::END_WITHHELD.get();
        if ended {
            return Ok(());
        }
        let remaining = if self.isolated {
            self.unit.process_ids().map_err(host_error)?
        } else {
            vec![self.id()]
        };
        Err(io::Error::other(format!(
            "the end of the step's processes is unconfirmed, remaining: {remaining:?}"
        )))
    }
}

/// Start of an awake-time interval on the layer's clock that excludes sleep.
pub struct AwakeInstant(Duration);

impl AwakeInstant {
    /// # Panics
    ///
    /// Panics when the host refuses the reading, as the Unix instant does. A step
    /// is refused before it starts on a host without this clock.
    pub fn now() -> Self {
        Self(clock::awake_clock().expect("the awake clock was readable before the step"))
    }

    /// Awake time since this reading.
    pub fn elapsed(&self) -> Duration {
        Self::now().0.saturating_sub(self.0)
    }
}

/// The process this driver was started by, as the step found it.
pub struct ParentWitness {
    /// `None` when the host does not let the parent be observed.
    watch: Option<ParentWatch>,
    /// Whether the parent had ended before the witness was taken.
    ended_before: bool,
}

/// The process property that a step lacks on this host.
pub fn refusal() -> Option<&'static str> {
    if clock::awake_clock().is_err() {
        Some(AWAKE_CLOCK)
    } else if parent_witness().watch.is_none() {
        // The report would otherwise claim a lost parent without knowing.
        Some(PARENT_WATCH)
    } else {
        None
    }
}

/// Start the child in a unit that ends with an isolated step and with the driver. The
/// unit of an open step outlives both, as far as no job around the driver ends it.
///
/// The unit takes a complete record, so program, arguments, directory and
/// environment are read back from the command. The child keeps the driver's
/// scheduling class. It gets no stop event: the backends do not know it, and a
/// unit without one is asked to stop by a console break, which they do handle.
///
/// # Errors
///
/// A relative program, a batch file and a missing program fail in the layer, and no
/// process remains.
pub fn spawn_step_child(
    command: &mut Command,
    input: File,
    events: File,
    diagnostics: File,
    isolate_process_group: bool,
) -> io::Result<StepChild> {
    let environment = child_environment(command, std::env::vars_os())?;
    let mut directory = std::env::current_dir()?;
    if let Some(selected) = command.get_current_dir() {
        directory.push(selected);
    }
    let stream = |file| Stream::Handle(OwnedHandle::from(file));
    let record = StartRecord {
        program: command.get_program().into(),
        arguments: command.get_args().map(OsStr::to_owned).collect(),
        environment,
        directory,
        inherited: Vec::new(),
        stdin: stream(input),
        stdout: stream(events),
        stderr: stream(diagnostics),
        priority: process::priority().map_err(host_error)?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    };
    let options = StartOptions {
        on_owner_exit: if isolate_process_group {
            OwnerExit::Kill
        } else {
            OwnerExit::Survive
        },
        ..StartOptions::default()
    };
    let unit = spawn_with_options(record, options).map_err(host_error)?;
    Ok(StepChild {
        unit,
        isolated: isolate_process_group,
    })
}

/// The complete environment that the command describes over `inherited`.
///
/// A reference command collects it, so the standard library decides which names
/// are one: a block that spells a name twice yields one entry with the later
/// value, as in a start by the standard library. The driver's own stop event and
/// announced objects stay out: their values name handles of the driver.
fn child_environment(
    command: &mut Command,
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
) -> io::Result<Vec<(OsString, OsString)>> {
    let mut complete = Command::new(command.get_program());
    if inherits_environment(command)? {
        complete
            .envs(inherited)
            .env_remove(STOP_EVENT_ENV)
            .env_remove(INHERITED_ENV);
    }
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => complete.env(name, value),
            None => complete.env_remove(name),
        };
    }
    Ok(complete
        .get_envs()
        .filter_map(|(name, value)| Some((name.to_owned(), value?.to_owned())))
        .collect())
}

/// Whether the command starts from the driver's environment.
///
/// A command does not say that its environment was cleared, but it lists a
/// removal only while it inherits. That is behavior and no promise of the
/// standard library, so both cases are shown on fresh commands first; a wrong
/// answer would hand the driver's secrets to the child.
fn inherits_environment(command: &mut Command) -> io::Result<bool> {
    fn lists_removal(command: &mut Command) -> bool {
        const MARK: &str = "SUPERLOOP_STEP_ENVIRONMENT_MARK";
        command.env_remove(MARK);
        command
            .get_envs()
            .any(|(name, value)| name == MARK && value.is_none())
    }
    let [mut inheriting, mut cleared] = [(); 2].map(|()| Command::new(command.get_program()));
    cleared.env_clear();
    if !lists_removal(&mut inheriting) || lists_removal(&mut cleared) {
        return Err(unsupported("a command that shows its cleared environment"));
    }
    Ok(lists_removal(command))
}

/// Ask the child to end by a console break.
///
/// This is weaker than `SIGTERM`: the break reaches only a child that shares the
/// driver's console. The caller ends the unit after its grace period either way.
pub fn request_group_stop(child: &StepChild) -> io::Result<()> {
    stop_answer(child.unit.request_stop().map_err(host_error)?)
}

/// A request without a path to the child is refused, never reported as sent.
fn stop_answer(request: StopRequest) -> io::Result<()> {
    match request {
        StopRequest::EventSet | StopRequest::ConsoleBreakOnly => Ok(()),
        StopRequest::NoPath => Err(unsupported("a console shared with the child")),
    }
}

/// Give the step until `grace` to end after a stop request, and return early once it has.
///
/// The repeated look also remembers processes that start or end meanwhile. It confirms
/// nothing: the caller ends the unit afterwards.
pub fn await_group_stop(child: &StepChild, grace: Duration) {
    let asked = AwakeInstant::now();
    while !matches!(child.unit.is_empty(), Ok(true)) && asked.elapsed() < grace {
        std::thread::sleep(LOOK_PAUSE);
    }
}

/// End the step as [`StepChild::end`] does.
///
/// The result is `None` when the driver ended the child, or when a console break did, as
/// the end by a signal under Unix. A child that ended by itself, before the call or during
/// it, keeps its own exit code and is reported with it. An unconfirmed end is an error in
/// each case. The child knows since its start whether it is isolated.
#[allow(clippy::needless_pass_by_ref_mut)] // the Unix sibling reaps through the reference
pub fn stop_child(
    child: &mut StepChild,
    _isolate_process_group: bool,
) -> Result<Option<ExitStatus>, String> {
    child.end().map_err(|error| error.to_string())?;
    let ended = child
        .unit
        .wait(Some(Duration::ZERO))
        .map_err(|error| host_error(error).to_string())?;
    match ended {
        Wait::Exited(STOPPED | BROKEN_OFF) => Ok(None),
        Wait::Exited(code) => Ok(Some(ExitStatus::from_raw(code))),
        Wait::DeadlineReached => Err(format!("cleanup-incomplete: child={}", child.id())),
    }
}

/// Hold the process that started this driver.
pub fn parent_witness() -> ParentWitness {
    #[cfg(test)]
    if tests::PARENT_WITHHELD.get() {
        return ParentWitness {
            watch: None,
            ended_before: false,
        };
    }
    let watch = ParentWatch::open().ok();
    let ended_before = watch
        .as_ref()
        .is_some_and(|parent| parent.lost().unwrap_or(false));
    ParentWitness {
        watch,
        ended_before,
    }
}

/// Whether the parent has ended since the witness was taken. As under Unix, one that had
/// ended before is no loss of this step. An unobserved parent and an unreadable state
/// count as lost, never as present.
#[allow(clippy::needless_pass_by_value)] // the Unix sibling takes the identifier
pub fn parent_lost(witness: ParentWitness) -> bool {
    !witness.ended_before
        && witness
            .watch
            .is_none_or(|parent| parent.lost().unwrap_or(true))
}

/// Take the stop event that the starter gave this driver or, without one, the signals of
/// the driver's console.
///
/// A driver with an event leaves the console alone: its starter keeps Ctrl+C from it. The
/// result is false when neither can be taken. The step then runs on the host's default
/// handling, as under Unix: Ctrl+C ends the driver, and its unit ends an isolated child
/// with it. The end of the session always does.
pub fn install_termination_watch() -> bool {
    STOP_WATCH
        .get_or_init(|| {
            let event = StopSignal::from_environment().ok().flatten();
            event
                .map(StopWatch::Event)
                .or_else(|| ConsoleStop::install().ok().map(StopWatch::Console))
        })
        .is_some()
}

/// The stop request this driver has received, named as the evidence records it.
/// The first request stays, so the answer does not change after it.
pub fn forwarded_signal() -> Option<&'static str> {
    match STOP_WATCH.get()?.as_ref()? {
        StopWatch::Event(signal) => {
            matches!(signal.wait(Duration::ZERO), Ok(true)).then_some("stop-request")
        }
        StopWatch::Console(console) => Some(match console.wait(Duration::ZERO).ok()?? {
            StopReason::Interrupt => "console-interrupt",
            StopReason::Break => "console-break",
            StopReason::Close => "console-close",
            _ => "stop-request",
        }),
    }
}

/// Whole seconds since boot including host sleep.
pub fn boottime_seconds() -> io::Result<u64> {
    clock::clock_with_sleep()
        .map(|time| time.as_secs())
        .map_err(host_error)
}

/// Carry a layer error with its cause in one text, as the report prints it.
fn host_error(error: impl std::error::Error) -> io::Error {
    io::Error::other(
        error
            .source()
            .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}")),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        AwakeInstant, BROKEN_OFF, STOPPED, StepChild, await_group_stop, boottime_seconds,
        child_environment, forwarded_signal, install_termination_watch, parent_lost,
        parent_witness, refusal, request_group_stop, spawn_step_child, stop_answer, stop_child,
    };
    use crate::dead_pid::DEAD_LOCK_PID;
    use crate::tests::outlasting_holds;
    use crate::windows::storage::HOLD_LIMIT;
    use crate::{
        Backend, Config, ContextTracker, ContextUse, CrashRecovery, LaneResult, RateLimitRejection,
        RateLimitState, ResumeRefusal, TerminalResult, atomic_write, confirm_abandoned, execute,
        lock_identity, parse_arguments, valid_resume_boundary, validate_resume, within_hold_limit,
    };
    use std::cell::{Cell, RefCell};
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Write as _};
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::OwnedHandle;
    use std::os::windows::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};
    use superloop_cli_common::bound_roots::{ProcessObservation, pid_live_from_proc};
    use superloop_cli_common::host_priority::current_niceness;
    use superloop_cli_common::platform::console::hold_console_signals;
    use superloop_cli_common::platform::unit::{
        self, INHERITED_ENV, Limits, Priority, STOP_EVENT_ENV, StartRecord, StopRequest, Stream,
        Unit, Wait,
    };

    thread_local! {
        /// Withholds every confirmed end on this thread. No test can make a process
        /// outlive its unit.
        pub(super) static END_WITHHELD: Cell<bool> = const { Cell::new(false) };
        /// Hides the parent on this thread. No test can start below a process that the
        /// host does not let be observed.
        pub(super) static PARENT_WITHHELD: Cell<bool> = const { Cell::new(false) };
        /// How often [`StepBackend`] was asked to release a step on this thread.
        static RELEASED: Cell<u32> = const { Cell::new(0) };
        /// The hold limit in force each time [`StepBackend`] read a turn on this thread.
        static TURN_LIMITS: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
    }

    const ROLE_ENV: &str = "SUPERLOOP_STEP_TEST_ROLE";
    /// Run directory and child role of the `step` role.
    const RUN_ENV: &str = "SUPERLOOP_STEP_TEST_RUN";
    const CHILD_ENV: &str = "SUPERLOOP_STEP_TEST_CHILD";
    /// File whose appearance releases the `until-released` roles.
    const RELEASE_ENV: &str = "SUPERLOOP_STEP_TEST_RELEASE";
    const LOCK_FILE: &str = ".step-lane.lock";
    const SESSION: &str = "session";
    const RESULT: &[u8] = b"[result] [end]\n";
    /// Child of a step with a host model whose settings evidence is held before its start.
    const EVIDENCE_HELD: &str = "evidence-held";
    /// The same for a step whose model the host does not choose.
    const BOXED_EVIDENCE_HELD: &str = "boxed-evidence-held";
    /// The hold on that evidence outlasts the brief wait of both writes before the start.
    const EVIDENCE_HOLD: Duration = Duration::from_secs(2 * crate::BRIEF_HOLD_LIMIT.as_secs() + 5);
    /// Child of a step with a host model whose settings evidence cannot be written.
    const EVIDENCE_BLOCKED: &str = "evidence-blocked";
    /// Children of a boxed runtime that report an attempt wall and a terminal error, and
    /// end with success or with failure.
    const WALL_AND_ERROR: &str = "wall-and-error";
    const WALL_AND_ERROR_FAILING: &str = "wall-and-error-failing";
    const ERROR_RESULT: &[u8] = b"[error-result] [end]\n";
    const PATIENCE: Duration = Duration::from_secs(30);
    /// Set in every session, and no child needs it to start.
    const INHERITED: &str = "PATHEXT";
    /// How the test harness ends when a test panics.
    const PANICKED: u32 = 101;

    /// The one place where this module names a program.
    fn command(program: &Path) -> Command {
        Command::new(program)
    }

    /// A command that runs [`step_child_role`] of this test program.
    fn role_command(role: &str) -> Command {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        let mut command = command(&std::env::current_exe().expect("test program"));
        command
            .arg(format!("{module}::step_child_role"))
            .args(["--exact", "--ignored", "--nocapture"])
            .env(ROLE_ENV, role);
        command
    }

    /// Clear the environment except for the role and what a program start needs.
    fn clear_environment(command: &mut Command, role: &str) {
        command.env_clear().env(ROLE_ENV, role);
        for kept in ["PATH", "SystemRoot", "TEMP"] {
            if let Some(value) = std::env::var_os(kept) {
                command.env(kept, value);
            }
        }
    }

    /// Child side of the tests in this module. Without a role it does nothing, and an
    /// unknown role fails.
    /// ´claim:lifecycle:a-windows-step-test-child-plays-only-the-role-it-is-given´
    /// ´test:unit:step-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    #[allow(clippy::too_many_lines)] // one arm for each role
    #[allow(clippy::zombie_processes)] // a tree and a starter leave their child running
    fn step_child_role() {
        let Some(role) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let mut output = io::stdout();
        match role.to_str().expect("role") {
            "end" | EVIDENCE_HELD | BOXED_EVIDENCE_HELD | EVIDENCE_BLOCKED => {}
            ended @ (WALL_AND_ERROR | WALL_AND_ERROR_FAILING) => {
                output.write_all(b"\n").expect("line end");
                output.write_all(ERROR_RESULT).expect("error result");
                let end = std::env::var_os("LANE_ATTEMPT_END").expect("attempt end file");
                let wall = crate::AttemptWall {
                    wall_seconds: 9,
                    bound_seconds: 8,
                };
                fs::write(end, wall.diagnostic()).expect("attempt end");
                assert_eq!(ended, WALL_AND_ERROR, "the role fails on request");
            }
            "fail" => panic!("the role fails on request"),
            "sleep" => std::thread::sleep(PATIENCE * 4),
            "outlast-budget" => std::thread::sleep(Duration::from_secs(3)),
            released @ ("until-released" | "until-released-and-sleep") => {
                writeln!(output, "\n[ready] [end]").expect("report");
                let release = PathBuf::from(std::env::var_os(RELEASE_ENV).expect("release file"));
                let began = Instant::now();
                while !release.exists() && began.elapsed() < PATIENCE * 4 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                writeln!(output, "\n[ready] [end]").expect("last report");
                if released.ends_with("-and-sleep") {
                    std::thread::sleep(PATIENCE * 4);
                }
            }
            tree @ ("tree"
            | "tree-and-sleep"
            | "crowd"
            | "crowd-and-sleep"
            | "open-tree"
            | "open-tree-and-sleep") => {
                let count = if tree.starts_with("crowd") { 6 } else { 1 };
                let descendant = if tree.starts_with("open") {
                    "until-released"
                } else {
                    "sleep"
                };
                let descendants = (0..count)
                    .map(|_| {
                        role_command(descendant)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                            .expect("descendant")
                            .id()
                            .to_string()
                    })
                    .collect::<Vec<_>>();
                // The harness can leave an unfinished line before the report.
                writeln!(output, "\n[descendant] {} [end]", descendants.join(" ")).expect("report");
                if tree.ends_with("-and-sleep") {
                    std::thread::sleep(PATIENCE * 4);
                }
            }
            "result-and-sleep" => {
                output.write_all(b"\n").expect("line end");
                output.write_all(RESULT).expect("result");
                std::thread::sleep(PATIENCE * 4);
            }
            isolation @ ("step" | "open-step") => {
                let backend = StepBackend {
                    child: std::env::var(CHILD_ENV).expect("child role"),
                    hard_budget: false,
                    isolated: isolation == "step",
                };
                run_backend(&run_from_environment(), &backend, &["-t60", "-nstep"]);
            }
            "starter" => {
                role_command("step")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("driver");
                reported(&run_from_environment().join("events.jsonl"), "[ready]");
            }
            "leaving-starter" => {
                role_command("late-step")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("driver");
            }
            "late-step" => {
                let gone = PathBuf::from(std::env::var_os(RELEASE_ENV).expect("release file"));
                assert!(eventually(|| gone.exists()));
                run_step(
                    &run_from_environment(),
                    std::env::var(CHILD_ENV).expect("child role"),
                    60,
                );
            }
            "asker" => {
                let run = run_from_environment();
                let stage = run.parent().expect("stage");
                let driver = start_driver(stage, &mut role_command("step"), false);
                reported(&run.join("events.jsonl"), "[descendant]");
                assert_eq!(
                    driver.request_stop().expect("request"),
                    StopRequest::ConsoleBreakOnly
                );
                assert_eq!(driver.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));
            }
            "cleared" => assert!(std::env::var_os(INHERITED).is_none()),
            "backend" => {
                let command = crate::execution_settings::command("codex").expect("backend");
                let niceness = current_niceness().expect("niceness").to_string();
                assert!(command.get_envs().any(|(name, value)| {
                    name == "SUPERLOOP_NICE_TARGET" && value == Some(OsStr::new(&niceness))
                }));
            }
            "driver" => {
                assert!(install_termination_watch());
                assert_eq!(forwarded_signal(), None);
                writeln!(output, "\n[ready] [end]").expect("report");
                assert!(eventually(|| forwarded_signal().is_some()));
                assert_eq!(forwarded_signal(), Some("stop-request"));
                assert!(install_termination_watch());
                assert_eq!(forwarded_signal(), Some("stop-request"));
            }
            "held-writer" => {
                assert!(install_termination_watch());
                let path = run_from_environment();
                let _holder = excluding_holder(&path);
                writeln!(output, "\n[ready] [end]").expect("report");
                let error = within_hold_limit(PATIENCE * 4, || atomic_write(&path, b"new"))
                    .expect_err("held file");
                assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
                assert_eq!(forwarded_signal(), Some("stop-request"));
                assert_eq!(fs::read(&path).expect("held content"), b"old");
            }
            "console" => {
                assert!(install_termination_watch());
                assert_eq!(forwarded_signal(), None);
                // The watch holds the console, so nobody else can take it.
                assert!(hold_console_signals().is_err());
            }
            "unwatched" => {
                let _held = hold_console_signals().expect("console of the unit");
                assert!(!install_termination_watch());
                assert_eq!(forwarded_signal(), None);
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    /// Open a file so that nobody replaces it while the handle lives. The open is refused
    /// as long as the writer still has the handle of its replacement.
    fn excluding_holder(path: &Path) -> File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        let mut holder = None;
        assert!(eventually(|| {
            holder = OpenOptions::new()
                .read(true)
                .share_mode(SHARE_READ_AND_WRITE)
                .open(path)
                .ok();
            holder.is_some()
        }));
        holder.expect("excluding holder")
    }

    fn eventually(mut reached: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if reached() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// What a child reported between `label` and the end mark.
    fn reported(events: &Path, label: &str) -> String {
        let mut found = None;
        assert!(eventually(|| {
            // A driver in another process creates the file while this one waits.
            let text = fs::read_to_string(events).unwrap_or_default();
            found = text
                .split_once(label)
                .and_then(|(_, rest)| rest.split_once("[end]"))
                .map(|(value, _)| value.trim().to_owned());
            found.is_some()
        }));
        found.expect("report")
    }

    fn reported_descendants(events: &Path) -> Vec<u32> {
        reported(events, "[descendant]")
            .split(' ')
            .map(|pid| pid.parse().expect("identifier"))
            .collect()
    }

    fn live_descendants(events: &Path) -> Vec<(u32, u64)> {
        let live = |pid| match pid_live_from_proc(pid) {
            ProcessObservation::Alive { start_ticks } => (pid, start_ticks),
            state => panic!("the descendant must live before the step ends: {state:?}"),
        };
        reported_descendants(events).into_iter().map(live).collect()
    }

    fn run_from_environment() -> PathBuf {
        PathBuf::from(std::env::var_os(RUN_ENV).expect("run directory"))
    }

    /// End what waits for the release file below `directory`.
    fn release(directory: &Path) {
        fs::write(directory.join("release"), b"").expect("release");
    }

    /// Start a driver role in a unit that can receive a stop request, by its event or
    /// by a console break.
    fn start_driver(directory: &Path, command: &mut Command, stop_event: bool) -> Unit {
        unit::spawn(StartRecord {
            program: command.get_program().into(),
            arguments: command.get_args().map(OsStr::to_owned).collect(),
            environment: child_environment(command, std::env::vars_os()).expect("environment"),
            directory: directory.into(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Handle(OwnedHandle::from(stream(directory, "events"))),
            stderr: Stream::Handle(OwnedHandle::from(stream(directory, "diagnostics"))),
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event,
            name: None,
        })
        .expect("driver start")
    }

    fn stream(directory: &Path, name: &str) -> File {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join(name))
            .expect("stream")
    }

    /// A backend whose child is a role of this test program.
    struct StepBackend {
        child: String,
        hard_budget: bool,
        isolated: bool,
    }

    impl Backend for StepBackend {
        fn model_source(&self) -> crate::ModelSource {
            if [EVIDENCE_HELD, EVIDENCE_BLOCKED].contains(&self.child.as_str()) {
                crate::ModelSource::Client
            } else {
                crate::ModelSource::Boxed
            }
        }
        fn boxed_runtime(&self) -> bool {
            [WALL_AND_ERROR, WALL_AND_ERROR_FAILING].contains(&self.child.as_str())
        }
        fn isolate_process_group(&self) -> bool {
            self.isolated
        }
        fn reap_process_group(&self) -> bool {
            self.isolated
        }
        fn hard_budget(&self) -> bool {
            self.hard_budget
        }
        fn step_released(&self, run_dir: &Path) {
            assert!(run_dir.join(LOCK_FILE).exists());
            RELEASED.set(RELEASED.get() + 1);
        }
        fn name(&self) -> &'static str {
            "step-lane"
        }
        fn program(&self) -> Option<OsString> {
            None
        }
        fn command(&self, _config: &Config, run_dir: &Path) -> Result<Command, String> {
            let mut command = role_command(&self.child);
            command.env(RELEASE_ENV, run_dir.join("release"));
            match self.child.as_str() {
                EVIDENCE_HELD | BOXED_EVIDENCE_HELD => {
                    let evidence = run_dir.join("backend-settings.json");
                    fs::write(&evidence, b"{}").expect("prior evidence");
                    let holder = excluding_holder(&evidence);
                    std::thread::spawn(move || {
                        std::thread::sleep(EVIDENCE_HOLD);
                        drop(holder);
                    });
                }
                // Unusable evidence that cannot be moved aside, because that name is taken.
                EVIDENCE_BLOCKED => {
                    for name in ["backend-settings.json", "backend-settings.unusable.json"] {
                        fs::create_dir_all(run_dir.join(name).join("occupied")).expect("obstacle");
                    }
                }
                _ => {}
            }
            Ok(command)
        }
        fn thread_id(&self, events: &[u8]) -> Option<String> {
            (!events.is_empty()).then(|| SESSION.to_owned())
        }
        fn context_use(&self, event: &[u8]) -> Option<ContextUse> {
            if !event.starts_with(b"[ready]") {
                return None;
            }
            TURN_LIMITS.with_borrow_mut(|limits| limits.push(HOLD_LIMIT.get()));
            ContextUse::measured(1, 2, "test")
        }
        fn last_message(&self, events: &[u8]) -> Option<Vec<u8>> {
            events.ends_with(RESULT).then(|| b"answer".to_vec())
        }
        fn terminal_result(&self, events: &[u8]) -> Option<TerminalResult> {
            // The harness writes on after the result of a role that ends by itself.
            if events
                .windows(ERROR_RESULT.len())
                .any(|part| part == ERROR_RESULT)
            {
                return Some(TerminalResult::new(true, None));
            }
            events
                .ends_with(RESULT)
                .then(|| TerminalResult::new(false, None))
        }
        fn rate_limit_rejection(&self, _events: &[u8]) -> Option<RateLimitRejection> {
            None
        }
        fn rate_limit_state(&self, _events: &[u8]) -> Option<RateLimitState> {
            None
        }
        fn config_dir(&self) -> Option<PathBuf> {
            None
        }
        fn lock_file(&self) -> &'static str {
            LOCK_FILE
        }
        fn configure_pure(
            &self,
            _config: &mut Config,
            _run_dir: &Path,
        ) -> Result<(), Option<String>> {
            Ok(())
        }
    }

    fn run_backend(run_dir: &Path, backend: &StepBackend, options: &[&str]) -> LaneResult {
        let mut arguments = options.iter().map(OsString::from).collect::<Vec<_>>();
        arguments.extend([
            OsString::from("-d"),
            run_dir.into(),
            OsString::from("prompt"),
        ]);
        let config = parse_arguments(&arguments).expect("step arguments");
        execute(backend, &config, b"prompt\n")
    }

    fn run_step(run_dir: &Path, child: String, budget: u64) -> LaneResult {
        let backend = StepBackend {
            child,
            hard_budget: false,
            isolated: true,
        };
        run_backend(run_dir, &backend, &[&format!("-t{budget}"), "-nstep"])
    }

    /// Check a resume of `session` by a step `name`, recovering a dead lock.
    fn resume_boundary(
        run_dir: &Path,
        session: &str,
        name: &str,
    ) -> Result<Option<CrashRecovery>, ResumeRefusal> {
        let backend = StepBackend {
            child: String::new(),
            hard_budget: false,
            isolated: true,
        };
        outlasting_holds(|| valid_resume_boundary(&backend, run_dir, session, name))
    }

    fn recover(run_dir: &Path) -> Result<Option<CrashRecovery>, ResumeRefusal> {
        resume_boundary(run_dir, SESSION, "second")
    }

    /// Run a second step after the settled first one and check both records.
    fn assert_resumes(run_dir: &Path) {
        let read = |name: &str| fs::read(run_dir.join(name)).ok();
        let kept = [
            ("run-report.txt", "run-report.txt"),
            (".finished-step.json", "finished-step.json"),
            ("last-message.txt", "last-message.txt"),
        ]
        .map(|(name, archived)| (archived, read(name)));
        assert!(kept[0].1.is_some(), "settled first step");
        let events = read("events.jsonl").expect("first events");
        assert!(matches!(
            resume_boundary(run_dir, "other", "second"),
            Err(ResumeRefusal::ThreadMismatch(_))
        ));
        assert!(matches!(recover(run_dir), Ok(None)));

        let backend = StepBackend {
            child: String::from("end"),
            hard_budget: false,
            isolated: true,
        };
        let options = ["-t60", "-nsecond", "-rsession"];
        let result = run_backend(run_dir, &backend, &options);
        let report = published_report(run_dir);
        assert_eq!(result.status(), 0, "{report}");
        assert_eq!(result.report(), report.as_bytes());
        assert!(report.contains(" lane=second exit=0 "), "{report}");
        assert!(report.contains(" verdict=ok "), "{report}");
        assert!(!run_dir.join(LOCK_FILE).exists());

        let archive = Path::new("steps").join("step");
        for (name, bytes) in kept {
            assert_eq!(fs::read(run_dir.join(&archive).join(name)).ok(), bytes);
        }
        let boundary = format!("{}\n", events.len()).into_bytes();
        let archived = |name: &str| fs::read(run_dir.join(&archive).join(name)).ok();
        assert_eq!(archived("event-start.txt"), Some(b"0\n".to_vec()));
        assert_eq!(archived("event-end.txt"), Some(boundary.clone()));
        assert_eq!(read(".event-start"), Some(boundary));
        assert_eq!(read("last-message.txt"), None);
        let all = read("events.jsonl").expect("all events");
        assert!(all.starts_with(&events) && all.len() > events.len());
        assert!(matches!(
            resume_boundary(run_dir, SESSION, "step"),
            Err(ResumeRefusal::StepCollision(_))
        ));
    }

    fn published_report(run_dir: &Path) -> String {
        fs::read_to_string(run_dir.join("run-report.txt")).expect("published report")
    }

    /// A run directory with the streams of one step.
    struct Stage(PathBuf);

    impl Stage {
        fn new(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("lane-step-{}-{label}", std::process::id()));
            fs::create_dir(&root).expect("stage");
            fs::write(root.join("input"), b"").expect("input");
            Self(root)
        }

        fn start(&self, command: &mut Command, isolate: bool) -> io::Result<StepChild> {
            spawn_step_child(
                command,
                File::open(self.0.join("input")).expect("input"),
                stream(&self.0, "events"),
                stream(&self.0, "diagnostics"),
                isolate,
            )
        }

        fn run(&self, command: &mut Command) -> StepChild {
            self.start(command, true).expect("child start")
        }

        fn descendants(&self) -> Vec<(u32, u64)> {
            live_descendants(&self.0.join("events"))
        }

        /// A command of `role` for a driver that runs one step of `child` in this stage.
        fn driver_command(&self, role: &str, child: &str) -> (PathBuf, Command) {
            let run_dir = self.0.join("run");
            let mut command = role_command(role);
            command.env(RUN_ENV, &run_dir).env(CHILD_ENV, child);
            (run_dir, command)
        }
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            // An ending process can hold a stream for a moment after its unit is gone.
            let removed = eventually(|| fs::remove_dir_all(&self.0).is_ok());
            assert!(removed || std::thread::panicking(), "remove stage");
        }
    }

    fn natural_end(child: &StepChild) -> ExitStatus {
        child.wait(PATIENCE).expect("wait").expect("ended child")
    }

    /// A reused identifier has another creation time.
    fn have_ended(processes: &[(u32, u64)]) -> bool {
        processes.iter().all(|&(pid, start_ticks)| {
            pid_live_from_proc(pid) != ProcessObservation::Alive { start_ticks }
        })
    }

    /// Wait for the first process alone, past the end of the unit.
    fn first_process_ends(child: &StepChild) {
        let ended = child.unit.wait(Some(PATIENCE)).expect("wait");
        assert_eq!(ended, Wait::Exited(0));
    }

    /// The first process ends by itself, and its descendant lives until the drop.
    /// ´claim:lifecycle:a-windows-step-ends-with-all-its-descendants´
    /// ´test:unit:descendants-end-with-the-windows-step´
    #[test]
    fn descendants_end_with_the_windows_step() {
        let stage = Stage::new("descendants");
        let child = stage.run(&mut role_command("tree"));
        first_process_ends(&child);
        let descendants = stage.descendants();
        drop(child);
        assert!(have_ended(&descendants));
    }

    /// The host ends the processes of a unit one after another, so each round can meet
    /// one that still ends. The first process is stopped, or has ended by itself.
    /// ´claim:lifecycle:a-reported-windows-end-covers-every-descendant´
    /// ´test:unit:a-reported-windows-end-covers-every-descendant´
    #[test]
    fn a_reported_windows_end_covers_every_descendant() {
        let own_end = ExitStatus::from_raw(0);
        for round in 0..15 {
            for (way, role) in [
                ("stop", "crowd-and-sleep"),
                ("stop-after-end", "crowd"),
                ("wait", "crowd"),
            ] {
                let stage = Stage::new(&format!("covers-{round}-{way}"));
                let mut child = stage.run(&mut role_command(role));
                let descendants = stage.descendants();
                if role == "crowd" {
                    first_process_ends(&child);
                }
                match way {
                    "stop" => assert_eq!(stop_child(&mut child, true), Ok(None)),
                    "wait" => assert_eq!(natural_end(&child), own_end),
                    _ => assert_eq!(stop_child(&mut child, true), Ok(Some(own_end))),
                }
                assert!(have_ended(&descendants), "round {round}, {way}");
            }
        }
    }

    /// ´claim:lifecycle:an-unconfirmed-windows-end-is-an-error-after-an-earlier-end-too´
    /// ´test:unit:an-unconfirmed-windows-end-is-no-stop´
    #[test]
    fn an_unconfirmed_windows_end_is_no_stop() {
        let stage = Stage::new("unconfirmed");
        for role in ["sleep", "end"] {
            let mut child = stage.run(&mut role_command(role));
            if role == "end" {
                first_process_ends(&child);
            }
            END_WITHHELD.set(true);
            let stopped = stop_child(&mut child, true);
            let waited = child.wait(PATIENCE);
            END_WITHHELD.set(false);
            let stopped = stopped.expect_err("unconfirmed stop");
            let waited = waited.expect_err("unconfirmed end").to_string();
            for error in [stopped, waited] {
                assert!(error.contains("is unconfirmed"), "{role}: {error}");
            }
        }
    }

    /// The report fails and names the cause; the backend is not asked to release what a
    /// process can still use, and the lock refuses a resume.
    /// ´claim:lifecycle:an-unconfirmed-windows-end-keeps-the-lock-and-the-resources´
    /// ´test:unit:an-unconfirmed-windows-end-keeps-the-step-locked´
    #[test]
    fn an_unconfirmed_windows_end_keeps_the_step_locked() {
        for (child, hard_budget, withheld) in [
            ("end", false, true),
            ("sleep", true, true),
            ("end", false, false),
        ] {
            let stage = Stage::new(&format!("withheld-{child}-{withheld}"));
            let run_dir = stage.0.join("run");
            let backend = StepBackend {
                child: child.to_owned(),
                hard_budget,
                isolated: true,
            };
            let budget = if hard_budget { "-t1" } else { "-t60" };
            RELEASED.set(0);
            END_WITHHELD.set(withheld);
            let result = run_backend(&run_dir, &backend, &[budget, "-nstep"]);
            END_WITHHELD.set(false);
            assert_eq!(result.status(), u8::from(withheld));
            assert_eq!(run_dir.join(LOCK_FILE).exists(), withheld);
            assert_eq!(RELEASED.get(), u32::from(!withheld));
            if withheld {
                assert!(published_report(&run_dir).contains(" verdict=FAILED "));
                let diagnostic = String::from_utf8_lossy(result.diagnostic().expect("cause"));
                assert!(diagnostic.contains("the step lock stays: "), "{diagnostic}");
                assert!(matches!(
                    recover(&run_dir),
                    Err(ResumeRefusal::LiveLock { pid: Some(pid), .. }) if pid == std::process::id()
                ));
            }
        }
    }

    /// A driver that asks and then sleeps takes a pause before it sees the end and one
    /// after it. One quick round is enough, because a loaded host only adds time.
    /// ´claim:lifecycle:a-windows-driver-waits-for-its-child-within-the-poll-pause´
    /// ´test:unit:a-windows-end-cuts-the-poll-pause-short´
    #[test]
    fn a_windows_end_cuts_the_poll_pause_short() {
        let stage = Stage::new("pause");
        let quick = (0..40).any(|round| {
            let run_dir = stage.0.join(format!("run-{round}"));
            let began = Instant::now();
            assert_eq!(run_step(&run_dir, String::from("end"), 60).status(), 0);
            began.elapsed() < Duration::from_secs(crate::POLL_SECONDS)
        });
        assert!(quick, "every step took a whole pause");
    }

    /// ´claim:lifecycle:a-windows-stop-grace-ends-with-the-step´
    /// ´test:unit:a-windows-stop-grace-ends-early-only-without-descendants´
    #[test]
    fn a_windows_stop_grace_ends_early_only_without_descendants() {
        let stage = Stage::new("grace");
        let ended = stage.run(&mut role_command("end"));
        let began = Instant::now();
        await_group_stop(&ended, PATIENCE * 4);
        assert!(began.elapsed() < PATIENCE * 4);

        let tree = stage.run(&mut role_command("tree"));
        first_process_ends(&tree);
        let grace = Duration::from_millis(500);
        let began = Instant::now();
        await_group_stop(&tree, grace);
        // The lower bound leaves room for the tick of the other clock.
        assert!(began.elapsed() >= Duration::from_millis(450));
        assert!(!have_ended(&stage.descendants()));
    }

    /// ´claim:lifecycle:a-windows-stop-names-its-own-kill-and-keeps-an-earlier-end´
    /// ´test:unit:a-windows-stop-distinguishes-its-kill-from-an-earlier-end´
    #[test]
    fn a_windows_stop_distinguishes_its_kill_from_an_earlier_end() {
        let stage = Stage::new("stop");
        let mut child = stage.run(&mut role_command("tree-and-sleep"));
        let descendants = stage.descendants();
        assert_eq!(child.wait(Duration::ZERO).expect("running child"), None);
        assert_eq!(stop_child(&mut child, true), Ok(None));
        assert!(have_ended(&descendants));
        assert_eq!(natural_end(&child), ExitStatus::from_raw(STOPPED));

        let mut faster = stage.run(&mut role_command("fail"));
        let status = natural_end(&faster);
        assert_eq!(status, ExitStatus::from_raw(PANICKED));
        assert_eq!(stop_child(&mut faster, true), Ok(Some(status)));
    }

    /// A console break needs a shared console, so a first child measures whether
    /// this session has one, and the driver's request to a second must agree.
    /// ´claim:lifecycle:a-windows-stop-request-is-answered-or-refused-by-name´
    /// ´test:unit:a-windows-stop-request-is-answered-or-refused-by-name´
    #[test]
    fn a_windows_stop_request_is_answered_or_refused_by_name() {
        const REFUSED: &str =
            "host-unsupported: lane-lifecycle requires a console shared with the child";
        let running = |label: &str| {
            let stage = Stage::new(label);
            let child = stage.run(&mut role_command("tree-and-sleep"));
            // The report shows that the child is up and can take a break.
            stage.descendants();
            (stage, child)
        };
        let (_probe_stage, probe) = running("probe");
        let path = probe.unit.request_stop().expect("measured path");
        let (_stage, mut child) = running("request");
        let answer = request_group_stop(&child);
        match path {
            StopRequest::ConsoleBreakOnly => {
                answer.expect("sent break");
                assert_eq!(natural_end(&child), ExitStatus::from_raw(BROKEN_OFF));
                assert_eq!(stop_child(&mut child, true), Ok(None));
            }
            StopRequest::NoPath => {
                assert_eq!(answer.expect_err("no console").to_string(), REFUSED);
                assert_eq!(child.wait(Duration::ZERO).expect("running child"), None);
                assert_eq!(stop_child(&mut child, true), Ok(None));
            }
            StopRequest::EventSet => panic!("a step child has no stop event"),
        }
        // The refusal holds in a session with a console, too.
        assert_eq!(
            stop_answer(StopRequest::NoPath)
                .expect_err("no path")
                .to_string(),
            REFUSED
        );
    }

    /// The open child handle keeps the ended child's identifier from being reused. A lock
    /// that records another creation time names an earlier process of this identifier.
    /// ´claim:lifecycle:a-windows-lock-holder-is-dead-only-when-it-has-ended´
    /// ´test:unit:a-windows-lock-holder-is-dead-only-when-it-has-ended´
    #[test]
    fn a_windows_lock_holder_is_dead_only_when_it_has_ended() {
        let stage = Stage::new("holder");
        let lock = Path::new("lock");
        let mut live = stage.run(&mut role_command("sleep"));
        let stamped = lock_identity(live.id());
        assert!(stamped.contains(':'), "{stamped}");
        for holder in [live.id().to_string(), stamped.clone()] {
            assert!(matches!(
                confirm_abandoned(lock, holder.as_bytes()),
                Err(ResumeRefusal::LiveLock { pid: Some(pid), .. }) if pid == live.id()
            ));
        }
        // The host would open the same process for this neighboring number.
        let neighbor = (live.id() + 1).to_string();
        for abandoned in [neighbor, format!("{}:1", live.id())] {
            assert!(confirm_abandoned(lock, abandoned.as_bytes()).is_ok());
        }
        stop_child(&mut live, true).expect("stop");
        for ended in [live.id().to_string(), stamped] {
            assert!(confirm_abandoned(lock, ended.as_bytes()).is_ok());
        }
    }

    /// ´claim:lifecycle:a-windows-driver-records-one-stop-request´
    /// ´test:unit:a-windows-driver-records-its-stop-event-by-name´
    #[test]
    fn a_windows_driver_records_its_stop_event_by_name() {
        let stage = Stage::new("driver");
        let driver = start_driver(&stage.0, &mut role_command("driver"), true);
        reported(&stage.0.join("events"), "[ready]");
        for _ in 0..2 {
            assert_eq!(
                driver.request_stop().expect("request"),
                StopRequest::EventSet
            );
        }
        assert_eq!(driver.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));

        for role in ["console", "unwatched"] {
            let other = stage.run(&mut role_command(role));
            assert!(natural_end(&other).success(), "{role}");
        }
    }

    /// ´claim:lifecycle:a-stop-request-ends-the-wait-of-a-windows-driver-for-a-held-file´
    /// ´test:unit:a-windows-stop-request-ends-the-wait-for-a-held-file´
    #[test]
    fn a_windows_stop_request_ends_the_wait_for_a_held_file() {
        let stage = Stage::new("held-writer");
        let (path, mut command) = stage.driver_command("held-writer", "");
        fs::write(&path, b"old").expect("old content");
        let driver = start_driver(&stage.0, &mut command, true);
        reported(&stage.0.join("events"), "[ready]");
        assert_eq!(
            driver.wait(Some(Duration::from_secs(3))).expect("wait"),
            Wait::DeadlineReached,
            "the driver waits for the file"
        );
        assert_eq!(
            driver.request_stop().expect("request"),
            StopRequest::EventSet
        );
        assert_eq!(driver.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));
    }

    /// The child writes its last turn while the context record is held, and ends.
    /// ´claim:lifecycle:a-held-context-record-fails-no-finished-windows-step´
    /// ´test:unit:a-finished-windows-step-waits-for-its-held-context-record´
    #[test]
    fn a_finished_windows_step_waits_for_its_held_context_record() {
        let stage = Stage::new("held-context");
        let run_dir = stage.0.join("run");
        let record = run_dir.join(crate::CONTEXT_FILE);
        let step = std::thread::spawn({
            let run_dir = run_dir.clone();
            move || {
                let result = run_step(&run_dir, String::from("until-released"), 60);
                (result.status(), TURN_LIMITS.take())
            }
        });
        assert!(eventually(|| record.exists()));
        let holder = excluding_holder(&record);
        release(&run_dir);
        std::thread::sleep(Duration::from_secs(6));
        assert!(!step.is_finished(), "the driver waits for the record");
        assert!(!run_dir.join("run-report.txt").exists());
        drop(holder);
        let (status, mut limits) = step.join().expect("driver");
        assert_eq!(status, 0);
        assert_eq!(limits.pop(), Some(crate::DRIVER_HOLD_LIMIT));
        assert!(limits.iter().all(Duration::is_zero), "{limits:?}");
        let report = published_report(&run_dir);
        assert!(report.contains(" exit=0 "), "{report}");
        let turns = fs::read_to_string(&record).expect("context record");
        assert_eq!(turns.lines().count(), 2, "{turns}");
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// A writer failed after half of the record, and the file is held when it tries again.
    /// Outside a driver the attempt ends after the brief wait, and in a driver it outlasts
    /// the same hold.
    /// ´claim:lifecycle:a-held-partial-windows-record-is-kept-and-repaired-later´
    /// ´test:unit:a-held-partial-windows-record-is-kept-and-repaired-later´
    #[test]
    fn a_held_partial_windows_record_is_kept_and_repaired_later() {
        let stage = Stage::new("held-partial");
        let events = stage.0.join("events.jsonl");
        let record = stage.0.join(crate::CONTEXT_FILE);
        fs::write(&events, "[ready] [end]\n").expect("one turn");
        let backend = StepBackend {
            child: String::new(),
            hard_budget: false,
            isolated: true,
        };
        let mut tracker = ContextTracker::new(0);
        tracker
            .observe_with(&backend, &events, &stage.0, |path, bytes| {
                fs::write(path, &bytes[..bytes.len() / 2])?;
                Err(io::Error::other("injected failure"))
            })
            .expect_err("partial write");
        let partial = fs::read(&record).expect("partial record");
        assert!(!partial.is_empty() && !partial.ends_with(b"\n"));

        let holder = excluding_holder(&record);
        let began = Instant::now();
        let error = tracker
            .observe_durable(&backend, &events, &stage.0)
            .expect_err("held record");
        assert!(began.elapsed() >= crate::BRIEF_HOLD_LIMIT);
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(fs::read(&record).expect("kept record"), partial);
        assert_eq!(tracker.offset, 0);

        let hold = crate::BRIEF_HOLD_LIMIT + Duration::from_secs(3);
        let began = Instant::now();
        let release = std::thread::spawn(move || {
            std::thread::sleep(hold);
            drop(holder);
        });
        outlasting_holds(|| tracker.observe_durable(&backend, &events, &stage.0))
            .expect("repaired record");
        assert!(began.elapsed() >= hold);
        release.join().expect("end of the hold");
        let turns = fs::read_to_string(&record).expect("whole record");
        assert_eq!(turns.lines().count(), 1, "{turns}");
        assert!(turns.ends_with('\n'), "{turns}");
    }

    /// ´claim:lifecycle:a-windows-step-without-its-settings-evidence-starts-no-child´
    /// ´test:unit:a-windows-step-without-its-settings-evidence-starts-no-child´
    #[test]
    fn a_windows_step_without_its_settings_evidence_starts_no_child() {
        let stage = Stage::new("blocked-evidence");
        let run_dir = stage.0.join("run");
        let result = run_step(&run_dir, String::from(EVIDENCE_BLOCKED), 60);
        assert_eq!(result.status(), 1);
        let diagnostic = String::from_utf8_lossy(result.stderr_diagnostic().expect("refusal"));
        assert!(
            diagnostic.starts_with("step-lane: settings-evidence: "),
            "{diagnostic}"
        );
        assert!(published_report(&run_dir).contains(" verdict=FAILED "));
        let events = fs::read(run_dir.join("events.jsonl")).expect("events");
        assert_eq!(events, b"", "no child wrote");
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// The hold outlasts the brief wait of both writes before the start. The observation is
    /// lost, and the policy that the step requires is written after the hold.
    /// ´claim:lifecycle:a-hold-on-its-required-settings-evidence-fails-no-windows-step´
    /// ´test:unit:a-windows-step-waits-for-its-held-settings-evidence´
    #[test]
    fn a_windows_step_waits_for_its_held_settings_evidence() {
        let stage = Stage::new("held-evidence");
        let run_dir = stage.0.join("run");
        let began = Instant::now();
        let result = run_step(&run_dir, String::from(EVIDENCE_HELD), 60);
        assert!(began.elapsed() >= EVIDENCE_HOLD);
        assert_eq!(result.status(), 0, "{}", published_report(&run_dir));
        let bytes = fs::read(run_dir.join("backend-settings.json")).expect("evidence");
        let evidence: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON evidence");
        assert_eq!(evidence["step_policy"]["name"], "step");
        assert!(evidence.get("charter_observation").is_none(), "{evidence}");
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// Each of the two writes gives up after its own brief wait, and the child starts.
    /// ´claim:lifecycle:held-optional-evidence-costs-a-windows-step-two-brief-waits´
    /// ´test:unit:held-optional-evidence-costs-a-windows-step-two-brief-waits´
    #[test]
    fn held_optional_evidence_costs_a_windows_step_two_brief_waits() {
        let stage = Stage::new("held-boxed-evidence");
        let run_dir = stage.0.join("run");
        let began = Instant::now();
        let result = run_step(&run_dir, String::from(BOXED_EVIDENCE_HELD), 60);
        let elapsed = began.elapsed();
        assert_eq!(result.status(), 0, "{}", published_report(&run_dir));
        assert!(elapsed >= crate::BRIEF_HOLD_LIMIT * 2, "{elapsed:?}");
        assert!(
            elapsed < crate::BRIEF_HOLD_LIMIT * 2 + PATIENCE,
            "{elapsed:?}"
        );
        let evidence = fs::read(run_dir.join("backend-settings.json")).expect("evidence");
        assert_eq!(evidence, b"{}");
    }

    /// ´claim:lifecycle:a-stop-during-the-wait-for-required-windows-evidence-is-the-cause´
    /// ´test:unit:a-windows-stop-request-ends-the-wait-for-held-settings-evidence´
    #[test]
    fn a_windows_stop_request_ends_the_wait_for_held_settings_evidence() {
        let stage = Stage::new("stopped-evidence");
        let (run_dir, mut command) = stage.driver_command("step", EVIDENCE_HELD);
        let driver = start_driver(&stage.0, &mut command, true);
        let evidence = run_dir.join("backend-settings.json");
        assert!(eventually(|| evidence.exists()));
        assert_eq!(
            driver.request_stop().expect("request"),
            StopRequest::EventSet
        );
        assert_eq!(driver.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));
        let report = published_report(&run_dir);
        assert!(report.contains(" verdict=FAILED "), "{report}");
        assert!(
            report.contains(" cause=driver-signal-stop-request"),
            "{report}"
        );
        let events = fs::read(run_dir.join("events.jsonl")).expect("events");
        assert_eq!(events, b"", "no child wrote");
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// The failing child is the control: the same evidence is its cause.
    /// ´claim:lifecycle:a-zero-windows-exit-with-a-terminal-error-has-no-attempt-wall´
    /// ´test:unit:a-zero-windows-exit-with-a-terminal-error-omits-the-attempt-wall´
    #[test]
    fn a_zero_windows_exit_with_a_terminal_error_omits_the_attempt_wall() {
        for (child, walled) in [(WALL_AND_ERROR, false), (WALL_AND_ERROR_FAILING, true)] {
            let stage = Stage::new(child);
            let run_dir = stage.0.join("run");
            let result = run_step(&run_dir, String::from(child), 60);
            assert_eq!(result.status(), 1, "{child}");
            let report = published_report(&run_dir);
            assert!(report.contains(" verdict=FAILED "), "{report}");
            assert_eq!(report.contains(" cause=attempt-wall "), walled, "{report}");
            assert!(run_dir.join(".attempt-end").exists());
        }
    }
    /// The context record and the monitor stay held until the step has ended.
    /// ´claim:lifecycle:a-held-record-delays-no-hard-windows-budget´
    /// ´test:unit:a-held-record-delays-no-hard-windows-budget´
    #[test]
    fn a_held_record_delays_no_hard_windows_budget() {
        let stage = Stage::new("held-budget");
        let run_dir = stage.0.join("run");
        let record = run_dir.join(crate::CONTEXT_FILE);
        let step = std::thread::spawn({
            let run_dir = run_dir.clone();
            move || {
                let backend = StepBackend {
                    child: String::from("until-released-and-sleep"),
                    hard_budget: true,
                    isolated: true,
                };
                let result = run_backend(&run_dir, &backend, &["-t20", "-nstep"]);
                (result.status(), TURN_LIMITS.take())
            }
        });
        let mut monitor = None;
        assert!(eventually(|| {
            monitor = fs::read_dir(&run_dir)
                .into_iter()
                .flatten()
                .filter_map(|entry| Some(entry.ok()?.path()))
                .find(|path| {
                    let name = path.file_name().and_then(OsStr::to_str);
                    name.is_some_and(|name| name.starts_with(crate::MONITOR_FILE_PREFIX))
                });
            record.exists() && monitor.is_some()
        }));
        let _holders = [record, monitor.expect("monitor")].map(|path| excluding_holder(&path));
        release(&run_dir);
        // The budget and the brief wait for the last record fall into this time.
        assert!((0..4).any(|_| eventually(|| step.is_finished())));
        let (status, mut limits) = step.join().expect("driver");
        assert_eq!(status, 1);
        assert_eq!(limits.pop(), Some(crate::BRIEF_HOLD_LIMIT));
        assert!(
            limits.len() > 1 && limits.iter().all(Duration::is_zero),
            "{limits:?}"
        );
        assert!(published_report(&run_dir).contains(" verdict=FAILED "));
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// The record stays held until the driver has ended.
    /// ´claim:lifecycle:a-held-record-delays-no-stop-of-a-windows-step´
    /// ´test:unit:a-held-record-delays-no-stop-of-a-windows-step´
    #[test]
    fn a_held_record_delays_no_stop_of_a_windows_step() {
        let stage = Stage::new("held-stop");
        let (run_dir, mut command) = stage.driver_command("step", "until-released-and-sleep");
        let driver = start_driver(&stage.0, &mut command, true);
        let record = run_dir.join(crate::CONTEXT_FILE);
        assert!(eventually(|| record.exists()));
        let _holder = excluding_holder(&record);
        release(&run_dir);
        assert!(eventually(|| {
            let events = fs::read_to_string(run_dir.join("events.jsonl")).unwrap_or_default();
            events.matches("[ready] [end]").count() == 2
        }));
        assert_eq!(
            driver.request_stop().expect("request"),
            StopRequest::EventSet
        );
        assert_eq!(driver.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));
        assert!(published_report(&run_dir).contains(" verdict=FAILED "));
        let turns = fs::read_to_string(&record).expect("context record");
        assert_eq!(turns.lines().count(), 1, "{turns}");
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// Two resumes meet the same dead lock while the record that its recovery replaces is
    /// held. Neither may act on its finding after the hold, when the other can have taken
    /// the directory over.
    /// ´claim:lifecycle:a-windows-recovery-without-a-lock-waits-for-no-holder´
    /// ´test:unit:windows-resumes-refuse-a-held-record-without-waiting´
    #[test]
    fn windows_resumes_refuse_a_held_record_without_waiting() {
        let stage = Stage::new("held-resume");
        let run_dir = stage.0.join("run");
        fs::create_dir(&run_dir).expect("run directory");
        let lock = format!("{DEAD_LOCK_PID}\n");
        for (name, bytes) in [
            (LOCK_FILE, lock.as_str()),
            (".step-name", "step\n"),
            (".event-start", "0\n"),
            ("events.jsonl", "[ready] [end]\n"),
            (crate::CONTEXT_FILE, ""),
        ] {
            fs::write(run_dir.join(name), bytes).expect("step record");
        }
        let record = run_dir.join(crate::CONTEXT_FILE);
        let resume = |run_dir: &Path| {
            let backend = StepBackend {
                child: String::new(),
                hard_budget: false,
                isolated: true,
            };
            let mut arguments = ["-t60", "-nsecond", "-rsession", "-d"]
                .map(OsString::from)
                .to_vec();
            arguments.extend([run_dir.into(), OsString::from("prompt")]);
            let mut config = parse_arguments(&arguments).expect("resume arguments");
            let answer = validate_resume(&backend, &mut config)
                .map(|()| config.crash_recovery)
                .map_err(|error| error.resume_refusal);
            (answer, TURN_LIMITS.take())
        };

        let holder = excluding_holder(&record);
        let resumes = [(); 2].map(|()| {
            let run_dir = run_dir.clone();
            std::thread::spawn(move || resume(&run_dir))
        });
        assert!(eventually(|| resumes
            .iter()
            .all(std::thread::JoinHandle::is_finished)));
        for resumed in resumes {
            let (answer, limits) = resumed.join().expect("resume");
            assert!(
                matches!(answer, Err(Some(ResumeRefusal::ContextRecord(_)))),
                "{answer:?}"
            );
            assert_eq!(limits, [Duration::ZERO]);
        }
        assert_eq!(
            fs::read_to_string(run_dir.join(LOCK_FILE)).expect("kept lock"),
            lock
        );
        assert!(!run_dir.join("run-report.txt").exists());
        assert_eq!(fs::read(&record).expect("kept record"), b"");

        // Control: the same lock is recovered once the hold has ended. The host can hold the
        // record as well, and a refused resume is repeated by its caller.
        drop(holder);
        let began = Instant::now();
        let recovered = loop {
            match resume(&run_dir).0 {
                Err(Some(ResumeRefusal::ContextRecord(cause)))
                    if cause.contains("holds the object")
                        && began.elapsed() < crate::DRIVER_HOLD_LIMIT =>
                {
                    std::thread::sleep(Duration::from_secs(1));
                }
                answer => break answer,
            }
        };
        assert!(
            matches!(
                &recovered,
                Ok(Some(CrashRecovery::Crashed { pid, .. })) if *pid == DEAD_LOCK_PID
            ),
            "{recovered:?}"
        );
        assert!(!run_dir.join(LOCK_FILE).exists());
        assert_resumes(&run_dir);
    }

    /// The intermediate role gets a console from its unit even in a session without one,
    /// so its request always has a path to the driver.
    /// ´claim:lifecycle:a-console-break-settles-a-windows-step´
    /// ´test:unit:a-console-break-settles-a-windows-step´
    #[test]
    fn a_console_break_settles_a_windows_step() {
        let stage = Stage::new("break");
        let (run_dir, mut command) = stage.driver_command("asker", "tree-and-sleep");
        let asker = stage.run(&mut command);
        let descendants = live_descendants(&run_dir.join("events.jsonl"));
        assert!(natural_end(&asker).success());
        let report = published_report(&run_dir);
        assert!(report.contains(" verdict=FAILED "), "{report}");
        assert!(
            report.contains(" cause=driver-signal-console-break"),
            "{report}"
        );
        assert!(!run_dir.join(LOCK_FILE).exists());
        assert!(have_ended(&descendants));
    }

    /// The step ends only after its driver's starter has, so the loss falls inside it.
    /// ´claim:lifecycle:a-windows-report-names-a-parent-that-ended-during-the-step´
    /// ´test:unit:a-windows-report-names-the-loss-of-its-parent´
    #[test]
    fn a_windows_report_names_the_loss_of_its_parent() {
        let stage = Stage::new("parent");
        let (run_dir, mut command) = stage.driver_command("starter", "until-released");
        let starter = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("starter");
        assert!(starter.success());
        assert!(run_dir.join(LOCK_FILE).exists(), "the step still runs");
        release(&run_dir);
        assert!(eventually(|| !run_dir.join(LOCK_FILE).exists()));
        let report = published_report(&run_dir);
        assert!(report.contains(" verdict=ok "), "{report}");
        assert!(report.contains(" cause=parent-loss"), "{report}");
    }

    /// The driver begins its step only after its starter has ended, so nothing was lost
    /// during the step and a failed child keeps its own cause.
    /// ´claim:lifecycle:a-parent-that-ended-before-a-windows-step-hides-no-cause´
    /// ´test:unit:a-parent-gone-before-a-windows-step-is-no-cause´
    #[test]
    fn a_parent_gone_before_a_windows_step_is_no_cause() {
        for (child, verdict, cause) in [
            ("end", " verdict=ok ", None),
            (
                "fail",
                " verdict=FAILED ",
                Some(
                    "client-ended-without-turn-result client_status=runtime-exit-101 client_cause=see-stderr model=unknown",
                ),
            ),
        ] {
            let stage = Stage::new(&format!("parent-gone-{child}"));
            let (run_dir, mut command) = stage.driver_command("leaving-starter", child);
            let starter = command
                .env(RELEASE_ENV, stage.0.join("release"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("starter");
            assert!(starter.success());
            assert!(!run_dir.exists(), "the step has not begun");
            release(&stage.0);
            assert!(eventually(
                || run_dir.join("run-report.txt").exists() && !run_dir.join(LOCK_FILE).exists()
            ));
            let report = published_report(&run_dir);
            assert!(report.contains(verdict), "{report}");
            let named = report
                .trim_end()
                .split_once(" cause=")
                .map(|(_, rest)| rest);
            assert_eq!(named, cause, "{report}");
        }
    }

    /// ´claim:lifecycle:an-open-windows-step-leaves-its-descendants-running´
    /// ´test:unit:an-open-windows-step-leaves-its-descendants-running´
    #[test]
    fn an_open_windows_step_leaves_its_descendants_running() {
        let stage = Stage::new("open");
        let run_dir = stage.0.join("run");
        let backend = StepBackend {
            child: String::from("open-tree"),
            hard_budget: false,
            isolated: false,
        };
        let result = run_backend(&run_dir, &backend, &["-t60", "-nstep"]);
        assert_eq!(result.status(), 0, "{}", published_report(&run_dir));
        assert!(!run_dir.join(LOCK_FILE).exists());
        let descendants = live_descendants(&run_dir.join("events.jsonl"));
        release(&run_dir);
        assert!(eventually(|| have_ended(&descendants)));
    }

    /// ´claim:lifecycle:an-open-windows-stop-ends-the-child-alone´
    /// ´test:unit:an-open-windows-stop-ends-the-child-alone´
    #[test]
    fn an_open_windows_stop_ends_the_child_alone() {
        let stage = Stage::new("open-stop");
        let mut command = role_command("open-tree-and-sleep");
        command.env(RELEASE_ENV, stage.0.join("release"));
        let mut child = stage.start(&mut command, false).expect("child start");
        let descendants = stage.descendants();
        assert_eq!(stop_child(&mut child, false), Ok(None));
        assert_eq!(natural_end(&child), ExitStatus::from_raw(STOPPED));
        drop(child);
        assert_eq!(stage.descendants(), descendants, "each one still runs");
        release(&stage.0);
        assert!(eventually(|| have_ended(&descendants)));

        let mut faster = stage
            .start(&mut role_command("fail"), false)
            .expect("child start");
        let status = natural_end(&faster);
        assert_eq!(status, ExitStatus::from_raw(PANICKED));
        assert_eq!(stop_child(&mut faster, false), Ok(Some(status)));
    }

    /// As under Unix, the child runs on and keeps its step from being recovered.
    /// The driver names its child in the new lock without waiting, so a round in which the
    /// host holds that lock is repeated with files of its own.
    /// ´claim:lifecycle:an-open-windows-child-outlives-its-killed-driver´
    /// ´test:unit:an-open-windows-child-outlives-its-killed-driver´
    #[test]
    fn an_open_windows_child_outlives_its_killed_driver() {
        let named = (0..3).any(|round| {
            let stage = Stage::new(&format!("open-killed-{round}"));
            let (run_dir, mut command) = stage.driver_command("open-step", "until-released");
            let mut driver = command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("driver");
            let events = run_dir.join("events.jsonl");
            reported(&events, "[ready]");
            let lock = || fs::read_to_string(run_dir.join(LOCK_FILE)).unwrap_or_default();
            let named = eventually(|| lock().lines().count() == 2);
            let child = crate::parse_lock(lock().as_bytes()).and_then(|(_, child)| child);
            driver.kill().expect("hard end");
            driver.wait().expect("ended driver");
            if !named {
                release(&run_dir);
                // The child must see the release before the stage goes.
                assert!(eventually(|| {
                    let text = fs::read_to_string(&events).unwrap_or_default();
                    text.matches("[ready] [end]").count() == 2
                }));
                return false;
            }
            assert!(child.is_some());
            assert!(matches!(
                recover(&run_dir),
                Err(ResumeRefusal::LiveLock { pid, .. }) if pid == child
            ));
            release(&run_dir);
            assert!(eventually(|| !matches!(
                recover(&run_dir),
                Err(ResumeRefusal::LiveLock { .. })
            )));
            assert!(published_report(&run_dir).contains(" verdict=CRASHED-HOST-EXIT "));
            true
        });
        assert!(named, "no lock named its child");
    }

    /// The driver names its child in the new lock without waiting, so a round in which the
    /// host holds that lock is repeated with files of its own.
    /// ´claim:lifecycle:a-windows-step-settles-its-directory-and-leaves-no-descendant´
    /// ´test:unit:a-finished-windows-step-settles-its-run-directory´
    #[test]
    fn a_finished_windows_step_settles_its_run_directory() {
        let named = (0..3).any(|round| {
            let stage = Stage::new(&format!("finished-{round}"));
            let run_dir = stage.0.join("run");
            let result = run_step(&run_dir, String::from("tree"), 60);
            let report = published_report(&run_dir);
            assert_eq!(result.status(), 0, "{report}");
            assert_eq!(result.report(), report.as_bytes());
            assert!(report.contains(" verdict=ok "), "{report}");
            // The process that started this test program still runs.
            assert!(!report.contains(" cause="), "{report}");
            assert!(!run_dir.join(LOCK_FILE).exists());
            let finished = fs::read(run_dir.join(".finished-step.json")).expect("finished step");
            let finished: serde_json::Value = serde_json::from_slice(&finished).expect("record");
            assert_eq!(finished["pid"], std::process::id());
            assert!(finished["monitor"].is_string());
            let child = &finished["child"];
            assert!(child.is_number() || child.is_null(), "{child}");
            for descendant in reported_descendants(&run_dir.join("events.jsonl")) {
                assert_eq!(pid_live_from_proc(descendant), ProcessObservation::Dead);
            }
            assert_resumes(&run_dir);
            child.is_number()
        });
        assert!(named, "no lock named its child");
    }

    /// The budget is a reporting threshold here, so the child ends by itself.
    /// ´claim:lifecycle:a-late-windows-success-is-over-budget-with-status-zero´
    /// ´test:unit:a-late-windows-success-is-over-budget-with-status-zero´
    #[test]
    fn a_late_windows_success_is_over_budget_with_status_zero() {
        let stage = Stage::new("late");
        let run_dir = stage.0.join("run");
        let result = run_step(&run_dir, String::from("outlast-budget"), 1);
        let report = published_report(&run_dir);
        assert_eq!(result.status(), 0, "{report}");
        assert!(report.contains(" exit=0 "), "{report}");
        assert!(report.contains(" verdict=OVER-BUDGET "), "{report}");
        assert!(!run_dir.join(LOCK_FILE).exists());
    }

    /// ´claim:lifecycle:an-occupied-named-windows-run-is-refused-unchanged´
    /// ´test:unit:an-occupied-named-windows-run-is-refused-unchanged´
    #[test]
    fn an_occupied_named_windows_run_is_refused_unchanged() {
        let stage = Stage::new("occupied");
        let run_dir = stage.0.join("run");
        fs::create_dir(&run_dir).expect("occupied directory");
        fs::write(run_dir.join("kept"), b"kept").expect("prior file");
        let names = |directory: &Path| {
            let mut names = fs::read_dir(directory)
                .expect("listing")
                .map(|entry| entry.expect("entry").file_name())
                .collect::<Vec<_>>();
            names.sort_unstable();
            names
        };
        let result = run_step(&run_dir, String::from("end"), 60);
        assert_eq!(result.status(), 2);
        assert_eq!(
            result.stderr_diagnostic(),
            Some(b"step-lane: run_dir_exists: directory exists\n".as_slice())
        );
        assert_eq!(names(&run_dir), ["kept"]);
        assert_eq!(fs::read(run_dir.join("kept")).expect("prior file"), b"kept");
        assert_eq!(names(&stage.0), ["input", "run"], "no suffix was tried");
    }

    /// The budget leaves the tree time to start before the step ends it.
    /// ´claim:lifecycle:a-hard-windows-budget-ends-the-child-and-its-descendants´
    /// ´test:unit:a-hard-windows-budget-ends-the-whole-step´
    #[test]
    fn a_hard_windows_budget_ends_the_whole_step() {
        let stage = Stage::new("budget");
        let run_dir = stage.0.join("run");
        let backend = StepBackend {
            child: String::from("tree-and-sleep"),
            hard_budget: true,
            isolated: true,
        };
        let result = run_backend(&run_dir, &backend, &["-t10", "-nstep"]);
        assert_eq!(result.status(), 1);
        let diagnostic = String::from_utf8_lossy(result.diagnostic().expect("diagnostic"));
        assert!(diagnostic.contains("claude-custody-budget"), "{diagnostic}");
        assert!(published_report(&run_dir).contains(" verdict=FAILED "));
        assert!(!run_dir.join(LOCK_FILE).exists());
        for descendant in reported_descendants(&run_dir.join("events.jsonl")) {
            assert_eq!(pid_live_from_proc(descendant), ProcessObservation::Dead);
        }
    }

    /// ´claim:lifecycle:a-stopped-windows-driver-settles-its-step´
    /// ´test:unit:a-stopped-windows-driver-reports-the-request-or-the-reached-result´
    #[test]
    fn a_stopped_windows_driver_reports_the_request_or_the_reached_result() {
        for (child, mark, settled) in [
            (
                "tree-and-sleep",
                "[descendant]",
                [" verdict=FAILED ", " cause=driver-signal-stop-request"],
            ),
            ("result-and-sleep", "[result]", [" exit=0 ", " verdict=ok "]),
        ] {
            let stage = Stage::new(child);
            let (run_dir, mut command) = stage.driver_command("step", child);
            let driver = start_driver(&stage.0, &mut command, true);
            let events = run_dir.join("events.jsonl");
            reported(&events, mark);
            let descendants = if child == "tree-and-sleep" {
                live_descendants(&events)
            } else {
                Vec::new()
            };
            // A live driver holds its lock against a recovery.
            assert!(matches!(
                recover(&run_dir),
                Err(ResumeRefusal::LiveLock { pid: Some(pid), .. }) if pid == driver.process_id()
            ));
            assert_eq!(
                driver.request_stop().expect("request"),
                StopRequest::EventSet
            );
            assert_eq!(driver.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));
            let report = published_report(&run_dir);
            assert!(settled.iter().all(|part| report.contains(part)), "{report}");
            assert!(!run_dir.join(LOCK_FILE).exists());
            assert!(have_ended(&descendants));
        }
    }

    /// Only the driver is ended here; its unit must end the child and the tree.
    /// ´claim:lifecycle:a-killed-windows-driver-leaves-a-recoverable-step´
    /// ´test:unit:a-killed-windows-driver-leaves-a-recoverable-step´
    #[test]
    fn a_killed_windows_driver_leaves_a_recoverable_step() {
        for (child, mark) in [
            ("tree-and-sleep", "[descendant]"),
            ("result-and-sleep", "[result]"),
        ] {
            let stage = Stage::new(&format!("killed-{child}"));
            let (run_dir, mut command) = stage.driver_command("step", child);
            let mut driver = command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("driver");
            let events = run_dir.join("events.jsonl");
            reported(&events, mark);
            let descendants = if child == "tree-and-sleep" {
                live_descendants(&events)
            } else {
                Vec::new()
            };
            driver.kill().expect("hard end");
            driver.wait().expect("ended driver");
            assert!(run_dir.join(LOCK_FILE).exists());
            // Nobody confirms the end of the unit after its driver.
            assert!(eventually(|| have_ended(&descendants)));

            // The child named in the lock can be observed for a moment longer.
            let mut recovery = recover(&run_dir);
            eventually(|| {
                let live = matches!(recovery, Err(ResumeRefusal::LiveLock { .. }));
                if live {
                    recovery = recover(&run_dir);
                }
                !live
            });
            let report = published_report(&run_dir);
            if child == "tree-and-sleep" {
                assert!(
                    matches!(&recovery, Ok(Some(CrashRecovery::Crashed { pid, .. })) if *pid == driver.id()),
                    "{recovery:?}"
                );
                assert!(report.contains(" verdict=CRASHED-HOST-EXIT "), "{report}");
            } else {
                assert!(
                    matches!(&recovery, Ok(Some(CrashRecovery::Reconstructed { pid, .. })) if *pid == driver.id()),
                    "{recovery:?}"
                );
                assert!(report.contains(" verdict=ok "), "{report}");
                assert_eq!(
                    fs::read(run_dir.join("last-message.txt")).expect("message"),
                    b"answer"
                );
            }
            assert!(!run_dir.join(LOCK_FILE).exists());
            assert_resumes(&run_dir);
        }
    }

    /// The driver in the lock is dead throughout, so only its child decides.
    /// ´claim:lifecycle:a-live-windows-child-of-a-dead-driver-refuses-recovery´
    /// ´test:unit:a-live-windows-child-of-a-dead-driver-refuses-recovery´
    #[test]
    fn a_live_windows_child_of_a_dead_driver_refuses_recovery() {
        let stage = Stage::new("live-child");
        let run_dir = stage.0.join("run");
        fs::create_dir(&run_dir).expect("run directory");
        let mut child = stage.run(&mut role_command("sleep"));
        let lock = format!("{DEAD_LOCK_PID}\n{}\n", child.id());
        fs::write(run_dir.join(LOCK_FILE), &lock).expect("lock");
        for (name, bytes) in [
            (".step-name", "step\n"),
            (".event-start", "0\n"),
            ("events.jsonl", "{}\n"),
        ] {
            fs::write(run_dir.join(name), bytes).expect("step record");
        }
        assert!(matches!(
            recover(&run_dir),
            Err(ResumeRefusal::LiveLock { pid: Some(pid), .. }) if pid == child.id()
        ));
        assert_eq!(
            fs::read_to_string(run_dir.join(LOCK_FILE)).expect("kept lock"),
            lock
        );
        assert!(!run_dir.join("run-report.txt").exists());

        // Control: the same lock is recovered once the child has ended.
        stop_child(&mut child, true).expect("stop");
        assert!(matches!(
            recover(&run_dir),
            Ok(Some(CrashRecovery::Crashed { pid, .. })) if pid == DEAD_LOCK_PID
        ));
        assert!(published_report(&run_dir).contains(" verdict=CRASHED-HOST-EXIT "));
        assert!(!run_dir.join(LOCK_FILE).exists());
        assert_resumes(&run_dir);
    }

    /// The same role fails when the environment is inherited.
    /// ´claim:lifecycle:a-cleared-environment-reaches-no-windows-child´
    /// ´test:unit:a-cleared-environment-reaches-no-windows-child´
    #[test]
    fn a_cleared_environment_reaches_no_windows_child() {
        assert!(std::env::var_os(INHERITED).is_some(), "session variable");
        let stage = Stage::new("cleared");
        let mut command = role_command("cleared");
        let inheriting = stage.run(&mut command);
        assert_eq!(natural_end(&inheriting), ExitStatus::from_raw(PANICKED));
        clear_environment(&mut command, "cleared");
        assert!(natural_end(&stage.run(&mut command)).success());
    }

    /// ´claim:lifecycle:a-windows-child-environment-follows-its-command´
    /// ´test:unit:a-windows-child-environment-follows-its-command´
    #[test]
    fn a_windows_child_environment_follows_its_command() {
        let entry = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        let driver = || {
            [
                entry("Kept", "driver"),
                entry("Replaced", "driver"),
                entry("Removed", "driver"),
                entry(STOP_EVENT_ENV, "77"),
                entry(INHERITED_ENV, "78"),
            ]
        };
        let mut command = command(Path::new("program"));
        command.env("REPLACED", "step").env_remove("removed");
        assert_eq!(
            child_environment(&mut command, driver()).expect("inheriting"),
            [entry("Kept", "driver"), entry("Replaced", "step")]
        );
        command.env_clear().env("Own", "step").env_remove("Kept");
        assert_eq!(
            child_environment(&mut command, driver()).expect("cleared"),
            [entry("Own", "step")]
        );
    }

    /// An inherited block can spell one name twice, which a start refuses.
    /// ´claim:lifecycle:a-doubled-inherited-name-reaches-a-windows-child-once´
    /// ´test:unit:a-doubled-inherited-name-reaches-a-windows-child-once´
    #[test]
    fn a_doubled_inherited_name_reaches_a_windows_child_once() {
        let named = |name: &str| (OsString::from(name), OsString::from("value"));
        let unpaired = |unit: u16| (OsString::from_wide(&[unit]), OsString::from("value"));
        let mut doubled = role_command("end");
        // The later value is the real one, because the child is started with it.
        let search = std::env::var_os("PATH").expect("session variable");
        let mut inherited = std::env::vars_os().collect::<Vec<_>>();
        inherited.retain(|(name, _)| !name.eq_ignore_ascii_case("PATH"));
        inherited.extend([
            (OsString::from("Path"), OsString::from("earlier")),
            (OsString::from("PATH"), search.clone()),
        ]);
        let environment = child_environment(&mut doubled, inherited).expect("environment");
        let paths = environment
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("PATH"))
            .map(|(_, value)| value.as_os_str())
            .collect::<Vec<_>>();
        assert_eq!(paths, [search.as_os_str()]);
        let unit = unit::spawn(StartRecord {
            program: doubled.get_program().into(),
            arguments: doubled.get_args().map(OsStr::to_owned).collect(),
            environment,
            directory: std::env::temp_dir(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        })
        .expect("a block without doubled names");
        assert_eq!(unit.wait(Some(PATIENCE)).expect("end"), Wait::Exited(0));

        // Names that only a lossy or widening comparison would join stay apart.
        let mut bare = command(Path::new("program"));
        let distinct = [named("ß"), named("SS"), unpaired(0xD800), unpaired(0xD801)];
        let kept = child_environment(&mut bare, distinct.clone()).expect("distinct names");
        assert_eq!(kept.len(), distinct.len());
        assert!(distinct.iter().all(|entry| kept.contains(entry)));
    }

    /// ´claim:lifecycle:a-refused-windows-start-names-its-cause´
    /// ´test:unit:unsafe-windows-step-starts-are-refused-by-name´
    #[test]
    fn unsafe_windows_step_starts_are_refused_by_name() {
        let stage = Stage::new("refused");
        let marker = stage.0.join("marker");
        let batch = stage.0.join("backend.cmd");
        fs::write(&batch, format!("@echo ran>\"{}\"\r\n", marker.display())).expect("batch file");
        for (program, cause) in [
            (batch, "needs a command interpreter"),
            (PathBuf::from("backend.exe"), "is not absolute"),
            (stage.0.join("absent.exe"), "does not exist"),
        ] {
            let error = stage
                .start(&mut command(&program), true)
                .expect_err("refused start")
                .to_string();
            assert!(error.contains(cause), "{}: {error}", program.display());
        }
        assert!(!marker.exists(), "no interpreter ran the batch file");
        assert!(natural_end(&stage.run(&mut role_command("end"))).success());
    }

    /// Without the withheld watch this host lacks nothing. An unobserved parent refuses the
    /// step before anything is allocated, and counts as lost where it is met later.
    /// ´claim:lifecycle:a-windows-step-names-its-missing-process-property´
    /// ´test:unit:a-windows-step-names-its-missing-process-property´
    #[test]
    fn a_windows_step_names_its_missing_process_property() {
        assert_eq!(refusal(), None);
        assert!(!parent_lost(parent_witness()));

        let stage = Stage::new("unobserved");
        let run_dir = stage.0.join("run");
        PARENT_WITHHELD.set(true);
        let property = refusal();
        let lost = parent_lost(parent_witness());
        let result = run_step(&run_dir, String::from("end"), 60);
        PARENT_WITHHELD.set(false);
        assert_eq!(property, Some("a watch on its parent process"));
        assert!(lost);
        assert_eq!(result.status(), 2);
        assert_eq!(
            result.stderr_diagnostic(),
            Some(
                b"step-lane: host-unsupported: step-lane requires a watch on its parent process\n"
                    .as_slice()
            )
        );
        assert!(!run_dir.exists());
    }

    /// ´claim:lifecycle:windows-step-clocks-advance-and-awake-time-is-the-shorter´
    /// ´test:unit:windows-step-clocks-advance-in-order´
    #[test]
    fn windows_step_clocks_advance_in_order() {
        let started = AwakeInstant::now();
        std::thread::sleep(Duration::from_millis(100));
        // The lower bound leaves room for one timer tick at each reading.
        assert!(started.elapsed() >= Duration::from_millis(50));
        let awake = AwakeInstant::now().0.as_secs();
        assert!(awake <= boottime_seconds().expect("boot clock"));
    }

    /// ´claim:lanelifecycle:a-windows-backend-receives-the-current-priority´
    /// ´test:unit:a-windows-backend-receives-the-current-priority´
    #[test]
    fn a_windows_backend_receives_the_current_priority() {
        let stage = Stage::new("backend");
        let program = std::env::current_exe().expect("test program");
        let mut command = role_command("backend");
        command.env(
            "LANE_BACKEND_ARGV",
            serde_json::json!({ "codex": [program, "--list"] }).to_string(),
        );
        assert!(natural_end(&stage.run(&mut command)).success());
    }
}
