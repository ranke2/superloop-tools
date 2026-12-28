//! Windows sibling of the process runner, built on the kill unit.
//!
//! Every command runs in a unit of its own that ends with this process. No
//! descendant outlives the command: when its first process ends, the rest of the
//! unit is ended and counted, and a remainder is a named failure. A stop event
//! that this process inherited takes the place of the Unix signal relay.
//!
//! [`crate::CommandOutput::status`] carries the complete 32-bit exit code as a
//! signed number. A stopped command has [`STOPPED`] instead of its own code, so it
//! never reads as a success.

use std::collections::BTreeSet;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, IsTerminal as _, Read as _};
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use superloop_cli_common::platform::console::hold_console_signals;
use superloop_cli_common::platform::identity::IdentityError;
use superloop_cli_common::platform::unit::{
    ConsoleGroup, INHERITED_ENV, Limits, STOP_EVENT_ENV, StartOptions, StartRecord, StopSignal,
    Stream, Unit, Wait, same_name, spawn_with_options,
};
use superloop_cli_common::platform::{detail, process};

use super::{CommandOutput, ProcessRunner, RunError, Runner};
use crate::{CommandSpec, EntryPlan, IoMode, LoopError};

/// Most objects that one command admits.
const MAX_INHERITED: usize = 64;
/// Most bytes kept of one captured stream.
const CAPTURE_LIMIT: u64 = 16 * 1024 * 1024;
/// Longest delay between a stop request to this process and its relay.
const STOP_POLL: Duration = Duration::from_millis(100);
/// Time for a polite end, inside the two seconds that a driver grants an entry.
const STOP_GRACE: Duration = Duration::from_millis(1500);
/// Time for a forced end to empty the unit and for its last output to arrive.
const SETTLE: Duration = Duration::from_secs(5);
/// Exit code of a stopped or forcibly ended process, the host's own code for
/// an end by Ctrl+C.
const STOPPED: u32 = 0xC000_013A;

/// Owned objects explicitly admitted across one child start.
///
/// Clones share the same open objects. Equality compares the held handles, not
/// paths or contents.
#[derive(Clone, Debug, Default)]
pub struct CommandDescriptors {
    inherited: Vec<Arc<OwnedHandle>>,
    input: Option<Arc<OwnedHandle>>,
    /// The checked program, held against change while the request lives. No child gets it.
    program: Option<Arc<File>>,
}

impl PartialEq for CommandDescriptors {
    fn eq(&self, other: &Self) -> bool {
        let values = |held: &Self| {
            (
                held.inherited
                    .iter()
                    .map(|object| object.as_raw_handle())
                    .collect::<Vec<_>>(),
                held.input.as_ref().map(|object| object.as_raw_handle()),
                held.program.as_ref().map(|object| object.as_raw_handle()),
            )
        };
        values(self) == values(other)
    }
}

impl Eq for CommandDescriptors {}

impl CommandDescriptors {
    /// Retain a bounded set of objects for the handle list of one start.
    ///
    /// The child receives duplicates whose values only the start chooses. The start
    /// announces them in this order, and the child takes them with
    /// `inherited_from_environment` of the platform layer.
    ///
    /// # Errors
    /// Refuses a handle value held twice and more than 64 objects.
    pub fn inherit(handles: Vec<OwnedHandle>) -> io::Result<Self> {
        let distinct = handles
            .iter()
            .map(AsRawHandle::as_raw_handle)
            .collect::<BTreeSet<_>>();
        if handles.len() > MAX_INHERITED || distinct.len() != handles.len() {
            return Err(io::Error::other(
                "anchor-declaration: operation=runner purpose=inherit check=descriptor-allowlist",
            ));
        }
        Ok(Self {
            inherited: handles.into_iter().map(Arc::new).collect(),
            ..Self::default()
        })
    }

    /// Keep a checked program's file open as long as the request lives.
    pub(crate) fn holding(program: Option<File>) -> Self {
        Self {
            program: program.map(Arc::new),
            ..Self::default()
        }
    }

    /// Retain an object as the child's standard input.
    #[must_use]
    pub fn with_input(mut self, handle: OwnedHandle) -> Self {
        self.input = Some(Arc::new(handle));
        self
    }
}

/// The process status for a command status: codes from 0 to 255 pass, and every
/// other 32-bit code becomes 1. Reports carry the complete code.
#[must_use]
pub fn exit_status(status: i32) -> u8 {
    u8::try_from(status).unwrap_or(1)
}

/// The text of an identity that cannot be established or does not suffice.
///
/// A loop's identity that nothing on the host issues is too little separation for
/// `subject`, not an unsupported command. The other kinds keep the platform layer's own
/// text: a name that fits no identity never reads as a missing service, and an entry that
/// is not in force never as an absent one.
pub fn identity_reason(subject: &str, error: &IdentityError) -> String {
    match error {
        IdentityError::RoleUnavailable(role) => format!(
            "identity-strength-insufficient: {subject} requires the {role} identity of the entry service"
        ),
        error => detail(error),
    }
}

/// This process's environment for a child. The stop event and the inherited objects are
/// named by handle values of this process, so a start refuses both variables. A name that
/// occurs twice stays, and the start refuses it too; `passed_environment` of the platform
/// layer would drop its second entry.
pub fn passed_environment() -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(name, _)| !names_own_objects(name))
        .collect()
}

/// Whether the value of this variable names objects of the process that carries it.
pub fn names_own_objects(name: &OsStr) -> bool {
    [STOP_EVENT_ENV, INHERITED_ENV]
        .iter()
        .any(|own| same_name(name, own.as_ref()))
}

fn text(error: impl Error) -> String {
    detail(&error)
}

/// Starts each command in a kill unit.
///
/// A plain command receives this process's environment and working directory, an
/// entry exactly those of its plan.
impl Runner for ProcessRunner {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        timed(|| {
            let directory = std::env::current_dir().map_err(text)?;
            execute(
                request,
                passed_environment(),
                directory,
                io::stdin().is_terminal(),
                CAPTURE_LIMIT,
            )
        })
    }

    fn run_entry(&mut self, plan: &EntryPlan) -> Result<CommandOutput, RunError> {
        timed(|| {
            execute(
                &plan.command,
                plan.environment.clone(),
                plan.directory.clone(),
                io::stdin().is_terminal(),
                CAPTURE_LIMIT,
            )
        })
    }
}

/// Status and captured streams of one ended command.
type Ended = (u32, Vec<u8>, Vec<u8>);

fn timed(command: impl FnOnce() -> Result<Ended, String>) -> Result<CommandOutput, RunError> {
    let started = Instant::now();
    match command() {
        Ok((code, stdout, stderr)) => Ok(CommandOutput {
            status: code.cast_signed(),
            stdout,
            stderr,
            wall: started.elapsed(),
        }),
        Err(detail) => Err(RunError {
            detail,
            wall: started.elapsed(),
        }),
    }
}

/// Start one command and own it to its end.
fn execute(
    request: &CommandSpec,
    environment: Vec<(OsString, OsString)>,
    directory: PathBuf,
    terminal: bool,
    capture_limit: u64,
) -> Result<Ended, String> {
    let descriptors = &request.descriptors;
    // These labels carry relay words or a cleared environment of their own.
    if matches!(
        request.label.as_str(),
        "_supervise-command" | "verify-roots" | "verify-entry" | "verify-cleanup"
    ) {
        let refusal = LoopError::host_unsupported(&request.label, "linux-entry-plan");
        return Err(refusal.message().to_owned());
    }
    let (program, arguments) = request.argv.split_first().ok_or("empty argv")?;
    let start = Start {
        program: PathBuf::from(program),
        arguments: arguments.iter().map(OsString::from).collect(),
        environment,
        directory,
        inherited: descriptors
            .inherited
            .iter()
            .map(|object| object.try_clone())
            .collect::<io::Result<_>>()
            .map_err(text)?,
        foreground: terminal && request.io == IoMode::Inherit && descriptors.input.is_none(),
    };
    let capture = (request.io == IoMode::Capture).then_some(capture_limit);
    own(start, descriptors.input.as_deref(), capture)
}

/// What one start takes from its caller besides the streams.
struct Start {
    program: PathBuf,
    arguments: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    directory: PathBuf,
    inherited: Vec<OwnedHandle>,
    /// The command takes the console's foreground, so Ctrl+C reaches it and not only
    /// this process, which outlives the key and reports the command's code.
    foreground: bool,
}

/// Run a program on this process's streams and in its working directory, and return
/// its complete code. The words may hold text that is no Unicode, which a
/// [`CommandSpec`] cannot carry.
///
/// When any standard stream is a terminal, the program takes the console's foreground. A
/// console that this process shares without such a stream is not recognised.
///
/// # Errors
/// The text of a failed start or supervision.
pub fn run_session(
    program: PathBuf,
    arguments: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
) -> Result<u32, String> {
    let start = Start {
        program,
        arguments,
        environment,
        directory: std::env::current_dir().map_err(text)?,
        inherited: Vec::new(),
        foreground: io::stdin().is_terminal()
            || io::stdout().is_terminal()
            || io::stderr().is_terminal(),
    };
    own(start, None, None).map(|(code, ..)| code)
}

/// Start a program and own it to its end. An early return drops the unit, which ends
/// every process in it. `capture` is the limit of each captured output stream.
fn own(start: Start, input: Option<&OwnedHandle>, capture: Option<u64>) -> Result<Ended, String> {
    let output = |own: io::Result<Stream>| {
        if capture.is_some() {
            Ok(Stream::Pipe)
        } else {
            own
        }
    };
    let stdin = match input {
        Some(input) => duplicate(input),
        None if capture.is_some() => Ok(Stream::Null),
        None => duplicate(&io::stdin()),
    };
    let stop = StopSignal::from_environment().map_err(text)?;
    let options = StartOptions {
        console: if start.foreground {
            ConsoleGroup::Caller(hold_console_signals().map_err(text)?)
        } else {
            ConsoleGroup::Own
        },
        announce_inherited: !start.inherited.is_empty(),
        ..StartOptions::default()
    };
    let record = StartRecord {
        program: start.program,
        arguments: start.arguments,
        environment: start.environment,
        directory: start.directory,
        inherited: start.inherited,
        stdin: stdin.map_err(text)?,
        stdout: output(duplicate(&io::stdout())).map_err(text)?,
        stderr: output(duplicate(&io::stderr())).map_err(text)?,
        priority: process::priority().map_err(text)?,
        limits: Limits::default(),
        stop_event: stop.is_some(),
        name: None,
    };
    let mut unit = spawn_with_options(record, options).map_err(text)?;
    let capture_limit = capture.unwrap_or(0);
    let streams = [unit.stdout.take(), unit.stderr.take()]
        .map(|stream| stream.map(|stream| collect(stream, capture_limit)));
    let code = supervise(&unit, stop.as_ref())?;
    let [stdout, stderr] = streams.map(|stream| {
        stream.map_or_else(
            || Ok(Vec::new()),
            |stream| collected(&stream, capture_limit),
        )
    });
    Ok((code, stdout?, stderr?))
}

fn duplicate(object: &impl AsHandle) -> io::Result<Stream> {
    object.as_handle().try_clone_to_owned().map(Stream::Handle)
}

/// Read one stream on its own thread, up to one byte past the limit. A child that
/// writes on finds the pipe closed.
///
/// The runs of the platform layer do not fit: they end the unit by force on a stop, which
/// [`supervise`] first passes on to the command.
fn collect(stream: File, limit: u64) -> mpsc::Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = stream.take(limit + 1).read_to_end(&mut bytes);
        // The receiver is gone when the command has already failed.
        drop(sender.send(read.map(|_| bytes)));
    });
    receiver
}

/// Take one stream of an empty unit. Only a process outside the unit can still
/// hold it open.
///
/// # Errors
/// A stream that stays open, a failed read, and more than `limit` bytes.
fn collected(stream: &mpsc::Receiver<io::Result<Vec<u8>>>, limit: u64) -> Result<Vec<u8>, String> {
    let bytes = stream
        .recv_timeout(SETTLE)
        .map_err(|_| "unit-output-open: a process outside the unit holds the captured output")?
        .map_err(text)?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "captured-output-exceeded: one stream passed {limit} bytes"
        ));
    }
    Ok(bytes)
}

/// Wait for the first process, relay a stop, and leave the unit empty.
fn supervise(unit: &Unit, stop: Option<&StopSignal>) -> Result<u32, String> {
    let code = loop {
        if let Wait::Exited(code) = unit.wait(stop.map(|_| STOP_POLL)).map_err(text)? {
            break code;
        }
        if let Some(stop) = stop
            && stop.wait(Duration::ZERO).map_err(text)?
        {
            unit.request_stop().map_err(text)?;
            unit.wait(Some(STOP_GRACE)).map_err(text)?;
            break STOPPED;
        }
    };
    if !unit.end(STOPPED, SETTLE).map_err(text)? {
        return Err(String::from(
            "unit-not-empty: a process of the command outlived its forced end",
        ));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::{
        CAPTURE_LIMIT, CommandDescriptors, Ended, MAX_INHERITED, SETTLE, STOPPED, execute,
        exit_status, identity_reason, run_session, timed,
    };
    use crate::{CommandSpec, EntryPlan, IoMode, ProcessRunner, Runner as _};
    use std::ffi::OsString;
    use std::io::{Read, Write as _};
    use std::os::windows::io::OwnedHandle;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use superloop_cli_common::platform::collect::collect;
    use superloop_cli_common::platform::handle::inherited_from_environment;
    use superloop_cli_common::platform::identity::IdentityError;
    use superloop_cli_common::platform::process::{ProcessStamp, ProcessState, process_identity};
    use superloop_cli_common::platform::unit::{
        Limits, Priority, StartRecord, StopRequest, StopSignal, Stream, Wait, spawn,
    };

    const ROLE_ENV: &str = "LOOP_HOME_RUNNER_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);

    /// ´claim:loophome:each-kind-of-windows-identity-refusal-keeps-its-own-word-and-reason´
    /// ´test:unit:windows-identity-refusals-tell-their-kinds-apart´
    #[test]
    fn windows_identity_refusals_tell_their_kinds_apart() {
        for (error, reason) in [
            (
                IdentityError::RoleUnavailable("loop"),
                "identity-strength-insufficient: enter requires the loop identity of the entry service",
            ),
            (
                IdentityError::EntryAbsent {
                    command: String::from("enter"),
                    loop_name: String::from("alpha"),
                },
                "identity-strength-insufficient: enter requires an entry into loop alpha",
            ),
            (
                IdentityError::EntryNotInForce,
                "identity-strength-insufficient: the entry that the process carries is not in force",
            ),
        ] {
            assert_eq!(identity_reason("enter", &error), reason);
        }
        let misnamed = identity_reason("enter", &IdentityError::RoleName);
        assert!(
            misnamed.starts_with("name-not-representable: "),
            "{misnamed}"
        );
        assert!(!misnamed.contains("service"), "{misnamed}");
    }

    fn system_folder() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").expect("system folder")).join("System32")
    }

    fn own_program() -> String {
        std::env::current_exe()
            .expect("test program")
            .into_os_string()
            .into_string()
            .expect("program text")
    }

    fn request(argv: &[&str], io: IoMode) -> CommandSpec {
        CommandSpec {
            label: String::from("fixture"),
            argv: argv.iter().map(|word| (*word).to_owned()).collect(),
            io,
            descriptors: CommandDescriptors::default(),
        }
    }

    fn interpreter(command: &str, io: IoMode) -> CommandSpec {
        let program = system_folder().join("cmd.exe");
        let program = program.to_str().expect("interpreter text");
        request(&[program, "/d", "/c", command], io)
    }

    fn environment(role: &str) -> Vec<(OsString, OsString)> {
        vec![
            (
                "SystemRoot".into(),
                std::env::var_os("SystemRoot").expect("system folder"),
            ),
            ("TEMP".into(), std::env::temp_dir().into()),
            (ROLE_ENV.into(), role.into()),
        ]
    }

    fn role_arguments() -> Vec<String> {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        vec![
            format!("{module}::runner_child_role"),
            String::from("--exact"),
            String::from("--ignored"),
            String::from("--nocapture"),
        ]
    }

    /// A request that runs [`runner_child_role`] of this test program.
    fn role_request(io: IoMode) -> CommandSpec {
        let mut spec = request(&[&own_program()], io);
        spec.argv.extend(role_arguments());
        spec
    }

    /// A start of [`runner_child_role`] without the runner.
    fn role_record(role: &str, stop_event: bool) -> StartRecord {
        StartRecord {
            program: own_program().into(),
            arguments: role_arguments().into_iter().map(OsString::from).collect(),
            environment: environment(role),
            directory: std::env::temp_dir(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Pipe,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event,
            name: None,
        }
    }

    /// Read until the child reports that it waits.
    fn until_ready(output: &mut impl Read) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut byte = [0];
        while !seen.ends_with(b"[ready]") {
            assert_eq!(output.read(&mut byte).expect("read"), 1, "stream ended");
            seen.push(byte[0]);
        }
        seen
    }

    fn start(spec: &CommandSpec, role: &str, limit: u64) -> Result<Ended, String> {
        execute(spec, environment(role), std::env::temp_dir(), false, limit)
    }

    /// Break the foreground of one session per standard stream that is this console, and of
    /// one whose streams are none.
    fn break_terminal_sessions() {
        for place in ["stdin", "stdout", "stderr", "none"] {
            let device = if place == "stdin" {
                "CONIN$"
            } else {
                "CONOUT$"
            };
            let reported = if place == "stdout" {
                "stderr"
            } else {
                "stdout"
            };
            let stream = |name: &str| {
                if name == place {
                    let device = std::fs::File::options()
                        .read(true)
                        .write(true)
                        .open(device)
                        .expect("console device");
                    Stream::Handle(device.into())
                } else if name == reported {
                    Stream::Pipe
                } else {
                    Stream::Null
                }
            };
            let mut record = role_record("terminal-session", false);
            record.stdin = stream("stdin");
            record.stdout = stream("stdout");
            record.stderr = stream("stderr");
            let mut unit = spawn(record).expect("session");
            let mut pipe = unit
                .stdout
                .take()
                .or_else(|| unit.stderr.take())
                .expect("pipe");
            until_ready(&mut pipe);
            assert_eq!(
                unit.request_stop().expect("break"),
                StopRequest::ConsoleBreakOnly
            );
            let code = if place == "none" { STOPPED } else { 0 };
            assert_eq!(
                unit.wait(Some(PATIENCE)).expect("wait"),
                Wait::Exited(code),
                "{place}"
            );
        }
    }

    /// Child side of the tests in this module.
    ///
    /// ´claim:loophome:runner-child-role-plays-the-process-that-its-variable-names´
    /// ´test:unit:runner-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    fn runner_child_role() {
        let Some(role) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let mut output = std::io::stdout();
        match role.to_str().expect("role") {
            "echo" => {
                let mut input = String::new();
                std::io::stdin().read_to_string(&mut input).expect("input");
                writeln!(output, "[{input}]").expect("echo");
            }
            "flood" => {
                // The reader closes the pipe at its limit.
                while output.write_all(&[b'x'; 4096]).is_ok() {}
            }
            "sleep" => {
                // One of the two is a console in the terminal sessions.
                write!(std::io::stderr(), "[ready]").expect("report");
                writeln!(output, "[ready]").expect("report");
                std::thread::sleep(PATIENCE * 4);
            }
            "stop" => {
                let signal = StopSignal::from_environment()
                    .expect("event")
                    .expect("variable");
                writeln!(output, "[ready]").expect("report");
                assert!(signal.wait(PATIENCE).expect("wait"));
                writeln!(output, "[stopped]").expect("report");
            }
            // Ends without a drop, so that only the host ends its inner unit.
            "nest" => {
                let mut inner = spawn(role_record("sleep", false)).expect("inner unit");
                until_ready(&mut inner.stdout.take().expect("pipe"));
                let (id, stamp) = (inner.process_id(), inner.stamp().as_raw());
                writeln!(output, "[inner {id} {stamp}]").expect("report");
                std::mem::forget(inner);
                // The runner sees the inner process while this one still runs.
                std::thread::sleep(Duration::from_millis(500));
            }
            // Reads the announced objects in their order.
            "inherited" => {
                for object in inherited_from_environment().expect("announced objects") {
                    let mut text = String::new();
                    std::fs::File::from(object)
                        .read_to_string(&mut text)
                        .expect("announced file");
                    writeln!(output, "[{text}]").expect("report");
                }
            }
            // Has a console for certain, as the first process of a unit, and sends a
            // break to the group of a session that runs in the foreground there.
            "console" => {
                let mut unit = spawn(role_record("session", false)).expect("session");
                let mut stream = unit.stdout.take().expect("pipe");
                let mut seen = until_ready(&mut stream);
                assert_eq!(
                    unit.request_stop().expect("break"),
                    StopRequest::ConsoleBreakOnly
                );
                assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
                stream.read_to_end(&mut seen).expect("remaining output");
                assert!(String::from_utf8_lossy(&seen).contains("[broken]"));
            }
            "session" => {
                let spec = role_request(IoMode::Inherit);
                let (code, ..) = execute(
                    &spec,
                    environment("sleep"),
                    std::env::temp_dir(),
                    true,
                    CAPTURE_LIMIT,
                )
                .expect("foreground command");
                assert_eq!(code, STOPPED);
                writeln!(output, "[broken]").expect("report");
            }
            // As above, with this console at one standard stream of the session or at none.
            "terminal" => break_terminal_sessions(),
            "terminal-session" => {
                let code = run_session(
                    own_program().into(),
                    role_arguments().into_iter().map(OsString::from).collect(),
                    environment("sleep"),
                );
                assert_eq!(code, Ok(STOPPED));
            }
            // An entry owner that is itself asked to stop. Its child writes to the
            // same pipe, so the test sees when the child is ready.
            relay @ ("relay-stop" | "relay-sleep") => {
                let child = relay.trim_start_matches("relay-");
                let (code, ..) = start(&role_request(IoMode::Inherit), child, CAPTURE_LIMIT)
                    .expect("relayed command");
                assert_eq!(code, STOPPED);
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    /// ´claim:loophome:windows-runner-passes-the-exit-code-through-and-maps-it-to-one-byte´
    /// ´test:unit:windows-runner-passes-the-exit-code-through´
    #[test]
    fn windows_runner_passes_the_exit_code_through() {
        for io in [IoMode::Capture, IoMode::Inherit] {
            for (command, code) in [("exit 0", 0), ("exit 7", 7), ("exit 256", 256)] {
                let ended = start(&interpreter(command, io), "", CAPTURE_LIMIT).expect("command");
                assert_eq!(ended, (code, Vec::new(), Vec::new()), "{command}");
            }
        }
        let whole = timed(|| Ok((0xC000_0005, Vec::new(), Vec::new()))).expect("output");
        assert_eq!(whole.status.cast_unsigned(), 0xC000_0005);
        for (status, own) in [(0, 0), (7, 7), (255, 255), (256, 1), (whole.status, 1)] {
            assert_eq!(exit_status(status), own, "{status}");
        }
    }

    /// ´claim:loophome:windows-runner-separates-the-captured-streams´
    /// ´test:unit:windows-runner-separates-the-captured-streams´
    #[test]
    fn windows_runner_separates_the_captured_streams() {
        let spec = interpreter("echo out& echo err>&2", IoMode::Capture);
        let ended = start(&spec, "", CAPTURE_LIMIT).expect("command");
        assert_eq!(ended, (0, b"out\r\n".to_vec(), b"err\r\n".to_vec()));
    }

    /// ´claim:loophome:windows-runner-refuses-captured-output-past-its-limit´
    /// ´test:unit:windows-runner-bounds-the-captured-output´
    #[test]
    fn windows_runner_bounds_the_captured_output() {
        let spec = interpreter("echo 12345678", IoMode::Capture);
        let ended = start(&spec, "", 10).expect("output at the limit");
        assert_eq!(ended.1, b"12345678\r\n");
        let refused = start(&spec, "", 9).expect_err("output past the limit");
        assert!(
            refused.starts_with("captured-output-exceeded: "),
            "{refused}"
        );
        let refused =
            start(&role_request(IoMode::Capture), "flood", 100_000).expect_err("endless output");
        assert!(
            refused.starts_with("captured-output-exceeded: "),
            "{refused}"
        );
    }

    /// The grandchild holds the captured pipes, so without its end the runner
    /// would not return before the grandchild does.
    ///
    /// ´claim:loophome:windows-runner-ends-a-grandchild-with-its-command´
    /// ´test:unit:windows-runner-ends-a-grandchild-with-its-command´
    #[test]
    fn windows_runner_ends_a_grandchild_with_its_command() {
        let command = format!(
            "start /b {} -n 60 127.0.0.1",
            system_folder().join("PING.EXE").display()
        );
        let started = Instant::now();
        let ended =
            start(&interpreter(&command, IoMode::Capture), "", CAPTURE_LIMIT).expect("command");
        assert_eq!(ended.0, 0);
        assert!(started.elapsed() < PATIENCE);
    }

    /// The sleeper is the only process of a unit inside the command's own, which ends with
    /// its owner. The runner returns only after it has ended, not merely been told to.
    ///
    /// ´claim:loophome:windows-runner-returns-only-after-the-seen-processes-have-ended´
    /// ´test:unit:windows-runner-awaits-the-end-of-an-inner-unit´
    #[test]
    fn windows_runner_awaits_the_end_of_an_inner_unit() {
        let ended = start(&role_request(IoMode::Capture), "nest", CAPTURE_LIMIT).expect("nest");
        let output = String::from_utf8_lossy(&ended.1);
        let (_, named) = output.split_once("[inner ").expect("named process");
        let (named, _) = named.split_once(']').expect("end of the name");
        let (id, stamp) = named.split_once(' ').expect("identifier and stamp");
        let stamp = ProcessStamp::from_raw(stamp.parse().expect("stamp"));
        let state = process_identity(id.parse().expect("identifier"));
        assert!(
            !matches!(state, ProcessState::Live(found) if found == stamp),
            "{state:?}"
        );
    }

    /// ´claim:loophome:windows-entry-receives-its-plan-and-no-cargo-variable-of-its-caller´
    /// ´test:unit:windows-entry-receives-exactly-its-plan´
    #[test]
    fn windows_entry_receives_exactly_its_plan() {
        // The fixture folder has another path than this process's own.
        let directory = system_folder();
        let mut command = interpreter("cd& set FIXTURE_& set CARGO", IoMode::Capture);
        command.label = String::from("enter");
        let output = ProcessRunner
            .run_entry(&EntryPlan {
                command,
                environment: [
                    environment(""),
                    vec![("FIXTURE_ONLY".into(), "two words".into())],
                ]
                .concat(),
                directory: directory.clone(),
            })
            .expect("entry");
        let seen = String::from_utf8(output.stdout).expect("text");
        let mut lines = seen.lines();
        let folder = lines.next().expect("folder line");
        assert!(folder.eq_ignore_ascii_case(directory.to_str().expect("folder text")));
        assert_eq!(lines.collect::<Vec<_>>(), ["FIXTURE_ONLY=two words"]);
        // The last query names a variable of the test harness and finds none.
        assert_eq!(output.status, 1);
    }

    /// ´claim:loophome:windows-runner-feeds-the-retained-input-and-keeps-it´
    /// ´test:unit:windows-runner-feeds-the-retained-input´
    #[test]
    fn windows_runner_feeds_the_retained_input() {
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        writer.write_all(b"spoken").expect("input");
        drop(writer);
        let mut spec = role_request(IoMode::Capture);
        spec.descriptors = CommandDescriptors::default().with_input(reader.into());
        let retained = spec.descriptors.clone();
        let ended = start(&spec, "echo", CAPTURE_LIMIT).expect("command");
        assert!(String::from_utf8_lossy(&ended.1).contains("[spoken]"));
        assert_eq!(spec.descriptors, retained);
        assert_ne!(spec.descriptors, CommandDescriptors::default());
    }

    fn null_handles(count: usize) -> Vec<OwnedHandle> {
        (0..count)
            .map(|_| std::fs::File::open(r"\\.\NUL").expect("null device").into())
            .collect()
    }

    /// ´claim:loophome:windows-runner-admits-inherited-objects-up-to-its-bound´
    /// ´test:unit:windows-runner-bounds-the-admitted-objects´
    #[test]
    fn windows_runner_bounds_the_admitted_objects() {
        assert!(CommandDescriptors::inherit(null_handles(MAX_INHERITED)).is_ok());
        let error = CommandDescriptors::inherit(null_handles(MAX_INHERITED + 1))
            .expect_err("bounded allowlist");
        assert!(error.to_string().starts_with("anchor-declaration:"));
    }

    /// The session would end with its command if the break were not held, and the command
    /// would sleep on if it had a console group of its own.
    ///
    /// ´claim:loophome:windows-runner-gives-a-terminal-command-the-foreground-and-outlives-its-break´
    /// ´test:unit:windows-runner-gives-a-command-the-foreground´
    #[test]
    fn windows_runner_gives_a_command_the_foreground() {
        let unit = spawn(role_record("console", false)).expect("console");
        let ended = collect(unit, None, 1 << 20, PATIENCE * 2).expect("console run");
        let output = String::from_utf8_lossy(&ended.stdout);
        assert_eq!(ended.code, 0, "{output}");
    }

    /// The console is hidden and the break is generated; no key on a visible one is tried.
    ///
    /// ´claim:loophome:windows-session-takes-the-foreground-for-a-terminal-at-any-standard-stream´
    /// ´test:unit:windows-session-recognises-a-terminal-at-each-stream´
    #[test]
    fn windows_session_recognises_a_terminal_at_each_stream() {
        let unit = spawn(role_record("terminal", false)).expect("console");
        let ended = collect(unit, None, 1 << 20, PATIENCE * 4).expect("console run");
        let output = String::from_utf8_lossy(&ended.stdout);
        assert_eq!(ended.code, 0, "{output}");
    }

    /// Captured output and a retained input leave the terminal alone. This process may have
    /// no console, so a start in the foreground would fail here.
    ///
    /// ´claim:loophome:windows-runner-takes-the-foreground-for-inherited-streams-only´
    /// ´test:unit:windows-runner-leaves-the-terminal-to-its-caller´
    #[test]
    fn windows_runner_leaves_the_terminal_to_its_caller() {
        let mut fed = interpreter("exit 0", IoMode::Inherit);
        fed.descriptors = CommandDescriptors::default().with_input(null_handles(1).remove(0));
        for spec in [fed, interpreter("exit 0", IoMode::Capture)] {
            let ended = execute(
                &spec,
                environment(""),
                std::env::temp_dir(),
                true,
                CAPTURE_LIMIT,
            );
            assert_eq!(ended.map(|ended| ended.0), Ok(0));
        }
    }

    /// ´claim:loophome:windows-runner-announces-the-admitted-objects-to-its-child-in-order´
    /// ´test:unit:windows-runner-announces-the-admitted-objects´
    #[test]
    fn windows_runner_announces_the_admitted_objects() {
        let place = std::env::temp_dir().join(format!("loop-home-passed-{}", std::process::id()));
        std::fs::create_dir(&place).expect("fixture folder");
        let handles = ["first", "second"].map(|name| {
            std::fs::write(place.join(name), name).expect("fixture file");
            std::fs::File::open(place.join(name))
                .expect("object")
                .into()
        });
        let mut spec = role_request(IoMode::Capture);
        spec.descriptors = CommandDescriptors::inherit(handles.into()).expect("two objects");
        let ended = start(&spec, "inherited", CAPTURE_LIMIT).expect("command");
        drop(spec);
        std::fs::remove_dir_all(&place).expect("fixture removal");
        let output = String::from_utf8_lossy(&ended.1);
        let [first, second] = ["[first]", "[second]"].map(|text| output.find(text));
        assert!(first.is_some() && first < second, "{output}");
    }

    /// Each command would end with status 0 without its refusal.
    ///
    /// ´claim:loophome:windows-runner-refuses-linux-plans-by-name´
    /// ´test:unit:windows-runner-refuses-what-a-start-cannot-give´
    #[test]
    fn windows_runner_refuses_what_a_start_cannot_give() {
        for label in [
            "_supervise-command",
            "verify-roots",
            "verify-entry",
            "verify-cleanup",
        ] {
            let mut spec = interpreter("exit 0", IoMode::Capture);
            spec.label = label.to_owned();
            assert_eq!(
                start(&spec, "", CAPTURE_LIMIT),
                Err(format!(
                    "host-unsupported: {label} requires linux-entry-plan"
                ))
            );
        }
    }

    /// ´claim:loophome:windows-runner-refuses-scripts-relative-programs-and-words-with-nul´
    /// ´test:unit:windows-runner-refuses-unfaithful-starts´
    #[test]
    fn windows_runner_refuses_unfaithful_starts() {
        assert_eq!(
            start(&request(&[], IoMode::Capture), "", CAPTURE_LIMIT),
            Err(String::from("empty argv"))
        );
        let folder = std::env::temp_dir().join(format!("loop-home-runner-{}", std::process::id()));
        std::fs::create_dir(&folder).expect("fixture folder");
        let scripts = ["hull.cmd", "hull.BAT"].map(|name| {
            let script = folder.join(name);
            std::fs::write(&script, "exit /b 0\r\n").expect("script");
            script.into_os_string().into_string().expect("script text")
        });
        let refusals = [&scripts[0], &scripts[1], "cmd.exe", r".\cmd.exe"]
            .map(|program: &str| start(&request(&[program], IoMode::Capture), "", CAPTURE_LIMIT));
        std::fs::remove_dir_all(&folder).expect("fixture removal");
        for refusal in refusals {
            let refusal = refusal.expect_err("no executable image by its full path");
            assert!(refusal.starts_with("program rejected: "), "{refusal}");
        }
        let spec = interpreter("exit 0\0", IoMode::Capture);
        let refusal = start(&spec, "", CAPTURE_LIMIT).expect_err("NUL argument");
        assert!(refusal.contains("contains NUL"), "{refusal}");
        let spec = interpreter("exit 0", IoMode::Capture);
        let refusal = start(&spec, "a\0b", CAPTURE_LIMIT).expect_err("NUL value");
        assert!(refusal.contains("contains NUL"), "{refusal}");
    }

    /// Both commands report the stop. Only a child that receives the relayed request
    /// says so; the other ignores it and is ended.
    ///
    /// ´claim:loophome:windows-runner-relays-an-inherited-stop-and-ends-a-deaf-command´
    /// ´test:unit:windows-runner-relays-an-inherited-stop´
    #[test]
    fn windows_runner_relays_an_inherited_stop() {
        for (role, polite) in [("relay-stop", true), ("relay-sleep", false)] {
            let mut unit = spawn(role_record(role, true)).expect("relay");
            let mut output = unit.stdout.take().expect("pipe");
            until_ready(&mut output);
            unit.request_stop().expect("stop");
            assert_eq!(
                unit.wait(Some(PATIENCE + SETTLE)).expect("wait"),
                Wait::Exited(0),
                "{role}"
            );
            let mut rest = Vec::new();
            output.read_to_end(&mut rest).expect("remaining output");
            let rest = String::from_utf8_lossy(&rest);
            assert_eq!(rest.contains("[stopped]"), polite, "{role}: {rest}");
        }
    }
}
