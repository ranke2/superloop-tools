//! A program that the door starts and ends together with everything it started.
//!
//! The streams are pumped by threads, so that each operation has a time limit on
//! hosts whose pipes have none. A pump ends with its pipe, which the end of the whole
//! group closes.
//!
//! On Windows that holds only while the door starts every program through this module
//! or the platform layer: a child of [`std::process::Command`] inherits any handle that
//! is inheritable at that moment, also the pipe ends of a route that starts meanwhile.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::time::Duration;

#[cfg(windows)]
use superloop_cli_common::platform::{
    process,
    unit::{self, Limits, StartRecord, StopRequest, Stream, Unit, UnitError, Wait},
};

#[cfg(windows)]
use crate::held::host_error;

/// Bytes that one read of a pump takes at most.
const CHUNK: usize = 64 * 1024;

/// Exit code of a forced end on Windows, which has no signal to report.
#[cfg(windows)]
pub(crate) const KILLED: u32 = 0xE053_544F;

/// Everything that a start depends on.
#[derive(Clone, Debug)]
pub struct RouteCommand {
    /// Absolute path. The caller has checked who can replace the file.
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    /// The complete environment; the door's own is not passed on.
    pub environment: Vec<(OsString, OsString)>,
    /// Absolute working directory.
    pub directory: PathBuf,
}

/// A started program with its descendants. Dropping the value ends all of them.
#[derive(Debug)]
pub struct RouteChild {
    /// Dropping it ends the child's input after the bytes that are under way.
    pub input: Option<RouteInput>,
    pub output: Option<RouteOutput>,
    pub diagnostics: Option<RouteOutput>,
    #[cfg(unix)]
    child: std::process::Child,
    #[cfg(windows)]
    unit: Unit,
}

impl RouteChild {
    /// Start the program with three piped streams.
    ///
    /// # Errors
    ///
    /// Refuses a relative program and reports a failed start. No process remains.
    pub fn spawn(command: RouteCommand) -> io::Result<Self> {
        if !command.program.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "route program is not an absolute path",
            ));
        }
        Self::start(command)
    }

    /// Start the program as the leader of its own process group.
    #[cfg(unix)]
    fn start(command: RouteCommand) -> io::Result<Self> {
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};
        let child = crate::fixture_exec::spawn(
            Command::new(&command.program)
                .args(command.arguments)
                .env_clear()
                .envs(command.environment)
                .current_dir(command.directory)
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )?;
        let mut started = Self {
            input: None,
            output: None,
            diagnostics: None,
            child,
        };
        // A pump that cannot start drops `started`, which ends the group.
        started.input = started.child.stdin.take().map(pump_in).transpose()?;
        started.output = started.child.stdout.take().map(pump_out).transpose()?;
        started.diagnostics = started.child.stderr.take().map(pump_out).transpose()?;
        Ok(started)
    }

    /// Start the program as the first process of its own unit, in the door's
    /// scheduling class.
    #[cfg(windows)]
    fn start(command: RouteCommand) -> io::Result<Self> {
        let mut unit = unit::spawn(StartRecord {
            program: command.program,
            arguments: command.arguments,
            environment: command.environment,
            directory: command.directory,
            inherited: Vec::new(),
            stdin: Stream::Pipe,
            stdout: Stream::Pipe,
            stderr: Stream::Pipe,
            priority: process::priority().map_err(host_error)?,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        })
        .map_err(host_error)?;
        // A pump that cannot start drops `unit`, which ends its processes.
        Ok(Self {
            input: unit.stdin.take().map(pump_in).transpose()?,
            output: unit.stdout.take().map(pump_out).transpose()?,
            diagnostics: unit.stderr.take().map(pump_out).transpose()?,
            unit,
        })
    }

    /// The status of the first process once it ended. Descendants can still run.
    ///
    /// The process stays unreaped until the value drops, so that its number names this
    /// group and no later one when a signal follows.
    ///
    /// # Errors
    ///
    /// Reports a failed query.
    #[cfg(unix)]
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
        use std::os::unix::process::ExitStatusExt as _;
        let status = waitid(
            Id::Pid(self.group()),
            WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
        )?;
        Ok(match status {
            WaitStatus::Exited(_, code) => Some(ExitStatus::from_raw(code << 8)),
            WaitStatus::Signaled(_, signal, core) => Some(ExitStatus::from_raw(
                signal as i32 | if core { 0x80 } else { 0 },
            )),
            _ => None,
        })
    }

    /// The status of the first process once it ended. Descendants can still run.
    ///
    /// Each call looks once at the processes of the unit, and [`Self::is_empty`] awaits
    /// only those that a look met. A caller that asks repeatedly therefore pauses for no
    /// longer than the 50 milliseconds of [`Unit::wait`].
    ///
    /// # Errors
    ///
    /// Reports a failed query.
    #[cfg(windows)]
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        use std::os::windows::process::ExitStatusExt as _;
        match self.unit.wait(Some(Duration::ZERO)).map_err(host_error)? {
            Wait::Exited(code) => Ok(Some(ExitStatus::from_raw(code))),
            Wait::DeadlineReached => Ok(None),
        }
    }

    /// Ask the group to end by `SIGTERM`. A group that ended is asked in vain.
    ///
    /// # Errors
    ///
    /// Reports a refused signal.
    #[cfg(unix)]
    pub fn request_stop(&self) -> io::Result<()> {
        self.signal(nix::sys::signal::Signal::SIGTERM)
    }

    /// Ask the unit to end by a console break.
    ///
    /// This is weaker than `SIGTERM`: it reaches only programs on the door's console.
    /// The caller ends the unit after its grace period either way.
    ///
    /// # Errors
    ///
    /// `Unsupported` as a named refusal when no console carries the request, which is
    /// never reported as sent; the host's error otherwise.
    #[cfg(windows)]
    pub fn request_stop(&self) -> io::Result<()> {
        stop_answer(self.unit.request_stop())
    }

    /// End every process of the group by `SIGKILL`.
    ///
    /// # Errors
    ///
    /// Reports a refused signal.
    #[cfg(unix)]
    pub fn kill_all(&self) -> io::Result<()> {
        self.signal(nix::sys::signal::Signal::SIGKILL)
    }

    /// End every process of the unit and wait at most `limit` for each to release its
    /// files. `false` means that one of them outlived the limit.
    ///
    /// # Errors
    ///
    /// Reports the host's refusal and an unreadable list of the processes.
    #[cfg(windows)]
    pub fn end(&self, limit: Duration) -> io::Result<bool> {
        self.unit.end(KILLED, limit).map_err(host_error)
    }

    /// End every process of the unit, also those that left the console group. The call
    /// returns before they are gone; [`Self::end`] waits for them as well.
    ///
    /// # Errors
    ///
    /// Reports the host's refusal.
    #[cfg(windows)]
    pub fn kill_all(&self) -> io::Result<()> {
        self.unit.kill_all(KILLED).map_err(host_error)
    }

    /// Whether no process of the unit is left and each one seen in it has ended, so that
    /// none of them holds a file.
    ///
    /// # Errors
    ///
    /// Reports an unreadable count or list, which is not an empty unit.
    #[cfg(windows)]
    pub fn is_empty(&self) -> io::Result<bool> {
        self.unit.is_empty().map_err(host_error)
    }

    #[cfg(unix)]
    fn signal(&self, signal: nix::sys::signal::Signal) -> io::Result<()> {
        Ok(nix::sys::signal::killpg(self.group(), signal)?)
    }

    #[cfg(unix)]
    fn group(&self) -> nix::unistd::Pid {
        nix::unistd::Pid::from_raw(self.child.id().cast_signed())
    }
}

/// The Windows unit ends its processes by itself and waits for them for a limited time.
#[cfg(unix)]
impl Drop for RouteChild {
    fn drop(&mut self) {
        let _killed = self.kill_all();
        let _reaped = self.child.wait();
    }
}

#[cfg(windows)]
fn stop_answer(answer: Result<StopRequest, UnitError>) -> io::Result<()> {
    match answer.map_err(host_error)? {
        StopRequest::EventSet | StopRequest::ConsoleBreakOnly => Ok(()),
        StopRequest::NoPath => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            crate::host_refusal::refused("door-service", "a console shared with its route"),
        )),
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "route stream deadline")
}

/// The child's standard input.
#[derive(Debug)]
pub struct RouteInput {
    messages: Sender<Vec<u8>>,
    written: Receiver<io::Result<()>>,
    /// A write ended part-way, so later bytes would follow a gap.
    failed: bool,
}

impl RouteInput {
    /// Write all bytes.
    ///
    /// # Errors
    ///
    /// `TimedOut`, or the pipe's error. The child can still take the rest of these
    /// bytes, and every later write is refused with `BrokenPipe`.
    pub fn write_all(&mut self, bytes: &[u8], limit: Duration) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.failed = true;
        self.messages
            .send(bytes.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.written
            .recv_timeout(limit)
            .map_err(|error| match error {
                RecvTimeoutError::Timeout => timed_out(),
                RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe.into(),
            })??;
        self.failed = false;
        Ok(())
    }
}

fn pump_in(mut pipe: impl Write + Send + 'static) -> io::Result<RouteInput> {
    let (messages, pending) = channel::<Vec<u8>>();
    let (report, written) = channel();
    std::thread::Builder::new().spawn(move || {
        for bytes in pending {
            let result = pipe.write_all(&bytes);
            let failed = result.is_err();
            if report.send(result).is_err() || failed {
                break;
            }
        }
    })?;
    Ok(RouteInput {
        messages,
        written,
        failed: false,
    })
}

/// One of the child's output streams.
#[derive(Debug)]
pub struct RouteOutput {
    chunks: Receiver<io::Result<Vec<u8>>>,
    pending: io::Cursor<Vec<u8>>,
}

impl RouteOutput {
    /// Read what has arrived, at most the buffer's length. Zero means that every
    /// holder closed the stream. A limit of zero takes only what is there.
    ///
    /// # Errors
    ///
    /// `TimedOut` when nothing arrives in time, without losing later bytes; the
    /// pipe's error otherwise.
    pub fn read(&mut self, buffer: &mut [u8], limit: Duration) -> io::Result<usize> {
        let count = self.pending.read(buffer)?;
        if count > 0 || buffer.is_empty() {
            return Ok(count);
        }
        match self.chunks.recv_timeout(limit) {
            Ok(chunk) => {
                self.pending = io::Cursor::new(chunk?);
                self.pending.read(buffer)
            }
            Err(RecvTimeoutError::Timeout) => Err(timed_out()),
            Err(RecvTimeoutError::Disconnected) => Ok(0),
        }
    }
}

/// An output stream in the words of a nonblocking pipe: silence is `WouldBlock`.
#[cfg(windows)]
#[derive(Debug)]
pub struct Arrived {
    pub stream: RouteOutput,
    /// How long one read waits.
    pub limit: Duration,
}

#[cfg(windows)]
impl Read for Arrived {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream
            .read(buffer, self.limit)
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut => io::ErrorKind::WouldBlock.into(),
                _ => error,
            })
    }
}

fn pump_out(pipe: impl Read + Send + 'static) -> io::Result<RouteOutput> {
    // One waiting chunk bounds what a fast child makes the door hold.
    let (sender, chunks) = sync_channel(1);
    std::thread::Builder::new().spawn(move || forward(pipe, &sender))?;
    Ok(RouteOutput {
        chunks,
        pending: io::Cursor::default(),
    })
}

fn forward(mut pipe: impl Read, sender: &SyncSender<io::Result<Vec<u8>>>) {
    loop {
        let mut chunk = vec![0; CHUNK];
        let read = match pipe.read(&mut chunk) {
            Ok(0) => return,
            Ok(count) => {
                chunk.truncate(count);
                Ok(chunk)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => Err(error),
        };
        let failed = read.is_err();
        if sender.send(read).is_err() || failed {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RouteChild, RouteCommand, RouteOutput};
    use std::io::{self, Write as _};
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    const ROLE: &str = "SUPERLOOP_LANE_ROUTE_ROLE";
    const SELECTION: [&str; 3] = [
        "--exact",
        "route_child::tests::route_child_role",
        "--nocapture",
    ];
    const SHORT: Duration = Duration::from_millis(50);
    /// Shorter than the idle role lives, so only an ended process closes its streams.
    const LONG: Duration = Duration::from_secs(20);
    const IDLE: Duration = Duration::from_secs(120);

    /// Child side of the tests in this module: `echo` copies its input, `idle` waits,
    /// and `tree` leaves the waiting to a descendant that keeps the streams open.
    ///
    /// ´test:unit:route-child-role´
    #[test]
    fn route_child_role() {
        match std::env::var(ROLE).unwrap_or_default().as_str() {
            "echo" => {
                io::copy(&mut io::stdin(), &mut io::stdout()).expect("echo");
            }
            "idle" => {
                writeln!(io::stdout(), "idle-ready").expect("ready");
                std::thread::sleep(IDLE);
            }
            "tree" => {
                let mut descendant =
                    Command::new(std::env::current_exe().expect("test executable"))
                        .args(SELECTION)
                        .env(ROLE, "idle")
                        .stdin(Stdio::null())
                        .spawn()
                        .expect("descendant");
                descendant.wait().expect("descendant status");
            }
            _ => {}
        }
    }

    fn command(role: &str) -> RouteCommand {
        let kept = ["SystemRoot", "PATH", "TEMP", "TMP", "TMPDIR"]
            .into_iter()
            .filter_map(|name| Some((name.into(), std::env::var_os(name)?)));
        RouteCommand {
            program: std::env::current_exe().expect("test executable"),
            arguments: SELECTION.map(Into::into).into(),
            environment: kept.chain([(ROLE.into(), role.into())]).collect(),
            directory: std::env::temp_dir(),
        }
    }

    /// Read up to the marker, or to the end when there is none.
    fn read_to(output: &mut RouteOutput, marker: Option<&str>) -> String {
        let mut text = String::new();
        let mut buffer = [0; 512];
        while marker.is_none_or(|marker| !text.contains(marker)) {
            let count = output.read(&mut buffer, LONG).expect("child output");
            if count == 0 {
                assert_eq!(marker, None, "ended after {text}");
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buffer[..count]));
        }
        text
    }

    fn ended(child: &mut RouteChild) -> ExitStatus {
        let deadline = Instant::now() + LONG;
        loop {
            if let Some(status) = child.try_wait().expect("child status") {
                return status;
            }
            assert!(Instant::now() < deadline, "child still runs");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The line end makes the child's buffered output leave before its input ends.
    ///
    /// ´test:unit:route-child-reads-its-input-to-the-end´
    #[test]
    fn route_child_reads_its_input_to_the_end() {
        let mut child = RouteChild::spawn(command("echo")).expect("child");
        let mut input = child.input.take().expect("input");
        input.write_all(b"first ", LONG).expect("first message");
        input.write_all(b"second\n", LONG).expect("second message");
        let mut output = child.output.take().expect("output");
        read_to(&mut output, Some("first second\n"));
        assert_eq!(child.try_wait().expect("status"), None);
        drop(input);
        read_to(&mut output, None);
        assert!(ended(&mut child).success());
    }

    /// ´test:unit:route-child-streams-have-deadlines´
    #[test]
    fn route_child_streams_have_deadlines() {
        let mut child = RouteChild::spawn(command("idle")).expect("child");
        let mut output = child.output.take().expect("output");
        read_to(&mut output, Some("idle-ready"));
        for limit in [Duration::ZERO, SHORT] {
            // The rest of a line may still arrive before the child is silent.
            let error = loop {
                if let Err(error) = output.read(&mut [0; 512], limit) {
                    break error;
                }
            };
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        let mut input = child.input.take().expect("input");
        let mut write = |bytes: &[u8]| input.write_all(bytes, SHORT).expect_err("no reader").kind();
        assert_eq!(write(&vec![7; 4 * 1024 * 1024]), io::ErrorKind::TimedOut);
        assert_eq!(write(b"after the gap"), io::ErrorKind::BrokenPipe);
    }

    /// Ending the first process alone would leave the descendant with the stream.
    ///
    /// ´test:unit:route-child-end-reaches-descendants´
    #[test]
    fn route_child_end_reaches_descendants() {
        let mut child = RouteChild::spawn(command("tree")).expect("child");
        let mut output = child.output.take().expect("output");
        read_to(&mut output, Some("idle-ready"));
        child.kill_all().expect("end of the group");
        read_to(&mut output, None);
        assert!(!ended(&mut child).success());
        child.kill_all().expect("an ended group is no failure");
    }

    /// The first process has ended before its unit does, so only the wait for the
    /// descendant makes the answer true.
    ///
    /// ´test:unit:windows-route-child-end-confirms-the-descendants´
    #[cfg(windows)]
    #[test]
    fn windows_route_child_end_confirms_the_descendants() {
        let mut child = RouteChild::spawn(command("tree")).expect("child");
        let mut output = child.output.take().expect("output");
        read_to(&mut output, Some("idle-ready"));
        assert!(!child.is_empty().expect("running descendant"));
        assert!(child.end(LONG).expect("end of the unit"));
        assert!(child.is_empty().expect("ended unit"));
        read_to(&mut output, None);
        assert!(child.end(LONG).expect("an ended unit is no failure"));
    }

    /// ´test:unit:route-child-drop-ends-descendants´
    #[test]
    fn route_child_drop_ends_descendants() {
        let mut child = RouteChild::spawn(command("tree")).expect("child");
        let mut output = child.output.take().expect("output");
        read_to(&mut output, Some("idle-ready"));
        drop(child);
        read_to(&mut output, None);
    }

    /// ´test:unit:route-child-refuses-a-searched-or-absent-program´
    #[test]
    fn route_child_refuses_a_searched_or_absent_program() {
        let mut searched = command("echo");
        searched.program = "ssh".into();
        assert_eq!(
            RouteChild::spawn(searched)
                .expect_err("searched program")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let mut absent = command("echo");
        absent.program = absent.program.with_file_name("superloop-absent.exe");
        RouteChild::spawn(absent).expect_err("absent program");
    }

    /// ´test:unit:route-child-stop-request-reaches-the-group´
    #[cfg(unix)]
    #[test]
    fn route_child_stop_request_reaches_the_group() {
        let mut child = RouteChild::spawn(command("tree")).expect("child");
        let mut output = child.output.take().expect("output");
        read_to(&mut output, Some("idle-ready"));
        child.request_stop().expect("request");
        read_to(&mut output, None);
        ended(&mut child);
        child.request_stop().expect("nobody is left to ask");
    }

    /// ´test:unit:windows-route-child-names-an-undeliverable-stop´
    #[cfg(windows)]
    #[test]
    fn windows_route_child_names_an_undeliverable_stop() {
        use superloop_cli_common::platform::unit::StopRequest;
        super::stop_answer(Ok(StopRequest::ConsoleBreakOnly)).expect("sent break");
        let error = super::stop_answer(Ok(StopRequest::NoPath)).expect_err("no console");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "host-unsupported: door-service requires a console shared with its route"
        );
    }
}
