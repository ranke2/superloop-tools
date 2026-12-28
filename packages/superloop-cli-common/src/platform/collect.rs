//! One bounded run: input in, both outputs back, nothing left behind.
//!
//! [`collect`] returns a whole result or an error. [`gather`] bounds the whole call, takes
//! a stop from its caller and also returns what an interrupted run had written.
//!
//! The streams are the unit's anonymous pipes, whose reads and writes block a thread.
//! Each stream therefore has a thread of its own, and a thread that still waits after
//! the end of the unit is freed by a cancellation. That happens only when a process
//! outside the unit holds the other end, for example one that a broker or an app package
//! started; see [`super::unit`].
//!
//! Measured on Windows 11 build 26300 with these pipes:
//!
//! - The cancellation frees a waiting read and a waiting write. Without its effect a run
//!   with a foreign holder would end in [`CollectError::EndUnconfirmed`].
//! - An empty write of the child does not reach the reader, which goes on waiting. The
//!   vendor names such a write as the cause of an empty read, so the reader does not rest
//!   on the measurement: an empty read alone is never the end of the stream.
//! - A look into the pipe fails once every writer has closed it and no byte is left, and
//!   succeeds before. Only this failure is the end.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_OPERATION_ABORTED};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use super::SystemError;
use super::clock::awake_clock;
use super::ffi::check;
use super::unit::{END_LIMIT, ENDED_EXIT_CODE, Unit, UnitError, Wait};

/// Bytes that one read or write moves at most.
const CHUNK: usize = 64 << 10;

/// Longest time between two looks at the streams while the first process runs.
const WAIT_STEP: Duration = Duration::from_millis(50);

/// Pause between two looks at the stream threads after the end of the unit.
const SETTLE_PAUSE: Duration = Duration::from_millis(10);

/// Looks that let the threads empty the pipes of an ended unit, about two seconds.
const GRACE_LOOKS: usize = 200;

/// Cancellations of a thread that a foreign holder keeps waiting, at least five seconds.
const CANCEL_LOOKS: usize = 500;

/// Longest time that [`gather`] lets the threads empty the pipes of an ended unit before
/// it takes a waiting one for the victim of a foreign holder.
const DRAIN_LIMIT: Duration = Duration::from_secs(2);

/// Result of a run whose first process ended by itself.
#[derive(Debug, Eq, PartialEq)]
pub struct Collected {
    /// Exit code of the first process. A code of failure is a result and no error.
    pub code: u32,
    /// Everything written to the standard output, or nothing without a pipe there.
    pub stdout: Vec<u8>,
    /// Everything written to the standard error, or nothing without a pipe there.
    pub stderr: Vec<u8>,
}

/// One output of a run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

impl fmt::Display for OutputStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stdout => "standard output",
            Self::Stderr => "standard error",
        })
    }
}

/// Why a run gave no result. Output that was read is discarded.
///
/// Every value except `EndUnconfirmed` says that the unit has ended as [`Unit::end`]
/// confirms it, and that no thread of the run remains.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CollectError {
    #[error("the run did not end within its limit")]
    Deadline,
    #[error("the {0} of the run exceeded its limit")]
    OutputExceeded(OutputStream),
    /// The unit has ended and the stream has not: a process outside the unit holds it.
    #[error("a process outside the unit holds the {0} of the run open")]
    StreamHeldOpen(OutputStream),
    /// The unit has ended and the input is neither read nor closed: a process outside the
    /// unit holds the reading end.
    #[error("a process outside the unit holds the standard input of the run open")]
    InputHeldOpen,
    #[error("the run takes no input, because its standard input is no pipe")]
    InputRefused,
    /// A process of the unit can still run, or a thread still waits at a stream. That
    /// thread and its handle remain until the foreign holder closes the stream.
    #[error("the end of the run is unconfirmed")]
    EndUnconfirmed,
    #[error(transparent)]
    Unit(#[from] UnitError),
}

fn system(error: SystemError) -> CollectError {
    UnitError::from(error).into()
}

/// Write the input, read both outputs, wait for the first process and end the unit.
///
/// The call is for runs that nobody stops from outside and that are not confined. A
/// caller that passes a stop request on supervises its run itself, and a confined run
/// ends only through [`super::confine::ConfinedUnit::end`], which withdraws its grants.
///
/// `stream_limit` bounds each output for itself; a stream of exactly that size is
/// complete. Shortened output is never returned. The unit ends as soon as an output
/// exceeds the limit. Streams that the start record did not make a pipe come back empty.
///
/// Without `input` an input pipe closes at once, so that the child meets the end of its
/// input. A child that closes its input early and ends by itself has not failed.
///
/// Descendants end with the first process, and their output counts up to that moment.
/// The caller states a complete output only for what the first process waits for.
///
/// `limit` counts from the call and only while the host is awake. The end afterwards has
/// bounds of its own: ten seconds for the processes, some seconds for the streams, and
/// ten more for the drop of a unit whose end stays unconfirmed.
///
/// # Errors
/// See [`CollectError`]; the unit is ended for each of them. A stream that fails for
/// another reason, a refused thread and a failed wait are `Unit`. If several causes
/// meet, the limit is named before a stream and an output before the input.
pub fn collect(
    mut unit: Unit,
    input: Option<Vec<u8>>,
    stream_limit: usize,
    limit: Duration,
) -> Result<Collected, CollectError> {
    let mut workers = Workers::default();
    let ran = run(&mut unit, input, stream_limit, limit, &mut workers);
    // Every outcome passes here, so none leaves a process or a waiting thread unnoticed.
    let ended = matches!(unit.end(ENDED_EXIT_CODE, END_LIMIT), Ok(true));
    let (true, Some([input, stdout, stderr])) = (ended, workers.settle()) else {
        return Err(CollectError::EndUnconfirmed);
    };
    let code = ran?;
    let output = |result: Transfer, stream| {
        result.map_err(|stop| match stop {
            Stop::Exceeded => CollectError::OutputExceeded(stream),
            Stop::HeldOpen => CollectError::StreamHeldOpen(stream),
            Stop::Failed(error) => system(error),
        })
    };
    let stdout = output(stdout, OutputStream::Stdout)?;
    let stderr = output(stderr, OutputStream::Stderr)?;
    match input {
        Err(Stop::Failed(error)) => return Err(system(error)),
        Err(_) => return Err(CollectError::InputHeldOpen),
        Ok(_) => {}
    }
    Ok(Collected {
        // A run without a code has a failed stream, which returned above.
        code: code.ok_or(CollectError::EndUnconfirmed)?,
        stdout,
        stderr,
    })
}

/// Bounds of a run under [`gather`].
///
/// The call returns after `run` and `end` together at the latest, apart from the time that
/// the host takes to schedule it. Both count only while the host is awake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bounds {
    /// Time that the first process has to end by itself. [`Duration::MAX`] sets no limit.
    pub run: Duration,
    /// Time for the end of the unit and then of its streams. Without any the end is forced
    /// all the same, but hardly ever confirmed.
    pub end: Duration,
    /// Bytes that the standard output may hold. A stream of exactly that size is complete.
    pub stdout: usize,
    /// Bytes that the standard error may hold.
    pub stderr: usize,
}

/// How the first process of a gathered run came to its end.
#[derive(Debug)]
pub enum Ending {
    /// It ended by itself with this code. The streams can be incomplete all the same.
    Exited(u32),
    /// It was ended because the time for the run had passed.
    Deadline,
    /// It was ended because the caller's stop sign was set.
    Stopped,
    /// It was ended because a stream failed or exceeded its limit. The end of that stream
    /// says which one and why.
    StreamFailed,
    /// It was ended because the run could not be supervised.
    Failed(CollectError),
}

/// How one stream of a gathered run ended.
#[derive(Debug)]
pub enum StreamEnd {
    /// Every byte that was written is here; a child that was ended may have had more to
    /// write. For the input every byte went into the pipe, which does not say that the
    /// child read it. A stream that is no pipe has this end too.
    Complete,
    /// The output held more than its limit. The bytes up to the limit are here.
    Exceeded,
    /// The reader of the input closed it before it had taken every byte.
    ClosedEarly,
    /// The stream was not followed to its end: a process still held it when the time was
    /// over, or the run failed before the stream was served.
    Open,
    Failed(SystemError),
}

/// One output of a gathered run. Bytes are missing unless `end` is `Complete`.
#[derive(Debug)]
pub struct Gathered {
    pub bytes: Vec<u8>,
    pub end: StreamEnd,
}

/// Everything that a run under [`gather`] left behind.
#[derive(Debug)]
pub struct Report {
    pub ending: Ending,
    /// Whether the end of the unit is confirmed as [`Unit::end`] confirms it. Otherwise a
    /// process of the unit can still run.
    pub unit_ended: bool,
    pub input: StreamEnd,
    pub stdout: Gathered,
    pub stderr: Gathered,
}

impl Report {
    /// The exit code of a run from which nothing is missing: the first process ended by
    /// itself, the end of the unit is confirmed and every stream is complete.
    ///
    /// Input that the child did not take to its end counts as missing here, while
    /// [`collect`] accepts such a run. A caller that accepts it too looks at the outputs
    /// and at `unit_ended` itself.
    #[must_use]
    pub fn complete_code(&self) -> Option<u32> {
        let streams = [&self.input, &self.stdout.end, &self.stderr.end];
        match self.ending {
            Ending::Exited(code)
                if self.unit_ended
                    && streams
                        .into_iter()
                        .all(|end| matches!(end, StreamEnd::Complete)) =>
            {
                Some(code)
            }
            _ => None,
        }
    }
}

/// Run a unit as [`collect`] does, within one bound for the whole call, until it ends or
/// `stopped` says so, and keep the output of an interrupted run.
///
/// The output that a run wrote before its limit can name the cause of the delay. Only
/// [`Report::complete_code`] tells a whole result from such a part.
///
/// `stopped` is asked at least every 50 milliseconds and must return at once. A stop ends
/// the unit by force, as the limit does. A caller that first passes the request on to the
/// child supervises its run itself, and a confined run ends only through
/// [`super::confine::ConfinedUnit::end`].
///
/// Descendants end with the first process, and their output counts up to that moment. A
/// process outside the unit that holds a stream open costs the call at most the time for
/// the end; its thread is freed by a cancellation. A thread that outlasts this time remains
/// until its cancellation or the foreign holder's end of the stream takes effect.
pub fn gather(
    mut unit: Unit,
    input: Option<Vec<u8>>,
    bounds: Bounds,
    stopped: &dyn Fn() -> bool,
) -> Report {
    let piped = [
        input.is_some(),
        unit.stdout.is_some(),
        unit.stderr.is_some(),
    ];
    let sinks = [Sink::default(), Sink::default()];
    let mut workers = Workers::default();
    let ending = attend(&mut unit, input, bounds, stopped, &sinks, &mut workers)
        .unwrap_or_else(Ending::Failed);
    // An unreadable clock leaves no time, and the end is still forced.
    let closing = awake_clock().map_or(Duration::ZERO, |now| now.saturating_add(bounds.end));
    let unit_ended = matches!(unit.close(ENDED_EXIT_CODE, time_left(closing)), Ok(true));
    let [input, stdout, stderr] = workers.settle_by(closing, piped);
    let [stdout, stderr] = [(&sinks[0], stdout), (&sinks[1], stderr)].map(|(sink, end)| Gathered {
        bytes: std::mem::take(&mut *locked(sink)),
        end,
    });
    Report {
        ending,
        unit_ended,
        input,
        stdout,
        stderr,
    }
}

/// Start the streams of a gathered run and wait for the first process.
fn attend(
    unit: &mut Unit,
    input: Option<Vec<u8>>,
    bounds: Bounds,
    stopped: &dyn Fn() -> bool,
    [stdout, stderr]: &[Sink; 2],
    workers: &mut Workers,
) -> Result<Ending, CollectError> {
    let began = awake_clock().map_err(system)?;
    feed(unit, input, workers)?;
    let kept = |mut pipe: File, limit, sink: &Sink| {
        let sink = Arc::clone(sink);
        move |signals: &Signals| receive_into(&mut pipe, limit, signals, &sink).map(|()| Vec::new())
    };
    if let Some(pipe) = unit.stdout.take() {
        workers.stdout = Some(workers.start(kept(pipe, bounds.stdout, stdout))?);
    }
    if let Some(pipe) = unit.stderr.take() {
        workers.stderr = Some(workers.start(kept(pipe, bounds.stderr, stderr))?);
    }
    follow(unit, began, bounds.run, stopped, &workers.signals)
}

/// Time until a moment of the awake clock. An unreadable clock leaves none.
fn time_left(moment: Duration) -> Duration {
    awake_clock().map_or(Duration::ZERO, |now| moment.saturating_sub(now))
}

/// Start the streams and wait for the first process. The result has no code when a
/// stream failed first.
fn run(
    unit: &mut Unit,
    input: Option<Vec<u8>>,
    stream_limit: usize,
    limit: Duration,
    workers: &mut Workers,
) -> Result<Option<u32>, CollectError> {
    let began = awake_clock().map_err(system)?;
    feed(unit, input, workers)?;
    if let Some(mut pipe) = unit.stdout.take() {
        let work = move |signals: &_| receive(&mut pipe, stream_limit, signals);
        workers.stdout = Some(workers.start(work)?);
    }
    if let Some(mut pipe) = unit.stderr.take() {
        let work = move |signals: &_| receive(&mut pipe, stream_limit, signals);
        workers.stderr = Some(workers.start(work)?);
    }
    match follow(unit, began, limit, &|| false, &workers.signals)? {
        Ending::Exited(code) => Ok(Some(code)),
        Ending::StreamFailed => Ok(None),
        Ending::Deadline | Ending::Stopped => Err(CollectError::Deadline),
        Ending::Failed(error) => Err(error),
    }
}

/// Write the input on a thread of its own, or close an input that nobody supplies.
fn feed(
    unit: &mut Unit,
    input: Option<Vec<u8>>,
    workers: &mut Workers,
) -> Result<(), CollectError> {
    match (unit.stdin.take(), input) {
        (Some(mut pipe), Some(bytes)) => {
            workers.input = Some(workers.start(move |signals| send(&mut pipe, &bytes, signals))?);
        }
        (None, Some(_)) => return Err(CollectError::InputRefused),
        (pipe, None) => drop(pipe),
    }
    Ok(())
}

/// Wait for the first process until a stream fails, the caller stops the run or its time
/// has passed.
fn follow(
    unit: &Unit,
    began: Duration,
    limit: Duration,
    stopped: &dyn Fn() -> bool,
    signals: &Signals,
) -> Result<Ending, CollectError> {
    loop {
        let elapsed = awake_clock().map_err(system)?.saturating_sub(began);
        let left = limit.saturating_sub(elapsed);
        let step = left.min(WAIT_STEP);
        if let Wait::Exited(code) = unit.wait(Some(step))? {
            return Ok(Ending::Exited(code));
        }
        if signals.failed.load(Ordering::Acquire) {
            return Ok(Ending::StreamFailed);
        }
        if stopped() {
            return Ok(Ending::Stopped);
        }
        if left <= step {
            return Ok(Ending::Deadline);
        }
    }
}

/// Why a stream did not reach its end.
#[derive(Debug)]
enum Stop {
    Exceeded,
    HeldOpen,
    Failed(SystemError),
}

/// What a stream delivered. The input delivers nothing.
type Transfer = Result<Vec<u8>, Stop>;

/// Bytes of one output, which stay readable when its thread never ends.
type Sink = Arc<Mutex<Vec<u8>>>;

fn locked(sink: &Mutex<Vec<u8>>) -> MutexGuard<'_, Vec<u8>> {
    sink.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Default)]
struct Signals {
    /// A stream ended without its end, so the run cannot succeed.
    failed: AtomicBool,
    /// The unit has ended and the streams had their time.
    abandoned: AtomicBool,
    /// The reader of the input closed it before the last byte.
    unread: AtomicBool,
}

/// The threads at the streams of one run.
#[derive(Debug, Default)]
struct Workers {
    signals: Arc<Signals>,
    input: Option<JoinHandle<Transfer>>,
    stdout: Option<JoinHandle<Transfer>>,
    stderr: Option<JoinHandle<Transfer>>,
}

impl Workers {
    /// Run one stream. The thread owns the pipe through `work` and closes it at its end.
    fn start(
        &self,
        work: impl FnOnce(&Signals) -> Transfer + Send + 'static,
    ) -> Result<JoinHandle<Transfer>, CollectError> {
        let signals = Arc::clone(&self.signals);
        std::thread::Builder::new()
            .name("superloop-collect".into())
            .spawn(move || {
                let result = work(&signals);
                if result.is_err() {
                    signals.failed.store(true, Ordering::Release);
                }
                result
            })
            .map_err(|error| system(SystemError::new("collect::thread", error)))
    }

    /// Look at the threads until all have finished, and act on each one that has not.
    fn finish(&self, looks: usize, act: impl Fn(BorrowedHandle<'_>)) -> bool {
        for _ in 0..looks {
            if self.look(&act) {
                return true;
            }
            std::thread::sleep(SETTLE_PAUSE);
        }
        false
    }

    /// Whether all threads have finished. Act on each one that has not.
    fn look(&self, act: &impl Fn(BorrowedHandle<'_>)) -> bool {
        let mut finished = true;
        for worker in [&self.input, &self.stdout, &self.stderr]
            .into_iter()
            .flatten()
            .filter(|worker| !worker.is_finished())
        {
            finished = false;
            act(worker.as_handle());
        }
        finished
    }

    /// Look at the threads at least once and until `moment`, as [`Workers::finish`] does.
    fn finish_by(&self, moment: Duration, act: impl Fn(BorrowedHandle<'_>)) -> bool {
        loop {
            if self.look(&act) {
                return true;
            }
            let left = time_left(moment);
            if left.is_zero() {
                return false;
            }
            std::thread::sleep(left.min(SETTLE_PAUSE));
        }
    }

    /// Say by `closing` how input, standard output and standard error ended. A thread that
    /// has not finished by then remains. `piped` names the streams that needed one.
    fn settle_by(self, closing: Duration, piped: [bool; 3]) -> [StreamEnd; 3] {
        let left = time_left(closing);
        let cancelling = left.saturating_sub(DRAIN_LIMIT).max(left / 2);
        if !self.finish_by(closing.saturating_sub(cancelling), |_| ()) {
            self.signals.abandoned.store(true, Ordering::Release);
            self.finish_by(closing, cancel_waiting);
        }
        let signals = self.signals;
        let end = |worker: Option<JoinHandle<Transfer>>, piped| match worker {
            None if piped => StreamEnd::Open,
            None => StreamEnd::Complete,
            Some(worker) if !worker.is_finished() => StreamEnd::Open,
            Some(worker) => match joined(worker) {
                Ok(_) => StreamEnd::Complete,
                Err(Stop::Exceeded) => StreamEnd::Exceeded,
                Err(Stop::HeldOpen) => StreamEnd::Open,
                Err(Stop::Failed(error)) => StreamEnd::Failed(error),
            },
        };
        let input = end(self.input, piped[0]);
        [
            match input {
                StreamEnd::Complete if signals.unread.load(Ordering::Acquire) => {
                    StreamEnd::ClosedEarly
                }
                input => input,
            },
            end(self.stdout, piped[1]),
            end(self.stderr, piped[2]),
        ]
    }

    /// Take the results of input, standard output and standard error after the end of the
    /// unit. There is none when a thread outlasts every cancellation; it then remains.
    fn settle(self) -> Option<[Transfer; 3]> {
        if !self.finish(GRACE_LOOKS, |_| ()) {
            self.signals.abandoned.store(true, Ordering::Release);
            // A cancellation misses a thread that has seen no signal and does not wait at
            // that moment, so it is repeated.
            if !self.finish(CANCEL_LOOKS, cancel_waiting) {
                return None;
            }
        }
        Some(
            [self.input, self.stdout, self.stderr]
                .map(|worker| worker.map_or_else(|| Ok(Vec::new()), joined)),
        )
    }
}

fn joined(worker: JoinHandle<Transfer>) -> Transfer {
    worker
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Write the whole input. A reader that closes early ends it without an error.
fn send(pipe: &mut File, bytes: &[u8], signals: &Signals) -> Transfer {
    // Only a write that has to wait shows a foreign reader, so a late thread still tries.
    for chunk in bytes.chunks(CHUNK) {
        match pipe.write_all(chunk) {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                signals.unread.store(true, Ordering::Release);
                break;
            }
            written => written.map_err(|error| stopped("collect::write", error, signals))?,
        }
    }
    Ok(Vec::new())
}

/// Read to the end of the stream, or fail when it holds more than `limit` bytes.
fn receive(pipe: &mut File, limit: usize, signals: &Signals) -> Transfer {
    let sink = Sink::default();
    receive_into(pipe, limit, signals, &sink)?;
    Ok(std::mem::take(&mut *locked(&sink)))
}

/// Read to the end of the stream and keep at most `limit` bytes in `sink`, which holds
/// them also when the stream fails or goes on.
///
/// A host under load can delay this thread beyond the time that an ended unit gives its
/// streams. Once the stream is abandoned, the pipe itself therefore says whether it is
/// held: what it contains at that moment is still read, and only a pipe that is then not
/// at its end is held open. A foreign writer that goes on does not prolong this.
fn receive_into(
    pipe: &mut File,
    limit: usize,
    signals: &Signals,
    sink: &Mutex<Vec<u8>>,
) -> Result<(), Stop> {
    let mut chunk = vec![0; CHUNK];
    let mut left = None;
    loop {
        if signals.abandoned.load(Ordering::Acquire) {
            let Some(waiting) = waiting(pipe.as_handle()).map_err(Stop::Failed)? else {
                return Ok(());
            };
            if *left.get_or_insert(waiting) == 0 {
                return Err(Stop::HeldOpen);
            }
        }
        let count = match pipe.read(&mut chunk) {
            Ok(count) => count,
            Err(error) => match stopped("collect::read", error, signals) {
                Stop::HeldOpen => continue,
                stop => return Err(stop),
            },
        };
        // The library would report an empty read before the end like the end itself.
        // Taking it for the end would return shortened output as complete.
        if count == 0 && waiting(pipe.as_handle()).map_err(Stop::Failed)?.is_none() {
            return Ok(());
        }
        left = left.map(|left| left.saturating_sub(count));
        let mut bytes = locked(sink);
        let room = limit - bytes.len();
        bytes.extend_from_slice(&chunk[..count.min(room)]);
        drop(bytes);
        if count > room {
            return Err(Stop::Exceeded);
        }
    }
}

/// Tell a cancellation of this module from a failure of the stream.
fn stopped(operation: &'static str, error: io::Error, signals: &Signals) -> Stop {
    let error = SystemError::new(operation, error);
    if error.code() == Some(ERROR_OPERATION_ABORTED) && signals.abandoned.load(Ordering::Acquire) {
        Stop::HeldOpen
    } else {
        Stop::Failed(error)
    }
}

/// Bytes that wait in the pipe. There is no count at the end of the stream, where every
/// writer has closed the pipe and no byte is left.
#[allow(unsafe_code)]
fn waiting(pipe: BorrowedHandle<'_>) -> Result<Option<usize>, SystemError> {
    let mut waiting = 0;
    // SAFETY: the borrowed handle is open and the count is writable; every other output
    // is optional and null.
    let looked = check("collect::read", unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &raw mut waiting,
            std::ptr::null_mut(),
        )
    });
    match looked {
        Err(error) if error.code() == Some(ERROR_BROKEN_PIPE) => Ok(None),
        looked => looked.map(|()| Some(waiting as usize)),
    }
}

/// End the read or write that the thread waits in.
///
/// The result is not used: the host reports a thread that does not wait as a failure,
/// and only the end of the thread counts.
#[allow(unsafe_code)]
fn cancel_waiting(thread: BorrowedHandle<'_>) {
    // SAFETY: the borrowed handle is an open thread of this module, which waits in no
    // other operation than those on its pipe.
    unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
}

#[cfg(test)]
mod tests {
    use super::{
        Bounds, CollectError, Collected, Ending, OutputStream, SETTLE_PAUSE, Signals, Sink, Stop,
        StreamEnd, Workers, collect, gather, receive, receive_into, send, stopped, waiting,
    };
    use crate::platform::process::{ProcessState, process_identity};
    use crate::platform::unit::{
        Limits, Priority, StartRecord, Stream, Unit, Wait, remember_own_process, spawn, test_role,
    };
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::windows::io::{AsHandle as _, OwnedHandle};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED;

    const ROLE_ENV: &str = "SUPERLOOP_COLLECT_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);
    /// More than an anonymous pipe holds.
    const FLOOD: usize = 1 << 20;
    const AMPLE: usize = 4 * FLOOD;

    fn record(program: PathBuf, arguments: &[&str]) -> StartRecord {
        StartRecord {
            program,
            arguments: arguments.iter().map(OsString::from).collect(),
            environment: ["PATH", "SystemRoot", "TEMP"]
                .into_iter()
                .filter_map(|name| Some((name.into(), std::env::var_os(name)?)))
                .collect(),
            directory: std::env::temp_dir(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Pipe,
            stderr: Stream::Pipe,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        }
    }

    /// A record that runs one line of the command interpreter.
    fn shell(line: &str) -> StartRecord {
        let system = PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"));
        record(system.join(r"System32\cmd.exe"), &["/d", "/c", line])
    }

    /// A record that runs [`collect_child_role`] of this test program.
    fn role(name: &str) -> StartRecord {
        StartRecord {
            stdout: Stream::Pipe,
            stderr: Stream::Pipe,
            ..test_role(
                concat!(module_path!(), "::collect_child_role"),
                ROLE_ENV,
                name,
            )
        }
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:collect-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    fn collect_child_role() {
        let Some(role) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let mut output = io::stdout();
        match role.to_str().expect("role") {
            "flood" => {
                io::stderr().write_all(&vec![2; FLOOD]).expect("error");
                output.write_all(&vec![1; FLOOD]).expect("output");
                output.flush().expect("output");
            }
            "copy" => {
                io::copy(&mut io::stdin(), &mut output).expect("copy");
                output.flush().expect("output");
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    /// Bytes of one value, which the output of the test harness does not contain.
    fn count(bytes: &[u8], value: u8) -> usize {
        bytes.split(|byte| *byte != value).map(<[u8]>::len).sum()
    }

    fn handle(end: impl Into<OwnedHandle>) -> File {
        File::from(end.into())
    }

    /// The live processes of the unit once it has at least `count`.
    fn listed(unit: &Unit, count: usize) -> Vec<(u32, ProcessState)> {
        let began = Instant::now();
        while began.elapsed() < PATIENCE {
            let live = unit
                .process_ids()
                .expect("list")
                .into_iter()
                .map(|id| (id, process_identity(id)))
                .filter(|(_, state)| matches!(state, ProcessState::Live(_)))
                .collect::<Vec<_>>();
            if live.len() >= count {
                return live;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the unit did not reach {count} processes");
    }

    fn assert_ended(processes: &[(u32, ProcessState)]) {
        for (id, state) in processes {
            assert_ne!(process_identity(*id), *state);
        }
    }

    /// ´test:unit:collect-returns-large-outputs-of-both-streams´
    #[test]
    fn collect_returns_large_outputs_of_both_streams() {
        let unit = spawn(role("flood")).expect("start");
        let collected = collect(unit, None, AMPLE, PATIENCE).expect("run");
        assert_eq!(collected.code, 0);
        assert_eq!(count(&collected.stdout, 1), FLOOD);
        assert_eq!(count(&collected.stderr, 2), FLOOD);
    }

    /// The counterpart of the test above: the same child, whose streams are read one after
    /// the other, does not go on until the second one is read.
    ///
    /// ´test:unit:streams-read-in-turn-block-the-child´
    #[test]
    fn streams_read_in_turn_block_the_child() {
        let mut unit = spawn(role("flood")).expect("start");
        let mut output = unit.stdout.take().expect("pipe");
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let read = output.read_to_end(&mut bytes).map(|_| bytes);
            // The receiver is gone when a deadline has already failed the test.
            drop(sender.send(read));
        });
        let early = receiver.recv_timeout(Duration::from_secs(3));
        assert!(matches!(early, Err(RecvTimeoutError::Timeout)));
        let mut errors = Vec::new();
        let mut error_stream = unit.stderr.take().expect("pipe");
        error_stream.read_to_end(&mut errors).expect("errors");
        assert_eq!(count(&errors, 2), FLOOD);
        let output = receiver.recv_timeout(PATIENCE).expect("end").expect("read");
        assert_eq!(count(&output, 1), FLOOD);
    }

    /// ´test:unit:collect-takes-a-stream-of-exactly-the-limit´
    #[test]
    fn collect_takes_a_stream_of_exactly_the_limit() {
        let unit = spawn(shell("echo abcdefgh& echo ijklmnop>&2& exit 7")).expect("start");
        assert_eq!(
            collect(unit, None, 10, PATIENCE).expect("run"),
            Collected {
                code: 7,
                stdout: b"abcdefgh\r\n".to_vec(),
                stderr: b"ijklmnop\r\n".to_vec(),
            }
        );
    }

    /// The child would outlive the limit of the run, so the output ends it.
    ///
    /// ´test:unit:collect-ends-a-run-one-byte-above-the-limit´
    #[test]
    fn collect_ends_a_run_one_byte_above_the_limit() {
        for (line, stream) in [
            ("echo abcdefgh", OutputStream::Stdout),
            ("echo abcdefgh>&2", OutputStream::Stderr),
        ] {
            let line = format!("{line}& ping.exe -n 600 127.0.0.1>nul");
            let unit = spawn(shell(&line)).expect("start");
            let result = collect(unit, None, 9, PATIENCE);
            assert!(
                matches!(result, Err(CollectError::OutputExceeded(found)) if found == stream),
                "{result:?}"
            );
        }
    }

    /// ´test:unit:collect-ends-a-descendant-at-the-limit´
    #[test]
    fn collect_ends_a_descendant_at_the_limit() {
        let ping = "ping.exe -n 600 127.0.0.1";
        let unit = spawn(shell(&format!("start /b {ping} & {ping}"))).expect("start");
        let processes = listed(&unit, 3);
        let result = collect(unit, None, AMPLE, Duration::from_millis(200));
        assert!(matches!(result, Err(CollectError::Deadline)), "{result:?}");
        assert_ended(&processes);
    }

    /// The descendant holds both streams, which end only because the unit does.
    ///
    /// ´test:unit:collect-does-not-wait-for-a-descendant´
    #[test]
    fn collect_does_not_wait_for_a_descendant() {
        let unit = spawn(shell("start /b ping.exe -n 600 127.0.0.1")).expect("start");
        let collected = collect(unit, None, AMPLE, PATIENCE).expect("run");
        assert_eq!(collected.code, 0);
    }

    /// ´test:unit:collect-passes-the-input-and-its-end´
    #[test]
    fn collect_passes_the_input_and_its_end() {
        let mut record = role("copy");
        record.stdin = Stream::Pipe;
        let unit = spawn(record).expect("start");
        let collected = collect(unit, Some(vec![3; FLOOD]), AMPLE, PATIENCE).expect("run");
        assert_eq!(collected.code, 0);
        assert_eq!(count(&collected.stdout, 3), FLOOD);
    }

    /// ´test:unit:collect-tolerates-an-unread-input´
    #[test]
    fn collect_tolerates_an_unread_input() {
        let mut record = shell("exit 7");
        record.stdin = Stream::Pipe;
        let unit = spawn(record).expect("start");
        let collected = collect(unit, Some(vec![3; FLOOD]), AMPLE, PATIENCE).expect("run");
        assert_eq!(collected.code, 7);

        let mut record = shell("ping.exe -n 600 127.0.0.1>nul");
        record.stdin = Stream::Pipe;
        let unit = spawn(record).expect("start");
        let limit = Duration::from_millis(500);
        let result = collect(unit, Some(vec![3; FLOOD]), AMPLE, limit);
        assert!(matches!(result, Err(CollectError::Deadline)), "{result:?}");
    }

    /// A child whose input stays open waits for it, which the second run shows.
    ///
    /// ´test:unit:collect-closes-an-input-that-nobody-supplies´
    #[test]
    fn collect_closes_an_input_that_nobody_supplies() {
        let start = || {
            let mut record = role("copy");
            record.stdin = Stream::Pipe;
            spawn(record).expect("start")
        };
        let collected = collect(start(), None, AMPLE, PATIENCE).expect("run");
        assert_eq!(collected.code, 0);

        let mut unit = start();
        let open = unit.stdin.take();
        let result = collect(unit, None, AMPLE, Duration::from_secs(3));
        assert!(matches!(result, Err(CollectError::Deadline)), "{result:?}");
        drop(open);
    }

    /// ´test:unit:collect-refuses-input-without-a-pipe´
    #[test]
    fn collect_refuses_input_without_a_pipe() {
        for input in [Vec::new(), b"lost".to_vec()] {
            let unit = spawn(shell("ping.exe -n 600 127.0.0.1>nul")).expect("start");
            let processes = listed(&unit, 1);
            let result = collect(unit, Some(input), AMPLE, PATIENCE);
            assert!(
                matches!(result, Err(CollectError::InputRefused)),
                "{result:?}"
            );
            assert_ended(&processes);
        }
    }

    /// ´test:unit:collect-leaves-streams-without-a-pipe-empty´
    #[test]
    fn collect_leaves_streams_without_a_pipe_empty() {
        let mut record = shell("echo out& echo err>&2");
        record.stdout = Stream::Null;
        let unit = spawn(record).expect("start");
        let collected = collect(unit, None, AMPLE, PATIENCE).expect("run");
        assert_eq!(collected.stdout, b"");
        assert_eq!(collected.stderr, b"err\r\n");
    }

    /// This test program is the process outside the unit. Its write fails afterwards only
    /// because the reading thread has ended and closed its end.
    ///
    /// ´test:unit:collect-frees-a-reader-from-a-foreign-writer´
    #[test]
    fn collect_frees_a_reader_from_a_foreign_writer() {
        for stream in [OutputStream::Stdout, OutputStream::Stderr] {
            let (reader, mut writer) = io::pipe().expect("pipe");
            let shared = Stream::Handle(writer.try_clone().expect("writer").into());
            let mut record = shell("exit 0");
            let mut unit = match stream {
                OutputStream::Stdout => {
                    record.stdout = shared;
                    spawn(record).expect("start")
                }
                OutputStream::Stderr => {
                    record.stderr = shared;
                    spawn(record).expect("start")
                }
            };
            match stream {
                OutputStream::Stdout => unit.stdout = Some(handle(reader)),
                OutputStream::Stderr => unit.stderr = Some(handle(reader)),
            }
            let began = Instant::now();
            let result = collect(unit, None, AMPLE, PATIENCE);
            assert!(began.elapsed() < PATIENCE);
            assert!(
                matches!(result, Err(CollectError::StreamHeldOpen(found)) if found == stream),
                "{result:?}"
            );
            let error = writer.write_all(b"late").expect_err("no reader is left");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    const fn bounds(run: Duration, output: usize) -> Bounds {
        Bounds {
            run,
            end: PATIENCE,
            stdout: output,
            stderr: output,
        }
    }

    /// ´test:unit:gather-keeps-the-output-from-before-the-limit´
    #[test]
    fn gather_keeps_the_output_from_before_the_limit() {
        let line = "echo early& echo cause>&2& ping.exe -n 600 127.0.0.1>nul";
        let unit = spawn(shell(line)).expect("start");
        let processes = listed(&unit, 2);
        let report = gather(unit, None, bounds(Duration::from_secs(3), AMPLE), &|| false);
        assert!(matches!(report.ending, Ending::Deadline), "{report:?}");
        assert!(report.unit_ended);
        assert_eq!(report.stdout.bytes, b"early\r\n");
        assert_eq!(report.stderr.bytes, b"cause\r\n");
        assert_eq!(report.complete_code(), None);
        assert_ended(&processes);
    }

    /// The run itself has no limit, so only the stop ends it.
    ///
    /// ´test:unit:gather-ends-a-run-at-the-stop-sign´
    #[test]
    fn gather_ends_a_run_at_the_stop_sign() {
        let line = "echo early& ping.exe -n 600 127.0.0.1>nul";
        let unit = spawn(shell(line)).expect("start");
        let processes = listed(&unit, 2);
        let began = Instant::now();
        let report = gather(unit, None, bounds(Duration::MAX, AMPLE), &|| {
            began.elapsed() > Duration::from_secs(3)
        });
        assert!(matches!(report.ending, Ending::Stopped), "{report:?}");
        assert!(report.unit_ended);
        assert_eq!(report.stdout.bytes, b"early\r\n");
        assert_eq!(report.complete_code(), None);
        assert_ended(&processes);
    }

    /// Each output has a limit of its own, and a stream of exactly that size is complete.
    ///
    /// ´test:unit:gather-keeps-each-output-up-to-its-limit´
    #[test]
    fn gather_keeps_each_output_up_to_its_limit() {
        let whole = "echo abcdefgh& echo ijkl>&2";
        let sizes = Bounds {
            stdout: 10,
            stderr: 6,
            ..bounds(PATIENCE, 0)
        };
        let unit = spawn(shell(&format!("{whole}& exit 7"))).expect("start");
        let report = gather(unit, None, sizes, &|| false);
        assert_eq!(report.complete_code(), Some(7), "{report:?}");
        assert_eq!(report.stdout.bytes, b"abcdefgh\r\n");
        assert_eq!(report.stderr.bytes, b"ijkl\r\n");

        let long = format!("{whole}& ping.exe -n 600 127.0.0.1>nul");
        for (stdout, stderr, kept) in [(9, 6, "abcdefgh\r"), (10, 5, "ijkl\r")] {
            let sizes = Bounds {
                stdout,
                stderr,
                ..sizes
            };
            let unit = spawn(shell(&long)).expect("start");
            let report = gather(unit, None, sizes, &|| false);
            assert!(matches!(report.ending, Ending::StreamFailed), "{report:?}");
            let exceeded = if stdout == 9 {
                &report.stdout
            } else {
                &report.stderr
            };
            assert!(matches!(exceeded.end, StreamEnd::Exceeded), "{report:?}");
            assert_eq!(exceeded.bytes, kept.as_bytes());
            assert_eq!(report.complete_code(), None);
        }
    }

    /// The descendant writes to both streams and would hold them for minutes.
    ///
    /// ´test:unit:gather-does-not-wait-for-a-grandchild-with-an-open-output´
    #[test]
    fn gather_does_not_wait_for_a_grandchild_with_an_open_output() {
        let line = "echo early& start /b ping.exe -n 600 127.0.0.1& exit 7";
        let unit = spawn(shell(line)).expect("start");
        let began = Instant::now();
        let report = gather(unit, None, bounds(Duration::MAX, AMPLE), &|| false);
        assert!(began.elapsed() < Duration::from_secs(120));
        assert_eq!(report.complete_code(), Some(7), "{report:?}");
        assert!(report.stdout.bytes.starts_with(b"early\r\n"), "{report:?}");
    }

    /// This test program is the process outside the unit. The late write fails once the
    /// reading thread is gone.
    ///
    /// ´test:unit:gather-names-a-stream-that-a-foreign-writer-holds´
    #[test]
    fn gather_names_a_stream_that_a_foreign_writer_holds() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let mut record = shell("echo early");
        record.stdout = Stream::Handle(writer.try_clone().expect("writer").into());
        let mut unit = spawn(record).expect("start");
        unit.stdout = Some(handle(reader));
        let began = Instant::now();
        let report = gather(unit, None, bounds(PATIENCE, AMPLE), &|| false);
        assert!(began.elapsed() < 2 * PATIENCE);
        assert!(matches!(report.ending, Ending::Exited(0)), "{report:?}");
        assert!(report.unit_ended);
        assert!(matches!(report.stdout.end, StreamEnd::Open), "{report:?}");
        assert_eq!(report.stdout.bytes, b"early\r\n");
        assert_eq!(report.complete_code(), None);
        assert!(writer.write_all(b"late").is_err());
    }

    /// The first process has ended, so the call lasts as long as the end alone. A foreign
    /// writer holds the output, and in the second case a process of the unit does not end.
    /// The shortest of some runs counts, because a busy host delays a single one. The looks
    /// of [`collect`] at its streams or a waiting drop would exceed the limit in each.
    ///
    /// ´test:unit:gather-returns-within-the-time-for-the-end´
    #[test]
    fn gather_returns_within_the_time_for_the_end() {
        let end = Duration::from_millis(500);
        for endless in [false, true] {
            let run = || {
                let (reader, writer) = io::pipe().expect("pipe");
                let mut record = shell("exit 0");
                record.stdout = Stream::Handle(writer.try_clone().expect("writer").into());
                let mut unit = spawn(record).expect("start");
                unit.stdout = Some(handle(reader));
                assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
                if endless {
                    remember_own_process(&unit);
                }
                let short = Bounds {
                    end,
                    ..bounds(PATIENCE, AMPLE)
                };
                let began = Instant::now();
                let report = gather(unit, None, short, &|| false);
                let lasted = began.elapsed();
                assert!(matches!(report.ending, Ending::Exited(0)), "{report:?}");
                assert!(!(endless && report.unit_ended), "{report:?}");
                assert!(matches!(report.stdout.end, StreamEnd::Open), "{report:?}");
                assert_eq!(report.complete_code(), None);
                drop(writer);
                lasted
            };
            let mut lasted = (0..10).map(|_| run());
            assert!(lasted.any(|lasted| lasted < 2 * end), "endless: {endless}");
        }
    }

    /// ´test:unit:gather-says-how-the-input-ended´
    #[test]
    fn gather_says_how_the_input_ended() {
        let mut record = role("copy");
        record.stdin = Stream::Pipe;
        let unit = spawn(record).expect("start");
        let input = Some(vec![3; FLOOD]);
        let report = gather(unit, input.clone(), bounds(PATIENCE, AMPLE), &|| false);
        assert_eq!(report.complete_code(), Some(0), "{:?}", report.ending);
        assert_eq!(count(&report.stdout.bytes, 3), FLOOD);

        let mut record = shell("exit 7");
        record.stdin = Stream::Pipe;
        let unit = spawn(record).expect("start");
        let report = gather(unit, input.clone(), bounds(PATIENCE, AMPLE), &|| false);
        assert!(matches!(report.ending, Ending::Exited(7)), "{report:?}");
        assert!(matches!(report.input, StreamEnd::ClosedEarly), "{report:?}");
        assert_eq!(report.complete_code(), None);

        let unit = spawn(shell("ping.exe -n 600 127.0.0.1>nul")).expect("start");
        let processes = listed(&unit, 1);
        let report = gather(unit, input, bounds(PATIENCE, AMPLE), &|| false);
        assert!(
            matches!(report.ending, Ending::Failed(CollectError::InputRefused)),
            "{report:?}"
        );
        assert!(matches!(report.stdout.end, StreamEnd::Open), "{report:?}");
        assert!(report.unit_ended);
        assert_ended(&processes);
    }

    /// Without time for the end the processes are ended all the same.
    ///
    /// ´test:unit:gather-forces-the-end-without-time-for-it´
    #[test]
    fn gather_forces_the_end_without_time_for_it() {
        let unit = spawn(shell("ping.exe -n 600 127.0.0.1>nul")).expect("start");
        let processes = listed(&unit, 2);
        let none = Bounds {
            end: Duration::ZERO,
            ..bounds(Duration::ZERO, AMPLE)
        };
        let report = gather(unit, None, none, &|| false);
        assert!(matches!(report.ending, Ending::Deadline), "{report:?}");
        assert_eq!(report.complete_code(), None);
        let began = Instant::now();
        while processes
            .iter()
            .any(|(id, state)| process_identity(*id) == *state)
        {
            assert!(began.elapsed() < PATIENCE, "the unit did not end");
            std::thread::sleep(SETTLE_PAUSE);
        }
    }

    /// The end of the stream at this test's own reading end shows that the writing thread
    /// has ended.
    ///
    /// ´test:unit:collect-frees-a-writer-from-a-foreign-reader´
    #[test]
    fn collect_frees_a_writer_from_a_foreign_reader() {
        let (mut reader, writer) = io::pipe().expect("pipe");
        let mut record = shell("exit 0");
        record.stdin = Stream::Handle(reader.try_clone().expect("reader").into());
        let mut unit = spawn(record).expect("start");
        unit.stdin = Some(handle(writer));
        let began = Instant::now();
        let result = collect(unit, Some(vec![3; FLOOD]), AMPLE, PATIENCE);
        assert!(began.elapsed() < PATIENCE);
        assert!(
            matches!(result, Err(CollectError::InputHeldOpen)),
            "{result:?}"
        );
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).expect("end of the input");
        assert!(rest.len() < FLOOD);
    }

    /// ´test:unit:a-reader-outlives-the-unit-without-a-cancellation´
    #[test]
    fn a_reader_outlives_the_unit_without_a_cancellation() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let mut record = shell("exit 0");
        record.stdout = Stream::Handle(writer.try_clone().expect("writer").into());
        let unit = spawn(record).expect("start");
        let mut workers = Workers::default();
        let mut pipe = handle(reader);
        let work = move |signals: &_| receive(&mut pipe, AMPLE, signals);
        workers.stdout = Some(workers.start(work).expect("thread"));
        assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
        assert!(unit.end(1, PATIENCE).expect("end"));
        assert!(!workers.finish(50, |_| ()));
        writer.write_all(b"still read").expect("a reader is left");
        let settled = workers.settle();
        assert!(
            matches!(settled, Some([Ok(_), Err(Stop::HeldOpen), Ok(_)])),
            "{settled:?}"
        );
        assert!(writer.write_all(b"late").is_err());
    }

    /// ´test:unit:only-a-drained-pipe-without-writers-is-at-its-end´
    #[test]
    fn only_a_drained_pipe_without_writers_is_at_its_end() {
        let (mut reader, mut writer) = io::pipe().expect("pipe");
        let look = |reader: &io::PipeReader| waiting(reader.as_handle()).expect("look");
        assert_eq!(look(&reader), Some(0), "open and empty");
        writer.write_all(b"rest").expect("write");
        assert_eq!(look(&reader), Some(4), "open with data");
        drop(writer);
        assert_eq!(look(&reader), Some(4), "closed with data");
        reader.read_exact(&mut [0; 4]).expect("read");
        assert_eq!(look(&reader), None, "closed and empty");
    }

    /// The threads get their first turn only after the streams were abandoned, as on a
    /// host under load. Nobody holds the first output and the input, and the second output
    /// has a foreign writer.
    ///
    /// ´test:unit:a-late-thread-names-only-a-real-foreign-holder´
    #[test]
    fn a_late_thread_names_only_a_real_foreign_holder() {
        let signals = Signals::default();
        signals.abandoned.store(true, Ordering::Release);
        for held in [false, true] {
            let (reader, mut writer) = io::pipe().expect("pipe");
            writer.write_all(b"whole").expect("write");
            let foreign = held.then(|| writer.try_clone().expect("writer"));
            drop(writer);
            let sink = Sink::default();
            let result = receive_into(&mut handle(reader), AMPLE, &signals, &sink);
            if held {
                assert!(matches!(result, Err(Stop::HeldOpen)), "{result:?}");
            } else {
                assert!(result.is_ok(), "{result:?}");
            }
            assert_eq!(*sink.lock().expect("sink"), b"whole");
            drop(foreign);
        }
        let (reader, writer) = io::pipe().expect("pipe");
        drop(reader);
        let sent = send(&mut handle(writer), b"unread", &signals);
        assert!(sent.is_ok(), "{sent:?}");
        assert!(signals.unread.load(Ordering::Acquire));
    }

    /// Holds the measured behaviour of the host with a plain read, which knows no empty
    /// write. The writes go on for half a second, so that they meet the waiting reader. The
    /// byte shows that the reader waited, and the last write that empty ones reach the host.
    ///
    /// ´test:unit:an-empty-write-does-not-reach-a-waiting-reader´
    #[test]
    fn an_empty_write_does_not_reach_a_waiting_reader() {
        let (mut reader, mut writer) = io::pipe().expect("pipe");
        let reading = std::thread::spawn(move || reader.read(&mut [0; 8]));
        for _ in 0..50 {
            assert_eq!(writer.write(b"").expect("empty write"), 0);
            std::thread::sleep(SETTLE_PAUSE);
            assert!(!reading.is_finished(), "an empty write arrived");
        }
        writer.write_all(b"1").expect("write");
        assert_eq!(reading.join().expect("thread").expect("read"), 1);
        let error = writer.write(b"").expect_err("no reader is left");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    /// The same writes against the reader of this module, between two pieces of data. A
    /// reader that takes one for the end is gone before the rest.
    ///
    /// ´test:unit:an-empty-write-does-not-end-the-stream´
    #[test]
    fn an_empty_write_does_not_end_the_stream() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let mut pipe = handle(reader);
        let reading = std::thread::spawn(move || receive(&mut pipe, 11, &Signals::default()));
        writer.write_all(b"before").expect("write");
        for _ in 0..50 {
            assert_eq!(writer.write(b"").expect("empty write"), 0);
            std::thread::sleep(SETTLE_PAUSE);
            assert!(!reading.is_finished(), "an empty write ended the stream");
        }
        writer.write_all(b"after").expect("write");
        drop(writer);
        let read = reading.join().expect("thread");
        assert_eq!(read.expect("whole stream"), b"beforeafter");
    }

    /// An aborted operation counts as a foreign holder only after this module gave up the
    /// stream; otherwise it is a failure.
    ///
    /// ´test:unit:only-an-own-cancellation-names-a-foreign-holder´
    #[test]
    fn only_an_own_cancellation_names_a_foreign_holder() {
        let aborted = || io::Error::from_raw_os_error(ERROR_OPERATION_ABORTED.cast_signed());
        let signals = Signals::default();
        assert!(matches!(
            stopped("probe", aborted(), &signals),
            Stop::Failed(_)
        ));
        signals.abandoned.store(true, Ordering::Release);
        assert!(matches!(
            stopped("probe", aborted(), &signals),
            Stop::HeldOpen
        ));
        let other = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(matches!(stopped("probe", other, &signals), Stop::Failed(_)));
    }
}
