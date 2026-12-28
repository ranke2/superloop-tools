//! Runner execution in a process unit, and recovery of the records it leaves.
//!
//! The unit ends with its last handle, which this process alone holds. A runner therefore
//! ends with its descendants when the service dies, and a restart has nothing to stop: it
//! only establishes that the recorded processes are gone. Processes that a broker such as WMI
//! starts for a runner are outside the unit and stay unseen.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use superloop_cli_common::platform::process::{self, ProcessStamp, ProcessState, process_identity};
use superloop_cli_common::platform::unit::{
    self, Limits, STOP_EVENT_ENV, StartRecord, Stream, Unit, Wait, same_name,
};

use crate::gateway::{Gateway, GatewayError};
use crate::run::{
    CARGO_TARGET_DIR_ENVIRONMENT, MIRROR_COMMIT_ENVIRONMENT, MIRROR_REMOTE_ENVIRONMENT,
    RUNNER_POLL_INTERVAL, RUNNER_TERMINATION_GRACE, RUNNER_TRANSPORT_EXIT_CODE, RunnerOutcome,
    RunnerState, WALL_BUDGET_ENVIRONMENT, append_message, gateway_side_failure,
};
use crate::serve::{ServeConfig, write_state_json_atomic};
use crate::types::{CommandSpec, Registration};

/// Bound on the end of a killed unit, and again on the rest of its output. Both apply past an
/// approval deadline too, because an unconfirmed end keeps the lane busy.
///
/// It does not bound the call: dropping a unit whose end stays unconfirmed waits up to ten
/// seconds more, so such a run returns up to twenty seconds after the forced end. A record that
/// another program holds adds the wait of its replacement, about ten seconds. The unit is
/// dropped all the same, because its open job would otherwise live as long as the service.
const END_CONFIRMATION: Duration = Duration::from_secs(5);
const RECORD_SCHEMA: u32 = 1;

/// Run the configured runner in a unit of its own.
///
/// The runner reads the null device and gets the service's environment, directory and
/// scheduling class. A stop is requested by the unit's stop event; what remains after the
/// grace is killed. No process of the unit outlives the call, also after a completed run; one
/// whose end stays unconfirmed is named in the record, delays the return as
/// [`END_CONFIRMATION`] says and keeps the lane busy.
/// Without an approval deadline, output that a descendant holds open is awaited to the end of
/// the wall budget, and for one grace at least.
pub fn execute_runner(
    registration: &Registration,
    command_spec: &CommandSpec,
    mirror_commit: &str,
    cargo_target_dir: &Path,
    config: &ServeConfig,
    seq: u64,
) -> RunnerOutcome {
    let records = config.runner_state_dir().join(&registration.lane);
    let started = settle_lane(&records, Duration::ZERO, &process_identity)
        .map_err(|error| error.to_string())
        .and_then(|()| {
            start_record(
                registration,
                command_spec,
                mirror_commit,
                cargo_target_dir,
                config,
            )
        })
        .and_then(|record| unit::spawn(record).map_err(|error| error.to_string()));
    let mut unit = match started {
        Ok(unit) => unit,
        Err(message) => return RunnerOutcome::failed(&message),
    };
    let started = Instant::now();
    let record_path = records.join(format!("{seq}.json"));
    if let Err(error) = write_state_json_atomic(
        &record_path,
        "runner-group",
        &RunnerRecord::of(&unit, Vec::new()),
    ) {
        let mut failures = vec![error.to_string()];
        failures.extend(end_or_record(&unit, Duration::ZERO, &record_path));
        return RunnerOutcome::failed(&failures.join("; "));
    }
    let mut output = RunnerOutput::read(unit.stdout.take(), unit.stderr.take());

    let left = || {
        config
            .approve_deadline()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    };
    let grace = config.runner_termination_grace();
    let budget = Duration::from_secs(command_spec.wall_budget_seconds);
    let budget = left().map_or(budget, |left| budget.min(left));

    let mut failures = Vec::new();
    let (mut state, mut exit_code) = match unit.wait(Some(budget)) {
        Ok(Wait::Exited(code)) if code.cast_signed() == RUNNER_TRANSPORT_EXIT_CODE => {
            (RunnerState::ConnectionLost, Some(code))
        }
        Ok(Wait::Exited(code)) => (RunnerState::Completed, Some(code)),
        Ok(Wait::DeadlineReached) => (RunnerState::OverBudget, None),
        Err(error) => {
            failures.push(error.to_string());
            (RunnerState::Failed, None)
        }
    };
    if state == RunnerState::Completed {
        let margin = Duration::from_secs(config.approve_deadline_margin_seconds());
        let limit = left().map_or_else(
            || budget.saturating_sub(started.elapsed()).max(grace),
            |left| left.saturating_sub(grace.min(margin)),
        );
        if !output.collect(limit) {
            state = RunnerState::OverBudget;
        }
    }
    let stop_grace = if state == RunnerState::Completed {
        Duration::ZERO
    } else {
        left().map_or(grace, |left| grace.min(left))
    };
    let unended = end_or_record(&unit, stop_grace, &record_path);
    if unended.is_empty()
        && let Err(error) = fs::remove_file(&record_path)
    {
        failures.push(format!("remove runner record: {error}"));
    }
    failures.extend(unended);
    if exit_code.is_none()
        && let Ok(Wait::Exited(code)) = unit.wait(Some(Duration::ZERO))
    {
        exit_code = Some(code);
    }
    if !output.collect(END_CONFIRMATION) {
        state = RunnerState::OverBudget;
    }

    let [stdout, stderr] = output.streams;
    failures.extend(stdout.error);
    failures.extend(stderr.error);
    let mut stderr_bytes = stderr.bytes;
    for failure in failures {
        append_message(&mut stderr_bytes, &failure);
        state = gateway_side_failure(state);
    }
    RunnerOutcome {
        state,
        exit_code: exit_code.map_or(1, u32::cast_signed),
        stdout: String::from_utf8_lossy(&stdout.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    }
}

/// Everything the start depends on. The checkout is node text and passes unread.
fn start_record(
    registration: &Registration,
    command_spec: &CommandSpec,
    mirror_commit: &str,
    cargo_target_dir: &Path,
    config: &ServeConfig,
) -> Result<StartRecord, String> {
    let Some((program, prefix)) = config.runner_prefix().split_first() else {
        return Err("runner argv prefix is empty".to_owned());
    };
    let mut arguments: Vec<OsString> = prefix.iter().map(Into::into).collect();
    arguments.push(registration.mirror_checkout.clone().into());
    arguments.extend(command_spec.argv.iter().map(Into::into));
    let mut authored: Vec<(&str, OsString)> = vec![
        (
            WALL_BUDGET_ENVIRONMENT,
            command_spec.wall_budget_seconds.to_string().into(),
        ),
        (CARGO_TARGET_DIR_ENVIRONMENT, cargo_target_dir.into()),
        (MIRROR_COMMIT_ENVIRONMENT, mirror_commit.into()),
    ];
    if !registration.mirror_remote.trim().is_empty() {
        authored.push((
            MIRROR_REMOTE_ENVIRONMENT,
            registration.mirror_remote.clone().into(),
        ));
    }
    Ok(StartRecord {
        program: program.into(),
        arguments,
        environment: runner_environment(std::env::vars_os(), authored),
        directory: std::env::current_dir().map_err(|error| error.to_string())?,
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: process::priority().map_err(|error| error.to_string())?,
        limits: Limits::default(),
        stop_event: true,
        name: None,
    })
}

/// Replace inherited values by the authored ones. Windows compares names without case, and
/// the service's own stop event is no object of the runner.
///
/// Nothing else is left out: the start refuses an entry that announces inherited objects, and
/// a name that occurs twice.
fn runner_environment(
    inherited: impl Iterator<Item = (OsString, OsString)>,
    authored: Vec<(&str, OsString)>,
) -> Vec<(OsString, OsString)> {
    let mut environment: Vec<_> = inherited
        .filter(|(name, _)| {
            !same_name(name, STOP_EVENT_ENV.as_ref())
                && authored
                    .iter()
                    .all(|(replaced, _)| !same_name(name, replaced.as_ref()))
        })
        .collect();
    environment.extend(
        authored
            .into_iter()
            .map(|(name, value)| (name.into(), value)),
    );
    environment
}

/// End the unit, or name what is left of it in the record. The result holds the failures and is
/// empty exactly when the unit has ended.
fn end_or_record(unit: &Unit, grace: Duration, record: &Path) -> Vec<String> {
    let Err(error) = end_unit(unit, grace) else {
        return Vec::new();
    };
    let mut failures = vec![error];
    failures.extend(record_survivors(unit, record).err());
    failures
}

/// End every process of the unit: by request within the grace, then by force. A zero grace
/// requests nothing. A forced end leaves exit code 1, as a signalled runner has on Unix; a
/// runner that has ended keeps its own.
///
/// Success means that each process seen in the unit has ended, also one that a unit inside
/// this one ended and that the host no longer lists.
fn end_unit(unit: &Unit, grace: Duration) -> Result<(), String> {
    if !grace.is_zero() && unit.request_stop().is_ok() {
        let started = Instant::now();
        while matches!(unit.is_empty(), Ok(false)) {
            let left = grace.saturating_sub(started.elapsed());
            if left.is_zero() {
                break;
            }
            thread::sleep(RUNNER_POLL_INTERVAL.min(left));
        }
    }
    match unit.end(1, END_CONFIRMATION) {
        Ok(true) => Ok(()),
        Ok(false) => Err("runner unit did not end before its deadline".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// Name the members of a unit that did not end in its record.
///
/// The unit's handle closes with the run. After that only the record tells the next start that
/// a descendant outlived the first process.
fn record_survivors(unit: &Unit, path: &Path) -> Result<(), String> {
    let survivors = unit
        .process_ids()
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter(|pid| *pid != unit.process_id())
        .filter_map(|pid| {
            let stamp = match process_identity(pid) {
                ProcessState::Dead => return None,
                ProcessState::Live(stamp) => Some(stamp.as_raw()),
                ProcessState::Unknown(_) => None,
            };
            Some(RecordedProcess { pid, stamp })
        })
        .collect();
    write_state_json_atomic(path, "runner-group", &RunnerRecord::of(unit, survivors))
        .map_err(|error| error.to_string())
}

/// One read of a stream: bytes, nothing at its end, or the failure that ended it.
type Chunk = (usize, io::Result<Vec<u8>>);

#[derive(Default)]
struct CapturedStream {
    bytes: Vec<u8>,
    error: Option<String>,
    ended: bool,
}

/// Standard output and standard error of one runner.
///
/// A pipe read has no time limit, so a thread per stream reads and this side waits. A reader
/// whose stream never ends is left behind with its thread; its earlier bytes are kept.
struct RunnerOutput {
    chunks: Receiver<Chunk>,
    streams: [CapturedStream; 2],
}

impl RunnerOutput {
    fn read(stdout: Option<File>, stderr: Option<File>) -> Self {
        let (sender, chunks) = mpsc::channel();
        let mut streams = <[CapturedStream; 2]>::default();
        for (index, (pipe, name)) in [(stdout, "output"), (stderr, "error")]
            .into_iter()
            .enumerate()
        {
            if let Some(pipe) = pipe {
                spawn_reader(index, pipe, sender.clone());
            } else {
                streams[index].error = Some(format!("runner standard {name} pipe was unavailable"));
                streams[index].ended = true;
            }
        }
        Self { chunks, streams }
    }

    /// Take output until both streams end. The result is false when `limit` passes first.
    fn collect(&mut self, limit: Duration) -> bool {
        let started = Instant::now();
        while self.streams.iter().any(|stream| !stream.ended) {
            // A stream that never pauses must not outrun the limit.
            let left = limit.saturating_sub(started.elapsed());
            if left.is_zero() {
                return false;
            }
            match self.chunks.recv_timeout(left) {
                Ok((index, Ok(bytes))) => {
                    self.streams[index].ended = bytes.is_empty();
                    self.streams[index].bytes.extend(bytes);
                }
                Ok((index, Err(error))) => {
                    self.streams[index].ended = true;
                    self.streams[index].error = Some(error.to_string());
                }
                Err(RecvTimeoutError::Timeout) => return false,
                Err(RecvTimeoutError::Disconnected) => {
                    for stream in self.streams.iter_mut().filter(|stream| !stream.ended) {
                        stream.ended = true;
                        stream.error = Some("runner output reader panicked".to_owned());
                    }
                }
            }
        }
        true
    }
}

fn spawn_reader(index: usize, mut pipe: File, sender: Sender<Chunk>) {
    thread::spawn(move || {
        let mut buffer = [0; 8192];
        loop {
            let chunk = match pipe.read(&mut buffer) {
                Ok(count) => Ok(buffer[..count].to_vec()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => Err(error),
            };
            let last = chunk.as_ref().map_or(true, Vec::is_empty);
            if sender.send((index, chunk)).is_err() || last {
                return;
            }
        }
    });
}

/// Identity of a started runner on this host.
///
/// Process number and creation stamp name one process; the stamp needs no boot identity,
/// because it counts from a fixed date. The Unix record has other fields and is refused here.
/// The survivors are the descendants whose end the run could not confirm.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerRecord {
    schema: u32,
    platform: RecordPlatform,
    pid: u32,
    stamp: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    survivors: Vec<RecordedProcess>,
}

/// A process without a stamp could not be observed; whatever has its number counts as it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedProcess {
    pid: u32,
    stamp: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RecordPlatform {
    Windows,
}

impl RunnerRecord {
    const fn of(unit: &Unit, survivors: Vec<RecordedProcess>) -> Self {
        Self {
            schema: RECORD_SCHEMA,
            platform: RecordPlatform::Windows,
            pid: unit.process_id(),
            stamp: unit.stamp().as_raw(),
            survivors,
        }
    }
}

/// Discard one record once its processes are gone. No process is ever ended here.
///
/// The unit of a dead service ends without it, but not at the same instant, so the recorded
/// processes have `limit` to disappear. Another stamp means that the number was reused.
///
/// # Errors
///
/// `LaneBusy` for a recorded process itself and `ProcessUnknown` for a refused observation;
/// both keep the record. A record of another shape is corrupt state and stays as well.
fn settle_record(
    path: &Path,
    limit: Duration,
    observe: &impl Fn(u32) -> ProcessState,
) -> Result<(), GatewayError> {
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(GatewayError::io("read_runner_group", source)),
    };
    let record: RunnerRecord = serde_json::from_str(&source)
        .ok()
        .filter(|record: &RunnerRecord| record.schema == RECORD_SCHEMA)
        .ok_or(GatewayError::CorruptState("runner_group"))?;
    let first = RecordedProcess {
        pid: record.pid,
        stamp: Some(record.stamp),
    };
    let started = Instant::now();
    for RecordedProcess { pid, stamp } in std::iter::once(first).chain(record.survivors) {
        let recorded = stamp.map(ProcessStamp::from_raw);
        loop {
            match observe(pid) {
                ProcessState::Live(stamp) if recorded.is_none_or(|recorded| recorded == stamp) => {}
                ProcessState::Dead | ProcessState::Live(_) => break,
                ProcessState::Unknown(cause) => {
                    return Err(GatewayError::ProcessUnknown {
                        pid,
                        path: path.to_path_buf(),
                        cause,
                    });
                }
            }
            let left = limit.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(GatewayError::LaneBusy {
                    pid: Some(pid),
                    path: path.to_path_buf(),
                });
            }
            thread::sleep(RUNNER_POLL_INTERVAL.min(left));
        }
    }
    fs::remove_file(path).map_err(|source| GatewayError::io("remove_runner_group", source))
}

/// Discard every record of one lane, or name the first that must stay.
fn settle_lane(
    records: &Path,
    limit: Duration,
    observe: &impl Fn(u32) -> ProcessState,
) -> Result<(), GatewayError> {
    let entries = match fs::read_dir(records) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(GatewayError::io("read_runner_group_records", source)),
    };
    for entry in entries {
        let path = entry
            .map_err(|source| GatewayError::io("read_runner_group_record", source))?
            .path();
        if path.extension() != Some(OsStr::new("json")) {
            continue;
        }
        path.file_stem()
            .and_then(OsStr::to_str)
            .and_then(|stem| stem.parse::<u64>().ok())
            .ok_or(GatewayError::CorruptState("runner_group_sequence"))?;
        settle_record(&path, limit, observe)?;
    }
    Ok(())
}

impl Gateway {
    /// Discard the records of ended runners at startup.
    ///
    /// A runner that still lives or cannot be observed keeps its record and only its own lane
    /// busy: a notice names it, and [`execute_runner`] starts nothing beside it.
    pub(crate) fn reconcile_runner_groups(&self) -> Result<(), GatewayError> {
        self.reconcile_runner_groups_with(RUNNER_TERMINATION_GRACE, &process_identity)
    }

    fn reconcile_runner_groups_with(
        &self,
        limit: Duration,
        observe: &impl Fn(u32) -> ProcessState,
    ) -> Result<(), GatewayError> {
        let lanes = match fs::read_dir(self.state_dir().join("runner-groups")) {
            Ok(lanes) => lanes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => return Err(GatewayError::io("read_runner_groups", source)),
        };
        for entry in lanes {
            let entry =
                entry.map_err(|source| GatewayError::io("read_runner_group_lane", source))?;
            let lane = entry
                .file_name()
                .into_string()
                .map_err(|_name| GatewayError::CorruptState("runner_group_lane"))?;
            let Some(_lock) = self.try_lock_lane(&lane)? else {
                continue;
            };
            match settle_lane(&entry.path(), limit, observe) {
                Err(
                    error @ (GatewayError::LaneBusy { .. } | GatewayError::ProcessUnknown { .. }),
                ) => {
                    let _notice = writeln!(
                        io::stderr().lock(),
                        "lane {lane}: runner record kept: {error}"
                    );
                }
                settled => settled?,
            }
        }
        Ok(())
    }

    /// Discard the record of one ended runner, or name the runner that keeps the lane busy.
    ///
    /// It does not wait: startup has already given the runners of a dead service their time,
    /// and a later service pass asks again.
    pub(crate) fn reap_runner_group(&self, lane: &str, seq: u64) -> Result<(), GatewayError> {
        let path = self
            .state_dir()
            .join("runner-groups")
            .join(lane)
            .join(format!("{seq}.json"));
        settle_record(&path, Duration::ZERO, &process_identity)
    }
}

#[cfg(test)]
#[path = "runner_tests.rs"]
mod tests;
