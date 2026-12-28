//! Door half of the protocol-two workspace executor call.

#[cfg(windows)]
use std::cell::RefCell;
#[cfg(unix)]
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::io::Read as _;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
#[cfg(unix)]
use std::process::{Child, ChildStderr, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use execute_command::workspace::{Measurement, Outcome, canonical_digest};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::LaneError;
#[cfg(windows)]
use crate::route_child::{RouteChild, RouteCommand, RouteInput, RouteOutput};
use crate::workspace_executor::StartFailure;
use crate::workspace_node::NodeCall;
use crate::workspace_node::{read_frame_before, write_frame_before};

use super::transport::AuthenticatedNode;
use super::workspace::WorkspaceIntent;
use super::{WorkspaceAllowance, WorkspaceRequest};

fn refusal(kind: &'static str, detail: impl Into<String>) -> LaneError {
    LaneError::input(kind, detail)
}

/// Fresh bytes of the kernel's generator.
#[cfg(unix)]
fn random_nonce() -> io::Result<[u8; 16]> {
    let mut random = [0_u8; 16];
    File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut random))?;
    Ok(random)
}

/// Fresh bytes of the system's preferred generator.
#[cfg(windows)]
fn random_nonce() -> io::Result<[u8; 16]> {
    superloop_cli_common::platform::process::random_bytes().map_err(crate::held::host_error)
}

/// An authenticated route name and the exact owner-held request, before SSH.
pub(super) struct WorkspaceCall {
    frame: NodeCall,
    handle: String,
}

/// One already custodied authority to execute this exact request.
#[derive(Clone, Copy)]
pub(super) enum WorkspaceAdmission<'a> {
    QuickRule(&'a execute_command::workspace::QuickAllowance),
    Allowance(&'a WorkspaceAllowance),
    AllowModeIntent(&'a WorkspaceIntent),
}

impl WorkspaceAdmission<'_> {
    fn check(&self, request: &WorkspaceRequest, id: &str) -> Result<(), LaneError> {
        match self {
            Self::QuickRule(allowance) => allowance
                .check_context(request.envelope(), request.grant())
                .map_err(|error| LaneError::input(error.kind, error.detail)),
            Self::Allowance(allowance) => allowance.check(request),
            Self::AllowModeIntent(intent) => intent.check(request, id),
        }
    }
}

impl WorkspaceCall {
    /// Compose one call only after checking its owner-held admission.
    /// # Errors
    /// Refuses a changed grant, missing placement, invalid id or unavailable randomness.
    pub(crate) fn compose(
        request: &WorkspaceRequest,
        admission: WorkspaceAdmission<'_>,
        node: &AuthenticatedNode,
        request_id: &str,
    ) -> Result<Self, LaneError> {
        admission.check(request, request_id)?;
        if request.grant().node != node.name() {
            return Err(refusal(
                "door-workspace-context-differs",
                "registered route node differs from the protected grant; check register-door-node --node",
            ));
        }
        let placement = request.placement().ok_or_else(|| {
            refusal(
                "door-workspace-context-differs",
                "protected workspace placement is absent",
            )
        })?;
        if request_id.is_empty()
            || request_id.len() > 160
            || !request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "request id differs",
            ));
        }
        let random = random_nonce()
            .map_err(|error| refusal("door-workspace-protocol-refusal", error.to_string()))?;
        let nonce = random
            .iter()
            .fold(String::with_capacity(32), |mut text, byte| {
                use std::fmt::Write as _;
                let _written = write!(text, "{byte:02x}");
                text
            });
        let frame = NodeCall {
            protocol: 2,
            request_id: request_id.to_owned(),
            nonce,
            node: node.name().to_owned(),
            grant: json!(request.grant()),
            placement: json!(placement),
            envelope: json!(request.envelope()),
        };
        let digest = canonical_digest(&frame).map_err(|error| refusal(error.kind, error.detail))?;
        let handle = digest
            .get(..16)
            .ok_or_else(|| refusal("door-workspace-protocol-refusal", "frame handle differs"))?;
        Ok(Self {
            frame,
            handle: handle.to_owned(),
        })
    }

    pub(crate) const fn frame(&self) -> &NodeCall {
        &self.frame
    }

    fn check_echo(&self, value: &Value) -> Result<(), LaneError> {
        if value["schema"] != 1
            || value["request_id"] != self.frame.request_id
            || value["nonce"] != self.frame.nonce
        {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node frame belongs to another request",
            ));
        }
        Ok(())
    }

    /// Check the acknowledgement, including its same-connection frame handle.
    /// # Errors
    /// Refuses an altered echo, unsupported shape or unbounded version.
    pub(crate) fn acknowledge(&self, value: &Value) -> Result<BuildEvidence, LaneError> {
        self.check_echo(value)?;
        let object = value.as_object().ok_or_else(|| {
            refusal(
                "door-workspace-protocol-refusal",
                "node acknowledgement is not an object",
            )
        })?;
        if object.len() != 6 || value["type"] != "ack" || value["frame_handle"] != self.handle {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node acknowledgement differs",
            ));
        }
        let version = value["entry_version"]
            .as_str()
            .filter(|text| {
                !text.is_empty()
                    && text.len() <= 80
                    && text.bytes().all(|byte| byte.is_ascii_graphic())
            })
            .ok_or_else(|| refusal("door-workspace-protocol-refusal", "node build is invalid"))?;
        Ok(BuildEvidence {
            entry_version: version.to_owned(),
            differs: version != env!("CARGO_PKG_VERSION"),
        })
    }
}

/// The release printed by the entry's `--version`, preserved even when it differs.
pub(super) struct BuildEvidence {
    pub(crate) entry_version: String,
    pub(crate) differs: bool,
}

/// Door-owned interpretation of the node's terminal reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Ending {
    Complete,
    NodeDeadline,
    Interrupted(&'static str),
    NothingRan(&'static str),
    OutputLimit,
    OutputIncomplete,
    Incomplete,
}

/// A terminal result, with the node word retained only as evidence.
pub(super) struct WorkspaceResult {
    pub(crate) ending: Ending,
    pub(crate) node_reason: String,
    pub(crate) result: Measurement,
    pub(crate) steps: Vec<Measurement>,
    pub(crate) output_bytes: usize,
    pub(crate) output_incomplete: bool,
    pub(crate) child_started: Option<bool>,
    pub(crate) start_failure: Option<StartFailure>,
    pub(crate) build: BuildEvidence,
    pub(crate) door_cause: Option<&'static str>,
    pub(crate) start_ack_at: Option<Instant>,
    pub(crate) terminal_at: Option<Instant>,
}

/// Distinct child streams, never combined with route diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutputChannel {
    Stdout,
    Stderr,
}

/// The serving caller owns bounded forwarding to its worker.
pub(super) trait WorkspaceOutputSink {
    /// Forward one already counted chunk before the request lifetime.
    /// # Errors
    /// Names a failed or timed-out worker write.
    fn forward(
        &mut self,
        channel: OutputChannel,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), LaneError>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminal {
    schema: u8,
    #[serde(rename = "type")]
    kind: String,
    request_id: String,
    nonce: String,
    result: Measurement,
    steps: Vec<Measurement>,
    output_bytes: usize,
    reason: String,
    output_incomplete: bool,
    #[serde(default)]
    child_started: Option<bool>,
    #[serde(default)]
    start_failure: Option<StartFailure>,
}

impl WorkspaceResult {
    /// Map a terminal by reason, including a pre-start terminal with no steps.
    /// # Errors
    /// Refuses an unrecognized or crossed terminal, never treating it as completed.
    pub(crate) fn from_terminal(
        call: &WorkspaceCall,
        frame: Value,
        build: BuildEvidence,
    ) -> Result<Self, LaneError> {
        let terminal: Terminal = serde_json::from_value(frame)
            .map_err(|error| refusal("door-workspace-protocol-refusal", error.to_string()))?;
        if terminal.schema != 1
            || terminal.kind != "terminal"
            || terminal.request_id != call.frame.request_id
            || terminal.nonce != call.frame.nonce
        {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node terminal belongs to another request",
            ));
        }
        let ending = match terminal.reason.as_str() {
            "node-complete" if !terminal.output_incomplete => Ending::Complete,
            "node-deadline" => Ending::NodeDeadline,
            "node-stopped" => Ending::Interrupted("stop"),
            "node-input-closed" => Ending::Interrupted("input-closed"),
            "node-heartbeat-silence" => Ending::Interrupted("heartbeat-silence"),
            "node-malformed-control" => Ending::Interrupted("malformed-control"),
            "node-output-limit" => Ending::OutputLimit,
            "node-output-incomplete" if terminal.output_incomplete => Ending::OutputIncomplete,
            "node-start-failed" if terminal.start_failure.is_some() => {
                if terminal.child_started == Some(false) {
                    Ending::NothingRan("start-failed")
                } else {
                    Ending::Interrupted("start-failed")
                }
            }
            _ => {
                return Err(refusal(
                    "door-workspace-protocol-refusal",
                    "node terminal reason differs",
                ));
            }
        };
        if terminal.child_started == Some(false)
            && terminal.start_failure.is_none()
            && (!terminal.steps.is_empty() || terminal.output_bytes != 0)
        {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node reports output or steps without a started child",
            ));
        }
        let ending = if terminal.child_started == Some(false) {
            match ending {
                Ending::Interrupted(cause) => Ending::NothingRan(cause),
                Ending::NodeDeadline => Ending::NothingRan("node-command-deadline"),
                other => other,
            }
        } else {
            ending
        };
        if terminal.child_started == Some(false)
            && matches!(
                ending,
                Ending::Complete | Ending::OutputLimit | Ending::OutputIncomplete
            )
        {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node ending differs from observed child start",
            ));
        }
        if matches!(ending, Ending::Complete) && terminal.result.outcome == Outcome::Unknown {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "completed node call has no outcome",
            ));
        }
        let result = Self {
            ending,
            node_reason: terminal.reason,
            result: terminal.result,
            steps: terminal.steps,
            output_bytes: terminal.output_bytes,
            output_incomplete: terminal.output_incomplete,
            child_started: terminal.child_started,
            start_failure: terminal.start_failure,
            build,
            door_cause: None,
            start_ack_at: None,
            terminal_at: None,
        };
        let evidence = result.evidence();
        if !crate::requests::workspace_node_result_matches(&evidence, &evidence["ending"])
            || !crate::requests::workspace_start_failure_matches(
                &evidence,
                &call.frame.envelope["execution"],
            )
        {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node terminal differs from record-readable result",
            ));
        }
        Ok(result)
    }

    pub(crate) fn evidence(&self) -> Value {
        let (state, cause) = match &self.ending {
            Ending::Complete => ("completed", None),
            Ending::NodeDeadline => ("interrupted", Some("node-command-deadline")),
            Ending::Interrupted(cause) => ("interrupted", Some(*cause)),
            Ending::NothingRan(cause) => ("not-started", Some(*cause)),
            Ending::OutputLimit => ("refused", Some("output-limit")),
            Ending::OutputIncomplete => ("incomplete", Some("held-output")),
            Ending::Incomplete => ("unknown", Some("route-incomplete")),
        };
        json!({"node_reason":self.node_reason,"entry_version":self.build.entry_version,
            "entry_version_differs":self.build.differs,"output_incomplete":self.output_incomplete,
            "output_bytes":self.output_bytes,"result":self.result,"steps":self.steps,
            "child_started":self.child_started,
            "start_failure":self.start_failure,
            "ending":state,"cause":cause,"door_cause":self.door_cause})
    }

    /// A shell-style status for a failed start, separate from door refusals.
    pub(crate) fn command_status(&self) -> Option<i32> {
        self.start_failure
            .as_ref()
            .map(|failure| failure.kind.status())
    }
}

/// Exercise the real adapter mapping from the record reader's fixture table.
#[cfg(test)]
pub fn fixture_terminal_evidence(frame: Value) -> Result<Value, LaneError> {
    fixture_terminal_result(frame, &json!({"kind":"Argv","words":[[99]]}))
        .map(|result| result.evidence())
}

#[cfg(test)]
pub fn fixture_failed_start(
    frame: Value,
    execution: &Value,
) -> Result<(Value, Option<i32>), LaneError> {
    fixture_terminal_result(frame, execution)
        .map(|result| (result.evidence(), result.command_status()))
}

#[cfg(test)]
fn fixture_terminal_result(frame: Value, execution: &Value) -> Result<WorkspaceResult, LaneError> {
    let call = WorkspaceCall {
        frame: NodeCall {
            protocol: 2,
            request_id: "R:1a".to_owned(),
            nonce: "fixture".to_owned(),
            node: "fixture-node".to_owned(),
            grant: Value::Null,
            placement: Value::Null,
            envelope: json!({"execution":execution}),
        },
        handle: String::new(),
    };
    let build = BuildEvidence {
        entry_version: "0.11.0".to_owned(),
        differs: false,
    };
    WorkspaceResult::from_terminal(&call, frame, build)
}

/// ´test:unit:workspace-quiet-stop-needs-positive-no-start-evidence´
#[cfg(test)]
#[test]
fn workspace_quiet_stop_needs_positive_no_start_evidence() {
    let frame = json!({"schema":1,"type":"terminal","request_id":"R:1a",
        "nonce":"fixture","result":{"outcome":{"kind":"Exited","code":0},
            "wall_seconds":0.0,"user_cpu_seconds":null,"system_cpu_seconds":null},
        "steps":[],"output_bytes":0,"reason":"node-stopped",
        "output_incomplete":false,"child_started":true});
    let running = fixture_terminal_evidence(frame.clone()).unwrap();
    assert_eq!(running["ending"], "interrupted");
    let mut old = frame.clone();
    old.as_object_mut().unwrap().remove("child_started");
    let unknown_start = fixture_terminal_evidence(old).unwrap();
    assert_eq!(unknown_start["ending"], "interrupted");
    assert!(unknown_start["child_started"].is_null());
    let mut before_start = frame;
    before_start["child_started"] = json!(false);
    assert_eq!(
        fixture_terminal_evidence(before_start).unwrap()["ending"],
        "not-started"
    );
}

fn io_refusal(error: &io::Error) -> LaneError {
    refusal("door-workspace-protocol-refusal", error.to_string())
}

const START_BOUND: Duration = Duration::from_secs(5);
const ACK_BOUND: Duration = Duration::from_secs(30);
const FIRST_FRAME_EXIT_BOUND: Duration = Duration::from_secs(5);
pub(super) const STOP_TERMINAL_BOUND: Duration = Duration::from_secs(5);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const NODE_DRAIN_AND_WRITE: Duration = Duration::from_secs(240);
const FINAL_BOUND: Duration = Duration::from_secs(5);

/// The door's own reason for setting the stop flag, retained beside node cause.
#[derive(Clone, Copy)]
pub(super) struct WorkspaceStop<'a> {
    pub(crate) flag: &'a AtomicBool,
    pub(crate) cause: &'static str,
    pub(crate) selected: Option<&'a super::lifetime::FirstCause>,
}

impl WorkspaceStop<'_> {
    fn cause(self) -> &'static str {
        self.selected
            .and_then(super::lifetime::FirstCause::get)
            .map_or(self.cause, super::lifetime::Cause::name)
    }
}

#[derive(Clone, Copy)]
struct DriverBounds {
    lifetime: Instant,
    acknowledgement: Duration,
    heartbeat_interval: Duration,
    output_limit: usize,
}

/// A started route, which ends with its whole process group.
#[cfg(unix)]
struct ChildGuard(Child);

/// A started route, which ends with its whole unit when the value drops.
#[cfg(windows)]
struct ChildGuard(RouteChild);

fn first_frame_exit_deadline(lifetime: Instant, now: Instant) -> Instant {
    lifetime.min(now + FIRST_FRAME_EXIT_BOUND)
}

/// ´test:unit:workspace-adapter-first-frame-exit-wait-is-five-seconds´
#[cfg(test)]
#[test]
fn workspace_adapter_first_frame_exit_wait_is_five_seconds() {
    let now = Instant::now();
    assert_eq!(
        first_frame_exit_deadline(now + Duration::from_secs(60), now),
        now + Duration::from_secs(5)
    );
    assert_eq!(
        first_frame_exit_deadline(now + Duration::from_secs(2), now),
        now + Duration::from_secs(2)
    );
}

#[cfg(all(test, unix))]
thread_local! {
    static LAST_ROUTE_GROUP: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let group = nix::unistd::Pid::from_raw(self.0.id().cast_signed());
        let _killed = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
        let _reaped = self.0.wait();
    }
}

/// Drain route diagnostics without retaining their text or letting a full pipe
/// block the route. The worker-visible result contains no route stderr.
struct RouteStderrGuard {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RouteStderrGuard {
    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn new(mut stderr: ChildStderr) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let mut bytes = [0_u8; 8192];
            loop {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let mut poll = libc::pollfd {
                    fd: stderr.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLHUP,
                    revents: 0,
                };
                // SAFETY: this thread owns stderr until poll returns.
                let ready = unsafe { libc::poll(&raw mut poll, 1, 100) };
                if ready < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if ready > 0 {
                    match stderr.read(&mut bytes) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    #[cfg(windows)]
    fn new(mut stderr: RouteOutput) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let mut bytes = [0_u8; 8192];
            while !stopped.load(Ordering::Acquire) {
                match stderr.read(&mut bytes, Duration::from_millis(100)) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for RouteStderrGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

enum Control {
    Stop,
    Finish,
}

struct WriterGuard {
    control: mpsc::Sender<Control>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

impl WriterGuard {
    fn stop(&self) {
        let _sent = self.control.send(Control::Stop);
    }
}

impl Drop for WriterGuard {
    fn drop(&mut self) {
        let _sent = self.control.send(Control::Finish);
        if let Some(thread) = self.thread.take() {
            let _joined = thread.join();
        }
    }
}

/// Run one already composed call over a route process. The host route supplies
/// only a fixed remote program; all request bytes travel in the bounded frame.
/// # Errors
/// Refuses a crossed frame, route fault or output above the door's own ceiling.
#[cfg(unix)]
pub(super) fn run_command(
    call: &WorkspaceCall,
    mut command: Command,
    sink: &mut impl WorkspaceOutputSink,
    stop: WorkspaceStop<'_>,
    lifetime: Instant,
) -> Result<WorkspaceResult, LaneError> {
    command.process_group(0);
    let mut child = ChildGuard(
        command
            .spawn()
            .map_err(|error| refusal("door-compute-tool-refusal", error.to_string()))?,
    );
    #[cfg(test)]
    LAST_ROUTE_GROUP.set(child.0.id().cast_signed());
    let _route_stderr = child.0.stderr.take().map(RouteStderrGuard::new);
    let input = child
        .0
        .stdin
        .take()
        .ok_or_else(|| refusal("door-compute-tool-refusal", "route input is absent"))?;
    let mut output = child
        .0
        .stdout
        .take()
        .ok_or_else(|| refusal("door-compute-tool-refusal", "route output is absent"))?;
    run_route(call, &mut child, input, &mut output, sink, stop, lifetime)
}

/// Run one already composed call over a route process. The host route supplies
/// only a fixed remote program; all request bytes travel in the bounded frame.
/// The route and everything it started form one unit, which ends with this call.
/// # Errors
/// Refuses a crossed frame, route fault or output above the door's own ceiling.
#[cfg(windows)]
pub(super) fn run_command(
    call: &WorkspaceCall,
    command: RouteCommand,
    sink: &mut impl WorkspaceOutputSink,
    stop: WorkspaceStop<'_>,
    lifetime: Instant,
) -> Result<WorkspaceResult, LaneError> {
    let mut child = ChildGuard(
        RouteChild::spawn(command)
            .map_err(|error| refusal("door-compute-tool-refusal", error.to_string()))?,
    );
    let _route_stderr = child.0.diagnostics.take().map(RouteStderrGuard::new);
    let input = child
        .0
        .input
        .take()
        .ok_or_else(|| refusal("door-compute-tool-refusal", "route input is absent"))?;
    let mut output = child
        .0
        .output
        .take()
        .ok_or_else(|| refusal("door-compute-tool-refusal", "route output is absent"))?;
    run_route(
        call,
        &mut child,
        RefCell::new(input),
        &mut output,
        sink,
        stop,
        lifetime,
    )
}

/// The ends of a route that the driver takes. On Unix any pair of descriptors serves.
#[cfg(windows)]
type I = RefCell<RouteInput>;
#[cfg(windows)]
type O = RouteOutput;

/// Drive the started route and name a node entry that ended without a frame.
fn run_route<#[cfg(unix)] I: AsRawFd + Send + 'static, #[cfg(unix)] O: AsRawFd + io::Read>(
    call: &WorkspaceCall,
    child: &mut ChildGuard,
    input: I,
    output: &mut O,
    sink: &mut impl WorkspaceOutputSink,
    stop: WorkspaceStop<'_>,
    lifetime: Instant,
) -> Result<WorkspaceResult, LaneError> {
    let mut first_frame_seen = false;
    let answer = run_stream(
        call,
        input,
        output,
        sink,
        stop,
        DriverBounds {
            lifetime,
            acknowledgement: ACK_BOUND,
            heartbeat_interval: HEARTBEAT_INTERVAL,
            output_limit: crate::workspace_node::MAX_OUTPUT_BYTES,
        },
        &mut first_frame_seen,
    );
    if answer.is_err() && !first_frame_seen {
        let exit_bound = first_frame_exit_deadline(lifetime, Instant::now());
        loop {
            if let Ok(Some(status)) = child.0.try_wait() {
                if matches!(status.code(), Some(126 | 127)) {
                    return Err(refusal(
                        "door-compute-tool-refusal",
                        "registered node entry is absent or cannot run; install superloop-lane-node-exec",
                    ));
                }
                break;
            }
            if Instant::now() >= exit_bound {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    answer
}

/// Drive protocol two over one already connected pair of descriptors.
/// The process fixture uses this same driver against a separate test process.
// The one connection's control, output and terminal progression stays together
// so a terminal already read wins over a later closed control pipe.
#[allow(clippy::too_many_lines)]
fn run_stream<#[cfg(unix)] I: AsRawFd + Send + 'static, #[cfg(unix)] O: AsRawFd + io::Read>(
    call: &WorkspaceCall,
    input: I,
    output: &mut O,
    sink: &mut impl WorkspaceOutputSink,
    stop: WorkspaceStop<'_>,
    bounds: DriverBounds,
    first_frame_seen: &mut bool,
) -> Result<WorkspaceResult, LaneError> {
    write_frame_before(&input, call.frame(), Instant::now() + START_BOUND)
        .map_err(|error| io_refusal(&error))?;
    let first = read_frame_before(
        output,
        bounds.lifetime.min(Instant::now() + bounds.acknowledgement),
        stop.flag,
    )
    .map_err(|error| io_refusal(&error))?;
    *first_frame_seen = true;
    if first["type"] == "refusal" {
        let object = first.as_object().ok_or_else(|| {
            refusal(
                "door-workspace-protocol-refusal",
                "node refusal is not an object",
            )
        })?;
        let kind = first["reason"].as_str().ok_or_else(|| {
            refusal(
                "door-workspace-protocol-refusal",
                "node refusal has no reason",
            )
        })?;
        let recognized = match kind {
            "door-workspace-context-differs" => "door-workspace-context-differs",
            "door-workspace-unregistered" => "door-workspace-unregistered",
            "door-workspace-protocol-refusal" => "door-workspace-protocol-refusal",
            "door-workspace-version-refusal" => "door-workspace-version-refusal",
            _ => {
                return Err(refusal(
                    "door-workspace-protocol-refusal",
                    "node refusal differs",
                ));
            }
        };
        if object.len() != 3 || first["schema"] != 1 {
            return Err(refusal(
                "door-workspace-protocol-refusal",
                "node refusal differs",
            ));
        }
        return Err(refusal(
            recognized,
            format!(
                "node entry refused before acknowledgement; check registered node, grant and placement ({kind})"
            ),
        ));
    }
    let build = call.acknowledge(&first)?;
    let (control_tx, control_rx) = mpsc::channel();
    let (started_tx, started_rx) = mpsc::channel();
    let writer = thread::spawn(move || -> io::Result<()> {
        let start = write_frame_before(
            &input,
            &json!({"schema":1,"type":"start"}),
            Instant::now() + START_BOUND,
        );
        let _sent = started_tx.send(start.as_ref().err().map(ToString::to_string));
        start?;
        loop {
            match control_rx.recv_timeout(bounds.heartbeat_interval) {
                Ok(Control::Stop) => {
                    let _sent = write_frame_before(
                        &input,
                        &json!({"schema":1,"type":"stop"}),
                        Instant::now() + START_BOUND,
                    );
                    return Ok(());
                }
                Ok(Control::Finish) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => write_frame_before(
                    &input,
                    &json!({"schema":1,"type":"heartbeat"}),
                    Instant::now() + START_BOUND,
                )?,
            }
        }
    });
    let mut writer = Some(WriterGuard {
        control: control_tx,
        thread: Some(writer),
    });
    let started = started_rx.recv_timeout(START_BOUND).map_err(|error| {
        refusal(
            "door-workspace-protocol-refusal",
            format!("start was not sent: {error}"),
        )
    })?;
    if let Some(error) = started {
        let no_stop = AtomicBool::new(false);
        if let Ok(frame) = read_frame_before(
            output,
            bounds.lifetime.min(Instant::now() + START_BOUND),
            &no_stop,
        ) && frame["type"] == "terminal"
        {
            return WorkspaceResult::from_terminal(call, frame, build);
        }
        return Err(refusal("door-workspace-protocol-refusal", error));
    }
    let terminal_deadline = bounds.lifetime.min(
        Instant::now()
            + Duration::from_millis(call.frame.envelope["deadline_ms"].as_u64().unwrap_or(0))
            + NODE_DRAIN_AND_WRITE
            + FINAL_BOUND,
    );
    let mut forwarded = 0_usize;
    let mut sent_stop = false;
    let mut stop_deadline = None;
    let mut frame_fault = None;
    let never_stop = AtomicBool::new(false);
    let mut start_ack_at = None;
    let mut terminal_at = None;
    let terminal = loop {
        let check_stop = if sent_stop { &never_stop } else { stop.flag };
        let frame = match read_frame_before(
            output,
            stop_deadline.unwrap_or(terminal_deadline),
            check_stop,
        ) {
            Ok(frame) => frame,
            Err(error) if error.kind() == io::ErrorKind::Interrupted && !sent_stop => {
                if let Some(writer) = writer.take() {
                    writer.stop();
                    drop(writer);
                }
                sent_stop = true;
                stop_deadline = Some(terminal_deadline.min(Instant::now() + STOP_TERMINAL_BOUND));
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                frame_fault = Some("node output frame is malformed");
                break None;
            }
            Err(_) => {
                if !sent_stop && let Some(writer) = &writer {
                    writer.stop();
                }
                break None;
            }
        };
        match frame["type"].as_str() {
            Some("started") if start_ack_at.is_none() => {
                if frame
                    != json!({"schema":1,"type":"started","request_id":call.frame.request_id,"nonce":call.frame.nonce})
                {
                    frame_fault = Some("node start acknowledgement differs");
                    break None;
                }
                start_ack_at = Some(Instant::now());
            }
            Some("terminal") => {
                terminal_at = Some(Instant::now());
                break Some(frame);
            }
            Some("stdout" | "stderr") => {
                if start_ack_at.is_none() {
                    frame_fault = Some("node output precedes start acknowledgement");
                    break None;
                }
                if frame["schema"] != 1 || frame.as_object().is_none_or(|o| o.len() != 3) {
                    frame_fault = Some("node output frame shape differs");
                    break None;
                }
                let bytes = frame["bytes"].as_array().ok_or_else(|| {
                    refusal(
                        "door-workspace-protocol-refusal",
                        "node output bytes differ",
                    )
                })?;
                forwarded = forwarded.checked_add(bytes.len()).ok_or_else(|| {
                    refusal("door-output-limit-refusal", "node output length overflow")
                })?;
                if forwarded > bounds.output_limit {
                    break None;
                }
                let bytes = bytes
                    .iter()
                    .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| {
                        refusal(
                            "door-workspace-protocol-refusal",
                            "node output byte differs",
                        )
                    })?;
                let channel = if frame["type"] == "stdout" {
                    OutputChannel::Stdout
                } else {
                    OutputChannel::Stderr
                };
                sink.forward(channel, &bytes, bounds.lifetime)?;
            }
            _ => {
                frame_fault = Some("node frame kind differs");
                break None;
            }
        }
    };
    drop(writer);
    if let Some(detail) = frame_fault {
        return Err(refusal("door-workspace-protocol-refusal", detail));
    }
    let Some(terminal) = terminal else {
        if forwarded > bounds.output_limit {
            return Err(refusal(
                "door-output-limit-refusal",
                "door output exceeded its forwarding ceiling",
            ));
        }
        return Ok(WorkspaceResult {
            ending: Ending::Incomplete,
            node_reason: "unobserved".to_owned(),
            result: Measurement {
                outcome: Outcome::Unknown,
                wall_seconds: None,
                user_cpu_seconds: None,
                system_cpu_seconds: None,
            },
            steps: Vec::new(),
            output_bytes: forwarded,
            output_incomplete: true,
            child_started: None,
            start_failure: None,
            build,
            door_cause: sent_stop.then_some(stop.cause()),
            start_ack_at,
            terminal_at: None,
        });
    };
    let mut result = WorkspaceResult::from_terminal(call, terminal, build)?;
    result.start_ack_at = start_ack_at;
    result.terminal_at = terminal_at;
    if result.output_bytes != forwarded {
        return Err(refusal(
            "door-workspace-protocol-refusal",
            "node output count differs from forwarded bytes",
        ));
    }
    if sent_stop {
        result.door_cause = Some(stop.cause());
    }
    Ok(result)
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use execute_command::workspace::Execution;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    pub fn run_fixture_command(
        call: &WorkspaceCall,
        identity: &std::path::Path,
        sink: &mut impl WorkspaceOutputSink,
        stop: WorkspaceStop<'_>,
        lifetime: Instant,
    ) -> Result<WorkspaceResult, LaneError> {
        let (input, mut output, _child) = process_fixture(identity, Duration::from_secs(10));
        let mut first_frame_seen = false;
        run_stream(
            call,
            input,
            &mut output,
            sink,
            stop,
            DriverBounds {
                lifetime,
                acknowledgement: ACK_BOUND,
                heartbeat_interval: HEARTBEAT_INTERVAL,
                output_limit: crate::workspace_node::MAX_OUTPUT_BYTES,
            },
            &mut first_frame_seen,
        )
    }

    #[derive(Default)]
    struct Collected {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }
    impl WorkspaceOutputSink for Collected {
        fn forward(
            &mut self,
            channel: OutputChannel,
            bytes: &[u8],
            _deadline: Instant,
        ) -> Result<(), LaneError> {
            match channel {
                OutputChannel::Stdout => self.stdout.extend_from_slice(bytes),
                OutputChannel::Stderr => self.stderr.extend_from_slice(bytes),
            }
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    enum MockOutput {
        Ceiling,
        CountMismatch,
        Malformed,
        TerminalBeforeStart,
        TerminalBeforeStarted,
        BadStarted,
    }

    fn mock_output(case: MockOutput) -> (Result<WorkspaceResult, LaneError>, Collected) {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let (door_input, mut node_input) = UnixStream::pair().unwrap();
        let (mut node_output, mut door_output) = UnixStream::pair().unwrap();
        let ack = json!({"schema":1,"type":"ack","request_id":call.frame.request_id,
            "nonce":call.frame.nonce,"frame_handle":call.handle,
            "entry_version":env!("CARGO_PKG_VERSION")});
        let terminal = json!({"schema":1,"type":"terminal",
            "request_id":call.frame.request_id,"nonce":call.frame.nonce,
            "result":{"outcome":{"kind":"Exited","code":0},"wall_seconds":0.0,
                "user_cpu_seconds":null,"system_cpu_seconds":null},
            "steps":[{"outcome":{"kind":"Exited","code":0},"wall_seconds":0.0,
                "user_cpu_seconds":null,"system_cpu_seconds":null}],
            "output_bytes":1,"reason":"node-complete","output_incomplete":false});
        let node = thread::spawn(move || {
            let _call = crate::workspace_node::read_frame(&mut node_input).unwrap();
            if matches!(case, MockOutput::TerminalBeforeStart) {
                drop(node_input);
                crate::workspace_node::write_frame(&mut node_output, &ack).unwrap();
                let terminal = json!({"schema":1,"type":"terminal",
                    "request_id":ack["request_id"],"nonce":ack["nonce"],
                    "result":{"outcome":{"kind":"TimedOut"},"wall_seconds":0.0,
                        "user_cpu_seconds":null,"system_cpu_seconds":null},
                    "steps":[],"output_bytes":0,"reason":"node-stopped",
                    "output_incomplete":false,"child_started":false});
                crate::workspace_node::write_frame(&mut node_output, &terminal).unwrap();
                return;
            }
            crate::workspace_node::write_frame(&mut node_output, &ack).unwrap();
            let _start = crate::workspace_node::read_frame(&mut node_input).unwrap();
            if matches!(case, MockOutput::TerminalBeforeStarted) {
                crate::workspace_node::write_frame(
                    &mut node_output,
                    &json!({"schema":1,"type":"terminal","request_id":ack["request_id"],
                        "nonce":ack["nonce"],"result":{"outcome":{"kind":"TimedOut"},
                        "wall_seconds":null,"user_cpu_seconds":null,"system_cpu_seconds":null},
                        "steps":[],"output_bytes":0,"reason":"node-heartbeat-silence",
                        "output_incomplete":false,"child_started":false}),
                )
                .unwrap();
                return;
            }
            if matches!(case, MockOutput::BadStarted) {
                crate::workspace_node::write_frame(
                    &mut node_output,
                    &json!({"schema":1,"type":"started","request_id":"other","nonce":ack["nonce"]}),
                )
                .unwrap();
                return;
            }
            crate::workspace_node::write_frame(&mut node_output,
                &json!({"schema":1,"type":"started","request_id":ack["request_id"],"nonce":ack["nonce"]})).unwrap();
            let output = match case {
                MockOutput::Ceiling => json!({"schema":1,"type":"stdout","bytes":[1,2,3,4,5]}),
                MockOutput::CountMismatch => {
                    json!({"schema":1,"type":"stdout","bytes":[1,2]})
                }
                MockOutput::Malformed => json!({"schema":1,"type":"stdout","bytes":"bad"}),
                MockOutput::TerminalBeforeStart
                | MockOutput::TerminalBeforeStarted
                | MockOutput::BadStarted => unreachable!(),
            };
            crate::workspace_node::write_frame(&mut node_output, &output).unwrap();
            if matches!(case, MockOutput::CountMismatch) {
                crate::workspace_node::write_frame(&mut node_output, &terminal).unwrap();
            }
        });
        let mut collected = Collected::default();
        let answer = run_stream(
            &call,
            door_input,
            &mut door_output,
            &mut collected,
            WorkspaceStop {
                flag: &AtomicBool::new(false),
                cause: "fixture-stop",
                selected: None,
            },
            DriverBounds {
                lifetime: Instant::now() + Duration::from_secs(5),
                acknowledgement: ACK_BOUND,
                heartbeat_interval: Duration::from_secs(1),
                output_limit: 4,
            },
            &mut false,
        );
        node.join().unwrap();
        (answer, collected)
    }

    /// ´test:unit:workspace-adapter-refuses-output-ceiling-count-and-frame´
    #[test]
    fn workspace_adapter_refuses_output_ceiling_count_and_frame() {
        for (case, kind) in [
            (MockOutput::Ceiling, "door-output-limit-refusal"),
            (MockOutput::CountMismatch, "door-workspace-protocol-refusal"),
            (MockOutput::Malformed, "door-workspace-protocol-refusal"),
        ] {
            let (answer, collected) = mock_output(case);
            assert_eq!(answer.err().unwrap().kind, kind);
            if matches!(case, MockOutput::Ceiling) {
                assert_eq!(collected.stdout, [] as [u8; 0]);
            }
        }
    }

    /// ´test:unit:workspace-adapter-terminal-before-started-retains-node-cause´
    #[test]
    fn workspace_adapter_terminal_before_started_retains_node_cause() {
        let (answer, _) = mock_output(MockOutput::TerminalBeforeStarted);
        let result = answer.unwrap();
        assert_eq!(result.ending, Ending::NothingRan("heartbeat-silence"));
        assert!(result.start_ack_at.is_none());
        let (answer, _) = mock_output(MockOutput::BadStarted);
        assert_eq!(
            answer.err().unwrap().kind,
            "door-workspace-protocol-refusal"
        );
    }

    /// ´test:unit:workspace-adapter-stop-before-started-retains-terminal´
    #[test]
    fn workspace_adapter_stop_before_started_retains_terminal() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let (door_input, mut node_input) = UnixStream::pair().unwrap();
        let (mut node_output, mut door_output) = UnixStream::pair().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        node_input
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let node_stop = Arc::clone(&stop);
        let ack = json!({"schema":1,"type":"ack","request_id":call.frame.request_id,
            "nonce":call.frame.nonce,"frame_handle":call.handle,
            "entry_version":env!("CARGO_PKG_VERSION")});
        let node = thread::spawn(move || {
            let _call = crate::workspace_node::read_frame(&mut node_input).unwrap();
            crate::workspace_node::write_frame(&mut node_output, &ack).unwrap();
            assert_eq!(
                crate::workspace_node::read_frame(&mut node_input).unwrap()["type"],
                "start"
            );
            node_stop.store(true, Ordering::Release);
            assert_eq!(
                crate::workspace_node::read_frame(&mut node_input).unwrap()["type"],
                "stop"
            );
            crate::workspace_node::write_frame(
                &mut node_output,
                &json!({"schema":1,"type":"terminal","request_id":ack["request_id"],
                    "nonce":ack["nonce"],"result":{"outcome":{"kind":"TimedOut"},
                    "wall_seconds":null,"user_cpu_seconds":null,"system_cpu_seconds":null},
                    "steps":[],"output_bytes":0,"reason":"node-stopped",
                    "output_incomplete":false,"child_started":false}),
            )
            .unwrap();
        });
        let answer = run_stream(
            &call,
            door_input,
            &mut door_output,
            &mut Collected::default(),
            WorkspaceStop {
                flag: &stop,
                cause: "fixture-stop",
                selected: None,
            },
            DriverBounds {
                lifetime: Instant::now() + Duration::from_secs(10),
                acknowledgement: ACK_BOUND,
                heartbeat_interval: Duration::from_secs(1),
                output_limit: 4,
            },
            &mut false,
        );
        node.join().unwrap();
        let result = answer.unwrap();
        assert_eq!(result.ending, Ending::NothingRan("stop"));
        assert_eq!(result.door_cause, Some("fixture-stop"));
        assert!(result.start_ack_at.is_none());
    }

    /// ´test:unit:workspace-adapter-names-version-and-older-peer-refusals´
    #[test]
    fn workspace_adapter_names_version_and_older_peer_refusals() {
        for kind in [
            "door-workspace-version-refusal",
            "door-workspace-protocol-refusal",
        ] {
            let fixture = crate::workspace_node::tests::Fixture::new();
            let frame = fixture.call(Execution::Argv {
                words: vec![b"/bin/true".to_vec()],
            });
            let digest = canonical_digest(&frame).unwrap();
            let call = WorkspaceCall {
                frame,
                handle: digest[..16].to_owned(),
            };
            let (door_input, mut node_input) = UnixStream::pair().unwrap();
            let (mut node_output, mut door_output) = UnixStream::pair().unwrap();
            let node = thread::spawn(move || {
                let _call = crate::workspace_node::read_frame(&mut node_input).unwrap();
                crate::workspace_node::write_frame(
                    &mut node_output,
                    &json!({"schema":1,"type":"refusal","reason":kind}),
                )
                .unwrap();
            });
            let answer = run_stream(
                &call,
                door_input,
                &mut door_output,
                &mut Collected::default(),
                WorkspaceStop {
                    flag: &AtomicBool::new(false),
                    cause: "fixture-stop",
                    selected: None,
                },
                DriverBounds {
                    lifetime: Instant::now() + Duration::from_secs(5),
                    acknowledgement: ACK_BOUND,
                    heartbeat_interval: Duration::from_secs(1),
                    output_limit: 4,
                },
                &mut false,
            );
            node.join().unwrap();
            assert_eq!(answer.err().unwrap().kind, kind);
        }
    }

    /// ´test:unit:workspace-adapter-terminal-precedes-closed-start-write´
    #[test]
    fn workspace_adapter_terminal_precedes_closed_start_write() {
        let (answer, collected) = mock_output(MockOutput::TerminalBeforeStart);
        let result = answer.expect("terminal frame wins over closed control channel");
        assert_eq!(result.ending, Ending::NothingRan("stop"));
        assert_eq!(collected.stdout, [] as [u8; 0]);
    }

    fn process_fixture(
        identity: &std::path::Path,
        silence: Duration,
    ) -> (UnixStream, UnixStream, ChildGuard) {
        process_fixture_with_start(identity, silence, Duration::from_secs(10))
    }

    #[allow(unsafe_code)]
    fn process_fixture_with_start(
        identity: &std::path::Path,
        silence: Duration,
        start_wait: Duration,
    ) -> (UnixStream, UnixStream, ChildGuard) {
        let (door_input, node_input) = UnixStream::pair().expect("call pipe");
        let (node_output, door_output) = UnixStream::pair().expect("reply pipe");
        door_output
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("reply bound");
        let node_input_fd = node_input.as_raw_fd();
        let node_output_fd = node_output.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "workspace_node::tests::workspace_node_process_entry_fixture",
                "--nocapture",
            ])
            .env("SUPERLOOP_NODE_PROCESS_FIXTURE", "1")
            .env("SUPERLOOP_NODE_PROCESS_IDENTITY", identity)
            .env(
                "SUPERLOOP_NODE_PROCESS_SILENCE_MS",
                silence.as_millis().to_string(),
            )
            .env(
                "SUPERLOOP_NODE_PROCESS_START_MS",
                start_wait.as_millis().to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        // SAFETY: only async-signal-safe descriptor operations run after fork.
        unsafe {
            command.pre_exec(move || {
                let source_input = libc::fcntl(node_input_fd, libc::F_DUPFD_CLOEXEC, 10);
                let source_output = libc::fcntl(node_output_fd, libc::F_DUPFD_CLOEXEC, 10);
                if source_input < 0
                    || source_output < 0
                    || libc::dup2(source_input, 3) < 0
                    || libc::dup2(source_output, 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                libc::close(source_input);
                libc::close(source_output);
                Ok(())
            });
        }
        let child = ChildGuard(command.spawn().expect("node process fixture"));
        drop(node_input);
        drop(node_output);
        (door_input, door_output, child)
    }

    fn custodied_request(
        fixture: &crate::workspace_node::tests::Fixture,
        envelope: &execute_command::workspace::Envelope,
    ) -> WorkspaceRequest {
        use std::fs;
        let runs = fixture.root.path().join("runs");
        fs::create_dir_all(runs.join("R")).expect("run directory");
        let snapshot = json!({"grant":fixture.grant,"digest":fixture.grant.digest().unwrap()});
        let saved = json!({"schema":1,"phase":"started","loop":"alpha","run":"R",
            "worker_uid":3000,"door_scope":"work","plan":{"loop":"alpha","run":"R",
            "compute_workspace":snapshot,"compute_placement":fixture.placement}});
        let reservation = crate::launch::reservation_path(&runs, "R");
        crate::launch::publish_reservation(&reservation, &saved).expect("reservation");
        let held = fs::File::open(&runs).expect("runs descriptor").into();
        let registration = super::super::Registration {
            loop_name: "alpha".into(),
            run: "R".into(),
            worker_uid: 3000,
            loop_uid: crate::workspace_node::tests::Fixture::owner(),
            scope: super::super::Scope::Work,
            mirror_ref: "refs/heads/lane/R".into(),
        };
        super::super::workspace_request(
            &held,
            &registration,
            crate::workspace_node::tests::Fixture::owner(),
            &fixture.grant.node,
            &serde_json::to_vec(envelope).expect("wire"),
        )
        .expect("custodied request")
    }

    /// ´test:unit:workspace-adapter-maps-real-process-completion-and-output´
    #[test]
    fn workspace_adapter_maps_real_process_completion_and_output() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Shell {
            shell: "/bin/sh".into(),
            text: "printf answer; printf warning >&2".into(),
        });
        let digest = canonical_digest(&frame).expect("frame digest");
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let (input, mut output, mut child) =
            process_fixture(&fixture.identity, Duration::from_secs(2));
        let mut collected = Collected::default();
        let result = run_stream(
            &call,
            input,
            &mut output,
            &mut collected,
            WorkspaceStop {
                flag: &AtomicBool::new(false),
                cause: "fixture-stop",
                selected: None,
            },
            DriverBounds {
                lifetime: Instant::now() + Duration::from_secs(15),
                acknowledgement: ACK_BOUND,
                heartbeat_interval: Duration::from_millis(100),
                output_limit: crate::workspace_node::MAX_OUTPUT_BYTES,
            },
            &mut false,
        )
        .expect("node call");
        assert_eq!(result.ending, Ending::Complete);
        assert_eq!(collected.stdout, b"answer");
        assert_eq!(collected.stderr, b"warning");
        assert!(!result.build.differs);
        assert!(child.0.wait().expect("node exit").success());
    }

    /// ´test:unit:workspace-adapter-driver-sends-stop-after-stream-event´
    #[test]
    fn workspace_adapter_driver_sends_stop_after_stream_event() {
        struct StopOnOutput {
            seen: Vec<u8>,
            stop: Arc<AtomicBool>,
        }
        impl WorkspaceOutputSink for StopOnOutput {
            fn forward(
                &mut self,
                _channel: OutputChannel,
                bytes: &[u8],
                _deadline: Instant,
            ) -> Result<(), LaneError> {
                self.seen.extend_from_slice(bytes);
                self.stop.store(true, Ordering::Release);
                Ok(())
            }
        }
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Shell {
            shell: "/bin/sh".into(),
            text: "printf ready; exec /usr/bin/sleep 30".into(),
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let (input, mut output, mut child) =
            process_fixture(&fixture.identity, Duration::from_secs(10));
        let stop = Arc::new(AtomicBool::new(false));
        let mut sink = StopOnOutput {
            seen: Vec::new(),
            stop: Arc::clone(&stop),
        };
        let result = run_stream(
            &call,
            input,
            &mut output,
            &mut sink,
            WorkspaceStop {
                flag: &stop,
                cause: "worker-disconnected",
                selected: None,
            },
            DriverBounds {
                lifetime: Instant::now() + Duration::from_secs(15),
                acknowledgement: ACK_BOUND,
                heartbeat_interval: Duration::from_millis(100),
                output_limit: crate::workspace_node::MAX_OUTPUT_BYTES,
            },
            &mut false,
        )
        .unwrap();
        assert_eq!(sink.seen, b"ready");
        assert_eq!(result.ending, Ending::Interrupted("stop"));
        assert_eq!(result.door_cause, Some("worker-disconnected"));
        assert_eq!(result.evidence()["door_cause"], "worker-disconnected");
        assert!(child.0.wait().unwrap().success());
    }

    /// ´test:unit:workspace-adapter-acknowledged-stop-closes-input-before-terminal´
    #[test]
    fn workspace_adapter_acknowledged_stop_closes_input_before_terminal() {
        struct StopOnChunk(Arc<AtomicBool>);
        impl WorkspaceOutputSink for StopOnChunk {
            fn forward(
                &mut self,
                _channel: OutputChannel,
                _bytes: &[u8],
                _deadline: Instant,
            ) -> Result<(), LaneError> {
                self.0.store(true, Ordering::Release);
                Ok(())
            }
        }
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let (door_input, mut node_input) = UnixStream::pair().unwrap();
        let (mut node_output, mut door_output) = UnixStream::pair().unwrap();
        node_input
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let ack = json!({"schema":1,"type":"ack","request_id":call.frame.request_id,
            "nonce":call.frame.nonce,"frame_handle":call.handle,
            "entry_version":env!("CARGO_PKG_VERSION")});
        let node = thread::spawn(move || {
            let _call = crate::workspace_node::read_frame(&mut node_input).unwrap();
            crate::workspace_node::write_frame(&mut node_output, &ack).unwrap();
            assert_eq!(
                crate::workspace_node::read_frame(&mut node_input).unwrap()["type"],
                "start"
            );
            crate::workspace_node::write_frame(&mut node_output,
                &json!({"schema":1,"type":"started","request_id":ack["request_id"],"nonce":ack["nonce"]})).unwrap();
            crate::workspace_node::write_frame(
                &mut node_output,
                &json!({"schema":1,"type":"stdout","bytes":[1]}),
            )
            .unwrap();
            assert_eq!(
                crate::workspace_node::read_frame(&mut node_input).unwrap()["type"],
                "stop"
            );
            let mut byte = [0_u8; 1];
            assert_eq!(
                node_input.read(&mut byte).unwrap(),
                0,
                "input closes after stop"
            );
            crate::workspace_node::write_frame(
                &mut node_output,
                &json!({"schema":1,"type":"terminal","request_id":ack["request_id"],
                    "nonce":ack["nonce"],"result":{"outcome":{"kind":"Signalled","signal":15},
                    "wall_seconds":0.0,"user_cpu_seconds":null,"system_cpu_seconds":null},
                    "steps":[],"output_bytes":1,"reason":"node-stopped",
                    "output_incomplete":false}),
            )
            .unwrap();
        });
        let stop = Arc::new(AtomicBool::new(false));
        let result = run_stream(
            &call,
            door_input,
            &mut door_output,
            &mut StopOnChunk(Arc::clone(&stop)),
            WorkspaceStop {
                flag: &stop,
                cause: "worker-disconnected",
                selected: None,
            },
            DriverBounds {
                lifetime: Instant::now() + Duration::from_secs(60),
                acknowledgement: ACK_BOUND,
                heartbeat_interval: Duration::from_secs(30),
                output_limit: crate::workspace_node::MAX_OUTPUT_BYTES,
            },
            &mut false,
        )
        .unwrap();
        node.join().unwrap();
        assert_eq!(result.ending, Ending::Interrupted("stop"));
        assert_eq!(result.door_cause, Some("worker-disconnected"));
    }

    /// ´test:unit:workspace-adapter-refuses-node-mismatch-before-route-spawn´
    #[test]
    fn workspace_adapter_refuses_node_mismatch_before_route_spawn() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let envelope = execute_command::workspace::Envelope::decode(frame.envelope).unwrap();
        let request = custodied_request(&fixture, &envelope);
        let allowance = super::super::workspace::fixture_allowance(&request);
        let foreign = super::super::transport::fixture_node("foreign-node");
        let error = WorkspaceCall::compose(
            &request,
            WorkspaceAdmission::Allowance(&allowance),
            &foreign,
            "R:1",
        )
        .err()
        .expect("node mismatch");
        assert_eq!(error.kind, "door-workspace-context-differs");
        assert!(error.detail.contains("register-door-node --node"));
        let own = super::super::transport::fixture_node(&fixture.grant.node);
        let call = WorkspaceCall::compose(
            &request,
            WorkspaceAdmission::Allowance(&allowance),
            &own,
            "R:1",
        )
        .expect("registered node and protected request");
        assert_eq!(call.frame.node, fixture.grant.node);
        assert_eq!(call.frame.grant, json!(fixture.grant));
        assert_eq!(call.frame.placement, fixture.placement);
        assert_eq!(call.frame.envelope, json!(envelope));
    }

    /// ´test:unit:workspace-adapter-crossed-ack-and-version-drift-are-visible´
    #[test]
    fn workspace_adapter_crossed_ack_and_version_drift_are_visible() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let ack = json!({"schema":1,"type":"ack","request_id":call.frame.request_id,
            "nonce":call.frame.nonce,"frame_handle":call.handle,"entry_version":"0.0.0"});
        let build = call
            .acknowledge(&ack)
            .expect("version difference is evidence");
        assert!(build.differs);
        assert_eq!(build.entry_version, "0.0.0");
        let mut crossed = ack;
        crossed["nonce"] = json!("f00d");
        assert_eq!(
            call.acknowledge(&crossed).err().expect("crossed ack").kind,
            "door-workspace-protocol-refusal"
        );
        let terminal = json!({"schema":1,"type":"terminal","request_id":"another",
            "nonce":call.frame.nonce,"result":{"outcome":{"kind":"Unknown"},
                "wall_seconds":null,"user_cpu_seconds":null,"system_cpu_seconds":null},
            "steps":[],"output_bytes":0,"reason":"node-complete","output_incomplete":false});
        let build = call
            .acknowledge(&json!({"schema":1,"type":"ack",
            "request_id":call.frame.request_id,"nonce":call.frame.nonce,
            "frame_handle":call.handle,"entry_version":"0.0.0"}))
            .unwrap();
        assert_eq!(
            WorkspaceResult::from_terminal(&call, terminal, build)
                .err()
                .expect("crossed terminal")
                .kind,
            "door-workspace-protocol-refusal"
        );
    }

    /// ´test:unit:workspace-adapter-maps-every-prestart-terminal-by-reason´
    #[test]
    fn workspace_adapter_maps_every_prestart_terminal_by_reason() {
        use std::net::Shutdown;
        for (control, reason, cause) in [
            ("stop", "node-stopped", "stop"),
            ("eof", "node-input-closed", "input-closed"),
            ("other", "node-malformed-control", "malformed-control"),
            ("silence", "node-heartbeat-silence", "heartbeat-silence"),
        ] {
            let fixture = crate::workspace_node::tests::Fixture::new();
            let frame = fixture.call(Execution::Argv {
                words: vec![b"/bin/true".to_vec()],
            });
            let digest = canonical_digest(&frame).unwrap();
            let call = WorkspaceCall {
                frame,
                handle: digest[..16].to_owned(),
            };
            let (mut input, mut output, mut child) = process_fixture_with_start(
                &fixture.identity,
                Duration::from_secs(2),
                Duration::from_secs(1),
            );
            crate::workspace_node::write_frame(&mut input, call.frame()).unwrap();
            match control {
                "eof" => input.shutdown(Shutdown::Write).unwrap(),
                "silence" => {}
                _ => crate::workspace_node::write_frame(
                    &mut input,
                    &json!({"schema":1,"type":control}),
                )
                .unwrap(),
            }
            let ack = crate::workspace_node::read_frame(&mut output).unwrap();
            let build = call.acknowledge(&ack).unwrap();
            let terminal = crate::workspace_node::read_frame(&mut output).unwrap();
            let result = WorkspaceResult::from_terminal(&call, terminal, build).unwrap();
            assert_eq!(result.node_reason, reason);
            assert_eq!(result.ending, Ending::NothingRan(cause));
            assert_eq!(result.steps.len(), 0);
            assert!(child.0.wait().unwrap().success());
        }
    }

    /// ´test:unit:workspace-adapter-maps-running-stop-and-closed-route´
    #[test]
    fn workspace_adapter_maps_running_stop_and_closed_route() {
        use std::net::Shutdown;
        for (control, cause) in [("stop", "stop"), ("eof", "input-closed")] {
            let fixture = crate::workspace_node::tests::Fixture::new();
            let frame = fixture.call(Execution::Shell {
                shell: "/bin/sh".into(),
                text: "printf ready; exec /usr/bin/sleep 30".into(),
            });
            let digest = canonical_digest(&frame).unwrap();
            let call = WorkspaceCall {
                frame,
                handle: digest[..16].to_owned(),
            };
            let (mut input, mut output, mut child) =
                process_fixture(&fixture.identity, Duration::from_secs(10));
            crate::workspace_node::write_frame(&mut input, call.frame()).unwrap();
            crate::workspace_node::write_frame(&mut input, &json!({"schema":1,"type":"start"}))
                .unwrap();
            let ack = crate::workspace_node::read_frame(&mut output).unwrap();
            let build = call.acknowledge(&ack).unwrap();
            assert_eq!(
                crate::workspace_node::read_frame(&mut output).unwrap()["type"],
                "started"
            );
            let ready = crate::workspace_node::read_frame(&mut output).unwrap();
            assert_eq!(ready["type"], "stdout");
            if control == "eof" {
                input.shutdown(Shutdown::Write).unwrap();
            } else {
                crate::workspace_node::write_frame(&mut input, &json!({"schema":1,"type":"stop"}))
                    .unwrap();
            }
            let terminal = crate::workspace_node::read_frame(&mut output).unwrap();
            let result = WorkspaceResult::from_terminal(&call, terminal, build).unwrap();
            assert_eq!(result.ending, Ending::Interrupted(cause));
            assert!(child.0.wait().unwrap().success());
        }
    }

    /// ´test:unit:workspace-adapter-heartbeats-outlast-silence-and-silence-cancels´
    #[test]
    fn workspace_adapter_heartbeats_outlast_silence_and_silence_cancels() {
        use std::sync::Arc;
        for heartbeat in [true, false] {
            let fixture = crate::workspace_node::tests::Fixture::new();
            let frame = fixture.call(Execution::Shell {
                shell: "/bin/sh".into(),
                text: if heartbeat {
                    "printf ready; exec /usr/bin/sleep 3".into()
                } else {
                    "printf ready; exec /usr/bin/sleep 30".into()
                },
            });
            let digest = canonical_digest(&frame).unwrap();
            let call = WorkspaceCall {
                frame,
                handle: digest[..16].to_owned(),
            };
            let (mut input, mut output, mut child) =
                process_fixture(&fixture.identity, Duration::from_secs(2));
            crate::workspace_node::write_frame(&mut input, call.frame()).unwrap();
            crate::workspace_node::write_frame(&mut input, &json!({"schema":1,"type":"start"}))
                .unwrap();
            let ack = crate::workspace_node::read_frame(&mut output).unwrap();
            let build = call.acknowledge(&ack).unwrap();
            assert_eq!(
                crate::workspace_node::read_frame(&mut output).unwrap()["type"],
                "started"
            );
            let ready = crate::workspace_node::read_frame(&mut output).unwrap();
            assert_eq!(ready["type"], "stdout");
            let finished = Arc::new(AtomicBool::new(false));
            let writer = if heartbeat {
                let finished = Arc::clone(&finished);
                Some(thread::spawn(move || {
                    while !finished.load(std::sync::atomic::Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(100));
                        if crate::workspace_node::write_frame(
                            &mut input,
                            &json!({"schema":1,"type":"heartbeat"}),
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                }))
            } else {
                None
            };
            let terminal = crate::workspace_node::read_frame(&mut output).unwrap();
            finished.store(true, std::sync::atomic::Ordering::Release);
            if let Some(writer) = writer {
                writer.join().unwrap();
            }
            let result = WorkspaceResult::from_terminal(&call, terminal, build).unwrap();
            assert_eq!(
                result.ending,
                if heartbeat {
                    Ending::Complete
                } else {
                    Ending::Interrupted("heartbeat-silence")
                }
            );
            assert!(child.0.wait().unwrap().success());
        }
    }

    /// ´test:unit:workspace-adapter-names-missing-entry-without-a-frame´
    #[test]
    fn workspace_adapter_names_missing_entry_without_a_frame() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("exit 127")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let error = run_command(
            &call,
            command,
            &mut Collected::default(),
            WorkspaceStop {
                flag: &AtomicBool::new(false),
                cause: "fixture-stop",
                selected: None,
            },
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .expect("absent entry");
        assert_eq!(error.kind, "door-compute-tool-refusal");
        assert!(error.detail.contains("install superloop-lane-node-exec"));
    }

    /// ´test:unit:workspace-adapter-drains-route-diagnostics-before-missing-tool´
    #[test]
    fn workspace_adapter_drains_route_diagnostics_before_missing_tool() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("head -c 131072 /dev/zero >&2; exit 127")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let error = run_command(
            &call,
            command,
            &mut Collected::default(),
            WorkspaceStop {
                flag: &AtomicBool::new(false),
                cause: "fixture-stop",
                selected: None,
            },
            Instant::now() + Duration::from_secs(5),
        )
        .err()
        .expect("absent entry after bounded stderr drain");
        assert_eq!(error.kind, "door-compute-tool-refusal");
    }

    /// ´test:unit:workspace-adapter-acknowledgement-has-a-driver-bound´
    #[test]
    fn workspace_adapter_acknowledgement_has_a_driver_bound() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let (door_input, _node_input) = UnixStream::pair().unwrap();
        let (node_output, mut door_output) = UnixStream::pair().unwrap();
        let (sender, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = run_stream(
                &call,
                door_input,
                &mut door_output,
                &mut Collected::default(),
                WorkspaceStop {
                    flag: &AtomicBool::new(false),
                    cause: "fixture-stop",
                    selected: None,
                },
                DriverBounds {
                    lifetime: Instant::now() + Duration::from_secs(60),
                    acknowledgement: Duration::from_millis(100),
                    heartbeat_interval: Duration::from_secs(30),
                    output_limit: crate::workspace_node::MAX_OUTPUT_BYTES,
                },
                &mut false,
            );
            sender.send(result.err().map(|error| error.kind)).unwrap();
        });
        let completed = receiver.recv_timeout(Duration::from_secs(5));
        if completed.is_err() {
            node_output.shutdown(std::net::Shutdown::Both).unwrap();
        }
        worker.join().unwrap();
        assert_eq!(
            completed.expect("driver bound ended stalled route"),
            Some("door-workspace-protocol-refusal")
        );
    }

    /// ´test:unit:workspace-adapter-stalled-route-cannot-outlive-its-call´
    #[test]
    fn workspace_adapter_stalled_route_cannot_outlive_its_call() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("exec /usr/bin/sleep 30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let error = run_command(
            &call,
            command,
            &mut Collected::default(),
            WorkspaceStop {
                flag: &AtomicBool::new(false),
                cause: "fixture-stop",
                selected: None,
            },
            Instant::now() + Duration::from_millis(100),
        )
        .err()
        .expect("stalled route");
        assert_eq!(error.kind, "door-workspace-protocol-refusal");
        let group = nix::unistd::Pid::from_raw(LAST_ROUTE_GROUP.get());
        assert_eq!(
            nix::sys::signal::killpg(group, None).unwrap_err(),
            nix::errno::Errno::ESRCH,
            "a stalled route must leave no child group"
        );
    }

    /// ´test:unit:workspace-adapter-maps-node-reasons-without-reply-reason-passthrough´
    #[test]
    fn workspace_adapter_maps_node_reasons_without_reply_reason_passthrough() {
        let fixture = crate::workspace_node::tests::Fixture::new();
        let frame = fixture.call(Execution::Argv {
            words: vec![b"/bin/true".to_vec()],
        });
        let digest = canonical_digest(&frame).unwrap();
        let call = WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        };
        for (reason, incomplete, ending) in [
            ("node-deadline", false, Ending::NodeDeadline),
            (
                "node-input-closed",
                true,
                Ending::Interrupted("input-closed"),
            ),
            ("node-stopped", true, Ending::Interrupted("stop")),
            ("node-output-limit", false, Ending::OutputLimit),
            ("node-output-incomplete", true, Ending::OutputIncomplete),
        ] {
            let terminal = json!({"schema":1,"type":"terminal",
                "request_id":call.frame.request_id,"nonce":call.frame.nonce,
                "result":{"outcome":{"kind":"TimedOut"},"wall_seconds":0.0,
                    "user_cpu_seconds":null,"system_cpu_seconds":null},
                "steps":[{"outcome":{"kind":"TimedOut"},"wall_seconds":0.0,
                    "user_cpu_seconds":null,"system_cpu_seconds":null}],
                "output_bytes":0,"reason":reason,
                "output_incomplete":incomplete});
            let result = WorkspaceResult::from_terminal(
                &call,
                terminal,
                BuildEvidence {
                    entry_version: "0.0.0".into(),
                    differs: true,
                },
            )
            .unwrap();
            assert_eq!(result.ending, ending);
            assert_eq!(result.node_reason, reason);
            assert_eq!(result.evidence()["output_incomplete"], incomplete);
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::workspace_node::windows_tests::{IDLE, LONG, route};
    use crate::workspace_node::{read_frame, write_frame};
    use std::fs::File;
    use std::io::Write as _;
    use std::process::Command;

    const ROLE: &str = "SUPERLOOP_LANE_ADAPTER_NODE_ROLE";
    const HELD: &str = "SUPERLOOP_LANE_ADAPTER_HELD_FILE";
    const ROLE_TEST: &str =
        "door::workspace_adapter::windows_tests::windows_workspace_adapter_node_role";

    /// Child side of the tests in this module: a stand-in for the node's answers, a
    /// noisy missing entry, and a route whose descendant holds a file lock.
    ///
    /// ´test:unit:windows-workspace-adapter-node-role´
    #[test]
    #[allow(clippy::exit)] // The missing entry is observed by its status.
    fn windows_workspace_adapter_node_role() {
        match std::env::var(ROLE).unwrap_or_default().as_str() {
            role @ ("complete" | "stop" | "heartbeat" | "torn" | "crossed-ack"
            | "crossed-started" | "crossed-terminal") => answer_call(role),
            "noisy-missing" => {
                io::stderr()
                    .write_all(&vec![b'x'; 1024 * 1024])
                    .expect("diagnostics");
                std::process::exit(127);
            }
            "tree" => {
                let mut descendant =
                    Command::new(std::env::current_exe().expect("test executable"))
                        .args(["--exact", ROLE_TEST])
                        .env(ROLE, "holder")
                        .spawn()
                        .expect("descendant");
                descendant.wait().expect("descendant status");
            }
            "holder" => {
                let held = File::create(std::env::var_os(HELD).expect("held file")).expect("file");
                held.lock().expect("lock");
                thread::sleep(IDLE);
            }
            _ => {}
        }
    }

    fn answer_call(role: &str) {
        let mut input = io::stdin();
        let send = |frame: Value| write_frame(&mut io::stderr(), &frame).expect("node frame");
        let call = read_frame(&mut input).expect("call");
        let id = &call["request_id"];
        let foreign = json!("another");
        let nonce = |crossed: &str| {
            if role == crossed {
                &foreign
            } else {
                &call["nonce"]
            }
        };
        send(
            json!({"schema":1,"type":"ack","request_id":id,"nonce":nonce("crossed-ack"),
            "frame_handle":&canonical_digest(&call).expect("digest")[..16],
            "entry_version":env!("CARGO_PKG_VERSION")}),
        );
        assert_eq!(read_frame(&mut input).expect("start")["type"], "start");
        send(json!({"schema":1,"type":"started","request_id":id,
            "nonce":nonce("crossed-started")}));
        send(json!({"schema":1,"type":"stdout","bytes":b"hi"}));
        if role == "torn" {
            return;
        }
        if role == "heartbeat" {
            for _ in 0..2 {
                let control = read_frame(&mut input).expect("heartbeat");
                assert_eq!(control["type"], "heartbeat");
            }
        }
        let (outcome, reason) = if role == "stop" {
            assert_eq!(read_frame(&mut input).expect("stop")["type"], "stop");
            let closed = read_frame(&mut input).expect_err("closed input");
            assert_eq!(closed.kind(), io::ErrorKind::UnexpectedEof);
            (json!({"kind":"TimedOut"}), "node-stopped")
        } else {
            (json!({"kind":"Exited","code":0}), "node-complete")
        };
        send(json!({"schema":1,"type":"terminal","request_id":id,
            "nonce":nonce("crossed-terminal"),
            "result":{"outcome":outcome,"wall_seconds":0.0,
                "user_cpu_seconds":null,"system_cpu_seconds":null},
            "steps":[],"output_bytes":2,"reason":reason,
            "output_incomplete":false,"child_started":true}));
    }

    /// The bytes that the node sent, and the stop that the first of them sets.
    #[derive(Default)]
    struct Collected {
        bytes: Vec<u8>,
        stop: Option<Arc<AtomicBool>>,
    }

    impl WorkspaceOutputSink for Collected {
        fn forward(
            &mut self,
            channel: OutputChannel,
            bytes: &[u8],
            _deadline: Instant,
        ) -> Result<(), LaneError> {
            assert_eq!(channel, OutputChannel::Stdout);
            self.bytes.extend_from_slice(bytes);
            if let Some(stop) = &self.stop {
                stop.store(true, Ordering::Release);
            }
            Ok(())
        }
    }

    fn call() -> WorkspaceCall {
        let frame = NodeCall {
            protocol: 2,
            request_id: "R:1a".to_owned(),
            nonce: "0123456789abcdef".to_owned(),
            node: "fixture-node".to_owned(),
            grant: Value::Null,
            placement: Value::Null,
            envelope: json!({"execution":{"kind":"Argv","words":[[99]]},"deadline_ms":10_000}),
        };
        let digest = canonical_digest(&frame).expect("digest");
        WorkspaceCall {
            frame,
            handle: digest[..16].to_owned(),
        }
    }

    const fn stop(flag: &AtomicBool) -> WorkspaceStop<'_> {
        WorkspaceStop {
            flag,
            cause: "fixture-stop",
            selected: None,
        }
    }

    fn drive(
        role: &str,
        sink: &mut Collected,
        output_limit: usize,
        heartbeat_interval: Duration,
    ) -> Result<WorkspaceResult, LaneError> {
        let flag = sink.stop.clone().unwrap_or_default();
        let mut child = RouteChild::spawn(route(ROLE_TEST, ROLE, role)).expect("route");
        let input = RefCell::new(child.input.take().expect("input"));
        let mut output = child.diagnostics.take().expect("frames");
        run_stream(
            &call(),
            input,
            &mut output,
            sink,
            stop(&flag),
            DriverBounds {
                lifetime: Instant::now() + LONG,
                acknowledgement: ACK_BOUND,
                heartbeat_interval,
                output_limit,
            },
            &mut false,
        )
    }

    /// ´test:unit:windows-workspace-adapter-carries-output-and-completion´
    #[test]
    fn windows_workspace_adapter_carries_output_and_completion() {
        let mut sink = Collected::default();
        let result = drive("complete", &mut sink, 2, HEARTBEAT_INTERVAL).expect("completed call");
        assert_eq!(result.ending, Ending::Complete);
        assert_eq!(sink.bytes, b"hi");
        let mut sink = Collected::default();
        let error = drive("complete", &mut sink, 1, HEARTBEAT_INTERVAL)
            .err()
            .expect("ceiling");
        assert_eq!(error.kind, "door-output-limit-refusal");
        assert_eq!(sink.bytes, [] as [u8; 0]);
    }

    /// The node answers only after it read the stop and then the end of its input.
    ///
    /// ´test:unit:windows-workspace-adapter-stop-closes-input-before-terminal´
    #[test]
    fn windows_workspace_adapter_stop_closes_input_before_terminal() {
        let mut sink = Collected {
            stop: Some(Arc::default()),
            ..Collected::default()
        };
        let result = drive("stop", &mut sink, 2, HEARTBEAT_INTERVAL).expect("stopped call");
        assert_eq!(result.ending, Ending::Interrupted("stop"));
        assert_eq!(result.door_cause, Some("fixture-stop"));
    }

    /// The node answers only after it read two heartbeats.
    ///
    /// ´test:unit:windows-workspace-adapter-sends-heartbeats´
    #[test]
    fn windows_workspace_adapter_sends_heartbeats() {
        let mut sink = Collected::default();
        let result =
            drive("heartbeat", &mut sink, 2, Duration::from_millis(50)).expect("completed call");
        assert_eq!(result.ending, Ending::Complete);
    }

    /// ´test:unit:windows-workspace-adapter-torn-route-has-an-unknown-outcome´
    #[test]
    fn windows_workspace_adapter_torn_route_has_an_unknown_outcome() {
        let mut sink = Collected::default();
        let result = drive("torn", &mut sink, 2, HEARTBEAT_INTERVAL).expect("torn call");
        assert_eq!(result.ending, Ending::Incomplete);
        assert_eq!(result.result.outcome, Outcome::Unknown);
        assert!(result.start_ack_at.is_some());
        assert!(result.output_incomplete);
        assert_eq!(result.output_bytes, 2);
        assert_eq!(result.evidence()["ending"], "unknown");
    }

    /// ´test:unit:windows-workspace-adapter-refuses-crossed-frames´
    #[test]
    fn windows_workspace_adapter_refuses_crossed_frames() {
        for (role, detail) in [
            ("crossed-ack", "node frame belongs to another request"),
            ("crossed-started", "node start acknowledgement differs"),
            (
                "crossed-terminal",
                "node terminal belongs to another request",
            ),
        ] {
            let mut sink = Collected::default();
            let error = drive(role, &mut sink, 2, HEARTBEAT_INTERVAL)
                .err()
                .expect(role);
            assert_eq!(error.kind, "door-workspace-protocol-refusal", "{role}");
            assert_eq!(error.detail, detail, "{role}");
        }
    }

    /// ´test:unit:windows-workspace-adapter-nonces-differ´
    #[test]
    fn windows_workspace_adapter_nonces_differ() {
        let first = random_nonce().expect("first nonce");
        assert_ne!(first, random_nonce().expect("second nonce"));
    }

    fn command_line(words: &[&str]) -> RouteCommand {
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("system root"));
        RouteCommand {
            program: system.join("System32").join("cmd.exe"),
            arguments: ["/d", "/c"].iter().chain(words).map(Into::into).collect(),
            environment: vec![("SystemRoot".into(), system.into())],
            directory: std::env::temp_dir(),
        }
    }

    fn refused(command: RouteCommand, lifetime: Duration) -> LaneError {
        run_command(
            &call(),
            command,
            &mut Collected::default(),
            stop(&AtomicBool::new(false)),
            Instant::now() + lifetime,
        )
        .err()
        .expect("route without a frame")
    }

    /// Undrained diagnostics would keep the noisy entry from reaching its status.
    ///
    /// ´test:unit:windows-workspace-adapter-names-a-missing-entry´
    #[test]
    fn windows_workspace_adapter_names_a_missing_entry() {
        for (status, kind) in [
            ("126", "door-compute-tool-refusal"),
            ("127", "door-compute-tool-refusal"),
            ("1", "door-workspace-protocol-refusal"),
        ] {
            let error = refused(command_line(&["exit", status]), LONG);
            assert_eq!(error.kind, kind, "{status}");
        }
        let error = refused(route(ROLE_TEST, ROLE, "noisy-missing"), LONG);
        assert_eq!(error.kind, "door-compute-tool-refusal");
    }

    /// The route prints nothing for two minutes, so only the call's lifetime ends the
    /// wait. A test of this binary cannot stand in: its runner writes to the output.
    ///
    /// ´test:unit:windows-workspace-adapter-stalled-route-ends-with-its-call´
    #[test]
    fn windows_workspace_adapter_stalled_route_ends_with_its_call() {
        let began = Instant::now();
        let error = refused(
            command_line(&[
                r"%SystemRoot%\System32\ping.exe",
                "-n",
                "120",
                "127.0.0.1",
                ">nul",
            ]),
            Duration::from_secs(1),
        );
        assert_eq!(error.kind, "door-workspace-protocol-refusal");
        assert_eq!(error.detail, "node frame deadline");
        assert!(began.elapsed() < LONG);
    }

    /// The descendant would keep its lock for longer than this test waits.
    ///
    /// ´test:unit:windows-workspace-adapter-route-ends-with-its-descendants´
    #[test]
    fn windows_workspace_adapter_route_ends_with_its_descendants() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("held");
        let mut command = route(ROLE_TEST, ROLE, "tree");
        command
            .environment
            .push((HELD.into(), path.clone().into_os_string()));
        assert_eq!(
            refused(command, LONG).kind,
            "door-workspace-protocol-refusal"
        );
        let held = File::options()
            .write(true)
            .open(&path)
            .expect("the descendant started");
        let deadline = Instant::now() + LONG;
        while held.try_lock().is_err() {
            assert!(Instant::now() < deadline, "the descendant still runs");
            thread::sleep(Duration::from_millis(5));
        }
    }
}
