//! Windows sibling of `agent_runner.py`: one tool-free vendor call for the door.
//!
//! The private word [`AGENT_RUNNER`] takes the arguments of the Python program, with
//! the loop's registered separation in the place of the uid, reads the request from
//! standard input and writes one JSON line. The vendor program runs in a unit of its
//! own, which takes the place of the session, the parent watch and the subreaper: it
//! ends with this process, and an empty unit shows that no descendant is left.
//!
//! The sign-in is never copied. No way to lend it to a call is measured on this host,
//! so [`sign_in_placement`] refuses, and the call ends there after its checks.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, verify_exact,
};
use superloop_cli_common::platform::clock::awake_clock;
use superloop_cli_common::platform::dir::{Access, Dir, DirError, identity};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::unit::{
    Limits, StartRecord, StopSignal, Stream, Unit, UnitError, Wait, spawn,
};
use superloop_cli_common::platform::{detail, process};

use super::agent_output::{
    Message, OUTPUT_LIMIT, StderrTail, parse_answer, refusal_stderr, stream_class, usage_record,
};
use super::policy::{EnteredLoop, HeldProgram, error_code, snapshot_rubric};
use super::{exit_status, publication_error};
use crate::LoopError;
use crate::planner::system_root;
use crate::registry::{Boundary, load_registry, registry_path};

/// The private word that starts this runner.
pub const AGENT_RUNNER: &str = "_agent-runner";
/// The rubric argument that selects the text inside the request.
const SNAPSHOT: &str = "snapshot-input";
const INPUT_LIMIT: u64 = 262_144;
/// Part of the budget that the vendor does not get.
const CLEANUP_RESERVE: Duration = Duration::from_secs(2);
/// Part of the budget that the cleanup leaves for the report.
const REPORT_RESERVE: Duration = Duration::from_millis(250);
const POLL: Duration = Duration::from_millis(20);
/// Silence after which an open stream of an ended unit is given up. Only a process
/// outside the unit can still hold it.
const QUIET: Duration = Duration::from_millis(100);
/// Exit code of a vendor that the cleanup ends. The report never takes it for the
/// vendor's own.
const ENDED: u32 = 1;

const CONFIGURATION: &str = r#"approval_policy = "never"
sandbox_mode = "read-only"
web_search = "disabled"
model_provider = "vendor-proxy"
cli_auth_credentials_store = "file"
[model_providers.vendor-proxy]
name = "vendor-proxy"
requires_openai_auth = true
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
"#;

/// Vendor features that a tool-free call switches off.
const DISABLED_FEATURES: [&str; 14] = [
    "shell_tool",
    "unified_exec",
    "code_mode_host",
    "multi_agent",
    "apps",
    "plugins",
    "browser_use",
    "browser_use_external",
    "computer_use",
    "image_generation",
    "view_image",
    "skill_search",
    "skill_mcp_dependency_install",
    "tool_suggest",
];

type Caught = Box<dyn Error>;
type Fields = Map<String, Value>;
/// Service status and reason of a call without an answer.
type Refusal = (&'static str, &'static str);

const TIMEOUT: Refusal = ("timeout", "door-agent-timeout");
const CANCELLED: Refusal = ("timeout", "door-agent-cancelled");
const FAILURE: Refusal = ("failure", "door-agent-failure");
const INVALID_OUTPUT: Refusal = ("invalid-output", "door-agent-invalid-output");
const RUNNER_FAILURE: Refusal = ("failure", "door-agent-runner-failure");

/// Makes the loop's sign-in, named by its path, reachable as `auth.json` in the
/// call's configuration folder, without copying it.
type PlaceSignIn = fn(&Path, &Dir) -> Result<(), Caught>;

/// The way to lend the sign-in to a call.
///
/// A symbolic link needs a privilege that an ordinary token lacks. Whether the vendor
/// program keeps a hard link or replaces it, and then leaves the loop with an outdated
/// sign-in, is unmeasured.
fn sign_in_placement() -> Result<PlaceSignIn, LoopError> {
    Err(LoopError::refusal(format!(
        "unmeasured-combination: {AGENT_RUNNER} requires a sign-in link that the vendor program keeps"
    )))
}

/// The words after [`AGENT_RUNNER`].
#[derive(Clone, Debug)]
struct Request {
    program: String,
    model: String,
    effort: String,
    budget: Duration,
    rubric: String,
    /// Wall-clock end since the Unix epoch.
    deadline: Duration,
    loop_name: String,
    boundary: Boundary,
}

impl Request {
    fn parse(arguments: &[OsString]) -> Option<Self> {
        let words = arguments
            .iter()
            .map(|word| word.to_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        let [
            program,
            model,
            effort,
            budget,
            rubric,
            deadline,
            loop_name,
            boundary,
        ] = <[String; 8]>::try_from(words).ok()?;
        Some(Self {
            program,
            model,
            effort,
            budget: Duration::from_millis(budget.parse().ok()?),
            rubric,
            deadline: Duration::try_from_secs_f64(deadline.parse().ok()?).ok()?,
            loop_name,
            boundary: Boundary::parse(&boundary)?,
        })
    }
}

/// What one call takes from its process and host.
struct Host {
    /// The entered loop's own home, which [`check_registration`] judges.
    home: PathBuf,
    temporary: PathBuf,
    stop: Option<StopSignal>,
    placement: Result<PlaceSignIn, LoopError>,
    arguments: fn(&Request, &Path) -> Vec<OsString>,
}

impl Host {
    /// The entry sets the profile folder and the temporary folder of this process to
    /// those of the loop.
    fn current() -> Result<Self, LoopError> {
        Ok(Self {
            home: std::env::home_dir()
                .ok_or_else(|| LoopError::refusal("entry-home-absent: no profile folder"))?,
            temporary: std::env::temp_dir(),
            stop: StopSignal::from_environment()
                .map_err(|error| LoopError::refusal(format!("stop-event: {}", detail(&error))))?,
            placement: sign_in_placement(),
            arguments: vendor_arguments,
        })
    }

    fn stopped(&self) -> Result<bool, UnitError> {
        self.stop
            .as_ref()
            .map_or(Ok(false), |stop| stop.wait(Duration::ZERO))
    }
}

fn vendor_arguments(request: &Request, directory: &Path) -> Vec<OsString> {
    let mut arguments = ["exec", "--json", "--skip-git-repo-check", "-C"]
        .map(OsString::from)
        .to_vec();
    arguments.push(directory.into());
    arguments.extend(
        [
            "-s",
            "read-only",
            "-m",
            &request.model,
            "-c",
            "project_doc_max_bytes=0",
            "--effort",
            &request.effort,
        ]
        .map(OsString::from),
    );
    for feature in DISABLED_FEATURES {
        arguments.extend(["--disable", feature].map(OsString::from));
    }
    arguments.extend(["-c", "mcp_servers={}", "-"].map(OsString::from));
    arguments
}

/// Run one call and write its JSON line.
///
/// A line is also written for a call that failed; the status of the process is then
/// zero, as it is for the Python program.
///
/// # Errors
/// Status 2 for malformed words, for a token without the stated separation, for a
/// profile folder or a separation that the registry does not give this loop, and, after
/// every other check, for the unmeasured sign-in link. Status 1 for a request that is
/// no JSON object and for an output that cannot be written.
pub fn agent_runner(
    arguments: &[OsString],
    input: impl Read,
    output: &mut impl Write,
) -> Result<(), LoopError> {
    let request = Request::parse(arguments).ok_or_else(|| {
        LoopError::refusal(format!(
            "usage: superloop {AGENT_RUNNER} PROGRAM MODEL EFFORT BUDGET_MS RUBRIC DEADLINE LOOP {{owner|lock|entry-service}}"
        ))
    })?;
    let result = answer(&request, input, &Host::current()?)?;
    writeln!(output, "{result}")
        .and_then(|()| output.flush())
        .map_err(|error| publication_error(&error))
}

fn answer(request: &Request, input: impl Read, host: &Host) -> Result<Value, LoopError> {
    let mut evidence = Map::new();
    let mut result = checked(request, input, host, &mut evidence)?;
    result.insert("runner_evidence".to_owned(), Value::Object(evidence));
    result
        .entry("agent_runner_exit".to_owned())
        .or_insert(Value::Null);
    result
        .entry("agent_runner_first_line".to_owned())
        .or_insert_with(|| json!(""));
    Ok(Value::Object(result))
}

fn note(fields: &mut Fields, name: &str, value: impl Into<Value>) {
    fields.insert(name.to_owned(), value.into());
}

fn refused((status, reason): Refusal, rubric_digest: Option<&str>) -> Fields {
    let mut result = Map::new();
    note(&mut result, "service_status", status);
    note(&mut result, "reason", reason);
    if let Some(digest) = rubric_digest {
        note(&mut result, "rubric_digest", digest);
    }
    result
}

fn runtime(error: &dyn Error) -> LoopError {
    LoopError::runtime(format!("{AGENT_RUNNER}: {}", detail(error)))
}

/// Compare the caller's statements with the owner's registry.
///
/// Owner and loop can share one identity here, so the owner of a sign-in does not
/// show whose it is. Its place does: `home` must be the private folder of this very
/// loop, and the profile above it holds the registry whose row names the separation.
/// `ENTER_LOOP_REGISTRY` is not read. A process with the owner's identity can still
/// build such a tree itself; the check stops a mistaken start, not the owner.
fn check_registration(request: &Request, home: &Path) -> Result<(), LoopError> {
    let name = &request.loop_name;
    let private = Path::new(".var/loops").join(name).join("private");
    let caller_home = home
        .ancestors()
        .nth(private.components().count())
        .filter(|_| home.is_absolute() && home.ends_with(&private))
        .ok_or_else(|| {
            LoopError::refusal(format!(
                "entry-home: the profile folder is not the private folder of loop {name}"
            ))
        })?;
    let row = load_registry(&registry_path(None, caller_home))?.row(name, caller_home)?;
    if row.boundary != request.boundary {
        return Err(LoopError::refusal(format!(
            "entry-boundary: loop {name} is registered as {}, not as {}",
            row.boundary.as_str(),
            request.boundary.as_str()
        )));
    }
    Ok(())
}

/// Everything before the first change on this host, then the call itself.
fn checked(
    request: &Request,
    input: impl Read,
    host: &Host,
    evidence: &mut Fields,
) -> Result<Fields, LoopError> {
    note(evidence, "usage", usage_record(b"", None, false, false));
    let started = awake_clock().map_err(|error| runtime(&error))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let remaining = request.budget.min(request.deadline.saturating_sub(now));
    if remaining <= CLEANUP_RESERVE {
        return Ok(refused(("timeout", "door-agent-no-budget"), None));
    }
    let entered = EnteredLoop::verify(AGENT_RUNNER, &request.loop_name, request.boundary)?;
    check_registration(request, &host.home)?;
    note(evidence, "boundary", request.boundary.as_str());
    let mut prompt = Vec::new();
    input
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut prompt)
        .map_err(|error| runtime(&error))?;
    if prompt.len() as u64 > INPUT_LIMIT {
        return Ok(refused(("failure", "door-agent-input-limit"), None));
    }
    let mut document: Fields = serde_json::from_slice(&prompt)
        .map_err(|_| LoopError::runtime("door-agent-input: the request is no JSON object"))?;
    let rubric = if request.rubric == SNAPSHOT {
        snapshot_rubric(document.get("reviewed_rubric"))
    } else {
        entered.read_rubric(&request.rubric)
    };
    let (rubric, digest) = match rubric {
        Ok(rubric) => rubric,
        Err(failure) => {
            note(evidence, "rubric_failure", failure.evidence());
            return Ok(refused(("failure", "door-rubric-unavailable"), None));
        }
    };
    note(evidence, "rubric_path", request.rubric.as_str());
    note(evidence, "rubric_digest", digest.as_str());
    note(&mut document, "reviewed_rubric", rubric);

    let folder = host.home.join(".codex");
    let sign_in = folder.join("auth.json");
    note(evidence, "sign_in_source", &*sign_in.to_string_lossy());
    let failure = entered.check_sign_in(&folder, "auth.json").err();
    let absent = failure.as_ref().is_some_and(|failure| failure.absent);
    note(evidence, "sign_in_absent", absent);
    if let Some(failure) = failure {
        note(evidence, "sign_in_failure", failure.evidence());
        let refusal = ("failure", "door-agent-projection-unavailable");
        return Ok(refused(refusal, Some(&digest)));
    }
    let program = match entered.admit_program(&request.program) {
        Ok(program) => program,
        Err(failure) => {
            note(evidence, "program_failure", failure.evidence());
            return Ok(refused(("failure", "door-agent-program-custody"), None));
        }
    };
    let place = host.placement.clone()?;
    if host.stopped().map_err(|error| runtime(&error))? {
        let refusal = ("timeout", "door-agent-cancelled-before-start");
        return Ok(refused(refusal, None));
    }
    let call = Call {
        request,
        host,
        program,
        place,
        sign_in,
        prompt: Value::Object(document).to_string().into_bytes(),
        digest,
        started,
        remaining,
    };
    let mut run = Run::default();
    let ending = run.attempt(&call, evidence);
    Ok(run.finish(&call, ending, evidence))
}

/// One admitted call. The held program stays unchanged until the call has ended.
struct Call<'a> {
    request: &'a Request,
    host: &'a Host,
    program: HeldProgram,
    place: PlaceSignIn,
    sign_in: PathBuf,
    prompt: Vec<u8>,
    digest: String,
    /// Reading of the awake clock at the start.
    started: Duration,
    remaining: Duration,
}

impl Call<'_> {
    fn cleanup_end(&self) -> Duration {
        (self.started + self.remaining).saturating_sub(REPORT_RESERVE)
    }

    /// Time until `end`, or none once it has passed.
    fn left(end: Duration) -> Result<Option<Duration>, Caught> {
        Ok(end
            .checked_sub(awake_clock()?)
            .filter(|left| !left.is_zero()))
    }

    /// Why the vendor gets no more time, or how long to wait before asking again.
    fn next_wait(&self) -> Result<Result<Duration, Refusal>, Caught> {
        if self.host.stopped()? {
            return Ok(Err(CANCELLED));
        }
        let end = (self.started + self.remaining).saturating_sub(CLEANUP_RESERVE);
        Ok(Self::left(end)?.map_or(Err(TIMEOUT), |left| Ok(left.min(POLL))))
    }
}

/// One step of the vendor's streams. An empty chunk is the end of its stream.
enum Event {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    InputDone,
    Failed(io::Error),
}

/// Pass one stream on in chunks. The bounded channel stops a vendor that writes
/// faster than the call reads.
fn read_stream(mut stream: File, events: &SyncSender<Event>, event: fn(Vec<u8>) -> Event) {
    let mut buffer = [0; 8192];
    loop {
        let (step, last) = match stream.read(&mut buffer) {
            Ok(size) => (event(buffer[..size].to_vec()), size == 0),
            Err(error) => (Event::Failed(error), true),
        };
        if events.send(step).is_err() || last {
            return;
        }
    }
}

/// Write the prompt. A vendor that closes its input has read what it wanted.
fn write_prompt(mut stream: File, prompt: &[u8], events: &SyncSender<Event>) {
    let step = match stream.write_all(prompt) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Event::Failed(error),
        _ => Event::InputDone,
    };
    drop(stream);
    // The receiver is gone when the call has already ended.
    drop(events.send(step));
}

/// Everything that the cleanup of a call has to undo or report.
#[derive(Default)]
struct Run {
    stage: &'static str,
    /// The loop's folder for calls, and the name of this call's folder in it.
    folder: Option<(Dir, OsString)>,
    /// The sign-in as the vendor found it.
    link: Option<File>,
    unit: Option<(Unit, Receiver<Event>)>,
    output: Vec<u8>,
    tail: StderrTail,
    stdout_eof: bool,
    stderr_eof: bool,
    answer: Option<Fields>,
}

/// Hold the loop's private folder for calls. The result is empty when an object of
/// this name lacks the exact rule.
fn calls_folder(temporary: &Path, rule: &AccessPolicy) -> Result<Option<Dir>, Caught> {
    let name = "door-agent";
    let parent = Dir::open_root(temporary)?;
    match create_dir_with(&parent, name.as_ref(), rule) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => {}
        created => return Ok(Some(created?)),
    }
    match parent.open_dir(name.as_ref(), Access::Write) {
        Ok(folder) => Ok(verify_exact(folder.as_handle(), rule)
            .is_ok()
            .then_some(folder)),
        Err(DirError::LinkRefused(_) | DirError::KindMismatch) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl Run {
    fn attempt(
        &mut self,
        call: &Call<'_>,
        evidence: &mut Fields,
    ) -> Result<Result<Message, Refusal>, Caught> {
        self.stage = "setup";
        // Objects that the vendor creates below receive the same single entry.
        let rule = AccessPolicy::owner_only(Principal::current()?).for_subtree();
        let Some(calls) = calls_folder(&call.host.temporary, &rule)? else {
            return Ok(Err(("failure", "door-agent-temporary-root")));
        };
        let number = u64::from_le_bytes(process::random_bytes()?);
        let name = OsString::from(format!("call-{number:016x}"));
        let folder = create_dir_with(&calls, &name, &rule)?;
        self.folder = Some((calls, name));
        let place = folder.current_path()?;
        let directory = create_dir_with(&folder, "cwd".as_ref(), &rule)?;
        let configuration = create_dir_with(&folder, "config".as_ref(), &rule)?;
        let _temporary = create_dir_with(&folder, "tmp".as_ref(), &rule)?;
        let empty = directory.read_dir()?.is_empty();
        note(evidence, "working_directory_empty", empty);
        // The creation compared the stored rule.
        note(evidence, "working_directory_rule", "owner-only");
        (call.place)(&call.sign_in, &configuration)?;
        self.link = Some(configuration.open_file("auth.json".as_ref(), Access::Traverse)?);
        create_new_with(&configuration, "config.toml".as_ref(), &rule)?
            .write_all(CONFIGURATION.as_bytes())?;
        let available = u64::try_from(call.remaining.as_millis()).unwrap_or(u64::MAX);
        note(evidence, "sandbox", "read-only");
        note(evidence, "execution_tools", false);
        note(evidence, "agent_calls", 1);
        note(evidence, "available_wall_ms", available);
        note(evidence, "cleanup_reserve_ms", 2000);

        self.stage = "spawn";
        let directory = place.join("cwd");
        let unit = spawn(StartRecord {
            program: call.program.path.clone(),
            arguments: (call.host.arguments)(call.request, &directory),
            environment: vendor_environment(&place, &system_root()?)?,
            directory,
            inherited: Vec::new(),
            stdin: Stream::Pipe,
            stdout: Stream::Pipe,
            stderr: Stream::Pipe,
            priority: process::priority()?,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        })?;
        self.stage = "running";
        self.watch(unit, call.prompt.clone());
        self.answer = Some(Map::from_iter([(
            "parse_class".to_owned(),
            json!("not-parsed"),
        )]));
        let refusal = self.follow(call)?;
        let complete = self.output.len() <= OUTPUT_LIMIT;
        let class = stream_class(&self.output, complete);
        self.note_answer([
            ("stdout_bytes", json!(self.output.len())),
            ("stdout_class", json!(class)),
        ]);
        if let Some(refusal) = refusal {
            return Ok(Err(refusal));
        }
        let (record, message) = parse_answer(&self.output);
        self.answer.get_or_insert_default().extend(record);
        Ok(message.ok_or(INVALID_OUTPUT))
    }

    fn note_answer<const N: usize>(&mut self, fields: [(&str, Value); N]) {
        if let Some(answer) = &mut self.answer {
            answer.extend(fields.map(|(name, value)| (name.to_owned(), value)));
        }
    }

    /// Serve the three streams on threads of their own. Nobody joins them, because a
    /// process outside the unit could hold a stream open; they end with this process.
    fn watch(&mut self, mut unit: Unit, prompt: Vec<u8>) {
        let (events, receiver) = sync_channel(16);
        for (stream, event) in [
            (unit.stdout.take(), Event::Stdout as fn(Vec<u8>) -> Event),
            (unit.stderr.take(), Event::Stderr),
        ] {
            if let Some(stream) = stream {
                let events = events.clone();
                std::thread::spawn(move || read_stream(stream, &events, event));
            }
        }
        if let Some(stream) = unit.stdin.take() {
            std::thread::spawn(move || write_prompt(stream, &prompt, &events));
        }
        self.unit = Some((unit, receiver));
    }

    /// Follow the vendor until its streams and then its first process have ended.
    fn follow(&mut self, call: &Call<'_>) -> Result<Option<Refusal>, Caught> {
        let Some((unit, events)) = &self.unit else {
            return Err("the call has no unit".into());
        };
        let mut input_done = false;
        while !(input_done && self.stdout_eof && self.stderr_eof) {
            let wait = match call.next_wait()? {
                Ok(wait) => wait,
                Err(refusal) => return Ok(Some(refusal)),
            };
            match events.recv_timeout(wait) {
                Ok(Event::Stdout(chunk)) => {
                    self.stdout_eof = chunk.is_empty();
                    self.output.extend(chunk);
                    if self.output.len() > OUTPUT_LIMIT {
                        return Ok(Some(INVALID_OUTPUT));
                    }
                }
                Ok(Event::Stderr(chunk)) => {
                    self.stderr_eof = chunk.is_empty();
                    self.tail.append(&chunk);
                }
                Ok(Event::InputDone) => input_done = true,
                Ok(Event::Failed(error)) => return Err(error.into()),
                Err(RecvTimeoutError::Timeout) => {}
                Err(error @ RecvTimeoutError::Disconnected) => return Err(error.into()),
            }
        }
        loop {
            let wait = match call.next_wait()? {
                Ok(wait) => wait,
                Err(refusal) => return Ok(Some(refusal)),
            };
            if let Wait::Exited(code) = unit.wait(Some(wait))? {
                return Ok((code != 0).then_some(FAILURE));
            }
        }
    }

    /// End the unit, remove the call's folder and complete the report. A failure here
    /// replaces an answer.
    fn finish(
        mut self,
        call: &Call<'_>,
        ending: Result<Result<Message, Refusal>, Caught>,
        evidence: &mut Fields,
    ) -> Fields {
        let digest = Some(call.digest.as_str());
        let mut result = match ending {
            Ok(Ok(message)) => {
                let mut result = Map::new();
                note(&mut result, "text", message.text);
                note(&mut result, "model", message.model);
                note(&mut result, "rubric_digest", call.digest.as_str());
                result
            }
            Ok(Err(refusal)) => refused(refusal, digest),
            Err(error) => {
                let code = note_failure(evidence, self.stage, &*error);
                let mut result = refused(RUNNER_FAILURE, digest);
                if self.unit.is_none() {
                    let line = format!("runner {}: {code}", self.stage);
                    note(&mut result, "agent_runner_stderr_tail", line.as_str());
                    note(&mut result, "agent_runner_first_line", line);
                }
                result
            }
        };
        let vendor_code =
            self.unit
                .as_ref()
                .and_then(|(unit, _)| match unit.wait(Some(Duration::ZERO)) {
                    Ok(Wait::Exited(code)) => Some(code),
                    _ => None,
                });
        if let Some((unit, _)) = &self.unit {
            let interrupted = !self.stdout_eof || vendor_code.is_none();
            let usage = usage_record(&self.output, vendor_code, true, interrupted);
            note(evidence, "usage", usage);
            // An unreadable clock leaves no time, and the end is still forced.
            let left = Call::left(call.cleanup_end()).ok().flatten();
            let emptied = matches!(unit.end(ENDED, left.unwrap_or_default()), Ok(true));
            note(evidence, "unit_empty", emptied);
            if !emptied {
                result = refused(("failure", "door-agent-unreaped"), digest);
            }
        }
        if let Some((calls, name)) = self.folder.take() {
            if let Some(link) = self.link.take() {
                let kept = link_kept(&calls, &name, &link);
                note(evidence, "sign_in_link_preserved", kept);
                if !kept {
                    let refusal = ("failure", "door-agent-sign-in-link-replaced");
                    result = refused(refusal, digest);
                }
            }
            let removed = remove_call(&calls, &name, call.cleanup_end());
            note(evidence, "private_directory_removed", removed.is_ok());
            if let Err(error) = removed {
                note_failure(evidence, "cleanup", &*error);
                result = refused(RUNNER_FAILURE, digest);
            }
        }
        if self.unit.is_some() {
            self.report_stderr(call.cleanup_end(), &mut result);
            let exit = vendor_code.map(|code| json!({"code": exit_status(code.cast_signed())}));
            note(&mut result, "agent_runner_exit", exit);
            // The complete code; none when the cleanup had to end the vendor.
            note(evidence, "vendor_exit_code", vendor_code);
        }
        if let Some(answer) = self.answer {
            note(evidence, "answer", answer);
        }
        result
    }

    /// Read what the ended vendor left in its error stream and report it on a refusal.
    fn report_stderr(&mut self, end: Duration, result: &mut Fields) {
        let cut = self.drain_stderr(end);
        let class = stream_class(self.tail.data(), self.tail.complete());
        if cut {
            self.tail.append(b"\n[stderr end cut: cleanup deadline]\n");
        }
        self.note_answer([
            ("stderr_bytes", json!(self.tail.total())),
            ("stderr_class", json!(class)),
        ]);
        if let Some(status) = result.get("service_status").and_then(Value::as_str) {
            let (tail, first) = refusal_stderr(status, &self.tail, self.stderr_eof, cut);
            note(result, "agent_runner_stderr_tail", tail);
            note(result, "agent_runner_first_line", first);
        }
    }

    /// Read the error stream to its end or until it falls silent. The result is true
    /// when the deadline cut a stream that was still written.
    fn drain_stderr(&mut self, end: Duration) -> bool {
        let Some((_, events)) = &self.unit else {
            return false;
        };
        while !self.stderr_eof {
            let Ok(Some(left)) = Call::left(end) else {
                return true;
            };
            match events.recv_timeout(left.min(QUIET)) {
                Ok(Event::Stderr(chunk)) => {
                    self.stderr_eof = chunk.is_empty();
                    self.tail.append(&chunk);
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }
}

/// Record a failed step and return its host code as text.
fn note_failure(evidence: &mut Fields, stage: &str, error: &(dyn Error + 'static)) -> String {
    let code =
        error_code(error).map_or_else(|| "MISSING_ERRNO".to_owned(), |code| code.to_string());
    note(evidence, "runner_stage", stage);
    note(evidence, "runner_errno", code.as_str());
    note(evidence, "runner_error", detail(error));
    code
}

/// The complete environment of the vendor program.
fn vendor_environment(
    call: &Path,
    system_root: &Path,
) -> Result<Vec<(OsString, OsString)>, std::env::JoinPathsError> {
    let temporary = call.join("tmp");
    let path = std::env::join_paths([&system_root.join("System32"), system_root])?;
    Ok([
        ("HOME", call.as_os_str()),
        ("USERPROFILE", call.as_os_str()),
        ("CODEX_HOME", call.join("config").as_os_str()),
        ("TMPDIR", temporary.as_os_str()),
        ("TEMP", temporary.as_os_str()),
        ("TMP", temporary.as_os_str()),
        ("SystemRoot", system_root.as_os_str()),
        ("PATH", &path),
        ("LANG", OsStr::new("C.UTF-8")),
    ]
    .map(|(name, value)| (name.into(), value.to_owned()))
    .to_vec())
}

/// Whether the call's folder still holds the very object that the vendor was given.
fn link_kept(calls: &Dir, name: &OsStr, link: &File) -> bool {
    calls
        .open_file(
            &Path::new(name).join("config").join("auth.json"),
            Access::Traverse,
        )
        .is_ok_and(|found| {
            matches!(
                (identity(found.as_handle()), identity(link.as_handle())),
                (Ok(found), Ok(link)) if found == link
            )
        })
}

/// Remove the call's folder with its content. A process that has just ended, or a
/// scanner, can hold a file for a moment, so the removal is repeated until `end`.
fn remove_call(calls: &Dir, name: &OsStr, end: Duration) -> Result<(), Caught> {
    let folder = calls.current_path()?.join(name);
    loop {
        let error = match std::fs::remove_dir_all(&folder) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => error,
        };
        if Call::left(end)?.is_none() {
            return Err(error.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Caught, Host, INPUT_LIMIT, Request, agent_runner, answer, sign_in_placement,
        vendor_arguments, vendor_environment,
    };
    use crate::LoopError;
    use crate::mail::journal::digest;
    use crate::registry::Boundary;
    use crate::runner::policy::tests::{Fixture, system_program};
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use superloop_cli_common::platform::access::{AccessPolicy, create_new_with};
    use superloop_cli_common::platform::dir::Dir;
    use superloop_cli_common::platform::identity::Principal;
    use superloop_cli_common::platform::unit::{
        Limits, Priority, StartRecord, StopSignal, Stream, Wait, spawn,
    };

    const ROLE_ENV: &str = "LOOP_HOME_AGENT_TEST_FIXTURE";
    const PATIENCE: Duration = Duration::from_secs(30);
    const EVENTS: &str = concat!(
        r#"{"type":"turn.started"}"#,
        "\r\n",
        r#"{"type":"item.completed","item":{"type":"agent_message","text":"answer"}}"#,
        "\r\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":5,"cached_input_tokens":2,"cache_write_input_tokens":0,"output_tokens":3,"reasoning_output_tokens":0}}"#,
        "\r\n",
    );
    /// The events lie next to the folder for calls, three levels above the vendor's
    /// working directory.
    const ANSWER: &str = r"type ..\..\..\events";
    const SLEEP: &str = "ping -n 120 127.0.0.1";

    /// Stands in for the unmeasured link: a file of its own.
    fn place(_: &Path, configuration: &Dir) -> Result<(), Caught> {
        let rule = AccessPolicy::owner_only(Principal::current()?);
        create_new_with(configuration, "auth.json".as_ref(), &rule)?.write_all(b"fixture")?;
        Ok(())
    }

    /// The command interpreter plays the vendor; the model word is its command.
    fn interpreter(request: &Request, _: &Path) -> Vec<OsString> {
        ["/d", "/c", &request.model].map(OsString::from).to_vec()
    }

    const REGISTRY: &[u8] = br#"namespace = "org.superloop-tools.loophome.registry"
version = [1, 0, 0]
loops = [
  { name = "alpha", launch = "work", boundary = "owner" },
  { name = "beta", launch = "work", boundary = "owner" },
  { name = "gamma", launch = "work", boundary = "entry-service" },
]
"#;

    /// An owner's profile with a registry and one loop that has a sign-in.
    fn fixture(label: &str) -> Fixture {
        let fixture = Fixture::new(label);
        for folder in [
            ".config",
            ".config/loops",
            ".var",
            ".var/loops",
            ".var/loops/alpha",
            ".var/loops/alpha/private",
            ".var/loops/alpha/private/.codex",
        ] {
            fixture.folder(folder);
        }
        fixture.file(".config/loops/registry.toml", REGISTRY);
        fixture.file(".var/loops/alpha/private/.codex/auth.json", b"{}");
        fixture.file("rubric", b"rule");
        fixture.file("events", EVENTS.as_bytes());
        fixture
    }

    fn private(folder: &Path, name: &str) -> PathBuf {
        folder.join(".var/loops").join(name).join("private")
    }

    fn host(folder: &Path) -> Host {
        Host {
            home: private(folder, "alpha"),
            temporary: folder.to_owned(),
            stop: None,
            placement: Ok(place),
            arguments: interpreter,
        }
    }

    fn request(folder: &Path, command: &str, budget: u64) -> Request {
        Request {
            program: system_program("cmd.exe"),
            model: command.to_owned(),
            effort: "low".to_owned(),
            budget: Duration::from_millis(budget),
            rubric: folder.join("rubric").to_str().expect("path").to_owned(),
            deadline: Duration::from_secs(4_102_444_800),
            loop_name: "alpha".to_owned(),
            boundary: Boundary::Owner,
        }
    }

    fn call(folder: &Path, command: &str, budget: u64) -> Value {
        answer(&request(folder, command, budget), &b"{}"[..], &host(folder)).expect("envelope")
    }

    /// The folder for calls exists and holds nothing.
    fn assert_clean(folder: &Path, result: &Value) {
        let evidence = &result["runner_evidence"];
        assert_eq!(evidence["unit_empty"], true, "{result}");
        assert_eq!(evidence["private_directory_removed"], true, "{result}");
        let calls = std::fs::read_dir(folder.join("door-agent")).expect("calls");
        assert_eq!(calls.count(), 0);
    }

    /// ´claim:loophome:windows-agent-call-returns-the-answer-and-removes-its-folder´
    /// ´test:unit:windows-agent-call-returns-the-answer´
    #[test]
    fn windows_agent_call_returns_the_answer() {
        let fixture = fixture("agent-answer");
        for _ in 0..2 {
            let result = call(&fixture.0, ANSWER, 60_000);
            assert_clean(&fixture.0, &result);
            assert_eq!(result["text"], "answer", "{result}");
            assert_eq!(result["model"], Value::Null);
            assert_eq!(result["rubric_digest"], digest(b"rule"));
            assert_eq!(result["agent_runner_exit"], json!({"code": 0}));
            assert_eq!(result["agent_runner_first_line"], "");
            assert!(result.get("service_status").is_none());
            let evidence = &result["runner_evidence"];
            assert_eq!(evidence["boundary"], "owner");
            assert_eq!(evidence["usage"]["status"], "complete");
            assert_eq!(evidence["usage"]["input_tokens"], 5);
            assert_eq!(evidence["answer"]["stdout_class"], "jsonl-agent-message");
            assert_eq!(evidence["answer"]["stderr_class"], "empty");
            assert_eq!(evidence["working_directory_empty"], true);
            assert_eq!(evidence["sign_in_link_preserved"], true);
        }
    }

    /// The vendor returns its input, so the counted bytes are the delivered prompt.
    ///
    /// ´claim:loophome:windows-agent-call-delivers-its-input-on-the-vendors-standard-input´
    /// ´test:unit:windows-agent-call-delivers-the-whole-prompt´
    #[test]
    fn windows_agent_call_delivers_the_whole_prompt() {
        let fixture = fixture("agent-prompt");
        let filler = "f".repeat(2000);
        let request = request(&fixture.0, "more", 60_000);
        let input = json!({"filler": filler, "reviewed_rubric": "replaced"}).to_string();
        let result = answer(&request, input.as_bytes(), &host(&fixture.0)).expect("envelope");
        assert_clean(&fixture.0, &result);
        let answer = &result["runner_evidence"]["answer"];
        assert_eq!(result["service_status"], "invalid-output", "{result}");
        assert_eq!(answer["parse_class"], "no-message", "{result}");
        let bytes = answer["stdout_bytes"].as_u64().expect("count");
        assert!(bytes >= 2000, "{result}");
    }

    /// ´claim:loophome:windows-agent-call-reports-a-failed-vendor-without-its-answer´
    /// ´test:unit:windows-agent-call-reports-a-failed-vendor´
    #[test]
    fn windows_agent_call_reports_a_failed_vendor() {
        let fixture = fixture("agent-failure");
        let command = format!("{ANSWER}& echo broken>&2& exit 300");
        let result = call(&fixture.0, &command, 60_000);
        assert_clean(&fixture.0, &result);
        assert_eq!(result["reason"], "door-agent-failure", "{result}");
        assert_eq!(result["agent_runner_exit"], json!({"code": 1}));
        assert_eq!(result["runner_evidence"]["vendor_exit_code"], 300);
        assert_eq!(result["agent_runner_first_line"], "broken");
        assert_eq!(
            result["runner_evidence"]["usage"]["reason"],
            "vendor-failure"
        );
        assert!(result.get("text").is_none());

        // An error stream that could carry an answer stays hidden.
        let result = call(&fixture.0, "echo {}& echo [1]>&2", 60_000);
        assert_eq!(result["reason"], "door-agent-invalid-output", "{result}");
        assert_eq!(result["agent_runner_stderr_tail"], "");
        assert_eq!(
            result["runner_evidence"]["answer"]["stderr_class"],
            "jsonl-non-object"
        );
    }

    /// ´claim:loophome:windows-agent-call-stops-an-endless-output-as-invalid´
    /// ´test:unit:windows-agent-call-stops-an-endless-output´
    #[test]
    fn windows_agent_call_stops_an_endless_output() {
        let fixture = fixture("agent-flood");
        let command = format!("for /L %i in (1,0,2) do @echo {}", "x".repeat(200));
        let result = call(&fixture.0, &command, 120_000);
        assert_clean(&fixture.0, &result);
        assert_eq!(result["reason"], "door-agent-invalid-output", "{result}");
        assert_eq!(result["agent_runner_exit"], Value::Null);
        let evidence = &result["runner_evidence"];
        assert_eq!(evidence["answer"]["stdout_class"], "truncated");
        assert_eq!(evidence["usage"]["reason"], "stream-cut");
    }

    /// The second vendor ends at once, but its descendant holds the streams. Without
    /// the cleanup either descendant would outlast the test's patience.
    ///
    /// ´claim:loophome:windows-agent-call-ends-its-whole-unit-with-its-budget´
    /// ´test:unit:windows-agent-call-ends-with-its-budget´
    #[test]
    fn windows_agent_call_ends_with_its_budget() {
        let fixture = fixture("agent-timeout");
        for command in [SLEEP.to_owned(), format!("{ANSWER}& start /b {SLEEP}")] {
            let started = Instant::now();
            let result = call(&fixture.0, &command, 5_000);
            assert!(started.elapsed() < PATIENCE);
            assert_clean(&fixture.0, &result);
            assert_eq!(result["reason"], "door-agent-timeout", "{result}");
            assert_eq!(result["service_status"], "timeout");
            assert!(result.get("text").is_none());
        }
        let result = call(&fixture.0, ANSWER, 2_000);
        assert_eq!(result["reason"], "door-agent-no-budget");
        let mut late = request(&fixture.0, ANSWER, 60_000);
        late.deadline = Duration::from_secs(1);
        let result = answer(&late, &b"{}"[..], &host(&fixture.0)).expect("envelope");
        assert_eq!(result["reason"], "door-agent-no-budget");
        assert_eq!(result["runner_evidence"]["usage"]["status"], "not-started");
    }

    /// Child side of the cancellation test: one call that a stop event ends.
    ///
    /// ´claim:loophome:windows-agent-child-role-holds-a-stop-event-and-leaves-an-envelope´
    /// ´test:unit:windows-agent-child-role´
    #[test]
    #[ignore = "the cancellation test starts it as its child process"]
    fn windows_agent_child_role() {
        let Some(folder) = std::env::var_os(ROLE_ENV).map(PathBuf::from) else {
            return;
        };
        let mut host = host(&folder);
        host.stop = StopSignal::from_environment().expect("stop event");
        assert!(host.stop.is_some());
        let command = format!(r"echo x>..\..\..\ready& {SLEEP}");
        let result = answer(&request(&folder, &command, 100_000), &b"{}"[..], &host);
        let result = result.expect("envelope").to_string();
        std::fs::write(folder.join("result"), result).expect("result");
    }

    /// ´claim:loophome:windows-agent-call-ends-cancelled-and-clean-on-a-stop-request´
    /// ´test:unit:windows-agent-call-ends-on-a-stop-request´
    #[test]
    fn windows_agent_call_ends_on_a_stop_request() {
        let fixture = fixture("agent-stop");
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        let role = format!("{module}::windows_agent_child_role");
        let system = std::env::var_os("SystemRoot").expect("system folder");
        let unit = spawn(StartRecord {
            program: std::env::current_exe().expect("test program"),
            arguments: [&role, "--exact", "--ignored"].map(OsString::from).to_vec(),
            environment: vec![
                ("SystemRoot".into(), system),
                (ROLE_ENV.into(), fixture.0.clone().into()),
            ],
            directory: fixture.0.clone(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: true,
            name: None,
        })
        .expect("child role");
        let started = Instant::now();
        while !fixture.0.join("ready").exists() {
            assert!(started.elapsed() < PATIENCE, "the vendor did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        unit.request_stop().expect("stop request");
        assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
        let result = std::fs::read(fixture.0.join("result")).expect("result");
        let result: Value = serde_json::from_slice(&result).expect("envelope");
        assert_clean(&fixture.0, &result);
        assert_eq!(result["reason"], "door-agent-cancelled", "{result}");
        assert_eq!(result["agent_runner_exit"], Value::Null);
    }

    /// Every call would return the answer without its refusal.
    ///
    /// ´claim:loophome:windows-agent-call-refuses-each-unfit-request-before-it-makes-a-folder´
    /// ´test:unit:windows-agent-call-refuses-before-it-starts´
    #[test]
    fn windows_agent_call_refuses_before_it_starts() {
        let fixture = fixture("agent-refusal");
        let folder = &fixture.0;
        let good = request(folder, ANSWER, 60_000);
        let result = |request: &Request, input: &[u8], host: &Host| {
            answer(request, input, host).expect("envelope")
        };

        let mut request = good.clone();
        request.rubric = folder.join("missing").to_str().expect("path").to_owned();
        let value = result(&request, b"{}", &host(folder));
        assert_eq!(value["reason"], "door-rubric-unavailable");
        assert_eq!(
            value["runner_evidence"]["rubric_failure"]["check"],
            "file-open"
        );
        request.rubric = "snapshot-input".to_owned();
        let value = result(&request, b"{}", &host(folder));
        assert_eq!(
            value["runner_evidence"]["rubric_failure"]["check"],
            "snapshot-input"
        );

        let mut other = host(folder);
        other.home = private(folder, "beta");
        let mut request = good.clone();
        request.loop_name = "beta".to_owned();
        let value = result(&request, b"{}", &other);
        assert_eq!(value["reason"], "door-agent-projection-unavailable");
        assert_eq!(value["runner_evidence"]["sign_in_absent"], true);

        let mut request = good.clone();
        request.program = fixture.file("agent.cmd", b"@exit 0");
        let value = result(&request, b"{}", &host(folder));
        assert_eq!(value["reason"], "door-agent-program-custody");
        assert_eq!(
            value["runner_evidence"]["program_failure"]["check"],
            "program-executable"
        );

        let long = vec![b' '; usize::try_from(INPUT_LIMIT).expect("limit") + 1];
        let value = result(&good, &long, &host(folder));
        assert_eq!(value["reason"], "door-agent-input-limit");
        let refusal = answer(&good, &b"[]"[..], &host(folder)).expect_err("no object");
        assert_eq!(refusal.status(), 1);

        let mut unmeasured = host(folder);
        unmeasured.placement = sign_in_placement();
        let refusal = answer(&good, &b"{}"[..], &unmeasured).expect_err("unmeasured link");
        assert_eq!(refusal.status(), 2);
        assert!(
            refusal
                .message()
                .starts_with("unmeasured-combination: _agent-runner requires "),
            "{refusal}"
        );
        let mut entered = good;
        entered.boundary = Boundary::EntryService;
        let refusal = answer(&entered, &b"{}"[..], &host(folder)).expect_err("owner token");
        assert_eq!(refusal.status(), 2);
        assert!(
            refusal
                .message()
                .starts_with("identity-strength-insufficient: _agent-runner "),
            "{refusal}"
        );
        assert!(!folder.join("door-agent").exists());
    }

    /// The owner's profile holds a sign-in that passes every check of its own.
    ///
    /// ´claim:loophome:windows-agent-call-refuses-an-entry-that-the-registry-does-not-carry´
    /// ´test:unit:windows-agent-call-refuses-an-unregistered-entry´
    #[test]
    fn windows_agent_call_refuses_an_unregistered_entry() {
        let fixture = fixture("agent-entry");
        let folder = &fixture.0;
        fixture.folder(".codex");
        fixture.file(".codex/auth.json", b"{}");
        for (name, home, message) in [
            ("alpha", folder.clone(), "entry-home: "),
            ("alpha", private(folder, "beta"), "entry-home: "),
            ("alpha", private(Path::new(""), "alpha"), "entry-home: "),
            (
                "alpha",
                private(&folder.join("elsewhere"), "alpha"),
                "could not read loop registry: ",
            ),
            ("delta", private(folder, "delta"), "unknown loop: delta"),
            (
                "gamma",
                private(folder, "gamma"),
                "entry-boundary: loop gamma is registered as entry-service, not as owner",
            ),
        ] {
            let mut request = request(folder, ANSWER, 60_000);
            request.loop_name = name.to_owned();
            let mut host = host(folder);
            host.home = home;
            let refusal = answer(&request, &b"{}"[..], &host).expect_err(message);
            assert_eq!(refusal.status(), 2);
            assert!(refusal.message().starts_with(message), "{refusal}");
        }
        assert!(!folder.join("door-agent").exists());
    }

    /// ´claim:loophome:windows-agent-call-refuses-a-replaced-or-missing-sign-in-and-a-wide-folder´
    /// ´test:unit:windows-agent-call-refuses-a-changed-place´
    #[test]
    fn windows_agent_call_refuses_a_changed_place() {
        let fixture = fixture("agent-place");
        let command = format!(r"{ANSWER}& del ..\config\auth.json& echo other>..\config\auth.json");
        let result = call(&fixture.0, &command, 60_000);
        assert_clean(&fixture.0, &result);
        assert_eq!(
            result["reason"], "door-agent-sign-in-link-replaced",
            "{result}"
        );
        assert!(result.get("text").is_none());

        let mut unlinked_host = host(&fixture.0);
        unlinked_host.placement = Ok(|_, _| Ok(()));
        let good = request(&fixture.0, ANSWER, 60_000);
        let result = answer(&good, &b"{}"[..], &unlinked_host).expect("envelope");
        assert_eq!(result["reason"], "door-agent-runner-failure", "{result}");
        let evidence = &result["runner_evidence"];
        assert_eq!(evidence["runner_stage"], "setup");
        assert_eq!(evidence["usage"]["status"], "not-started");
        assert_eq!(evidence["private_directory_removed"], true);
        assert_eq!(
            result["agent_runner_first_line"],
            "runner setup: MISSING_ERRNO"
        );

        // A folder for calls with the wider rule of its parent is not used.
        std::fs::remove_dir(fixture.0.join("door-agent")).expect("empty folder");
        std::fs::create_dir(fixture.0.join("door-agent")).expect("ordinary folder");
        let result = call(&fixture.0, ANSWER, 60_000);
        assert_eq!(result["reason"], "door-agent-temporary-root", "{result}");
    }

    /// ´claim:loophome:windows-agent-request-words-and-vendor-form-are-exact´
    /// ´test:unit:windows-agent-words-and-vendor-form-are-exact´
    #[test]
    fn windows_agent_words_and_vendor_form_are_exact() {
        let words = [
            "p",
            "m",
            "low",
            "5000",
            "r",
            "4102444800.5",
            "alpha",
            "owner",
        ];
        let parse =
            |words: &[&str]| Request::parse(&words.iter().map(OsString::from).collect::<Vec<_>>());
        let request = parse(&words).expect("complete words");
        assert_eq!(request.budget, Duration::from_secs(5));
        assert_eq!(request.deadline, Duration::from_millis(4_102_444_800_500));
        assert_eq!(request.boundary, Boundary::Owner);
        assert!(parse(&words[..7]).is_none());
        for (index, value) in [
            (3, "-1"),
            (3, "5.5"),
            (5, "NaN"),
            (5, "inf"),
            (5, "-1"),
            (7, "41001"),
            (7, "Owner"),
        ] {
            let mut changed = words;
            changed[index] = value;
            assert!(parse(&changed).is_none(), "{index} {value}");
        }
        let mut output = Vec::new();
        let refusal: LoopError = agent_runner(&[], &b"{}"[..], &mut output).expect_err("no words");
        assert_eq!(refusal.status(), 2);
        assert!(
            refusal
                .message()
                .starts_with("usage: superloop _agent-runner ")
        );
        assert_eq!(output, b"");

        let arguments = vendor_arguments(&request, Path::new(r"D:\call\cwd"));
        assert_eq!(
            arguments[..13],
            [
                "exec",
                "--json",
                "--skip-git-repo-check",
                "-C",
                r"D:\call\cwd",
                "-s",
                "read-only",
                "-m",
                "m",
                "-c",
                "project_doc_max_bytes=0",
                "--effort",
                "low",
            ]
        );
        assert_eq!(arguments.len(), 13 + 28 + 3);
        assert_eq!(arguments[41..], ["-c", "mcp_servers={}", "-"]);

        let environment =
            vendor_environment(Path::new(r"D:\call"), Path::new(r"D:\system")).expect("paths");
        let names = environment
            .iter()
            .map(|(name, _)| name.to_str().expect("name"))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            names,
            BTreeSet::from([
                "CODEX_HOME",
                "HOME",
                "LANG",
                "PATH",
                "SystemRoot",
                "TEMP",
                "TMP",
                "TMPDIR",
                "USERPROFILE",
            ])
        );
        let value = |name: &str| {
            let (_, value) = environment
                .iter()
                .find(|(known, _)| known == name)
                .expect(name);
            value.to_str().expect("value")
        };
        assert_eq!(value("PATH"), r"D:\system\System32;D:\system");
        assert_eq!(value("USERPROFILE"), r"D:\call");
        assert_eq!(value("CODEX_HOME"), r"D:\call\config");
        assert_eq!(value("TEMP"), r"D:\call\tmp");
    }
}
