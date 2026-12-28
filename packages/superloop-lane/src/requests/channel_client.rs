#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use std::io;
#[cfg(unix)]
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::LaneError;
#[cfg(windows)]
use crate::route_child::{RouteChild, RouteCommand, RouteOutput};
#[cfg(windows)]
use superloop_cli_common::platform::unit::{INHERITED_ENV, STOP_EVENT_ENV};

use request_core::OWNER_INPUT_CAP as CAP;

// This stops an owner read that never returns; it is not a limit on an ordinary
// field-sized read. Commit calls have different, potentially published effects.
const OWNER_READ_DEADLINE: Duration = Duration::from_secs(120);
const READER_STOP_GRACE: Duration = Duration::from_secs(5);

#[cfg(test)]
thread_local! { static READ_DEADLINE_OVERRIDE: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) }; }
#[cfg(test)]
thread_local! { static CALL_PHASES: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) }; }

#[cfg(test)]
pub(super) fn start_call_count() {
    CALL_PHASES.with(|phases| phases.replace(Some(Vec::new())));
}

#[cfg(test)]
pub(super) fn take_call_phases() -> Vec<String> {
    CALL_PHASES.with(|phases| phases.borrow_mut().take().unwrap_or_default())
}

#[cfg(test)]
fn record_call_phase(phase: &str) {
    CALL_PHASES.with(|phases| {
        if let Some(phases) = phases.borrow_mut().as_mut() {
            phases.push(phase.to_owned());
        }
    });
}

#[cfg(not(test))]
const fn read_deadline() -> Duration {
    OWNER_READ_DEADLINE
}

#[cfg(test)]
fn read_deadline() -> Duration {
    if let Some(value) = READ_DEADLINE_OVERRIDE.with(std::cell::Cell::get) {
        return value;
    }
    OWNER_READ_DEADLINE
}

fn failure(detail: impl Into<String>) -> LaneError {
    LaneError::input("requests-helper-refusal", detail)
}

fn helper_failure(diagnostic: &[u8]) -> LaneError {
    let parsed = serde_json::from_slice::<Value>(diagnostic).ok();
    let class = parsed.as_ref().and_then(|value| value["class"].as_str());
    let detail = parsed
        .as_ref()
        .and_then(|value| value["detail"].as_str())
        .map_or_else(
            || String::from_utf8_lossy(diagnostic).into_owned(),
            str::to_owned,
        );
    match class {
        Some("requests-conflict") => LaneError::input("requests-conflict", detail),
        Some("requests-commit-uncertain") => {
            LaneError::operation("requests-commit-uncertain", detail)
        }
        _ => failure(detail),
    }
}

#[derive(Clone)]
pub(super) struct Client {
    pub(super) helper: PathBuf,
    pub(super) registry: PathBuf,
}

impl Client {
    pub(super) fn configured() -> Result<Self, LaneError> {
        #[cfg(test)]
        if let Some(client) = TEST_CLIENT.with(|value| value.borrow().clone()) {
            return Ok(client);
        }
        let helper = std::env::var_os("SUPERLOOP_LANE_REQUESTS_HELPER")
            .map(PathBuf::from)
            .or_else(|| option_env!("SUPERLOOP_LANE_REQUESTS_HELPER").map(PathBuf::from))
            .ok_or_else(|| failure("SUPERLOOP_LANE_REQUESTS_HELPER is unset"))?;
        let registry = std::env::var_os("PERMISSION_TRIAGE_LOOP_REGISTRY")
            .map(PathBuf::from)
            .ok_or_else(|| failure("PERMISSION_TRIAGE_LOOP_REGISTRY is unset"))?;
        Self::paths(helper, registry)
    }

    pub(super) fn for_registry(registry: &std::path::Path) -> Result<Self, LaneError> {
        #[cfg(all(test, unix))]
        let helper = super::store::test_helper::binary().to_path_buf();
        #[cfg(not(all(test, unix)))]
        let helper = std::env::var_os("SUPERLOOP_LANE_REQUESTS_HELPER")
            .map(PathBuf::from)
            .or_else(|| option_env!("SUPERLOOP_LANE_REQUESTS_HELPER").map(PathBuf::from))
            .ok_or_else(|| failure("SUPERLOOP_LANE_REQUESTS_HELPER is unset"))?;
        Self::paths(helper, registry.to_path_buf())
    }

    fn paths(helper: PathBuf, registry: PathBuf) -> Result<Self, LaneError> {
        if !helper.is_absolute() || !registry.is_absolute() {
            return Err(failure("helper and registry paths must be absolute"));
        }
        Ok(Self { helper, registry })
    }

    pub(super) fn decode(value: &Value, loop_name: &str) -> Result<Self, LaneError> {
        if value.as_object().is_none_or(|object| object.len() != 4)
            || value["schema"] != 1
            || value["loop"] != loop_name
        {
            return Err(failure("channel binding fields differ"));
        }
        Self::paths(
            PathBuf::from(
                value["helper"]
                    .as_str()
                    .ok_or_else(|| failure("helper path absent"))?,
            ),
            PathBuf::from(
                value["registry"]
                    .as_str()
                    .ok_or_else(|| failure("registry path absent"))?,
            ),
        )
    }

    pub(super) fn value(&self, loop_name: &str) -> Value {
        json!({"schema":1,"loop":loop_name,"helper":self.helper,"registry":self.registry})
    }

    pub(super) fn call(
        &self,
        phase: &str,
        action: &str,
        loop_name: &str,
        input: Option<&Value>,
    ) -> Result<Value, LaneError> {
        let bytes = input
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| failure(error.to_string()))?
            .unwrap_or_default();
        self.call_bytes(phase, action, loop_name, bytes)
    }

    pub(super) fn call_bytes(
        &self,
        phase: &str,
        action: &str,
        loop_name: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, LaneError> {
        let _observation = super::store::hold::phase(match phase {
            "--owner-rows"
            | "--owner-pending"
            | "--owner-door-rows"
            | "--owner-rewrite-rows"
            | "--owner-run-rows"
            | "--owner-query" => super::store::hold::Phase::HelperRead,
            "--owner-scoped-preview" | "--owner-bulk-preview" => {
                super::store::hold::Phase::HelperPreview
            }
            "--owner-scoped-commit" | "--owner-bulk-commit" => {
                super::store::hold::Phase::HelperCommit
            }
            _ => super::store::hold::Phase::HelperOther,
        });
        let mut arguments = vec![phase];
        if !matches!(
            phase,
            "--owner-rows"
                | "--owner-pending"
                | "--owner-door-rows"
                | "--owner-rewrite-rows"
                | "--owner-run-rows"
        ) {
            arguments.push(action);
        }
        if phase != "--registry-validate" {
            arguments.extend(["--loop", loop_name]);
        }
        if bytes.len() as u64 > CAP {
            return Err(failure(format!(
                "owner input bytes={} exceeds cap={CAP}",
                bytes.len()
            )));
        }
        #[cfg(test)]
        record_call_phase(phase);
        let owner_read = matches!(
            phase,
            "--owner-rows"
                | "--owner-pending"
                | "--owner-door-rows"
                | "--owner-query"
                | "--owner-rewrite-rows"
                | "--owner-run-rows"
        );
        self.exchange(owner_read, &arguments, bytes)
    }

    /// Run the helper once. An owner read has a deadline that ends the helper's process
    /// group; a commit has none, because its effect may already be published.
    #[cfg(unix)]
    fn exchange(
        &self,
        owner_read: bool,
        arguments: &[&str],
        bytes: Vec<u8>,
    ) -> Result<Value, LaneError> {
        let mut command = Command::new(&self.helper);
        command
            .args(arguments)
            .env("PERMISSION_TRIAGE_LOOP_REGISTRY", &self.registry)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if owner_read {
            return bounded_owner_read(command, bytes);
        }
        let mut child = command
            .spawn()
            .map_err(|error| failure(format!("{}: {error}", self.helper.display())))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| failure("helper stdin absent"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| failure("helper stderr absent"))?;
        let writer = std::thread::spawn(move || stdin.write_all(&bytes));
        let errors = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.take(65_537).read_to_end(&mut bytes).map(|_| bytes)
        });
        let mut output = Vec::new();
        let read = child
            .stdout
            .take()
            .ok_or_else(|| failure("helper stdout absent"))?
            .take(CAP + 1)
            .read_to_end(&mut output);
        if read.is_err() || output.len() as u64 > CAP {
            let _killed = child.kill();
        }
        let status = child.wait().map_err(|error| failure(error.to_string()));
        let written = writer
            .join()
            .map_err(|_| failure("helper input thread failed"))?;
        let diagnostic = errors
            .join()
            .map_err(|_| failure("helper error thread failed"))?
            .map_err(|error| failure(error.to_string()))?;
        super::store::hold::read_bytes(output.len());
        super::store::hold::read_bytes(diagnostic.len());
        read.map_err(|error| failure(error.to_string()))?;
        if !status?.success() {
            return Err(helper_failure(&diagnostic));
        }
        written.map_err(|error| failure(error.to_string()))?;
        if output.len() as u64 > CAP || diagnostic.len() > 65_536 {
            return Err(failure("helper output exceeds cap"));
        }
        serde_json::from_slice(&output)
            .map_err(|error| failure(format!("invalid helper reply: {error}")))
    }

    /// Run the helper once in a unit of its own, which ends with this call. An owner read
    /// has a deadline; a commit has none, because its effect may already be published.
    ///
    /// The helper decides what the owner sees, so it starts only if it is an executable
    /// image that no one but the owner and the host can replace.
    #[cfg(windows)]
    fn exchange(
        &self,
        owner_read: bool,
        arguments: &[&str],
        bytes: Vec<u8>,
    ) -> Result<Value, LaneError> {
        let _held = crate::pinned::hold_program(&self.helper, crate::account::Account::Owner)
            .map_err(|error| failure(error.detail))?;
        let command = RouteCommand {
            program: self.helper.clone(),
            arguments: arguments.iter().map(Into::into).collect(),
            environment: helper_environment(std::env::vars_os(), &self.registry),
            directory: std::env::current_dir().map_err(|error| failure(error.to_string()))?,
        };
        let limit = owner_read.then(read_deadline);
        interpret(owner_read, run_helper(command, bytes, limit, CAP)?)
    }
}

/// The caller's variables with the client's registry in place of any other. The caller's
/// stop event and its inherited handles stay out, because the start refuses both. Windows
/// finds a variable under every spelling of its name.
#[cfg(windows)]
fn helper_environment(
    variables: impl Iterator<Item = (OsString, OsString)>,
    registry: &std::path::Path,
) -> Vec<(OsString, OsString)> {
    const REGISTRY: &str = "PERMISSION_TRIAGE_LOOP_REGISTRY";
    variables
        .filter(|(name, _)| {
            [REGISTRY, STOP_EVENT_ENV, INHERITED_ENV]
                .iter()
                .all(|left| !name.eq_ignore_ascii_case(left))
        })
        .chain([(REGISTRY.into(), registry.into())])
        .collect()
}

/// What a helper left behind.
#[cfg(windows)]
#[derive(Debug)]
struct Reply {
    success: bool,
    output: Vec<u8>,
    diagnostic: Vec<u8>,
    /// How writing the helper's input ended.
    written: io::Result<()>,
}

/// Judge the status before the input, because a helper that refuses may leave its input
/// unread.
#[cfg(windows)]
fn interpret(owner_read: bool, reply: Reply) -> Result<Value, LaneError> {
    if !reply.success {
        return Err(if owner_read {
            failure(String::from_utf8_lossy(&reply.diagnostic).into_owned())
        } else {
            helper_failure(&reply.diagnostic)
        });
    }
    reply
        .written
        .map_err(|error| failure(format!("helper input: {error}")))?;
    if reply.diagnostic.len() > DIAGNOSTIC_CAP {
        return Err(failure("helper output exceeds cap"));
    }
    serde_json::from_slice(&reply.output)
        .map_err(|error| failure(format!("invalid helper reply: {error}")))
}

#[cfg(windows)]
const DIAGNOSTIC_CAP: usize = 65_536;

/// Time left until a deadline. Without one a stream operation waits for its end.
#[cfg(windows)]
fn remaining(deadline: Option<Instant>) -> Duration {
    deadline.map_or(Duration::MAX, |end| {
        end.saturating_duration_since(Instant::now())
    })
}

/// Read a stream to its end or to the first byte beyond the cap.
#[cfg(windows)]
fn collect(mut stream: RouteOutput, cap: u64, deadline: Option<Instant>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = vec![0; 64 * 1024];
    while bytes.len() as u64 <= cap {
        let count = stream.read(&mut buffer, remaining(deadline))?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok(bytes)
}

/// Wait for the first process, whose streams already ended.
#[cfg(windows)]
fn wait_status(child: &mut RouteChild, deadline: Option<Instant>) -> io::Result<bool> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        let left = remaining(deadline);
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(left.min(Duration::from_millis(20)));
    }
}

/// End the helper's unit, whose end closes every stream, and confirm that it is empty.
///
/// Each process seen in the unit has ended by then and holds no file or lock.
#[cfg(windows)]
fn stop_helper(child: &RouteChild) -> Result<(), LaneError> {
    match child.end(READER_STOP_GRACE) {
        Ok(true) => Ok(()),
        Ok(false) => Err(failure("helper processes did not end after helper stop")),
        Err(error) => Err(failure(format!("helper stop: {error}"))),
    }
}

/// Start a helper, give it its input and collect both of its streams at the same time.
///
/// A deadline or an excess answer ends the helper together with everything it started,
/// also a descendant that keeps a stream open.
///
/// The platform layer's `collect` does not take the place of this exchange: it has one
/// limit for both streams, requires a deadline, and counts an input that a successful
/// helper left unread as success.
#[cfg(windows)]
fn run_helper(
    command: RouteCommand,
    bytes: Vec<u8>,
    limit: Option<Duration>,
    cap: u64,
) -> Result<Reply, LaneError> {
    let deadline = limit.map(|limit| Instant::now() + limit);
    let name = command.program.display().to_string();
    let mut child =
        RouteChild::spawn(command).map_err(|error| failure(format!("{name}: {error}")))?;
    let mut input = child
        .input
        .take()
        .ok_or_else(|| failure("helper stdin absent"))?;
    let output = child
        .output
        .take()
        .ok_or_else(|| failure("helper stdout absent"))?;
    let diagnostics = child
        .diagnostics
        .take()
        .ok_or_else(|| failure("helper stderr absent"))?;
    // The writer owns the input, so its end closes the stream.
    let writer = std::thread::spawn(move || input.write_all(&bytes, remaining(deadline)));
    let errors = std::thread::spawn(move || collect(diagnostics, DIAGNOSTIC_CAP as u64, deadline));
    let output = collect(output, cap, deadline);
    let excess = output.as_ref().is_ok_and(|bytes| bytes.len() as u64 > cap);
    if excess || output.is_err() {
        stop_helper(&child)?;
    }
    let diagnostic = errors
        .join()
        .map_err(|_| failure("helper error thread failed"))?;
    if let Ok(bytes) = &output {
        super::store::hold::read_bytes(bytes.len());
    }
    if let Ok(bytes) = &diagnostic {
        super::store::hold::read_bytes(bytes.len());
    }
    if excess {
        return Err(failure("helper output exceeds cap"));
    }
    let ended = output.and_then(|output| {
        let diagnostic = diagnostic?;
        Ok((wait_status(&mut child, deadline)?, output, diagnostic))
    });
    let (success, output, diagnostic) = match ended {
        Ok(ended) => ended,
        Err(error) => {
            stop_helper(&child)?;
            return Err(match limit {
                Some(limit) if error.kind() == io::ErrorKind::TimedOut => failure(format!(
                    "owner read did not complete within {} seconds; helper stopped; inspect the helper and request store size",
                    limit.as_secs()
                )),
                _ => failure(format!("helper streams: {error}")),
            });
        }
    };
    let written = writer
        .join()
        .map_err(|_| failure("helper input thread failed"))?;
    Ok(Reply {
        success,
        output,
        diagnostic,
        written,
    })
}

#[cfg(unix)]
fn stop_owner_read(child: &mut std::process::Child) {
    // The helper has its own process group, so descendants retaining an output
    // pipe are stopped along with it.
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ignored = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    let _ignored = child.kill();
    let _reaped = child.wait();
}

#[cfg(unix)]
fn finish_reader(
    reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
) -> Result<Vec<u8>, LaneError> {
    let deadline = Instant::now() + READER_STOP_GRACE;
    while !reader.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    if !reader.is_finished() {
        return Err(failure(
            "owner read output worker did not end after helper stop",
        ));
    }
    reader
        .join()
        .map_err(|_| failure("owner read output worker panicked"))?
        .map_err(|error| failure(error.to_string()))
}

#[cfg(unix)]
fn bounded_owner_read(mut command: Command, bytes: Vec<u8>) -> Result<Value, LaneError> {
    command
        .stdin(if bytes.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .process_group(0);
    let deadline = Instant::now() + read_deadline();
    let mut child = command.spawn().map_err(|error| {
        if error.raw_os_error() == Some(nix::libc::ETXTBSY) {
            failure("owner read helper executable is busy; inspect its installation")
        } else {
            failure(format!("owner read: {error}"))
        }
    })?;
    let input = child
        .stdin
        .take()
        .map(|mut stdin| std::thread::spawn(move || stdin.write_all(&bytes)));
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| failure("helper stdout absent"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| failure("helper stderr absent"))?;
    let output = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(CAP + 1).read_to_end(&mut bytes).map(|_| bytes)
    });
    let diagnostic = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.take(65_537).read_to_end(&mut bytes).map(|_| bytes)
    });
    let mut status = None;
    let mut timed_out = false;
    loop {
        if Instant::now() >= deadline {
            timed_out = true;
            stop_owner_read(&mut child);
            break;
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(result) => status = result,
                Err(error) => {
                    stop_owner_read(&mut child);
                    if let Some(input) = input {
                        let _input = input.join();
                    }
                    let _output = finish_reader(output);
                    let _diagnostic = finish_reader(diagnostic);
                    return Err(failure(format!("owner read wait: {error}")));
                }
            }
        }
        if status.is_some() && output.is_finished() && diagnostic.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let written = input.map(std::thread::JoinHandle::join);
    let output = finish_reader(output)?;
    let diagnostic = finish_reader(diagnostic)?;
    super::store::hold::read_bytes(output.len());
    super::store::hold::read_bytes(diagnostic.len());
    if timed_out {
        return Err(failure(format!(
            "owner read did not complete within {} seconds; helper stopped; inspect the helper and request store size",
            OWNER_READ_DEADLINE.as_secs()
        )));
    }
    if !status.is_some_and(|value| value.success()) {
        return Err(failure(String::from_utf8_lossy(&diagnostic).into_owned()));
    }
    if let Some(written) = written {
        written
            .map_err(|_| failure("owner read input worker panicked"))?
            .map_err(|error| failure(format!("owner read input: {error}")))?;
    }
    if output.len() as u64 > CAP || diagnostic.len() > 65_536 {
        return Err(failure("helper output exceeds cap"));
    }
    serde_json::from_slice(&output)
        .map_err(|error| failure(format!("invalid helper reply: {error}")))
}

#[cfg(test)]
thread_local! { static TEST_CLIENT: std::cell::RefCell<Option<Client>> = const { std::cell::RefCell::new(None) }; }

#[cfg(test)]
pub(super) fn with_test_client<T>(
    helper: &std::path::Path,
    registry: &std::path::Path,
    call: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<Client>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_CLIENT.with(|value| *value.borrow_mut() = self.0.take());
        }
    }
    let previous = TEST_CLIENT.with(|value| {
        value.replace(Some(Client {
            helper: helper.to_path_buf(),
            registry: registry.to_path_buf(),
        }))
    });
    let _restore = Restore(previous);
    call()
}

#[cfg(all(test, windows))]
#[path = "channel_client_windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;

    /// ´test:unit:scoped-helper-preserves-conflict-and-uncertain-commit-classes´
    #[test]
    fn scoped_helper_preserves_conflict_and_uncertain_commit_classes() {
        let conflict = helper_failure(br#"{"class":"requests-conflict","detail":"changed row"}"#);
        assert_eq!(conflict.kind, "requests-conflict");
        let uncertain =
            helper_failure(br#"{"class":"requests-commit-uncertain","detail":"sync failed"}"#);
        assert_eq!(uncertain.kind, "requests-commit-uncertain");
        assert_eq!(uncertain.status, 1);
    }

    /// ´test:unit:owner-read-deadline-stops-helper-and-output-worker´
    #[cfg(unix)]
    #[test]
    fn owner_read_deadline_stops_helper_and_output_worker() {
        let temp = tempfile::tempdir().expect("fixture directory");
        let helper = temp.path().join("helper");
        let pid = temp.path().join("pid");
        crate::fixture_exec::write_executable(
            &helper,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--fixture-ready\" ]; then exit 0; fi\nprintf '%s' \"$$\" > '{}'\nsleep 30 & wait\n",
                pid.display()
            )
            .as_bytes(),
        )
        .expect("fixture helper");
        let mut probe = Command::new(&helper);
        probe.arg("--fixture-ready");
        assert!(
            crate::fixture_exec::spawn_with_retry(&mut probe, Duration::from_secs(2), || {
                std::thread::sleep(Duration::from_millis(20));
            })
            .expect("fixture helper ready")
            .wait()
            .expect("fixture probe")
            .success()
        );
        let client = Client::paths(helper, temp.path().join("registry")).expect("client");
        for phase in ["--owner-pending", "--owner-run-rows"] {
            READ_DEADLINE_OVERRIDE.with(|value| value.set(Some(Duration::from_secs(2))));
            let result = client.call(phase, "", "alpha", None);
            READ_DEADLINE_OVERRIDE.with(|value| value.set(None));
            let error = result.expect_err("stalled owner read must end");
            assert_eq!(error.kind, "requests-helper-refusal", "{phase}");
            assert!(
                error.detail.contains("owner read did not complete"),
                "{phase}: {}",
                error.detail
            );
            let number = fs::read_to_string(&pid)
                .expect("helper recorded pid")
                .parse::<i32>()
                .expect("numeric pid");
            assert_eq!(
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(number), None),
                Err(nix::errno::Errno::ESRCH),
                "{phase}: timed-out helper is reaped"
            );
        }
    }

    /// ´test:unit:owner-read-busy-helper-refuses-without-a-production-retry´
    #[cfg(unix)]
    #[test]
    fn owner_read_busy_helper_refuses_without_a_production_retry() {
        let temp = tempfile::tempdir().expect("fixture directory");
        let helper = temp.path().join("helper");
        crate::fixture_exec::write_executable(&helper, b"#!/bin/sh\nprintf '{}'\n")
            .expect("fixture helper");
        let _writer = fs::OpenOptions::new()
            .write(true)
            .open(&helper)
            .expect("hold helper open for writing");
        let client = Client::paths(helper, temp.path().join("registry")).expect("client");
        READ_DEADLINE_OVERRIDE.with(|value| value.set(Some(Duration::from_secs(2))));
        let result = client.call("--owner-pending", "", "alpha", None);
        READ_DEADLINE_OVERRIDE.with(|value| value.set(None));
        let error = result.expect_err("busy helper refuses");
        assert_eq!(error.kind, "requests-helper-refusal");
        assert!(
            error.detail.contains("helper executable is busy"),
            "{error:?}"
        );
    }
}
