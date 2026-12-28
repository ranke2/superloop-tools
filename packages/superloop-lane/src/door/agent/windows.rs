//! Windows sibling of the agent call.
//!
//! The native runner of `superloop` takes the place of the Python program. The
//! registered entry starts it in the loop, and both belong to one process unit.
//!
//! The call follows a confirmed publication of the loop's sign-in, which this host
//! does not offer. Every judgement therefore ends as a named referral to the owner
//! before a process starts. A missing decision never counts as consent.

use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use superloop_cli_common::platform::clock::awake_clock;
use superloop_cli_common::platform::process::{system_directory, windows_directory};

use super::{CLEANUP_RESERVE, CodexRunner, LoopIdentity, RunnerExit, RunnerOutcome, StderrTail};
use crate::account::Account;
use crate::error::LaneError;
use crate::host_refusal::refused;
use crate::route_child::{Arrived, RouteChild, RouteCommand};

/// The private word of `superloop` that runs one tool-free call.
const RUNNER: &str = "_agent-runner";
/// Time between the stop request and the forced end of the unit.
const GRACE: Duration = Duration::from_millis(500);
/// How long an ended unit's last output may take to arrive.
const QUIET: Duration = Duration::from_millis(500);
/// How long the processes of a killed unit may take to be gone.
const END_CONFIRMATION: Duration = Duration::from_secs(1);
const OUTPUT_LIMIT: usize = 65_536;

/// Refuse the check: whether the loop may read the rubric shows only inside the loop,
/// and no native reader runs there.
///
/// # Errors
/// Always refuses by name, before it reads a path.
pub fn check_rubric(
    _entry: &Path,
    _owner_home: &Path,
    _loop_name: &str,
    _rubric_path: &Path,
    _loop_uid: LoopIdentity,
) -> Result<Value, LaneError> {
    Err(refused(
        "door-agent",
        "a rubric reader that runs in the entered loop",
    ))
}

/// Refuse the publication: the owner's sign-in reaches a loop only through a Unix
/// identity change, and a call without a confirmed publication could use a stale one.
fn publish_sign_in() -> Result<Value, LaneError> {
    Err(refused(
        "door-agent",
        "a sign-in publication that the entered loop confirms",
    ))
}

impl CodexRunner {
    pub(super) fn judge_controlled(
        &self,
        input: &[u8],
        remaining: Duration,
        now: impl Fn() -> Instant,
        stop: impl Fn() -> bool,
    ) -> RunnerOutcome {
        let started = now();
        let Some(budget) = execute_command::triage::budget(
            remaining,
            Duration::from_millis(self.cap_ms),
            CLEANUP_RESERVE,
        ) else {
            return RunnerOutcome::referral("timeout", "door-agent-no-budget", started);
        };
        if input.len() > 262_144 {
            return RunnerOutcome::referral("failure", "door-agent-input-limit", started);
        }
        let Some(identity) = self.loop_uid else {
            return RunnerOutcome::referral("failure", "door-agent-loop-uid-unmeasured", started);
        };
        if stop() {
            return RunnerOutcome::referral("timeout", "door-agent-no-budget", started);
        }
        let publication = match publish_sign_in() {
            Ok(publication) => publication,
            Err(error) => {
                let mut result = RunnerOutcome::referral("failure", &error.line(), started);
                result.observations["credential_category"] = json!(error.kind);
                return result;
            }
        };
        if crate::pinned::owner_executable(&self.entry, Account::Owner).is_err() {
            return RunnerOutcome::referral("failure", "door-agent-spawn", started);
        }
        let left = budget.saturating_sub(now().saturating_duration_since(started));
        let command = self.command(budget, left, identity);
        let mut result = converse(command, input, budget, started, now, stop);
        result.observations["credential"] = publication;
        result
    }

    /// The registered entry with the runner's words. The entry's own program is the
    /// runner, so nothing is searched. `left` bounds the call on the wall clock.
    fn command(&self, budget: Duration, left: Duration, identity: LoopIdentity) -> RouteCommand {
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            + left;
        let mut environment = vec![("USERPROFILE".into(), self.owner_home.clone().into())];
        if let (Ok(system), Ok(programs)) = (windows_directory(), system_directory()) {
            environment.extend([
                ("SystemRoot".into(), system.into()),
                ("PATH".into(), programs.into()),
            ]);
        }
        RouteCommand {
            program: self.entry.clone(),
            arguments: vec![
                "enter".into(),
                self.loop_name.clone().into(),
                "--".into(),
                self.entry.clone().into(),
                RUNNER.into(),
                self.executable.clone().into(),
                self.model.clone().into(),
                self.effort.clone().into(),
                budget.as_millis().to_string().into(),
                self.rubric_path.clone().into(),
                deadline.as_secs_f64().to_string().into(),
                self.loop_name.clone().into(),
                identity.as_str().into(),
            ],
            environment,
            directory: self.owner_home.clone(),
        }
    }
}

/// Hand the request to the runner and take its answer within the budget. The whole
/// unit has ended when this returns; an unconfirmed end is the failure
/// `door-agent-unreaped`, whatever the runner answered.
fn converse(
    command: RouteCommand,
    bytes: &[u8],
    budget: Duration,
    started: Instant,
    now: impl Fn() -> Instant,
    stop: impl Fn() -> bool,
) -> RunnerOutcome {
    let spawn_failure = || RunnerOutcome::referral("failure", "door-agent-spawn", started);
    let Ok(mut child) = RouteChild::spawn(command) else {
        return spawn_failure();
    };
    let (Some(mut input), Some(stdout), Some(stderr)) = (
        child.input.take(),
        child.output.take(),
        child.diagnostics.take(),
    ) else {
        return spawn_failure();
    };
    let [mut stdout, mut stderr] = [stdout, stderr].map(|stream| Arrived {
        stream,
        limit: Duration::ZERO,
    });
    let end = started + budget;
    let mut tail = StderrTail::default();
    let mut output = Vec::new();
    let mut buffer = [0; 8192];
    // Reading of the awake clock at which the grace after the stop request is over.
    let mut grace = None;
    // Only the runner's status counts, because it may answer before it reads. The bytes
    // stay under way after this call, and the runner's input ends after them.
    let _under_way = input.write_all(bytes, Duration::ZERO);
    drop(input);
    let status = loop {
        if tail.drain(&mut stderr).is_err() {
            break None;
        }
        match stdout.read(&mut buffer) {
            Ok(size) => output.extend_from_slice(&buffer[..size]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => break None,
        }
        if output.len() > OUTPUT_LIMIT {
            break None;
        }
        match child.try_wait() {
            Ok(None) => {}
            Ok(status) => break status,
            Err(_) => break None,
        }
        let Ok(awake) = awake_clock() else {
            break None;
        };
        let expired = stop() || now() >= end;
        if grace.is_none() && (expired || end.saturating_duration_since(now()) <= GRACE) {
            // Without a shared console nobody hears the request; the end below holds.
            let _asked = child.request_stop();
            grace = Some(awake + GRACE);
        }
        if expired && grace.is_some_and(|until| awake >= until) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Ending the descendants closes the streams, so that the rest arrives at once.
    let ended = matches!(child.end(END_CONFIRMATION), Ok(true));
    if ended {
        stdout.limit = QUIET;
        while output.len() <= OUTPUT_LIMIT
            && let Ok(size) = stdout.read(&mut buffer)
            && size > 0
        {
            output.extend_from_slice(&buffer[..size]);
        }
        stderr.limit = QUIET;
        tail.drain_after_reap(&mut stderr);
    }
    let mut result = CodexRunner::conclude(
        &output,
        grace.is_some(),
        ended && status.is_some_and(|status| status.success()),
        started,
        status.and_then(RunnerExit::observed),
        &tail,
    );
    if !ended {
        result.status = "failure".into();
        result.reason = "door-agent-unreaped".into();
    }
    result
}

#[cfg(test)]
mod tests {
    use std::os::windows::process::ExitStatusExt as _;
    use std::process::ExitStatus;
    use std::sync::Arc;

    use loop_home::registry::Boundary;

    use super::*;
    use crate::door::agent::{AgentRunner as _, usage};
    use crate::pinned::fixtures::system_program;

    const BUDGET: Duration = Duration::from_secs(60);

    fn agent(entry: &Path) -> CodexRunner {
        CodexRunner {
            entry: entry.into(),
            owner_home: std::env::temp_dir(),
            private_home: std::env::temp_dir(),
            loop_name: "alpha".into(),
            loop_uid: Some(Boundary::Owner),
            executable: r"D:\loops\codex.exe".into(),
            model: "fixture".into(),
            effort: "medium".into(),
            cap_ms: 60_000,
            rubric_path: r"D:\loops\alpha\permissions\door.md".into(),
            usage_monitor: Arc::new(usage::Monitor::new(16_384)),
        }
    }

    fn system_command(program: &str, arguments: &[&str]) -> RouteCommand {
        RouteCommand {
            program: system_program(program),
            arguments: arguments.iter().map(Into::into).collect(),
            environment: vec![(
                "SystemRoot".into(),
                std::env::var_os("SystemRoot").expect("system folder"),
            )],
            directory: std::env::temp_dir(),
        }
    }

    /// Call a program with the request as one line of input.
    fn answer(program: &str, arguments: &[&str], request: &str) -> RunnerOutcome {
        converse(
            system_command(program, arguments),
            format!("{request}\n").as_bytes(),
            BUDGET,
            Instant::now(),
            Instant::now,
            || false,
        )
    }

    /// The entry is a valid program here, so only the refusal keeps the call away.
    ///
    /// ´test:unit:windows-door-agent-refers-every-request-to-the-owner´
    #[test]
    fn windows_door_agent_refers_every_request_to_the_owner() {
        let agent = agent(&system_program("cmd.exe"));
        let result = agent.judge(b"{}", BUDGET);
        assert_eq!(
            (&*result.verdict, &*result.scope, &*result.status),
            ("refer", "estate", "failure")
        );
        assert_eq!(
            result.reason,
            "host-unsupported: door-agent requires a sign-in publication that the entered loop confirms"
        );
        assert_eq!(
            result.observations["credential_category"],
            "host-unsupported"
        );
        assert_eq!(result.observations["usage"]["status"], "not-started");
        assert!(result.model.is_none() && result.runner_exit.is_none());

        let mut unregistered = agent.clone();
        unregistered.loop_uid = None;
        let large = vec![b' '; 262_145];
        for (result, status, reason) in [
            (
                unregistered.judge(b"{}", BUDGET),
                "failure",
                "door-agent-loop-uid-unmeasured",
            ),
            (
                agent.judge(b"{}", CLEANUP_RESERVE),
                "timeout",
                "door-agent-no-budget",
            ),
            (
                agent.judge(&large, BUDGET),
                "failure",
                "door-agent-input-limit",
            ),
        ] {
            assert_eq!(
                (&*result.verdict, &*result.status, &*result.reason),
                ("refer", status, reason)
            );
        }
    }

    /// ´test:unit:windows-door-agent-refuses-the-rubric-check-by-name´
    #[test]
    fn windows_door_agent_refuses_the_rubric_check_by_name() {
        let path = system_program("cmd.exe");
        let error = check_rubric(&path, &path, "alpha", &path, Boundary::Owner)
            .expect_err("no reader in the loop");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));
        assert_eq!(
            error.detail,
            "door-agent requires a rubric reader that runs in the entered loop"
        );
    }

    /// ´test:unit:windows-door-agent-command-names-the-loop-and-its-separation´
    #[test]
    fn windows_door_agent_command_names_the_loop_and_its_separation() {
        let agent = agent(Path::new(r"D:\tools\superloop.exe"));
        let command = agent.command(BUDGET, BUDGET, Boundary::EntryService);
        assert_eq!(command.program, agent.entry);
        let words = command
            .arguments
            .iter()
            .map(|word| word.to_str().expect("text"))
            .collect::<Vec<_>>();
        assert_eq!(
            words[..10],
            [
                "enter",
                "alpha",
                "--",
                r"D:\tools\superloop.exe",
                RUNNER,
                r"D:\loops\codex.exe",
                "fixture",
                "medium",
                "60000",
                r"D:\loops\alpha\permissions\door.md",
            ]
        );
        assert_eq!(words[11..], ["alpha", "entry-service"]);
        let deadline = Duration::from_secs_f64(words[10].parse().expect("deadline"));
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("time");
        assert!(deadline > now && deadline <= now + BUDGET);
        let names = command
            .environment
            .iter()
            .map(|(name, _)| name.to_str().expect("text"))
            .collect::<Vec<_>>();
        assert_eq!(names, ["USERPROFILE", "SystemRoot", "PATH"]);
    }

    /// The program copies its input, so the verdict shows that the whole request
    /// arrived and the whole answer came back. The same text without the program's
    /// success is no verdict.
    ///
    /// ´test:unit:windows-door-agent-call-takes-a-verdict-from-a-successful-runner-only´
    #[test]
    fn windows_door_agent_call_takes_a_verdict_from_a_successful_runner_only() {
        let verdict = json!({"verdict":"allow","scope":"loop","reason":"fixture"}).to_string();
        let envelope = |text: &str| {
            json!({"text":text,"model":"fixture","rubric_digest":"0",
                "runner_evidence":{},"agent_runner_exit":{"code":0},
                "agent_runner_first_line":""})
            .to_string()
        };
        let request = envelope(&verdict);
        let search = system_program("findstr.exe").display().to_string();
        let result = answer("findstr.exe", &["fixture"], &request);
        assert_eq!(
            (&*result.verdict, &*result.status),
            ("allow", "verdict"),
            "{result:?}"
        );

        for (program, arguments, request, status, reason) in [
            (
                "findstr.exe",
                &["/V", "fixture"][..],
                request.clone(),
                "failure",
                "door-agent-call-failed",
            ),
            (
                "cmd.exe",
                &["/D", "/C", &search, "fixture", "&", "exit", "3"],
                request,
                "failure",
                "door-agent-call-failed",
            ),
            (
                "findstr.exe",
                &["fixture"],
                "fixture".into(),
                "invalid-output",
                "door-agent-envelope",
            ),
            (
                "findstr.exe",
                &["fixture"],
                envelope("{}"),
                "invalid-output",
                "agent-exact-keys-required",
            ),
        ] {
            let result = answer(program, arguments, &request);
            assert_eq!(
                (&*result.verdict, &*result.status, &*result.reason),
                ("refer", status, reason),
                "{result:?}"
            );
        }
        let absent = answer("superloop-absent.exe", &[], "");
        assert_eq!(
            (&*absent.verdict, &*absent.reason),
            ("refer", "door-agent-spawn")
        );
    }

    /// ´test:unit:windows-door-agent-call-keeps-the-runner-refusal´
    #[test]
    fn windows_door_agent_call_keeps_the_runner_refusal() {
        let words = [
            "/D",
            "/C",
            "echo",
            "host-unsupported",
            "1>&2",
            "&",
            "exit",
            "2",
        ];
        let result = answer("cmd.exe", &words, "");
        assert_eq!(
            (&*result.verdict, &*result.status),
            ("refer", "failure"),
            "{result:?}"
        );
        assert_eq!(result.runner_first_line.trim_end(), "host-unsupported");
        let exit = result.runner_exit.expect("exit status");
        assert_eq!(exit.value(), json!({"code":2}));
    }

    /// The program reads its file and never its input, which is far larger than a pipe
    /// holds.
    ///
    /// ´test:unit:windows-door-agent-call-keeps-an-answer-given-before-the-input´
    #[test]
    fn windows_door_agent_call_keeps_an_answer_given_before_the_input() {
        let folder = tempfile::tempdir().expect("fixture");
        let path = folder.path().join("answer.json");
        let refusal = json!({"service_status":"timeout","reason":"door-agent-no-budget"});
        std::fs::write(&path, format!("{refusal}\n")).expect("answer");
        let path = path.to_str().expect("text");
        let request = " ".repeat(262_143);
        let result = answer("findstr.exe", &["service_status", path], &request);
        assert_eq!(
            (&*result.verdict, &*result.status, &*result.reason),
            ("refer", "timeout", "door-agent-no-budget"),
            "{result:?}"
        );
    }

    /// The program ignores a console break and would run for a minute.
    ///
    /// ´test:unit:windows-door-agent-call-ends-at-the-stop-and-at-the-deadline´
    #[test]
    fn windows_door_agent_call_ends_at_the_stop_and_at_the_deadline() {
        for (stopped, passed) in [(true, Duration::ZERO), (false, BUDGET)] {
            let started = Instant::now();
            let result = converse(
                system_command("ping.exe", &["-n", "60", "127.0.0.1"]),
                b"",
                BUDGET,
                started,
                || started + passed,
                || stopped,
            );
            assert_eq!(
                (&*result.verdict, &*result.status, &*result.reason),
                ("refer", "timeout", "door-agent-timeout")
            );
            assert!(started.elapsed() < Duration::from_secs(30), "{result:?}");
        }
    }

    /// ´test:unit:windows-door-agent-exit-records-one-byte-codes-only´
    #[test]
    fn windows_door_agent_exit_records_one_byte_codes_only() {
        let observed = |code| RunnerExit::observed(ExitStatus::from_raw(code));
        assert_eq!(observed(255).expect("code").value(), json!({"code":255}));
        for code in [256, 0xC000_0005, 0xE053_544F] {
            assert!(observed(code).is_none(), "{code:#x}");
        }
    }
}
