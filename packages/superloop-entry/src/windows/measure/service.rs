//! Temporary service that carries out the fixed steps of a run.
//!
//! The coordinator talks to it over two pipes that the system owns:
//!
//! - [`order_pipe`] takes one [`crate::measurement::encode_step`] text per
//!   message, one after the other on one connection, and answers each with one
//!   [`crate::measurement::encode_findings`] message, which may hold no finding.
//! - [`entry_pipe`] speaks the protocol of the installed service, so the
//!   functions of `client` work there. It serves the coordinator and every child
//!   admitted with `AdmitCaller`, refuses entries before `M3` succeeded, and
//!   starts only `probe STEP CASE` of the program file in [`program_file`].
//!   `probe M4e CASE` runs with the caller as its parent process.
//!
//! The service itself answers `X1`, `M1`, `M2`, `M3`, `M4a`; `M4d` with whether
//! every entered tree is gone within five seconds; `X4` with the logon sessions
//! of the owner and its own handles at that moment. `L7` has no answer: the service
//! ends its own process at once, as after a crash. The other steps belong to
//! callers and probes and are answered with an empty list. A finding numbered
//! [`TOKEN_ROW`] is a row of the token comparison: the question is the role, the
//! notes are the values of caller, fresh token and result. A finding numbered
//! [`CONSEQUENCE`] carries sentences for the consequences of the report.

use super::caller::LOOP;
use super::coordinator::terminate;
use crate::MEASURE_PROGRAM;
use crate::area::pipe_rule;
use crate::command_line::{command_line, environment_block};
use crate::entry_mark::{ISSUED_FORM, LoopName, MarkForm, Marks, SidText, is_own_branch, marks};
use crate::measurement::{Finding, Outcome, Step, encode_findings, parse_step};
use crate::refusal::{Refusal, Word};
use crate::token_facts::{Breach, TokenFacts};
use crate::windows::handle::{adopt, last_error};
use crate::windows::job::Job;
use crate::windows::pipe::{Connection, Server};
use crate::windows::program::{
    AttributeList, created_process, duplicate, io_refusal, open_process, record_size, this_process,
};
use crate::windows::service::{self, Approach, Caller, Conditions, Issued, Stage, Tree};
use crate::windows::start::duplicate_between;
use crate::windows::tree::Privileges;
use crate::windows::{Endpoint, KillForm, area, logon, program_data, token, wide};
use crate::wire::{EnterRequest, Launch, Reply, Request, StageOrder, StreamSource, Streams};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CompareObjectHandles, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle,
    ERROR_INVALID_HANDLE, FILETIME, HANDLE,
};
use windows_sys::Win32::Security::Authentication::Identity::SECURITY_LOGON_TYPE;
use windows_sys::Win32::Security::{CreateRestrictedToken, LUA_TOKEN};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STOP_PENDING};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    EXTENDED_STARTUPINFO_PRESENT, GetProcessHandleCount, GetProcessTimes, PROCESS_ACCESS_RIGHTS,
    PROCESS_CREATE_PROCESS, PROCESS_DUP_HANDLE, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
    PROCESS_SYNCHRONIZE, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

/// Number of a finding that is a row of the token comparison.
pub const TOKEN_ROW: &str = "token-row";
/// Number of a finding whose notes are consequences for the report.
pub const CONSEQUENCE: &str = "consequence";
/// Longest wait for the end of all entered trees and of the first probe.
const END_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait for the coordinator to take an answer.
const WRITE_LIMIT: Duration = Duration::from_secs(5);
/// Largest order: the longest step with its number is shorter.
const ORDER_MAX: usize = 64;
/// Privilege that the installed service does without.
const IMPERSONATE: &str = "SeImpersonatePrivilege";
/// Rights at the coordinator and its children, as at every caller.
const CALLER_ACCESS: PROCESS_ACCESS_RIGHTS =
    PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE;

/// Name of the service and of both folders of the run `suffix`.
#[must_use]
pub fn item_name(suffix: &str) -> String {
    format!("{MEASURE_PROGRAM}-{suffix}")
}

/// Pipe that takes the steps of the run `suffix`.
#[must_use]
pub fn order_pipe(suffix: &str) -> String {
    format!(r"\\.\pipe\{}-orders", item_name(suffix))
}

/// Pipe that takes the entries of the run `suffix`.
#[must_use]
pub fn entry_pipe(suffix: &str) -> String {
    format!(r"\\.\pipe\{}", item_name(suffix))
}

/// Protected copy of the measuring program in the run `suffix`.
///
/// # Errors
/// Returns `internal` when the program folder of the host is not available.
pub fn program_file(suffix: &str) -> Result<PathBuf, Refusal> {
    Ok(crate::windows::program_files()?
        .join(item_name(suffix))
        .join(format!("{MEASURE_PROGRAM}.exe")))
}

/// Serve the coordinator that process number, creation time and logon session
/// name together, and end with it.
///
/// # Errors
/// Returns `caller-not-attested` when the three values do not name one process,
/// or the word that ended the service.
pub fn run(suffix: &str, process_id: u32, stamp: u64, logon_session: u64) -> Result<(), Refusal> {
    let suffix = suffix.to_owned();
    service::run_managed(&item_name(&suffix), move || {
        let lead = open_process(process_id, CALLER_ACCESS, Word::CallerNotAttested)?;
        let facts = token::process_facts(lead.as_handle())?;
        if process_stamp(lead.as_handle())? != stamp || facts.logon_session != logon_session {
            return Err(Word::CallerNotAttested.into());
        }
        let data_root = program_data()?.join(item_name(&suffix));
        let root = area::check_root(&data_root)?;
        let owners = vec![facts.user];
        let rule = pipe_rule(&owners);
        let orders = Server::first(&order_pipe(&suffix), &rule)?;
        let entries = Server::first(&entry_pipe(&suffix), &rule)?;
        let run = Arc::new(Run {
            program: wide::exact(program_file(&suffix)?.as_os_str())?.to_owned(),
            endpoint: Endpoint {
                pipe: entry_pipe(&suffix),
                stage_prefix: format!(r"\\.\pipe\{}-stage-", item_name(&suffix)),
                data_root,
                marks: ISSUED_FORM,
                kill: KillForm::ServiceJob,
            },
            owners,
            lead_id: process_id,
            lead,
            admitted: Mutex::new(Vec::new()),
            state: Mutex::new(State::default()),
            remained: AtomicBool::new(false),
        });
        service::report(SERVICE_RUNNING, None)?;
        let served = Arc::clone(&run);
        service::accept_each(entries, run.owners.clone(), move |connection, approach| {
            served.serve_entry(&connection, approach);
        })?;
        let served = Arc::clone(&run);
        service::accept_each(orders, run.owners.clone(), move |connection, approach| {
            // A broken connection leaves the service waiting for the next one.
            let _ended = served.serve_orders(&connection, &approach);
        })?;
        service::wait_any(&[service::stop_event()?, run.lead.as_handle()], None)?;
        // Entries follow the same event, whoever ended the run.
        service::request_stop();
        service::report(SERVICE_STOP_PENDING, None)?;
        service::entries_ended(END_LIMIT);
        drop(root);
        Ok(())
    })
}

/// Creation time of the process, which tells it from a later one with its number.
///
/// # Errors
/// Returns `caller-not-attested` with the system value.
pub(super) fn process_stamp(process: BorrowedHandle<'_>) -> Result<u64, Refusal> {
    let mut times = [FILETIME::default(); 4];
    let [created, ended, kernel, user] = &mut times;
    // SAFETY: The process is open and each of the four places receives one value.
    #[allow(unsafe_code)]
    let done = unsafe { GetProcessTimes(process.as_raw_handle(), created, ended, kernel, user) };
    if done == 0 {
        return Err(last_error(Word::CallerNotAttested));
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Answer one question and take its time.
///
/// # Errors
/// None; a refusal becomes the answer `no` with its word and system value.
pub(super) fn measured(
    number: &str,
    question: &str,
    body: impl FnOnce(&mut Vec<String>) -> Result<bool, Refusal>,
) -> Finding {
    let start = Instant::now();
    let mut notes = Vec::new();
    let answer = body(&mut notes);
    let (outcome, os) = match answer {
        Ok(true) => (Outcome::Yes, None),
        Ok(false) => (Outcome::No, None),
        Err(refusal) => {
            notes.push(refusal.to_string());
            (Outcome::No, refusal.os)
        }
    };
    Finding {
        number: number.to_owned(),
        question: question.to_owned(),
        outcome,
        notes,
        os,
        duration: start.elapsed(),
    }
}

/// Observation without an answer.
pub(super) fn observed(number: &str, question: &str, notes: Vec<String>) -> Finding {
    Finding {
        number: number.to_owned(),
        question: question.to_owned(),
        outcome: Outcome::Information,
        notes,
        os: None,
        duration: Duration::ZERO,
    }
}

/// One run of the measuring service.
struct Run {
    program: String,
    /// Names of the run; mark form and kill unit follow from the answers.
    endpoint: Endpoint,
    /// The user of the coordinator alone.
    owners: Vec<SidText>,
    lead_id: u32,
    /// The held process keeps its number from being reused.
    lead: OwnedHandle,
    admitted: Mutex<Vec<(u32, OwnedHandle)>>,
    state: Mutex<State>,
    /// Whether an entered tree outlived its entry.
    remained: AtomicBool,
}

/// What the answers so far decided.
#[derive(Default)]
struct State {
    /// Facts of the coordinator, from `X1`.
    caller: Option<TokenFacts>,
    /// First accepted mark form, from `M2`.
    form: Option<MarkForm>,
    /// Whether entries are admitted, from `M3`.
    ready: bool,
    /// Kill unit that carries, from `M4a`.
    kill: Option<KillForm>,
}

impl State {
    fn caller(&self) -> Result<&TokenFacts, Refusal> {
        self.caller
            .as_ref()
            .ok_or_else(|| Word::CallerNotAttested.into())
    }

    /// Marks of the loop of this run in the form that `M2` found.
    fn marks(&self) -> Result<Marks, Refusal> {
        let form = self.form.ok_or(Word::MarkRefused)?;
        Ok(marks(form, &self.caller()?.user, &loop_name()?, None))
    }
}

fn loop_name() -> Result<LoopName, Refusal> {
    LoopName::parse(LOOP).map_err(|_| Word::Internal.into())
}

impl Run {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the steps of the coordinator until its connection ends.
    fn serve_orders(&self, connection: &Connection, approach: &Approach) -> Result<(), Refusal> {
        if approach.process_id != self.lead_id {
            return Err(Word::CallerNotAttested.into());
        }
        loop {
            let message = connection.read_message(ORDER_MAX, None)?;
            let text = std::str::from_utf8(&message).map_err(|_| Word::RequestMalformed)?;
            let step = parse_step(text)?;
            let findings = self.carry_out(step, connection);
            connection.write_message(&encode_findings(&findings)?, WRITE_LIMIT)?;
            if step == Step::Finish {
                service::request_stop();
                return Ok(());
            }
        }
    }

    fn carry_out(&self, step: Step, connection: &Connection) -> Vec<Finding> {
        match step {
            Step::X1 => self.attest_lead(connection),
            Step::M1 => self.log_on(),
            Step::M2 => self.offer_groups(),
            Step::M3 => self.compare_token(),
            Step::M4a => self.start_first_stage(),
            Step::M4d => vec![self.look_for_trees()],
            Step::X4 => vec![self.count()],
            // The end closes every pipe and job of this process and answers nothing.
            Step::L7 => vec![measured("L7", "Does the service end itself?", |_| {
                terminate(this_process()).map(|()| false)
            })],
            Step::AdmitCaller { process_id } => {
                vec![measured("admit-caller", "May the process connect?", |_| {
                    self.admit(process_id)
                })]
            }
            _ => Vec::new(),
        }
    }

    /// Hold one more process whose connections are read. No rule is waived for it.
    fn admit(&self, process_id: u32) -> Result<bool, Refusal> {
        let process = open_process(process_id, CALLER_ACCESS, Word::CallerNotAttested)?;
        let user = token::process_facts(process.as_handle())?.user;
        if !self.owners.contains(&user) {
            return Ok(false);
        }
        self.admitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((process_id, process));
        Ok(true)
    }

    fn is_admitted(&self, process_id: u32) -> bool {
        process_id == self.lead_id
            || self
                .admitted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|(number, _)| *number == process_id)
    }

    /// `X1`: attest at the order connection without the privilege. No later step runs
    /// for a caller that was not attested in this way.
    fn attest_lead(&self, connection: &Connection) -> Vec<Finding> {
        let attest = || {
            let process = self
                .lead
                .try_clone()
                .map_err(|error| io_refusal(Word::CallerNotAttested, &error))?;
            service::attest(connection, self.lead_id, process, &self.owners)
                .map(|caller| caller.facts)
        };
        let mut state = self.state();
        let answer = measured(
            "X1",
            "Is a caller attested by a service without the impersonation privilege?",
            |notes| {
                let present = Privileges::switch(&[IMPERSONATE], 0)?.complete;
                notes.push(format!("privilege present: {present}"));
                if !present {
                    state.caller = Some(attest()?);
                }
                Ok(!present)
            },
        );
        drop(state);
        vec![answer]
    }

    /// `M1`: a refused logon must be told from a refused group. Both tokens are read
    /// and closed; neither starts anything.
    fn log_on(&self) -> Vec<Finding> {
        let state = self.state();
        let log_on = |kind| {
            let token = logon::plain_logon(&state.caller()?.user, kind)?;
            token::facts(token.as_handle()).map(|facts| standing(&facts))
        };
        let mut batch = observed(
            "M1-batch",
            "What does the batch logon type give?",
            Vec::new(),
        );
        match log_on(SECURITY_LOGON_TYPE::Batch) {
            Ok(lines) => batch.notes.extend(lines),
            Err(refusal) => {
                batch.notes.push(refusal.to_string());
                batch.os = refusal.os;
            }
        }
        vec![
            measured(
                "M1",
                "Does the logon without password succeed for this account?",
                |notes| {
                    notes.extend(log_on(SECURITY_LOGON_TYPE::Network)?);
                    Ok(true)
                },
            ),
            batch,
        ]
    }

    /// `M2`: the mark forms in their order, then the logon SID of the caller.
    fn offer_groups(&self) -> Vec<Finding> {
        let mut state = self.state();
        let mut findings = Vec::new();
        for (form, name) in [
            (MarkForm::K1, "K1"),
            (MarkForm::K2, "K2"),
            (MarkForm::K3, "K3"),
        ] {
            let tried = measured(
                &format!("M2-{name}"),
                "Does the logon take a mark of this form?",
                |_| {
                    let user = &state.caller()?.user;
                    // The logon itself looks for the active mark in the token.
                    logon::passwordless_logon(user, &marks(form, user, &loop_name()?, None), None)?;
                    Ok(true)
                },
            );
            let taken = tried.outcome == Outcome::Yes;
            findings.push(tried);
            if taken {
                state.form = Some(form);
                findings.push(consequence(&format!("mark form: {name}")));
                break;
            }
        }
        findings.push(measured(
            "M2",
            "Does the logon take additional groups?",
            |_| Ok(state.form.is_some()),
        ));
        if state.form.is_none() {
            return findings;
        }
        let mut missing = Vec::new();
        let logon = measured(
            "M2-caller-logon",
            "Does the logon take the logon identity of the caller?",
            |_| {
                let caller = state.caller()?;
                let sid = caller.logon_sids().next().ok_or(Word::CallerNotAttested)?;
                let marks = state.marks()?;
                let fresh = logon::passwordless_logon(&caller.user, &marks, Some(sid))?;
                let fresh = token::facts(fresh.as_handle())?;
                missing = absent_groups(caller, &fresh);
                Ok(fresh.has_active(sid))
            },
        );
        findings.push(logon);
        findings.push(observed(
            "M2-interactive",
            "Does the logon take the group of interactive users?",
            vec![offer_interactive(&state).map_or_else(
                |refusal| format!("refused: {refusal}"),
                |()| "accepted".to_owned(),
            )],
        ));
        findings.push(observed(
            "M2-absent",
            "Which active groups of the caller does the logon leave out?",
            missing,
        ));
        drop(state);
        findings
    }

    /// `M3`: the mirrored token against every condition.
    fn compare_token(&self) -> Vec<Finding> {
        let mut state = self.state();
        let mut findings = Vec::new();
        let verdict = measured(
            "M3",
            "Is the mirrored token like the caller, not elevated, and marked?",
            |notes| {
                let caller = state.caller()?;
                let marks = state.marks()?;
                let issued = service::issue(caller, &marks, Conditions::STRICT.carry_logon)?;
                for breach in Breach::ALL {
                    findings.push(measured(
                        &format!("M3-{}", breach.as_str()),
                        "Does this condition of the finished token hold?",
                        |_| Ok(!issued.breaches.contains(breach)),
                    ));
                }
                findings.extend(token_rows(caller, &issued.fresh, &issued.result, &marks));
                let absent = absent_groups(caller, &issued.result);
                if !absent.is_empty() {
                    findings.push(consequence(&format!(
                        "groups that may be absent: {}",
                        absent.join(", ")
                    )));
                }
                if issued.breaches.contains(&Breach::N3) {
                    findings.push(read_alternatives(&issued));
                }
                for breach in &issued.breaches {
                    notes.push(format!("broken: {}", breach.as_str()));
                }
                Ok(issued.admitted(Conditions::STRICT.tolerated).is_ok())
            },
        );
        state.ready = verdict.outcome == Outcome::Yes;
        drop(state);
        findings.insert(0, verdict);
        findings
    }

    /// `M4a`: the stage with the job of the service, else without it.
    fn start_first_stage(&self) -> Vec<Finding> {
        let mut state = self.state();
        let mut findings = Vec::new();
        for (kill, number, name) in [
            (KillForm::ServiceJob, "M4a-J1", "the job of the service"),
            (KillForm::StageJob, "M4a-J2", "the job of the stage alone"),
        ] {
            let tried = measured(
                number,
                "Does an attested stage start a probe in the session of the caller with this kill unit?",
                |notes| {
                    notes.push(format!("kill unit: {name}"));
                    self.start_probe(&state, kill, number, &mut findings)
                },
            );
            let carries = tried.outcome == Outcome::Yes;
            findings.push(tried);
            if carries {
                state.kill = Some(kill);
                findings.push(consequence(&format!("kill unit: {name}")));
                break;
            }
        }
        let started = state.kill.is_some();
        drop(state);
        findings.insert(
            0,
            measured(
                "M4a",
                "Does the stage start in the session of the caller?",
                |_| Ok(started),
            ),
        );
        findings
    }

    /// Start the probe that ends at once with 0 and see its tree gone. What the stage
    /// belongs to and what it inherited become findings below `number`.
    fn start_probe(
        &self,
        answers: &State,
        kill: KillForm,
        number: &str,
        findings: &mut Vec<Finding>,
    ) -> Result<bool, Refusal> {
        if !answers.ready {
            return Err(Word::TokenPostcondition.into());
        }
        let marks = answers.marks()?;
        let conditions = Conditions::STRICT;
        let token = service::issue(answers.caller()?, &marks, conditions.carry_logon)?
            .admitted(conditions.tolerated)?;
        let marker = inheritable_marker()?;
        let stage = Stage::start(&token, &marks.loop_mark, &self.endpoint, kill)?;
        let process = stage.tree.process.as_handle();
        let mut holds = true;
        let mut note = |finding: Finding| {
            holds &= finding.outcome == Outcome::Yes;
            findings.push(finding);
        };
        if let Some(job) = &stage.tree.job {
            note(measured(
                &format!("{number}-job"),
                "Does the stage belong to the job of the service?",
                |_| job.contains(process),
            ));
        }
        note(measured(
            &format!("{number}-inheritance"),
            "Does an inheritable handle of the service stay out of the stage?",
            |_| holds_marker(process, &marker).map(|held| !held),
        ));
        drop(marker);
        let directory = PathBuf::from(&self.program);
        let directory = directory.parent().ok_or(Word::Internal)?;
        let system = std::env::var("SystemRoot").map_err(|_| Word::Internal)?;
        stage.order(&StageOrder {
            launch: Launch {
                program: self.program.clone(),
                arguments: ["probe", "X4", "0"].map(str::to_owned).to_vec(),
                directory: wide::exact(directory.as_os_str())?.to_owned(),
                environment: vec![("SystemRoot".to_owned(), system)],
            },
            console_of: None,
            streams: Streams {
                stdin: StreamSource::Null,
                stdout: StreamSource::Null,
                stderr: StreamSource::Null,
            },
        })?;
        let ended = service::wait_any(&[process], Some(END_LIMIT))?.is_some();
        let code = service::exit_code(process)?;
        Ok(stage.tree.end()? && ended && code == 0 && holds)
    }

    /// `M4d`, seen from the service.
    fn look_for_trees(&self) -> Finding {
        measured(
            "M4d-trees",
            "Is every entered tree gone within five seconds?",
            |notes| {
                if self.state().kill == Some(KillForm::StageJob) {
                    notes.push("the service observes the stage alone".to_owned());
                }
                let ended = service::entries_ended(END_LIMIT);
                Ok(ended && !self.remained.load(Ordering::Acquire))
            },
        )
    }

    /// `X4`: numbers that must return to their value.
    fn count(&self) -> Finding {
        let sessions = logon::session_count(&self.owners[0]).map(|number| number.to_string());
        let handles = handle_count().map(|number| number.to_string());
        let text = |value: Result<String, Refusal>| {
            value.unwrap_or_else(|refusal| refusal.word.to_string())
        };
        observed(
            "X4-counts",
            "How many logon sessions of the owner and handles of the service exist?",
            vec![
                format!("logon sessions: {}", text(sessions)),
                format!("service handles: {}", text(handles)),
            ],
        )
    }

    /// Serve one entry of an admitted process; every other one is disconnected.
    fn serve_entry(&self, connection: &Connection, approach: Approach) {
        if !self.is_admitted(approach.process_id) {
            return;
        }
        let served = service::receive(
            connection,
            approach.process_id,
            approach.process,
            &approach.user,
            &self.owners,
        )
        .and_then(|(caller, request)| self.enter(connection, &caller, request));
        match served {
            Ok(true) => {}
            Ok(false) => self.remained.store(true, Ordering::Release),
            Err(refusal) => {
                // The caller may be gone already.
                let _told = service::answer(connection, &Reply::Refused(refusal.into()));
            }
        }
    }

    /// Whether no tree remains after the request.
    fn enter(
        &self,
        connection: &Connection,
        caller: &Caller,
        request: Request,
    ) -> Result<bool, Refusal> {
        let endpoint = {
            let state = self.state();
            let (true, Some(form), Some(kill)) = (state.ready, state.form, state.kill) else {
                return Err(Word::MeasurementStopped.into());
            };
            let endpoint = Endpoint {
                marks: form,
                kill,
                ..self.endpoint.clone()
            };
            drop(state);
            endpoint
        };
        let conditions = Conditions::STRICT;
        match request {
            Request::CreateArea(name) => {
                service::create_area(connection, caller, &endpoint, &name).map(|()| true)
            }
            Request::Enter(request) => match probe_step(&request.launch, &self.program)? {
                Step::M4e => {
                    enter_below_caller(connection, caller, &request, &endpoint, &conditions)
                }
                _ => service::enter(connection, caller, request, &endpoint, &conditions),
            },
        }
    }
}

/// Step of a launch that is a fixed probe of the own program file.
fn probe_step(launch: &Launch, program: &str) -> Result<Step, Refusal> {
    let refused = Refusal::with_detail(
        Word::ProgramRejected,
        "the measuring service starts only its own probes",
    );
    match launch.arguments.as_slice() {
        [command, step, case]
            if command == "probe"
                && case.parse::<u32>().is_ok()
                && launch.program.eq_ignore_ascii_case(program) =>
        {
            parse_step(step).map_err(|_| refused)
        }
        _ => Err(refused),
    }
}

/// Offer the group of interactive users in the place of a second mark, so that the
/// logon demands it to be active.
fn offer_interactive(state: &State) -> Result<(), Refusal> {
    let interactive = SidText::parse("S-1-5-4").map_err(|_| Word::Internal)?;
    let marks = Marks {
        helper_mark: Some(interactive),
        ..state.marks()?
    };
    logon::passwordless_logon(&state.caller()?.user, &marks, None).map(drop)
}

fn consequence(sentence: &str) -> Finding {
    observed(CONSEQUENCE, "What follows?", vec![sentence.to_owned()])
}

/// Elevation of a token in words.
fn standing(facts: &TokenFacts) -> [String; 3] {
    [
        format!("elevated: {}", facts.elevated),
        format!("elevation: {:?}", facts.elevation),
        format!("integrity: {:#x}", facts.integrity),
    ]
}

/// Names of well-known groups. Every other group stays without a name.
const ROLES: &[(&str, &str)] = &[
    ("S-1-1-0", "everyone"),
    ("S-1-2-0", "local"),
    ("S-1-2-1", "console logon"),
    ("S-1-5-2", "network"),
    ("S-1-5-3", "batch"),
    ("S-1-5-4", "interactive"),
    ("S-1-5-11", "authenticated users"),
    ("S-1-5-14", "remote interactive logon"),
    ("S-1-5-15", "this organization"),
    ("S-1-5-32-544", "administrators"),
    ("S-1-5-32-545", "users"),
    ("S-1-5-32-551", "backup operators"),
    ("S-1-5-32-578", "hyper-v administrators"),
    ("S-1-5-64-10", "ntlm authentication"),
    ("S-1-5-64-36", "cloud account authentication"),
    ("S-1-5-113", "local account"),
    ("S-1-5-114", "local account and administrator"),
];

/// Every group of the three tokens with a role name instead of its SID.
fn group_roles(
    caller: &TokenFacts,
    fresh: &TokenFacts,
    result: &TokenFacts,
    marks: &Marks,
) -> Vec<(SidText, String)> {
    let mut roles: Vec<(SidText, String)> = Vec::new();
    let mut unnamed = 0;
    for group in [caller, fresh, result]
        .into_iter()
        .flat_map(|facts| &facts.groups)
    {
        if roles.iter().any(|(sid, _)| *sid == group.sid) {
            continue;
        }
        let known = ROLES.iter().find(|(sid, _)| *sid == group.sid.as_str());
        let role = if marks.contains(&group.sid) {
            "loop mark".to_owned()
        } else if caller.logon_sids().any(|sid| *sid == group.sid) {
            "caller logon".to_owned()
        } else if group.is_logon() {
            "own logon".to_owned()
        } else if is_own_branch(&group.sid) {
            "foreign mark".to_owned()
        } else if let Some((_, name)) = known {
            (*name).to_owned()
        } else {
            unnamed += 1;
            format!("other group {unnamed}")
        };
        roles.push((group.sid.clone(), role));
    }
    roles
}

/// Roles of the active groups of the caller that `other` lacks altogether.
fn absent_groups(caller: &TokenFacts, other: &TokenFacts) -> Vec<String> {
    let mut unnamed = 0;
    let mut absent: Vec<String> = Vec::new();
    for group in &caller.groups {
        if !group.is_active() || group.is_logon() || other.group(&group.sid).is_some() {
            continue;
        }
        match ROLES.iter().find(|(sid, _)| *sid == group.sid.as_str()) {
            Some((_, name)) => absent.push((*name).to_owned()),
            None => unnamed += 1,
        }
    }
    if unnamed > 0 {
        absent.push(format!("{unnamed} groups without a known name"));
    }
    absent
}

/// Groups and privileges that `seen` can use and `own` cannot, as one word without SIDs, or
/// `none`. A privilege has the number that the system gives it on every host.
pub(super) fn gained(own: &TokenFacts, seen: &TokenFacts) -> String {
    let mut unnamed = 0;
    let mut gained: Vec<String> = Vec::new();
    for group in &seen.groups {
        if !group.is_active() || group.is_logon() || own.has_active(&group.sid) {
            continue;
        }
        match ROLES.iter().find(|(sid, _)| *sid == group.sid.as_str()) {
            Some((_, name)) => gained.push(name.replace(' ', "-")),
            None => unnamed += 1,
        }
    }
    if unnamed > 0 {
        gained.push(format!("{unnamed}-other-groups"));
    }
    let new = |privilege: &&u64| !own.privileges.contains(privilege);
    gained.extend(
        (seen.privileges.iter().filter(new)).map(|privilege| format!("privilege-{privilege}")),
    );
    if gained.is_empty() {
        "none".to_owned()
    } else {
        gained.join(",")
    }
}

/// Rows of the token comparison with role names only.
fn token_rows(
    caller: &TokenFacts,
    fresh: &TokenFacts,
    result: &TokenFacts,
    marks: &Marks,
) -> Vec<Finding> {
    let row = |role: &str, value: &dyn Fn(&TokenFacts) -> String| {
        observed(TOKEN_ROW, role, [caller, fresh, result].map(value).to_vec())
    };
    let mut rows = vec![
        row("user", &|facts| {
            match (facts.user == caller.user, facts.user_deny_only) {
                (false, _) => "another user",
                (true, true) => "owner, deny only",
                (true, false) => "owner",
            }
            .to_owned()
        }),
        row("token kind", &|facts| format!("{:?}", facts.kind)),
        row("elevated", &|facts| facts.elevated.to_string()),
        row("elevation type", &|facts| format!("{:?}", facts.elevation)),
        row("integrity", &|facts| format!("{:#x}", facts.integrity)),
        row("mandatory policy", &|facts| {
            format!("{:#x}", facts.mandatory_policy)
        }),
        row("terminal session", &|facts| facts.session.to_string()),
        row("privileges", &|facts| facts.privileges.len().to_string()),
        row("restricting groups", &|facts| {
            facts.restricting_sids.to_string()
        }),
        row("default owner is the user", &|facts| {
            (facts.owner == facts.user).to_string()
        }),
    ];
    for (sid, role) in group_roles(caller, fresh, result, marks) {
        rows.push(row(&role, &|facts| {
            match facts.group(&sid) {
                None => "absent",
                Some(group) if group.is_active() => "active",
                Some(group) if group.is_deny_only() => "deny only",
                Some(_) => "inactive",
            }
            .to_owned()
        }));
    }
    rows
}

/// Read what two other ways to an ordinary token would give. Both tokens close at
/// once and start nothing.
fn read_alternatives(issued: &Issued) -> Finding {
    let mut notes = Vec::new();
    for (name, token) in [
        ("reduced copy", reduced_copy(issued.token())),
        ("linked token", token::linked(issued.token())),
    ] {
        match token.and_then(|token| token::facts(token.as_handle())) {
            Ok(facts) => {
                notes.extend(standing(&facts).map(|line| format!("{name}: {line}")));
            }
            Err(refusal) => notes.push(format!("{name}: {refusal}")),
        }
    }
    observed(
        "M3-alternatives",
        "Which other tokens of this logon are not elevated?",
        notes,
    )
}

fn reduced_copy(token: BorrowedHandle<'_>) -> Result<OwnedHandle, Refusal> {
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: The token is open, every list is absent and `raw` receives one handle.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateRestrictedToken(
            token.as_raw_handle(),
            LUA_TOKEN,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &raw mut raw,
        )
    };
    if done == 0 {
        return Err(last_error(Word::TokenMirrorFailed));
    }
    // SAFETY: The successful call handed the handle over.
    #[allow(unsafe_code)]
    unsafe {
        adopt(raw, Word::TokenMirrorFailed)
    }
}

/// Event whose handle a start with inheritance would pass on.
fn inheritable_marker() -> Result<OwnedHandle, Refusal> {
    let event = service::manual_event()?;
    // SAFETY: The event is open, and its own handle stays with its owner.
    #[allow(unsafe_code)]
    unsafe {
        duplicate(event.as_raw_handle(), true, false)
    }
}

/// Whether `process` has `marker` under the value of this process, which is where
/// an inherited handle lies.
fn holds_marker(process: BorrowedHandle<'_>, marker: &OwnedHandle) -> Result<bool, Refusal> {
    let value = u32::try_from(marker.as_raw_handle().addr()).map_err(|_| Word::HandleValue)?;
    let copy = match duplicate_between(process, value, this_process()) {
        Ok(copy) => copy,
        Err(refusal) if refusal.os == Some(ERROR_INVALID_HANDLE) => return Ok(false),
        Err(refusal) => return Err(refusal),
    };
    // SAFETY: The call above created this handle for this function alone.
    #[allow(unsafe_code)]
    let copy = unsafe {
        adopt(
            std::ptr::without_provenance_mut(copy as usize),
            Word::Internal,
        )
    }?;
    // SAFETY: Both handles are open.
    #[allow(unsafe_code)]
    let same = unsafe { CompareObjectHandles(copy.as_raw_handle(), marker.as_raw_handle()) };
    Ok(same != 0)
}

fn handle_count() -> Result<u32, Refusal> {
    let mut number = 0;
    // SAFETY: The process value is valid and `number` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe { GetProcessHandleCount(this_process().as_raw_handle(), &raw mut number) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(number)
}

/// `M4e`: start the probe directly with the attested caller as its parent and
/// with the streams of the caller alone. Only a measurement does this.
fn enter_below_caller(
    connection: &Connection,
    caller: &Caller,
    request: &EnterRequest,
    endpoint: &Endpoint,
    conditions: &Conditions,
) -> Result<bool, Refusal> {
    let user = &caller.facts.user;
    let marks = marks(endpoint.marks, user, &request.name, request.helper.as_ref());
    let token = service::issue(&caller.facts, &marks, conditions.carry_logon)?
        .admitted(conditions.tolerated)?;
    let job = match endpoint.kill {
        KillForm::ServiceJob => Some(Job::new()?),
        KillForm::StageJob => None,
    };
    let streams = [
        request.streams.stdin,
        request.streams.stdout,
        request.streams.stderr,
    ];
    let lent = streams
        .into_iter()
        .map(|stream| Lent::of(caller.process.as_handle(), stream))
        .collect::<Result<Vec<_>, _>>()?;
    let process = start_below(
        token.as_handle(),
        caller,
        &request.launch,
        &lent,
        job.as_ref(),
    )?;
    let tree = Tree { process, job };
    drop(lent);
    service::accompany(connection, caller, &tree)
}

/// Inheritable copy of a stream in the table of the caller. It is closed there on
/// drop, so the caller keeps its own handles only.
struct Lent<'a> {
    owner: BorrowedHandle<'a>,
    /// Null for no stream.
    value: HANDLE,
}

impl<'a> Lent<'a> {
    fn of(owner: BorrowedHandle<'a>, stream: StreamSource) -> Result<Self, Refusal> {
        let mut lent = Self {
            owner,
            value: std::ptr::null_mut(),
        };
        let value = match stream {
            StreamSource::Null => return Ok(lent),
            StreamSource::Handle(value)
                if value != 0 && value.is_multiple_of(4) && i32::try_from(value).is_ok() =>
            {
                std::ptr::without_provenance_mut(value as usize)
            }
            _ => return Err(Word::HandleValue.into()),
        };
        // SAFETY: The process is open on both sides, the system looks the value up in
        // its table, and the place receives a number that is valid there only.
        #[allow(unsafe_code)]
        let done = unsafe {
            DuplicateHandle(
                owner.as_raw_handle(),
                value,
                owner.as_raw_handle(),
                &raw mut lent.value,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if done == 0 {
            lent.value = std::ptr::null_mut();
            return Err(last_error(Word::HandleDuplicateFailed));
        }
        Ok(lent)
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        if self.value.is_null() {
            return;
        }
        // SAFETY: This value created the handle in that process, and closing it there
        // needs no target. A caller that ended has no table any more.
        #[allow(unsafe_code)]
        unsafe {
            DuplicateHandle(
                self.owner.as_raw_handle(),
                self.value,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            );
        }
    }
}

/// Create the probe with `token` below the process of the caller.
fn start_below(
    token: BorrowedHandle<'_>,
    caller: &Caller,
    launch: &Launch,
    lent: &[Lent<'_>],
    job: Option<&Job>,
) -> Result<OwnedHandle, Refusal> {
    let program = wide::terminated(&launch.program)?;
    let mut line = command_line(&launch.program, &launch.arguments)?;
    let folder = wide::terminated(&launch.directory)?;
    let environment = environment_block(&launch.environment)?;
    // The held caller keeps its number, so this opens the same process.
    let parent = open_process(
        caller.process_id,
        PROCESS_CREATE_PROCESS,
        Word::CallerNotAttested,
    )?;
    let parents = [parent.as_raw_handle()];
    let jobs = job.map(|job| [job.as_handle().as_raw_handle()]);
    let handles: Vec<HANDLE> = lent
        .iter()
        .map(|lent| lent.value)
        .filter(|value| !value.is_null())
        .collect();
    let mut attributes = AttributeList::new(Word::ProgramStartFailed)?;
    attributes.below(&parents)?;
    if !handles.is_empty() {
        attributes.inherit(&handles)?;
    }
    if let Some(jobs) = &jobs {
        attributes.join(jobs)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = record_size::<STARTUPINFOEXW>();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = lent[0].value;
    startup.StartupInfo.hStdOutput = lent[1].value;
    startup.StartupInfo.hStdError = lent[2].value;
    startup.lpAttributeList = attributes.as_ptr();
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: The token is open; the texts end with a NUL and the line is writable;
    // the environment has both closing NULs; the startup record has the extended form
    // that size and flag name. Inheritance is limited to the listed handles of the
    // parent and off without any.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            i32::from(!handles.is_empty()),
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            folder.as_ptr(),
            (&raw const startup).cast(),
            &raw mut created,
        )
    };
    if done == 0 {
        return Err(last_error(Word::ProgramStartFailed));
    }
    // SAFETY: The successful call filled the record for this function alone.
    #[allow(unsafe_code)]
    unsafe {
        created_process(&created, Word::ProgramStartFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::{CALLER_ACCESS, absent_groups, holds_marker, inheritable_marker, loop_name};
    use super::{ROLES, gained};
    use super::{group_roles, probe_step, process_stamp, token_rows};
    use crate::entry_mark::{MarkForm, SidText, marks};
    use crate::measurement::{Step, encode_findings};
    use crate::refusal::Word;
    use crate::token_facts::{GROUP_DENY_ONLY, GROUP_ENABLED, GroupFact};
    use crate::windows::program::{open_process, this_process};
    use crate::windows::token;
    use crate::wire::Launch;
    use std::os::windows::io::AsHandle;

    /// ´claim:entry:gained-rights-are-named-without-a-sid´
    /// ´test:unit:gained-rights-are-one-word-without-a-sid´
    #[test]
    fn gained_rights_are_one_word_without_a_sid() {
        let mut own = token::current_facts().expect("facts");
        own.groups.clear();
        own.privileges = vec![23];
        assert_eq!(gained(&own, &own), "none");
        let group = |sid: &str, attributes| GroupFact {
            sid: SidText::parse(sid).expect("SID"),
            attributes,
        };
        let mut seen = own.clone();
        seen.privileges.push(20);
        seen.groups = vec![
            group(ROLES[9].0, GROUP_ENABLED),
            group("S-1-5-32-551", GROUP_ENABLED),
            group(
                "S-1-5-21-1000000001-1000000002-1000000003-2001",
                GROUP_ENABLED,
            ),
            // One that only refuses gives nothing.
            group("S-1-5-32-578", GROUP_DENY_ONLY),
        ];
        // A group that only refuses in the own token is gained all the same.
        own.groups = vec![group(ROLES[9].0, GROUP_DENY_ONLY)];
        assert_eq!(
            gained(&own, &seen),
            "administrators,backup-operators,1-other-groups,privilege-20"
        );
    }

    /// ´test:unit:measuring-service-starts-only-own-probes´
    #[test]
    fn measuring_service_starts_only_own_probes() {
        let program = r"C:\example\tool.exe";
        let launch = |program: &str, arguments: &[&str]| Launch {
            program: program.to_owned(),
            arguments: arguments.iter().map(|text| (*text).to_owned()).collect(),
            directory: r"C:\example".to_owned(),
            environment: Vec::new(),
        };
        let step = probe_step(&launch(program, &["probe", "M4e", "0"]), program);
        assert_eq!(step, Ok(Step::M4e));
        for other in [
            launch(r"C:\example\other.exe", &["probe", "M4e", "0"]),
            launch(program, &["service", "M4e", "0"]),
            launch(program, &["probe", "M4e"]),
            launch(program, &["probe", "M4e", "zero"]),
            launch(program, &["probe", "other", "0"]),
        ] {
            let refused = probe_step(&other, program).expect_err("no probe");
            assert_eq!(refused.word, Word::ProgramRejected);
        }
    }

    /// The encoder refuses every text with a SID, so it is the judge here.
    /// ´test:unit:token-rows-carry-roles-and-no-sids´
    #[test]
    fn token_rows_carry_roles_and_no_sids() {
        let caller = token::current_facts().expect("facts");
        let marks = marks(
            MarkForm::K1,
            &caller.user,
            &loop_name().expect("loop"),
            None,
        );
        let mut result = caller.clone();
        result.groups.push(GroupFact {
            sid: marks.loop_mark.clone(),
            attributes: GROUP_ENABLED,
        });
        let rows = token_rows(&caller, &caller, &result, &marks);
        let mark = rows
            .iter()
            .find(|row| row.question == "loop mark")
            .expect("mark");
        assert_eq!(mark.notes, ["absent", "absent", "active"]);
        assert!(rows.iter().all(|row| row.notes.len() == 3));
        encode_findings(&rows).expect("no SID");
        let roles = group_roles(&caller, &caller, &result, &marks);
        assert_eq!(roles.len(), result.groups.len());
    }

    /// ´test:unit:absent-groups-are-named-or-counted´
    #[test]
    fn absent_groups_are_named_or_counted() {
        let mut caller = token::current_facts().expect("facts");
        let other = caller.clone();
        assert_eq!(absent_groups(&caller, &other), Vec::<String>::new());
        for sid in ["S-1-5-3", "S-1-5-21-1000000001-1000000002-1000000003-2001"] {
            caller.groups.push(GroupFact {
                sid: SidText::parse(sid).expect("SID"),
                attributes: GROUP_ENABLED,
            });
        }
        let absent = absent_groups(&caller, &other);
        assert_eq!(absent, ["batch", "1 groups without a known name"]);
    }

    /// ´test:unit:marker-is-found-only-where-its-value-names-it´
    #[test]
    fn marker_is_found_only_where_its_value_names_it() {
        // The child is older than the marker, so it has at most another object there.
        let mut child = std::process::Command::new("cmd.exe")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("child");
        let marker = inheritable_marker().expect("marker");
        assert_eq!(holds_marker(this_process(), &marker), Ok(true));
        assert_eq!(holds_marker(child.as_handle(), &marker), Ok(false));
        drop(child.stdin.take());
        child.kill().expect("end");
        child.wait().expect("end");
    }

    /// ´test:unit:process-stamp-names-one-process´
    #[test]
    fn process_stamp_names_one_process() {
        let own =
            open_process(std::process::id(), CALLER_ACCESS, Word::Internal).expect("own process");
        let stamp = process_stamp(own.as_handle()).expect("stamp");
        assert_ne!(stamp, 0);
        assert_eq!(process_stamp(this_process()), Ok(stamp));
    }
}
