//! The service: one thread per connection, in the fixed order of its checks.

use super::accounts;
use super::area;
use super::exposure::windows_version;
use super::handle::{adopt, last_error};
use super::job::Job;
use super::logon::{logon_type, passwordless_logon};
use super::pipe::{Connection, Server};
use super::program::{OUTLIVED, io_refusal};
use super::setup;
use super::start::{duplicate_between, start_stage};
use super::token;
use super::wide;
use super::{Endpoint, KillForm};
use crate::PROGRAM;
use crate::area::{pipe_rule, stage_pipe_rule};
use crate::configuration::Configuration;
use crate::entry_mark::{LoopName, Marks, SidText, marks};
use crate::refusal::{Refusal, Word};
use crate::token_facts::{Breach, TokenFacts, admit_caller, mirror_plan, verify_result};
use crate::wire::{
    EnterRequest, MESSAGE_MAX, REPLY_MAX, Reply, Request, StageOrder, StageReply, StreamSource,
    Streams, encode_order, encode_reply, parse_request, parse_stage_reply,
};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, HANDLE, NO_ERROR, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetExitCodeProcess, INFINITE, SetEvent, TerminateProcess, WaitForMultipleObjects,
};
use windows_sys::core::PWSTR;

/// Longest wait for the one request of a caller.
const REQUEST_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait until a caller that is refused with `busy` wrote its request.
const BUSY_LIMIT: Duration = Duration::from_millis(500);
/// Longest wait for a free logon.
const LOGON_LIMIT: Duration = Duration::from_secs(10);
/// Longest wait for the end of another creation of the same owner.
const CREATION_LIMIT: Duration = Duration::from_secs(10);
/// Longest wait for the connection of the stage.
const STAGE_LIMIT: Duration = Duration::from_secs(10);
/// Longest wait for the answer of the stage.
const START_LIMIT: Duration = Duration::from_secs(30);
/// Longest wait for the other end to take a message.
const WRITE_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait for the end of a tree.
const END_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait for all trees at the stop. An entry can wait once before its answer and
/// once more when its tree drops.
const STOP_LIMIT: Duration = Duration::from_secs(15);
/// Pause between two looks at the pipe of the caller.
const POLL: Duration = Duration::from_millis(500);
/// Longest repetition of the lookup of the owners, counted from the start of the service.
/// The accounts of a host that has just started may not resolve at once.
const OWNERS_LIMIT: Duration = Duration::from_secs(4);
/// Longest repetition of every step before the service runs, counted from its start.
/// `setup` gives a start up after ten seconds.
const OPENING_LIMIT: Duration = Duration::from_secs(8);
/// Pause between two attempts of one step of the start.
const RETRY_PAUSE: Duration = Duration::from_millis(250);
/// Pause after a failed accept, so that a lasting failure takes no processor.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

/// Run as a service under the service control manager until it asks to stop.
///
/// # Errors
/// Returns the refusal that ended the service.
pub fn run(endpoint: Endpoint) -> Result<(), Refusal> {
    run_managed(PROGRAM, move || {
        let start = Instant::now();
        let stop = stop_event()?;
        let owners = enrolled_owners(start + OWNERS_LIMIT, stop)?;
        // The held folder keeps the data root in its place while the service runs.
        let root = area::check_root(&endpoint.data_root)?;
        let server = first_instance(
            &endpoint.pipe,
            &pipe_rule(&owners),
            start + OPENING_LIMIT,
            stop,
        )?;
        report(SERVICE_RUNNING, None)?;
        log(EVENTLOG_INFORMATION_TYPE, "the service started");
        accept_each(server, owners.clone(), move |connection, approach| {
            // The caller has the refusal; the service keeps no record of callers.
            let _ended = serve_connection(connection, approach, &owners, &endpoint);
        })?;
        wait_any(&[stop], None)?;
        report(SERVICE_STOP_PENDING, None)?;
        let idle = Claims::wait_idle(STOP_LIMIT);
        drop(root);
        if idle {
            log(EVENTLOG_INFORMATION_TYPE, "the service stopped");
        } else {
            log(
                EVENTLOG_ERROR_TYPE,
                "the service stopped before every entered process had ended",
            );
        }
        Ok(())
    })
}

/// Repeat `attempt` while it fails with a refusal that `passes` names, until `until`. The
/// first attempt always happens.
///
/// # Errors
/// Returns the last refusal of `attempt`, or `service-stopping` once `stop` is signalled.
fn retried<T>(
    until: Instant,
    stop: BorrowedHandle<'_>,
    passes: impl Fn(&Refusal) -> bool,
    mut attempt: impl FnMut() -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    loop {
        match attempt() {
            Err(refusal) if passes(&refusal) && Instant::now() < until => {}
            outcome => return outcome,
        }
        if wait_any(&[stop], Some(RETRY_PAUSE))?.is_some() {
            return Err(Word::ServiceStopping.into());
        }
    }
}

/// First instance of the pipe `name`. A taken name is tried again until `until`, because
/// an earlier process of the service that still ends can hold it for a moment.
///
/// # Errors
/// As [`Server::first`], or `service-stopping`.
fn first_instance(
    name: &str,
    rule: &str,
    until: Instant,
    stop: BorrowedHandle<'_>,
) -> Result<Server, Refusal> {
    let taken = |refusal: &Refusal| refusal.word == Word::PipeOccupied;
    retried(until, stop, taken, || Server::first(name, rule))
}

/// Configuration beside the program file of this service; only administrators can write
/// it. `None` when there is none.
fn own_configuration() -> Result<Option<Configuration>, Refusal> {
    let file =
        std::env::current_exe().map_err(|error| io_refusal(Word::ConfigurationFailed, &error))?;
    setup::read_configuration(file.parent().ok_or(Word::ConfigurationFailed)?)
}

/// Accounts of the configuration.
fn enrolled_owners(until: Instant, stop: BorrowedHandle<'_>) -> Result<Vec<SidText>, Refusal> {
    let configuration = own_configuration()?.ok_or(Word::ConfigurationFailed)?;
    resolved_owners(&configuration.owners, until, stop, accounts::local_user)
}

/// The accounts `names`, asked again until all resolve or `until` passes. One that does
/// not resolve by then is left out with a line in the event log.
///
/// # Errors
/// Returns `configuration-failed` when none resolves, or `service-stopping`.
fn resolved_owners(
    names: &[String],
    until: Instant,
    stop: BorrowedHandle<'_>,
    lookup: impl Fn(&str) -> Result<SidText, Refusal>,
) -> Result<Vec<SidText>, Refusal> {
    let mut resolved = Vec::new();
    let asked = retried(
        until,
        stop,
        |_| true,
        || {
            resolved = names.iter().map(|name| lookup(name)).collect();
            resolved
                .iter()
                .find_map(|account| account.as_ref().err())
                .map_or(Ok(()), |refusal| Err(*refusal))
        },
    );
    if let Err(refusal) = asked
        && refusal.word == Word::ServiceStopping
    {
        return Err(refusal);
    }
    let mut owners = Vec::new();
    for (index, account) in resolved.into_iter().enumerate() {
        match account {
            Ok(sid) if owners.contains(&sid) => {}
            Ok(sid) => owners.push(sid),
            Err(refusal) => log(
                EVENTLOG_ERROR_TYPE,
                &format!(
                    "owner {} of the configuration is left out: {}",
                    index + 1,
                    described(&refusal)
                ),
            ),
        }
    }
    if owners.is_empty() {
        return Err(Refusal::with_detail(
            Word::ConfigurationFailed,
            "no enrolled owner is a local user account",
        ));
    }
    Ok(owners)
}

/// Admit an entry only on the Windows version that setup released, whoever speaks to the
/// pipe. The version and the configuration are read for every entry.
///
/// # Errors
/// Returns `host-build-unchecked`, or the refusal of a reading.
fn require_released_host(request: &EnterRequest) -> Result<(), Refusal> {
    let installed = super::program_files()?
        .join(PROGRAM)
        .join(format!("{PROGRAM}.exe"));
    judge_version(
        request,
        own_configuration()?.as_ref(),
        &windows_version()?,
        &installed,
    )
}

/// Judge `request` on the running Windows `version`. On a version that `configuration`
/// does not release, only the inner part of the exposure check enters. The program
/// `installed` is that part, so a check stays possible after an update of Windows.
///
/// # Errors
/// Returns `host-build-unchecked`.
fn judge_version(
    request: &EnterRequest,
    configuration: Option<&Configuration>,
    version: &str,
    installed: &Path,
) -> Result<(), Refusal> {
    let released = configuration.is_some_and(|configuration| configuration.releases(version));
    if released || is_exposure_check(request, installed) {
        return Ok(());
    }
    Err(Refusal::with_detail(
        Word::HostBuildUnchecked,
        "setup did not release the running Windows version; run superloop-entry exposure LOOP in an ordinary window and, only after it passed, superloop-entry setup again",
    ))
}

/// Whether `request` is exactly the entry of the exposure check: the file `installed` in
/// its own folder with `exposure-probe` and the entered loop, without a helper, a console,
/// an input or an error stream.
fn is_exposure_check(request: &EnterRequest, installed: &Path) -> bool {
    let launch = &request.launch;
    let arguments: Vec<_> = launch.arguments.iter().map(String::as_str).collect();
    request.helper.is_none()
        && Some(launch.program.as_str()) == installed.to_str()
        && Some(launch.directory.as_str()) == installed.parent().and_then(Path::to_str)
        && arguments == ["exposure-probe", request.name.as_str()]
        && !request.console
        && request.streams.stdin == StreamSource::Null
        && request.streams.stderr == StreamSource::Null
}

/// Connection of an enrolled owner, counted from its accept to its end.
pub(super) struct Approach {
    /// Number of the client process.
    pub(super) process_id: u32,
    /// The process; it keeps the number from being reused.
    pub(super) process: OwnedHandle,
    /// User of the process. It selects the counters and admits nobody.
    pub(super) user: SidText,
    _counted: Claim,
}

impl Approach {
    /// Count `connection` for the user of its process. Nothing is read from it.
    fn of(connection: &Connection, owners: &[SidText]) -> Result<Self, Refusal> {
        let (process_id, process) = connection.client_process()?;
        let user = token::process_facts(process.as_handle())?.user;
        if !owners.contains(&user) {
            return Err(Word::CallerNotOwner.into());
        }
        let counted = Claims::take(&user, Kind::Connection, Duration::ZERO)?;
        Ok(Self {
            process_id,
            process,
            user,
            _counted: counted,
        })
    }
}

/// Runs its action when it drops, also while a panic unwinds.
struct AtEnd(fn());

impl Drop for AtEnd {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// End the process, which the service manager answers with the configured restart. A
/// service that accepts nobody must not count as running.
fn end_without_accepting() {
    log(
        EVENTLOG_ERROR_TYPE,
        "the service breaks off: the thread that accepts connections ended",
    );
    std::process::abort();
}

/// Accept connections of `owners` on a thread of its own, one thread for each. A
/// further instance exists before the present one is used up, so the name stays
/// taken. A connection of nobody enrolled or beyond the limit of its owner ends
/// unread and gets no thread. The thread never returns, and its end by a panic ends the
/// process.
///
/// # Errors
/// Returns `internal` when the thread does not start.
pub(super) fn accept_each(
    mut server: Server,
    owners: Vec<SidText>,
    serve: impl Fn(Connection, Approach) + Send + Sync + 'static,
) -> Result<(), Refusal> {
    let serve = Arc::new(serve);
    std::thread::Builder::new()
        .spawn(move || {
            let _watched = AtEnd(end_without_accepting);
            loop {
                // Without a further instance the present one stays free and waits.
                let Ok(next) = server.next() else {
                    std::thread::sleep(ACCEPT_PAUSE);
                    continue;
                };
                // A client that left before the accept is no reason to end.
                match std::mem::replace(&mut server, next).accept(None) {
                    Ok(connection) => {
                        let Ok(approach) = Approach::of(&connection, &owners) else {
                            continue;
                        };
                        let serve = Arc::clone(&serve);
                        // Without a thread the connection is dropped and thereby ended.
                        let _thread =
                            std::thread::Builder::new().spawn(move || serve(connection, approach));
                    }
                    Err(_) => std::thread::sleep(ACCEPT_PAUSE),
                }
            }
        })
        .map_err(|error| io_refusal(Word::Internal, &error))?;
    Ok(())
}

/// Serve one connection from its request to the end of the entered tree.
///
/// The order is fixed: read, attest at pipe and process, admit, parse, check the
/// Windows version, check the area, log on, mirror, verify, start. An unmet
/// assumption ends the entry with its word; no step is skipped or weakened.
///
/// # Errors
/// Returns the refusal that the caller received.
fn serve_connection(
    connection: Connection,
    approach: Approach,
    owners: &[SidText],
    endpoint: &Endpoint,
) -> Result<(), Refusal> {
    let Approach {
        process_id,
        process,
        user,
        _counted,
    } = approach;
    let served = receive(&connection, process_id, process, &user, owners)
        .and_then(|(caller, request)| carry_out(&connection, &caller, request, endpoint));
    if let Err(refusal) = &served {
        answer(&connection, &Reply::Refused((*refusal).into()))?;
    }
    // What was written stays readable, so the last reply is not lost.
    drop(connection);
    served
}

/// Carry out the request of an admitted caller. An entry needs a released host first; an
/// area can be created on every Windows version, because the exposure check needs one.
///
/// # Errors
/// Returns the word of the failed step.
fn carry_out(
    connection: &Connection,
    caller: &Caller,
    request: Request,
    endpoint: &Endpoint,
) -> Result<(), Refusal> {
    match request {
        Request::CreateArea(name) => create_area(connection, caller, endpoint, &name),
        Request::Enter(request) => {
            require_released_host(&request)?;
            enter(connection, caller, request, endpoint, &Conditions::STRICT).map(drop)
        }
    }
}

/// Send one reply to the caller.
///
/// # Errors
/// Returns `request-timeout` or `pipe-failed`.
pub(super) fn answer(connection: &Connection, reply: &Reply) -> Result<(), Refusal> {
    connection.write_message(&encode_reply(reply)?, WRITE_LIMIT)
}

/// Create the area of `name` for the caller and answer.
///
/// # Errors
/// Returns `busy`, `service-stopping`, the word of the failed creation, or that
/// of a failed answer.
pub(super) fn create_area(
    connection: &Connection,
    caller: &Caller,
    endpoint: &Endpoint,
    name: &LoopName,
) -> Result<(), Refusal> {
    let user = &caller.facts.user;
    // Counting and creating belong together, or two requests could pass the limit of
    // loops. The stop waits for this claim, so it is looked for after the take.
    let _turn = Claims::take(user, Kind::Creation, CREATION_LIMIT)?;
    if wait_any(&[stop_event()?], Some(Duration::ZERO))?.is_some() {
        return Err(Word::ServiceStopping.into());
    }
    let loops = area::check_root(&endpoint.data_root)?;
    let reply = area::create(&loops, user, endpoint.marks, name)?;
    answer(connection, &reply)
}

/// Attested caller. The open process keeps its number from being reused.
pub(super) struct Caller {
    /// Number of the process.
    pub(super) process_id: u32,
    /// The process, opened to wait and to hand streams over.
    pub(super) process: OwnedHandle,
    /// Facts of the process token.
    pub(super) facts: TokenFacts,
}

/// Read the one request, admit the caller, and only then look into the bytes.
///
/// # Errors
/// Returns `busy` or the word of the failed check.
pub(super) fn receive(
    connection: &Connection,
    process_id: u32,
    process: OwnedHandle,
    user: &SidText,
    owners: &[SidText],
) -> Result<(Caller, Request), Refusal> {
    // Dropped after the message, so the claims also bound what is parsed at a time.
    let _claim = match Claims::take(user, Kind::Attestation, Duration::ZERO) {
        Ok(claim) => claim,
        Err(refusal) => {
            // The caller reads its answer after it wrote its request. One byte shows
            // that; the caller of a request beyond the pipe buffer sees a broken pipe.
            let _unread = connection.read_message(1, Some(BUSY_LIMIT));
            return Err(refusal);
        }
    };
    let message = connection.read_message(MESSAGE_MAX, Some(REQUEST_LIMIT))?;
    let caller = attest(connection, process_id, process, owners)?;
    let request = parse_request(&message)?;
    Ok((caller, request))
}

/// Read both tokens of the caller and apply the rules for callers to each.
///
/// # Errors
/// Returns `caller-not-attested` or the word of the broken rule.
pub(super) fn attest(
    connection: &Connection,
    process_id: u32,
    process: OwnedHandle,
    owners: &[SidText],
) -> Result<Caller, Refusal> {
    let unread = |refusal: Refusal| Refusal {
        os: refusal.os,
        ..Word::CallerNotAttested.into()
    };
    let mut pipe = token::facts(connection.client_token()?.as_handle()).map_err(unread)?;
    // The process token decides about containment: the answer of an identification
    // token alone proves nothing.
    let mut facts = token::process_facts(process.as_handle()).map_err(unread)?;
    pipe.logon_type = Some(logon_type(pipe.logon_session)?);
    facts.logon_type = Some(logon_type(facts.logon_session)?);
    admit_caller(&pipe, &facts, owners)?;
    Ok(Caller {
        process_id,
        process,
        facts,
    })
}

/// What an entry may do without. The installed service uses [`Self::STRICT`].
pub(super) struct Conditions {
    /// Whether the logon gets the logon SID of the caller.
    pub(super) carry_logon: bool,
    /// Conditions of the finished token that may be broken.
    pub(super) tolerated: &'static [Breach],
}

impl Conditions {
    /// Nothing is waived.
    pub(super) const STRICT: Self = Self {
        carry_logon: true,
        tolerated: &[],
    };
}

/// Mirrored token with everything that was compared.
pub(super) struct Issued {
    token: OwnedHandle,
    /// Facts right after the logon.
    pub(super) fresh: TokenFacts,
    /// Facts of the finished token.
    pub(super) result: TokenFacts,
    /// Broken conditions of the finished token.
    pub(super) breaches: Vec<Breach>,
}

/// Token that passed the comparison. Only [`Issued::admitted`] makes one, and only
/// with one does a process start.
#[derive(Debug)]
pub(super) struct Admitted(OwnedHandle);

impl AsHandle for Admitted {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl Issued {
    /// The finished token for further readings. It starts nothing.
    pub(super) fn token(&self) -> BorrowedHandle<'_> {
        self.token.as_handle()
    }

    /// The token, when no condition beyond `tolerated` is broken.
    ///
    /// # Errors
    /// Returns `token-postcondition` with the number of the first broken condition.
    pub(super) fn admitted(self, tolerated: &[Breach]) -> Result<Admitted, Refusal> {
        match self
            .breaches
            .iter()
            .find(|breach| !tolerated.contains(breach))
        {
            None => Ok(Admitted(self.token)),
            Some(breach) => Err(Refusal::with_detail(
                Word::TokenPostcondition,
                breach.as_str(),
            )),
        }
    }
}

/// Log the attested caller on with `marks`, mirror the token at the caller and
/// compare the result.
///
/// # Errors
/// Returns the word of the failed step. Broken conditions are part of the value.
pub(super) fn issue(
    caller: &TokenFacts,
    marks: &Marks,
    carry_logon: bool,
) -> Result<Issued, Refusal> {
    let logon = if carry_logon {
        let mut sids = caller.logon_sids();
        match (sids.next(), sids.next()) {
            (Some(sid), None) => Some(sid),
            _ => {
                return Err(Refusal::with_detail(
                    Word::CallerNotAttested,
                    "the caller does not carry exactly one logon identity",
                ));
            }
        }
    } else {
        None
    };
    let fresh_token = passwordless_logon(&caller.user, marks, logon)?;
    let mirrored = |refusal: Refusal| Refusal {
        os: refusal.os,
        ..Word::TokenMirrorFailed.into()
    };
    let fresh = token::facts(fresh_token.as_handle()).map_err(mirrored)?;
    let token = token::mirror(fresh_token, &mirror_plan(caller, &fresh, marks))?;
    let result = token::facts(token.as_handle()).map_err(mirrored)?;
    let breaches = verify_result(caller, &result, marks);
    Ok(Issued {
        token,
        fresh,
        result,
        breaches,
    })
}

/// Enter the checked area and stay until the program, the caller or the service
/// ends. The value says whether the whole tree is gone afterwards.
///
/// # Errors
/// Returns the word of a step before `started`; afterwards nobody waits for one.
pub(super) fn enter(
    connection: &Connection,
    caller: &Caller,
    request: EnterRequest,
    endpoint: &Endpoint,
    conditions: &Conditions,
) -> Result<bool, Refusal> {
    let user = &caller.facts.user;
    let _running = Claims::take(user, Kind::Running, Duration::ZERO)?;
    let loops = area::check_root(&endpoint.data_root)?;
    area::check(&loops, user, endpoint.marks, &request.name)?;
    let marks = marks(endpoint.marks, user, &request.name, request.helper.as_ref());
    let token = {
        let _logon = Claims::take(user, Kind::Logon, LOGON_LIMIT)?;
        issue(&caller.facts, &marks, conditions.carry_logon)?.admitted(conditions.tolerated)?
    };
    let source = caller.process.as_handle();
    // Another process may hold the pipe of a caller that ended.
    match wait_any(&[stop_event()?, source], Some(Duration::ZERO))? {
        None => {}
        Some(0) => return Err(Word::ServiceStopping.into()),
        Some(_) => {
            return Err(Refusal::with_detail(
                Word::CallerNotAttested,
                "the caller ended before the start",
            ));
        }
    }
    let stage = Stage::start(&token, &marks.loop_mark, endpoint, endpoint.kill)?;
    // The stage holds its own reference; the service has no further use for it.
    drop(token);
    let hand_over = || {
        stage.order(&StageOrder {
            launch: request.launch,
            console_of: request.console.then_some(caller.process_id),
            streams: Streams {
                stdin: stage.receive_stream(source, request.streams.stdin)?,
                stdout: stage.receive_stream(source, request.streams.stdout)?,
                stderr: stage.receive_stream(source, request.streams.stderr)?,
            },
        })
    };
    if let Err(refusal) = hand_over() {
        note_end(&stage.tree.end());
        return Err(refusal);
    }
    accompany(connection, caller, &stage.tree)
}

/// Report the running program, wait for its end, end the rest of the tree and only then
/// report the value of the program. The value says whether every process seen in the
/// tree has ended. When one has not, the caller hears so in place of the value 0; every
/// other value of the program wins.
///
/// # Errors
/// Returns `job-failed`. Every other failure means that nobody is left to be told.
pub(super) fn accompany(
    connection: &Connection,
    caller: &Caller,
    tree: &Tree,
) -> Result<bool, Refusal> {
    let code = answer(connection, &Reply::Started)
        .and_then(|()| watch(connection, caller, tree))
        .ok()
        .flatten();
    let gone = tree.end();
    note_end(&gone);
    if let Some(code) = code {
        let reply = match gone {
            Ok(false) if code == 0 => Reply::Refused(OUTLIVED.into()),
            Err(refusal) if code == 0 => return Err(refusal),
            _ => Reply::Exited { code },
        };
        let _told = answer(connection, &reply);
    }
    gone
}

/// Write a line to the event log unless `gone` confirms the end of a whole tree.
fn note_end(gone: &Result<bool, Refusal>) {
    if let Some(line) = unconfirmed(gone) {
        log(EVENTLOG_ERROR_TYPE, &line);
    }
}

/// Line about an end that nobody confirmed, or `None`.
fn unconfirmed(gone: &Result<bool, Refusal>) -> Option<String> {
    match gone {
        Ok(true) => None,
        Ok(false) => Some(OUTLIVED.detail.to_owned()),
        Err(refusal) => Some(format!(
            "the end of an entry is not confirmed: {}",
            described(refusal)
        )),
    }
}

/// Wait for the end of the stage and return its value; `None` when the caller, its
/// connection or the service ends first.
fn watch(connection: &Connection, caller: &Caller, tree: &Tree) -> Result<Option<u32>, Refusal> {
    let stage = tree.process.as_handle();
    let awaited = [stage, caller.process.as_handle(), stop_event()?];
    loop {
        // A stage that ends takes its own job along, whose processes leave the list of
        // this one before they are gone.
        if let Some(job) = &tree.job {
            job.look()?;
        }
        // shortcut: a closed connection is noticed within the pause, use an
        // overlapped read once an entry must end at once.
        match wait_any(&awaited, Some(POLL))? {
            Some(0) => return exit_code(stage).map(Some),
            None if is_quiet(connection) => {}
            _ => return Ok(None),
        }
    }
}

/// Whether the connection stands and holds no further message, which the protocol
/// does not know.
fn is_quiet(connection: &Connection) -> bool {
    let mut available = 0;
    // SAFETY: The pipe is open; no buffer is passed and one value is received.
    #[allow(unsafe_code)]
    let done = unsafe {
        PeekNamedPipe(
            connection.as_handle().as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &raw mut available,
            std::ptr::null_mut(),
        )
    };
    done != 0 && available == 0
}

/// Value of an ended process.
///
/// # Errors
/// Returns `internal` with the system value.
pub(super) fn exit_code(process: BorrowedHandle<'_>) -> Result<u32, Refusal> {
    let mut code = 0;
    // SAFETY: The process is open and `code` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(code)
}

/// Stage process with its kill unit. Dropping it ends the whole tree and waits as
/// [`Tree::end`] does, without a report.
pub(super) struct Tree {
    pub(super) process: OwnedHandle,
    /// Job of the service; without one the stage holds the only job.
    pub(super) job: Option<Job>,
}

impl Tree {
    /// End everything and say whether every process seen in the tree has ended within the
    /// limit. Without a job of the service only the stage itself is observed.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value.
    pub(super) fn end(&self) -> Result<bool, Refusal> {
        let code = u32::from(Word::ServiceLost.status());
        if let Some(job) = &self.job {
            return job.end_and_wait(code, END_LIMIT);
        }
        let process = [self.process.as_handle()];
        if wait_any(&process, Some(Duration::ZERO))?.is_some() {
            return Ok(true);
        }
        // SAFETY: The handle comes from the creation and carries every right.
        #[allow(unsafe_code)]
        let done = unsafe { TerminateProcess(self.process.as_raw_handle(), code) };
        let refusal = last_error(Word::JobFailed);
        // A stage that ended in between refuses too, so the wait decides.
        match wait_any(&process, Some(END_LIMIT))? {
            None if done == 0 => Err(refusal),
            ended => Ok(ended.is_some()),
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        // A job of the service ends its processes when it drops.
        if self.job.is_none() {
            let _ended = self.end();
        }
    }
}

/// Attested stage that waits for its order.
pub(super) struct Stage {
    connection: Connection,
    pub(super) tree: Tree,
}

impl Stage {
    /// Start the stage with `token` under the kill unit `kill` and attest its
    /// connection.
    ///
    /// # Errors
    /// Returns a word of the start group.
    pub(super) fn start(
        token: &Admitted,
        loop_mark: &SidText,
        endpoint: &Endpoint,
        kill: KillForm,
    ) -> Result<Self, Refusal> {
        let job = match kill {
            KillForm::ServiceJob => Some(Job::new()?),
            KillForm::StageJob => None,
        };
        let pipe = format!("{}{}", endpoint.stage_prefix, super::random_digits::<16>()?);
        let server = Server::first(&pipe, &stage_pipe_rule(loop_mark))?;
        let (process_id, process) = start_stage(token.as_handle(), &pipe, job.as_ref())?;
        let tree = Tree { process, job };
        match Self::attest(server, &tree, process_id, loop_mark) {
            Ok(connection) => Ok(Self { connection, tree }),
            Err(refusal) => {
                note_end(&tree.end());
                Err(refusal)
            }
        }
    }

    /// Accept the stage at `server` and compare it with the started process.
    ///
    /// # Errors
    /// Returns `stage-timeout` or `stage-not-attested`.
    fn attest(
        server: Server,
        tree: &Tree,
        process_id: u32,
        loop_mark: &SidText,
    ) -> Result<Connection, Refusal> {
        let not_attested = |refusal: Refusal| Refusal {
            os: refusal.os,
            ..Word::StageNotAttested.into()
        };
        let connection =
            server
                .accept(Some(STAGE_LIMIT))
                .map_err(|refusal| match refusal.word {
                    Word::RequestTimeout => Word::StageTimeout.into(),
                    _ => not_attested(refusal),
                })?;
        let (connected, _) = connection.client_process().map_err(not_attested)?;
        let facts = token::process_facts(tree.process.as_handle()).map_err(not_attested)?;
        // The started process is held, so its number names no other one.
        if connected != process_id || !facts.has_active(loop_mark) {
            return Err(Word::StageNotAttested.into());
        }
        Ok(connection)
    }

    /// Hand one stream of the process `source` over to the stage.
    ///
    /// # Errors
    /// Returns `handle-value` or `handle-duplicate-failed`.
    fn receive_stream(
        &self,
        source: BorrowedHandle<'_>,
        stream: StreamSource,
    ) -> Result<StreamSource, Refusal> {
        match stream {
            StreamSource::Handle(value) => {
                duplicate_between(source, value, self.tree.process.as_handle())
                    .map(StreamSource::Handle)
            }
            other => Ok(other),
        }
    }

    /// Send the order and wait until the program runs.
    ///
    /// # Errors
    /// Returns `stage-timeout`, `stage-not-attested` for a broken answer, or the
    /// refusal of the stage.
    pub(super) fn order(&self, order: &StageOrder) -> Result<(), Refusal> {
        let lost = |refusal: Refusal| Refusal {
            os: refusal.os,
            ..if refusal.word == Word::RequestTimeout {
                Word::StageTimeout
            } else {
                Word::StageNotAttested
            }
            .into()
        };
        self.connection
            .write_message(&encode_order(order)?, WRITE_LIMIT)
            .map_err(lost)?;
        let reply = self
            .connection
            .read_message(REPLY_MAX, Some(START_LIMIT))
            .and_then(|bytes| parse_stage_reply(&bytes))
            .map_err(lost)?;
        match reply {
            StageReply::Started => Ok(()),
            StageReply::Refused { word, os } => Err(Refusal { os, ..word.into() }),
        }
    }
}

/// What an owner may hold at the same time.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    /// Connection from its accept to its end, and thereby its thread. The limit
    /// covers the running and unattested ones and leaves room for refusals.
    Connection,
    /// Connection until its request is parsed.
    Attestation,
    /// Entry.
    Running,
    /// Logon with its mirroring.
    Logon,
    /// Creation of an area.
    Creation,
}

impl Kind {
    const fn limit(self) -> usize {
        match self {
            Self::Connection => 136,
            Self::Attestation => 8,
            Self::Running => 120,
            Self::Logon => 4,
            Self::Creation => 1,
        }
    }
}

/// Claims of all owners. Each owner has its own limits, so none can shut another
/// out.
static CLAIMS: Mutex<BTreeMap<(String, Kind), usize>> = Mutex::new(BTreeMap::new());
/// Signalled after every returned claim.
static RETURNED: Condvar = Condvar::new();

fn lock_claims() -> MutexGuard<'static, BTreeMap<(String, Kind), usize>> {
    CLAIMS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Operations on the claims of all owners.
struct Claims;

/// One counted use; it is given back on drop.
#[derive(Debug)]
struct Claim((String, Kind));

impl Claims {
    /// Take one claim, waiting up to `limit` for a free one.
    ///
    /// # Errors
    /// Returns `busy`.
    fn take(owner: &SidText, kind: Kind, limit: Duration) -> Result<Claim, Refusal> {
        let key = (owner.as_str().to_owned(), kind);
        let full = |claims: &mut BTreeMap<(String, Kind), usize>| {
            claims
                .get(&key)
                .is_some_and(|number| *number >= kind.limit())
        };
        let (mut claims, _) = RETURNED
            .wait_timeout_while(lock_claims(), limit, |claims| full(claims))
            .unwrap_or_else(PoisonError::into_inner);
        if full(&mut claims) {
            return Err(Word::Busy.into());
        }
        *claims.entry(key.clone()).or_default() += 1;
        drop(claims);
        Ok(Claim(key))
    }

    /// Wait up to `limit` until no entry runs and no area is being created, and say
    /// whether that is so.
    fn wait_idle(limit: Duration) -> bool {
        let (_claims, waited) = RETURNED
            .wait_timeout_while(lock_claims(), limit, |claims| {
                claims
                    .keys()
                    .any(|(_, kind)| matches!(kind, Kind::Running | Kind::Creation))
            })
            .unwrap_or_else(PoisonError::into_inner);
        !waited.timed_out()
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut claims = lock_claims();
        if let Some(number) = claims.get_mut(&self.0) {
            *number -= 1;
            if *number == 0 {
                claims.remove(&self.0);
            }
        }
        drop(claims);
        RETURNED.notify_all();
    }
}

/// Wait up to `limit` until no entry of any owner runs, and say whether that is so.
pub(super) fn entries_ended(limit: Duration) -> bool {
    Claims::wait_idle(limit)
}

/// Wait for the first of up to 64 objects and return its position; `None` at the
/// limit.
///
/// # Errors
/// Returns `internal` with the system value.
pub(super) fn wait_any(
    objects: &[BorrowedHandle<'_>],
    limit: Option<Duration>,
) -> Result<Option<usize>, Refusal> {
    let raw: Vec<HANDLE> = objects.iter().map(AsRawHandle::as_raw_handle).collect();
    let count = u32::try_from(raw.len()).map_err(|_| Word::Internal)?;
    let limit = limit.map_or(INFINITE, |limit| {
        u32::try_from(limit.as_millis())
            .unwrap_or(INFINITE)
            .min(INFINITE - 1)
    });
    // SAFETY: The list holds `count` open handles that stay borrowed. The system
    // refuses a list of more than 64 or of none.
    #[allow(unsafe_code)]
    let ended = unsafe { WaitForMultipleObjects(count, raw.as_ptr(), 0, limit) };
    if ended == WAIT_TIMEOUT {
        return Ok(None);
    }
    usize::try_from(ended.wrapping_sub(WAIT_OBJECT_0))
        .ok()
        .filter(|position| *position < raw.len())
        .map(Some)
        .ok_or_else(|| last_error(Word::Internal))
}

/// Work of a service between its start and its stop.
type Body = Box<dyn FnOnce() -> Result<(), Refusal> + Send>;

/// Name of the service in this process.
static NAME: OnceLock<String> = OnceLock::new();
/// Work that the service thread takes.
static BODY: Mutex<Option<Body>> = Mutex::new(None);
/// How the work ended.
static OUTCOME: Mutex<Option<Refusal>> = Mutex::new(None);
/// Event that is set once and stays set when the service should stop.
static STOP: OnceLock<OwnedHandle> = OnceLock::new();
/// Status value that the service manager gave.
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Run `body` as the service `name` of this process. The body reports itself as
/// running and returns after [`stop_event`].
///
/// # Errors
/// Returns `service-start-failed` when the service manager did not start this
/// process, or the refusal of the body.
pub(super) fn run_managed(
    name: &str,
    body: impl FnOnce() -> Result<(), Refusal> + Send + 'static,
) -> Result<(), Refusal> {
    let stop = manual_event()?;
    if NAME.set(name.to_owned()).is_err() || STOP.set(stop).is_err() {
        return Err(Word::Internal.into());
    }
    *BODY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(body));
    let mut name = wide::terminated(name)?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: The table ends with an empty entry and outlives the call, which
    // returns after the service stopped.
    #[allow(unsafe_code)]
    let done = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if done == 0 {
        return Err(last_error(Word::ServiceStartFailed));
    }
    OUTCOME
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .map_or(Ok(()), Err)
}

/// Entry point of the service thread. A panic aborts the process here, which the
/// service manager answers with the configured restart.
extern "system" fn service_main(_count: u32, _arguments: *mut PWSTR) {
    let outcome = register().and_then(|()| {
        report(SERVICE_START_PENDING, None)?;
        let body = BODY.lock().unwrap_or_else(PoisonError::into_inner).take();
        body.ok_or(Word::Internal)?()
    });
    let refusal = outcome.err();
    if let Some(refusal) = &refusal {
        log(
            EVENTLOG_ERROR_TYPE,
            &format!("the service ended: {}", described(refusal)),
        );
    }
    *OUTCOME.lock().unwrap_or_else(PoisonError::into_inner) = refusal;
    // The process may end during this call, so it is the last one. Without a status
    // value there is nobody to report to.
    let _reported = report(SERVICE_STOPPED, refusal);
}

/// A refusal with its system value for the event log.
fn described(refusal: &Refusal) -> String {
    refusal.os.map_or_else(
        || refusal.to_string(),
        |code| format!("{refusal} (system value {code:#x})"),
    )
}

/// Receive the status value for the control handler of this service.
fn register() -> Result<(), Refusal> {
    let name = wide::terminated(NAME.get().map_or("", String::as_str))?;
    // SAFETY: The name ends with a NUL, and the handler uses no context.
    #[allow(unsafe_code)]
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null()) };
    if status.is_null() {
        return Err(last_error(Word::ServiceStartFailed));
    }
    STATUS.store(status, Ordering::Release);
    Ok(())
}

/// Answer one control. User-defined codes do nothing, because every administrator
/// and every program with the right could send them.
extern "system" fn control(
    code: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// Ask the body to end.
pub(super) fn request_stop() {
    let Some(stop) = STOP.get() else {
        return;
    };
    // SAFETY: The event is open for the life of the process.
    #[allow(unsafe_code)]
    let done = unsafe { SetEvent(stop.as_raw_handle()) };
    if done == 0 {
        // A service that cannot be asked to stop must not go on with its rights.
        std::process::abort();
    }
}

/// Event that is set when the service should stop.
///
/// # Errors
/// Returns `internal` outside a service.
pub(super) fn stop_event() -> Result<BorrowedHandle<'static>, Refusal> {
    STOP.get()
        .map(AsHandle::as_handle)
        .ok_or_else(|| Word::Internal.into())
}

/// Event without a name that stays set and is not inheritable.
///
/// # Errors
/// Returns `internal` with the system value.
pub(super) fn manual_event() -> Result<OwnedHandle, Refusal> {
    // SAFETY: No attributes and no name are passed, so the event is private and not
    // inheritable.
    #[allow(unsafe_code)]
    let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    // SAFETY: The call returned null or a handle for this function.
    #[allow(unsafe_code)]
    unsafe {
        adopt(raw, Word::Internal)
    }
}

/// Tell the service manager the state of this service.
///
/// # Errors
/// Returns `internal` with the system value.
pub(super) fn report(
    state: SERVICE_STATUS_CURRENT_STATE,
    refusal: Option<Refusal>,
) -> Result<(), Refusal> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        // The control handler only sets an event that exists before the first report, so a
        // service that repeats a step of its start can be asked to stop too.
        dwControlsAccepted: if matches!(state, SERVICE_RUNNING | SERVICE_START_PENDING) {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if refusal.is_some() {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            NO_ERROR
        },
        dwServiceSpecificExitCode: refusal.map_or(0, |refusal| {
            refusal.os.unwrap_or_else(|| refusal.word.status().into())
        }),
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 20_000 } else { 0 },
    };
    // SAFETY: The value comes from the registration or is null, which the call
    // refuses, and the record is complete.
    #[allow(unsafe_code)]
    let done = unsafe { SetServiceStatus(STATUS.load(Ordering::Acquire), &raw const status) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// Write one line to the event log of the host. The log is for the administrator;
/// a failure to write it changes nothing about the service. Only a service writes.
fn log(kind: REPORT_EVENT_TYPE, text: &str) {
    let Some(name) = NAME.get() else {
        return;
    };
    let source = wide::terminated(name);
    let (Ok(source), Ok(text)) = (source, wide::terminated(text)) else {
        return;
    };
    let lines = [text.as_ptr()];
    // SAFETY: Both texts end with a NUL and outlive the calls; the source is closed
    // once and only when it was opened.
    #[allow(unsafe_code)]
    unsafe {
        let events = RegisterEventSourceW(std::ptr::null(), source.as_ptr());
        if events.is_null() {
            return;
        }
        ReportEventW(
            events,
            kind,
            0,
            1,
            std::ptr::null_mut(),
            1,
            0,
            lines.as_ptr(),
            std::ptr::null(),
        );
        DeregisterEventSource(events);
    }
}

#[cfg(test)]
mod tests {
    use super::{AtEnd, Caller, Claims, Conditions, Issued, Kind, RETRY_PAUSE, STOP, Tree};
    use super::{accept_each, accompany, carry_out, enter, receive};
    use super::{control, exit_code, issue, manual_event, wait_any};
    use super::{first_instance, judge_version, own_configuration, resolved_owners, unconfirmed};
    use crate::PROGRAM;
    use crate::configuration::Configuration;
    use crate::entry_mark::{HelperName, ISSUED_FORM, LoopName, SidText, marks};
    use crate::refusal::{Refusal, Word};
    use crate::token_facts::Breach;
    use crate::windows::job::fixtures::{DESCENDANTS, assert_ended, listed, system_environment};
    use crate::windows::pipe::{Connection, Server, connect_attested};
    use crate::windows::program::{ProgramStreams, spawn};
    use crate::windows::{Endpoint, program_files, random_digits, token};
    use crate::wire::{EnterRequest, Launch, REPLY_MAX, Reply, Request, StreamSource, Streams};
    use crate::wire::{parse_reply, parse_request};
    use std::cell::Cell;
    use std::os::windows::io::AsHandle;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::SERVICE_CONTROL_INTERROGATE;

    const LONG: Duration = Duration::from_secs(10);

    /// ´test:unit:user-defined-service-codes-are-ignored´
    #[test]
    fn user_defined_service_codes_are_ignored() {
        let null = std::ptr::null_mut();
        for code in [128, 200, 255] {
            assert_eq!(control(code, 0, null, null), ERROR_CALL_NOT_IMPLEMENTED);
        }
        assert_eq!(
            control(SERVICE_CONTROL_INTERROGATE, 0, null, null),
            NO_ERROR
        );
    }

    /// ´test:unit:claims-are-limited-for-each-owner-alone´
    #[test]
    fn claims_are_limited_for_each_owner_alone() {
        let owner = |last: u32| {
            SidText::parse(&format!("S-1-5-21-1000000001-1000000002-1000000003-{last}"))
                .expect("SID")
        };
        let take = |last| Claims::take(&owner(last), Kind::Logon, Duration::from_millis(10));
        let mut held: Vec<_> = (0..Kind::Logon.limit())
            .map(|_| take(1001).expect("free"))
            .collect();
        let refused = take(1001).expect_err("full");
        assert_eq!(refused.word, Word::Busy);
        assert!(take(1002).is_ok());
        held.pop();
        assert!(take(1001).is_ok());
        assert_eq!(held.len(), Kind::Logon.limit() - 1);
    }

    /// Free pipe of this user with its name and the user.
    fn server() -> (Server, String, SidText) {
        let user = token::current_facts().expect("facts").user;
        let digits = random_digits::<16>().expect("random");
        let name = format!(r"\\.\pipe\{PROGRAM}-test-{digits}");
        let rule = format!("O:{user}D:P(A;;GA;;;{user})");
        (Server::first(&name, &rule).expect("server"), name, user)
    }

    /// Both ends of one connection: server, then client.
    fn connected() -> (Connection, Connection) {
        let (server, name, user) = server();
        let client = connect_attested(&name, &user, LONG).expect("client");
        (server.accept(Some(LONG)).expect("connection"), client)
    }

    /// Every served connection holds its thread until its client leaves.
    ///
    /// ´test:unit:connections-beyond-the-limit-get-no-thread´
    #[test]
    fn connections_beyond_the_limit_get_no_thread() {
        let (server, name, user) = server();
        accept_each(server, vec![user.clone()], |connection, _approach| {
            let _told = connection.write_message(b"served", LONG);
            let _left = connection.read_message(1, None);
        })
        .expect("accepting thread");
        // The service may end a connection while its client still looks at the pipe.
        let clients: Vec<_> = (0..Kind::Connection.limit() + 3)
            .filter_map(|_| connect_attested(&name, &user, LONG).ok())
            .collect();
        let answered = clients
            .iter()
            .filter(|client| client.read_message(16, Some(LONG)).is_ok())
            .count();
        assert_eq!(answered, Kind::Connection.limit());
    }

    /// ´test:unit:caller-is-judged-before-its-request-is-parsed´
    #[test]
    fn caller_is_judged_before_its_request_is_parsed() {
        let unreadable = b"no request";
        assert!(parse_request(unreadable).is_err());
        let (server, client) = connected();
        client.write_message(unreadable, LONG).expect("write");
        let (process_id, process) = server.client_process().expect("process");
        let other = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-1003").expect("SID");
        let refused = receive(
            &server,
            process_id,
            process,
            &other,
            std::slice::from_ref(&other),
        )
        .err()
        .expect("refusal");
        assert_eq!(refused.word, Word::CallerNotOwner);
    }

    /// Without the rights of the system every logon fails, so the word shows that
    /// the area was looked for first.
    ///
    /// ´test:unit:absent-area-ends-the-entry-before-the-logon´
    #[test]
    fn absent_area_ends_the_entry_before_the_logon() {
        let (server, _client) = connected();
        let caller = caller_at(&server);
        let folder = tempfile::tempdir().expect("folder");
        let endpoint = Endpoint {
            data_root: folder.path().join("absent"),
            ..Endpoint::installed().expect("endpoint")
        };
        let request = entry(r"C:\example\tool.exe", &[]);
        let refused =
            enter(&server, &caller, request, &endpoint, &Conditions::STRICT).expect_err("no area");
        assert_eq!(refused.word, Word::AreaAbsent);
    }

    /// This process as the attested caller at `server`.
    fn caller_at(server: &Connection) -> Caller {
        let (process_id, process) = server.client_process().expect("process");
        Caller {
            process_id,
            process,
            facts: token::current_facts().expect("facts"),
        }
    }

    /// Entry of the loop `example-loop` that starts `program` in `C:\example`.
    fn entry(program: &str, arguments: &[&str]) -> EnterRequest {
        EnterRequest {
            name: LoopName::parse("example-loop").expect("loop"),
            helper: None,
            launch: Launch {
                program: program.to_owned(),
                arguments: arguments.iter().copied().map(str::to_owned).collect(),
                directory: r"C:\example".to_owned(),
                environment: Vec::new(),
            },
            console: false,
            streams: Streams {
                stdin: StreamSource::Null,
                stdout: StreamSource::Null,
                stderr: StreamSource::Null,
            },
        }
    }

    /// Invented Windows version, and the place of the installed program in these tests.
    const RUNNING: &str = "10.0.12345.678";
    const INSTALLED: &str = r"C:\example\entry.exe";

    /// Word for `request` on [`RUNNING`] with the released version `released`.
    fn word_on(released: Option<&str>, request: &EnterRequest) -> Option<Word> {
        let configuration = Configuration {
            owners: vec!["example".to_owned()],
            windows: released.map(str::to_owned),
        };
        judge_version(request, Some(&configuration), RUNNING, Path::new(INSTALLED))
            .err()
            .map(|refusal| refusal.word)
    }

    /// Only the version that setup released admits an ordinary program. Another revision,
    /// no version and no configuration refuse it.
    ///
    /// ´test:unit:unreleased-windows-version-refuses-an-entry´
    #[test]
    fn unreleased_windows_version_refuses_an_entry() {
        let refused = Some(Word::HostBuildUnchecked);
        let request = entry(r"C:\example\tool.exe", &[]);
        assert_eq!(word_on(Some(RUNNING), &request), None);
        assert_eq!(word_on(Some("10.0.12345.679"), &request), refused);
        assert_eq!(word_on(None, &request), refused);
        let absent = judge_version(&request, None, RUNNING, Path::new(INSTALLED));
        assert_eq!(absent.map_err(|refusal| refusal.word).err(), refused);
    }

    /// Every difference from the entry of the check takes the exception away.
    ///
    /// ´test:unit:unreleased-windows-version-admits-the-exposure-check-alone´
    #[test]
    fn unreleased_windows_version_admits_the_exposure_check_alone() {
        let probe = ["exposure-probe", "example-loop"];
        let check = entry(INSTALLED, &probe);
        assert_eq!(word_on(None, &check), None);
        assert_eq!(word_on(Some("10.0.12345.679"), &check), None);

        let mut elsewhere = check.clone();
        elsewhere.launch.directory = r"C:\".to_owned();
        let mut helper = check.clone();
        helper.helper = Some(HelperName::parse("helper").expect("helper"));
        let mut console = check.clone();
        console.console = true;
        let mut input = check.clone();
        input.streams.stdin = StreamSource::Handle(4);
        let mut errors = check.clone();
        errors.streams.stderr = StreamSource::Handle(4);
        let mut other_loop = check;
        other_loop.name = LoopName::parse("other-loop").expect("loop");
        for (difference, request) in [
            ("program", entry(r"C:\example\tool.exe", &probe)),
            ("command", entry(INSTALLED, &["enter", "example-loop"])),
            ("loop argument", entry(INSTALLED, &["exposure-probe", "x"])),
            ("no loop", entry(INSTALLED, &probe[..1])),
            (
                "further argument",
                entry(INSTALLED, &[probe[0], probe[1], "x"]),
            ),
            ("folder", elsewhere),
            ("helper", helper),
            ("console", console),
            ("input", input),
            ("error stream", errors),
            ("entered loop", other_loop),
        ] {
            let word = word_on(None, &request);
            assert_eq!(word, Some(Word::HostBuildUnchecked), "{difference}");
        }
    }

    /// The service itself judges the host before it looks for the area. No configuration
    /// lies beside the test program, so nothing is released here. The exposure check of
    /// the installed program and the creation of an area pass that point and fail at the
    /// absent data folder.
    ///
    /// ´test:unit:area-creation-needs-no-released-windows-version´
    #[test]
    fn area_creation_needs_no_released_windows_version() {
        // The event stays unset, and no other test needs it absent.
        let _set = STOP.set(manual_event().expect("event"));
        let folder = tempfile::tempdir().expect("folder");
        let endpoint = Endpoint {
            data_root: folder.path().join("absent"),
            ..Endpoint::installed().expect("endpoint")
        };
        let (server, _client) = connected();
        let caller = caller_at(&server);
        let word = |request| {
            carry_out(&server, &caller, request, &endpoint)
                .expect_err("no data folder")
                .word
        };
        let tool = entry(r"C:\example\tool.exe", &[]);
        let folder = program_files().expect("program folder").join(PROGRAM);
        let program = folder.join(format!("{PROGRAM}.exe"));
        let mut check = entry(
            program.to_str().expect("text"),
            &["exposure-probe", "example-loop"],
        );
        check.launch.directory = folder.to_str().expect("text").to_owned();
        assert_eq!(own_configuration(), Ok(None));
        assert_eq!(word(Request::Enter(tool)), Word::HostBuildUnchecked);
        assert_eq!(word(Request::Enter(check.clone())), Word::AreaAbsent);
        assert_eq!(word(Request::CreateArea(check.name)), Word::AreaAbsent);
    }

    /// A process that has ended, as a signalled stop.
    fn ended() -> std::process::Child {
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit"])
            .spawn()
            .expect("command interpreter");
        child.wait().expect("ended");
        child
    }

    /// A taken pipe name is tried again until it is free, until the limit, or until the
    /// service should stop. Another failure is not repeated.
    ///
    /// ´test:unit:taken-pipe-name-is-tried-again-within-the-limit´
    #[test]
    fn taken_pipe_name_is_tried_again_within_the_limit() {
        let running = manual_event().expect("event");
        let (holder, name, user) = server();
        let rule = format!("O:{user}D:P(A;;GA;;;{user})");
        let first = |name: &str, limit, stop| {
            first_instance(name, &rule, Instant::now() + limit, stop)
                .map(drop)
                .map_err(|refusal| refusal.word)
        };
        let event = running.as_handle();
        let limit = RETRY_PAUSE * 2;
        let start = Instant::now();
        assert_eq!(first(&name, limit, event), Err(Word::PipeOccupied));
        assert!(start.elapsed() >= limit);

        let stopped = ended();
        let start = Instant::now();
        let halted = first(&name, LONG * 6, stopped.as_handle());
        assert_eq!(halted, Err(Word::ServiceStopping));
        assert_eq!(first("example", LONG * 6, event), Err(Word::PipeFailed));
        assert!(start.elapsed() < LONG * 6);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(RETRY_PAUSE);
                drop(holder);
            });
            assert_eq!(first(&name, LONG * 6, event), Ok(()));
        });
    }

    /// An account that does not resolve at once is asked again. One that never resolves is
    /// left out at the limit, and a stop ends the repetition.
    ///
    /// ´test:unit:unresolved-owners-are-asked-again-within-the-limit´
    #[test]
    fn unresolved_owners_are_asked_again_within_the_limit() {
        let running = manual_event().expect("event");
        let owner = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-1001").expect("SID");
        let names = ["late", "known"].map(str::to_owned);
        let asked = Cell::new(0);
        // The account `late` resolves at the attempt with the number `at`.
        let resolve = |at: u32, limit, stop| {
            asked.set(0);
            let lookup = |name: &str| {
                if name == "late" {
                    asked.set(asked.get() + 1);
                    if asked.get() < at {
                        return Err(Word::OwnerNotLocal.into());
                    }
                }
                Ok(owner.clone())
            };
            resolved_owners(&names, Instant::now() + limit, stop, lookup)
        };
        let event = running.as_handle();
        assert_eq!(resolve(3, LONG * 6, event), Ok(vec![owner.clone()]));
        assert_eq!(asked.get(), 3);
        let left_out = resolve(u32::MAX, RETRY_PAUSE, event);
        assert_eq!(left_out, Ok(vec![owner.clone()]));
        assert!(asked.get() > 1);
        let stopped = ended();
        let halted = resolve(u32::MAX, LONG * 6, stopped.as_handle());
        assert_eq!(halted, Err(Word::ServiceStopping.into()));
        let nobody = resolved_owners(&names, Instant::now(), event, |_| {
            Err(Word::OwnerNotLocal.into())
        });
        assert_eq!(
            nobody.map_err(|refusal| refusal.word),
            Err(Word::ConfigurationFailed)
        );
    }

    /// Only a confirmed end leaves no line; a failed confirmation names its system value.
    ///
    /// ´test:unit:every-unconfirmed-end-has-a-line´
    #[test]
    fn every_unconfirmed_end_has_a_line() {
        assert_eq!(unconfirmed(&Ok(true)), None);
        assert!(unconfirmed(&Ok(false)).is_some());
        let line = unconfirmed(&Err(Refusal::with_os(Word::JobFailed, 5))).expect("line");
        assert!(
            line.contains("job-failed") && line.contains("0x5"),
            "{line}"
        );
    }

    /// The watch over the accepting thread acts when a panic ends the thread.
    ///
    /// ´test:unit:watched-thread-acts-at-its-panic´
    #[test]
    fn watched_thread_acts_at_its_panic() {
        static ACTED: AtomicBool = AtomicBool::new(false);
        let thread = std::thread::spawn(|| {
            let _watched = AtEnd(|| ACTED.store(true, Ordering::Release));
            panic!("expected by the test");
        });
        assert!(thread.join().is_err());
        assert!(ACTED.load(Ordering::Acquire));
    }

    /// Accompany an interpreter that leaves descendants and ends with `code` when its
    /// input ends. The result is the last reply; at its arrival the caller sees every
    /// process ended. With `outlived` one process seen in the tree never ends.
    fn accompanied(code: u32, outlived: bool) -> (Reply, bool) {
        // The event stays unset, and no other test needs it absent.
        let _set = STOP.set(manual_event().expect("event"));
        let (server, client) = connected();
        let (process_id, process) = server.client_process().expect("process");
        let caller = Caller {
            process_id,
            process,
            facts: token::current_facts().expect("facts"),
        };
        let root = std::env::var("SystemRoot").expect("system folder");
        let left = format!("{DESCENDANTS} & set /p LINE= & exit {code}");
        let launch = Launch {
            program: format!(r"{root}\System32\cmd.exe"),
            arguments: ["/d", "/c", &left].map(str::to_owned).to_vec(),
            directory: root,
            environment: system_environment(),
        };
        let (reader, writer) = std::io::pipe().expect("pipe");
        let streams = ProgramStreams {
            stdin: Some(reader.into()),
            stdout: None,
            stderr: None,
        };
        let program = spawn(&launch, streams, None).expect("start");
        let processes = listed(program.job(), 4);
        if outlived {
            program.job().seen().push((std::process::id(), None));
        }
        let tree = Tree {
            process: program.process,
            job: Some(program.job),
        };
        std::thread::scope(|scope| {
            let told = scope.spawn(|| {
                let read = |limit| client.read_message(REPLY_MAX, Some(limit)).expect("reply");
                assert_eq!(parse_reply(&read(LONG)), Ok(Reply::Started));
                drop(writer);
                let last = parse_reply(&read(LONG * 3)).expect("reply");
                assert_ended(&processes, "last reply");
                last
            });
            let gone = accompany(&server, &caller, &tree).expect("end");
            tree.job.as_ref().expect("job").seen().clear();
            (told.join().expect("client"), gone)
        })
    }

    /// ´test:unit:value-is-reported-after-the-end-of-the-tree´
    #[test]
    fn value_is_reported_after_the_end_of_the_tree() {
        for _ in 0..20 {
            assert_eq!(accompanied(0, false), (Reply::Exited { code: 0 }, true));
        }
    }

    /// ´test:unit:unconfirmed-end-replaces-the-value-0-alone´
    #[test]
    fn unconfirmed_end_replaces_the_value_0_alone() {
        let (reply, gone) = accompanied(0, true);
        assert!(!gone);
        assert!(matches!(reply, Reply::Refused(refusal) if refusal.word == "job-failed"));
        assert_eq!(accompanied(7, true), (Reply::Exited { code: 7 }, false));
    }

    /// ´test:unit:wait-names-the-ended-object´
    #[test]
    fn wait_names_the_ended_object() {
        let event = manual_event().expect("event");
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit 259"])
            .spawn()
            .expect("command interpreter");
        let limit = Some(Duration::from_secs(30));
        let ended = wait_any(&[event.as_handle(), child.as_handle()], limit);
        assert_eq!(ended, Ok(Some(1)));
        assert_eq!(exit_code(child.as_handle()), Ok(259));
        child.wait().expect("ended");
        let silent = wait_any(&[event.as_handle()], Some(Duration::ZERO));
        assert_eq!(silent, Ok(None));
        assert!(wait_any(&[], limit).is_err());
    }

    /// ´test:unit:unprivileged-process-issues-no-token´
    #[test]
    fn unprivileged_process_issues_no_token() {
        let facts = token::current_facts().expect("facts");
        let name = LoopName::parse("example-loop").expect("loop");
        let marks = marks(ISSUED_FORM, &facts.user, &name, None);
        assert!(issue(&facts, &marks, false).is_err());
    }

    /// ´test:unit:broken-condition-withholds-the-token´
    #[test]
    fn broken_condition_withholds_the_token() {
        let issued = |breaches: &[Breach]| {
            let facts = token::current_facts().expect("facts");
            Issued {
                token: manual_event().expect("any object"),
                fresh: facts.clone(),
                result: facts,
                breaches: breaches.to_vec(),
            }
        };
        assert!(issued(&[]).admitted(&[]).is_ok());
        assert!(issued(&[Breach::N11]).admitted(&[Breach::N11]).is_ok());
        let both = [Breach::N11, Breach::N3];
        let refused = issued(&both).admitted(&both[..1]).expect_err("broken");
        assert_eq!(
            (refused.word, refused.detail),
            (Word::TokenPostcondition, "N3")
        );
    }
}
