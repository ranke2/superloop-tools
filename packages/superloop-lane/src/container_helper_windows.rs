//! Windows side of the run's helper: it owns the request channel of one run and starts each
//! attempt as a confined worker in a kill unit of its own.
//!
//! The channel is named after the container profile of the run and admits the owner's
//! account outside every container, for a process below the recorded driver alone. Without
//! an entry service the driver carries no mark of its loop, so each attempt records the
//! level at which its peer was admitted. The stop event of the helper's own unit takes the
//! place of the control socket.
//!
//! Two properties of the Unix service have no form here. The host gives a process no
//! guarantee that it writes no crash report, so each attempt records that none was
//! achieved. A worker with a vendor connection is refused by the confined gate, and a
//! worker without one needs no sign-in, so there is no credential thread.

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_cli_common::platform::channel::{
    self, ChannelError, Connection, Incoming, Listener, Outgoing, Peer,
};
use superloop_cli_common::platform::confine::{
    ConfineError, ConfinedUnit, Confinement, ensure_profile, remove_profile, start_confined,
};
use superloop_cli_common::platform::identity::{IdentityError, Principal, Role};
use superloop_cli_common::platform::process::{ProcessStamp, descendants};
use superloop_cli_common::platform::unit::{
    StartRecord, StopRequest, StopSignal, Unit, UnitError, Wait,
};

use super::{
    AttemptOutcome, AttemptProgress, CapacityCapture, FRAME_LIMIT, LauncherIdentity, MAX_ATTEMPTS,
    PROMPT_LIMIT, ProcessPresence, STREAM_DRAIN_GRACE, STREAM_LIMIT, STREAM_STOP_GRACE,
    admit_launcher, attempt_wall_bound, attempt_wall_record, capacity_event, continued_thread,
    decode_round_request, finish_attempt_workers, launcher_alive, measured_driver_end,
    process_presence, prospective_round, record_attempt_wall, requested_thread, retry_after,
    run_location, spawn_attempt_worker, start_after_reservation,
};
use crate::account::caller;
use crate::box_entry::serves;
use crate::build;
use crate::engine::{ConfinedPlan, WorkerRole, run_profile};
use crate::engine_gate::Starter;
use crate::error::LaneError;
use crate::held::{DRIVEN_HOLD_LIMIT, HOLD_LIMIT, within_hold_limit};
use crate::home::pin_parent;
use crate::host_refusal::detail;
use crate::launch::rounds::{ThreadChoice, prepare_round_request, worker_command};
use crate::launch::{
    FIRST_PROMPT_END, FIRST_PROMPT_START, HELPER_READY, check_mount_roots, check_pins, confined,
    identity_dir, launch_process_start, lock_mailbox, lock_runs_root, owner_home_of,
    pinned_plan_from_record, publish_reservation, read_reservation, reservation_path,
    withdraw_grants,
};
use crate::pinned::hold_executable;
use crate::plan::Plan;
use crate::settings::BoxBackend;

const USAGE: &str = "_container-helper --run-dir DIR --owner-home DIR --verified-runs-root DIR \
                     [--preflight-round STEP --budget SECONDS [--fresh-thread|--resume-thread]]";
const POLL: Duration = Duration::from_millis(20);
/// Bound of one read or write on the channel whose other side is at work.
const CHANNEL_LIMIT: Duration = Duration::from_secs(30);
/// Bound of handing over a request, during which the helper checks the pinned run again.
const REQUEST_LIMIT: Duration = Duration::from_secs(120);
/// Time in which the launcher records the driver that it started, longer than the launcher
/// waits for a held record and the two seconds of a last attempt.
const DRIVER_RECORD_LIMIT: Duration = Duration::from_secs(15);
const _: () = assert!(DRIVER_RECORD_LIMIT.as_secs() > DRIVEN_HOLD_LIMIT.as_secs() + 2);
/// Time that a worker has after a stop request, as for the stop of a container.
const POLITE_STOP: Duration = Duration::from_secs(10);
/// Bound of a forced end, as for the wait after the stop of a container.
const END_BOUND: Duration = Duration::from_secs(30);
/// Exit status of a process that was ended by force.
const STOPPED: u32 = 1;

/// Serve the private word `_container-helper` with the words after it. A preflight returns
/// its report; the service returns nothing once it has ended.
///
/// # Errors
///
/// `helper-usage` for other words, and every refusal of the preflight and of the service.
pub fn command(words: &[String]) -> Result<Option<Value>, LaneError> {
    let usage = || LaneError::input("helper-usage", USAGE);
    let [
        run_flag,
        run_dir,
        home_flag,
        owner_home,
        root_flag,
        runs_root,
        rest @ ..,
    ] = words
    else {
        return Err(usage());
    };
    let paths = [run_dir, owner_home, runs_root].map(Path::new);
    if run_flag != "--run-dir"
        || home_flag != "--owner-home"
        || root_flag != "--verified-runs-root"
        || paths.iter().any(|path| !path.is_absolute())
    {
        return Err(usage());
    }
    let (step, budget, choice) = match rest {
        [] => {
            let service = Service::new(paths)?;
            let stop = StopSignal::from_environment()
                .map_err(|error| LaneError::input("helper-control", detail(&error)))?
                .ok_or_else(|| {
                    LaneError::input("helper-control", "the launcher passed no stop event")
                })?;
            let ready = || {
                let mut output = io::stdout().lock();
                writeln!(output, "{HELPER_READY}")
                    .and_then(|()| output.flush())
                    .map_err(|error| LaneError::operation("helper-ready", error.to_string()))
            };
            return service
                .serve(&Cancellation::by(Some(stop)), ready)
                .map(|()| None);
        }
        [step_flag, step, budget_flag, budget, choice @ ..]
            if step_flag == "--preflight-round" && budget_flag == "--budget" =>
        {
            let choice = match choice {
                [] => None,
                [flag] => Some(ThreadChoice::parse(flag)?),
                _ => return Err(usage()),
            };
            (step, budget.parse().map_err(|_| usage())?, choice)
        }
        _ => return Err(usage()),
    };
    Service::new(paths)?
        .preflight(step, budget, choice)
        .map(Some)
}

/// The channel over which the driver hands its rounds to the helper of the run with this
/// profile.
fn request_channel(profile: &str) -> String {
    format!("{profile}.helper")
}

/// Whether the attempts must end: the stop event of this process, or a finding of its own.
struct Cancellation {
    stop: Option<StopSignal>,
    found: Cell<bool>,
}

impl Cancellation {
    const fn by(stop: Option<StopSignal>) -> Self {
        Self {
            stop,
            found: Cell::new(false),
        }
    }

    fn set(&self) {
        self.found.set(true);
    }

    /// An event that cannot be read counts as a request, because its stop would be missed.
    fn requested(&self) -> bool {
        if self
            .stop
            .as_ref()
            .is_some_and(|stop| stop.wait(Duration::ZERO).unwrap_or(true))
        {
            self.set();
        }
        self.found.get()
    }
}

/// The run that one helper serves.
struct Service {
    run_dir: PathBuf,
    owner_home: PathBuf,
    runs_root: PathBuf,
    reservation: PathBuf,
    run: String,
}

/// A saved request whose plan, installation and program were compared again.
struct Request {
    plan: Plan,
    confined: ConfinedPlan,
    starter: Starter,
    record: Value,
    launcher: LauncherIdentity,
}

fn pin_refusal(reason: &str) -> LaneError {
    LaneError::input("helper-pin", reason)
}

fn read_record(reservation: &Path, run: &str) -> Result<Value, LaneError> {
    read_reservation(reservation)?
        .filter(|record| record["run"] == run && record["loop"].is_string())
        .ok_or_else(|| pin_refusal("reservation is absent or names another run"))
}

fn record_loop(record: &Value) -> Result<&str, LaneError> {
    record["loop"]
        .as_str()
        .ok_or_else(|| pin_refusal("loop is absent"))
}

/// A recorded process: its number and its creation stamp.
fn recorded_process(record: &Value, name: &str) -> Option<(u32, u64)> {
    let pid = record[format!("{name}_pid")].as_u64()?;
    let start = record[format!("{name}_start")].as_u64()?;
    Some((u32::try_from(pid).ok()?, start))
}

impl Service {
    fn new([run_dir, owner_home, runs_root]: [&Path; 3]) -> Result<Self, LaneError> {
        let (run, root, _held) = run_location(run_dir, caller())?;
        if root != runs_root {
            return Err(pin_refusal("run directory is outside the named runs root"));
        }
        Ok(Self {
            run_dir: run_dir.to_owned(),
            owner_home: owner_home.to_owned(),
            runs_root: runs_root.to_owned(),
            reservation: reservation_path(runs_root, &run),
            run,
        })
    }

    /// Compare a record with the plan, the installation and the program, and require that
    /// its worker passes the confined gate.
    fn pinned(&self, record: Value) -> Result<Request, LaneError> {
        let (pid, start) = recorded_process(&record, "launcher")
            .ok_or_else(|| pin_refusal("reservation has no launcher"))?;
        let launcher = LauncherIdentity { pid, start };
        admit_launcher(launcher, &process_presence)?;
        let home = &self.owner_home;
        let (plan, settings) =
            pinned_plan_from_record(home, record_loop(&record)?, &self.run, &record)
                .map_err(|error| pin_refusal(&error.line()))?;
        if plan.driver_dir != self.run_dir {
            return Err(pin_refusal("run directory differs from the plan"));
        }
        check_mount_roots(&plan, &settings, home)?;
        let observing = record["plan"]["vendor_mode"].is_string();
        check_pins(&plan, &settings, home, observing, true)?;
        let confined = confined(&plan)?;
        let starter = Starter::observe(home)?;
        let _start = confined.to_start(&starter)?;
        Ok(Request {
            plan,
            confined,
            starter,
            record,
            launcher,
        })
    }

    /// Check a later round without starting or writing anything.
    fn preflight(
        &self,
        step: &str,
        budget: u64,
        choice: Option<ThreadChoice>,
    ) -> Result<Value, LaneError> {
        let mut record = prospective_round(&self.run_dir, step, budget, choice)?;
        let own = std::process::id();
        record["launcher_pid"] = json!(own);
        record["launcher_start"] = json!(launch_process_start(own)?);
        let request = self.pinned(record)?;
        prepare_round_request(&request.plan, &request.record, step, budget)?;
        Ok(json!({"state":"passed","step":step,"budget_seconds":budget,
            "checked":["reservation and mail binding",
                "helper plan, granted paths, pins and confined gate",
                "unoccupied name of the round request"],
            "not_checked":[
                "busy lease and preparing-record size before publication",
                "every step after the preparing reservation is published",
                "intervening changes"],
            "helper_started":false,"credential_published":false,"changed":false}))
    }

    /// Serve the request channel of the run until its attempts are over.
    ///
    /// Only one process serves the name, and it is served before the record names this
    /// process, so a second helper changes nothing.
    fn serve(
        &self,
        cancelled: &Cancellation,
        ready: impl FnOnce() -> Result<(), LaneError>,
    ) -> Result<(), LaneError> {
        let initial = self.pinned(read_record(&self.reservation, &self.run)?)?;
        let loop_name = record_loop(&initial.record)?;
        let profile = run_profile(loop_name, &self.run)?;
        let listener = serve_channel(&profile)?;
        // The launcher waits for the readiness as long as this and a start take.
        within_hold_limit(HOLD_LIMIT, || self.publish_identity(loop_name))?;
        ready()?;
        let unsettled = Cell::new(false);
        let result = self.serve_attempts(
            &listener,
            cancelled,
            initial.launcher,
            &unsettled,
            |record| self.pinned(record),
            |request, name, thread| {
                prepare_worker(request, name, thread).map(|worker| move || worker.start())
            },
        );
        drop(listener);
        finish_service(result, unsettled.get(), || remove_profile(&profile))
    }

    /// Record this process as the helper of the preparing run.
    fn publish_identity(&self, loop_name: &str) -> Result<(), LaneError> {
        let _lock = lock_runs_root(&self.runs_root, true, caller())?;
        let _mailbox = lock_mailbox(&self.runs_root, &self.run, caller())?;
        let mut record = read_record(&self.reservation, &self.run)?;
        if record["phase"] != "preparing" || record["loop"] != loop_name {
            return Err(pin_refusal("reservation is no preparing run of this loop"));
        }
        let own = std::process::id();
        record["helper_pid"] = json!(own);
        record["helper_start"] = json!(launch_process_start(own)?);
        publish_reservation(&self.reservation, &record)
    }

    /// Serve one client after the other while capacity events allow a further attempt.
    /// `pinned` checks the saved request again before each one, and `prepare` gives the
    /// start of its worker. `unsettled` tells whether a worker was not removed.
    fn serve_attempts<W: Worker, S: FnOnce() -> Result<W, LaneError>>(
        &self,
        listener: &Listener,
        cancelled: &Cancellation,
        launcher: LauncherIdentity,
        unsettled: &Cell<bool>,
        pinned: impl Fn(Value) -> Result<Request, LaneError>,
        prepare: impl Fn(&Request, &str, Option<&str>) -> Result<S, LaneError>,
    ) -> Result<(), LaneError> {
        let mut retry_thread: Option<String> = None;
        for number in 1..=MAX_ATTEMPTS {
            let Some(client) = next_client(listener, cancelled, launcher)? else {
                break;
            };
            let level = authorize_peer(&client.peer, &self.reservation)?;
            let request = pinned(read_record(&self.reservation, &self.run)?)?;
            if recorded_process(&request.record, "driver_entry").is_none() {
                return Err(LaneError::input(
                    "helper-session",
                    "driver identity disappeared after peer authorization",
                ));
            }
            if number > 1 && retry_thread.is_none() {
                return Err(LaneError::input(
                    "round-thread",
                    "capacity attempt has no captured thread",
                ));
            }
            let attempt = Attempt {
                number,
                name: attempt_name(&request.confined.job, number)?,
                driver_dir: &self.run_dir,
                reservation: &self.reservation,
                record: &request.record,
                launcher: request.launcher,
                level,
                retry_thread: retry_thread.as_deref(),
                bounds: Bounds::SERVICE,
                unsettled,
            };
            let outcome = attempt.run(client, cancelled, |thread| {
                prepare(&request, &attempt.name, thread)
            })?;
            if !retry_after(&outcome) {
                break;
            }
            retry_thread = outcome.thread.or(retry_thread);
        }
        Ok(())
    }
}

/// Remove the profile of an ended service and put a failure behind an earlier one. The
/// host requires that every unit of the profile has ended, so the profile stays when a
/// worker was not removed. An absent profile counts as removed.
fn finish_service(
    result: Result<(), LaneError>,
    unsettled: bool,
    remove: impl FnOnce() -> Result<(), ConfineError>,
) -> Result<(), LaneError> {
    let removed = if unsettled {
        Err("the profile stays, because a worker of the run was not removed".to_owned())
    } else {
        remove().map_err(|error| detail(&error))
    };
    match (result, removed) {
        (result, Ok(())) => result,
        (Ok(()), Err(reason)) => Err(LaneError::operation("worker-profile", reason)),
        (Err(mut first), Err(reason)) => {
            first.detail.push_str("; cleanup ");
            first.detail.push_str(&reason);
            Err(first)
        }
    }
}

/// Serve the request channel of a profile for the owner alone.
fn serve_channel(profile: &str) -> Result<Listener, LaneError> {
    let name = request_channel(profile);
    channel::listen(&name, &[])
        .map_err(|error| LaneError::input("helper-socket", format!("{name}: {}", detail(&error))))
}

/// Wait for the next attested client. The end of the launcher or a stop request ends the
/// wait. A client that the host cannot attest is turned away without a byte.
fn next_client(
    listener: &Listener,
    cancelled: &Cancellation,
    launcher: LauncherIdentity,
) -> Result<Option<Connection>, LaneError> {
    while !cancelled.requested() {
        if !launcher_alive(launcher) {
            cancelled.set();
            break;
        }
        match listener.accept(POLL) {
            Ok(client) => return Ok(Some(client)),
            Err(ChannelError::Timeout(_) | ChannelError::PeerNotAttested(_)) => {}
            Err(error) => return Err(channel_failure(&error)),
        }
    }
    Ok(None)
}

fn channel_failure(error: &ChannelError) -> LaneError {
    LaneError::operation("helper-channel", detail(error))
}

fn own_account() -> Result<Principal, LaneError> {
    Principal::current().map_err(|error| LaneError::operation("helper-peer", detail(&error)))
}

/// Admit the owner's account outside every container, in a process below the recorded
/// driver, and return the level that [`admission_level`] gives it for the run's loop.
///
/// shortcut: descent takes the place of the membership in the driver's unit, whose handle
/// only the launcher holds, and a program of the owner's account can hand over an open
/// connection; compare the unit when the driver's unit carries a recorded name.
fn authorize_peer(peer: &Peer, reservation: &Path) -> Result<&'static str, LaneError> {
    let refusal = |reason: &str| LaneError::input("helper-peer", reason);
    if !serves(&peer.token, &own_account()?) {
        return Err(refusal(
            "request did not come from the owner's account outside a container",
        ));
    }
    let began = Instant::now();
    loop {
        let record = read_reservation(reservation)?
            .ok_or_else(|| LaneError::input("helper-session", "protected reservation is absent"))?;
        if let Some(driver) = recorded_process(&record, "driver_entry") {
            if !in_driver_session((peer.process_id, peer.stamp), driver)? {
                return Err(refusal("request is outside the launched driver session"));
            }
            let loop_name = record_loop(&record)?;
            return admission_level(
                peer.has_entered(),
                || Principal::for_role(loop_name, Role::Loop),
                &peer.token.groups,
            );
        }
        if began.elapsed() >= DRIVER_RECORD_LIMIT {
            return Err(LaneError::input(
                "helper-session",
                "launched driver identity was not recorded",
            ));
        }
        std::thread::sleep(POLL);
    }
}

/// The level at which a client of the owner's account is admitted: `entered` when the mark
/// of the run's own loop is among its active groups, `owner` when it carries no mark or
/// the host has no measured form of one.
///
/// A client with any other mark is refused: one of another loop, one that is switched off,
/// and every one while the own mark cannot be named.
fn admission_level(
    marked: Result<bool, ChannelError>,
    own: impl FnOnce() -> Result<Principal, IdentityError>,
    active: &[Principal],
) -> Result<&'static str, LaneError> {
    let refusal = |reason: &str| LaneError::input("helper-peer", reason);
    match marked {
        Ok(false) | Err(ChannelError::Identity(IdentityError::RoleUnavailable(_))) => Ok("owner"),
        Ok(true) => {
            let own = own().map_err(|error| refusal(&detail(&error)))?;
            if active.contains(&own) {
                Ok("entered")
            } else {
                Err(refusal(
                    "request carries an entry that is not the active one of the run's loop",
                ))
            }
        }
        Err(error) => Err(refusal(&detail(&error))),
    }
}

/// Whether a process is the recorded driver or descends from it while it lives.
fn in_driver_session(
    peer: (u32, ProcessStamp),
    (pid, start): (u32, u64),
) -> Result<bool, LaneError> {
    let stamp = ProcessStamp::from_raw(start);
    if peer == (pid, stamp) {
        return Ok(true);
    }
    match descendants(pid, stamp) {
        Ok(session) => Ok(session.contains(&peer)),
        Err(_) if process_presence(pid, start) == ProcessPresence::Absent => Ok(false),
        Err(error) => Err(LaneError::input("helper-session", detail(&error))),
    }
}

/// The kill unit of an attempt, whose name takes the place of the container's.
fn attempt_name(first: &str, number: u32) -> Result<String, LaneError> {
    first
        .strip_suffix("-attempt-1")
        .map(|stem| format!("{stem}-attempt-{number}"))
        .ok_or_else(|| pin_refusal("planned unit name lacks attempt 1"))
}

/// A worker whose request passed every check that needs no start.
struct PreparedWorker {
    /// The identity of the run and the home of the owner whose lock orders its grants.
    worker: Principal,
    owner_home: PathBuf,
    start: StartRecord,
    confinement: Confinement,
    /// The program, held since the comparison with its digest.
    program: File,
}

/// Check the planned program and its command, which continues the named thread. Nothing is
/// written, so a refusal leaves no trace of a start.
fn prepare_worker(
    request: &Request,
    name: &str,
    thread: Option<&str>,
) -> Result<PreparedWorker, LaneError> {
    let (mut start, confinement) = request.confined.to_start(&request.starter)?;
    start.arguments = worker_command(&request.plan, thread)?
        .into_iter()
        .skip(1)
        .map(Into::into)
        .collect();
    start.name = Some(name.to_owned());
    let mut program = hold_executable(&start.program, caller())?;
    let digest = build::read_digest(&mut program)
        .map_err(|error| LaneError::operation("container-start", error.to_string()))?;
    if digest != request.confined.program.sha256 {
        return Err(pin_refusal("vendor program differs from the plan"));
    }
    let WorkerRole::Run { loop_name, run } = &request.confined.role;
    let worker = Principal::for_role(loop_name, Role::Run(run))
        .map_err(|error| LaneError::input("worker-identity", detail(&error)))?;
    Ok(PreparedWorker {
        worker,
        owner_home: owner_home_of(&request.confined.home)?.to_owned(),
        start,
        confinement,
        program,
    })
}

impl PreparedWorker {
    /// Start the program in the container of its run and hold it until that has returned.
    fn start(self) -> Result<ConfinedUnit, LaneError> {
        withdraw_earlier(&self.worker, &self.owner_home, &self.confinement)?;
        ensure_profile(&self.confinement.profile)
            .map_err(|error| LaneError::operation("container-start", detail(&error)))?;
        let started = start_confined(self.start, &self.confinement);
        drop(self.program);
        started.map_err(|error| LaneError::operation("container-start", detail(&error)))
    }
}

/// Take from every object that a start will grant what already names the run there. The
/// start gives each object exactly its planned entry and refuses one that is present.
///
/// The home of a run names it from its creation, and a helper that ended by force leaves
/// the grants of its attempt. This helper alone serves the run, so no worker loses anything.
/// What lies below a granted folder keeps its own entries.
fn withdraw_earlier(
    worker: &Principal,
    owner_home: &Path,
    confinement: &Confinement,
) -> Result<(), LaneError> {
    let granted = confinement.grants.iter().map(|grant| grant.path.as_path());
    withdraw_grants(worker, owner_home, granted)
}

/// A started worker: its unit, and the withdrawal of what only its start had opened.
trait Worker {
    fn unit(&mut self) -> &mut Unit;

    /// End what is left and withdraw every grant.
    fn close(self) -> Result<(), LaneError>;
}

impl Worker for ConfinedUnit {
    fn unit(&mut self) -> &mut Unit {
        &mut self.unit
    }

    fn close(self) -> Result<(), LaneError> {
        self.end()
            .map_err(|error| LaneError::operation("container-remove", detail(&error)))
    }
}

fn stop_failure(error: &UnitError) -> LaneError {
    LaneError::operation("container-stop", detail(error))
}

/// Ask a worker to stop and end it with everything that it started.
fn stop_worker(unit: &Unit, polite: Duration) -> Result<(), LaneError> {
    // The forced end follows whatever the request gave.
    if matches!(unit.request_stop(), Ok(StopRequest::EventSet)) {
        let _waited = unit.wait(Some(polite));
    }
    end_worker(unit)
}

fn end_worker(unit: &Unit) -> Result<(), LaneError> {
    if unit
        .end(STOPPED, END_BOUND)
        .map_err(|error| stop_failure(&error))?
    {
        Ok(())
    } else {
        Err(LaneError::operation(
            "container-stop",
            "a process of the worker outlived its forced end",
        ))
    }
}

/// What both output workers share.
struct Transfer {
    client: Mutex<Outgoing>,
    bytes: AtomicUsize,
    limit: usize,
    /// The limit was reached, or the client took no more bytes.
    overflow: AtomicBool,
    capacity: Mutex<CapacityCapture>,
}

impl Transfer {
    /// Send one frame: channel, length and bytes.
    fn frame(&self, channel: u8, bytes: &[u8]) -> io::Result<()> {
        let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
        let mut frame = Vec::with_capacity(bytes.len() + 5);
        frame.push(channel);
        frame.extend_from_slice(&length.to_le_bytes());
        frame.extend_from_slice(bytes);
        self.client
            .lock()
            .map_err(|_| io::Error::other("channel lock poisoned"))?
            .write_all(&frame, CHANNEL_LIMIT)
            .map_err(|error| io::Error::other(detail(&error)))
    }

    /// Pass the bytes of one stream on until it ends.
    fn forward(&self, mut pipe: impl io::Read, channel: u8) -> io::Result<()> {
        let mut chunk = [0_u8; FRAME_LIMIT];
        loop {
            let count = pipe.read(&mut chunk)?;
            if count == 0 {
                return Ok(());
            }
            if self.bytes.fetch_add(count, Ordering::AcqRel) + count > self.limit {
                self.overflow.store(true, Ordering::Release);
                return Err(io::Error::other("container stream limit reached"));
            }
            if channel == b'O' {
                self.capacity
                    .lock()
                    .map_err(|_| io::Error::other("capacity lock poisoned"))?
                    .push(&chunk[..count]);
            }
            if let Err(error) = self.frame(channel, &chunk[..count]) {
                self.overflow.store(true, Ordering::Release);
                return Err(error);
            }
        }
    }

    /// Whether the client closed its receiving end. While an output worker writes, that
    /// worker finds out itself. An unreadable state counts as gone.
    fn client_gone(&self) -> bool {
        match self.client.try_lock() {
            Ok(client) => client.peer_gone().unwrap_or(true),
            Err(TryLockError::WouldBlock) => false,
            Err(TryLockError::Poisoned(_)) => true,
        }
    }
}

type StreamWorker = Option<JoinHandle<io::Result<()>>>;

/// The threads that carry the three streams of one worker.
#[derive(Default)]
struct StreamWorkers {
    input: StreamWorker,
    output: StreamWorker,
    error: StreamWorker,
}

impl StreamWorkers {
    fn start(
        &mut self,
        unit: &mut Unit,
        transfer: &Arc<Transfer>,
        prompt: Vec<u8>,
    ) -> Result<(), LaneError> {
        let taken = |pipe: Option<File>, name: &str| {
            pipe.ok_or_else(|| {
                LaneError::operation("container-start", format!("{name} pipe absent"))
            })
        };
        let stdout = taken(unit.stdout.take(), "stdout")?;
        let stderr = taken(unit.stderr.take(), "stderr")?;
        let mut stdin = taken(unit.stdin.take(), "stdin")?;
        let mut gate = |_: &'static str| Ok(());
        let shared = Arc::clone(transfer);
        self.output = Some(spawn_attempt_worker("stdout", &mut gate, move || {
            shared.forward(stdout, b'O')
        })?);
        let shared = Arc::clone(transfer);
        self.error = Some(spawn_attempt_worker("stderr", &mut gate, move || {
            shared.forward(stderr, b'E')
        })?);
        self.input = Some(spawn_attempt_worker("stdin", &mut gate, move || {
            stdin.write_all(&prompt)
        })?);
        Ok(())
    }

    fn finished(&self) -> bool {
        [&self.input, &self.output, &self.error]
            .iter()
            .all(|worker| worker.as_ref().is_some_and(JoinHandle::is_finished))
    }

    fn finish(&mut self, deadline: Instant) -> Vec<(&'static str, LaneError)> {
        finish_attempt_workers(&mut self.input, &mut self.output, &mut self.error, deadline)
    }
}

/// The bounds of one attempt besides its wall.
#[derive(Clone, Copy)]
struct Bounds {
    stream: usize,
    drain: Duration,
    stop: Duration,
    polite: Duration,
}

impl Bounds {
    const SERVICE: Self = Self {
        stream: STREAM_LIMIT,
        drain: STREAM_DRAIN_GRACE,
        stop: STREAM_STOP_GRACE,
        polite: POLITE_STOP,
    };
}

/// One admitted attempt of a run.
struct Attempt<'a> {
    number: u32,
    /// Name of the worker's kill unit.
    name: String,
    driver_dir: &'a Path,
    reservation: &'a Path,
    record: &'a Value,
    launcher: LauncherIdentity,
    /// The level at which the peer was admitted.
    level: &'static str,
    retry_thread: Option<&'a str>,
    bounds: Bounds,
    /// Set when the worker was not removed.
    unsettled: &'a Cell<bool>,
}

/// What the watch over the driver found.
#[derive(Default)]
struct DriverWatch {
    death: Option<Value>,
    unmeasured: Option<String>,
}

impl Attempt<'_> {
    /// Read one request, start its worker after the record says so, carry the streams, and
    /// keep the evidence of the end. What `prepare` refuses is never recorded as started.
    fn run<W: Worker, S: FnOnce() -> Result<W, LaneError>>(
        &self,
        client: Connection,
        cancelled: &Cancellation,
        prepare: impl FnOnce(Option<&str>) -> Result<S, LaneError>,
    ) -> Result<AttemptOutcome, LaneError> {
        let wall = attempt_wall_bound(self.record)?;
        let backend = BoxBackend::from_plan(&self.record["plan"])?;
        let Connection {
            mut incoming,
            outgoing,
            ..
        } = client;
        let (requested, prompt) = decode_round_request(receive_request(&mut incoming)?)?;
        let saved = continued_thread(self.record, requested.as_deref())?;
        let start = prepare(self.retry_thread.or(saved))?;

        let custody = identity_dir(self.driver_dir)?;
        let _held = pin_parent(&custody, caller())?;
        let mut worker = within_hold_limit(DRIVEN_HOLD_LIMIT, || {
            build::publish_evidence(
                &custody.join(format!("container-attempt-{}.start.json", self.number)),
                json!({"schema":1,"attempt":self.number,"state":"started",
                    "launcher_pid":self.record["launcher_pid"],
                    "launcher_start":self.record["launcher_start"],
                    "container_name":self.name,"peer_identity":self.level})
                .to_string()
                .as_bytes(),
            )?;
            start_after_reservation(self.reservation, self.record, start)
        })?;
        let transfer = Arc::new(Transfer {
            client: Mutex::new(outgoing),
            bytes: AtomicUsize::new(0),
            limit: self.bounds.stream,
            overflow: AtomicBool::new(false),
            capacity: Mutex::new(CapacityCapture::new(backend)),
        });
        let mut driver = DriverWatch::default();
        let progress = self.drive(
            worker.unit(),
            &transfer,
            prompt,
            Duration::from_secs(wall),
            cancelled,
            &mut driver,
        );
        self.settle(worker, &transfer, progress, &driver, requested, cancelled)
    }

    /// Carry the streams of a started worker until it has ended.
    fn drive(
        &self,
        unit: &mut Unit,
        transfer: &Arc<Transfer>,
        prompt: Vec<u8>,
        wall: Duration,
        cancelled: &Cancellation,
        driver: &mut DriverWatch,
    ) -> AttemptProgress {
        let mut workers = StreamWorkers::default();
        let started = workers.start(unit, transfer, prompt);
        let mut progress = AttemptProgress {
            code: 1,
            capacity: false,
            attempt_wall: None,
            stream_bytes: 0,
            stream_errors: Vec::new(),
            wait_error: None,
            stop_error: None,
            setup_error: None,
        };
        if let Err(error) = started {
            progress.setup_error = Some(error);
            progress.stop_error = stop_worker(unit, Duration::ZERO).err();
            progress.stream_errors = workers.finish(Instant::now() + self.bounds.stop);
            progress.stream_bytes = transfer.bytes.load(Ordering::Acquire);
            return progress;
        }
        let (status, stopped) = self.watch(
            unit,
            transfer,
            &mut workers,
            wall,
            cancelled,
            driver,
            &mut progress,
        );
        progress.stream_bytes = transfer.bytes.load(Ordering::Acquire);
        if !stopped
            && progress.wait_error.is_none()
            && progress.stream_errors.is_empty()
            && progress.stop_error.is_none()
        {
            progress.code = status.map_or(1, u32::cast_signed);
            progress.capacity = progress.code != 0
                && transfer
                    .capacity
                    .lock()
                    .is_ok_and(|capture| capacity_event(capture.backend, &capture.tail));
        }
        progress
    }

    /// Wait for the end of the worker and of its streams, and stop it at a request, at the
    /// loss of the client, the launcher or the driver, above the stream limit and at its
    /// wall. Return its status and whether it was stopped.
    ///
    /// The end of the first process ends its descendants, as the end of a container does.
    #[expect(clippy::too_many_arguments, reason = "the Unix sibling takes more")]
    fn watch(
        &self,
        unit: &Unit,
        transfer: &Transfer,
        workers: &mut StreamWorkers,
        wall: Duration,
        cancelled: &Cancellation,
        driver: &mut DriverWatch,
        progress: &mut AttemptProgress,
    ) -> (Option<u32>, bool) {
        let began = Instant::now();
        let mut next_measurement = began;
        let mut status = None;
        let mut stopped = false;
        let mut drain_error = None;
        let mut drain_deadline = None;
        let mut stop_deadline = None;
        loop {
            if !stopped && driver.death.is_none() && Instant::now() >= next_measurement {
                next_measurement = Instant::now() + Duration::from_secs(1);
                driver.unmeasured = None;
                match measured_driver_end(self.reservation, self.record) {
                    Ok(Some(proof)) => {
                        driver.death = Some(proof);
                        cancelled.set();
                    }
                    Ok(None) => {}
                    Err(error) => driver.unmeasured = Some(error.line()),
                }
            }
            if transfer.client_gone() || !launcher_alive(self.launcher) {
                cancelled.set();
            }
            let forced = cancelled.requested()
                || transfer.overflow.load(Ordering::Acquire)
                || progress.wait_error.is_some();
            if !stopped && (forced || began.elapsed() > wall) {
                if !forced {
                    progress.attempt_wall = Some(lane_lifecycle::AttemptWall {
                        wall_seconds: began.elapsed().as_secs(),
                        bound_seconds: wall.as_secs(),
                    });
                }
                stopped = true;
                progress.stop_error = stop_worker(unit, self.bounds.polite).err();
                stop_deadline = Some(Instant::now() + self.bounds.stop);
            }
            if status.is_some() {
                std::thread::sleep(POLL);
            } else {
                match unit.wait(Some(POLL)) {
                    Ok(Wait::Exited(code)) => {
                        status = Some(code);
                        if !stopped {
                            progress.stop_error = end_worker(unit).err();
                        }
                    }
                    Ok(Wait::DeadlineReached) => {}
                    Err(error) => {
                        progress.wait_error.get_or_insert_with(|| {
                            LaneError::operation("container-wait", detail(&error))
                        });
                    }
                }
            }
            if status.is_some() {
                if workers.finished() {
                    break;
                }
                let deadline =
                    *drain_deadline.get_or_insert_with(|| Instant::now() + self.bounds.drain);
                if !stopped && Instant::now() >= deadline {
                    stopped = true;
                    drain_error = Some(LaneError::operation(
                        "container-stream",
                        format!(
                            "stream drain exceeded {:.3} seconds after child exit",
                            self.bounds.drain.as_secs_f64()
                        ),
                    ));
                    stop_deadline = Some(Instant::now() + self.bounds.stop);
                }
            }
            if stop_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                if status.is_none() {
                    progress.wait_error.get_or_insert_with(|| {
                        LaneError::operation(
                            "container-wait",
                            "worker did not exit after its forced end",
                        )
                    });
                }
                break;
            }
        }
        progress.stream_errors = workers.finish(stop_deadline.unwrap_or_else(Instant::now));
        if let Some(error) = drain_error {
            progress.stream_errors.insert(0, ("drain", error));
        }
        (status, stopped)
    }

    /// Keep the evidence of an ended attempt before and after its grants are withdrawn,
    /// answer the client, and return the outcome or the first error. A worker that was not
    /// removed is the last of them and ends the service, because its entries can stay and
    /// would refuse a further attempt.
    ///
    /// Neither the withdrawal nor the client waits for a held file. What a hold refused is
    /// tried again after the answer, with one wait for all of it that the launcher's bound
    /// of a stop includes. The last evidence replaces both copies whole, so the first one
    /// counts as failed only together with it.
    fn settle<W: Worker>(
        &self,
        worker: W,
        transfer: &Transfer,
        progress: AttemptProgress,
        driver: &DriverWatch,
        requested: Option<String>,
        cancelled: &Cancellation,
    ) -> Result<AttemptOutcome, LaneError> {
        let captured = transfer
            .capacity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .thread
            .clone();
        let source = if captured.is_some() {
            Some("captured")
        } else {
            requested.as_ref().map(|_| "requested")
        };
        let thread = captured.or(requested);
        let mut evidence = self.evidence(&progress, driver);
        evidence["thread_id"] = json!(thread);
        evidence["thread_id_source"] = json!(source);
        let first = within_hold_limit(Duration::ZERO, || self.publish_evidence(&evidence));
        let removed = worker.close();
        self.unsettled.set(removed.is_err());
        evidence["removal"] = match &removed {
            Ok(()) => json!({"state":"removed"}),
            Err(error) => json!({"state":"failed","error":error.line()}),
        };
        if driver.death.is_some() {
            let reaped = progress.stop_error.is_none() && evidence["removal"]["state"] == "removed";
            evidence["reaping"]["state"] = json!(if reaped {
                "survivors-reaped"
            } else {
                "unmeasured"
            });
        }
        let mut last = within_hold_limit(Duration::ZERO, || self.publish_evidence(&evidence));
        let answered = progress
            .attempt_wall
            .map_or(Ok(()), |end| {
                transfer.frame(b'W', end.diagnostic().as_bytes())
            })
            .and_then(|()| transfer.frame(b'X', &progress.code.to_le_bytes()))
            .or_else(|error| {
                if cancelled.requested() {
                    Ok(())
                } else {
                    Err(LaneError::operation("helper-channel", error.to_string()))
                }
            });
        let end_record = within_hold_limit(HOLD_LIMIT, || {
            let end_record = progress.attempt_wall.map_or(Ok(()), |end| {
                record_attempt_wall(self.reservation, self.record, end)
            });
            if last.is_err() {
                last = self.publish_evidence(&evidence);
            }
            end_record
        });
        let failed = progress
            .setup_error
            .or(progress.wait_error)
            .or_else(|| {
                let first = progress.stream_errors.into_iter().next();
                first.map(|(_, error)| error)
            })
            .or(progress.stop_error);
        if let Some(error) = failed {
            return Err(error);
        }
        last.or_else(|error| first.and(Err(error)))
            .and(end_record)
            .and(answered)?;
        if driver.death.is_some() {
            let reaping = &evidence["reaping"];
            return Err(LaneError::operation(
                if reaping["state"] == "survivors-reaped" {
                    "survivors-reaped"
                } else {
                    "run-reaping"
                },
                reaping.to_string(),
            ));
        }
        removed?;
        Ok(AttemptOutcome {
            thread,
            code: progress.code,
            capacity: progress.capacity,
            attempt_wall: progress.attempt_wall,
        })
    }

    /// The members of the Unix record. The host keeps no identifier file of a worker, and
    /// `crash_reports` states that their absence is not achieved.
    fn evidence(&self, progress: &AttemptProgress, driver: &DriverWatch) -> Value {
        let line = |error: &Option<LaneError>| error.as_ref().map(LaneError::line);
        let stream_errors = progress
            .stream_errors
            .iter()
            .map(|(stream, error)| json!({"stream":stream,"reason":error.detail}))
            .collect::<Vec<_>>();
        let thread_error = progress
            .setup_error
            .as_ref()
            .filter(|error| error.kind == "container-thread")
            .map(LaneError::line);
        let mut evidence = json!({"schema":1,"attempt":self.number,
            "launcher_pid":self.record["launcher_pid"],
            "launcher_start":self.record["launcher_start"],
            "status":progress.code,"capacity_evidence":progress.capacity,
            "stream_bytes":progress.stream_bytes,
            "stream_error":stream_errors.first(),"stream_errors":stream_errors,
            "wait_error":line(&progress.wait_error),"stop_error":line(&progress.stop_error),
            "thread_error":thread_error,"post_start_error":line(&progress.setup_error),
            "bounded":true,"container_name":self.name,"identifier_file":null,
            "peer_identity":self.level,"crash_reports":"not-suppressed",
            "attempt_end":progress.attempt_wall.map_or(Value::Null, attempt_wall_record),
            "resume_thread":self.retry_thread,"removal":{"state":"pending"}});
        if let Some(proof) = &driver.death {
            evidence["reaping"] = json!({"state":"pending","cause":"driver-death","driver":proof});
        } else if let Some(error) = &driver.unmeasured {
            evidence["reaping"] =
                json!({"state":"unmeasured","cause":"driver-presence","error":error});
        }
        evidence
    }

    /// Replace both copies of the evidence. Write-through is requested, not established.
    fn publish_evidence(&self, evidence: &Value) -> Result<(), LaneError> {
        let name = format!("container-attempt-{}.status.json", self.number);
        let bytes = evidence.to_string();
        let custody = identity_dir(self.driver_dir)?;
        build::publish_evidence(&custody.join(&name), bytes.as_bytes())?;
        build::publish_evidence(&self.driver_dir.join(&name), bytes.as_bytes())
    }
}

/// Fill the buffer. Without a limit the wait lasts until the peer sends or ends.
fn read_exact(
    incoming: &mut Incoming,
    mut buffer: &mut [u8],
    limit: Option<Duration>,
) -> Result<(), LaneError> {
    while !buffer.is_empty() {
        match incoming.read(buffer, limit.unwrap_or(CHANNEL_LIMIT)) {
            Ok(0) => {
                return Err(LaneError::operation(
                    "helper-channel",
                    "the peer ended its input early",
                ));
            }
            Ok(count) => buffer = &mut buffer[count..],
            Err(ChannelError::Timeout(_)) if limit.is_none() => {}
            Err(error) => return Err(channel_failure(&error)),
        }
    }
    Ok(())
}

/// Read the length and the bytes of a request.
fn receive_request(incoming: &mut Incoming) -> Result<Vec<u8>, LaneError> {
    let mut length = [0_u8; 4];
    read_exact(incoming, &mut length, Some(CHANNEL_LIMIT))?;
    let length = u32::from_le_bytes(length) as usize;
    if length > PROMPT_LIMIT {
        return Err(LaneError::input(
            "helper-channel",
            "prompt exceeds 1048576 bytes",
        ));
    }
    let mut request = vec![0_u8; length];
    read_exact(incoming, &mut request, Some(CHANNEL_LIMIT))?;
    Ok(request)
}

/// Whether a prompt is the one that starts the first round. It names the letter of the
/// run's own record, where Linux names the fixed path in the container.
pub fn is_first_prompt(run_dir: &Path, prompt: &str) -> Result<bool, LaneError> {
    let Some(letter) = prompt
        .strip_prefix(FIRST_PROMPT_START)
        .and_then(|text| text.strip_suffix(FIRST_PROMPT_END))
    else {
        return Ok(false);
    };
    let (run, root, _held) = run_location(run_dir, caller())?;
    let record = read_record(&reservation_path(root, &run), &run)?;
    Ok(record["plan"]["letter"] == letter)
}

/// Forward one prompt and its bounded result through the channel of the run.
///
/// # Errors
///
/// Refuses an oversized prompt, a server that is not the recorded helper, a malformed
/// frame, or a missing final status.
pub fn client(run_dir: &Path) -> Result<i32, LaneError> {
    let (run, root, _held) = run_location(run_dir, caller())?;
    let record = read_record(&reservation_path(root, &run), &run)?;
    let helper = recorded_process(&record, "helper")
        .ok_or_else(|| LaneError::input("helper-socket", "reservation names no helper"))?;
    let name = request_channel(&run_profile(record_loop(&record)?, &run)?);
    let mut prompt = Vec::new();
    io::stdin()
        .lock()
        .take((PROMPT_LIMIT + 1) as u64)
        .read_to_end(&mut prompt)
        .map_err(|error| LaneError::operation("helper-prompt", error.to_string()))?;
    if prompt.len() > PROMPT_LIMIT {
        return Err(LaneError::input(
            "helper-prompt",
            "prompt exceeds 1048576 bytes",
        ));
    }
    if let Some(thread) = requested_thread(run_dir, &prompt)? {
        prompt.splice(..0, format!("\0{thread}\0").into_bytes());
    }
    exchange(
        connect_helper(&name, helper)?,
        &prompt,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
        |end| {
            let path = std::env::var_os("LANE_ATTEMPT_END").ok_or_else(|| {
                LaneError::input("helper-channel", "driver attempt end path is absent")
            })?;
            end.publish(Path::new(&path))
                .map_err(|error| LaneError::operation("helper-channel", error.to_string()))
        },
    )
}

/// Connect to the recorded helper and to no other process that serves its name.
fn connect_helper(name: &str, (pid, start): (u32, u64)) -> Result<Connection, LaneError> {
    let server = channel::connect(name, CHANNEL_LIMIT)
        .map_err(|error| LaneError::operation("helper-socket", detail(&error)))?;
    if serves(&server.peer.token, &own_account()?)
        && (server.peer.process_id, server.peer.stamp.as_raw()) == (pid, start)
    {
        Ok(server)
    } else {
        Err(LaneError::input(
            "helper-peer",
            "the channel is served by another process than the recorded helper",
        ))
    }
}

/// Send one request and pass the frames of its answer on until the final status.
fn exchange(
    server: Connection,
    request: &[u8],
    output: &mut dyn Write,
    errors: &mut dyn Write,
    mut wall_end: impl FnMut(lane_lifecycle::AttemptWall) -> Result<(), LaneError>,
) -> Result<i32, LaneError> {
    let refusal = |reason: &str| LaneError::input("helper-channel", reason);
    let Connection {
        mut incoming,
        mut outgoing,
        ..
    } = server;
    let length = u32::try_from(request.len())
        .map_err(|error| LaneError::input("helper-prompt", error.to_string()))?;
    outgoing
        .write_all(&length.to_le_bytes(), REQUEST_LIMIT)
        .and_then(|()| outgoing.write_all(request, REQUEST_LIMIT))
        .map_err(|error| channel_failure(&error))?;
    // Dropping the sending end gives the helper the end of its input.
    drop(outgoing);
    let mut total = 0;
    loop {
        let [mut channel] = [0_u8];
        read_exact(&mut incoming, std::slice::from_mut(&mut channel), None).map_err(|error| {
            LaneError::operation("helper-channel", format!("status absent: {}", error.detail))
        })?;
        let mut length = [0_u8; 4];
        read_exact(&mut incoming, &mut length, None)?;
        let length = u32::from_le_bytes(length) as usize;
        if length > FRAME_LIMIT {
            return Err(refusal("frame exceeds 8192 bytes"));
        }
        let mut bytes = vec![0_u8; length];
        read_exact(&mut incoming, &mut bytes, None)?;
        let stream: &mut dyn Write = match channel {
            b'X' => {
                let code = bytes.try_into().map_err(|_| refusal("bad status"))?;
                return Ok(i32::from_le_bytes(code));
            }
            b'W' => {
                let end = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(lane_lifecycle::AttemptWall::from_diagnostic)
                    .ok_or_else(|| refusal("bad attempt-wall frame"))?;
                wall_end(end)?;
                continue;
            }
            b'O' => &mut *output,
            b'E' => &mut *errors,
            _ => return Err(refusal("unknown frame channel")),
        };
        total += length;
        if total > STREAM_LIMIT {
            return Err(refusal("stream exceeds 67108864 bytes"));
        }
        stream
            .write_all(&bytes)
            .map_err(|error| LaneError::operation("helper-channel", error.to_string()))?;
    }
}

#[cfg(test)]
#[path = "container_helper_windows_tests.rs"]
mod tests;
