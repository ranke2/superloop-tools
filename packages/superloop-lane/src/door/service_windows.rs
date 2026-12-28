//! Windows sibling of the door service: one channel for one loop, whose peers the host
//! attests.
//!
//! The channel takes the place of the socket, and the container of a run takes the place
//! of its worker's user number. Every connection is compared with the containers of the
//! loop's runs, so a peer that the channel admits holds no authority by that alone.

use std::ffi::OsStr;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::thread;
use std::time::Duration;

use loop_home::registry::Boundary;
use serde_json::Value;
use superloop_cli_common::platform::access::{AccessError, AccessPolicy, create_dir_with};
use superloop_cli_common::platform::channel::{ChannelError, Listener, listen};
use superloop_cli_common::platform::dir::DirError;
use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity};
use superloop_cli_common::platform::unit::StopSignal;

use super::{
    PEER_DEADLINE, Registration, Socket, WorkspaceSocketContext, admit_peer, config,
    connection_refusal, frame_write, heal_index_for_service, lifetime, metadata, probe_run,
    recover_at_start, request_frame_read_until, root_refusal_at,
    serve_request_with_agent_at_context, transport,
};
use crate::account::{Account, caller};
use crate::error::LaneError;
use crate::held::{HeldDir, HeldLock, LockError, hold_idle_door};
use crate::home::pin_parent;
use crate::host_refusal::{detail, refused};
use crate::requests::store::Store;
use crate::settings::Settings;

const COMMAND: &str = "door-service";
/// How long the service waits for a peer before it looks for a stop.
const ACCEPT_LIMIT: Duration = Duration::from_millis(250);

/// Run the private per-loop channel service of a completed installation.
///
/// # Errors
///
/// `identity-strength-insufficient` for a caller other than the owner, for a loop without a
/// marker of its own and while the entry service does not answer. Then refuses an absent installation, a changed program, an
/// unprotected path, or a second service, and reports a failure of the channel.
pub fn run_service(loop_name: &str) -> Result<(), LaneError> {
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("door-loop", error.message()))?;
    crate::build::tool_folder::require_owner(COMMAND)?;
    let home = crate::caller_home()?;
    let identity = require_marker(&home, loop_name, crate::credential::ask_service)?;
    let program = std::env::current_exe()
        .map_err(|error| LaneError::input("door-install", error.to_string()))?;
    let signal = StopSignal::from_environment()
        .map_err(|error| LaneError::operation("door-stop", detail(&error)))?;
    let (door, listener) = Door::open(&home, loop_name, &program, identity)?;
    serve(&Arc::new(door), &listener, &|| {
        signal
            .as_ref()
            .map_or(Ok(false), |signal| signal.wait(Duration::ZERO))
            .map_err(|error| LaneError::operation("door-stop", detail(&error)))
    })
}

/// Require a loop whose processes carry a marker, before anything is created. Without one
/// the owner's other programs hold the same identity as the loop's.
fn require_marker(
    home: &Path,
    loop_name: &str,
    service: crate::credential::ServiceQuestion,
) -> Result<Boundary, LaneError> {
    let boundary = crate::read_plan_registry(home)?
        .row(loop_name, home)
        .map_err(|error| LaneError::input("door-registration", error.message()))?
        .boundary;
    crate::credential::require_service(COMMAND, loop_name, boundary, service)?;
    Ok(boundary)
}

/// What every connection of the service uses.
struct Door {
    home: PathBuf,
    loop_name: String,
    config: PathBuf,
    config_directory: HeldDir,
    runs_root: PathBuf,
    runs: HeldDir,
    agent: super::agent::CodexRunner,
    compute_deadlines: Vec<config::ComputeDeadline>,
    workspace_judgement_wait_ms: u64,
    workspace_deadline_ms: u64,
    /// Excludes a second service and the commands that need an idle door.
    _idle: (HeldLock, HeldDir),
}

impl Door {
    /// Check the installation, recover the request store and serve the channel's name, in
    /// the order of the Unix service.
    fn open(
        home: &Path,
        loop_name: &str,
        program: &Path,
        identity: Boundary,
    ) -> Result<(Self, Listener), LaneError> {
        let config = home.join(".config/loops").join(loop_name);
        let config_directory = crate::pinned::open_protected(home, &config, caller())?;
        let (service, agent) = crate::install_door::running_door(home, loop_name, program)?;
        let settings = Settings::read(&config.join("workers.toml"))?;
        if let Err(error) =
            Store::open(home, loop_name, true).and_then(|store| store.publish_snapshot())
        {
            Store::report_snapshot_failure(&error);
        }
        settings.validate_grant(home, loop_name)?;
        let registry = crate::read_plan_registry(home)?;
        let runs_root = registry
            .runs_root(loop_name)
            .ok_or_else(|| LaneError::input("door-registration", "row runs root is absent"))?;
        let compute_deadlines = config::compute_deadlines(&agent)?;
        let workspace_judgement_wait_ms = config::workspace_judgement_wait_ms(&agent)?;
        let workspace_deadline_ms = config::workspace_deadline_ms(&agent)?;
        let agent = config::runner(&agent, home, loop_name, Some(identity))?;
        writeln!(
            io::stderr().lock(),
            "door-agent-metadata {}",
            metadata::inspect(&agent.entry, home, loop_name, &agent.executable)
        )
        .map_err(|error| LaneError::operation("door-agent-journal", error.to_string()))?;
        let runs = pin_parent(runs_root, caller())?;
        let socket_dir = settings
            .socket_dir
            .as_deref()
            .ok_or_else(|| LaneError::input("door-install", "socket_dir is absent"))?;
        let idle = hold_idle_door(door_folder(socket_dir)?).map_err(|error| match error {
            LockError::Busy => LaneError::input("door-socket-busy", error.to_string()),
            LockError::Failed(error) => LaneError::input("door-install", error.to_string()),
        })?;
        recover_at_start(home, loop_name);
        // The service owns the door idle lock; repair before serving its name.
        let _healed = heal_index_for_service(home, loop_name);
        // The rule of a channel is fixed when it is made, before the containers of later
        // runs exist, so it admits every container of this host. `serve_peer` turns away
        // those without a run of this loop before it reads from them.
        let containers = Principal::all_containers()
            .map_err(|error| LaneError::operation("door-socket", detail(&error)))?;
        let listener = listen(&service.channel, &[containers]).map_err(|error| match error {
            // The lock above excludes a second service. A peer that still holds its end of
            // an ended service can keep the name, so a later start may succeed.
            ChannelError::AlreadyServed => LaneError::operation("door-socket-busy", detail(&error)),
            ChannelError::NameRefused(_) => LaneError::input("door-socket", detail(&error)),
            error => LaneError::operation("door-socket", detail(&error)),
        })?;
        Ok((
            Self {
                home: home.to_owned(),
                loop_name: loop_name.to_owned(),
                config,
                config_directory,
                runs_root: runs_root.to_owned(),
                runs,
                agent,
                compute_deadlines,
                workspace_judgement_wait_ms,
                workspace_deadline_ms,
                _idle: idle,
            },
            listener,
        ))
    }
}

/// Hold the folder of the door's lock, which the offline request commands look up too. The
/// installation writes no folder there, so the first service creates it for the owner. One
/// that lists anyone else is refused.
fn door_folder(socket_dir: &Path) -> Result<HeldDir, LaneError> {
    let refusal = |reason: String| LaneError::input("door-install", reason);
    let parent = pin_parent(socket_dir, caller())?;
    let owner = crate::held::current_owner().map_err(|error| refusal(error.to_string()))?;
    match create_dir_with(
        &parent,
        OsStr::new("door"),
        &AccessPolicy::owner_only(owner.clone()),
    ) {
        Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => {}
        Err(error) => return Err(refusal(detail(&error))),
    }
    crate::held::open_child(&parent, "door", &owner)
        .map_err(|error| refusal(format!("{}: {error}", socket_dir.join("door").display())))
}

/// Accept peers until a stop is requested. A connection under way ends with the process,
/// as on Unix, and the next start settles its request.
fn serve(
    door: &Arc<Door>,
    listener: &Listener,
    stopped: &dyn Fn() -> Result<bool, LaneError>,
) -> Result<(), LaneError> {
    let active = Arc::new(AtomicUsize::new(0));
    while !stopped()? {
        let connection = match listener.accept(ACCEPT_LIMIT) {
            Ok(connection) => connection,
            Err(ChannelError::Timeout(_)) => continue,
            Err(error @ ChannelError::PeerNotAttested(_)) => {
                let _logged = writeln!(io::stderr().lock(), "door connection: {error}");
                continue;
            }
            Err(error) => return Err(LaneError::operation("door-socket", detail(&error))),
        };
        let mut stream = Socket::from(connection);
        let acceptance = lifetime::Start::now()
            .map_err(|error| LaneError::operation("door-clock", error.to_string()))?;
        let Some(guard) = admit_peer(&active, &mut stream) else {
            continue;
        };
        let door = Arc::clone(door);
        thread::spawn(move || {
            let _guard = guard;
            let started = acceptance.awake;
            let peer = stream.attested().token.clone();
            if let Err(error) = serve_peer(&door, &mut stream, &peer, acceptance) {
                let _logged = writeln!(io::stderr().lock(), "door connection: {error}");
                let _sent = frame_write(&mut stream, &connection_refusal(&error, started));
            }
        });
    }
    Ok(())
}

/// Serve one connection. A peer outside the containers of this loop's runs is refused
/// before one of its bytes is read, so its silence holds no place among the peers. The
/// phase of the run is judged after the read, because a shape probe may precede the start.
fn serve_peer(
    door: &Door,
    stream: &mut Socket,
    peer: &TokenIdentity,
    acceptance: lifetime::Start,
) -> io::Result<()> {
    let container = confined_peer(peer).map_err(io::Error::other)?;
    container_runs(&door.runs_root, &door.loop_name, container).map_err(io::Error::other)?;
    let (request, wire) = request_frame_read_until(stream, acceptance.awake + PEER_DEADLINE)?;
    let registration =
        register(door, container, probe_run(&request).as_deref()).map_err(io::Error::other)?;
    serve_registered(door, stream, &registration, &request, &wire, acceptance)
}

/// The container that confines a peer of the owner's account. The owner's own programs and
/// a process that entered a loop have none and are no worker.
fn confined_peer(peer: &TokenIdentity) -> Result<&Principal, LaneError> {
    let owner =
        Principal::current().map_err(|error| LaneError::operation("door-peer", detail(&error)))?;
    if peer.user != owner {
        return Err(LaneError::input(
            "door-peer",
            "peer belongs to another account",
        ));
    }
    peer.container
        .as_ref()
        .ok_or_else(|| LaneError::input("door-peer", "no worker container confines the peer"))
}

/// The runs of the loop, in any phase, whose container this is, each with whether it is
/// started. A container without one is refused.
fn container_runs(
    runs_root: &Path,
    loop_name: &str,
    container: &Principal,
) -> Result<Vec<(String, bool)>, LaneError> {
    let mut found = Vec::new();
    for (run, record) in crate::launch::reservation_records(runs_root)? {
        if record["loop"] != loop_name {
            continue;
        }
        let own = Principal::for_role(loop_name, Role::Run(&run))
            .map_err(|error| LaneError::input("door-registration", detail(&error)))?;
        if own == *container {
            found.push((run, record["phase"] == "started"));
        }
    }
    if found.is_empty() {
        return Err(LaneError::input(
            "door-peer",
            "no run of the loop has the peer's container",
        ));
    }
    Ok(found)
}

/// The one live run whose container confines the peer. A shape probe names its run, which
/// need not have started, and must come from the container of that run.
fn peer_run(
    runs_root: &Path,
    loop_name: &str,
    container: &Principal,
    probe: Option<&str>,
) -> Result<String, LaneError> {
    let mut selected = container_runs(runs_root, loop_name, container)?
        .into_iter()
        .filter(|(run, started)| probe.map_or(*started, |probe| run == probe))
        .map(|(run, _)| run);
    let run = selected
        .next()
        .ok_or_else(|| LaneError::input("door-peer", "peer has no live registered run"))?;
    if selected.next().is_some() {
        return Err(LaneError::input(
            "door-registration",
            "peer has two live runs",
        ));
    }
    Ok(run)
}

/// Bind the peer to its run, and refuse the registration: a request record names its
/// worker by number, no record of this host holds one, and none is made up.
fn register(
    door: &Door,
    container: &Principal,
    probe: Option<&str>,
) -> Result<Registration, LaneError> {
    let _run = peer_run(&door.runs_root, &door.loop_name, container, probe)?;
    Err(refused(COMMAND, "a run record that names its worker"))
}

/// Serve the request of a registered peer. The peer's number is the registered one,
/// because the comparison of the container took the place of comparing numbers.
fn serve_registered(
    door: &Door,
    stream: &mut Socket,
    registration: &Registration,
    request: &Value,
    wire: &[u8],
    acceptance: lifetime::Start,
) -> io::Result<()> {
    let peer = registration.worker_uid;
    let route = match transport::HostRunner::load(
        &door.config_directory,
        &door.config,
        &door.loop_name,
        Account::Owner,
    ) {
        Ok(route) => Some(route.with_compute_deadlines(&door.compute_deadlines)),
        Err(error) if error.kind == "door-compute-root-refusal" => {
            return root_refusal_at(
                stream,
                registration,
                peer,
                request,
                &door.home,
                &error,
                acceptance,
            );
        }
        Err(error) => {
            let _logged = writeln!(io::stderr().lock(), "door route: {}", error.line());
            None
        }
    };
    serve_request_with_agent_at_context(
        stream,
        registration,
        peer,
        request,
        route.as_ref(),
        route.as_ref().map(|route| route as &dyn transport::Runner),
        Some(&door.home),
        None,
        None,
        Some(&door.agent),
        Some(&door.agent.model),
        acceptance.awake,
        acceptance,
        Some(WorkspaceSocketContext {
            runs: &door.runs,
            config_directory: &door.config_directory,
            owner: Account::Owner,
            wire,
            judgement_wait_ms: door.workspace_judgement_wait_ms,
            deadline_ms: door.workspace_deadline_ms,
        }),
    )
    .map(|_reply| ())
}

#[cfg(test)]
#[path = "service_windows_tests.rs"]
mod tests;
