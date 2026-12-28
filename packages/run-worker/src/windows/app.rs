//! The four commands of `worker-run`, in the order and with the messages of the Unix
//! launcher.
//!
//! The entry service is not offered, so every command that enters refuses: the entry program
//! of this tree refuses the service strength, and behind an older one the question for the
//! loop home refuses. The rest of this text describes the code behind those refusals.
//!
//! The commands run inside their loop. The program that the owner calls reads the registry and
//! starts itself again through the configured `superloop-entry.exe`, which alone asks the
//! entry service. The started copy carries [`ENTERED`], never enters again, and works only
//! with the loop's marker in its own token. A foreign program in the place of the entry
//! program therefore starts no unseparated worker through this copy. Its status is passed on
//! like that of the entry program, so a success from it proves no work.
//!
//! `watch` only reads what `launch` published. In a loop with the boundary `entry-service` it
//! enters all the same, because the folders above that record are closed to every other
//! process.
//!
//! The process of `launch` is the monitor. After an orderly launch a free lifetime lock
//! shows that every process seen in the worker's unit has ended. The unit of a launcher
//! that was ended itself ends with it, but nobody awaits its processes: for a moment they
//! can hold the lane's directories while the lock is free. `close` outlasts that moment.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use loop_home::allocations::{Allocations, allocations_path};
use loop_home::registry::Boundary;
use loop_home::runner::exit_status;
use loop_home::workers_settings::{ExecutionSettings, owner_executable, read_execution_settings};
use loop_home::{
    CommandDescriptors, CommandOutput, CommandSpec, IoMode, LoopError, LoopRecord, ProcessRunner,
    Registry, RunError, Runner as _, load_registry, private_home, registry_path,
};
use superloop_cli_common::platform::access::{AccessError, AccessPolicy};
use superloop_cli_common::platform::confine::{ConfineError, ensure_profile, remove_profile};
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind, Kind, identity};
use superloop_cli_common::platform::identity::{Principal, Role, profile_name};
use superloop_cli_common::platform::process::windows_directory;
use superloop_cli_common::platform::publish::{
    Existing, PublishError, move_between, publish, repeat_while_busy, stage,
};
use superloop_cli_common::platform::unit::{Unit, Wait};

use super::layout::{
    HARNESS_CHILDREN, LaunchEnv, LoopPrincipals, Placement, Principals, Stage, create_rows,
    ensure_run_tree, layout_plan, read_charter, sign_in_refusal, text, verify_prepared,
};
use super::plan::{self, AdmittedStart, WorkerStart};
use super::store::{
    HELD_WAIT, Place, TableLock, access_failure, admit_lane, dir_failure, identity_failure,
    lowest_free_slot, owner, publish_failure, run_name, stage_in_area,
};
use crate::cli::{Action, Invocation, USAGE};
use crate::clock::{epoch_from_stamp, utc_stamp};
use crate::error::WorkerError;
use crate::table;
use crate::watch::{Child, Outcome, child_state, evaluate, lock_child, snapshot};

/// First word of the copy that runs inside the loop.
pub const ENTERED: &str = "_entered";
/// File name that the configured entry program must have.
const ENTRY_PROGRAM: &str = "superloop-entry.exe";
/// Any clock stamp has as many digits, so a name that fits with this one fits every claim.
const STAMP_FORM: &str = "1000000000000000000";
const POLL: Duration = Duration::from_secs(1);
/// Time for the last output of an ended worker to arrive.
const SETTLE: Duration = Duration::from_secs(5);
/// Time that `close` leaves the processes of a dead launcher to end.
const ENDING: Duration = Duration::from_secs(10);
const ENDING_POLL: Duration = Duration::from_millis(50);
const NOTICE: &str = "budget-notice.txt";
const NOTICE_NEXT: &str = ".budget-notice.next";

/// The machine facts that the commands read.
#[derive(Clone, Debug)]
pub struct Environment {
    /// The configured absolute private Claude adapter executable.
    pub claude_hook: PathBuf,
    /// The owner's profile folder, from which every row's paths derive.
    pub caller_home: PathBuf,
    /// The one registry file named by the entry's variable or default.
    pub registry: PathBuf,
    /// The configured entry program, once `RUN_WORKER_ENTRY_BIN` names it.
    pub entry: Option<PathBuf>,
    /// The git program, once `RUN_WORKER_GIT_BIN` names it.
    pub git: Option<PathBuf>,
    /// This program, which the entry starts again inside the loop.
    pub program: PathBuf,
    /// The host's system folder, which the host names and no variable.
    pub system_root: PathBuf,
    /// The caller's terminal name.
    pub term: String,
    /// The caller's locale name.
    pub lang: String,
    /// Seconds since the epoch, recorded as the lane's start.
    pub now: u64,
}

impl Environment {
    /// Read this machine's own facts.
    #[must_use]
    pub fn from_process() -> Self {
        let path = |name| std::env::var_os(name).map(PathBuf::from);
        let caller_home = std::env::home_dir().unwrap_or_default();
        Self {
            claude_hook: path("RUN_WORKER_CLAUDE_HOOK_BIN")
                .or_else(|| option_env!("RUN_WORKER_CLAUDE_HOOK_BIN").map(PathBuf::from))
                .unwrap_or_else(|| {
                    caller_home.join(r".local\libexec\superloop\hooks\superloop-claude-hook.exe")
                }),
            registry: registry_path(
                std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(),
                &caller_home,
            ),
            caller_home,
            entry: path("RUN_WORKER_ENTRY_BIN"),
            git: path("RUN_WORKER_GIT_BIN"),
            program: std::env::current_exe().unwrap_or_default(),
            // An empty path refuses a launch.
            system_root: windows_directory().unwrap_or_default(),
            term: std::env::var("TERM").unwrap_or_else(|_error| String::from("xterm")),
            lang: std::env::var("LANG").unwrap_or_else(|_error| String::from("C.UTF-8")),
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
        }
    }
}

/// What the monitor does while the worker runs. It returns the worker's exit code.
pub type Monitor<'a> = &'a mut dyn FnMut(&mut Unit) -> Result<u32, WorkerError>;

/// Every effect that leaves this process, injected so that tests can name each outcome.
pub trait Host {
    /// A start that passed its gate.
    type Start;

    /// Run one external command to its end.
    ///
    /// # Errors
    /// The host's detail when the command cannot be started or waited for.
    fn run(&mut self, command: &CommandSpec) -> Result<CommandOutput, RunError>;

    /// Require the entry into the loop and name the identities of its trees.
    ///
    /// # Errors
    /// Status two with `identity-strength-insufficient` outside the loop.
    fn enter(&mut self, command: &str, loop_name: &str) -> Result<LoopPrincipals, WorkerError>;

    /// Name the home of the loop, whose mark is given, with the way to open it.
    ///
    /// # Errors
    /// The refusal of [`private_home`], which names no home for the boundary `entry-service`.
    fn home(&mut self, selected: &LoopRecord, mark: &Principal) -> Result<Place, WorkerError>;

    /// Supply the sign-in of a worker.
    ///
    /// # Errors
    /// The refusal of a host that has no form for it.
    fn sign_in(&mut self) -> Result<(), WorkerError>;

    /// Compose and check the start, and create the run's profile.
    ///
    /// # Errors
    /// The refusal of the gate or of the profile.
    fn admit(&mut self, start: &WorkerStart<'_>) -> Result<Self::Start, WorkerError>;

    /// Start the worker, keep it for as long as the monitor runs, end what it left, and
    /// return only after the end of every process seen in its unit.
    ///
    /// # Errors
    /// A failed start, the monitor's failure, an end that was not confirmed, or a grant
    /// that stayed.
    fn drive(&mut self, start: Self::Start, monitor: Monitor<'_>) -> Result<u32, WorkerError>;

    /// Remove the profile of an ended run.
    ///
    /// # Errors
    /// The host's failure. An absent profile is none.
    fn release(&mut self, profile: &str) -> Result<(), WorkerError>;
}

/// The effects on this host.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessHost;

impl Host for ProcessHost {
    type Start = AdmittedStart;

    fn run(&mut self, command: &CommandSpec) -> Result<CommandOutput, RunError> {
        ProcessRunner.run(command)
    }

    fn enter(&mut self, command: &str, loop_name: &str) -> Result<LoopPrincipals, WorkerError> {
        plan::require_entry(command, loop_name)?;
        LoopPrincipals::derive(loop_name)
    }

    fn home(&mut self, selected: &LoopRecord, mark: &Principal) -> Result<Place, WorkerError> {
        let stated = private_home(selected, &mut ProcessRunner);
        area_place(
            stated.map_err(|failure| (failure.status(), failure.message().to_owned())),
            mark,
        )
    }

    fn sign_in(&mut self) -> Result<(), WorkerError> {
        Err(sign_in_refusal())
    }

    fn admit(&mut self, start: &WorkerStart<'_>) -> Result<AdmittedStart, WorkerError> {
        let composed = plan::plan(start)?;
        let profile = composed.confinement.profile.clone();
        let admitted = plan::admit(composed, start)?;
        ensure_profile(&profile).map_err(|error| confine_failure(&error))?;
        Ok(admitted)
    }

    fn drive(&mut self, start: AdmittedStart, monitor: Monitor<'_>) -> Result<u32, WorkerError> {
        let mut confined = start.start().map_err(|error| confine_failure(&error))?;
        let ended = monitor(&mut confined.unit);
        match (ended, confined.end()) {
            (ended, Ok(())) => ended,
            (Ok(_code), Err(error)) => Err(confine_failure(&error)),
            (Err(failure), Err(error)) => Err(WorkerError::runtime(format!(
                "{failure}; {}",
                detail(&error)
            ))),
        }
    }

    fn release(&mut self, profile: &str) -> Result<(), WorkerError> {
        remove_profile(profile).map_err(|error| confine_failure(&error))
    }
}

/// Open the stated home by the way of an area, and keep the status of its refusal.
pub(super) fn area_place(
    stated: Result<PathBuf, (u8, String)>,
    mark: &Principal,
) -> Result<Place, WorkerError> {
    stated
        .map(|area| Place::area(area, mark.clone()))
        .map_err(|(status, message)| match status {
            1 => WorkerError::runtime(message),
            _ => WorkerError::usage(message),
        })
}

/// Select the status of a failed confinement: 2 for a property that the host lacks.
fn confine_failure(error: &ConfineError) -> WorkerError {
    let message = format!("worker confinement: {}", detail(error));
    match error {
        ConfineError::ProfileUnavailable(_)
        | ConfineError::Unmeasured(_)
        | ConfineError::StarterConfined => WorkerError::usage(message),
        _ => WorkerError::runtime(message),
    }
}

/// Words that name a missing property of the host or of a name.
const PROPERTY_WORDS: [&str; 5] = [
    "host-unsupported",
    "identity-strength-insufficient",
    "name-not-representable",
    "unmeasured-combination",
    "durability-undeclared",
];

/// Give a missing property status two and every other refusal status four, as on Unix. The
/// library gives all of its refusals one status, so the word decides. It can stand behind
/// the subject of the refusal.
fn refused(message: &str) -> WorkerError {
    if message
        .split(": ")
        .any(|part| PROPERTY_WORDS.contains(&part))
    {
        WorkerError::usage(message)
    } else {
        WorkerError::refusal(message)
    }
}

/// One lane of one registered loop.
struct Lane<'a> {
    environment: &'a Environment,
    registry: Registry,
    selected: LoopRecord,
    /// The place in the profile, until [`enter_area`] takes the area.
    home: Place,
    name: &'a str,
    /// The command as refusals name it.
    command: String,
}

impl<'a> Lane<'a> {
    fn select(environment: &'a Environment, action: &'a Action) -> Result<Self, WorkerError> {
        admit_lane(action.lane())?;
        if environment.caller_home.as_os_str().is_empty()
            || environment.caller_home.to_str().is_none()
        {
            return Err(WorkerError::refusal(
                "the profile folder must be a nonempty UTF-8 path",
            ));
        }
        let registry =
            load_registry(&environment.registry).map_err(|failure| refused(failure.message()))?;
        let selected = registry
            .row(action.loop_name(), &environment.caller_home)
            .map_err(|failure| refused(failure.message()))?;
        Ok(Self {
            environment,
            registry,
            // The registry joins with forward slashes, which would differ in every comparison.
            home: selected.home.components().collect::<PathBuf>().into(),
            selected,
            name: action.lane(),
            command: format!("worker-run {}", action.word().to_lowercase()),
        })
    }

    fn settings(&self, backend: &str) -> Result<ExecutionSettings, WorkerError> {
        read_execution_settings(
            &self.environment.caller_home,
            &self.selected,
            self.registry.runs_root(&self.selected.name),
            Some(backend),
        )
        .map_err(|error| refused(error.message()))
    }

    /// The number of workers that the ledger allows the loop.
    ///
    /// The ledger states whether the loop's workers have mailboxes. Binding one is refused,
    /// because Windows has no mail store that could retain the binding.
    fn workers(&self) -> Result<usize, WorkerError> {
        let failure = |error: &LoopError| refused(&format!("allocations: {}", error.message()));
        let ledger = Allocations::read(&allocations_path(&self.environment.caller_home))
            .map_err(|error| failure(&error))?;
        let allocation = ledger
            .require(&self.selected.name)
            .map_err(|error| failure(&error))?;
        if allocation.mailbox {
            return Err(WorkerError::host_unsupported(&self.command, "mail-store"));
        }
        Ok(allocation.workers.len())
    }

    fn table(&self) -> Place {
        self.placement(0).table()
    }

    fn row(&self) -> Result<table::Row, WorkerError> {
        table::read_rows(&self.table())?
            .into_iter()
            .find(|row| row.lane == self.name)
            .ok_or_else(|| WorkerError::refusal(format!("lane {} has no prepared row", self.name)))
    }

    /// The row of a lane that is prepared and was not launched. `fill_launch` decides again
    /// under the table lock; this refusal comes before any effect.
    fn launchable_row(&self) -> Result<table::Row, WorkerError> {
        let row = self.row()?;
        if !row.started.is_empty() {
            return Err(WorkerError::refusal(format!(
                "lane {} already launched at {}",
                self.name, row.started
            )));
        }
        if row.commit.is_empty() {
            return Err(WorkerError::refusal("worker preparation is incomplete"));
        }
        Ok(row)
    }

    fn placement(&self, slot: u32) -> Placement {
        Placement {
            home: self.home.clone(),
            loop_name: self.selected.name.clone(),
            lane: self.name.to_owned(),
            slot,
        }
    }

    fn principals(&self, common: LoopPrincipals, run: &str) -> Result<Principals, WorkerError> {
        Ok(Principals {
            common,
            worker: Principal::for_role(&self.selected.name, Role::Run(run))
                .map_err(|error| identity_failure(&self.command, &error))?,
        })
    }
}

/// Check a configured program of the owner, or name the setting that is missing.
fn program<'a>(
    command: &str,
    configured: Option<&'a Path>,
    setting: &str,
    what: &str,
) -> Result<&'a Path, WorkerError> {
    let path = configured
        .ok_or_else(|| WorkerError::host_unsupported(command, &format!("{what} in {setting}")))?;
    owner_executable(path, owner(command)?)
        .map_err(|error| WorkerError::usage(format!("{setting}: {}", error.message())))?;
    Ok(path)
}

/// Compose one external command, which gets no standard input: the entry and git take none,
/// and a terminal there would keep Ctrl+C from this process.
fn command(label: &str, argv: Vec<String>, io: IoMode) -> Result<CommandSpec, WorkerError> {
    let descriptors = match io {
        IoMode::Capture => CommandDescriptors::default(),
        IoMode::Inherit => CommandDescriptors::default().with_input(
            File::open(r"\\.\NUL")
                .map(OwnedHandle::from)
                .map_err(|error| WorkerError::runtime(format!("{label}: null device: {error}")))?,
        ),
    };
    Ok(CommandSpec {
        label: label.to_owned(),
        argv,
        io,
        descriptors,
    })
}

/// Name the configured entry program. Its file name and who can replace it are checked, not
/// that it was installed.
fn entry_program<'a>(lane: &Lane<'a>) -> Result<&'a Path, WorkerError> {
    let entry = lane.environment.entry.as_deref();
    if entry.is_some_and(|path| {
        !path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(ENTRY_PROGRAM))
    }) {
        return Err(WorkerError::usage(format!(
            "RUN_WORKER_ENTRY_BIN must name the installed {ENTRY_PROGRAM}"
        )));
    }
    program(
        &lane.command,
        entry,
        "RUN_WORKER_ENTRY_BIN",
        &format!("the absolute path of the installed {ENTRY_PROGRAM}"),
    )
}

/// Run the command line inside its loop and pass its status on.
///
/// Only the service strength gives a process the mark of its loop, so no other strength is
/// requested and none replaces it. A row with the boundary lock refuses, because its area
/// would stay open for the whole run. The entry program writes its own refusal line and ends
/// with status two.
fn enter<H: Host>(
    lane: &Lane<'_>,
    arguments: &[OsString],
    host: &mut H,
) -> Result<u8, WorkerError> {
    let loop_name = &lane.selected.name;
    if lane.selected.boundary != Boundary::EntryService {
        return Err(WorkerError::usage(format!(
            "identity-strength-insufficient: {} requires the boundary entry-service, and loop {loop_name} has {}",
            lane.command,
            lane.selected.boundary.as_str()
        )));
    }
    let mut argv = [
        text(entry_program(lane)?)?,
        "enter",
        "--strength",
        "service",
        loop_name,
        "--",
        text(&lane.environment.program)?,
        ENTERED,
    ]
    .map(String::from)
    .to_vec();
    for argument in arguments {
        argv.push(text(Path::new(argument))?.to_owned());
    }
    let output = host
        .run(&command("enter", argv, IoMode::Inherit)?)
        .map_err(|failure| WorkerError::runtime(format!("enter: {}", failure.detail)))?;
    Ok(exit_status(output.status))
}

/// Require the entry, and take the loop's home in the area that the entry service protects.
///
/// Anywhere else every program of the owner reaches the trees of the loop's workers. The
/// place alone keeps none of them out: a program that knows a path below the closed folders
/// opens what the rule of the object admits. Everything that the commands create in the area
/// therefore takes the area's rule, which has no entry for the owner's account, and a row of
/// a worker adds the entry of that worker alone.
///
/// [`private_home`] refuses the boundary `entry-service`, so the steps after that question
/// are reached only with a [`Host`] that names an area, as in the tests. The configured entry
/// program must then name the same folder, because the platform layer names none.
fn enter_area<H: Host>(lane: &mut Lane<'_>, host: &mut H) -> Result<LoopPrincipals, WorkerError> {
    let loop_name = &lane.selected.name;
    let common = host.enter(&lane.command, loop_name)?;
    let home = host.home(&lane.selected, &common.loop_members)?;
    let argv = [
        text(entry_program(lane)?)?,
        "area",
        "path",
        loop_name,
        "--strength",
        "service",
    ]
    .map(String::from)
    .to_vec();
    let output = host
        .run(&command("area-path", argv, IoMode::Capture)?)
        .map_err(|failure| WorkerError::runtime(format!("area-path: {}", failure.detail)))?;
    if output.status != 0 {
        let message = format!(
            "area-path exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return Err(match output.status {
            2 => WorkerError::usage(message),
            _ => WorkerError::runtime(message),
        });
    }
    let area = String::from_utf8_lossy(&output.stdout);
    if *home == *Path::new(area.trim_end()) {
        lane.home = home;
        return Ok(common);
    }
    Err(WorkerError::usage(format!(
        "identity-strength-insufficient: {} requires the loop home in the area of the entry service, found {}",
        lane.command,
        home.display()
    )))
}

fn run_one<H: Host>(host: &mut H, request: &CommandSpec) -> Result<Vec<u8>, WorkerError> {
    let label = &request.label;
    let output = host
        .run(request)
        .map_err(|failure| WorkerError::runtime(format!("{label}: {}", failure.detail)))?;
    if output.status == 0 {
        return Ok(output.stdout);
    }
    Err(WorkerError::runtime(format!(
        "{label} exited {}",
        output.status
    )))
}

/// Clone the hub, detach at the commit and name the commit that the clone holds.
fn clone_at<H: Host>(
    host: &mut H,
    git: &Path,
    placement: &Placement,
    hub: &Path,
    commit: &str,
) -> Result<String, WorkerError> {
    let clone = placement.clone_dir();
    let (git, hub, clone) = (text(git)?, text(hub)?, text(&clone)?);
    let account = format!("{}-{}", placement.loop_name, placement.lane);
    let email = format!("{account}@lanes.invalid");
    let steps: [(&str, &[&str]); 6] = [
        ("clone", &["clone", hub, clone]),
        ("checkout", &["-C", clone, "checkout", "--detach", commit]),
        (
            "config-name",
            &["-C", clone, "config", "user.name", &account],
        ),
        (
            "config-email",
            &["-C", clone, "config", "user.email", &email],
        ),
        (
            "config-signing",
            &["-C", clone, "config", "commit.gpgsign", "false"],
        ),
        (
            "remote-remove",
            &["-C", clone, "remote", "remove", "origin"],
        ),
    ];
    let request = |label, words: &[&str], io| {
        let words = std::iter::once(&git).chain(words);
        command(label, words.map(|word| String::from(*word)).collect(), io)
    };
    for (label, words) in steps {
        run_one(host, &request(label, words, IoMode::Inherit)?)?;
    }
    let head = run_one(
        host,
        &request(
            "rev-parse",
            &["-C", clone, "rev-parse", "HEAD"],
            IoMode::Capture,
        )?,
    )?;
    let head = String::from_utf8_lossy(&head).trim().to_owned();
    if head.is_empty() {
        return Err(WorkerError::runtime("rev-parse named no commit"));
    }
    Ok(head)
}

/// Remove a tree without following a link. A link in it is removed itself. A reparse point
/// that is no link ends the removal with its name.
fn remove_tree(parent: &Dir, name: &OsStr) -> Result<(), DirError> {
    let tree = match parent.open_dir(Path::new(name), Access::Read) {
        Ok(tree) => tree,
        Err(DirError::NotFound) => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in tree.read_dir()? {
        match entry.kind {
            EntryKind::Directory => remove_tree(&tree, &entry.name)?,
            EntryKind::File => tree.remove(&entry.name, Kind::File)?,
            EntryKind::Link => tree.remove_link(&entry.name)?,
        }
    }
    // A held directory cannot be removed.
    drop(tree);
    parent.remove(name, Kind::Directory)
}

/// Remove a failed preparation's tree and keep its row, which `close` releases.
fn unwind(placement: &Placement, failure: &WorkerError) -> WorkerError {
    let mut message = String::from(failure.message());
    let removed = match placement.home.below("worker-homes").open(Access::Write) {
        Ok(homes) => remove_tree(&homes, OsStr::new(&placement.lane)).map_err(AccessError::from),
        Err(AccessError::Dir(DirError::NotFound)) => Ok(()),
        Err(error) => Err(error),
    };
    if let Err(error) = removed {
        message.push_str("; the lane tree could not be removed: ");
        message.push_str(&detail(&error));
    }
    WorkerError::runtime(message)
}

fn prepare<H: Host, W: io::Write>(
    lane: &Lane<'_>,
    common: LoopPrincipals,
    action: &Action,
    host: &mut H,
    output: &mut W,
) -> Result<u8, WorkerError> {
    let Action::Prepare {
        commit, hub, brief, ..
    } = action
    else {
        return Err(WorkerError::usage(USAGE));
    };
    let git = program(
        &lane.command,
        lane.environment.git.as_deref(),
        "RUN_WORKER_GIT_BIN",
        "the absolute path of git.exe",
    )?;
    lane.settings("claude")?;
    let brief = fs::read_to_string(brief).map_err(|error| {
        WorkerError::refusal(format!("no brief: {} ({error})", brief.display()))
    })?;
    let workers = lane.workers()?;
    // The claim would leave its row behind.
    run_name(&lane.selected.name, lane.name, STAMP_FORM)?;
    let table_path = ensure_run_tree(&lane.home, &common)?;
    // Held to the end, so that no other command of this lane sees or removes half a tree.
    let _lifetime = TableLock::take_lifetime(&table_path, lane.name)?;
    refuse_kept_tree(&lane.placement(0))?;
    let claimed = table::claim_slot(&table_path, lane.name, |taken| {
        lowest_free_slot(workers, taken)
    })?;
    let placement = lane.placement(claimed.uid);
    let head = run_name(&lane.selected.name, lane.name, &claimed.claimed)
        .and_then(|run| lane.principals(common, &run))
        .and_then(|principals| {
            create_rows(&placement, &principals, &Stage::Prepare { brief })?;
            clone_at(host, git, &placement, hub, commit)
        })
        .map_err(|failure| unwind(&placement, &failure))?;
    let filled = table::fill_commit(&table_path, lane.name, &head)?;
    evidence(
        output,
        format_args!(
            "PREPARE loop={} lane={} slot={} commit={} clone={}",
            lane.selected.name,
            lane.name,
            filled.uid,
            filled.commit,
            placement.clone_dir().display()
        ),
    )?;
    Ok(0)
}

/// Refuse a tree without a row, because undoing a failed preparation would remove it.
fn refuse_kept_tree(placement: &Placement) -> Result<(), WorkerError> {
    let tree = placement.home.below(placement.lane_dir());
    let found = match tree.open(Access::Traverse) {
        Err(AccessError::Dir(DirError::NotFound)) => return Ok(()),
        found => found,
    };
    // The table decides about a lane that still has its row.
    if table::read_rows(&placement.table())?
        .iter()
        .any(|row| row.lane == placement.lane)
    {
        return Ok(());
    }
    let subject = format!("lane tree {}", tree.display());
    Err(WorkerError::refusal(match found {
        Ok(_) => format!("{subject} belongs to an earlier run"),
        Err(error) => format!("{subject}: {}", detail(&error)),
    }))
}

/// Require the Claude adapter, and the worker rubric in the loop's home.
fn require_files(lane: &Lane<'_>) -> Result<(), WorkerError> {
    let hook = &lane.environment.claude_hook;
    if !hook.is_absolute() || hook.to_str().is_none() {
        return Err(WorkerError::refusal(
            "RUN_WORKER_CLAUDE_HOOK_BIN must name an absolute UTF-8 path",
        ));
    }
    if !hook.is_file() {
        return Err(WorkerError::refusal(format!(
            "no Claude adapter: {}",
            hook.display()
        )));
    }
    let rubric = lane.home.below(lane.placement(0).rubric());
    rubric
        .open_file(Access::Traverse)
        .map(drop)
        .map_err(|error| {
            WorkerError::refusal(format!(
                "no worker rubric: {} ({})",
                rubric.display(),
                detail(&error)
            ))
        })
}

fn launch<H: Host, W: io::Write>(
    lane: &Lane<'_>,
    common: LoopPrincipals,
    action: &Action,
    host: &mut H,
    output: &mut W,
) -> Result<u8, WorkerError> {
    let Action::Launch {
        driver,
        estate,
        budget,
        model,
        effort,
        ..
    } = action
    else {
        return Err(WorkerError::usage(USAGE));
    };
    let environment = lane.environment;
    let settings = lane.settings(driver)?;
    lane.workers()?;
    let hook = &environment.claude_hook;
    require_files(lane)?;
    // An empty folder would put relative places into the worker's search path.
    if !environment.system_root.is_absolute() {
        return Err(WorkerError::host_unsupported(
            &lane.command,
            "the name of the system folder",
        ));
    }
    let charter = read_charter(estate)?;
    // A launch that is refused after its start stamp could not be repeated.
    host.sign_in()?;
    let _lifetime = TableLock::take_lifetime(&lane.table(), lane.name)?;
    let prepared = lane.launchable_row()?;
    let placement = lane.placement(prepared.uid);
    let run = run_name(&lane.selected.name, lane.name, &prepared.claimed)?;
    let principals = lane.principals(common, &run)?;
    verify_prepared(&placement, &principals)?;
    let started = utc_stamp(environment.now);
    let rows = Stage::Launch {
        estate: estate.clone(),
        charter,
        claude_hook: hook.clone(),
        record: LaunchEnv {
            driver: driver.clone(),
            model: model.clone(),
            effort: effort.clone(),
            budget: *budget,
            started: started.clone(),
        },
    };
    // A path that the rows cannot carry is refused before the profile and the start stamp.
    layout_plan(&placement, &rows)?;
    let variables = settings
        .environment()
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect::<Vec<_>>();
    let mut readable = vec![hook.clone(), placement.rubric()];
    readable.extend(
        settings
            .backend_argv
            .get(driver)
            .and_then(|argv| argv.first())
            .map(PathBuf::from),
    );
    let tools = environment
        .git
        .iter()
        .filter_map(|git| git.parent())
        .map(Path::to_path_buf)
        .collect::<Vec<_>>();
    let admitted = host.admit(&WorkerStart {
        placement: &placement,
        run: &run,
        driver: &settings.driver_argv,
        readable: &readable,
        tools: &tools,
        system_root: &environment.system_root,
        settings: &variables,
        model,
        effort,
        budget: *budget,
        term: &environment.term,
        lang: &environment.lang,
        // No setting opens the network to a worker.
        open_network: false,
    })?;
    table::fill_launch(&lane.table(), lane.name, driver, &started)?;
    create_rows(&placement, &principals, &rows)?;
    evidence(
        output,
        format_args!(
            "LAUNCH loop={} lane={} slot={} run={} driver={driver} started={started}",
            lane.selected.name,
            lane.name,
            placement.slot,
            placement.run_dir().display()
        ),
    )?;
    let code = supervise(&placement, &principals, *budget, admitted, host)?;
    Ok(u8::from(code != 0))
}

/// Run the worker to its own end, with its writable directories held meanwhile.
fn supervise<H: Host>(
    placement: &Placement,
    principals: &Principals,
    budget: u64,
    admitted: H::Start,
    host: &mut H,
) -> Result<u32, WorkerError> {
    let _held = hold_writable(placement)?;
    let (relayed, finished) = mpsc::channel();
    let mut notice = Ok(());
    let code = host.drive(admitted, &mut |unit| {
        record_child(placement, unit)?;
        relay(unit.stdout.take(), io::stdout(), &relayed);
        relay(unit.stderr.take(), io::stderr(), &relayed);
        if let Wait::Exited(code) = wait(unit, Some(Duration::from_secs(budget)))? {
            return Ok(code);
        }
        // The worker runs on. A notice that cannot be written is reported after its end.
        notice = write_notice(placement, principals, unit, budget);
        loop {
            if let Wait::Exited(code) = wait(unit, None)? {
                return Ok(code);
            }
        }
    })?;
    drop(relayed);
    // Nothing is ever sent: the channel closes with the last relay.
    let _closed = finished.recv_timeout(SETTLE);
    notice.map(|()| code)
}

fn wait(unit: &Unit, limit: Option<Duration>) -> Result<Wait, WorkerError> {
    unit.wait(limit)
        .map_err(|error| WorkerError::runtime(format!("worker wait: {}", detail(&error))))
}

/// Hold every directory that the worker writes, so that it can neither move nor replace
/// one of them.
fn hold_writable(placement: &Placement) -> Result<Vec<Dir>, WorkerError> {
    HARNESS_CHILDREN
        .iter()
        .map(|child| placement.worker_home().join(child).components().collect())
        .chain([placement.clone_dir(), placement.run_dir()])
        .map(|path: PathBuf| {
            placement
                .home
                .below(&path)
                .open(Access::Traverse)
                .map_err(|error| access_failure(&format!("worker tree {}", path.display()), &error))
        })
        .collect()
}

/// Name the monitor, the child and the child's creation stamp in the monitor's lock.
fn record_child(placement: &Placement, unit: &Unit) -> Result<(), WorkerError> {
    let subject = format!("monitor lock {}", placement.lock().display());
    let record = format!(
        "{}\n{}\n{}\n",
        std::process::id(),
        unit.process_id(),
        unit.stamp().as_raw()
    );
    placement
        .home
        .below(placement.lock())
        .open_file(Access::Write)
        .map_err(|error| access_failure(&subject, &error))?
        .write_all(record.as_bytes())
        .map_err(|error| WorkerError::runtime(format!("{subject}: {error}")))
}

/// Copy one output of the worker to a stream of this process.
///
/// The copy goes to a duplicate, because the caller holds the stream's lock. When the
/// stream takes nothing more, the pipe is still emptied: a full one would stop the worker.
fn relay(source: Option<File>, target: impl AsHandle, relayed: &mpsc::Sender<()>) {
    let target = target.as_handle().try_clone_to_owned().map(File::from);
    let relayed = relayed.clone();
    if let Some(mut source) = source {
        std::thread::spawn(move || {
            if !target.is_ok_and(|mut target| io::copy(&mut source, &mut target).is_ok()) {
                drop(io::copy(&mut source, &mut io::sink()));
            }
            drop(relayed);
        });
    }
}

/// Publish the budget notice in the run directory, where the worker may have used its names.
///
/// A program that holds the new file or an earlier one of this name delays the notice, and
/// with it the monitor's look at the worker's end. Each step waits [`HELD_WAIT`] and its last
/// try at most, about twelve seconds: the replacement alone outside of an area, and in an
/// area the move from `runs` before it as well, about 24 seconds together.
fn write_notice(
    placement: &Placement,
    principals: &Principals,
    unit: &Unit,
    budget: u64,
) -> Result<(), WorkerError> {
    let subject = "budget notice";
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let bytes = format!(
        "lane={}\nslot={}\nchild={}\nbudget={budget}\nstate=over-budget\naction=notify\nobserved={}\n",
        placement.lane,
        placement.slot,
        unit.process_id(),
        utc_stamp(now)
    );
    let run = placement
        .home
        .below(placement.run_dir())
        .open(Access::Write)
        .map_err(|error| access_failure(subject, &error))?;
    let staged = OsStr::new(NOTICE_NEXT);
    match run.remove(staged, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(dir_failure(subject, &error)),
    }
    if let Some(mark) = placement.home.mark() {
        stage_notice_in_area(placement, &run, mark, bytes.as_bytes(), subject)?;
    } else {
        let rule = AccessPolicy::owner_and_readers(
            principals.common.owner.clone(),
            principals.common.loop_members.clone(),
        );
        stage(&run, staged, bytes.as_bytes(), &rule)
            .map_err(|error| publish_failure(subject, &error))?;
    }
    repeat_while_busy(HELD_WAIT, || {
        publish(&run, staged, OsStr::new(NOTICE), Existing::Replace, false)
    })
    .map(|_durability| ())
    .map_err(|error| publish_failure(subject, &error))
}

/// Stage the notice with the rule of the area and no entry of the worker.
///
/// The run directory passes the running worker's right to write on to every new file. The
/// notice is therefore made in `runs`, which passes on the rule of the area alone, and keeps
/// that rule when it moves.
fn stage_notice_in_area(
    placement: &Placement,
    run: &Dir,
    mark: &Principal,
    bytes: &[u8],
    subject: &str,
) -> Result<(), WorkerError> {
    let runs = placement
        .home
        .below("runs")
        .open(Access::Write)
        .map_err(|error| access_failure(subject, &error))?;
    let name = format!(".notice-{}.next", placement.lane);
    let name = OsStr::new(&name);
    match runs.remove(name, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(dir_failure(subject, &error)),
    }
    stage_in_area(&runs, name, bytes, mark, None, subject)?;
    let made = runs
        .open_file(Path::new(name), Access::Traverse)
        .map_err(PublishError::from)
        .and_then(|file| Ok(identity(file.as_handle())?));
    let next = OsStr::new(NOTICE_NEXT);
    made.and_then(|made| {
        repeat_while_busy(HELD_WAIT, || {
            move_between(&runs, name, made, None, run, next, false)
        })
    })
    .map(|_durability| ())
    .map_err(|error| publish_failure(subject, &error))
}

/// The budget and start instant that `launch` recorded in the run directory.
fn launch_record(run_dir: &Place) -> Result<(u64, String), WorkerError> {
    let path = run_dir.below("launch.env");
    let source = path
        .read_text(&format!("launch record {}", path.display()))
        .map_err(|failure| match failure.status() {
            1 => WorkerError::refusal(failure.message()),
            _ => failure,
        })?
        .ok_or_else(|| WorkerError::refusal(format!("no launch record: {}", path.display())))?;
    let field = |key: &str| {
        source
            .lines()
            .find_map(|line| line.strip_prefix(key).map(str::trim))
    };
    let budget = field("BUDGET=")
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| {
            WorkerError::refusal(format!("launch record names no budget: {}", path.display()))
        })?;
    let started = field("STARTED=")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            WorkerError::refusal(format!("launch record names no start: {}", path.display()))
        })?;
    Ok((budget, started.to_owned()))
}

fn watch<W: io::Write>(
    lane: &Lane<'_>,
    action: &Action,
    output: &mut W,
) -> Result<u8, WorkerError> {
    let Action::Watch { stall, budget, .. } = action else {
        return Err(WorkerError::usage(USAGE));
    };
    let row = lane.row()?;
    let placement = lane.placement(row.uid);
    let (recorded, started) = launch_record(&placement.home.below(placement.run_dir()))?;
    let epoch = epoch_from_stamp(&started).ok_or_else(|| {
        WorkerError::refusal(format!(
            "launch record names an unreadable start: {started}"
        ))
    })?;
    let outcome = watch_outcome(
        &placement,
        Duration::from_secs(*stall),
        Duration::from_secs(budget.unwrap_or(recorded)),
        Duration::from_secs(lane.environment.now.saturating_sub(epoch)),
    )?;
    evidence(
        output,
        format_args!(
            "WATCH {} loop={} lane={} slot={} {}",
            outcome.word(),
            lane.selected.name,
            lane.name,
            row.uid,
            outcome.detail()
        ),
    )?;
    Ok(outcome.status())
}

fn watch_outcome(
    placement: &Placement,
    stall: Duration,
    budget: Duration,
    already: Duration,
) -> Result<Outcome, WorkerError> {
    let run_dir = placement.home.below(placement.run_dir());
    let child = lock_child(&placement.home.below(placement.lock()))?;
    let started = Instant::now();
    let mut growth = Instant::now();
    let mut size = 0;
    loop {
        // Windows has no process folder; the child is judged by its number and stamp.
        let instant = snapshot(&run_dir, 0, Path::new(""), child)?;
        if instant.events_size != size {
            size = instant.events_size;
            growth = Instant::now();
        }
        if let Some(outcome) = evaluate(
            &instant,
            already + started.elapsed(),
            growth.elapsed(),
            stall,
            budget,
        ) {
            return Ok(outcome);
        }
        std::thread::sleep(POLL);
    }
}

/// Repeat a step until the deadline while its failure can pass with an ending process.
fn outlast<T, E>(
    deadline: Instant,
    can_pass: impl Fn(&E) -> bool,
    mut step: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    loop {
        match step() {
            Err(error) if can_pass(&error) && Instant::now() < deadline => {
                std::thread::sleep(ENDING_POLL);
            }
            settled => return settled,
        }
    }
}

/// Give a directory of the lane the run's name beside its place, which another run then
/// takes. The run's name is never issued again, and so is the identity in the rules below.
/// The host refuses the move while a process holds the directory or anything below it.
fn retain(parent: &Place, name: &str, run: &str, deadline: Instant) -> Result<(), WorkerError> {
    let subject = format!("retired directory {}", parent.join(name).display());
    let held = match parent.open(Access::Write) {
        Ok(held) => held,
        Err(AccessError::Dir(DirError::NotFound)) => return Ok(()),
        Err(error) => return Err(access_failure(&subject, &error)),
    };
    let (name, run_name) = (OsStr::new(name), OsStr::new(run));
    let moved = outlast(
        deadline,
        |error| matches!(error, PublishError::Busy { .. }),
        || publish(&held, name, run_name, Existing::Refuse, true),
    );
    match moved {
        // An interrupted close already moved it, or it never existed.
        Ok(_) | Err(PublishError::Dir(DirError::NotFound)) => Ok(()),
        Err(PublishError::Exists) => Err(WorkerError::refusal(format!(
            "changed-source: {subject} and its retained copy {run} both exist"
        ))),
        Err(error) => Err(publish_failure(&subject, &error)),
    }
}

/// Retire a quiet worker. Each step can be repeated, and the row goes last, so an
/// interrupted close is called again.
///
/// The lock file names the first process alone. Descendants that a dead launcher left
/// ending show themselves by what they hold: the moves and the removal of the profile are
/// repeated for up to [`ENDING`] together. A writer that outlived its entry in no unit, as one
/// that a broker started, shows itself in the same way. A process that holds neither the
/// directories, a file in them nor the profile is not noticed, so no content is removed. A
/// list of descendants in the lock file would miss every one that started after its last
/// entry.
///
/// A removal of the profile that succeeds after a failed attempt proves neither the end of
/// the holder nor the complete removal: the host can stop part-way at an open file, and an
/// absent profile counts as removed. The row then goes although something can be left.
///
/// The grants of a launcher that was ended stay on the driver and the listed files. Changes
/// to access lists are ordered by a lock of the platform layer, which offers no withdrawal
/// for a run without its unit. The entries name a run whose name is never issued again.
fn close<H: Host, W: io::Write>(
    lane: &Lane<'_>,
    host: &mut H,
    output: &mut W,
) -> Result<u8, WorkerError> {
    let _lifetime = TableLock::take_lifetime(&lane.table(), lane.name)?;
    let row = lane.row()?;
    let placement = lane.placement(row.uid);
    if let Some(child) = lock_child(&lane.home.below(placement.lock()))?
        && child_state(Path::new(""), child) == Child::Alive
    {
        return Err(WorkerError::refusal(format!(
            "worker process {} of lane {} is still running",
            child.0, lane.name
        )));
    }
    let run = run_name(&lane.selected.name, lane.name, &row.claimed)?;
    let profile = profile_name(&lane.selected.name, Role::Run(&run))
        .map_err(|error| identity_failure(&lane.command, &error))?;
    let deadline = Instant::now() + ENDING;
    let home = &lane.home;
    retain(&home.below("worker-homes"), lane.name, &run, deadline)?;
    retain(&home.below("runs"), &row.uid.to_string(), &run, deadline)?;
    // The host does not say whether an open file stopped the removal, nor what a failed
    // attempt left.
    outlast(deadline, |_| true, || host.release(&profile))?;
    table::remove_row(&lane.table(), lane.name)?;
    evidence(
        output,
        format_args!(
            "CLOSE loop={} lane={} slot={} mail=none slot=released",
            lane.selected.name, lane.name, row.uid
        ),
    )?;
    Ok(0)
}

fn evidence<W: io::Write>(
    output: &mut W,
    line: std::fmt::Arguments<'_>,
) -> Result<(), WorkerError> {
    writeln!(output, "{line}")
        .map_err(|error| WorkerError::runtime(format!("output failure: {error}")))
}

/// Execute one parsed command line. `arguments` are the words that it was parsed from, and
/// `entered` tells whether this process is the copy inside the loop.
///
/// # Errors
///
/// Returns the refusal or runtime failure that the command decided.
pub fn execute<H: Host, W: io::Write>(
    invocation: &Invocation,
    arguments: &[OsString],
    entered: bool,
    environment: &Environment,
    host: &mut H,
    output: &mut W,
) -> Result<u8, WorkerError> {
    let action = &invocation.action;
    let mut lane = Lane::select(environment, action)?;
    match action {
        Action::Watch { .. } if lane.selected.boundary != Boundary::EntryService => {
            return watch(&lane, action, output);
        }
        _ if !entered => return enter(&lane, arguments, host),
        _ => {}
    }
    let common = enter_area(&mut lane, host)?;
    match action {
        Action::Watch { .. } => watch(&lane, action, output),
        Action::Prepare { .. } => prepare(&lane, common, action, host, output),
        Action::Launch { .. } => launch(&lane, common, action, host, output),
        Action::Close { .. } => close(&lane, host, output),
    }
}
