//! Windows siblings of the gateway's private state, service lock and stop watch.

use std::error::Error;
use std::fs;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::OnceLock;
use std::time::Duration;

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, verify_only_trusted_can_replace,
    verify_only_trusted_inherit,
};
use superloop_cli_common::platform::console::{ConsoleError, ConsoleStop, StopReason};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind, Kind, identity};
use superloop_cli_common::platform::identity::{IdentityError, Principal, owner_and_host};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::publish::{Existing, publish, repeat_while_busy, stage};
use superloop_cli_common::platform::unit::{StopSignal, UnitError};

use super::unsupported;
use crate::channel::is_commit_conflict;
use crate::gateway::{Gateway, GatewayError};
use crate::types::ServeStopReason;

const STATE_ROOT: &str = "a link-free directory below a folder of a local NTFS drive, with access rules that let only its owner, SYSTEM and administrators change it and its layout";
const STATE_HEIRS: &str = "a directory whose access rule, like that of each folder directly in it, has entries that pass on to new files and folders";
const WORKTREE: &str = "a link-free worktree below a folder of a local NTFS drive";
const STOP_EVENTS: &str = "accepted console stop events";
/// Lock file of the service and the migration. A Windows directory cannot be locked.
const SERVICE_LOCK_FILE: &str = "service.lock";
/// The host releases the lock of an ended process without naming a time.
const SERVICE_LOCK_WAIT: Duration = Duration::from_secs(1);

/// How long the replacement of a state or worker file waits for the end of a hold.
///
/// The host's own process can hold a file that was published shortly before, in the measured
/// cases from seven seconds to many minutes, so a long hold still ends in a failure. The wait
/// stays bounded because it delays a stop and the other lanes. It applies to each file, and the
/// last attempt can begin as it ends.
///
/// The wait does not keep a heartbeat fresh. A heartbeat counts as stale after two intervals,
/// ten seconds by default, and one interval has passed when its replacement begins. A hold of
/// more than about five seconds therefore lets a living service be judged dead for some seconds,
/// during the wait and again before the next heartbeat, because the time in a heartbeat is that
/// of the first attempt. A shorter wait would end the service instead.
pub const HOLD_LIMIT: Duration = Duration::from_secs(10);

/// The stop paths, taken once for the process.
///
/// They are never given back: while a console closes, the host ends the process as soon as
/// the console signals are free. The end of the process itself is therefore the end of the
/// cleanup.
static STOP_WATCH: OnceLock<StopWatch> = OnceLock::new();

/// The event of a supervising unit and the signals of the own console. One of them exists.
#[derive(Debug)]
pub struct StopWatch {
    event: Option<StopSignal>,
    console: Option<ConsoleStop>,
}

fn io_failure(operation: &'static str, error: impl Error + Send + Sync + 'static) -> GatewayError {
    GatewayError::io(operation, io::Error::other(error))
}

/// Mode 0700 for the state root, and the same rule for all that is created below it.
fn private_policy() -> Result<AccessPolicy, IdentityError> {
    Ok(AccessPolicy::owner_only(Principal::current()?))
}

/// Name the property that a directory lacks; other failures stay host errors.
fn refusal(error: AccessError, command: &'static str, property: &'static str) -> GatewayError {
    match error {
        AccessError::UntrustedReplacer { .. }
        | AccessError::Dir(
            DirError::PathForm
            | DirError::StorageUnsupported(_)
            | DirError::LinkRefused(_)
            | DirError::NameRefused(_),
        ) => unsupported(command, property),
        other => io_failure("hold_directory", other),
    }
}

/// Name a state root that cannot carry the trust core.
fn state_refusal(error: AccessError) -> GatewayError {
    match error {
        // Such a rule can be private, so the text about foreign rights would mislead.
        AccessError::NothingInherited => unsupported("gateway state", STATE_HEIRS),
        other => refusal(other, "gateway state", STATE_ROOT),
    }
}

fn absolute(path: &Path) -> Result<PathBuf, GatewayError> {
    std::path::absolute(path).map_err(|source| GatewayError::io("resolve_state_directory", source))
}

/// Refuse a folder that another account can change, or that lets it change what is created in
/// the folder later. A folder that passes no rule on is refused as well.
fn verify_closed(folder: &Dir) -> Result<(), AccessError> {
    let trusted = owner_and_host()?;
    verify_only_trusted_can_replace(folder.as_handle(), &trusted)?;
    verify_only_trusted_inherit(folder.as_handle(), Kind::File, &trusted)?;
    verify_only_trusted_inherit(folder.as_handle(), Kind::Directory, &trusted)
}

/// Hold an existing state root after checking its own rule.
///
/// The folders above are not judged: whoever may delete children there can replace the root.
fn open_state_root(path: &Path) -> Result<Dir, AccessError> {
    let root = Dir::open_root(path)?;
    verify_closed(&root)?;
    Ok(root)
}

/// Check the rule of every folder directly in the root, and of the lock file.
///
/// # Errors
///
/// The refusals of [`admit_state_root`], or the host's failure.
pub fn verify_layout(root: &Dir) -> Result<(), GatewayError> {
    layout_verdict(root).map_err(state_refusal)
}

fn layout_verdict(root: &Dir) -> Result<(), AccessError> {
    for entry in root.read_dir()? {
        let name = Path::new(&entry.name);
        let verdict = match entry.kind {
            EntryKind::File if !entry.name.eq_ignore_ascii_case(SERVICE_LOCK_FILE) => continue,
            EntryKind::File => root
                .open_file(name, Access::Traverse)
                .map_err(AccessError::from)
                .and_then(|file| {
                    verify_only_trusted_can_replace(file.as_handle(), &owner_and_host()?)
                }),
            // Opening a link refuses it.
            EntryKind::Directory | EntryKind::Link => root
                .open_dir(name, Access::Traverse)
                .map_err(AccessError::from)
                .and_then(|folder| verify_closed(&folder)),
        };
        match verdict {
            // The entry went after the listing.
            Err(AccessError::Dir(DirError::NotFound)) => {}
            verdict => verdict?,
        }
    }
    Ok(())
}

/// Check the state root and its layout for a reader. An absent root is admitted and stays
/// absent.
///
/// # Errors
///
/// Names the required property when the rule of the root, of a folder directly in it or of
/// the lock file lets another account change it, when such a folder passes that right or no
/// rule at all on to new children, when a link leads to the root or lies directly in it, or
/// when its volume is unsupported.
pub fn admit_state_root(path: &Path) -> Result<(), GatewayError> {
    match open_state_root(&absolute(path)?).and_then(|root| layout_verdict(&root)) {
        Err(AccessError::Dir(DirError::NotFound)) => Ok(()),
        verdict => verdict.map_err(state_refusal),
    }
}

/// Hold the state root for a writer, creating it with its private rule when absent.
///
/// The rule passes to everything that is created below. Missing folders above the root
/// take the rule of their own parent, because other programs share them.
///
/// # Errors
///
/// The refusals of [`admit_state_root`], or the host's failure.
pub fn prepare_state_root(path: &Path) -> Result<Dir, GatewayError> {
    let path = absolute(path)?;
    match open_state_root(&path) {
        Err(AccessError::Dir(DirError::NotFound)) => {}
        opened => return opened.map_err(state_refusal),
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(unsupported("gateway state", STATE_ROOT));
    };
    fs::create_dir_all(parent).map_err(|source| GatewayError::io("create_state_layout", source))?;
    let created = || {
        create_dir_with(
            &Dir::open_root(parent)?,
            name,
            &private_policy()?.for_subtree(),
        )
    };
    match created() {
        // Another gateway process created the root between the two opens.
        Err(AccessError::Dir(DirError::AlreadyExists)) => open_state_root(&path),
        created => created,
    }
    .map_err(state_refusal)
}

/// Whether the state root lies in the worktree, as the host compares paths.
///
/// The text comparison ignores letter case and the verbatim prefix. An existing worktree is
/// also compared as an open directory, see [`holds_state`].
///
/// # Errors
///
/// The refusals of [`holds_state`].
pub fn state_is_inside(state: &Path, worktree: &Path) -> Result<bool, GatewayError> {
    let folded = |path: &Path| {
        path.components()
            .map(|component| match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        char::from(drive.to_ascii_uppercase()).to_string()
                    }
                    _ => prefix.as_os_str().to_string_lossy().to_uppercase(),
                },
                other => other.as_os_str().to_string_lossy().to_uppercase(),
            })
            .collect::<Vec<_>>()
    };
    if folded(state).starts_with(&folded(worktree)) {
        return Ok(true);
    }
    holds_state(worktree, state)
}

/// Whether the state root or a folder above it is the same open directory as the worktree.
///
/// This also finds a short name. An absent worktree holds nothing.
///
/// # Errors
///
/// Refuses a worktree behind a link, a substituted drive or a network path, because the
/// state could lie in it unseen. A state root of that kind is refused as well.
pub fn holds_state(worktree: &Path, state: &Path) -> Result<bool, GatewayError> {
    let found = |path: &Path| match Dir::open_root_with(path, Access::Traverse) {
        Err(DirError::NotFound) => Ok(None),
        opened => {
            let folder = opened?;
            Ok::<_, AccessError>(Some((identity(folder.as_handle())?, folder)))
        }
    };
    // The worktree stays open, because its identity can be reused after a deletion.
    let Some((expected, _worktree)) =
        found(worktree).map_err(|error| refusal(error, "register", WORKTREE))?
    else {
        return Ok(false);
    };
    // A drive root has no parent. The open above has refused it as a worktree.
    for folder in state.ancestors().filter(|path| path.parent().is_some()) {
        if found(folder)
            .map_err(state_refusal)?
            .is_some_and(|(identity, _)| identity == expected)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Replace a state file by its finished sibling.
///
/// A program that holds the old file without sharing deletion, such as a scanner, or the host
/// itself delays the replacement, which is repeated for [`HOLD_LIMIT`]. After that the old file
/// stays complete and the caller removes the sibling. Whoever replaces a file of a lane holds
/// that lane's lock meanwhile, so a late replacement overwrites nothing newer.
pub fn replace_state_file(staged: &Path, target: &Path) -> io::Result<()> {
    let (Some(parent), Some(staged), Some(target)) =
        (target.parent(), staged.file_name(), target.file_name())
    else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    let directory = Dir::open_root(&std::path::absolute(parent)?).map_err(io::Error::other)?;
    repeat_while_busy(HOLD_LIMIT, || {
        publish(&directory, staged, target, Existing::Replace, false)
    })
    .map(drop)
    .map_err(io::Error::other)
}

/// Move a migrated proposal body into recovery.
///
/// A move would keep the rule of the source and every handle that is open on it. Recovery
/// therefore receives a finished copy that is private from its first moment and whose
/// write-through was requested, and the source goes last. An interruption between the two
/// leaves both, which the next migration compares.
pub fn retire_proposal(source: &Path, target: &Path) -> Result<(), GatewayError> {
    const OPERATION: &str = "retire_migrated_proposal";
    let (Some(parent), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(GatewayError::CorruptState("proposal_path"));
    };
    let body =
        fs::read(source).map_err(|error| GatewayError::io("read_migrating_proposal", error))?;
    let recovery =
        Dir::open_root(&absolute(parent)?).map_err(|error| io_failure(OPERATION, error))?;
    let policy = private_policy().map_err(|error| io_failure(OPERATION, error))?;
    let mut staged = name.to_owned();
    staged.push(format!(".{}.tmp", std::process::id()));
    stage(&recovery, &staged, &body, &policy).map_err(|error| io_failure(OPERATION, error))?;
    if let Err(error) = publish(&recovery, &staged, name, Existing::Refuse, true) {
        drop(recovery.remove(&staged, Kind::File));
        return Err(io_failure(OPERATION, error));
    }
    fs::remove_file(source).map_err(|error| GatewayError::io(OPERATION, error))
}

/// Take the stop event that a supervising unit passes to the service, and the signals of the
/// console that the process is attached to.
///
/// A requested stop stays requested. A later generation of the same process therefore stops
/// at its first check.
///
/// # Errors
///
/// The errors of [`stop_watch`], or an event that cannot be taken.
pub fn install_signal_watch() -> Result<(), GatewayError> {
    if STOP_WATCH.get().is_some() {
        return Ok(());
    }
    let event = StopSignal::from_environment()
        .map_err(|error| io_failure("install_signal_watch", error))?;
    let watch = stop_watch(event, ConsoleStop::install())?;
    STOP_WATCH.get_or_init(|| watch);
    Ok(())
}

/// Join the stop paths that the start of this process has.
///
/// # Errors
///
/// Refuses a process with neither an event nor a console: no stop would reach the loop, and a
/// forced end leaves a running heartbeat. Console signals that exist and cannot be taken are
/// a failure, also beside an event.
pub fn stop_watch(
    event: Option<StopSignal>,
    console: Result<ConsoleStop, ConsoleError>,
) -> Result<StopWatch, GatewayError> {
    let console = match console {
        Ok(console) => Some(console),
        Err(ConsoleError::NoConsole) if event.is_some() => None,
        Err(ConsoleError::NoConsole) => return Err(unsupported("serve", STOP_EVENTS)),
        Err(error) => return Err(io_failure("install_signal_watch", error)),
    };
    Ok(StopWatch { event, console })
}

/// The stop reason of a requested stop.
///
/// # Errors
///
/// The failure of [`stop_reason`].
pub fn observed_termination_signal() -> Result<Option<ServeStopReason>, GatewayError> {
    let Some(StopWatch { event, console }) = STOP_WATCH.get() else {
        return Ok(None);
    };
    stop_reason(
        event
            .as_ref()
            .map_or(Ok(false), |event| event.wait(Duration::ZERO)),
        console
            .as_ref()
            .map_or(Ok(None), |console| console.wait(Duration::ZERO)),
    )
}

/// Judge one look at the stop event and at the console.
///
/// # Errors
///
/// A path that cannot be read is no longer a stop path. The service ends with this error,
/// because a stop reason would claim a request that nobody made.
pub fn stop_reason(
    requested: Result<bool, UnitError>,
    signalled: Result<Option<StopReason>, ConsoleError>,
) -> Result<Option<ServeStopReason>, GatewayError> {
    if requested.map_err(|error| io_failure("read_stop_event", error))? {
        return Ok(Some(ServeStopReason::SignalTerminate));
    }
    let signalled = signalled.map_err(|error| io_failure("read_console_stop", error))?;
    Ok(signalled.map(|reason| match reason {
        StopReason::Interrupt => ServeStopReason::SignalInterrupt,
        StopReason::Close => ServeStopReason::SignalHangup,
        // Ctrl+Break, and every request that the layer may add.
        _ => ServeStopReason::SignalTerminate,
    }))
}

impl Gateway {
    /// The path whose bytes identify this gateway in the request journal.
    ///
    /// Several spellings name one directory, so the host names the held one. An absent root
    /// is created first, because only an existing directory has that name.
    pub(crate) fn identity_path(&self) -> Result<PathBuf, GatewayError> {
        prepare_state_root(&self.absolute_state_dir()?)?
            .current_path()
            .map_err(|error| io_failure("name_state_directory", error))
    }

    /// Require that the request helper can change the journal, before a command has an effect.
    ///
    /// A preview succeeds on a host that refuses every change, so the query is a commit. It
    /// expects a stored state of a proposal that cannot exist. A helper that reaches the journal
    /// answers with a conflict and changes no request; its lock files can appear, as for every
    /// commit. The proposal belongs to no real gateway, because naming this one creates an absent
    /// state root.
    ///
    /// # Errors
    ///
    /// Every failure except that conflict: the host refusal of the request helper, but also a
    /// helper that does not start or does not accept the query, because neither shows that a
    /// change can succeed.
    pub(crate) fn admit_request_journal(&self) -> Result<(), GatewayError> {
        let absent = request_core::request_id(b"");
        let input = serde_json::json!({
            "schema":1,"scope":{"kinds":["gateway-proposal"],"operations":["file"]},
            "preimages":[{"id":absent,"token":absent}],"records":[],"document":null,"id":null,
            "pending":false,"now_ns":0,"publication":null
        });
        match self.request_channel().and_then(|channel| {
            channel.call(
                "--owner-scoped-commit",
                "file",
                channel.loop_name(),
                Some(&input),
            )
        }) {
            Err(error) if !is_commit_conflict(&error) => Err(error),
            _ => Ok(()),
        }
    }

    /// Exclude a second service and a migration by a lock file in the state root.
    ///
    /// The lock file stays after the release. While it is held, neither it nor the root
    /// can be renamed or removed.
    pub(crate) fn service_guard(&self) -> Result<FileLock, GatewayError> {
        self.ensure_layout()?;
        let root = prepare_state_root(&self.absolute_state_dir()?)?;
        FileLock::acquire(
            &root,
            SERVICE_LOCK_FILE.as_ref(),
            LockMode::Exclusive,
            SERVICE_LOCK_WAIT,
        )
        .map_err(|error| match error {
            LockError::Timeout(_) => GatewayError::RequestChannel(format!(
                "gateway service or migration is active: {error}"
            )),
            other => io_failure("open_service_guard", other),
        })
    }
}
