//! Windows sibling of the owner-side credential authority: the Codex sign-in source,
//! its renewal under the loop's lock and the access-only projection.
//!
//! The owner's private rule takes the place of mode 0600 and 0700. The renewing secret
//! stays in the source: it reaches the token client on its standard input only, and no
//! argument, environment entry or error text carries it. A renewal and the entry into
//! a run home are requested to be written through; a power loss is not measured.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::process::ExitStatus;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;
use superloop_cli_common::platform::access::AccessPolicy;
use superloop_cli_common::platform::dir::{Access, FileIdentity, Kind, identity};
use superloop_cli_common::platform::process::{random_bytes, windows_directory};
use superloop_cli_common::platform::publish::{Existing, PublishError, stage};

use crate::account::Account;
use crate::error::LaneError;
use crate::held::{
    DRIVEN_HOLD_LIMIT, HeldDir, HeldLock, LockError, LockFile, LockMode, current_owner, dir_error,
    exists_no_follow, host_error, open_child, publish_waiting, within_hold_limit,
};
use crate::host_refusal::detail;
use crate::pinned::{hold_directory, owner_executable, private_policy, read_held};
use crate::route_child::{RouteChild, RouteCommand, RouteOutput};
use crate::settings::BoxBackend;

#[path = "credential/form.rs"]
mod form;

#[path = "credential_windows/claude.rs"]
mod claude;
#[path = "credential_windows/door.rs"]
mod door;

pub(crate) use claude::project_host_sign_in;
pub use claude::{claude_provider, publish_claude_worker, withdraw_worker_projection};
#[cfg(test)]
pub(crate) use door::answers;
pub(crate) use door::{ServiceQuestion, ask_service, misnamed, require_service};
pub use door::{publish_door_under_lock, receive_door_sign_in};
pub use form::DoorAuthority;
#[cfg(test)]
pub(crate) use form::fixtures::claude_document;
pub(crate) use form::sign_in_dir;
use form::{
    AUTH_ENDPOINT, MAX_AUTH_BYTES, MAX_RESPONSE_BYTES, REQUEST_SECONDS, Source, client_arguments,
    door_authority_under_lock, failure, now_seconds, refresh_if_due,
};

const LOCK_FILE: &str = ".refresh.lock";
/// Pause between two looks at a held lock or a silent client.
const TICK: Duration = Duration::from_millis(10);
/// Time beyond its own limit after which a client without a caller's deadline is ended.
const CLIENT_GRACE: Duration = Duration::from_secs(5);
/// Longest wait without a caller's deadline for a program that holds the source.
const HOLDER_WAIT: Duration = Duration::from_secs(30);

/// What tells one state of the owner file from another.
///
/// Nobody keeps the file open between two looks, so size and change time stand beside
/// an identity that the host may give to a later file.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    identity: FileIdentity,
    size: u64,
    modified: SystemTime,
}

impl FileStamp {
    fn of(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            identity: identity(file.as_handle()).map_err(host_error)?,
            size: metadata.len(),
            modified: metadata.modified()?,
        })
    }
}

/// Hold a directory whose complete rule lists the owner alone, below folders that only
/// the owner, the host and its administrators can replace.
fn open_dir(path: &Path) -> Result<HeldDir, LaneError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(OsStr::to_str))
    else {
        return Err(failure("credential-path", "directory name is absent"));
    };
    let parent = hold_directory(parent, Account::Owner)?;
    current_owner()
        .and_then(|owner| open_child(&parent, name, &owner))
        .map_err(|error| failure("credential-path", format!("{}: {error}", path.display())))
}

fn read_source(owner_home: &Path, loop_name: &str) -> Result<Source, LaneError> {
    let dir = open_dir(&sign_in_dir(owner_home, loop_name))?;
    let (document, stamp) = read_owner_file(&dir, "auth.json")?;
    let mut source = Source::parse(document)?;
    source.stamp = Some(stamp);
    Ok(source)
}

/// Read a file that carries exactly the owner's private rule and one name.
///
/// A file that a vendor program created carries an inherited rule and is refused; the
/// set-up of the sign-in gives it the private rule, which a rewrite in place keeps.
fn read_owner_file(dir: &HeldDir, filename: &str) -> Result<(Value, FileStamp), LaneError> {
    let path = Path::new(filename);
    let file = dir.open_file(path, Access::Read).map_err(|error| {
        failure(
            "credential-sign-in",
            format!("loop sign-in is missing or unreadable: {}", detail(&error)),
        )
    })?;
    let stamp = FileStamp::of(&file)
        .map_err(|error| failure("credential-sign-in", format!("sign-in stamp: {error}")))?;
    let policy = private_policy(Account::Owner, 0o600)?;
    let limit = usize::try_from(MAX_AUTH_BYTES).unwrap_or(usize::MAX);
    let bytes = read_held(file, path, &policy, limit)
        .map_err(|error| failure("credential-sign-in", error.detail))?;
    // The parser's own message could quote the content.
    let document = serde_json::from_slice(&bytes)
        .map_err(|_| failure("credential-sign-in", "sign-in JSON is invalid"))?;
    Ok((document, stamp))
}

/// The replacement of a source whose renewing secret is spent.
struct Renewal<'a> {
    /// The state of the source that the renewal started from.
    expected: FileStamp,
    /// End of the wait for a program that holds the source.
    deadline: Instant,
    stopped: &'a dyn Fn() -> bool,
}

/// Replace a file by one that carries the owner's private rule from its first moment.
///
/// With `renewal` the replacement happens only while the final name still has the
/// expected stamp, and the result is false otherwise. The comparison and the rename are
/// two steps, as on Linux: the loop's lock excludes every other writer of this program,
/// but a vendor program that writes between the two loses what it wrote.
///
/// Unlike on Linux, a program that opened the final name without sharing deletion
/// prevents the replacement. A renewal then waits within its bound. The provider may
/// already refuse the old secret, so a renewal that still fails keeps the staged file,
/// under the private rule, and the refusal names it. Any other staged file is removed.
fn atomic_file(
    dir: &HeldDir,
    name: &str,
    bytes: &[u8],
    renewal: Option<&Renewal<'_>>,
) -> Result<bool, LaneError> {
    let refusal =
        |error: &dyn std::fmt::Display| failure("credential-publish", format!("{name}: {error}"));
    let policy: AccessPolicy = private_policy(Account::Owner, 0o600)?;
    let nonce = random_bytes().map_err(|error| refusal(&detail(&error)))?;
    let staged = format!(".{name}-{:032x}.tmp", u128::from_le_bytes(nonce));
    stage(dir, OsStr::new(&staged), bytes, &policy).map_err(|error| refusal(&detail(&error)))?;
    let replaced = loop {
        match (
            replace(dir, &staged, name, renewal.map(|one| one.expected)),
            renewal,
        ) {
            (Err(error), Some(renewal))
                if error.kind() == io::ErrorKind::ResourceBusy
                    && Instant::now() < renewal.deadline
                    && !(renewal.stopped)() =>
            {
                std::thread::sleep(TICK);
            }
            (settled, _) => break settled,
        }
    };
    match replaced {
        // An absent source means that the owner signed out: then no secret stays behind.
        Err(error)
            if renewal.is_some()
                && error.kind() != io::ErrorKind::NotFound
                && exists_no_follow(dir, &staged).unwrap_or(true) =>
        {
            Err(refusal(&format!(
                "{error}; the renewed sign-in is kept as {staged}"
            )))
        }
        settled => {
            // After a publication the staged name is free and there is nothing to remove.
            drop(dir.remove(OsStr::new(&staged), Kind::File));
            settled.map_err(|error| refusal(&error))
        }
    }
}

/// Give the staged file its final name, if that name has the expected stamp. An object
/// that another program holds is `ResourceBusy`.
///
/// With a stamp this is one attempt, because the stamp is compared before each one; the
/// caller repeats it. Without one the call waits as long as a caller may on whose lock
/// others wait.
fn replace(
    dir: &HeldDir,
    staged: &str,
    name: &str,
    expected: Option<FileStamp>,
) -> io::Result<bool> {
    if let Some(expected) = expected {
        let current = dir
            .open_file(Path::new(name), Access::Read)
            .map_err(dir_error)?;
        if FileStamp::of(&current)? != expected {
            return Ok(false);
        }
    }
    let limit = if expected.is_some() {
        Duration::ZERO
    } else {
        DRIVEN_HOLD_LIMIT
    };
    within_hold_limit(limit, || {
        publish_waiting(dir, OsStr::new(staged), OsStr::new(name), Existing::Replace)
    })
    .map_err(|error| match error {
        PublishError::Busy { .. } => io::Error::new(io::ErrorKind::ResourceBusy, error),
        PublishError::Dir(error) => dir_error(error),
        error => host_error(error),
    })?;
    Ok(true)
}

fn publish_owner(
    owner_home: &Path,
    loop_name: &str,
    source: &Source,
    expected: FileStamp,
    bound: Option<(Instant, &dyn Fn() -> bool)>,
) -> Result<bool, LaneError> {
    let mut bytes = source.document.to_string().into_bytes();
    bytes.push(b'\n');
    let dir = open_dir(&sign_in_dir(owner_home, loop_name))?;
    let (deadline, stopped) = bound.unwrap_or_else(|| (Instant::now() + HOLDER_WAIT, &|| false));
    let renewal = Renewal {
        expected,
        deadline,
        stopped,
    };
    atomic_file(&dir, "auth.json", &bytes, Some(&renewal))
}

/// Take the loop's refresh lock, waiting for its holder as long as it works.
///
/// # Errors
///
/// Refuses an unsafe sign-in folder or lock file.
pub fn lock(owner_home: &Path, loop_name: &str) -> Result<HeldLock, LaneError> {
    loop {
        match try_lock(owner_home, loop_name) {
            Err(error) if error.kind == "credential-lock-busy" => std::thread::sleep(TICK),
            settled => return settled,
        }
    }
}

/// Take the loop's refresh lock in one attempt.
///
/// # Errors
///
/// `credential-lock-busy` while another process holds it; otherwise refuses an unsafe
/// sign-in folder or lock file.
pub fn try_lock(owner_home: &Path, loop_name: &str) -> Result<HeldLock, LaneError> {
    try_lock_dir(
        &open_dir(&sign_in_dir(owner_home, loop_name))?,
        LockMode::Exclusive,
    )
}

/// Take the lock of a held private folder in one attempt.
fn try_lock_dir(dir: &HeldDir, mode: LockMode) -> Result<HeldLock, LaneError> {
    current_owner()
        .and_then(|owner| {
            LockFile::open_or_create(dir, LOCK_FILE, &owner).map(|file| file.try_lock(mode))
        })
        .unwrap_or_else(|error| Err(error.into()))
        .map_err(|error| match error {
            LockError::Busy => failure("credential-lock-busy", "loop refresh lock is held"),
            LockError::Failed(error) => {
                failure("credential-lock", format!("loop refresh lock: {error}"))
            }
        })
}

/// The host's own token client, with an environment that names no proxy and no
/// configuration folder. `--disable` comes first, so that no configuration file counts.
fn token_client(system: &Path, endpoint: &str, deadline: Option<Instant>) -> RouteCommand {
    let folder = system.join("System32");
    RouteCommand {
        program: folder.join("curl.exe"),
        arguments: std::iter::once("--disable".to_owned())
            .chain(client_arguments(endpoint, deadline))
            .map(Into::into)
            .collect(),
        environment: vec![("SystemRoot".into(), system.into())],
        directory: folder,
    }
}

fn refresh_request_bound(
    source: &Source,
    endpoint: &str,
    bound: Option<(Instant, &dyn Fn() -> bool)>,
) -> Result<Source, LaneError> {
    let system = windows_directory()
        .map_err(|error| LaneError::operation("credential-refresh", detail(&error)))?;
    let command = token_client(&system, endpoint, bound.map(|(deadline, _)| deadline));
    owner_executable(&command.program, Account::Owner)?;
    let (deadline, stopped) = bound.unwrap_or_else(|| {
        (
            Instant::now() + Duration::from_secs(REQUEST_SECONDS) + CLIENT_GRACE,
            &|| false,
        )
    });
    let (status, response) = run_bounded(
        command,
        &source.refresh_body(),
        deadline,
        stopped,
        MAX_RESPONSE_BYTES,
    )
    .map_err(|kind| {
        failure(
            if bound.is_some() && (kind == "deadline" || kind == "cancelled") {
                "credential-door-timeout"
            } else {
                "credential-refresh"
            },
            kind,
        )
    })?;
    if !status.success() {
        return Err(failure("credential-refresh", "token endpoint refused"));
    }
    source.renewed(&response, || {
        now_seconds().map(crate::driver::follow::utc_instant)
    })
}

/// Run a program with `input` on its standard input and return its status and output.
///
/// The program and everything it started end with this call, also on a refusal, which
/// is one fixed word and quotes no output.
fn run_bounded(
    command: RouteCommand,
    input: &[u8],
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
    output_limit: usize,
) -> Result<(ExitStatus, Vec<u8>), &'static str> {
    let mut child = RouteChild::spawn(command).map_err(|_| "spawn")?;
    let mut stdin = child.input.take().ok_or("stdin")?;
    let mut stdout = child.output.take().ok_or("stdout")?;
    std::thread::scope(|scope| {
        let sender = scope.spawn(move || {
            stdin.write_all(input, deadline.saturating_duration_since(Instant::now()))
        });
        let result = collect(&mut child, &mut stdout, deadline, stopped, output_limit);
        // Ends all processes, which releases a sender that still waits.
        drop(child);
        match sender.join() {
            Ok(Ok(())) => result,
            _ => result.and(Err("stdin")),
        }
    })
}

/// Read the output to its end, then wait for the status.
fn collect(
    child: &mut RouteChild,
    stdout: &mut RouteOutput,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
    output_limit: usize,
) -> Result<(ExitStatus, Vec<u8>), &'static str> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        if stopped() {
            return Err("cancelled");
        }
        if Instant::now() >= deadline {
            return Err("deadline");
        }
        match stdout.read(&mut buffer, TICK) {
            Ok(0) => {
                if let Some(status) = child.try_wait().map_err(|_| "wait")? {
                    return Ok((status, bytes));
                }
                std::thread::sleep(TICK);
            }
            Ok(count) if bytes.len() + count > output_limit => return Err("output-limit"),
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => return Err("stdout"),
        }
    }
}

/// Select, and renew when due, the access-only authority of one door call. The caller
/// holds the guard of [`try_lock`].
///
/// # Errors
///
/// Refuses an unusable source, a failed renewal, a stop, or an access lifetime that ends
/// before the deadline.
pub fn door_authority(
    owner_home: &Path,
    loop_name: &str,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> Result<DoorAuthority, LaneError> {
    door_authority_under_lock(owner_home, loop_name, AUTH_ENDPOINT, deadline, stopped)
}

/// Write the access-only projection of the loop's Codex sign-in into the private
/// `.codex` folder of a run home, and renew the source first when it is due.
///
/// The file is the owner's alone, so it serves a program under the owner's account. That
/// the vendor program accepts it is not measured: [`prepare_run`] refuses for that
/// reason, and only tests can write this file. The receipt names the source file by its identity.
///
/// # Errors
///
/// Refuses missing authority, a failed renewal, a folder that is not private, or a
/// failed publication.
#[cfg(test)]
fn publish_projection_at(
    owner_home: &Path,
    loop_name: &str,
    run_home: &Path,
    endpoint: &str,
    now: u64,
) -> Result<Value, LaneError> {
    let _guard = lock(owner_home, loop_name)?;
    let _refreshed = refresh_if_due(owner_home, loop_name, endpoint, now)?;
    // Read again, so that the receipt names the published file after a renewal.
    let source = read_source(owner_home, loop_name)?;
    let stamp = source
        .stamp
        .ok_or_else(|| failure("credential-publish", "source identity is absent"))?;
    let dir = open_dir(&run_home.join(".codex"))?;
    atomic_file(&dir, "auth.json", &source.worker_file(), None)?;
    let published = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok())
        .ok_or_else(|| failure("credential-clock", "publication instant is out of range"))?;
    Ok(
        serde_json::json!({"source_identity": stamp.identity.to_string(), "published_unix_ns": published}),
    )
}

/// Refuse to prepare the sign-in of a run.
///
/// # Errors
///
/// Always refuses, before it opens a path: `backend-unavailable` for Claude, as on
/// Linux, and `unmeasured-combination` for Codex until a measurement shows that the
/// vendor program takes a sign-in without the renewing secret on this host.
pub fn prepare_run(
    _owner_home: &Path,
    _loop_name: &str,
    _run_home: &Path,
    backend: BoxBackend,
) -> Result<(), LaneError> {
    admit_projection(backend)
}

/// Refuse the sign-in of every run without opening a path, so a start can ask before it
/// writes anything.
///
/// # Errors
///
/// Always refuses, as [`prepare_run`] does.
pub fn admit_projection(backend: BoxBackend) -> Result<(), LaneError> {
    backend.require_runtime()?;
    Err(failure(
        "unmeasured-combination",
        "Codex on Windows with a sign-in that lacks the renewing secret",
    ))
}

/// Check, and renew when due, the owner's sign-in before a run destination exists.
///
/// # Errors
///
/// Refuses absent, unreadable or malformed sign-in data and a failed renewal, and
/// Claude with `backend-unavailable`.
pub fn preflight(owner_home: &Path, loop_name: &str, backend: BoxBackend) -> Result<(), LaneError> {
    backend.require_runtime()?;
    preflight_at(owner_home, loop_name, AUTH_ENDPOINT, now_seconds()?)
}

fn preflight_at(
    owner_home: &Path,
    loop_name: &str,
    endpoint: &str,
    now: u64,
) -> Result<(), LaneError> {
    let _guard = lock(owner_home, loop_name)?;
    refresh_if_due(owner_home, loop_name, endpoint, now).map(drop)
}

#[cfg(test)]
#[path = "credential/tests_windows.rs"]
mod tests;
