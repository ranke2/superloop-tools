//! Prepare a clean owner-controlled checkout from one complete preserved checkpoint.

#[cfg(unix)]
use super::*;
#[cfg(windows)]
use super::{
    BTreeMap, LaneError, MAX_RESERVATION_BYTES, Path, PathBuf, Plan, Value, build, checkpoint,
    json, lock_mailbox, valid_run_name,
};
use crate::account::{Account, caller};
use crate::held::HeldDir;
#[cfg(windows)]
use crate::home;
#[cfg(windows)]
use crate::host_refusal::{detail, refused};
#[cfg(windows)]
use crate::pinned::{private_policy, trusted};
#[cfg(unix)]
use nix::sys::memfd::{MFdFlags, memfd_create};
#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::io::{Seek as _, SeekFrom};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
#[cfg(unix)]
use std::path::Component;
#[cfg(unix)]
use std::process::Stdio;
#[cfg(windows)]
use superloop_cli_common::platform::access::{
    create_dir_with, verify_exact, verify_only_trusted_can_replace,
};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, DirError, FileIdentity, Kind, identity};
#[cfg(windows)]
use superloop_cli_common::platform::publish::{self, Existing};

const LANE_GIT_NAME: &str = "Lane Worker";
const LANE_GIT_EMAIL: &str = "worker@invalid";
static NEXT_PUBLICATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(all(test, unix))]
thread_local! {
    static FAIL_PUBLICATION_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_AFTER_OPEN_ONCE: std::cell::Cell<Option<PublicationFault>> = const { std::cell::Cell::new(None) };
    static FAIL_UNLINK_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum PublicationFault {
    Write,
    Rename,
}

#[derive(Clone, Debug)]
pub struct CheckoutRequest {
    pub loop_name: String,
    pub run: String,
    pub repo: String,
    pub into: PathBuf,
    pub dry_run: bool,
    pub invocation_token: Option<String>,
}

/// Parse the private checkout form.
/// # Errors
/// Refuses an incomplete or invalid request vector.
pub fn parse_private_argv(args: &[String]) -> Result<(CheckoutRequest, &Path), LaneError> {
    let [
        _,
        loop_name,
        run,
        into_flag,
        into,
        home_flag,
        owner_home,
        repo_flag,
        repo,
        rest @ ..,
    ] = args
    else {
        return Err(LaneError::input(
            "checkout-private",
            "private checkout form is incomplete",
        ));
    };
    if into_flag != "--into" || home_flag != "--owner-home" || repo_flag != "--repo" {
        return Err(LaneError::input(
            "checkout-private",
            "private checkout form is invalid",
        ));
    }
    let mut words = vec![
        loop_name.clone(),
        run.clone(),
        "--repo".into(),
        repo.clone(),
        "--into".into(),
        into.clone(),
    ];
    let token = if rest == ["--dry-run"] {
        words.push("--dry-run".into());
        None
    } else if let [flag, token] = rest
        && flag == "--token"
    {
        Some(token.clone())
    } else {
        return Err(LaneError::input(
            "checkout-private",
            "private checkout form is invalid",
        ));
    };
    let mut request = CheckoutRequest::parse(&words)?;
    request.invocation_token = token;
    Ok((request, Path::new(owner_home)))
}

/// Build the private checkout words used by the public command.
///
/// # Errors
///
/// Refuses a destination or owner home that cannot be passed as a path word.
pub fn private_checkout_argv(
    request: &CheckoutRequest,
    owner_home: &Path,
    token: Option<&str>,
) -> Result<Vec<String>, LaneError> {
    let mut argv = vec![
        "_checkout".into(),
        request.loop_name.clone(),
        request.run.clone(),
        "--into".into(),
        crate::pinned::path_word(&request.into, "checkout-destination")?,
        "--owner-home".into(),
        crate::pinned::path_word(owner_home, "checkout-home")?,
        "--repo".into(),
        request.repo.clone(),
    ];
    if let Some(token) = token {
        argv.extend(["--token".into(), token.into()]);
    } else if request.dry_run {
        argv.push("--dry-run".into());
    }
    Ok(argv)
}

impl CheckoutRequest {
    /// Parse one checkout request.
    ///
    /// # Errors
    ///
    /// Refuses missing, repeated, or malformed arguments.
    pub fn parse(args: &[String]) -> Result<Self, LaneError> {
        let [loop_name, run, rest @ ..] = args else {
            return Err(LaneError::input(
                "checkout-usage",
                "checkout LOOP RUN --repo REPO --into DIR [--dry-run]",
            ));
        };
        loop_home::validate_name(loop_name)
            .map_err(|error| LaneError::input("loop-name", error.message()))?;
        if !valid_run_name(run) {
            return Err(LaneError::input("run-name", "run is not a plain lane word"));
        }
        let (mut repo, mut into, mut dry_run) = (None, None, false);
        let mut index = 0;
        while index < rest.len() {
            match rest[index].as_str() {
                "--repo" if repo.is_none() => {
                    index += 1;
                    repo = rest.get(index).cloned();
                }
                "--into" if into.is_none() => {
                    index += 1;
                    into = rest.get(index).map(PathBuf::from);
                }
                "--dry-run" if !dry_run => dry_run = true,
                _ => {
                    return Err(LaneError::input(
                        "checkout-usage",
                        "checkout LOOP RUN --repo REPO --into DIR [--dry-run]",
                    ));
                }
            }
            index += 1;
        }
        let repo = repo.ok_or_else(|| LaneError::input("checkout-usage", "--repo is absent"))?;
        let into = into.ok_or_else(|| LaneError::input("checkout-usage", "--into is absent"))?;
        if !valid_run_name(&repo) || !plain_absolute(&into) {
            return Err(LaneError::input(
                "checkout-usage",
                "repo must be plain and DIR must be absolute without dotted components",
            ));
        }
        Ok(Self {
            loop_name: loop_name.clone(),
            run: run.clone(),
            repo,
            into,
            dry_run,
            invocation_token: None,
        })
    }
}

#[cfg(unix)]
fn plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .to_str()
            .is_some_and(|value| !value.split('/').any(|part| part == "." || part == ".."))
        && path
            .components()
            .skip(1)
            .all(|component| matches!(component, Component::Normal(_)))
}

/// Accept a path below a drive root whose every name the host stores as written.
#[cfg(windows)]
fn plain_absolute(path: &Path) -> bool {
    path.to_str().is_some_and(crate::settings::plain_absolute)
}

fn destination_allowed(into: &Path, home: &Path, runs_root: &Path) -> Result<(), LaneError> {
    let homes_root = home
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "run home has no parent"))?;
    if into.starts_with(homes_root) || into.starts_with(runs_root) {
        return Err(LaneError::input(
            "checkout-destination",
            format!(
                "{} is beneath the owner's temporary home root or the runs root",
                into.display()
            ),
        ));
    }
    #[cfg(windows)]
    outside_by_identity(into, [homes_root, runs_root])?;
    Ok(())
}

/// Refuse a destination that is one of the roots or lies below one under another
/// spelling. The host ignores case, so the comparison of the words does not suffice.
#[cfg(windows)]
fn outside_by_identity(into: &Path, roots: [&Path; 2]) -> Result<(), LaneError> {
    let refusal = |path: &Path, reason: &str| {
        LaneError::input(
            "checkout-destination",
            format!("{}: {reason}", path.display()),
        )
    };
    let of = |path: &Path| match Dir::open_root_with(path, Access::Traverse) {
        Ok(folder) => identity(folder.as_handle())
            .map(Some)
            .map_err(|error| refusal(path, &detail(&error))),
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(refusal(path, &detail(&error))),
    };
    let roots = roots.map(of);
    let mut known: Vec<FileIdentity> = Vec::new();
    for root in roots {
        known.extend(root?);
    }
    for above in into.ancestors().filter(|above| above.parent().is_some()) {
        if of(above)?.is_some_and(|found| known.contains(&found)) {
            return Err(refusal(
                into,
                "names the owner's temporary home root or the runs root, or a folder in one",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn checked_directory(fd: &OwnedFd, path: &Path, owner: u32) -> Result<(), LaneError> {
    let stat = fstat(fd).map_err(|error| {
        LaneError::input(
            "checkout-destination",
            format!("{}: {error}", path.display()),
        )
    })?;
    let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
    let mode = stat.st_mode & 0o7777;
    if kind != SFlag::S_IFDIR || stat.st_uid != owner || mode & 0o700 != 0o700 || mode & 0o7022 != 0
    {
        return Err(LaneError::input(
            "checkout-destination",
            format!(
                "{} must be an owner-controlled directory without group or other write access",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Require a folder that only the owner, the host and its administrators can replace.
#[cfg(windows)]
fn checked_directory(fd: &HeldDir, path: &Path, owner: Account) -> Result<(), LaneError> {
    verify_only_trusted_can_replace(fd.as_handle(), &trusted(owner)?)
        .map_err(|error| destination(path, &error))
}

#[cfg(windows)]
fn destination(path: &Path, error: &dyn std::error::Error) -> LaneError {
    LaneError::input(
        "checkout-destination",
        format!("{}: {}", path.display(), detail(error)),
    )
}

#[cfg(unix)]
fn target_at(parent: &OwnedFd, into: &Path, owner: u32) -> Result<Option<OwnedFd>, LaneError> {
    let name = into.file_name().ok_or_else(|| {
        LaneError::input("checkout-destination", "destination basename is absent")
    })?;
    let opened = match openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Ok(fd) => Some(fd),
        Err(nix::errno::Errno::ENOENT) => None,
        Err(error) => {
            return Err(LaneError::input(
                "checkout-destination",
                format!("{}: {error}", into.display()),
            ));
        }
    };
    if let Some(fd) = &opened {
        checked_directory(fd, into, owner)?;
        if !checkpoint::directory_names(fd, into)?.is_empty() {
            return Err(LaneError::input(
                "checkout-destination",
                format!("{} is not empty", into.display()),
            ));
        }
    }
    Ok(opened)
}

/// Hold an existing destination, which must be empty.
#[cfg(windows)]
fn target_at(parent: &HeldDir, into: &Path, owner: Account) -> Result<Option<HeldDir>, LaneError> {
    let name = into.file_name().ok_or_else(|| {
        LaneError::input("checkout-destination", "destination basename is absent")
    })?;
    let target = match parent.open_dir(Path::new(name), Access::Write) {
        Ok(target) => target,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(destination(into, &error)),
    };
    checked_directory(&target, into, owner)?;
    if !target
        .read_dir()
        .map_err(|error| destination(into, &error))?
        .is_empty()
    {
        return Err(LaneError::input(
            "checkout-destination",
            format!("{} is not empty", into.display()),
        ));
    }
    Ok(Some(target))
}

pub(super) fn read_record(root: &HeldDir, run: &str, owner: Account) -> Result<Value, LaneError> {
    read_record_bound(root, run, owner).map(|(record, _)| record)
}

pub(super) fn read_record_bound(
    root: &HeldDir,
    run: &str,
    owner: Account,
) -> Result<(Value, String), LaneError> {
    read_record_bound_with(root, run, owner, false)
}

pub(super) fn read_record_bound_for_conversion(
    root: &HeldDir,
    run: &str,
    owner: Account,
) -> Result<(Value, String), LaneError> {
    read_record_bound_with(root, run, owner, true)
}

#[cfg(unix)]
fn read_record_bound_with(
    root: &OwnedFd,
    run: &str,
    owner: u32,
    conversion: bool,
) -> Result<(Value, String), LaneError> {
    let name = format!(".reservation-{run}.json");
    let fd = openat2(
        root,
        name.as_str(),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|error| LaneError::input("checkout-record", format!("{name}: {error}")))?;
    let stat =
        fstat(&fd).map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG
        || stat.st_uid != owner
        || stat.st_mode & 0o7777 != 0o600
        || u64::try_from(stat.st_size)
            .ok()
            .is_none_or(|size| size > MAX_RESERVATION_BYTES)
    {
        return Err(LaneError::input(
            "checkout-record",
            "reservation owner, mode, size, or type differs",
        ));
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(MAX_RESERVATION_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    let record = parse_record(&bytes, conversion)?;
    if record["schema"] != 1 || record["worker_uid"].as_u64().is_none() {
        return Err(LaneError::input(
            "checkout-record",
            "reservation shape differs",
        ));
    }
    super::repin_door::validate(&record)?;
    let digest = crate::build::sha256_bytes(&bytes, Path::new("/"))?;
    Ok((record, format!("{}:{}:{digest}", stat.st_dev, stat.st_ino)))
}

fn parse_record(bytes: &[u8], conversion: bool) -> Result<Value, LaneError> {
    let syntax = |error: serde_json::Error| LaneError::input("checkout-record", error.to_string());
    if conversion {
        crate::placement::conversion_reservation_bytes(bytes, syntax)
    } else {
        crate::placement::reservation_bytes(bytes, syntax)
    }
}

/// Read a run's record, whose access rule names the owner alone, and the identity of the
/// file with the digest of its bytes.
///
/// A record holds no worker number here, so its host and the engine of its plan take the
/// place of that check: a record of a container runtime describes a run of another host.
#[cfg(windows)]
fn read_record_bound_with(
    root: &HeldDir,
    run: &str,
    owner: Account,
    conversion: bool,
) -> Result<(Value, String), LaneError> {
    let refusal = |reason: String| LaneError::input("checkout-record", reason);
    let name = format!(".reservation-{run}.json");
    let file = root
        .open_file(Path::new(&name), Access::Read)
        .map_err(|error| refusal(format!("{name}: {}", detail(&error))))?;
    let found = identity(file.as_handle()).map_err(|error| refusal(detail(&error)))?;
    let limit = usize::try_from(MAX_RESERVATION_BYTES).unwrap_or(usize::MAX);
    let bytes = crate::pinned::read_held(
        file,
        Path::new(&name),
        &private_policy(owner, 0o600)?,
        limit,
    )
    .map_err(|error| refusal(error.detail))?;
    let record = parse_record(&bytes, conversion)?;
    if record["schema"] != 1 {
        return Err(refusal("reservation shape differs".into()));
    }
    if record["host"] != super::RECORD_HOST || record["plan"]["engine"] != "confined" {
        return Err(refused("run record", "a run that this host confined"));
    }
    if record.get("door_pin_history").is_some() {
        return Err(refused("run record", "a reader of door pin histories"));
    }
    let digest = crate::build::sha256_bytes(&bytes, Path::new(""))?;
    Ok((record, format!("{found}:{digest}")))
}

/// Name the run's paths and hold its runs root.
#[cfg(windows)]
pub(super) fn open_run(
    owner_home: &Path,
    loop_name: &str,
    run: &str,
) -> Result<(Plan, PathBuf, HeldDir), LaneError> {
    let (plan, settings) = crate::load_plan_for_record(owner_home, loop_name, run)?;
    let root = settings
        .runs_root
        .ok_or_else(|| LaneError::input("runs-grant", "runs_root is absent"))?;
    let held = home::pin_parent(&root, Account::Owner)?;
    Ok((plan, root, held))
}

#[cfg(unix)]
fn publication_failure(root: &OwnedFd, temporary: &str, step: &str, cause: &str) -> LaneError {
    #[cfg(test)]
    let forced = FAIL_UNLINK_ONCE.with(|fail| fail.replace(false));
    #[cfg(not(test))]
    let forced = false;
    let cleanup = if forced {
        Err(nix::errno::Errno::EPERM)
    } else {
        nix::unistd::unlinkat(root, temporary, nix::unistd::UnlinkatFlags::NoRemoveDir)
    };
    match cleanup {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => {
            LaneError::operation("checkout-record", format!("{step}: {cause}"))
        }
        Err(error) => LaneError::operation(
            "checkout-record",
            format!("temporary-residue={temporary} step={step} cleanup={error}; {cause}"),
        ),
    }
}

#[cfg(unix)]
pub(super) fn publish_record(
    root: &OwnedFd,
    run: &str,
    record: &Value,
    token: &str,
) -> Result<(), LaneError> {
    #[cfg(test)]
    if FAIL_PUBLICATION_ONCE.with(|fail| fail.replace(false)) {
        return Err(LaneError::operation(
            "checkout-record",
            "injected publication failure",
        ));
    }
    let bytes = serde_json::to_vec(record)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    if bytes.len() as u64 > MAX_RESERVATION_BYTES {
        return Err(LaneError::input(
            "checkout-record",
            "reservation exceeds reader bound",
        ));
    }
    let (temporary, fd) = loop {
        let sequence = NEXT_PUBLICATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temporary = format!(
            ".reservation-{run}-checkout-{}-{token}-{sequence}.tmp",
            std::process::id()
        );
        let opened = openat2(
            root,
            temporary.as_str(),
            OpenHow::new()
                .flags(
                    OFlag::O_WRONLY
                        | OFlag::O_CREAT
                        | OFlag::O_EXCL
                        | OFlag::O_NOFOLLOW
                        | OFlag::O_CLOEXEC,
                )
                .mode(nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        );
        match opened {
            Ok(fd) => break (temporary, fd),
            Err(nix::errno::Errno::EEXIST) => {}
            Err(error) => return Err(LaneError::operation("checkout-record", error.to_string())),
        }
    };
    let mut file = File::from(fd);
    #[cfg(test)]
    let injected = FAIL_AFTER_OPEN_ONCE.with(|fail| fail.replace(None));
    #[cfg(test)]
    if injected == Some(PublicationFault::Write) {
        return Err(publication_failure(
            root,
            &temporary,
            "write",
            "injected write failure",
        ));
    }
    file.write_all(&bytes)
        .map_err(|error| publication_failure(root, &temporary, "write", &error.to_string()))?;
    file.sync_all()
        .map_err(|error| publication_failure(root, &temporary, "sync", &error.to_string()))?;
    #[cfg(test)]
    if injected == Some(PublicationFault::Rename) {
        return Err(publication_failure(
            root,
            &temporary,
            "rename",
            "injected rename failure",
        ));
    }
    renameat(
        root,
        temporary.as_str(),
        root,
        format!(".reservation-{run}.json").as_str(),
    )
    .map_err(|error| publication_failure(root, &temporary, "rename", &error.to_string()))?;
    File::from(
        nix::unistd::dup(root)
            .map_err(|error| LaneError::operation("checkout-record", error.to_string()))?,
    )
    .sync_all()
    .map_err(|error| LaneError::operation("checkout-record", error.to_string()))
}

/// Replace a run's record as a whole by one that carries the owner's rule alone from its
/// first moment. The replacement requests write-through; that is no proof of survival.
#[cfg(windows)]
pub(super) fn publish_record(
    root: &HeldDir,
    run: &str,
    record: &Value,
    token: &str,
) -> Result<(), LaneError> {
    let bytes = serde_json::to_vec(record)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    if bytes.len() as u64 > MAX_RESERVATION_BYTES {
        return Err(LaneError::input(
            "checkout-record",
            "reservation exceeds reader bound",
        ));
    }
    let sequence = NEXT_PUBLICATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = format!(
        ".reservation-{run}-checkout-{}-{token}-{sequence}.tmp",
        std::process::id()
    );
    let staged = OsStr::new(&temporary);
    let policy = private_policy(Account::Owner, 0o600)?;
    publish::stage(root, staged, &bytes, &policy).map_err(|error| {
        LaneError::operation("checkout-record", format!("write: {}", detail(&error)))
    })?;
    let target = format!(".reservation-{run}.json");
    crate::held::publish_waiting(root, staged, OsStr::new(&target), Existing::Replace)
        .map(drop)
        .map_err(|error| {
            let cause = detail(&error);
            match root.remove(staged, Kind::File) {
                Ok(()) | Err(DirError::NotFound) => {
                    LaneError::operation("checkout-record", format!("rename: {cause}"))
                }
                Err(error) => LaneError::operation(
                    "checkout-record",
                    format!(
                        "temporary-residue={temporary} step=rename cleanup={}; {cause}",
                        detail(&error)
                    ),
                ),
            }
        })
}

fn checkout_fields(record: &Value) -> Result<(Vec<Value>, u64, Vec<Value>, u64), LaneError> {
    let fields = [
        "checkouts",
        "checkouts_omitted",
        "checkout_attempts",
        "checkout_next_index",
    ];
    if fields.iter().any(|key| record.get(*key).is_none()) {
        return Err(LaneError::input(
            "checkout-record",
            "checkout fields are absent from this reservation",
        ));
    }
    let checkouts = record["checkouts"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-record", "checkout list is malformed"))?;
    let omitted = record["checkouts_omitted"].as_u64().ok_or_else(|| {
        LaneError::input("checkout-record", "checkout omission count is malformed")
    })?;
    let attempts = record["checkout_attempts"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-record", "checkout attempts are malformed"))?;
    let next = record["checkout_next_index"]
        .as_u64()
        .filter(|index| *index > 0)
        .ok_or_else(|| LaneError::input("checkout-record", "checkout next index is malformed"))?;
    if checkouts.len() > 64
        || attempts.len() > 64
        || checkouts.iter().any(|entry| {
            entry.as_object().is_none_or(|fields| {
                fields.len() != 5
                    || fields
                        .get("checkpoint_index")
                        .and_then(Value::as_u64)
                        .is_none()
                    || fields.get("object").and_then(Value::as_str).is_none()
                    || fields.get("directory").and_then(Value::as_str).is_none()
                    || fields.get("repo").and_then(Value::as_str).is_none()
                    || fields
                        .get("instant_unix_ns")
                        .and_then(Value::as_u64)
                        .is_none()
            })
        })
        || attempts.iter().any(|entry| {
            entry.as_object().is_none_or(|fields| {
                fields.len() != 13
                    || fields.get("index").and_then(Value::as_u64).is_none()
                    || fields.get("token").and_then(Value::as_str).is_none()
                    || fields
                        .get("checkpoint_index")
                        .and_then(Value::as_u64)
                        .is_none()
                    || fields.get("repo").and_then(Value::as_str).is_none()
                    || fields.get("directory").and_then(Value::as_str).is_none()
                    || fields.get("refusal").and_then(Value::as_str).is_none()
                    || fields.get("detail").and_then(Value::as_str).is_none()
                    || fields
                        .get("residue")
                        .is_none_or(|value| !value.is_null() && !value.is_boolean())
                    || fields.get("path_valid").and_then(Value::as_bool).is_none()
                    || fields.get("path_error").and_then(Value::as_str).is_none()
                    || !matches!(
                        fields.get("created_observed").and_then(Value::as_str),
                        Some("yes" | "no" | "unknown")
                    )
                    || fields
                        .get("instant_unix_ns")
                        .and_then(Value::as_u64)
                        .is_none()
                    || fields.get("disposition").and_then(Value::as_str) != Some("left-for-owner")
                    || (fields.get("residue").is_some_and(Value::is_null)
                        && fields.get("path_valid") == Some(&Value::Bool(true)))
                    || (fields.get("residue") == Some(&Value::Bool(false))
                        && fields.get("path_valid") != Some(&Value::Bool(true)))
                    || (fields.get("created_observed").and_then(Value::as_str) == Some("yes")
                        && fields.get("residue") != Some(&Value::Bool(true)))
            })
        })
    {
        return Err(LaneError::input(
            "checkout-record",
            "checkout journal shape differs",
        ));
    }
    Ok((checkouts.clone(), omitted, attempts.clone(), next))
}

fn pending(record: &Value) -> Result<Option<&Value>, LaneError> {
    let Some(value) = record.get("checkout_pending") else {
        return Ok(None);
    };
    let Some(fields) = value.as_object() else {
        return Err(LaneError::input(
            "checkout-record",
            "pending checkout is malformed",
        ));
    };
    if fields.len() != 8
        || fields.get("index").and_then(Value::as_u64).is_none()
        || fields
            .get("token")
            .and_then(Value::as_str)
            .is_none_or(|token| {
                token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        || fields
            .get("checkpoint_index")
            .and_then(Value::as_u64)
            .is_none()
        || fields.get("repo").and_then(Value::as_str).is_none()
        || fields.get("directory").and_then(Value::as_str).is_none()
        || fields.get("object").and_then(Value::as_str).is_none()
        || fields.get("preexisting").and_then(Value::as_bool).is_none()
        || fields
            .get("attempt_instant_unix_ns")
            .and_then(Value::as_u64)
            .is_none()
    {
        return Err(LaneError::input(
            "checkout-record",
            "pending checkout shape differs",
        ));
    }
    Ok(Some(value))
}

fn instant() -> Result<u128, LaneError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .map_err(|error| LaneError::operation("checkout-clock", error.to_string()))
}

fn detail_bytes(detail: &str) -> String {
    let mut bounded = String::new();
    for letter in detail.chars() {
        bounded.push(letter);
        if serde_json::to_string(&bounded).is_ok_and(|serialized| serialized.len() <= 256) {
            continue;
        }
        bounded.pop();
        break;
    }
    bounded
}

fn refusal_kind(kind: &'static str) -> &'static str {
    if serde_json::to_string(kind).is_ok_and(|serialized| serialized.len() <= 256) {
        kind
    } else {
        "checkout-private"
    }
}

fn attempt_bound(record: &Value) -> Result<usize, LaneError> {
    let marker = pending(record)?
        .ok_or_else(|| LaneError::input("checkout-record", "pending checkout is absent"))?;
    let mut failure = record.clone();
    failure
        .as_object_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "reservation is not an object"))?
        .remove("checkout_pending");
    let attempts = failure["checkout_attempts"]
        .as_array_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "checkout attempts are malformed"))?;
    attempts.push(json!({"index":marker["index"],"token":marker["token"],"checkpoint_index":marker["checkpoint_index"],"repo":marker["repo"],"directory":marker["directory"],"refusal":"x".repeat(254),"detail":"x".repeat(254),"residue":false,"path_valid":true,"path_error":"x".repeat(254),"created_observed":"unknown","instant_unix_ns":marker["attempt_instant_unix_ns"],"disposition":"left-for-owner"}));
    serde_json::to_vec(&failure)
        .map(|bytes| bytes.len())
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))
}

fn pending_fits(record: &Value) -> Result<(), LaneError> {
    let pending_size = serde_json::to_vec(record)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?
        .len();
    if pending_size as u64 > MAX_RESERVATION_BYTES
        || attempt_bound(record)? as u64 > MAX_RESERVATION_BYTES
    {
        return Err(LaneError::input(
            "checkout-size",
            "reservation has no room for a refusal attempt",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn residue(parent: Option<&OwnedFd>, directory: &Path, owner: u32) -> (Option<bool>, bool, String) {
    let Some(parent) = parent else {
        return (None, false, "parent could not be pinned".into());
    };
    let Some(name) = directory.file_name() else {
        return (None, false, "basename is absent".into());
    };
    match openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Err(nix::errno::Errno::ENOENT) => (Some(false), true, String::new()),
        Err(error) => (None, false, error.to_string()),
        Ok(fd) => match fstat(&fd) {
            Err(error) => (Some(true), false, error.to_string()),
            Ok(stat) => {
                let mode = stat.st_mode & 0o7777;
                let valid = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT
                    == SFlag::S_IFDIR
                    && stat.st_uid == owner
                    && mode & 0o700 == 0o700
                    && mode & 0o7022 == 0;
                (Some(true), valid, String::new())
            }
        },
    }
}

/// Report whether the destination exists and is still a folder of the owner.
#[cfg(windows)]
fn residue(
    parent: Option<&HeldDir>,
    directory: &Path,
    owner: Account,
) -> (Option<bool>, bool, String) {
    let Some(parent) = parent else {
        return (None, false, "parent could not be pinned".into());
    };
    let Some(name) = directory.file_name() else {
        return (None, false, "basename is absent".into());
    };
    match parent.open_dir(Path::new(name), Access::Traverse) {
        Err(DirError::NotFound) => (Some(false), true, String::new()),
        // An object of another type has the name.
        Err(DirError::KindMismatch | DirError::LinkRefused(_)) => {
            (Some(true), false, String::new())
        }
        Err(error) => (None, false, detail(&error)),
        Ok(found) => (
            Some(true),
            checked_directory(&found, directory, owner).is_ok(),
            String::new(),
        ),
    }
}

fn record_failure(
    root: &HeldDir,
    run: &str,
    record: &mut Value,
    token: &str,
    error: &LaneError,
    observed: &(Option<bool>, bool, String),
    created_observed: &str,
) -> Result<(), LaneError> {
    let marker = pending(record)?
        .ok_or_else(|| LaneError::input("checkout-record", "pending checkout is absent"))?
        .clone();
    if marker["token"] != token {
        return Err(LaneError::input(
            "checkout-record",
            "another checkout token is pending",
        ));
    }
    let (checkouts, omitted, mut attempts, next) = checkout_fields(record)?;
    if attempts.len() >= 64 {
        return Err(LaneError::input(
            "checkout-size",
            "checkout attempt journal is full",
        ));
    }
    attempts.push(json!({"index":marker["index"],"token":token,"checkpoint_index":marker["checkpoint_index"],"repo":marker["repo"],"directory":marker["directory"],"refusal":refusal_kind(error.kind),"detail":detail_bytes(&error.detail),"residue":observed.0,"path_valid":observed.1,"path_error":detail_bytes(&observed.2),"created_observed":created_observed,"instant_unix_ns":marker["attempt_instant_unix_ns"],"disposition":"left-for-owner"}));
    record["checkouts"] = json!(checkouts);
    record["checkouts_omitted"] = json!(omitted);
    record["checkout_attempts"] = json!(attempts);
    record["checkout_next_index"] = json!(next);
    checkout_fields(record)?;
    record
        .as_object_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "reservation is not an object"))?
        .remove("checkout_pending");
    publish_record(root, run, record, token)
}

fn append_checkout(
    record: &mut Value,
    index: u64,
    repo: &str,
    object: &str,
    directory: &Path,
    read_instant: impl FnOnce() -> Result<u128, LaneError>,
) -> Result<(), LaneError> {
    let (mut checkouts, mut omitted, attempts, next) = checkout_fields(record)?;
    let imports = super::imports::validated(record)?;
    if checkouts
        .iter()
        .any(|entry| entry["repo"] == repo && entry["checkpoint_index"] == index)
    {
        return Err(LaneError::input(
            "checkout-duplicate",
            "repo and checkpoint already have an external checkout",
        ));
    }
    checkouts.push(json!({"checkpoint_index":index,"object":object,"directory":directory,"repo":repo,"instant_unix_ns":read_instant()?}));
    if checkouts.len() > 16
        && let Some(position) = checkouts[..checkouts.len() - 1].iter().position(|entry| {
            !imports.iter().any(|mark| {
                mark["checkpoint_index"] == entry["checkpoint_index"]
                    && mark["repo"] == entry["repo"]
                    && mark["object"] == entry["object"]
            })
        })
    {
        checkouts.remove(position);
        omitted = omitted
            .checked_add(1)
            .ok_or_else(|| LaneError::input("checkout-size", "omission count overflow"))?;
    }
    if checkouts.len() > 64 {
        return Err(LaneError::input(
            "checkout-size",
            "all retained checkout tuples explain marked imports",
        ));
    }
    record["checkouts"] = json!(checkouts);
    record["checkouts_omitted"] = json!(omitted);
    record["checkout_attempts"] = json!(attempts);
    record["checkout_next_index"] = json!(next);
    record
        .as_object_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "reservation is not an object"))?
        .remove("checkout_pending");
    Ok(())
}

fn recover_pending(
    owner_home: &Path,
    root: &Path,
    run: &str,
    token: Option<&str>,
    reason: &str,
) -> Result<(), LaneError> {
    let owner = caller();
    let root_fd = home::pin_parent(root, owner)?;
    let _mailbox = lock_mailbox(root, run, owner)?;
    let mut record = read_record(&root_fd, run, owner)?;
    checkout_fields(&record)?;
    let Some(marker) = pending(&record)?.cloned() else {
        return Ok(());
    };
    let found = marker["token"].as_str().unwrap_or_default();
    if token.is_some_and(|token| token != found) {
        return Err(LaneError::input(
            "checkout-record",
            "another checkout token is pending",
        ));
    }
    let directory = PathBuf::from(marker["directory"].as_str().unwrap_or_default());
    let parent = directory
        .parent()
        .and_then(|path| destination_parent(owner_home, path, owner).ok());
    let observed = residue(parent.as_ref(), &directory, owner);
    let error = LaneError::input("checkout-private", reason);
    let created = if marker["preexisting"] == true {
        "no"
    } else {
        "unknown"
    };
    record_failure(
        &root_fd,
        run,
        &mut record,
        found,
        &error,
        &observed,
        created,
    )
}

/// Hold the parent of a destination.
#[cfg(unix)]
fn destination_parent(
    owner_home: &Path,
    path: &Path,
    owner: Account,
) -> Result<HeldDir, LaneError> {
    home::verify_host_launch_root(Path::new("/"), owner_home, path, owner, 0)
}

/// Hold the parent of a destination, which only the owner, the host and its
/// administrators can replace. The descent always begins at the drive root.
#[cfg(windows)]
fn destination_parent(
    _owner_home: &Path,
    path: &Path,
    owner: Account,
) -> Result<HeldDir, LaneError> {
    home::pin_parent(path, owner)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn bind_git(command: &mut Command, directory: &OwnedFd) -> Result<(), LaneError> {
    let raw = directory.as_raw_fd();
    // SAFETY: the held descriptor stays open through spawn and binds the child's cwd.
    unsafe {
        command.pre_exec(move || {
            if libc::fchdir(raw) == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let argv = command
        .get_args()
        .map(|word| crate::pinned::path_word(Path::new(word), "checkout-git"))
        .collect::<Result<Vec<_>, _>>()?;
    let environment = command
        .get_envs()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .map(|(key, value)| {
            Ok((
                crate::pinned::path_word(Path::new(key), "checkout-git")?,
                crate::pinned::path_word(Path::new(value), "checkout-git")?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>, LaneError>>()?;
    crate::container_entry::configure(command, Path::new("/usr/bin/git"), &argv, &environment)
}

#[cfg(unix)]
fn git(mut command: Command, directory: &OwnedFd, step: &str) -> Result<Vec<u8>, LaneError> {
    command
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    bind_git(&mut command, directory)?;
    let output = command
        .output()
        .map_err(|error| LaneError::operation("checkout-git", format!("{step}: {error}")))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(LaneError::input(
            "checkout-git",
            format!("{step}: {}", detail.chars().take(512).collect::<String>()),
        ));
    }
    Ok(output.stdout)
}

#[cfg(unix)]
const PACK_STDERR_TAIL_BYTES: u64 = 4096;

#[cfg(unix)]
fn pack_stderr_tail(file: &File) -> String {
    let read = (|| -> std::io::Result<Vec<u8>> {
        let mut reader = file.try_clone()?;
        let length = reader.metadata()?.len();
        reader.seek(SeekFrom::Start(
            length.saturating_sub(PACK_STDERR_TAIL_BYTES),
        ))?;
        let mut tail = Vec::new();
        reader.take(PACK_STDERR_TAIL_BYTES).read_to_end(&mut tail)?;
        Ok(tail)
    })();
    match read {
        Ok(bytes) => bytes
            .iter()
            .map(|byte| {
                if byte.is_ascii_graphic() || *byte == b' ' {
                    char::from(*byte)
                } else {
                    ' '
                }
            })
            .collect::<String>()
            .trim()
            .to_owned(),
        Err(error) => format!("stderr read failed: {error}"),
    }
}

#[cfg(unix)]
fn pack_transfer_detail(
    cause: &str,
    source_status: Option<std::process::ExitStatus>,
    receiver_status: Option<std::process::ExitStatus>,
    source_stderr: &File,
    receiver_stderr: &File,
) -> String {
    let status = |value: Option<std::process::ExitStatus>| {
        value.map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
    };
    format!(
        "{cause}; pack-objects {pack_status}; index-pack {index_status}; pack-objects stderr: {pack_stderr}; index-pack stderr: {index_stderr}",
        pack_status = status(source_status),
        pack_stderr = pack_stderr_tail(source_stderr),
        index_status = status(receiver_status),
        index_stderr = pack_stderr_tail(receiver_stderr),
    )
}

#[cfg(unix)]
fn pack_transfer_cause(absent: Option<&str>, copied: &std::io::Result<u64>) -> String {
    absent.map_or_else(
        || {
            copied.as_ref().map_or_else(
                |error| format!("preserved pack copy failed: {error}"),
                |_| "preserved pack transfer failed".to_owned(),
            )
        },
        str::to_owned,
    )
}

#[cfg(unix)]
fn copy_pack_stream(
    source: &mut impl std::io::Read,
    receiver: &mut impl std::io::Write,
) -> std::io::Result<u64> {
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = loop {
            match source.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        if read == 0 {
            return Ok(bytes);
        }
        let mut written = 0;
        while written < read {
            match receiver.write(&buffer[written..read]) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        bytes += read as u64;
    }
}

#[cfg(unix)]
fn transfer_pack(mut pack: Command, mut index: Command) -> Result<(), LaneError> {
    let source_stderr = memfd_create("checkout-pack-stderr", MFdFlags::MFD_CLOEXEC)
        .map(File::from)
        .map_err(|error| LaneError::operation("checkout-git", format!("pack stderr: {error}")))?;
    let receiver_stderr = memfd_create("checkout-index-stderr", MFdFlags::MFD_CLOEXEC)
        .map(File::from)
        .map_err(|error| LaneError::operation("checkout-git", format!("index stderr: {error}")))?;
    pack.stderr(Stdio::from(source_stderr.try_clone().map_err(|error| {
        LaneError::operation("checkout-git", format!("pack stderr: {error}"))
    })?));
    index.stderr(Stdio::from(receiver_stderr.try_clone().map_err(
        |error| LaneError::operation("checkout-git", format!("index stderr: {error}")),
    )?));
    let mut source = pack.spawn().map_err(|error| {
        LaneError::operation(
            "checkout-git",
            pack_transfer_detail(
                &format!("pack preserved bare: {error}"),
                None,
                None,
                &source_stderr,
                &receiver_stderr,
            ),
        )
    })?;
    let mut receiver = index.spawn().map_err(|error| {
        drop(source.kill());
        let status = source.wait().ok();
        LaneError::operation(
            "checkout-git",
            pack_transfer_detail(
                &format!("index preserved pack: {error}"),
                status,
                None,
                &source_stderr,
                &receiver_stderr,
            ),
        )
    })?;
    let absent_stream = if source.stdout.is_none() {
        Some("pack stream is absent")
    } else if receiver.stdin.is_none() {
        Some("index stream is absent")
    } else {
        None
    };
    let copied = if absent_stream.is_none() {
        copy_pack_stream(
            source.stdout.as_mut().expect("checked pack stream"),
            receiver.stdin.as_mut().expect("checked index stream"),
        )
    } else {
        Err(std::io::Error::other("pack or index stream is absent"))
    };
    drop(receiver.stdin.take());
    if copied.is_err() {
        drop(source.kill());
        drop(receiver.kill());
    }
    let source_status = source.wait();
    let receiver_status = receiver.wait();
    if absent_stream.is_none()
        && copied.is_ok()
        && source_status
            .as_ref()
            .is_ok_and(std::process::ExitStatus::success)
        && receiver_status
            .as_ref()
            .is_ok_and(std::process::ExitStatus::success)
    {
        return Ok(());
    }
    let cause = pack_transfer_cause(absent_stream, &copied);
    let detail = pack_transfer_detail(
        &cause,
        source_status.as_ref().ok().copied(),
        receiver_status.as_ref().ok().copied(),
        &source_stderr,
        &receiver_stderr,
    );
    if let Err(error) = source_status {
        return Err(LaneError::operation(
            "checkout-git",
            format!("pack wait: {error}; {detail}"),
        ));
    }
    if let Err(error) = receiver_status {
        return Err(LaneError::operation(
            "checkout-git",
            format!("index wait: {error}; {detail}"),
        ));
    }
    if let Some(absent) = absent_stream {
        return Err(LaneError::operation(
            "checkout-git",
            format!("{absent}; {detail}"),
        ));
    }
    Err(LaneError::input("checkout-git", detail))
}

/// The first `git.exe` in the absolute folders of a search path. Its start checks who can
/// replace it.
#[cfg(windows)]
fn git_program(search: &OsStr) -> Result<PathBuf, LaneError> {
    std::env::split_paths(search)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join("git.exe"))
        .find(|program| program.is_file())
        .ok_or_else(|| LaneError::input("checkout-git", "no folder of PATH holds git.exe"))
}

/// The folders in which git is searched.
#[cfg(windows)]
fn search_path() -> std::ffi::OsString {
    #[cfg(test)]
    if let Some(folder) = SEARCH.with_borrow(Clone::clone) {
        return folder;
    }
    std::env::var_os("PATH").unwrap_or_default()
}

#[cfg(all(test, windows))]
thread_local! {
    static SEARCH: std::cell::RefCell<Option<std::ffi::OsString>> =
        const { std::cell::RefCell::new(None) };
}

/// Search git in one folder instead of those of `PATH` in this thread.
#[cfg(all(test, windows))]
pub(crate) fn search_git_in(folder: &Path) {
    SEARCH.set(Some(folder.into()));
}

/// Let this thread start the host's own git, whoever can replace it, because tests cannot
/// choose where the host keeps it. Nothing else of the start changes.
#[cfg(all(test, windows))]
pub(crate) fn use_host_git() {
    crate::pinned::fixtures::accept_program(git_program(&search_path()).expect("host git"));
}

/// The environment of git: no settings of the host or the account, and no question.
#[cfg(windows)]
fn git_environment(objects: &[(&str, &str)]) -> Result<BTreeMap<String, String>, LaneError> {
    use superloop_cli_common::platform::process::{system_directory, windows_directory};
    let word = |folder: Result<PathBuf, _>| {
        folder
            .map_err(|error| LaneError::operation("checkout-git", detail(&error)))
            .and_then(|folder| crate::pinned::path_word(&folder, "checkout-git"))
    };
    let (search, system) = (word(system_directory())?, word(windows_directory())?);
    Ok([
        ("GIT_CONFIG_GLOBAL", "NUL"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("PATH", search.as_str()),
        ("SystemRoot", system.as_str()),
    ]
    .iter()
    .chain(objects)
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect())
}

/// The arguments of git. A long path below the destination needs `core.longpaths`. Line
/// ends come out as on Linux only with both other settings: without `core.eol`, a file
/// that the tree's own attributes call text gets the line ends of this host.
#[cfg(windows)]
fn git_arguments(words: &[&str]) -> Vec<String> {
    [
        "-c",
        "core.longpaths=true",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.eol=lf",
    ]
    .iter()
    .chain(words)
    .map(|word| (*word).to_owned())
    .collect()
}

/// Run git in the destination after checking who can replace the program.
#[cfg(windows)]
fn git(
    target: &Path,
    objects: &[(&str, &str)],
    words: &[&str],
    step: &str,
) -> Result<String, LaneError> {
    let program = git_program(&search_path())?;
    build::run_checked(
        &program,
        git_arguments(words),
        &git_environment(objects)?,
        target,
        300,
        "checkout-git",
    )
    .map_err(|error| LaneError {
        detail: format!(
            "{step}: {}",
            error.detail.chars().take(512).collect::<String>()
        ),
        ..error
    })
}

/// Whether every line is empty, a comment, or a section or setting of a short list that
/// names no other file, program or repository. A line in any other form counts as foreign,
/// also where Git would accept it.
#[cfg(windows)]
fn plain_settings(text: &str) -> bool {
    let blank = [' ', '\t'];
    let mut accepted: &[&str] = &[];
    text.lines().all(|line| {
        let line = line.trim_matches(blank).to_ascii_lowercase();
        match line.as_str() {
            "[core]" => {
                accepted = &[
                    "repositoryformatversion",
                    "filemode",
                    "bare",
                    "symlinks",
                    "ignorecase",
                    "logallrefupdates",
                ];
                true
            }
            "[user]" => {
                accepted = &["name", "email"];
                true
            }
            // A backslash can continue a value on the next line.
            _ => {
                line.is_empty()
                    || line.starts_with(['#', ';'])
                    || line.split_once('=').is_some_and(|(key, value)| {
                        accepted.contains(&key.trim_end_matches(blank))
                            && !value.contains(['\\', '"'])
                    })
            }
        }
    })
}

/// Refuse a bare repository whose settings could lead git elsewhere. While the returned
/// file lives, nobody can write, replace or remove the checked settings.
///
/// Git follows an include while it reads the settings, whatever the call forbids, and the
/// path of the include may name another machine.
#[cfg(windows)]
pub(super) fn require_plain_settings(bare: &HeldDir) -> Result<Option<std::fs::File>, LaneError> {
    let refuse = |reason: String| LaneError::input("bare-settings", reason);
    if !matches!(
        bare.open_file(Path::new("config.worktree"), Access::Traverse),
        Err(DirError::NotFound)
    ) {
        return Err(refuse("config.worktree is forbidden".into()));
    }
    let config = match bare.hold_file(Path::new("config")) {
        Ok(config) => config,
        // A new repository has no settings before its first call.
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(refuse(format!("config: {}", detail(&error)))),
    };
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(&config, 65_537), &mut text)
        .map_err(|error| refuse(format!("config: {error}")))?;
    if text.len() > 65_536 {
        return Err(refuse("config exceeds bound".into()));
    }
    if !plain_settings(&text) {
        return Err(refuse(
            "config holds more than plain core and user settings".into(),
        ));
    }
    Ok(Some(config))
}

/// Ask git about one bare repository and return its answer with any status.
///
/// The repository counts as safe for this one call whoever made its folders. A worker may
/// have written its settings, so they are checked before every start and held until git has
/// ended. A repository without settings has nothing to hold, so its first call belongs to
/// a folder that no worker reaches. The working folder is that of the host's programs,
/// because a start refuses one with a long path.
#[cfg(windows)]
pub(super) fn bare_git(
    bare: &HeldDir,
    objects: &[(&str, &str)],
    words: &[&str],
) -> Result<std::process::Output, LaneError> {
    let _settings = require_plain_settings(bare)?;
    let path = bare
        .current_path()
        .map_err(|error| LaneError::operation("bare-git", detail(&error)))?;
    let path = crate::pinned::path_word(&path, "bare-git")?;
    let safe = format!("safe.directory={}", path.replace('\\', "/"));
    let place = format!("--git-dir={path}");
    let environment = git_environment(
        &[
            &[("GIT_ALLOW_PROTOCOL", "none"), ("GIT_NO_LAZY_FETCH", "1")],
            objects,
        ]
        .concat(),
    )?;
    let words = git_arguments(&[&["-c", &safe, "-c", "gc.auto=0", &place], words].concat());
    let folder = PathBuf::from(&environment["PATH"]);
    let program = git_program(&search_path())?;
    let child = build::child(&program, words, &environment, &folder, 300, "bare-git");
    let answer = build::run_child(&child, None)?;
    Ok(std::process::Output {
        status: answer.status,
        stdout: answer.stdout,
        stderr: answer.stderr,
    })
}

/// Two listed paths that the host stores under one name, because it ignores case.
///
/// Upper case stands in for the host's own table; where the two differ, the check of the
/// finished checkout finds the lost file.
#[cfg(windows)]
fn case_twin<'a>(paths: &[&'a str]) -> Option<(&'a str, &'a str)> {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for &path in paths {
        let folders = path.match_indices('/').map(|(end, _)| &path[..end]);
        for name in folders.chain([path]) {
            let first = *seen.entry(name.to_uppercase()).or_insert(name);
            if first != name {
                return Some((first, name));
            }
        }
    }
    None
}

/// Refuse a tree that this host cannot store as recorded.
///
/// Each row of `listing` is a mode, a space and a path, ended by a null character. Git
/// writes a symbolic link as a text file, and reports a clean checkout, where the account
/// may not create links; the tree does not say which of the host's two link types it means.
#[cfg(windows)]
fn storable_tree(listing: &str) -> Result<(), LaneError> {
    let mut paths = Vec::new();
    for row in listing.split_terminator('\0') {
        let (mode, path) = row
            .split_once(' ')
            .ok_or_else(|| LaneError::input("checkout-git", "a listed path has no mode"))?;
        if mode == "120000" {
            return Err(refused(
                &format!("checkout of the symbolic link {path:?}"),
                "links that this host stores as recorded",
            ));
        }
        paths.push(path);
    }
    case_twin(&paths).map_or(Ok(()), |(first, second)| {
        Err(refused(
            &format!("checkout of {first:?} and {second:?}"),
            "a file system that tells upper case from lower case",
        ))
    })
}

/// Name the refusal of a tree whose list of paths exceeds the output limit of a child.
#[cfg(windows)]
fn listing_refusal(error: LaneError) -> LaneError {
    if error.detail.ends_with("exceeded output limit") {
        return refused(
            "checkout of a tree with more than 2097152 bytes of modes and paths",
            "a longer listing than a child process may return",
        );
    }
    error
}

/// Fill the held destination from the preserved copy and check the result.
///
/// The tree is listed from the preserved copy first, so a refused one leaves the
/// destination empty.
///
/// The pack goes through files of the destination's own repository instead of a stream
/// between two programs; `verify-pack` then reads every object again, as `index-pack`
/// does on Linux. The packing program writes its unfinished files into its own object
/// directory, so that is the destination's, and the preserved copy only lends objects.
#[cfg(windows)]
fn clone_checkout(
    bare: &HeldDir,
    target: &HeldDir,
    run: &str,
    expected: &str,
) -> Result<(), LaneError> {
    clone_with(git, bare, target, run, expected)
}

/// Clone with a named way to run git, so that a test can use the host's own git.
#[cfg(windows)]
fn clone_with(
    run_git: impl Fn(&Path, &[(&str, &str)], &[&str], &str) -> Result<String, LaneError>,
    bare: &HeldDir,
    target: &HeldDir,
    run: &str,
    expected: &str,
) -> Result<(), LaneError> {
    let place = |held: &HeldDir| -> Result<PathBuf, LaneError> {
        held.current_path()
            .map_err(|error| LaneError::operation("checkout-git", detail(&error)))
    };
    let target = place(target)?;
    let word = |path: &Path| crate::pinned::path_word(path, "checkout-git");
    let bare = place(bare)?;
    let objects = target.join(".git").join("objects");
    let lent = [
        ("GIT_OBJECT_DIRECTORY", word(&objects)?),
        (
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            word(&bare.join("objects"))?,
        ),
    ];
    let lent = lent.each_ref().map(|(name, value)| (*name, value.as_str()));
    let preserved = format!("--git-dir={}", word(&bare)?);
    let into = word(&objects.join("pack").join("pack"))?;
    let git = |words: &[&str], step: &str| run_git(&target, &[], words, step);
    let words = [
        "-c",
        "safe.directory=*",
        &preserved,
        "ls-tree",
        "-r",
        "-z",
        "--full-tree",
        "--format=%(objectmode) %(path)",
        expected,
    ];
    storable_tree(&git(&words, "list recorded object").map_err(listing_refusal)?)?;
    git(&["init", "-q"], "initialize external checkout")?;
    let words = [
        "-c",
        "safe.directory=*",
        &preserved,
        "pack-objects",
        "-q",
        "--all",
        &into,
    ];
    let pack = run_git(&target, &lent, &words, "pack preserved bare")?;
    git(
        &[
            "verify-pack",
            &format!(".git/objects/pack/pack-{}.idx", pack.trim()),
        ],
        "verify preserved pack",
    )?;
    for (key, value) in [
        ("core.longpaths", "true"),
        ("core.autocrlf", "false"),
        ("core.eol", "lf"),
        ("user.name", LANE_GIT_NAME),
        ("user.email", LANE_GIT_EMAIL),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
    ] {
        git(&["config", "--local", key, value], "set lane identity")?;
    }
    git(
        &["checkout", "-q", "-B", &format!("lane/{run}"), expected],
        "check out recorded object",
    )?;
    if git(&["rev-parse", "HEAD"], "read checked-out object")?.trim() != expected {
        return Err(LaneError::input(
            "checkout-object",
            "checked-out object differs from preserved ref",
        ));
    }
    if git(&["symbolic-ref", "HEAD"], "read checked-out branch")?.trim()
        != format!("refs/heads/lane/{run}")
    {
        return Err(LaneError::input(
            "checkout-object",
            "checkout is not on the lane branch",
        ));
    }
    if !git(
        &["status", "--porcelain=v1", "--untracked-files=all"],
        "inspect checkout cleanliness",
    )?
    .is_empty()
    {
        return Err(LaneError::input(
            "checkout-dirty",
            "external checkout is not clean",
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn clone_checkout(
    bare: &OwnedFd,
    target: &OwnedFd,
    run: &str,
    expected: &str,
) -> Result<(), LaneError> {
    let mut init = Command::new("/usr/bin/git");
    init.args(["init", "-q"]);
    git(init, target, "initialize external checkout")?;
    let mut pack = Command::new("/usr/bin/git");
    pack.args([
        "-c",
        "safe.directory=*",
        "--git-dir=.",
        "pack-objects",
        "--stdout",
        "--all",
    ])
    .env_clear()
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .stdout(Stdio::piped());
    bind_git(&mut pack, bare)?;
    let mut index = Command::new("/usr/bin/git");
    index
        .args(["index-pack", "--stdin"])
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    bind_git(&mut index, target)?;
    transfer_pack(pack, index)?;
    let mut checkout = Command::new("/usr/bin/git");
    checkout
        .args(["checkout", "-q", "-B"])
        .arg(format!("lane/{run}"))
        .arg(expected);
    git(checkout, target, "check out recorded object")?;
    for (key, value) in [
        ("user.name", LANE_GIT_NAME),
        ("user.email", LANE_GIT_EMAIL),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
    ] {
        let mut config = Command::new("/usr/bin/git");
        config.args(["config", "--local", key, value]);
        git(config, target, "set lane identity")?;
    }
    let mut rev = Command::new("/usr/bin/git");
    rev.args(["rev-parse", "HEAD"]);
    let actual = git(rev, target, "read checked-out object")?;
    if std::str::from_utf8(&actual).unwrap_or_default().trim() != expected {
        return Err(LaneError::input(
            "checkout-object",
            "checked-out object differs from preserved ref",
        ));
    }
    let mut branch = Command::new("/usr/bin/git");
    branch.args(["symbolic-ref", "HEAD"]);
    let actual_branch = git(branch, target, "read checked-out branch")?;
    if std::str::from_utf8(&actual_branch)
        .unwrap_or_default()
        .trim()
        != format!("refs/heads/lane/{run}")
    {
        return Err(LaneError::input(
            "checkout-object",
            "checkout is not on the lane branch",
        ));
    }
    let mut status = Command::new("/usr/bin/git");
    status.args(["status", "--porcelain=v1", "--untracked-files=all"]);
    if !git(status, target, "inspect checkout cleanliness")?.is_empty() {
        return Err(LaneError::input(
            "checkout-dirty",
            "external checkout is not clean",
        ));
    }
    Ok(())
}

/// Enter the owner namespace with held home, runs-root, and destination descriptors.
///
/// # Errors
/// Refuses an unsafe destination or private checkout failure.
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
pub fn run(owner_home: &Path, request: &CheckoutRequest) -> Result<Value, LaneError> {
    let (plan, settings) =
        crate::load_plan_for_record(owner_home, &request.loop_name, &request.run, (0, 0))?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| LaneError::input("checkout-grant", "runs_root is absent"))?;
    destination_allowed(&request.into, &plan.home, root)?;
    let owner = Uid::effective().as_raw();
    let podman = plan.document["runtime_argv"][0]
        .as_str()
        .ok_or_else(|| LaneError::input("checkout-record", "container program is absent"))?;
    crate::pinned::owner_executable(Path::new(podman), owner)?;
    let home_fd = home::verify_host_prefix_from(Path::new("/"), owner_home, owner, 0)?;
    let runs_fd = home::verify_host_launch_root(Path::new("/"), owner_home, root, owner, 0)?;
    let parent_path = request
        .into
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "destination parent is absent"))?;
    let parent = home::verify_host_launch_root(Path::new("/"), owner_home, parent_path, owner, 0)?;
    if !request.dry_run {
        recover_pending(
            owner_home,
            root,
            &request.run,
            None,
            "interrupted checkout recovered by the next invocation",
        )?;
    }
    target_at(&parent, &request.into, owner)?;
    let exe = std::env::current_exe()
        .map_err(|error| LaneError::operation("checkout-program", error.to_string()))?;
    crate::pinned::owner_executable(&exe, owner)?;
    let mut argv = vec![
        "unshare".into(),
        crate::pinned::path_word(&exe, "checkout-program")?,
    ];
    let token = if request.dry_run {
        None
    } else {
        let token = checkpoint::random_token()?;
        Some(token)
    };
    argv.extend(private_checkout_argv(
        request,
        owner_home,
        token.as_deref(),
    )?);
    let output = build::run_checked_with_private_launch(
        Path::new(podman),
        argv,
        &launch_environment(owner_home)?,
        owner_home,
        300,
        "checkout-private",
        &home_fd,
        root,
        &runs_fd,
        Some((parent_path, &parent)),
    )
    .map_err(|error| {
        if let Some(token) = token.as_deref()
            && let Err(recovery) = recover_pending(
                owner_home,
                root,
                &request.run,
                Some(token),
                "private checkout failed or reached its 300 second limit",
            )
        {
            return LaneError::operation(
                "checkout-private",
                format!("{}; recovery: {}", error.line(), recovery.line()),
            );
        }
        for kind in [
            "checkout-destination",
            "checkout-checkpoint",
            "checkout-record",
            "checkout-repo",
            "checkout-object",
            "checkout-dirty",
            "checkout-git",
        ] {
            if error.detail.contains(&format!("{kind}:")) {
                return LaneError::input(kind, error.detail);
            }
        }
        error
    })?;
    serde_json::from_str(&output)
        .map_err(|error| LaneError::operation("checkout-private", error.to_string()))
}

/// Clone from one verified preserved copy in the calling process, which holds the runs
/// root and the destination's parent. No second identity takes part.
///
/// # Errors
/// Refuses an unsafe destination, and a run without a readable preserved checkpoint.
#[cfg(windows)]
pub fn run(owner_home: &Path, request: &CheckoutRequest) -> Result<Value, LaneError> {
    let (plan, root, _held) = open_run(owner_home, &request.loop_name, &request.run)?;
    let owner = caller();
    destination_allowed(&request.into, &plan.home, &root)?;
    let parent = request
        .into
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "destination parent is absent"))?;
    let parent = destination_parent(owner_home, parent, owner)?;
    if !request.dry_run {
        recover_pending(
            owner_home,
            &root,
            &request.run,
            None,
            "interrupted checkout recovered by the next invocation",
        )?;
    }
    target_at(&parent, &request.into, owner)?;
    let invocation_token = if request.dry_run {
        None
    } else {
        Some(random_token()?)
    };
    let request = CheckoutRequest {
        invocation_token,
        ..request.clone()
    };
    private_run_with_plan(&plan, &root, &request, owner)
}

/// Clone from one verified preserved bare while holding the mailbox lock.
///
/// # Errors
/// Refuses an unsafe destination, absent checkpoint, or changed preserved content.
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
pub fn private_run(owner_home: &Path, request: &CheckoutRequest) -> Result<Value, LaneError> {
    if !Uid::effective().is_root() {
        return Err(LaneError::input(
            "namespace-owner",
            "rootless namespace root is required",
        ));
    }
    let (plan, settings) =
        crate::load_plan_for_record(owner_home, &request.loop_name, &request.run, (0, 0))?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| LaneError::input("checkout-grant", "runs_root is absent"))?;
    private_run_with_plan(&plan, root, request, Uid::effective().as_raw())
}

/// Lock the run's record; a dry run requires the lock file of an earlier writer.
#[cfg(unix)]
fn lock_record(
    root: &Path,
    request: &CheckoutRequest,
    owner: Account,
) -> Result<impl Sized + use<>, LaneError> {
    if request.dry_run {
        checkpoint::existing_checkpoint_lock(root, &request.run, owner, "letter", false)
            .map_err(|error| LaneError::input("checkout-record", error.line()))
    } else {
        lock_mailbox(root, &request.run, owner)
    }
}

/// Lock the run's record; a dry run requires the lock file of an earlier writer, so that
/// the lock itself never creates one for it.
#[cfg(windows)]
fn lock_record(
    root: &Path,
    request: &CheckoutRequest,
    owner: Account,
) -> Result<impl Sized + use<>, LaneError> {
    if request.dry_run {
        let name = format!(".letter-{}.lock", request.run);
        home::pin_parent(root, owner)?
            .open_file(Path::new(&name), Access::Read)
            .map_err(|error| {
                LaneError::input("checkout-record", format!("{name}: {}", detail(&error)))
            })?;
    }
    lock_mailbox(root, &request.run, owner)
}

/// Name the refused step, but keep the refusal of a property that the host lacks.
pub(super) fn step_refusal(kind: &'static str, error: LaneError) -> LaneError {
    if error.kind == "host-unsupported" {
        return error;
    }
    LaneError::input(kind, error.line())
}

/// The complete checkpoints of a run in their order.
pub(super) fn checkpoint_rows(record: &Value) -> Result<Vec<Value>, LaneError> {
    checkpoint::checkpoint_fields(record).map(|(_, checkpoints, _)| checkpoints)
}

/// Open the preserved copy of one repository after comparing it with its recorded files.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(super) fn preserved_copy(
    run_dir: &HeldDir,
    driver_dir: &Path,
    index: u64,
    files: &[Value],
    repo: &str,
    run: &str,
    object: &str,
    account: Account,
) -> Result<(PathBuf, HeldDir), LaneError> {
    checkpoint::verify_preserved_copy(
        run_dir, driver_dir, index, files, repo, run, object, account,
    )
    .map(|verified| (verified.path, verified.fd))
}

/// Open the preserved copy of one repository after comparing it with its recorded files.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(super) fn preserved_copy(
    run_dir: &HeldDir,
    driver_dir: &Path,
    index: u64,
    files: &[Value],
    repo: &str,
    run: &str,
    object: &str,
    account: Account,
) -> Result<(PathBuf, HeldDir), LaneError> {
    let owner = checkpoint::party(account)?;
    checkpoint::verify_preserved_copy(run_dir, driver_dir, index, files, repo, run, object, owner)
        .map(|verified| (verified.path, verified.fd))
}

/// A name part that tells one invocation from every other.
#[cfg(unix)]
pub(super) fn random_token() -> Result<String, LaneError> {
    checkpoint::random_token()
}

/// A name part that tells one invocation from every other.
#[cfg(windows)]
pub(super) fn random_token() -> Result<String, LaneError> {
    superloop_cli_common::platform::process::random_bytes::<16>()
        .map(|bytes| format!("{:032x}", u128::from_be_bytes(bytes)))
        .map_err(|error| LaneError::operation("checkout-record", detail(&error)))
}

/// Make the destination for its owner alone.
#[cfg(unix)]
fn make_target(parent: &HeldDir, into: &Path, name: &std::ffi::OsStr) -> Result<(), LaneError> {
    nix::sys::stat::mkdirat(parent, name, nix::sys::stat::Mode::S_IRWXU).map_err(|error| {
        LaneError::input(
            "checkout-destination",
            format!("{}: {error}", into.display()),
        )
    })
}

/// Make the destination for its owner alone. Everything created in it later carries the
/// same rule.
#[cfg(windows)]
fn make_target(parent: &HeldDir, into: &Path, name: &OsStr) -> Result<(), LaneError> {
    let policy = private_policy(Account::Owner, 0o700)?.for_subtree();
    create_dir_with(parent, name, &policy)
        .and_then(|made| verify_exact(made.as_handle(), &policy))
        .map_err(|error| destination(into, &error))
}

/// What tells the destination from every other directory of the host.
#[cfg(unix)]
fn target_identity(target: &HeldDir) -> Result<impl PartialEq + use<>, LaneError> {
    fstat(target)
        .map(|stat| (stat.st_dev, stat.st_ino))
        .map_err(|error| LaneError::input("checkout-destination", error.to_string()))
}

/// What tells the destination from every other directory of the host.
#[cfg(windows)]
fn target_identity(target: &HeldDir) -> Result<impl PartialEq + use<>, LaneError> {
    identity(target.as_handle())
        .map_err(|error| LaneError::input("checkout-destination", detail(&error)))
}

#[cfg(unix)]
fn reopened_target(parent: &HeldDir, name: &std::ffi::OsStr) -> Result<HeldDir, LaneError> {
    openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|error| LaneError::input("checkout-destination", error.to_string()))
}

/// Open the destination by its name once more. The held one excludes a rename, so only a
/// defect of this program can make the two differ.
#[cfg(windows)]
fn reopened_target(parent: &HeldDir, name: &OsStr) -> Result<HeldDir, LaneError> {
    parent
        .open_dir(Path::new(name), Access::Read)
        .map_err(|error| LaneError::input("checkout-destination", detail(&error)))
}

#[allow(clippy::too_many_lines)]
pub(super) fn private_run_with_plan(
    plan: &crate::plan::Plan,
    root: &Path,
    request: &CheckoutRequest,
    owner: Account,
) -> Result<Value, LaneError> {
    destination_allowed(&request.into, &plan.home, root)?;
    #[cfg(unix)]
    let account = crate::plan::loop_uid(&plan.document)?;
    // No loop has an identity of its own here.
    #[cfg(windows)]
    let account = Account::Owner;
    let root_fd = home::pin_parent(root, owner)?;
    let _mailbox = lock_record(root, request, owner)?;
    let mut record = read_record(&root_fd, &request.run, owner)?;
    if record["loop"] != request.loop_name
        || record["run"] != request.run
        || record["phase"] != "settled"
        || record["plan"]["home"] != plan.home.display().to_string()
        || record["plan"]["driver_dir"] != plan.driver_dir.display().to_string()
    {
        return Err(LaneError::input(
            "checkout-record",
            "reservation is not this settled run",
        ));
    }
    let checkpoints =
        checkpoint_rows(&record).map_err(|error| step_refusal("checkout-checkpoint", error))?;
    let checkpoint = checkpoints
        .last()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "complete checkpoint is absent"))?;
    let index = checkpoint["index"]
        .as_u64()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "checkpoint index is malformed"))?;
    let bares = checkpoint["bares"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "checkpoint bare list is absent"))?;
    let selected = bares
        .iter()
        .filter(|bare| bare["name"] == request.repo)
        .collect::<Vec<_>>();
    let [bare] = selected.as_slice() else {
        return Err(LaneError::input(
            "checkout-repo",
            "repo is absent or repeated in checkpoint",
        ));
    };
    let object = bare["object"]
        .as_str()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "recorded object is absent"))?;
    let files = checkpoint["files"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "checkpoint file list is absent"))?;
    let run_fd = home::pin_loop_round(root, &plan.driver_dir, owner, account)?;
    let (preserved, bare_fd) = preserved_copy(
        &run_fd,
        &plan.driver_dir,
        index,
        files,
        &request.repo,
        &request.run,
        object,
        account,
    )
    .map_err(|error| step_refusal("checkout-checkpoint", error))?;
    let (checkouts, omitted, attempts, next) = checkout_fields(&record)?;
    if pending(&record)?.is_some() {
        return Err(LaneError::input(
            "checkout-record",
            "pending checkout requires owner recovery",
        ));
    }
    if record.get("checkout").is_some() {
        return Err(LaneError::input(
            "checkout-record",
            "singular checkout field is not this record shape",
        ));
    }
    if checkouts
        .iter()
        .any(|entry| entry["repo"] == request.repo && entry["checkpoint_index"] == index)
    {
        return Err(LaneError::input(
            "checkout-duplicate",
            "repo and checkpoint already have an external checkout",
        ));
    }
    let parent_path = request
        .into
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "destination parent is absent"))?;
    let parent = home::pin_parent(parent_path, owner)?;
    let existing = target_at(&parent, &request.into, owner)?;
    if request.dry_run {
        return Ok(
            json!({"schema":1,"command":"checkout","loop":request.loop_name,"run":request.run,"repo":request.repo,"dry_run":true,"checkpoint_index":index,"object":object,"preserved_bare":preserved,"directory":request.into,"directory_exists":existing.is_some()}),
        );
    }
    let name = request.into.file_name().ok_or_else(|| {
        LaneError::input("checkout-destination", "destination basename is absent")
    })?;
    let token = request
        .invocation_token
        .as_deref()
        .ok_or_else(|| LaneError::input("checkout-record", "invocation token is absent"))?;
    if attempts.len() >= 64 {
        return Err(LaneError::input(
            "checkout-size",
            "checkout attempt journal is full",
        ));
    }
    let next_index = next
        .checked_add(1)
        .ok_or_else(|| LaneError::input("checkout-size", "checkout index overflow"))?;
    record["checkouts"] = json!(checkouts);
    record["checkouts_omitted"] = json!(omitted);
    record["checkout_attempts"] = json!(attempts);
    record["checkout_next_index"] = json!(next_index);
    let attempt_instant = instant()?;
    record["checkout_pending"] = json!({"index":next,"token":token,"checkpoint_index":index,"repo":request.repo,"directory":request.into,"object":object,"preexisting":existing.is_some(),"attempt_instant_unix_ns":attempt_instant});
    pending_fits(&record)?;
    publish_record(&root_fd, &request.run, &record, token)?;
    let mut completed = record.clone();
    let mut created = false;
    let result = (|| -> Result<(), LaneError> {
        let target = if let Some(existing) = existing {
            existing
        } else {
            make_target(&parent, &request.into, name)?;
            created = true;
            target_at(&parent, &request.into, owner)?.ok_or_else(|| {
                LaneError::input("checkout-destination", "created destination disappeared")
            })?
        };
        let target_found = target_identity(&target)?;
        clone_checkout(&bare_fd, &target, &request.run, object)?;
        let reopened = reopened_target(&parent, name)?;
        checked_directory(&reopened, &request.into, owner)?;
        if target_identity(&reopened)? != target_found {
            return Err(LaneError::input(
                "checkout-destination",
                "destination inode changed during clone",
            ));
        }
        append_checkout(
            &mut completed,
            index,
            &request.repo,
            object,
            &request.into,
            instant,
        )?;
        publish_record(&root_fd, &request.run, &completed, token)
    })();
    if let Err(error) = result {
        let observed = residue(Some(&parent), &request.into, owner);
        let created_observed = if created {
            if observed.0 == Some(true) {
                "yes"
            } else {
                "unknown"
            }
        } else {
            "no"
        };
        if let Err(refusal) = record_failure(
            &root_fd,
            &request.run,
            &mut record,
            token,
            &error,
            &observed,
            created_observed,
        ) {
            return Err(LaneError::operation(
                "checkout-private",
                format!("{}; disposition: {}", error.line(), refusal.line()),
            ));
        }
        return Err(error);
    }
    Ok(
        json!({"schema":1,"command":"checkout","loop":request.loop_name,"run":request.run,"repo":request.repo,"dry_run":false,"checkpoint_index":index,"object":object,"preserved_bare":preserved,"directory":request.into}),
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        CheckoutRequest, clone_checkout, copy_pack_stream, destination_allowed, target_at,
        transfer_pack,
    };
    use crate::launch::checkpoint::verify_preserved_copy;
    use serde_json::{Value, json};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::Path;
    use std::process::{Command, Stdio};

    fn synthetic_commands(pack_script: &str, index_script: &str) -> (Command, Command) {
        let mut pack = Command::new("/usr/bin/python3");
        pack.args(["-c", pack_script]).stdout(Stdio::piped());
        let mut index = Command::new("/usr/bin/python3");
        index
            .args(["-c", index_script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        (pack, index)
    }

    fn synthetic_transfer(
        pack_script: &str,
        index_script: &str,
    ) -> Result<(), crate::error::LaneError> {
        let (pack, index) = synthetic_commands(pack_script, index_script);
        transfer_pack(pack, index)
    }

    /// ´test:unit:checkout-stream-retries-interrupted-io´
    #[test]
    fn checkout_stream_retries_interrupted_io() {
        struct Reader {
            remaining: std::io::Cursor<&'static [u8]>,
            interrupted: bool,
        }
        impl std::io::Read for Reader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.interrupted, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                std::io::Read::read(&mut self.remaining, buffer)
            }
        }
        struct Writer {
            bytes: Vec<u8>,
            interrupted: bool,
        }
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.interrupted, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let count = bytes.len().min(2);
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut reader = Reader {
            remaining: std::io::Cursor::new(b"pack"),
            interrupted: false,
        };
        let mut writer = Writer {
            bytes: Vec::new(),
            interrupted: false,
        };
        assert_eq!(copy_pack_stream(&mut reader, &mut writer).expect("copy"), 4);
        assert_eq!(writer.bytes, b"pack");
    }

    /// ´test:unit:checkout-pack-failure-names-own-stderr´
    #[test]
    fn checkout_pack_failure_names_own_stderr() {
        let error = synthetic_transfer(
            "import sys; print('pack object missing', file=sys.stderr); sys.exit(41)",
            "import sys; sys.stdin.buffer.read()",
        )
        .expect_err("packing failure");
        assert_eq!(error.kind, "checkout-git");
        assert!(error.detail.contains("pack-objects exit status: 41"));
        assert!(
            error
                .detail
                .contains("pack-objects stderr: pack object missing")
        );
        assert!(error.detail.contains("index-pack exit status: 0"));
    }

    /// ´test:unit:checkout-index-failure-names-own-stderr´
    #[test]
    fn checkout_index_failure_names_own_stderr() {
        let error = synthetic_transfer(
            "import sys; sys.stdout.buffer.write(b'pack bytes')",
            "import sys; sys.stdin.buffer.read(); print('index pack corrupt', file=sys.stderr); sys.exit(42)",
        )
        .expect_err("indexing failure");
        assert_eq!(error.kind, "checkout-git");
        assert!(error.detail.contains("pack-objects exit status: 0"));
        assert!(error.detail.contains("index-pack exit status: 42"));
        assert!(
            error
                .detail
                .contains("index-pack stderr: index pack corrupt")
        );
    }

    /// ´test:unit:checkout-pack-stderr-flood-stays-bounded´
    #[test]
    fn checkout_pack_stderr_flood_stays_bounded() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(
                    "import sys; sys.stderr.buffer.write(b'x' * (4 * 1024 * 1024) + b'\\npack flood tail\\n'); sys.exit(43)",
                    "import sys; sys.stdin.buffer.read()",
                ))
                .expect("flood result receiver");
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("pack stderr flood blocked the transfer")
            .expect_err("flooding pack failure");
        worker.join().expect("flood transfer thread");
        assert!(error.detail.contains("pack flood tail"));
        assert!(
            error.detail.len() <= 4500,
            "refusal bytes: {}",
            error.detail.len()
        );
        assert!(!error.detail.bytes().any(|byte| byte.is_ascii_control()));

        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(
                    "import sys; sys.stdout.buffer.write(b'pack')",
                    "import sys; sys.stderr.buffer.write(b'x' * (4 * 1024 * 1024) + b'\\nindex flood tail\\n'); sys.exit(44)",
                ))
                .expect("index flood result receiver");
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("index stderr flood blocked the transfer")
            .expect_err("flooding index failure");
        worker.join().expect("index flood transfer thread");
        assert!(error.detail.contains("index flood tail"));
        assert!(
            error.detail.len() <= 4500,
            "refusal bytes: {}",
            error.detail.len()
        );
        assert!(!error.detail.bytes().any(|byte| byte.is_ascii_control()));
    }

    /// ´test:unit:checkout-pack-transfer-needs-no-temporary-directory´
    #[test]
    fn checkout_pack_transfer_needs_no_temporary_directory() {
        const CHILD: &str = "SUPERLOOP_CHECKOUT_MEMFD_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            synthetic_transfer(
                "import sys; sys.stdout.buffer.write(b'pack')",
                "import sys; sys.stdin.buffer.read()",
            )
            .expect("successful transfer without temporary directory");
            let error = synthetic_transfer(
                "import sys; print('pack failure', file=sys.stderr); sys.exit(41)",
                "import sys; sys.stdin.buffer.read()",
            )
            .expect_err("failing transfer without temporary directory");
            assert!(error.detail.contains("pack-objects exit status: 41"));
            assert!(error.detail.contains("pack-objects stderr: pack failure"));
            return;
        }
        let scratch = tempfile::tempdir().expect("scratch directory");
        let absent = scratch.path().join("absent");
        let output = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "launch::checkout::tests::checkout_pack_transfer_needs_no_temporary_directory",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env("TMPDIR", &absent)
            .output()
            .expect("isolated transfer fixture");
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child test must execute"
        );
    }

    /// ´test:unit:checkout-recorded-transfer-names-both-exits´
    #[test]
    fn checkout_recorded_transfer_names_both_exits() {
        let error = synthetic_transfer(
            "import sys; sys.stderr.buffer.write(b'p' * 4096); sys.stdout.buffer.write(b'pack'); sys.exit(41)",
            "import sys; sys.stdin.buffer.read(); print('index failed', file=sys.stderr); sys.exit(42)",
        )
        .expect_err("both Git commands failed");
        let recorded = super::detail_bytes(&error.detail);
        assert!(recorded.contains("pack-objects exit status: 41"));
        assert!(
            recorded.contains("index-pack exit status: 42"),
            "{recorded}"
        );
        assert!(
            serde_json::to_string(&recorded)
                .expect("serialized detail")
                .len()
                <= 256
        );
    }

    /// ´test:unit:checkout-transfer-spawn-failures-name-command-status´
    #[test]
    fn checkout_transfer_spawn_failures_name_command_status() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let absent = scratch.path().join("absent");
        let (mut pack, index) = synthetic_commands("pass", "pass");
        pack.current_dir(&absent);
        let error = transfer_pack(pack, index).expect_err("packing spawn failure");
        assert!(error.detail.contains("pack preserved bare:"));
        assert!(error.detail.contains("pack-objects unavailable"));
        assert!(error.detail.contains("index-pack unavailable"));

        let (mut pack, mut index) =
            synthetic_commands("import sys; sys.stdin.buffer.read()", "pass");
        pack.stdin(Stdio::piped());
        index.current_dir(&absent);
        let error = transfer_pack(pack, index).expect_err("indexing spawn failure");
        assert!(error.detail.contains("index preserved pack:"));
        assert!(error.detail.contains("index-pack unavailable"));
        assert!(!error.detail.contains("pack-objects unavailable"));
    }

    /// ´test:unit:checkout-transfer-copy-failure-keeps-status-and-stderr´
    #[test]
    fn checkout_transfer_copy_failure_keeps_status_and_stderr() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let rendezvous = scratch.path().join("index-closed");
        nix::unistd::mkfifo(
            &rendezvous,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("rendezvous pipe");
        let rendezvous = rendezvous.to_str().expect("UTF-8 fixture path");
        let pack_script = format!(
            r"import os,pathlib,select,sys
p=pathlib.Path({rendezvous:?})
with p.open('rb') as gate:
    pid=int(gate.read())
fd=os.pidfd_open(pid)
poll=select.poll()
poll.register(fd, select.POLLIN)
poll.poll()
os.close(fd)
sys.stdout.buffer.write(b'x' * (4 * 1024 * 1024))"
        );
        let index_script = format!(
            r"import os,pathlib
os.close(0)
with pathlib.Path({rendezvous:?}).open('wb') as gate:
    gate.write(str(os.getpid()).encode())
os.write(2,b'index closed input\n')
os._exit(0)"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(&pack_script, &index_script))
                .expect("copy refusal receiver");
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("copy refusal rendezvous hung")
            .expect_err("copy into a closed index pipe");
        worker.join().expect("copy refusal thread");
        assert!(error.detail.contains("preserved pack copy failed:"));
        assert!(error.detail.contains("index-pack exit status: 0"));
        assert!(
            error
                .detail
                .contains("index-pack stderr: index closed input")
        );
    }

    /// ´test:unit:checkout-transfer-complete-before-index-close´
    #[test]
    fn checkout_transfer_complete_before_index_close() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let rendezvous = scratch.path().join("index-exit");
        nix::unistd::mkfifo(
            &rendezvous,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("rendezvous pipe");
        let rendezvous = rendezvous.to_str().expect("UTF-8 fixture path");
        let pack_script = format!(
            "import pathlib,sys; p=pathlib.Path({rendezvous:?}); gate=p.open('rb'); sys.stdout.buffer.write(b'x' * (1024 * 1024)); sys.stdout.buffer.flush(); gate.read(); gate.close()"
        );
        let index_script = format!(
            "import os,pathlib,sys; p=pathlib.Path({rendezvous:?}); gate=p.open('wb'); data=sys.stdin.buffer.read(1024 * 1024); assert len(data)==1024 * 1024, len(data); os._exit(0)"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(&pack_script, &index_script))
                .expect("transfer result receiver");
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("transfer rendezvous hung");
        worker.join().expect("transfer thread");
        result.expect("complete transfer must not be refused");
    }

    /// ´test:unit:checkout-transfer-eof-with-live-packer´
    #[test]
    fn checkout_transfer_eof_with_live_packer() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let rendezvous = scratch.path().join("index-exit");
        nix::unistd::mkfifo(
            &rendezvous,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("rendezvous pipe");
        let rendezvous = rendezvous.to_str().expect("UTF-8 fixture path");
        let pack_script = format!(
            "import os,pathlib,sys,time; p=pathlib.Path({rendezvous:?}); gate=p.open('rb'); sys.stdout.buffer.write(b'x' * (1024 * 1024)); sys.stdout.buffer.flush(); gate.read(); gate.close(); os.close(1); time.sleep(2); os._exit(0)"
        );
        let index_script = format!(
            "import os,pathlib,sys; p=pathlib.Path({rendezvous:?}); gate=p.open('wb'); data=sys.stdin.buffer.read(1024 * 1024); assert len(data)==1024 * 1024, len(data); os._exit(0)"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(&pack_script, &index_script))
                .expect("transfer result receiver");
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("live packer rendezvous hung");
        worker.join().expect("transfer thread");
        result.expect("a completed pack with a live packer must succeed");
    }

    /// ´test:unit:checkout-transfer-missing-streams-name-the-absent-end´
    #[test]
    fn checkout_transfer_missing_streams_name_the_absent_end() {
        let (mut pack, index) = synthetic_commands("pass", "pass");
        pack.stdout(Stdio::null());
        let error = transfer_pack(pack, index).expect_err("missing packing stdout");
        assert!(error.detail.contains("pack stream is absent"));
        assert!(!error.detail.contains("pack-objects unavailable"));
        assert!(!error.detail.contains("index-pack unavailable"));

        let (pack, mut index) = synthetic_commands("pass", "pass");
        index.stdin(Stdio::null());
        let error = transfer_pack(pack, index).expect_err("missing indexing stdin");
        assert!(error.detail.contains("index stream is absent"));
        assert!(!error.detail.contains("pack-objects unavailable"));
        assert!(!error.detail.contains("index-pack unavailable"));
    }

    /// # Panics
    /// Panics if the fixture Git config cannot be read or updated.
    fn disable_auto_maintenance(config: &Path) {
        let mut bytes = fs::read(config).expect("fixture Git config");
        bytes.extend_from_slice(b"\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n");
        fs::write(config, bytes).expect("disable automatic Git maintenance");
    }

    fn mode(path: &Path, value: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(value)).expect("fixture mode");
    }

    fn secure_tree(path: &Path) {
        if path.is_dir() {
            mode(path, 0o700);
            for entry in fs::read_dir(path).expect("fixture directory") {
                secure_tree(&entry.expect("fixture entry").path());
            }
        } else {
            mode(path, 0o600);
        }
    }

    fn git(command: &mut Command) -> Vec<u8> {
        let output = command.output().expect("fixture Git");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn manifest(root: &Path, directory: &Path, result: &mut Vec<Value>) {
        for entry in fs::read_dir(directory).expect("fixture directory") {
            let entry = entry.expect("fixture entry");
            let path = entry.path();
            if entry.file_type().expect("fixture type").is_dir() {
                manifest(root, &path, result);
            } else {
                let output = git(Command::new("/usr/bin/sha256sum").arg(&path));
                let sha256 = std::str::from_utf8(&output[..64]).expect("digest");
                result.push(json!({
                    "path":path.strip_prefix(root).expect("relative").to_str().expect("UTF-8"),
                    "size":entry.metadata().expect("fixture metadata").len(),
                    "sha256":sha256,
                }));
            }
        }
    }

    /// ´test:unit:checkout-request-and-destination-refuse-home-runs-and-unsafe-words´
    #[test]
    fn checkout_request_and_destination_refuse_home_runs_and_unsafe_words() {
        let request = CheckoutRequest::parse(&[
            "alpha".into(),
            "R".into(),
            "--repo".into(),
            "tools".into(),
            "--into".into(),
            "/srv/external/R".into(),
            "--dry-run".into(),
        ])
        .expect("request");
        assert!(request.dry_run);
        for into in [
            "/srv/owner/.cache/tmp/lane-alpha-R/gate",
            "/srv/owner/.cache/tmp/external-gate",
            "/srv/runs/R/gate",
        ] {
            let error = destination_allowed(
                Path::new(into),
                Path::new("/srv/owner/.cache/tmp/lane-alpha-R"),
                Path::new("/srv/runs"),
            )
            .expect_err("inside protected roots");
            assert_eq!(error.kind, "checkout-destination");
            assert!(
                error
                    .detail
                    .contains("temporary home root or the runs root")
            );
        }
        assert_eq!(
            CheckoutRequest::parse(&[
                "alpha".into(),
                "R".into(),
                "--repo".into(),
                "bad/name".into(),
                "--into".into(),
                "/srv/external/R".into(),
            ])
            .expect_err("bad repo")
            .kind,
            "checkout-usage"
        );
    }

    /// ´test:unit:checkout-target-refuses-nonempty-and-linked-destinations´
    #[test]
    fn checkout_target_refuses_nonempty_and_linked_destinations() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let parent =
            crate::home::pin_parent(fixture.path(), nix::unistd::Uid::effective().as_raw())
                .expect("pinned parent");
        let target = fixture.path().join("external");
        assert!(
            target_at(&parent, &target, nix::unistd::Uid::effective().as_raw())
                .expect("absent preview")
                .is_none()
        );
        assert!(!target.exists());
        fs::create_dir(&target).expect("target");
        mode(&target, 0o700);
        fs::write(target.join("untracked"), b"content").expect("untracked");
        assert_eq!(
            target_at(&parent, &target, nix::unistd::Uid::effective().as_raw())
                .expect_err("nonempty")
                .kind,
            "checkout-destination"
        );
        fs::remove_file(target.join("untracked")).expect("remove fixture file");
        fs::remove_dir(&target).expect("remove fixture directory");
        symlink("other", &target).expect("linked target");
        assert_eq!(
            target_at(&parent, &target, nix::unistd::Uid::effective().as_raw())
                .expect_err("link")
                .kind,
            "checkout-destination"
        );
    }

    /// ´test:unit:checkout-clones-only-verified-preserved-objects´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn checkout_clones_only_verified_preserved_objects() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let driver = fixture.path().join("driver");
        let preserved = driver.join("preserved/1");
        let sources = preserved.join("sources");
        fs::create_dir_all(&sources).expect("preserved sources");
        fs::create_dir(preserved.join("inbox")).expect("inbox");
        fs::create_dir(preserved.join("outbox")).expect("outbox");
        for path in [
            &driver,
            &driver.join("preserved"),
            &preserved,
            &sources,
            &preserved.join("inbox"),
            &preserved.join("outbox"),
        ] {
            mode(path, 0o700);
        }
        let bare = sources.join("tools.git");
        git(Command::new("/usr/bin/git")
            .args(["init", "-q", "--bare"])
            .arg(&bare));
        disable_auto_maintenance(&bare.join("config"));
        mode(&bare, 0o700);
        mode(&bare.join("config"), 0o600);
        let work = fixture.path().join("work");
        git(Command::new("/usr/bin/git").args(["init", "-q"]).arg(&work));
        disable_auto_maintenance(&work.join(".git/config"));
        fs::write(work.join("note"), b"preserved commit\n").expect("note");
        git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&work)
            .args(["add", "note"]));
        git(Command::new("/usr/bin/git").arg("-C").arg(&work).args([
            "-c",
            "user.name=Worker",
            "-c",
            "user.email=worker@invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "fixture",
        ]));
        git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&work)
            .arg("push")
            .arg(&bare)
            .arg("HEAD:refs/heads/lane/R"));
        secure_tree(&bare);
        let object = String::from_utf8(git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&work)
            .args(["rev-parse", "HEAD"])))
        .expect("object");
        let object = object.trim();
        let mut files = Vec::new();
        manifest(&preserved, &preserved, &mut files);
        let driver_fd = nix::fcntl::open(
            &driver,
            nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .expect("driver descriptor");
        let uid = nix::unistd::Uid::effective().as_raw();
        let source =
            verify_preserved_copy(&driver_fd, &driver, 1, &files, "tools", "R", object, uid)
                .expect("preserved source verified");
        assert_eq!(source.path, bare);
        let external = fixture.path().join("external");
        fs::create_dir(&external).expect("external checkout directory");
        mode(&external, 0o700);
        let target = nix::fcntl::open(
            &external,
            nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
            nix::sys::stat::Mode::empty(),
        )
        .expect("target descriptor");
        clone_checkout(&source.fd, &target, "R", object).expect("external checkout");
        let checked = String::from_utf8(git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&external)
            .args(["rev-parse", "HEAD"])))
        .expect("checked object");
        assert_eq!(checked.trim(), object);
        let identity = String::from_utf8(git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&external)
            .args(["config", "--local", "--get", "user.name"])))
        .expect("identity");
        assert_eq!(identity.trim(), "Lane Worker");
        fs::write(bare.join("description"), b"changed after checkpoint\n")
            .expect("change preserved file");
        assert_eq!(
            verify_preserved_copy(&driver_fd, &driver, 1, &files, "tools", "R", object, uid)
                .expect_err("changed preservation")
                .kind,
            "checkout-checkpoint"
        );
    }

    /// ´test:unit:checkout-record-retains-two-source-checkouts´
    #[test]
    fn checkout_record_retains_two_source_checkouts() {
        assert_eq!(
            super::checkout_fields(&json!({"schema":1,"worker_uid":3000}))
                .expect_err("older record shape")
                .kind,
            "checkout-record"
        );
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":1,"imports":[],
            "rounds":[{"step":"dispatch","reply_designation":{"state":"unmeasured"}}]});
        super::append_checkout(
            &mut record,
            1,
            "tools",
            &"1".repeat(40),
            Path::new("/external/tools"),
            super::instant,
        )
        .expect("first source");
        super::append_checkout(
            &mut record,
            1,
            "notes",
            &"2".repeat(40),
            Path::new("/external/notes"),
            super::instant,
        )
        .expect("second source");
        assert_eq!(record["checkouts"].as_array().expect("checkouts").len(), 2);
        assert_eq!(
            record["rounds"][0]["reply_designation"],
            json!({"state":"unmeasured"})
        );
        assert_eq!(record["checkouts_omitted"], 0);
        assert_eq!(
            super::append_checkout(
                &mut record,
                1,
                "tools",
                &"1".repeat(40),
                Path::new("/external/again"),
                super::instant,
            )
            .expect_err("duplicate source and checkpoint")
            .kind,
            "checkout-duplicate"
        );
        assert_eq!(record["checkouts"].as_array().expect("checkouts").len(), 2);
    }

    /// ´test:unit:marked-import-checkout-tuple-survives-bounded-retention´
    #[test]
    fn marked_import_checkout_tuple_survives_bounded_retention() {
        let object = "a".repeat(40);
        let other_object = "b".repeat(40);
        let checkpoint = json!({"index":1,"instant_unix_ns":1,"round_after":"a","files":[],"bares":[{"name":"repo0","declared":true,"seed":null,"lane_ref":"present","object":object}]});
        let mut record = json!({"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":1,"imports":[{"checkpoint_index":1,"repo":"repo0","object":object,"instant_unix_ns":2}],"checkpoints":[checkpoint]});
        for index in 0..17 {
            let repo = format!("repo{index}");
            super::append_checkout(
                &mut record,
                1,
                &repo,
                if index == 0 { &object } else { &other_object },
                Path::new("/external/checkout"),
                || Ok(3),
            )
            .expect("bounded checkout");
        }
        let checkouts = record["checkouts"].as_array().expect("checkouts");
        assert_eq!(checkouts.len(), 16);
        assert_eq!(record["checkouts_omitted"], 1);
        assert!(checkouts.iter().any(|entry| entry["repo"] == "repo0"));
        assert!(!checkouts.iter().any(|entry| entry["repo"] == "repo1"));
    }

    /// ´test:unit:checkout-failed-clone-and-recovery-explain-left-directory´
    #[test]
    fn checkout_failed_clone_and_recovery_explain_left_directory() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        let bad_source = fixture.path().join("bad-source");
        for path in [&root, &outside, &bad_source] {
            fs::create_dir(path).expect("directory");
            mode(path, 0o700);
        }
        let destination = outside.join("R");
        fs::create_dir(&destination).expect("destination");
        mode(&destination, 0o700);
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let source = crate::home::pin_parent(&bad_source, owner).expect("source descriptor");
        let target = crate::home::pin_parent(&destination, owner).expect("target descriptor");
        let first = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":first,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":super::instant().expect("attempt instant")},
            "rounds":[{"step":"dispatch","reply_designation":{"state":"unmeasured"}}]});
        super::publish_record(&root_fd, "R", &record, first).expect("pending before clone");
        let error = super::clone_checkout(&source, &target, "R", &"1".repeat(40))
            .expect_err("bad source interrupts clone");
        assert!(error.detail.contains("pack-objects stderr: fatal:"));
        assert!(destination.join(".git").exists());
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            first,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "yes",
        )
        .expect("failure disposition");
        assert!(record.get("checkout_pending").is_none());
        assert_eq!(record["checkout_attempts"][0]["residue"], true);
        assert_eq!(record["checkout_attempts"][0]["created_observed"], "yes");
        assert_eq!(
            record["checkout_attempts"][0]["disposition"],
            "left-for-owner"
        );
        let second = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        record["checkout_pending"] = json!({"index":2,"token":second,"checkpoint_index":1,"repo":"notes","directory":destination,"object":"2".repeat(40),"preexisting":false,"attempt_instant_unix_ns":super::instant().expect("attempt instant")});
        record["checkout_next_index"] = json!(3);
        super::publish_record(&root_fd, "R", &record, second).expect("interrupted marker");
        super::recover_pending(fixture.path(), &root, "R", None, "interrupted clone")
            .expect("owner recovery");
        let saved = super::read_record(&root_fd, "R", owner).expect("saved record");
        assert!(saved.get("checkout_pending").is_none());
        assert_eq!(
            saved["checkout_attempts"]
                .as_array()
                .expect("attempts")
                .len(),
            2
        );
        assert_eq!(saved["checkout_attempts"][1]["token"], second);
        assert_eq!(saved["checkout_attempts"][1]["created_observed"], "unknown");
        assert_eq!(
            saved["rounds"][0]["reply_designation"],
            json!({"state":"unmeasured"})
        );
        assert!(destination.join(".git").exists());
    }

    /// ´test:unit:checkout-clock-refusal-publishes-premeasured-attempt´
    #[test]
    fn checkout_clock_refusal_publishes_premeasured_attempt() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        fs::create_dir(&root).expect("runs");
        fs::create_dir(&outside).expect("outside");
        mode(&root, 0o700);
        mode(&outside, 0o700);
        let destination = outside.join("R");
        fs::create_dir(&destination).expect("created destination");
        mode(&destination, 0o700);
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let token = "cccccccccccccccccccccccccccccccc";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"imports":[],"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
        let error = super::append_checkout(
            &mut record,
            1,
            "tools",
            &"1".repeat(40),
            &destination,
            || {
                Err(crate::error::LaneError::operation(
                    "checkout-clock",
                    "clock refused",
                ))
            },
        )
        .expect_err("clock refusal");
        assert_eq!(error.kind, "checkout-clock");
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            token,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "yes",
        )
        .expect("attempt published without another clock read");
        let saved = super::read_record(&root_fd, "R", owner).expect("saved record");
        assert!(saved.get("checkout_pending").is_none());
        assert_eq!(saved["checkout_attempts"][0]["refusal"], "checkout-clock");
        assert_eq!(saved["checkout_attempts"][0]["instant_unix_ns"], 123);
    }

    /// ´test:unit:checkout-completion-publication-failure-records-attempt´
    #[test]
    fn checkout_completion_publication_failure_records_attempt() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        fs::create_dir(&root).expect("runs");
        fs::create_dir(&outside).expect("outside");
        mode(&root, 0o700);
        mode(&outside, 0o700);
        let destination = outside.join("R");
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let token = "abababababababababababababababab";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
        nix::sys::stat::mkdirat(&parent, "R", nix::sys::stat::Mode::S_IRWXU)
            .expect("destination created after marker");
        let mut completed = record.clone();
        completed
            .as_object_mut()
            .expect("record object")
            .remove("checkout_pending");
        completed["checkouts"] = json!([{"checkpoint_index":1,"object":"1".repeat(40),"directory":destination,"repo":"tools","instant_unix_ns":124}]);
        super::FAIL_PUBLICATION_ONCE.with(|fail| fail.set(true));
        let error = super::publish_record(&root_fd, "R", &completed, token)
            .expect_err("injected completion publication failure");
        assert_eq!(error.kind, "checkout-record");
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            token,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "yes",
        )
        .expect("attempt published after completion refusal");
        let saved = super::read_record(&root_fd, "R", owner).expect("saved refusal");
        assert!(saved.get("checkout_pending").is_none());
        assert_eq!(saved["checkout_attempts"][0]["refusal"], "checkout-record");
        assert_eq!(saved["checkout_attempts"][0]["created_observed"], "yes");
        assert!(destination.is_dir());
    }

    /// ´test:unit:checkout-open-temporary-failures-clean-or-name-residue´
    #[test]
    fn checkout_open_temporary_failures_clean_or_name_residue() {
        for (stage, fail_cleanup) in [
            (super::PublicationFault::Write, false),
            (super::PublicationFault::Rename, false),
            (super::PublicationFault::Write, true),
        ] {
            let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
            mode(fixture.path(), 0o700);
            let root = fixture.path().join("runs");
            let outside = fixture.path().join("outside");
            fs::create_dir(&root).expect("runs");
            fs::create_dir(&outside).expect("outside");
            mode(&root, 0o700);
            mode(&outside, 0o700);
            let destination = outside.join("R");
            let owner = nix::unistd::Uid::effective().as_raw();
            let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
            let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
            let token = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
            let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
            super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
            nix::sys::stat::mkdirat(&parent, "R", nix::sys::stat::Mode::S_IRWXU)
                .expect("destination created after marker");
            let mut completed = record.clone();
            completed
                .as_object_mut()
                .expect("record object")
                .remove("checkout_pending");
            completed["checkouts"] = json!([{"checkpoint_index":1,"object":"1".repeat(40),"directory":destination,"repo":"tools","instant_unix_ns":124}]);
            super::FAIL_AFTER_OPEN_ONCE.with(|fail| fail.set(Some(stage)));
            if fail_cleanup {
                super::FAIL_UNLINK_ONCE.with(|fail| fail.set(true));
            }
            let error = super::publish_record(&root_fd, "R", &completed, token)
                .expect_err("injected failure after temporary open");
            assert_eq!(error.kind, "checkout-record");
            super::record_failure(
                &root_fd,
                "R",
                &mut record,
                token,
                &error,
                &super::residue(Some(&parent), &destination, owner),
                "yes",
            )
            .expect("indexed refusal");
            let saved = super::read_record(&root_fd, "R", owner).expect("saved refusal");
            assert!(saved.get("checkout_pending").is_none());
            assert_eq!(saved["checkout_attempts"][0]["refusal"], "checkout-record");
            let temporaries = fs::read_dir(&root)
                .expect("runs root")
                .map(|entry| {
                    entry
                        .expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|name| {
                    std::path::Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext == "tmp")
                })
                .collect::<Vec<_>>();
            if fail_cleanup {
                let [temporary] = temporaries.as_slice() else {
                    panic!("one named residue is required")
                };
                let detail = saved["checkout_attempts"][0]["detail"]
                    .as_str()
                    .expect("detail");
                assert!(detail.contains(temporary));
                assert!(detail.contains("step=write"));
            } else {
                assert!(
                    temporaries.is_empty(),
                    "temporary publication file remained"
                );
            }
            assert!(destination.is_dir());
        }
    }

    /// ´test:unit:checkout-mkdir-exists-never-claims-invocation-created-directory´
    #[test]
    fn checkout_mkdir_exists_never_claims_invocation_created_directory() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        fs::create_dir(&root).expect("runs");
        fs::create_dir(&outside).expect("outside");
        mode(&root, 0o700);
        mode(&outside, 0o700);
        let destination = outside.join("R");
        fs::create_dir(&destination).expect("other process created destination");
        mode(&destination, 0o700);
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let token = "dddddddddddddddddddddddddddddddd";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
        let mkdir = nix::sys::stat::mkdirat(&parent, "R", nix::sys::stat::Mode::S_IRWXU);
        assert_eq!(mkdir, Err(nix::errno::Errno::EEXIST));
        let error = crate::error::LaneError::input("checkout-destination", "R: EEXIST");
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            token,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "no",
        )
        .expect("failed mkdir attempt");
        assert_eq!(record["checkout_attempts"][0]["residue"], true);
        assert_eq!(record["checkout_attempts"][0]["created_observed"], "no");
    }

    /// ´test:unit:checkout-attempt-reserve-measures-escaped-path-at-reader-limit´
    #[test]
    fn checkout_attempt_reserve_measures_escaped_path_at_reader_limit() {
        let directory = format!("/external/{}", "\u{0001}".repeat(160));
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","checkpoint_index":1,"repo":"tools","directory":directory,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        let base = super::attempt_bound(&record).expect("attempt bound");
        let padding = usize::try_from(super::MAX_RESERVATION_BYTES).expect("reader bound") - base;
        record["padding"] = json!("x".repeat(padding));
        let pending_size = serde_json::to_vec(&record).expect("pending bytes").len();
        assert!(pending_size as u64 <= super::MAX_RESERVATION_BYTES);
        assert!(
            super::attempt_bound(&record).expect("expanded attempt") as u64
                > super::MAX_RESERVATION_BYTES
        );
        assert_eq!(
            super::pending_fits(&record)
                .expect_err("attempt exceeds bound before creation")
                .kind,
            "checkout-size"
        );
        assert!(
            serde_json::to_string(&super::detail_bytes(&"\u{0001}".repeat(256)))
                .expect("encoded detail")
                .len()
                <= 256
        );
    }

    /// ´test:unit:checkout-attempt-reader-refuses-contradictory-observations´
    #[test]
    fn checkout_attempt_reader_refuses_contradictory_observations() {
        let attempt = json!({"index":1,"token":"ffffffffffffffffffffffffffffffff","checkpoint_index":1,"repo":"tools","directory":"/external/R","refusal":"checkout-git","detail":"failed","residue":true,"path_valid":true,"path_error":"","created_observed":"yes","instant_unix_ns":123,"disposition":"left-for-owner"});
        let record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[attempt],"checkout_next_index":2});
        super::checkout_fields(&record).expect("valid observation");
        for (residue, path_valid, created) in [
            (Value::Null, true, "unknown"),
            (Value::Bool(false), true, "yes"),
            (Value::Bool(false), false, "no"),
        ] {
            let mut malformed = record.clone();
            malformed["checkout_attempts"][0]["residue"] = residue;
            malformed["checkout_attempts"][0]["path_valid"] = json!(path_valid);
            malformed["checkout_attempts"][0]["created_observed"] = json!(created);
            let original = serde_json::to_vec(&malformed).expect("original bytes");
            assert_eq!(
                super::checkout_fields(&malformed)
                    .expect_err("contradictory attempt")
                    .kind,
                "checkout-record"
            );
            assert_eq!(
                serde_json::to_vec(&malformed).expect("retained bytes"),
                original
            );
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use superloop_cli_common::platform::access::AccessPolicy;

    use super::{
        CheckoutRequest, case_twin, clone_with, destination_allowed, git, git_arguments,
        git_environment, git_program, lock_record, publish_record, random_token, read_record,
        read_record_bound, require_plain_settings, residue, search_path, target_at,
    };
    use crate::account::Account;
    use crate::error::LaneError;
    use crate::held::HeldDir;
    use crate::pinned::fixtures::{
        file, folder, junction, open_to_stranger, private, shared, system_program,
    };

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn record() -> Value {
        json!({"schema":1,"host":"windows","loop":"alpha","run":"r","rounds":[],"plan":{"engine":"confined"}})
    }

    /// ´test:unit:windows-checkout-target-must-be-absent-or-empty´
    #[test]
    fn windows_checkout_target_must_be_absent_or_empty() {
        let fixture = tempfile::tempdir().expect("parent");
        let parent = HeldDir::open_root(fixture.path()).expect("held parent");
        let into = fixture.path().join("out");
        let target = || target_at(&parent, &into, Account::Owner);
        assert!(target().expect("absent target").is_none());
        assert_eq!(
            residue(Some(&parent), &into, Account::Owner),
            (Some(false), true, String::new())
        );

        folder(fixture.path(), "out", &private().for_subtree());
        assert!(target().expect("empty target").is_some());
        file(&into, "present", &private(), b"kept");
        let error = target().expect_err("filled target");
        assert_eq!((error.status, error.kind), (2, "checkout-destination"));
        assert!(error.detail.ends_with("is not empty"), "{error}");
        assert_eq!(fs::read(into.join("present")).expect("kept file"), b"kept");

        fs::remove_dir_all(&into).expect("remove target");
        junction(&into, fixture.path());
        assert_eq!(
            target().expect_err("linked target").kind,
            "checkout-destination"
        );
        let found = residue(Some(&parent), &into, Account::Owner);
        assert_eq!((found.0, found.1), (Some(true), false));
    }

    /// ´test:unit:windows-checkout-destination-is-compared-by-identity´
    #[test]
    fn windows_checkout_destination_is_compared_by_identity() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let runs = folder(root, "runs", &private().for_subtree());
        let homes = folder(root, "homes", &private().for_subtree());
        folder(root, "outside", &private());
        let allowed = |into: PathBuf| destination_allowed(&into, &homes.join("lane"), &runs);
        allowed(root.join("outside").join("new")).expect("a place outside both roots");
        // The host finds the same folder under another letter case.
        for into in [
            runs.join("new"),
            root.join("RUNS"),
            root.join("Runs").join("new"),
            root.join("HOMES").join("lane").join("new"),
        ] {
            let error = allowed(into).expect_err("a place in a root");
            assert_eq!((error.status, error.kind), (2, "checkout-destination"));
        }
    }

    /// ´test:unit:windows-checkout-request-refuses-names-the-host-rewrites´
    #[test]
    fn windows_checkout_request_refuses_names_the_host_rewrites() {
        let parse = |into: &str| {
            CheckoutRequest::parse(
                &["alpha", "r", "--repo", "tool", "--into", into].map(str::to_owned),
            )
            .map(|request| request.into)
            .map_err(|error| (error.status, error.kind))
        };
        assert_eq!(parse(r"C:\work\out"), Ok(PathBuf::from(r"C:\work\out")));
        for into in [
            r"C:\work\..\out",
            r"C:out",
            r"\out",
            r"out",
            r"C:\work\out.",
            r"C:\work\out ",
            r"C:\work\out:stream",
        ] {
            assert_eq!(parse(into), Err((2, "checkout-usage")), "{into}");
        }
    }

    /// ´test:unit:windows-run-record-needs-the-owners-rule-one-name-and-this-host´
    #[test]
    fn windows_run_record_needs_the_owners_rule_one_name_and_this_host() {
        let attempt = |policy: &AccessPolicy, record: &Value, change: &dyn Fn(&Path)| {
            let fixture = tempfile::tempdir().expect("runs root");
            let bytes = serde_json::to_vec(record).expect("record bytes");
            let path = file(fixture.path(), ".reservation-r.json", policy, &bytes);
            change(&path);
            let runs = HeldDir::open_root(fixture.path()).expect("held runs root");
            read_record_bound(&runs, "r", Account::Owner)
                .map_err(|error| (error.status, error.kind))
        };
        let nothing = |_: &Path| {};
        attempt(&private(), &record(), &nothing).expect("the owner's record");
        let refused = Err((2, "checkout-record"));
        assert_eq!(attempt(&shared(), &record(), &nothing), refused);
        assert_eq!(
            attempt(&private(), &record(), &|path| open_to_stranger(path)),
            refused
        );
        assert_eq!(
            attempt(&private(), &record(), &|path| {
                fs::hard_link(path, path.with_extension("second")).expect("second name");
            }),
            refused
        );
        let mut other = record();
        other["schema"] = json!(2);
        assert_eq!(attempt(&private(), &other, &nothing), refused);

        let unsupported = Err((2, "host-unsupported"));
        let mut container = record();
        container["plan"] = json!({"runtime_argv":["podman"]});
        assert_eq!(attempt(&private(), &container, &nothing), unsupported);
        let mut elsewhere = record();
        elsewhere.as_object_mut().expect("record").remove("host");
        assert_eq!(attempt(&private(), &elsewhere, &nothing), unsupported);
        let mut pinned = record();
        pinned["door_pin_history"] = json!([]);
        assert_eq!(attempt(&private(), &pinned, &nothing), unsupported);
    }

    /// ´test:unit:windows-run-record-is-replaced-as-a-whole´
    #[test]
    fn windows_run_record_is_replaced_as_a_whole() {
        let fixture = tempfile::tempdir().expect("runs root");
        let runs = HeldDir::open_root(fixture.path()).expect("held runs root");
        publish_record(&runs, "r", &record(), TOKEN).expect("first record");
        let mut second = record();
        second["phase"] = json!("settled");
        publish_record(&runs, "r", &second, TOKEN).expect("second record");
        assert_eq!(
            read_record(&runs, "r", Account::Owner).expect("record"),
            second
        );
        assert_eq!(fs::read_dir(fixture.path()).expect("listing").count(), 1);

        // A folder under the record's name is not replaced, and nothing is left beside it.
        folder(fixture.path(), ".reservation-s.json", &private());
        let error = publish_record(&runs, "s", &record(), TOKEN).expect_err("occupied name");
        assert_eq!(error.kind, "checkout-record");
        assert_eq!(fs::read_dir(fixture.path()).expect("listing").count(), 2);

        let token = random_token().expect("token");
        assert_eq!(token.len(), 32);
        assert_ne!(token, random_token().expect("another token"));
    }

    /// ´test:unit:windows-paths-that-differ-in-case-alone-are-found´
    #[test]
    fn windows_paths_that_differ_in_case_alone_are_found() {
        assert_eq!(case_twin(&["a/one", "a/two", "B"]), None);
        assert_eq!(case_twin(&["a/One", "a/one"]), Some(("a/One", "a/one")));
        // Two folders merge although no file name repeats.
        assert_eq!(case_twin(&["Docs/one", "docs/two"]), Some(("Docs", "docs")));
    }

    /// ´test:unit:windows-checkout-dry-run-creates-no-lock-file´
    #[test]
    fn windows_checkout_dry_run_creates_no_lock_file() {
        let fixture = tempfile::tempdir().expect("runs root");
        let request = CheckoutRequest {
            loop_name: "alpha".into(),
            run: "r".into(),
            repo: "tool".into(),
            into: PathBuf::from(r"C:\work\out"),
            dry_run: true,
            invocation_token: None,
        };
        let error = lock_record(fixture.path(), &request, Account::Owner)
            .map(drop)
            .expect_err("no earlier writer");
        assert_eq!((error.status, error.kind), (2, "checkout-record"));
        assert!(error.detail.starts_with(".letter-r.lock: "), "{error}");
        assert_eq!(fs::read_dir(fixture.path()).expect("listing").count(), 0);
    }

    /// ´test:unit:windows-git-comes-from-an-absolute-search-folder´
    #[test]
    fn windows_git_comes_from_an_absolute_search_folder() {
        let fixture = tempfile::tempdir().expect("programs");
        let program = file(fixture.path(), "git.exe", &private(), b"");
        let search =
            std::env::join_paths([Path::new("tools"), fixture.path()]).expect("search path");
        assert_eq!(git_program(&search).expect("program"), program);
        fs::remove_file(program).expect("remove program");
        let error = git_program(&search).expect_err("no program");
        assert_eq!((error.status, error.kind), (2, "checkout-git"));
    }

    /// Run the host's git as the checkout does, but without the check of who can replace it.
    fn host_git(
        target: &Path,
        objects: &[(&str, &str)],
        words: &[&str],
        step: &str,
    ) -> Result<String, LaneError> {
        let output = std::process::Command::new("git")
            .args(git_arguments(words))
            .env_clear()
            .envs(git_environment(objects)?)
            .current_dir(target)
            .output()
            .expect("git");
        if !output.status.success() {
            return Err(LaneError::input(
                "checkout-git",
                format!("{step}: {}", String::from_utf8_lossy(&output.stderr)),
            ));
        }
        Ok(String::from_utf8(output.stdout).expect("git text"))
    }

    fn commit(source: &Path) -> String {
        let git = |words: &[&str]| host_git(source, &[], words, "fixture").expect("fixture git");
        git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@invalid",
            "commit",
            "-q",
            "-m",
            "fixture",
        ]);
        git(&["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn cloned(root: &Path, into: &str, object: &str) -> Result<PathBuf, LaneError> {
        let bare = HeldDir::open_root(&root.join("source").join(".git")).expect("held source");
        let target = folder(root, into, &private().for_subtree());
        let held = HeldDir::open_root(&target).expect("held target");
        clone_with(host_git, &bare, &held, "r", object).map(|()| target)
    }

    /// ´test:unit:windows-bare-settings-stay-as-checked-while-they-are-held´
    #[test]
    fn windows_bare_settings_stay_as_checked_while_they_are_held() {
        let fixture = tempfile::tempdir().expect("fixture");
        let bare = HeldDir::open_root(fixture.path()).expect("held folder");
        assert!(require_plain_settings(&bare).expect("new bare").is_none());
        let config = file(
            fixture.path(),
            "config",
            &private(),
            b"[core]\n\tbare = true\n",
        );
        let held = require_plain_settings(&bare).expect("plain settings");
        assert!(held.is_some());
        let include = "[include]\n\tpath = other\n";
        fs::write(&config, include).expect_err("change during the hold");
        fs::remove_file(&config).expect_err("removal during the hold");
        assert!(fs::read(&config).is_ok(), "git reads the settings");
        drop(held);
        fs::write(&config, include).expect("change after the hold");
        let error = require_plain_settings(&bare).expect_err("include");
        assert_eq!((error.status, error.kind), (2, "bare-settings"));
    }

    /// The first call lists the tree, so its refusal comes before any other step.
    ///
    /// ´test:unit:windows-checkout-names-a-tree-beyond-the-listing-limit´
    #[test]
    fn windows_checkout_names_a_tree_beyond_the_listing_limit() {
        let fixture = tempfile::tempdir().expect("fixture");
        let held = HeldDir::open_root(fixture.path()).expect("held folder");
        let object = "0".repeat(40);
        let error = clone_with(
            |_, _, words, _| {
                assert!(words.contains(&"ls-tree"), "{words:?}");
                Err(LaneError::operation(
                    "checkout-git",
                    "git.exe exceeded output limit",
                ))
            },
            &held,
            &held,
            "r",
            &object,
        )
        .expect_err("a long listing");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));
    }

    /// ´test:unit:windows-checkout-keeps-recorded-bytes-and-refuses-unstorable-trees´
    #[test]
    fn windows_checkout_keeps_recorded_bytes_and_refuses_unstorable_trees() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let source = folder(root, "source", &private().for_subtree());
        let git = |words: &[&str]| host_git(&source, &[], words, "fixture").expect("fixture git");
        git(&["init", "-q"]);
        let deep = [
            "a".repeat(100),
            "b".repeat(100),
            "c".repeat(100),
            "text".into(),
        ]
        .iter()
        .collect::<PathBuf>();
        fs::create_dir_all(source.join(&deep).parent().expect("folder")).expect("deep folder");
        fs::write(source.join(&deep), b"one\r\ntwo\n").expect("deep file");
        let marked = source.join("marked");
        fs::create_dir(&marked).expect("folder with attributes");
        fs::write(marked.join(".gitattributes"), b"* text=auto\n").expect("attributes");
        fs::write(marked.join("lines"), b"one\ntwo\n").expect("text file");
        git(&["add", "-A"]);
        let object = commit(&source);
        let target = cloned(root, "long", &object).expect("checkout");
        assert!(target.join(&deep).as_os_str().len() > 260);
        assert_eq!(
            fs::read(target.join(&deep)).expect("deep copy"),
            b"one\r\ntwo\n"
        );
        assert_eq!(
            fs::read(target.join("marked").join("lines")).expect("text copy"),
            b"one\ntwo\n"
        );
        cloned(root, "other", &"0".repeat(40)).expect_err("an absent object");

        fs::write(source.join("blob"), b"case").expect("content");
        let blob = git(&["hash-object", "-w", "blob"]).trim().to_owned();
        let record = |mode: &str, name: &str| {
            let entry = format!("{mode},{blob},{name}");
            git(&[
                "-c",
                "core.ignorecase=false",
                "update-index",
                "--add",
                "--cacheinfo",
                &entry,
            ]);
        };
        let refusal = |into: &str| {
            let error = cloned(root, into, &commit(&source)).expect_err(into);
            assert_eq!((error.status, error.kind), (2, "host-unsupported"));
            let left = fs::read_dir(root.join(into)).expect("destination").count();
            assert_eq!(left, 0, "{into}");
            error.detail
        };
        record("100644", "Name");
        record("100644", "name");
        let detail = refusal("case");
        assert!(detail.contains("\"Name\" and \"name\""), "{detail}");
        record("120000", "pointer");
        let detail = refusal("link");
        assert!(detail.contains("symbolic link \"pointer\""), "{detail}");
    }

    /// ´test:unit:windows-checkout-starts-only-a-protected-git´
    #[test]
    fn windows_checkout_starts_only_a_protected_git() {
        // The word of the refused start stays that of the program check.
        let fixture = tempfile::tempdir().expect("programs");
        let bytes = fs::read(system_program("whoami.exe")).expect("system program");
        let program = file(fixture.path(), "git.exe", &private(), &bytes);
        crate::pinned::owner_executable(&program, Account::Owner).expect("the owner's program");
        open_to_stranger(&program);
        let error = crate::build::run_checked(
            &program,
            Vec::new(),
            &git_environment(&[]).expect("environment"),
            fixture.path(),
            30,
            "checkout-git",
        )
        .expect_err("a program that others replace");
        assert_eq!((error.status, error.kind), (2, "owner-program"));
    }

    /// A host without a git below its program folder has nothing to show here.
    ///
    /// ´test:unit:windows-checkout-starts-the-git-of-the-program-folder´
    #[test]
    fn windows_checkout_starts_the_git_of_the_program_folder() {
        let programs = superloop_cli_common::platform::process::program_files_directory()
            .expect("program folder");
        let Ok(program) = git_program(&search_path()) else {
            return;
        };
        if !program.starts_with(&programs) {
            return;
        }
        let fixture = tempfile::tempdir().expect("folder");
        let version = git(fixture.path(), &[], &["--version"], "version").expect("installed git");
        assert!(version.starts_with("git version "), "{version}");
    }
}
