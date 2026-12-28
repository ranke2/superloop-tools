//! Windows siblings of the checkpoint's reads, copies and locks, built on held directories
//! and access rules.
//!
//! The parameters follow the Unix functions; a role takes the place of a user number. A
//! mode that names the owner alone asks for that exact rule, and every other mode asks
//! that nobody but the trusted ones can replace the object. The command runs in one
//! process, so no private sibling exists. A copy holds a file's main content; other
//! streams of a file are not listed by the platform layer and not kept.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    create_dir_with, create_new_with, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, DirError, EntryKind, link_count};
use superloop_cli_common::platform::identity::{Principal, Role};

use super::super::{checkout, follow, lock_mailbox, lock_run_preparation};
use super::{
    CheckpointRequest, MAX_DEPTH, MAX_FILES, ResidueObservation, pending_marker,
    private_run_with_plan, read_reservation, record_failure, refused, reservation_path,
};
use crate::account::{AccessRule, Account};
use crate::build::read_digest;
use crate::error::LaneError;
use crate::held::{HeldDir, HeldLock, current_owner, verify_private};
use crate::home;
use crate::host_refusal::{detail, refused as unsupported};
use crate::pinned::{private_policy, trusted};
use crate::plan::Plan;

/// Whose objects a directory holds, which decides who may replace them.
#[derive(Clone, Copy, Debug)]
pub enum Party<'a> {
    /// The owner, who is the loop's identity too.
    Owner,
    /// The owner together with the container profile of one run.
    Worker { loop_name: &'a str, run: &'a str },
}

impl Party<'_> {
    /// Everyone who may replace an object of the party.
    pub fn trusted(self) -> Result<Vec<Principal>, LaneError> {
        let mut trusted = trusted(Account::Owner)?;
        if let Self::Worker { loop_name, run } = self {
            trusted.push(
                Principal::for_role(loop_name, Role::Run(run))
                    .map_err(|error| LaneError::input("checkpoint-record", detail(&error)))?,
            );
        }
        Ok(trusted)
    }

    const fn account(self) -> Account {
        match self {
            Self::Owner => Account::Owner,
            Self::Worker { .. } => Account::Run,
        }
    }
}

/// Name the party of a role that needs no loop name.
pub fn party(account: Account) -> Result<Party<'static>, LaneError> {
    match account {
        Account::Owner => Ok(Party::Owner),
        _ => Err(unsupported(
            "run record",
            "the loop name of its owner's role",
        )),
    }
}

/// The party that owns a round's directories.
pub fn loop_party(record: &Value) -> Result<Party<'static>, LaneError> {
    follow::round_account(record).and_then(party)
}

/// The run's worker. Its record names a container profile, which the reader compared with
/// the loop and the run.
pub fn recorded_worker<'a>(record: &'a Value, _plan: &mut Plan) -> Result<Party<'a>, LaneError> {
    let word = |key: &str| {
        record[key]
            .as_str()
            .ok_or_else(|| LaneError::input("checkpoint-record", format!("{key} is absent")))
    };
    Ok(Party::Worker {
        loop_name: word("loop")?,
        run: word("run")?,
    })
}

/// Whether a value has the form in which seeding records its source: the text form of a
/// file identity, which names no account.
pub fn recorded_identity(identity: &Value) -> bool {
    let hexadecimal = |word: &str, length: usize| {
        word.len() == length && word.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    identity.as_object().is_some_and(|fields| {
        fields.len() == 1
            && fields
                .get("file")
                .and_then(Value::as_str)
                .and_then(|text| text.split_once('-'))
                .is_some_and(|(volume, file)| hexadecimal(volume, 16) && hexadecimal(file, 32))
    })
}

pub fn pin_parent(path: &Path, owner: Party<'_>) -> Result<HeldDir, LaneError> {
    home::pin_parent(path, owner.account())
}

pub fn pin_loop_round_at(
    runs: &HeldDir,
    runs_root: &Path,
    path: &Path,
    owner: Party<'_>,
) -> Result<HeldDir, LaneError> {
    home::pin_loop_round_at(runs, runs_root, path, owner.account())
}

/// Take both locks of a run. A dry run requires the lock files of an earlier writer, so
/// that the locks themselves never create one for it.
pub fn checkpoint_locks(
    root: &Path,
    run: &str,
    owner: Party<'_>,
    dry_run: bool,
) -> Result<(HeldLock, HeldLock), LaneError> {
    if dry_run {
        let held = pin_parent(root, owner)?;
        for prefix in ["prepare", "letter"] {
            let name = format!(".{prefix}-{run}.lock");
            held.open_file(Path::new(&name), Access::Traverse)
                .map_err(|error| {
                    LaneError::input("checkpoint-record", format!("{name}: {}", detail(&error)))
                })?;
        }
    }
    let preparation = lock_run_preparation(root, run, owner.account())?;
    let mailbox = lock_mailbox(root, run, owner.account())?;
    Ok((preparation, mailbox))
}

/// Compare the rule of an open object with what a mode asks for.
fn checked_object(
    object: BorrowedHandle<'_>,
    path: &Path,
    owner: Party<'_>,
    mode: Option<u32>,
) -> Result<(), LaneError> {
    if let Some(mode) = mode
        && AccessRule::for_mode(mode)? == AccessRule::OwnerOnly
    {
        return current_owner()
            .and_then(|owner| verify_private(object, &owner))
            .map_err(|error| refused("checkpoint-path", path, error));
    }
    verify_only_trusted_can_replace(object, &owner.trusted()?)
        .map_err(|error| refused("checkpoint-path", path, detail(&error)))
}

/// Check a held directory; its type was required when it was opened.
pub fn checked(
    held: &HeldDir,
    path: &Path,
    owner: Party<'_>,
    _directory: bool,
    mode: Option<u32>,
) -> Result<(), LaneError> {
    checked_object(held.as_handle(), path, owner, mode)
}

/// Check a directory of the worker's repositories. The worker shares it with the owner, so
/// no private rule can apply to it.
pub fn checked_source(
    directory: &HeldDir,
    path: &Path,
    owner: Party<'_>,
    _mode: Option<u32>,
) -> Result<(), LaneError> {
    checked(directory, path, owner, true, None)
}

pub fn child(parent: &HeldDir, name: &str, path: &Path) -> Result<HeldDir, LaneError> {
    optional_child(parent, name, path)?
        .ok_or_else(|| refused("checkpoint-path", path, DirError::NotFound))
}

/// Open a directory that may be absent. Another type and a link are refused.
pub fn optional_child(
    parent: &HeldDir,
    name: &str,
    path: &Path,
) -> Result<Option<HeldDir>, LaneError> {
    match parent.open_dir(Path::new(name), Access::Write) {
        Ok(held) => Ok(Some(held)),
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(refused("checkpoint-path", path, detail(&error))),
    }
}

/// Open a checked file. An absent one is `None`.
fn optional_file(
    parent: &HeldDir,
    name: &Path,
    path: &Path,
    owner: Party<'_>,
    mode: Option<u32>,
) -> Result<Option<File>, LaneError> {
    let file = match parent.open_file(name, Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(refused("checkpoint-path", path, detail(&error))),
    };
    checked_object(file.as_handle(), path, owner, mode)?;
    Ok(Some(file))
}

/// Require that no other name reaches the bytes of a file.
fn single_name(file: &File, path: &Path) -> Result<(), LaneError> {
    match link_count(file.as_handle()) {
        Ok(1) => Ok(()),
        Ok(_) => Err(refused(
            "checkpoint-path",
            path,
            "file has more than one name",
        )),
        Err(error) => Err(refused("checkpoint-path", path, detail(&error))),
    }
}

/// Read a file that may be absent, or its beginning when it is longer than the limit.
pub fn optional_text(
    parent: &HeldDir,
    name: &str,
    path: &Path,
    owner: Party<'_>,
    limit: u64,
) -> Result<Option<String>, LaneError> {
    optional_file(parent, Path::new(name), path, owner, None)?
        .map(|file| {
            single_name(&file, path)?;
            let mut value = String::new();
            file.take(limit)
                .read_to_string(&mut value)
                .map_err(|error| refused("checkpoint-ref", path, error))?;
            Ok(value)
        })
        .transpose()
}

/// Read the private settings of a preserved bare after requiring that they lead Git
/// nowhere else.
pub fn bare_config(
    bare: &HeldDir,
    config_path: &Path,
    owner: Party<'_>,
) -> Result<Vec<u8>, LaneError> {
    let _held = checkout::require_plain_settings(bare)
        .map_err(|error| refused("checkpoint-bare", config_path, error.line()))?;
    let config = optional_file(bare, Path::new("config"), config_path, owner, Some(0o600))?
        .ok_or_else(|| refused("checkpoint-path", config_path, DirError::NotFound))?;
    single_name(&config, config_path)?;
    let mut bytes = Vec::new();
    config
        .take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|error| refused("checkpoint-bare", config_path, error))?;
    Ok(bytes)
}

/// Whether a bare holds a path that leads Git elsewhere. The host finds it under any
/// letter case and under a short name, as Git does, so the host answers and not the list
/// of files. A name that it cannot examine counts as present.
pub fn holds_external_path(bare: &HeldDir, recorded: &Path, _files: &[Value]) -> bool {
    let inside = recorded.components().skip(2).collect::<PathBuf>();
    !matches!(
        bare.open_file(&inside, Access::Traverse),
        Err(DirError::NotFound)
    )
}

/// Open a recorded file through every directory that leads to it.
pub fn recorded_file(
    snapshot: &HeldDir,
    snapshot_path: &Path,
    relative: &str,
    owner: Party<'_>,
) -> Result<(File, PathBuf), LaneError> {
    let path = snapshot_path.join(relative);
    let file = optional_file(snapshot, Path::new(relative), &path, owner, None)?
        .ok_or_else(|| refused("checkout-checkpoint", &path, DirError::NotFound))?;
    Ok((file, path))
}

/// The entries of a directory by name.
fn entries(directory: &HeldDir, path: &Path) -> Result<Vec<(String, EntryKind)>, LaneError> {
    let listed = directory
        .read_dir()
        .map_err(|error| refused("checkpoint-path", path, detail(&error)))?;
    if listed.len() > MAX_FILES {
        return Err(refused(
            "checkpoint-size",
            path,
            "file count exceeds reader bound",
        ));
    }
    let mut entries = listed
        .into_iter()
        .map(|entry| {
            entry
                .name
                .into_string()
                .map(|name| (name, entry.kind))
                .map_err(|_| refused("checkpoint-path", path, "entry is not Unicode"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

pub fn directory_names(directory: &HeldDir, path: &Path) -> Result<Vec<String>, LaneError> {
    Ok(entries(directory, path)?
        .into_iter()
        .map(|(name, _)| name)
        .collect())
}

/// Create a directory of the preserved copy, for its owner alone from its first moment.
pub fn make_directory(
    parent: &HeldDir,
    name: &str,
    path: &Path,
    owner: Party<'_>,
) -> Result<HeldDir, LaneError> {
    let policy = private_policy(owner.account(), 0o700)?;
    create_dir_with(parent, OsStr::new(name), &policy)
        .map_err(|error| refused("checkpoint-copy", path, detail(&error)))
}

/// Digest a file from its first byte, wherever its position stands.
pub fn digest(mut file: &File, path: &Path) -> Result<String, LaneError> {
    file.seek(SeekFrom::Start(0))
        .and_then(|_| read_digest(&mut file))
        .map_err(|error| refused("checkpoint-digest", path, error))
}

/// Copy a file's main content into a new file of the owner alone.
fn copy_file(
    mut source: &File,
    target: &HeldDir,
    name: &str,
    path: &Path,
    owner: Party<'_>,
) -> Result<(u64, String), LaneError> {
    let policy = private_policy(owner.account(), 0o600)?;
    let mut copy = create_new_with(target, OsStr::new(name), &policy)
        .map_err(|error| refused("checkpoint-copy", path, detail(&error)))?;
    let copied = std::io::copy(&mut source, &mut copy)
        .and_then(|copied| copy.sync_all().map(|()| copied))
        .map_err(|error| refused("checkpoint-copy", path, error))?;
    same_content(source, &copy, copied, path)
}

/// Read a source and its copy again and require the copied size and one digest.
fn same_content(
    source: &File,
    copy: &File,
    copied: u64,
    path: &Path,
) -> Result<(u64, String), LaneError> {
    let size = |file: &File| {
        file.metadata()
            .map(|found| found.len())
            .map_err(|error| refused("checkpoint-copy", path, error))
    };
    if size(source)? != copied || size(copy)? != copied {
        return Err(refused(
            "checkpoint-copy",
            path,
            "source or copied size changed",
        ));
    }
    let found = digest(copy, path)?;
    if digest(source, path)? != found {
        return Err(refused("checkpoint-copy", path, "copied digest differs"));
    }
    Ok((copied, found))
}

/// List a tree, and copy it when a target is named.
///
/// A second name of a file is refused, except in the worker's own repositories: a local
/// `git clone` gives each object of its source a second name.
pub fn walk(
    source: &HeldDir,
    target: Option<&HeldDir>,
    relative: &Path,
    owner: Party<'_>,
    copy_owner: Party<'_>,
    files: &mut Vec<Value>,
    depth: usize,
) -> Result<(), LaneError> {
    if depth > MAX_DEPTH {
        return Err(refused(
            "checkpoint-size",
            relative,
            "directory depth exceeds bound",
        ));
    }
    for (name, kind) in entries(source, relative)? {
        let path = relative.join(&name);
        match kind {
            EntryKind::Directory => {
                let opened = child(source, &name, &path)?;
                checked(&opened, &path, owner, true, None)?;
                let copied = target
                    .map(|target| make_directory(target, &name, &path, copy_owner))
                    .transpose()?;
                walk(
                    &opened,
                    copied.as_ref(),
                    &path,
                    owner,
                    copy_owner,
                    files,
                    depth + 1,
                )?;
            }
            EntryKind::File => {
                let opened = optional_file(source, Path::new(&name), &path, owner, None)?
                    .ok_or_else(|| refused("checkpoint-path", &path, DirError::NotFound))?;
                if !(matches!(owner, Party::Worker { .. }) && relative.starts_with("sources")) {
                    single_name(&opened, &path)?;
                }
                if files.len() >= MAX_FILES {
                    return Err(refused(
                        "checkpoint-size",
                        &path,
                        "file count exceeds reader bound",
                    ));
                }
                let (size, hash) = if let Some(target) = target {
                    let (size, hash) = copy_file(&opened, target, &name, &path, copy_owner)?;
                    (size, Some(hash))
                } else {
                    let found = opened
                        .metadata()
                        .map_err(|error| refused("checkpoint-path", &path, error))?;
                    (found.len(), None)
                };
                files.push(json!({"path":path,"size":size,"sha256":hash}));
            }
            EntryKind::Link => {
                return Err(refused(
                    "checkpoint-path",
                    &path,
                    "entry is neither a directory nor a regular file",
                ));
            }
        }
    }
    Ok(())
}

pub fn git_from_bare(bare: &HeldDir, args: &[&str]) -> std::io::Result<Output> {
    checkout::bare_git(bare, &[], args).map_err(|error| std::io::Error::other(error.line()))
}

/// Report what an attempt left under its index. An object of another type or rule counts
/// as present and unsafe.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Unix sibling refuses a parent that it cannot search"
)]
pub fn residue_at(
    run_fd: &HeldDir,
    driver_dir: &Path,
    index: u64,
    owner: Party<'_>,
) -> Result<ResidueObservation, LaneError> {
    let private = |parent: &HeldDir, name: &str, path: &Path| {
        let found = optional_child(parent, name, path)?;
        if let Some(found) = &found {
            checked(found, path, owner, true, Some(0o700))?;
        }
        Ok(found)
    };
    let unsafe_path = |present: Option<bool>, error: LaneError| ResidueObservation {
        present,
        valid: false,
        path_error: Some(error.line()),
    };
    let preserved_path = driver_dir.join("preserved");
    let preserved = match private(run_fd, "preserved", &preserved_path) {
        Ok(Some(preserved)) => preserved,
        Ok(None) => return Ok(ResidueObservation::absent()),
        Err(error) => return Ok(unsafe_path(None, error)),
    };
    let name = index.to_string();
    Ok(
        match private(&preserved, &name, &preserved_path.join(&name)) {
            Ok(None) => ResidueObservation::absent(),
            Ok(Some(_)) => ResidueObservation {
                present: Some(true),
                valid: true,
                path_error: None,
            },
            Err(error) => unsafe_path(Some(true), error),
        },
    )
}

/// Refuse a run whose home a harvest has begun to remove.
///
/// The next harvest continues only with the checkpoint of its agreement, so a newer one
/// would bar it for good. On Unix such a collection is final and needs no such refusal.
pub fn refuse_started_collection(record: &Value) -> Result<(), LaneError> {
    if record["collection"].is_null() {
        return Ok(());
    }
    Err(LaneError::input(
        "checkpoint-collection",
        format!(
            "a harvest has begun to collect the run; its state is {}",
            record["collection"]["state"]
        ),
    ))
}

/// Record the attempt of an ended process as refused, so that its index stays explained.
///
/// The preparation lock shows that no other checkpoint of this run is under way. A record
/// of another run or place is left to the refusal of the checkpoint itself.
fn record_interrupted(
    plan: &Plan,
    root: &Path,
    request: &CheckpointRequest,
) -> Result<(), LaneError> {
    let reservation = reservation_path(root, &request.run);
    let _locks = checkpoint_locks(root, &request.run, Party::Owner, false)?;
    let Some(record) = read_reservation(&reservation)? else {
        return Ok(());
    };
    let Some(marker) = pending_marker(&record)? else {
        return Ok(());
    };
    if record["loop"] != request.loop_name
        || record["plan"]["driver_dir"] != plan.driver_dir.display().to_string()
    {
        return Ok(());
    }
    let owner = loop_party(&record)?;
    let run_fd = pin_loop_round_at(
        &pin_parent(root, Party::Owner)?,
        root,
        &plan.driver_dir,
        owner,
    )?;
    let residue = residue_at(&run_fd, &plan.driver_dir, marker.index, owner)?;
    let refusal = LaneError::input(
        "checkpoint-private",
        "interrupted checkpoint recorded by the next invocation",
    );
    record_failure(&reservation, &record, &marker, &refusal, &residue)
}

/// Copy one settled run in the calling process, which holds the locks and the runs root.
///
/// The report says what the copy does not keep.
///
/// # Errors
///
/// Refuses an unsafe root, a run of another host, and what the checkpoint itself refuses.
pub fn run(owner_home: &Path, request: &CheckpointRequest) -> Result<Value, LaneError> {
    let (plan, root, _held) = checkout::open_run(owner_home, &request.loop_name, &request.run)?;
    run_with_plan(plan, &root, request)
}

fn run_with_plan(plan: Plan, root: &Path, request: &CheckpointRequest) -> Result<Value, LaneError> {
    if !request.dry_run {
        record_interrupted(&plan, root, request)?;
    }
    let request = CheckpointRequest {
        loop_name: request.loop_name.clone(),
        run: request.run.clone(),
        dry_run: request.dry_run,
        invocation_token: if request.dry_run {
            None
        } else {
            Some(checkout::random_token()?)
        },
    };
    let driver_dir = plan.driver_dir.clone();
    let mut report = private_run_with_plan(plan, root, &request, Party::Owner)?;
    report["driver_dir"] = json!(driver_dir);
    report["not_preserved"] = json!("alternate data streams");
    Ok(report)
}

#[cfg(test)]
#[path = "checkpoint_windows_tests.rs"]
mod tests;
