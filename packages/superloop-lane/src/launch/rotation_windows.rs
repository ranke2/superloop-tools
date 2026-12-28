//! Windows siblings of the rotation in `rotation.rs`: the record beneath the held runs
//! root, the evidence of the rounds, the next task and the published handover letter.
//!
//! The record, the rounds and the letter belong to the calling owner, so one process
//! reads them all and no private form exists. A new run's worker is the container profile
//! of its run. A changing rotation is refused before it publishes a letter or an intent,
//! because the launch that it would end in is refused; an intent that exists is completed.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use serde_json::Value;
use superloop_cli_common::platform::access::{AccessError, create_new_with};
use superloop_cli_common::platform::dir::{
    Access, DirError, FileIdentity, Kind, identity, stored_path,
};
use superloop_cli_common::platform::publish::{Existing, publish};

use super::{
    NEXT_INTENT_PUBLICATION, RotateRequest, RotationStore, SourceFault, SourceResidue, Worker,
    absent_task, checkout, collect_handover, intent_bytes, present_task, rotate_held, saved_reply,
};
use crate::account::{Account, caller};
use crate::error::LaneError;
use crate::held::{HeldDir, HeldLock, exists_no_follow};
use crate::host_refusal::{detail, refused};
use crate::pinned::private_policy;
use crate::plan::Plan;
use crate::{build, home};

/// The host's number for an object that another process holds.
const SHARING_VIOLATION: i32 = 32;

/// Remove a staged record and name the step that failed, together with what stays.
fn intent_stage_failure(
    root: &HeldDir,
    temporary: &str,
    step: &str,
    error: &dyn std::error::Error,
) -> LaneError {
    let cause = detail(error);
    let text = match root.remove(OsStr::new(temporary), Kind::File) {
        Ok(()) | Err(DirError::NotFound) => format!("{step}: {cause}"),
        Err(cleanup) => format!(
            "{step}: {cause}; temporary-residue={temporary} cleanup={}",
            detail(&cleanup)
        ),
    };
    LaneError::operation("rotate-record", text)
}

impl RotationStore<'_> {
    /// Read a record, or report its absence. Only an absent name is an absence.
    pub(super) fn read(&self, run: &str) -> Result<Option<Value>, LaneError> {
        let name = format!(".reservation-{run}.json");
        match exists_no_follow(self.runs, &name) {
            Ok(false) => Ok(None),
            Ok(true) => checkout::read_record(self.runs, run, self.owner).map(Some),
            Err(error) => Err(LaneError::input(
                "rotate-record",
                format!("{name}: {error}"),
            )),
        }
    }

    /// Replace the record by one with an intent and return the identity of the new file.
    ///
    /// The staged file stays open, so the identity is that of the renamed file and no
    /// later file can take its number. A failed write-through after the rename is returned
    /// beside the identity, because the intent is in place then.
    pub(super) fn publish_intent(
        &self,
        run: &str,
        record: &Value,
    ) -> Result<(String, Option<LaneError>), LaneError> {
        let bytes = intent_bytes(record)?;
        let policy = private_policy(self.owner, 0o600)?;
        let (temporary, mut file) = loop {
            let number = NEXT_INTENT_PUBLICATION.fetch_add(1, Ordering::Relaxed);
            let temporary = format!(
                ".reservation-{run}-rotation-{}-{number}.tmp",
                std::process::id()
            );
            match create_new_with(self.runs, OsStr::new(&temporary), &policy) {
                Ok(file) => break (temporary, file),
                Err(AccessError::Dir(DirError::AlreadyExists)) => {}
                Err(error) => {
                    return Err(intent_stage_failure(
                        self.runs, &temporary, "create", &error,
                    ));
                }
            }
        };
        file.write_all(&bytes)
            .map_err(|error| intent_stage_failure(self.runs, &temporary, "write", &error))?;
        let staged = identity(file.as_handle())
            .map_err(|error| intent_stage_failure(self.runs, &temporary, "stat", &error))?;
        let digest = build::sha256_bytes(&bytes, Path::new(""))
            .map_err(|error| intent_stage_failure(self.runs, &temporary, "digest", &error))?;
        let target = format!(".reservation-{run}.json");
        let published = crate::held::publish_waiting(
            self.runs,
            OsStr::new(&temporary),
            OsStr::new(&target),
            Existing::Replace,
        );
        let unsettled = |cause: &str| {
            LaneError::operation("rotate-record", format!("intent directory sync: {cause}"))
        };
        #[allow(unused_mut, reason = "the tests put a failure in its place")]
        let mut sync_error = match published {
            Ok(_requested) => None,
            Err(error) if error.is_unsettled() => Some(unsettled(&detail(&error))),
            Err(error) => {
                return Err(intent_stage_failure(
                    self.runs, &temporary, "rename", &error,
                ));
            }
        };
        #[cfg(test)]
        {
            if super::FAIL_INTENT_SYNC_ONCE.replace(false) {
                sync_error = Some(unsettled("injected failure"));
            }
            if super::REPLACE_INTENT_AFTER_PUBLICATION_ONCE.replace(false) {
                checkout::publish_record(self.runs, run, record, "fixture-rotation")?;
            }
        }
        Ok((format!("{staged}:{digest}"), sync_error))
    }
}

#[cfg(test)]
pub(super) fn test_directory(path: &Path) -> HeldDir {
    HeldDir::open_root(path).expect("fixture directory")
}

/// Whether the held configuration directory holds an object of this name, a link included.
pub(super) fn source_present(directory: &HeldDir, name: &str) -> Result<bool, LaneError> {
    exists_no_follow(directory, name).map_err(|error| {
        LaneError::input(
            "rotation-attempts",
            format!("source residue {name} cannot be observed: {error}"),
        )
    })
}

/// Read a saved reply or letter of a round.
///
/// Files of a round may have further readers here. Only the owner, the host and its
/// administrators may change one, it has one name, and the record binds its bytes.
pub(super) fn read_reply(
    evidence: &HeldDir,
    name: &str,
    account: Account,
    saved: &Value,
    owner_home: &Path,
) -> Result<String, LaneError> {
    let bytes = home::read_letter_at(evidence, OsStr::new(name), Path::new(name), account)
        .map_err(|error| LaneError::input("rotate-reply", error.detail))?;
    saved_reply(bytes, name, saved, owner_home)
}

/// Read the closing task once, unless it is sign-in input.
///
/// The host ignores case and knows short names, so the stored paths are compared. A
/// sign-in file with a second name elsewhere is refused by the count of its names.
pub(super) fn next_task(
    path: Option<&Path>,
    owner_home: &Path,
    loop_name: &str,
    owner: Account,
) -> Result<Value, LaneError> {
    let Some(path) = path else {
        return Ok(absent_task());
    };
    let refusal = |reason: &str| LaneError::input("rotate-next", reason);
    let failed = |error: &DirError| refusal(&format!("{}: {}", path.display(), detail(error)));
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal("next task parent or name is absent"));
    };
    let directory = home::pin_parent(parent, owner)?;
    let file = directory
        .open_file(Path::new(name), Access::Traverse)
        .map_err(|error| failed(&error))?;
    let stored = stored_path(file.as_handle()).map_err(|error| failed(&error))?;
    let sign_in = crate::credential::sign_in_dir(owner_home, loop_name);
    let below_sign_in = match HeldDir::open_root_with(&sign_in, Access::Traverse) {
        Ok(folder) => stored.starts_with(folder.current_path().map_err(|error| failed(&error))?),
        Err(DirError::NotFound) => false,
        Err(error) => return Err(refusal(&format!("sign-in folder: {}", detail(&error)))),
    };
    if below_sign_in
        || stored
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("auth.json"))
    {
        return Err(refusal("next task cannot name sign-in input"));
    }
    let bytes = home::read_letter_at(&directory, name, path, owner)
        .map_err(|error| refusal(&error.detail))?;
    present_task(bytes, owner_home)
}

/// Hold a directory of the run beneath its runs root, which the calling owner holds.
pub(super) fn round_directory(
    root: &Path,
    directory: &Path,
    account: Account,
) -> Result<HeldDir, LaneError> {
    home::pin_loop_round(root, directory, caller(), account)
}

/// Name the container profile that a launch of this run would take.
///
/// Readers share the lock of the runs root. The preview requires the lock file of an
/// earlier writer, so that the lock itself never creates one for it.
pub(super) fn preview_worker(
    _owner_home: &Path,
    loop_name: &str,
    store: &RotationStore<'_>,
    root: &Path,
    run: &str,
) -> Result<Worker, LaneError> {
    let name = super::super::RUNS_LOCK;
    store
        .runs
        .open_file(Path::new(name), Access::Traverse)
        .map_err(|error| {
            LaneError::input("rotate-record", format!("{name}: {}", detail(&error)))
        })?;
    let _runs = super::super::lock_runs_root(root, false, store.owner)?;
    super::super::select_worker_profile(root, loop_name, run).map(|(profile, _skipped)| profile)
}

/// A published letter. The open file keeps its identity from passing to a later file.
pub(super) struct PublishedHandover<'a> {
    pub(super) path: PathBuf,
    pub(super) directory: &'a HeldDir,
    pub(super) name: String,
    file: File,
}

/// Remove a letter that was not used. Its removal can fail once in a test.
fn unlink_source(directory: &HeldDir, name: &str) -> Result<(), DirError> {
    #[cfg(test)]
    if super::FAIL_SOURCE_UNLINK_ONCE.replace(false) {
        return Err(DirError::Busy);
    }
    directory.remove(OsStr::new(name), Kind::File)
}

/// The host's number of a failed removal, which the attempt journal keeps. A refusal by
/// this program has no number and is recorded as zero.
fn host_number(error: &DirError) -> i32 {
    match error {
        DirError::Busy => SHARING_VIOLATION,
        DirError::System(error) => error.code().map_or(0, u32::cast_signed),
        _ => 0,
    }
}

/// Withdraw a letter after a failed step, and name it when it stays.
fn withdraw(directory: &HeldDir, name: &str, step: &'static str, error: LaneError) -> SourceFault {
    let residue = match unlink_source(directory, name) {
        Ok(()) | Err(DirError::NotFound) => None,
        Err(cleanup) => Some(SourceResidue {
            name: name.to_owned(),
            step,
            errno: host_number(&cleanup),
        }),
    };
    SourceFault { error, residue }
}

pub(super) fn withdraw_source(
    source: &PublishedHandover<'_>,
    step: &'static str,
    error: LaneError,
) -> SourceFault {
    withdraw(source.directory, &source.name, step, error)
}

/// Hold the loop's configuration directory beneath the held home. Only the owner, the
/// host and its administrators can replace a folder on the way.
pub(super) fn source_directory(
    home: &HeldDir,
    loop_name: &str,
    owner: Account,
) -> Result<HeldDir, LaneError> {
    let relative = Path::new(".config").join("loops").join(loop_name);
    home::pin_loop_round_at(home, Path::new(""), &relative, owner)
        .map_err(|error| LaneError::input("rotate-letter", error.detail))
}

/// Publish the handover letter under the owner's rule alone, never over another file.
///
/// Write-through is requested before and after the rename; no survival of a power loss is
/// established.
pub(super) fn publish_handover_source_at<'a>(
    directory: &'a HeldDir,
    config: &Path,
    new_run: &str,
    letter: &str,
) -> Result<PublishedHandover<'a>, SourceFault> {
    let stage = format!(".handover-{new_run}-{}.md", std::process::id());
    let name = format!("handover-{new_run}.md");
    let failure =
        |step, cause: &str| LaneError::operation("rotate-letter", format!("{step}: {cause}"));
    let failed = |name: &str, step, error: &dyn std::error::Error| {
        withdraw(directory, name, step, failure(step, &detail(error)))
    };
    let policy = private_policy(caller(), 0o600).map_err(SourceFault::plain)?;
    let mut staged = match create_new_with(directory, OsStr::new(&stage), &policy) {
        Ok(file) => file,
        // The file was created and carries another rule than the demanded one.
        Err(error @ AccessError::Mismatch { .. }) => {
            return Err(failed(&stage, "stage-stat", &error));
        }
        // Whatever has the name was not created here and stays.
        Err(error) => return Err(SourceFault::plain(failure("stage", &detail(&error)))),
    };
    staged
        .write_all(letter.as_bytes())
        .map_err(|error| failed(&stage, "write", &error))?;
    publish(
        directory,
        OsStr::new(&stage),
        OsStr::new(&name),
        Existing::Refuse,
        true,
    )
    .map_err(|error| {
        if error.is_unsettled() {
            failed(&name, "directory-sync", &error)
        } else {
            failed(&stage, "rename", &error)
        }
    })?;
    let file = directory
        .open_file(Path::new(&name), Access::Read)
        .map_err(|error| failed(&name, "renamed-open", &error))?;
    let same = file_identity(&staged)
        .and_then(|staged| Ok(staged == file_identity(&file)?))
        .map_err(|error| withdraw(directory, &name, "renamed-stat", error))?;
    if !same {
        let error = failure("renamed-stat", "staged file differs");
        return Err(withdraw(directory, &name, "renamed-stat", error));
    }
    Ok(PublishedHandover {
        path: config.join(&name),
        directory,
        name,
        file,
    })
}

fn file_identity(file: &File) -> Result<FileIdentity, LaneError> {
    identity(file.as_handle()).map_err(|error| LaneError::input("rotate-source", detail(&error)))
}

/// Hold the published letter, check its bytes and require the file that was staged.
pub(super) fn pin_published(
    source: &PublishedHandover<'_>,
    digest: &str,
    owner_home: &Path,
    owner: Account,
) -> Result<super::super::RotationSource, LaneError> {
    let pinned = super::super::pin_rotation_source_at(
        source.directory,
        &source.name,
        digest,
        owner_home,
        owner,
    )?;
    if file_identity(&pinned.file)? != file_identity(&source.file)? {
        return Err(LaneError::input(
            "rotate-source",
            "published source differs from the staged file",
        ));
    }
    Ok(pinned)
}

/// Share the loop's configuration with other readers while a rotation changes a record.
pub(super) fn configuration_hold(
    owner_home: &Path,
    request: &RotateRequest,
) -> Result<Option<HeldLock>, LaneError> {
    if request.dry_run {
        return Ok(None);
    }
    let config = owner_home.join(".config/loops").join(&request.loop_name);
    crate::door_node::lock_loop_config(&config, true).map(Some)
}

/// Read the handover in this process. The next launch takes no container program, so its
/// path is empty.
///
/// A changing rotation ends in a launch. It is refused here, before the first letter or
/// intent, so that no refused launch leaves an attempt behind.
pub(super) fn read_handover(
    owner_home: &Path,
    request: &RotateRequest,
    plan: &Plan,
    root: &Path,
    _held: (&HeldDir, &HeldDir),
    old: &Value,
    _record_identity: &str,
) -> Result<(PathBuf, Value), LaneError> {
    if !request.dry_run {
        return Err(refused("rotate", "a confined worker runtime"));
    }
    let account = super::super::follow::round_account(old)?;
    let handover = collect_handover(owner_home, plan, root, old, account)?;
    Ok((PathBuf::new(), handover))
}

/// Preview the replacement of a settled run, or complete one whose new run has settled.
///
/// # Errors
///
/// Refuses an unsettled run, an unmeasured threshold without force and changed reply
/// evidence. Refuses every rotation that would start a new worker.
pub fn run(owner_home: &Path, request: &RotateRequest) -> Result<Value, LaneError> {
    // The name forms the path of the lock file, so it is checked before that is opened.
    loop_home::validate_name(&request.loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let _configuration = configuration_hold(owner_home, request)?;
    if !request.dry_run {
        super::super::reaping::reconcile_public(owner_home, &request.loop_name, &request.run)?;
    }
    let (plan, settings) =
        crate::load_plan_for_record(owner_home, &request.loop_name, &request.run)?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| LaneError::input("rotate-record", "runs root is absent"))?;
    let held_home = home::verify_host_prefix(owner_home, caller())?;
    let held_runs = home::pin_parent(root, caller())?;
    rotate_held(
        owner_home,
        request,
        &plan,
        root,
        settings.context_threshold,
        &held_home,
        &held_runs,
    )
}

#[cfg(test)]
#[path = "rotation_windows_tests.rs"]
mod tests;
