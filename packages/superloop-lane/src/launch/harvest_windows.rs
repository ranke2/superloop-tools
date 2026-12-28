//! Windows siblings of the harvest's reads and removals, built on held directories and
//! access rules.
//!
//! The command runs in one process, so no private sibling exists. Every object is opened
//! below the held home without following a link, and judged by its rule before it is
//! listed, compared or removed. A held directory cannot be removed, so each one is
//! released before its own turn. A program that keeps a file open stops the removal; the
//! next harvest continues it, which the Unix sibling leaves to retirement.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessError, verify_only_trusted_can_replace};
use superloop_cli_common::platform::dir::{Access, DirError, Kind, identity};
use superloop_cli_common::platform::identity::Principal;

use super::super::{checkout, checkpoint};
use super::{
    Custody, HarvestRequest, Inventory, MAX_DEPTH, collect, collected_only, finish_pending,
    instant, planned_removals, private_run, recorded_files, valid_remaining,
};
use crate::engine::run_profile;
use crate::error::LaneError;
use crate::held::{HeldDir, HeldLock, exists_no_follow};
use crate::home;
use crate::host_refusal::detail;
use crate::plan::Plan;
use crate::settings::{BoxBackend, Settings};
use checkpoint::Party;

/// The owner works under its own identity; there is no namespace.
pub const NAMESPACE_OWNER: Party<'static> = Party::Owner;

/// What `make-home` creates for the owner. Everything else that it creates belongs to the
/// worker, and a home holds no other entry.
const FIXED: [&str; 11] = [
    ".ssh",
    ".ssh/config",
    ".gitconfig",
    "brief.txt",
    ".local",
    ".local/bin",
    ".local/door",
    ".local/vendor",
    ".local/inbox",
    ".local/libexec",
    ".local/libexec/superloop",
];

/// Whose entries a home holds, from the backend of its verified plan.
pub struct Owners<'a> {
    state: &'static str,
    worker: Party<'a>,
}

impl<'a> Owners<'a> {
    /// The party that may replace an entry. An entry without a place in the layout is
    /// refused, the state folder of another backend among them.
    fn party(&self, relative: &Path) -> Result<Party<'a>, LaneError> {
        if [self.state, ".cache", ".local/outbox", ".local/sources"]
            .iter()
            .any(|root| relative.starts_with(root))
        {
            Ok(self.worker)
        } else if relative.starts_with(".local/inbox")
            || FIXED.iter().any(|fixed| relative == Path::new(fixed))
        {
            Ok(Party::Owner)
        } else {
            Err(uncollected(relative, "is an unexpected fixed input"))
        }
    }
}

fn unsafe_path(path: &Path, reason: impl std::fmt::Display) -> LaneError {
    LaneError::input("harvest-path", format!("{}: {reason}", path.display()))
}

fn uncollected(path: &Path, reason: impl std::fmt::Display) -> LaneError {
    LaneError::input("harvest-collection", format!("{} {reason}", path.display()))
}

fn unpreserved(reason: String) -> LaneError {
    LaneError::input("harvest-unpreserved", reason)
}

/// Refuse a link where the checkpoint holds only files and directories.
fn preserved_link(path: &Path) -> LaneError {
    unpreserved(format!(
        "{} is not a regular file or directory",
        path.display()
    ))
}

/// Collect a settled run in the calling process, which holds the locks and the runs root.
///
/// The report repeats what the checkpoint did not keep, because it goes with the home.
///
/// # Errors
///
/// Refuses an unsafe root, a run of another host, and what the harvest itself refuses.
pub fn run(owner_home: &Path, request: &HarvestRequest) -> Result<Value, LaneError> {
    let mut report = private_run(owner_home, request)?;
    report["not_preserved"] = json!("alternate data streams");
    Ok(report)
}

/// Name the paths of the saved run.
pub fn private_inputs(
    owner_home: &Path,
    request: &HarvestRequest,
) -> Result<(Plan, Settings), LaneError> {
    crate::load_plan_for_record(owner_home, &request.loop_name, &request.run)
}

/// Take both locks of a run. A dry run requires the lock files of an earlier writer.
pub fn run_locks(
    _held: &HeldDir,
    root: &Path,
    run: &str,
    owner: Party<'_>,
    dry_run: bool,
) -> Result<(HeldLock, HeldLock), LaneError> {
    checkpoint::checkpoint_locks(root, run, owner, dry_run)
}

/// The run's worker, after comparing the recorded container profile with the request.
pub fn recorded_worker<'a>(
    record: &Value,
    request: &'a HarvestRequest,
    _plan: &mut Plan,
) -> Result<Party<'a>, LaneError> {
    let (loop_name, run) = (request.loop_name.as_str(), request.run.as_str());
    if record["worker_profile"] != run_profile(loop_name, run)?.as_str() {
        return Err(LaneError::input(
            "harvest-record",
            "worker profile differs from the run",
        ));
    }
    Ok(Party::Worker { loop_name, run })
}

/// Derive the parties of a home after checking that its plan grants the worker exactly
/// the parts that `make-home` gives it.
pub fn owner_map<'a>(
    record: &Value,
    home: &Path,
    _owner: Party<'_>,
    worker: Party<'a>,
) -> Result<Owners<'a>, LaneError> {
    let document = &record["plan"];
    let backend = BoxBackend::from_plan(document)?;
    let driver_dir = document["driver_dir"]
        .as_str()
        .ok_or_else(|| LaneError::input("harvest-plan", "driver directory is absent"))?;
    let plan = Plan {
        home: home.to_owned(),
        driver_dir: driver_dir.into(),
        letter: home.join("brief.txt"),
        document: document.clone(),
    };
    home::verify_home_layout(&plan, backend)
        .map_err(|error| checkout::step_refusal("harvest-plan", error))?;
    Ok(Owners {
        state: backend.state_leaf(),
        worker,
    })
}

/// The identity of a held directory in the form in which seeding records its source.
pub fn descriptor_identity(held: &HeldDir) -> Result<Value, LaneError> {
    identity(held.as_handle())
        .map(|found| json!({"file": found.to_string()}))
        .map_err(|error| LaneError::input("harvest-path", detail(&error)))
}

/// Judge an opened object, and say whether others than its party can replace it. Only an
/// entry that is no evidence may be replaceable, and a foreign owner is always refused.
fn replaceable(
    object: BorrowedHandle<'_>,
    path: &Path,
    party: Party<'_>,
) -> Result<bool, LaneError> {
    let trusted = party.trusted()?;
    let owner = Principal::owner_of(object).map_err(|error| unsafe_path(path, detail(&error)))?;
    if !trusted.contains(&owner) {
        return Err(unsafe_path(path, "another account owns the entry"));
    }
    match verify_only_trusted_can_replace(object, &trusted) {
        Ok(()) => Ok(false),
        Err(AccessError::UntrustedReplacer { .. }) if collected_only(path) => Ok(true),
        Err(error) => Err(unsafe_path(path, detail(&error))),
    }
}

/// Open and judge a directory that may be absent.
fn optional_directory(
    parent: &HeldDir,
    name: &OsStr,
    path: &Path,
    party: Party<'_>,
) -> Result<Option<HeldDir>, LaneError> {
    match parent.open_dir(Path::new(name), Access::Read) {
        Ok(held) => {
            replaceable(held.as_handle(), path, party)?;
            Ok(Some(held))
        }
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(unsafe_path(path, detail(&error))),
    }
}

/// Open and judge a directory. A link and another type are refused.
pub fn directory(
    parent: &HeldDir,
    name: &str,
    path: &Path,
    owner: Party<'_>,
) -> Result<HeldDir, LaneError> {
    optional_directory(parent, OsStr::new(name), path, owner)?
        .ok_or_else(|| unsafe_path(path, DirError::NotFound))
}

/// Open the disposable home, which the worker may read but not replace.
pub fn open_home(
    parent: &HeldDir,
    name: &str,
    path: &Path,
    owner: Party<'_>,
) -> Result<HeldDir, LaneError> {
    directory(parent, name, path, owner)
}

enum Found {
    Directory(HeldDir),
    File,
    /// The link itself. Its target is never opened, and its own rule cannot be read.
    Link,
}

/// Open and judge one entry of any kind, and say whether others can replace it.
fn observe(
    parent: &HeldDir,
    name: &str,
    path: &Path,
    party: Party<'_>,
) -> Result<(Found, bool), LaneError> {
    let refuse = |error: DirError| unsafe_path(path, detail(&error));
    let name = Path::new(name);
    match parent.open_dir(name, Access::Read) {
        Ok(held) => {
            let open = replaceable(held.as_handle(), path, party)?;
            Ok((Found::Directory(held), open))
        }
        Err(DirError::KindMismatch) => {
            let file = parent.open_file(name, Access::Traverse).map_err(refuse)?;
            Ok((Found::File, replaceable(file.as_handle(), path, party)?))
        }
        Err(DirError::LinkRefused(_)) => Ok((Found::Link, false)),
        Err(error) => Err(refuse(error)),
    }
}

/// Compare a file with its recorded size and digest while nobody can write it.
fn unchanged(
    parent: &HeldDir,
    name: &str,
    word: &str,
    (size, digest): &(u64, String),
) -> Result<(), LaneError> {
    let failed = |reason: String| unpreserved(format!("{word}: {reason}"));
    let file = parent
        .hold_file(Path::new(name))
        .map_err(|error| failed(detail(&error)))?;
    let length = file
        .metadata()
        .map_err(|error| failed(error.to_string()))?
        .len();
    if length != *size
        || checkpoint::digest(&file, Path::new(word)).map_err(|error| failed(error.line()))?
            != *digest
    {
        return Err(unpreserved(format!("changed file {word}")));
    }
    Ok(())
}

/// Compare every file below a mailbox with the checkpoint and take it from the list.
pub fn walk_mailbox(
    held: &HeldDir,
    relative: &Path,
    party: Party<'_>,
    expected: &mut BTreeMap<String, (u64, String)>,
    depth: usize,
) -> Result<(), LaneError> {
    if depth > MAX_DEPTH {
        return Err(unpreserved("mailbox depth exceeds bound".into()));
    }
    let names =
        checkpoint::directory_names(held, relative).map_err(|error| unpreserved(error.line()))?;
    for name in names {
        let path = relative.join(&name);
        match observe(held, &name, &path, party)?.0 {
            Found::Directory(child) => walk_mailbox(&child, &path, party, expected, depth + 1)?,
            Found::File => {
                let word = path
                    .to_str()
                    .ok_or_else(|| unpreserved("mailbox name is not Unicode".into()))?;
                let recorded = expected
                    .remove(word)
                    .ok_or_else(|| unpreserved(format!("added file {word}")))?;
                unchanged(held, &name, word, &recorded)?;
            }
            Found::Link => {
                return Err(preserved_link(&path));
            }
        }
    }
    Ok(())
}

/// List a directory of the home for removal, the content of each directory before it.
pub fn plan_entries(
    held: &HeldDir,
    relative: &Path,
    owners: &Owners<'_>,
    _worker: Party<'_>,
    inventory: &mut Inventory,
    depth: usize,
) -> Result<(), LaneError> {
    list_entries(held, relative, owners, inventory, depth)
}

fn list_entries(
    held: &HeldDir,
    relative: &Path,
    owners: &Owners<'_>,
    inventory: &mut Inventory,
    depth: usize,
) -> Result<(), LaneError> {
    if depth > MAX_DEPTH {
        return Err(LaneError::input(
            "harvest-collection",
            "home depth exceeds bound",
        ));
    }
    for name in checkpoint::directory_names(held, relative)
        .map_err(|error| LaneError::input("harvest-collection", error.line()))?
    {
        let path = relative.join(&name);
        let party = owners.party(&path)?;
        let (found, open) = observe(held, &name, &path, party)?;
        if open {
            inventory
                .writable_collected_first
                .get_or_insert_with(|| path.to_string_lossy().into_owned());
        }
        match found {
            Found::Directory(child) => {
                list_entries(&child, &path, owners, inventory, depth + 1)?;
            }
            Found::Link if matches!(party, Party::Owner) => {
                return Err(uncollected(&path, "replaces a protected input with a link"));
            }
            Found::File | Found::Link => {}
        }
        inventory.observe(&path);
    }
    Ok(())
}

/// The directory that holds a planned entry.
enum Holder {
    Home,
    Below(HeldDir),
    Absent,
}

/// Descend from the held home to the directory of an entry and judge each one passed.
fn holder(home: &HeldDir, path: &Path, owners: &Owners<'_>) -> Result<Holder, LaneError> {
    let mut held = Holder::Home;
    let mut walked = PathBuf::new();
    for component in path.parent().into_iter().flatten() {
        walked.push(component);
        let parent = match &held {
            Holder::Below(parent) => parent,
            Holder::Home | Holder::Absent => home,
        };
        match optional_directory(parent, component, &walked, owners.party(&walked)?)? {
            Some(next) => held = Holder::Below(next),
            None => return Ok(Holder::Absent),
        }
    }
    Ok(held)
}

fn leaf(path: &Path) -> Result<&str, LaneError> {
    path.file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| LaneError::input("harvest-collection", "removal name is invalid"))
}

/// Whether a planned entry is still there. A name that cannot be examined is an error.
fn present(home: &HeldDir, relative: &str, owners: &Owners<'_>) -> Result<bool, LaneError> {
    if relative == "." {
        return Ok(true);
    }
    let path = Path::new(relative);
    let held = holder(home, path, owners)?;
    let parent = match &held {
        Holder::Home => home,
        Holder::Below(parent) => parent,
        Holder::Absent => return Ok(false),
    };
    exists_no_follow(parent, leaf(path)?).map_err(|error| unsafe_path(path, error))
}

/// List what is left of a planned removal. Without a list the word names what differs.
pub fn checked_remaining(
    parent: Option<&HeldDir>,
    home: &Path,
    owner: Party<'_>,
    owners: &Owners<'_>,
    collection: &Value,
) -> (Option<Vec<String>>, &'static str) {
    let Some(parent) = parent.filter(|parent| {
        descriptor_identity(parent).is_ok_and(|found| found == collection["parent_identity"])
    }) else {
        return (None, "harvest-parent");
    };
    let held = match home
        .file_name()
        .map(|name| optional_directory(parent, name, home, owner))
    {
        Some(Ok(Some(held)))
            if descriptor_identity(&held)
                .is_ok_and(|found| found == collection["home_identity"]) =>
        {
            held
        }
        Some(Ok(None)) => return (Some(Vec::new()), "harvest-private"),
        _ => return (None, "harvest-home"),
    };
    let Some(planned) = collection["planned"].as_array() else {
        return (None, "harvest-record");
    };
    let mut remaining = Vec::new();
    for relative in planned.iter().filter_map(Value::as_str) {
        match present(&held, relative, owners) {
            Ok(true) => remaining.push(relative.to_owned()),
            Ok(false) => {}
            Err(_) => return (None, "harvest-private"),
        }
    }
    (Some(remaining), "harvest-private")
}

/// The recorded path of an entry that the checkpoint must hold, if it is one.
fn preserved_word(path: &Path) -> Option<&str> {
    path.strip_prefix(".local")
        .ok()
        .filter(|inside| {
            ["inbox", "outbox", "sources"]
                .iter()
                .any(|root| inside.starts_with(root))
        })
        .and_then(Path::to_str)
}

/// Require that the checkpoint holds the bytes of a file, if the file is evidence.
fn require_preserved(
    parent: &HeldDir,
    path: &Path,
    recorded: &BTreeMap<String, (u64, String)>,
) -> Result<(), LaneError> {
    let Some(word) = preserved_word(path) else {
        return Ok(());
    };
    let kept = recorded
        .get(word)
        .ok_or_else(|| unpreserved(format!("added file {word}")))?;
    unchanged(parent, leaf(path)?, word, kept)
}

/// Judge one planned entry again and remove it, a link without its target.
///
/// File numbers can be reused, so size and digest decide whether a file is still the
/// preserved one.
fn remove_entry(
    home: &HeldDir,
    relative: &str,
    owners: &Owners<'_>,
    recorded: &BTreeMap<String, (u64, String)>,
) -> Result<(), LaneError> {
    let path = Path::new(relative);
    let party = owners.party(path)?;
    let held = holder(home, path, owners)?;
    let parent = match &held {
        Holder::Home => home,
        Holder::Below(parent) => parent,
        Holder::Absent => return Err(unsafe_path(path, DirError::NotFound)),
    };
    let name = leaf(path)?;
    let removed = match observe(parent, name, path, party)?.0 {
        Found::Directory(found) => {
            drop(found);
            parent.remove(OsStr::new(name), Kind::Directory)
        }
        Found::File => {
            require_preserved(parent, path, recorded)?;
            parent.remove(OsStr::new(name), Kind::File)
        }
        Found::Link if matches!(party, Party::Owner) => {
            return Err(uncollected(path, "became a link before removal"));
        }
        Found::Link if preserved_word(path).is_some() => return Err(preserved_link(path)),
        Found::Link => parent.remove_link(OsStr::new(name)),
    };
    removed.map_err(|error| {
        LaneError::operation(
            "harvest-collection",
            format!("{relative}: {}", detail(&error)),
        )
    })
}

/// Remove the planned entries in their order, the home last, or name the entry that
/// stopped the removal.
pub fn remove_planned(
    custody: &Custody<'_>,
    home: HeldDir,
    removals: &[String],
) -> Result<(), (String, LaneError)> {
    let failed = |relative: &str| {
        let relative = relative.to_owned();
        move |error| (relative, error)
    };
    let recorded = recorded_files(custody.checkpoint).map_err(failed("."))?;
    for relative in removals.iter().filter(|relative| *relative != ".") {
        remove_entry(&home, relative, custody.owners, &recorded).map_err(failed(relative))?;
    }
    // The hold kept the home's name until here, and only an empty directory goes.
    drop(home);
    custody
        .home_parent
        .remove(OsStr::new(custody.home_name), Kind::Directory)
        .map_err(|error| {
            LaneError::operation("harvest-collection", format!(".: {}", detail(&error)))
        })
        .map_err(failed("."))
}

/// Continue a collection that an open file or an ended process stopped.
///
/// The home must be the recorded one and hold nothing that the first removal did not
/// plan. Every file of evidence that is left is compared with the checkpoint before the
/// first removal.
pub fn continue_refused(
    custody: &Custody<'_>,
    record: &Value,
    collection: &Value,
    request: &HarvestRequest,
) -> Result<Value, LaneError> {
    let refusal = |reason: &str| {
        LaneError::input(
            "harvest-collection",
            format!(
                "prior collection disposition is {}: {reason}",
                collection["state"]
            ),
        )
    };
    let agreement = &record["harvest_agreement"];
    let report = |member: &str, value: Value, changed: bool| {
        let mut report = json!({"schema":1,"command":"harvest","loop":request.loop_name,
            "run":request.run,"dry_run":request.dry_run,
            "checkpoint_index":agreement["checkpoint_index"],
            "preserved_object":agreement["preserved_object"],
            "gate_object":agreement["gate_object"],"continued":true,"changed":changed});
        report[member] = value;
        report
    };
    let (remaining, place) = checked_remaining(
        Some(custody.home_parent),
        custody.home,
        custody.owner,
        custody.owners,
        collection,
    );
    let remaining = remaining.ok_or_else(|| refusal(&format!("{place} cannot be compared")))?;
    if remaining.is_empty() {
        if request.dry_run {
            return Ok(report("would_remove", json!([]), false));
        }
        let disposition = finish_pending(
            &mut record.clone(),
            collection,
            custody.root_fd,
            custody.run,
            custody.home,
            Some(custody.home_parent),
            custody.owner,
            custody.owners,
        )?;
        // The state is measured again for the receipt, and the home may be back by then.
        if disposition["state"] != "collected" {
            return Err(refusal("the home changed while its absence was recorded"));
        }
        return Ok(report("collection", disposition, true));
    }
    let home = open_home(
        custody.home_parent,
        custody.home_name,
        custody.home,
        custody.owner,
    )?;
    let (removals, _) = planned_removals(&home, custody.owners, custody.worker)?;
    let left = removals.iter().map(|path| json!(path)).collect::<Vec<_>>();
    if !collection["planned"]
        .as_array()
        .is_some_and(|planned| valid_remaining(&left, planned))
    {
        return Err(refusal(
            "the home holds an entry that the first removal did not plan",
        ));
    }
    let recorded = recorded_files(custody.checkpoint)?;
    for relative in &removals {
        let path = Path::new(relative);
        if preserved_word(path).is_none() {
            continue;
        }
        let held = holder(&home, path, custody.owners)?;
        let Holder::Below(parent) = &held else {
            return Err(unsafe_path(path, DirError::NotFound));
        };
        match observe(parent, leaf(path)?, path, custody.owners.party(path)?)?.0 {
            Found::Directory(_) => {}
            Found::File => require_preserved(parent, path, &recorded)?,
            Found::Link => {
                return Err(preserved_link(path));
            }
        }
    }
    if request.dry_run {
        return Ok(report("would_remove", json!(removals), false));
    }
    let token = checkout::random_token()?;
    let mut pending = record.clone();
    for (member, value) in [
        ("state", json!("removing")),
        ("instant_unix_ns", json!(instant()?)),
        ("token", json!(token)),
        ("remaining", Value::Null),
        ("refusal", Value::Null),
        ("component", Value::Null),
    ] {
        pending["collection"][member] = value;
    }
    let collected = collect(custody, home, pending, &removals, &token)?;
    Ok(report("collection", collected, true))
}

#[cfg(test)]
#[path = "harvest_windows_tests.rs"]
mod tests;
