//! A bounded host workspace grant for an entered Claude step on Windows.
//!
//! The loop's mark receives one entry on every object of one lane workspace for the time
//! of a step. The entry is taken back by restating each rule without it, and that is also
//! the way after a crash. A grant is therefore refused before its first change where a
//! rule cannot be restated, such as one that an object inherits: the platform layer has
//! no removal of a single entry without the value of the call that placed it.
//!
//! An entered process keeps the owner's account as its user. The entry opens what the
//! rule of an object withholds from the mark; it does not keep other programs out, and
//! what the owner's own entry allows, the step can do without it.
//!
//! Accounts pass closed directories here, so the withdrawal visits every object and has
//! no upper limit. An object that it cannot close keeps the marker, and the next launch
//! tries again.
//!
//! The platform layer opens no link itself, so the rule that a link carries is neither
//! read nor changed. The marker names every granted path, and a link that stands at one of
//! them counts as open. A granted directory that the step moves and then turns into a link
//! is not recognized.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, Reach, Rights, apply, create_dir_with, observed,
    verify_exact, verify_only_trusted_can_read, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{
    Access, Dir, DirError, EntryKind, Kind, identity, link_count,
};
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::publish::{Existing, publish, stage};
use superloop_cli_common::platform::validate_component;

use crate::held::{current_owner, open_child, verify_private};
use crate::host_refusal::detail;
use crate::pinned::hold_trusted;

const MAX_ENTRIES: usize = 100_000;
const MARKERS: &str = ".claude-workspace-grants";
/// The host names no time for releasing the lock of an ended driver.
const LOCK_WAIT: Duration = Duration::from_secs(2);

/// The open grant of one step. A value that is dropped without [`WorkspaceGrant::release`]
/// leaves the marker of a crash.
#[derive(Debug)]
pub(super) struct WorkspaceGrant {
    scratch: Dir,
    markers: Dir,
    /// Name of the workspace below `scratch`.
    name: String,
    /// The held workspace, which keeps its name while the grant lives.
    root: Dir,
    key: String,
    participant: Principal,
    /// The paths below `root` whose objects were granted.
    granted: HashSet<PathBuf>,
    lock: FileLock,
}

/// The workspace that a marker names.
struct Marked {
    name: String,
    loop_name: String,
    granted: HashSet<PathBuf>,
    root: Dir,
}

/// One held object. An object of the owner is open for changing its rule.
#[derive(Debug)]
enum Object {
    Directory(Dir),
    File(File),
}

impl Object {
    fn handle(&self) -> BorrowedHandle<'_> {
        match self {
            Self::Directory(directory) => directory.as_handle(),
            Self::File(file) => file.as_handle(),
        }
    }

    const fn rights(&self) -> Rights {
        match self {
            Self::Directory(_) => Rights::Populate,
            Self::File(_) => Rights::Modify,
        }
    }
}

fn refusal(reason: impl std::fmt::Display) -> String {
    format!("claude-workspace-grant: {reason}")
}

/// A refusal that keeps the host's own reason.
fn failed(error: impl std::error::Error) -> String {
    refusal(detail(&error))
}

fn at(path: &Path, reason: impl std::fmt::Display) -> String {
    if path.as_os_str().is_empty() {
        format!("the workspace itself: {reason}")
    } else {
        format!("{}: {reason}", path.display())
    }
}

/// Hold one listed object, for changing its rule only where the owner holds it: another
/// account's rule can withhold that right.
///
/// The visitor of [`walk`] reads the owner again, so an object that takes the name between
/// the two opens is judged by itself.
fn held(directory: &Dir, name: &Path, kind: Kind, owner: &Principal) -> Result<Object, DirError> {
    let open = |access| match kind {
        Kind::Directory => directory.open_dir(name, access).map(Object::Directory),
        Kind::File => directory.open_file(name, access).map(Object::File),
    };
    let found = open(Access::Traverse)?;
    if Principal::owner_of(found.handle()).is_ok_and(|holder| holder != *owner) {
        return Ok(found);
    }
    open(Access::Manage)
}

/// Visit every object below a held directory, each directory before its content.
///
/// The visitor receives [`DirError::LinkRefused`] for a link, and nothing behind it. It
/// also receives the failure of an object that cannot be opened or listed, and decides
/// whether the walk goes on.
fn walk(
    tree: Dir,
    owner: &Principal,
    mut visit: impl FnMut(&Path, Result<Object, DirError>) -> Result<(), String>,
) -> Result<(), String> {
    let mut pending = vec![(PathBuf::new(), tree)];
    while let Some((place, directory)) = pending.pop() {
        let entries = match directory.read_dir() {
            Ok(entries) => entries,
            Err(error) => {
                visit(&place, Err(error))?;
                continue;
            }
        };
        for entry in entries {
            let path = place.join(&entry.name);
            let name = Path::new(&entry.name);
            let object = match entry.kind {
                EntryKind::Link => Err(DirError::LinkRefused(entry.name.clone())),
                EntryKind::File => held(&directory, name, Kind::File, owner),
                EntryKind::Directory => {
                    directory.open_dir(name, Access::Read).and_then(|content| {
                        let object = held(&directory, name, Kind::Directory, owner)?;
                        pending.push((path.clone(), content));
                        Ok(object)
                    })
                }
            };
            visit(&path, object)?;
        }
    }
    Ok(())
}

/// State a rule again without the entries of the participant, or refuse a rule whose
/// other entries would not all return.
fn without(
    rule: &AccessPolicy,
    owner: &Principal,
    participant: &Principal,
) -> Result<AccessPolicy, String> {
    let others = || {
        rule.entries()
            .iter()
            .filter(|entry| entry.principal != *participant)
    };
    let own = others()
        .find(|entry| entry.principal == *owner && entry.rights == Rights::Full)
        .ok_or("the rule does not give the owner every right")?;
    let mut stated = AccessPolicy::owner_only(owner.clone());
    if own.reach == Reach::Subtree {
        stated = stated.for_subtree();
    }
    for entry in others().filter(|entry| *entry != own) {
        stated = stated
            .with_entry(entry.clone())
            .map_err(|error| detail(&error))?;
    }
    Ok(stated)
}

/// The rule of an object with the participant's entry, or `None` for another account's
/// object, which stays as it is.
fn widened(
    object: &Object,
    owner: &Principal,
    participant: &Principal,
) -> Result<Option<AccessPolicy>, String> {
    let handle = object.handle();
    if Principal::owner_of(handle).map_err(|error| detail(&error))? != *owner {
        return Ok(None);
    }
    if let Object::File(file) = object
        && link_count(file.as_handle()).map_err(|error| detail(&error))? != 1
    {
        return Err("the file has more than one name".into());
    }
    let rule = observed(handle)
        .and_then(|rule| rule.to_policy())
        .map_err(|error| detail(&error))?;
    if rule
        .entries()
        .iter()
        .any(|entry| entry.principal == *participant)
    {
        return Err("the rule names the loop already".into());
    }
    let rule = without(&rule, owner, participant)?;
    let owner_inherits = rule
        .entries()
        .iter()
        .any(|entry| entry.principal == *owner && entry.reach == Reach::Subtree);
    if matches!(object, Object::Directory(_)) && !owner_inherits {
        return Err(
            "the directory does not pass the owner's entry on to what the step creates".into(),
        );
    }
    rule.with_entry(AccessEntry {
        principal: participant.clone(),
        rights: object.rights(),
        reach: Reach::Object,
    })
    .map(Some)
    .map_err(|error| detail(&error))
}

/// Take the participant's entries from one object.
///
/// A rule that cannot be restated cannot be closed here. The platform layer does not say
/// whether such a rule names the participant, so it counts as closed only if nobody outside
/// `known` reads or replaces the object. `known` never holds the participant. It collects
/// the principals of the rules that were read before, because a created object inherits
/// those of its directory.
///
/// An entry of the participant that only denies, executes, traverses, creates
/// subdirectories or passes to new children is not recognized in such a rule.
fn close(
    object: &Object,
    participant: &Principal,
    known: &mut Vec<Principal>,
) -> Result<(), String> {
    let handle = object.handle();
    let owner = Principal::owner_of(handle).map_err(|error| detail(&error))?;
    let mut learn = |principal: &Principal| {
        if principal != participant && !known.contains(principal) {
            known.push(principal.clone());
        }
    };
    learn(&owner);
    let rule = match observed(handle).and_then(|rule| rule.to_policy()) {
        Err(AccessError::NotExpressible { .. }) => {
            return verify_only_trusted_can_read(handle, known)
                .and_then(|()| verify_only_trusted_can_replace(handle, known))
                .map_err(|error| {
                    format!(
                        "a rule that cannot be restated may name the loop: {}",
                        detail(&error)
                    )
                });
        }
        read => read.map_err(|error| detail(&error))?,
    };
    for entry in rule.entries() {
        learn(&entry.principal);
    }
    if rule
        .entries()
        .iter()
        .all(|entry| entry.principal != *participant)
    {
        return Ok(());
    }
    apply(handle, &without(&rule, &owner, participant)?).map_err(|error| detail(&error))
}

/// Hold every object that the grant will change together with its new rule.
///
/// The held objects keep their identity until the change, so no other object can take the
/// place of a checked one.
fn plan(
    scratch: &Dir,
    name: &str,
    participant: &Principal,
    limit: usize,
) -> Result<Vec<(PathBuf, Object, AccessPolicy)>, String> {
    let owner = current_owner().map_err(refusal)?;
    let open = |access| scratch.open_dir(Path::new(name), access).map_err(failed);
    let mut planned = Vec::new();
    let mut seen = 0;
    let mut add = |path: &Path, object: Result<Object, DirError>| {
        let object = match object {
            Err(DirError::LinkRefused(_)) => return Ok(()),
            object => object.map_err(|error| refusal(at(path, detail(&error))))?,
        };
        seen += 1;
        if seen > limit {
            return Err(refusal(format!("workspace exceeds {limit} entries")));
        }
        if let Some(rule) =
            widened(&object, &owner, participant).map_err(|reason| refusal(at(path, reason)))?
        {
            planned.push((path.to_path_buf(), object, rule));
        }
        Ok(())
    };
    add(Path::new(""), Ok(Object::Directory(open(Access::Manage)?)))?;
    walk(open(Access::Read)?, &owner, add)?;
    Ok(planned)
}

/// Take the participant's entries from the workspace and from everything below it.
///
/// One object that stays open does not keep the others open, and is named at the end.
fn withdraw(
    scratch: &Dir,
    name: &str,
    participant: &Principal,
    granted: &HashSet<PathBuf>,
) -> Result<(), String> {
    let mut known = owner_and_host().map_err(failed)?.to_vec();
    let owner = current_owner().map_err(refusal)?;
    let mut left = Vec::new();
    let mut visit = |path: &Path, object: Result<Object, DirError>| {
        let closed = match object {
            Err(DirError::NotFound) => Ok(()),
            Err(DirError::LinkRefused(_)) if !granted.contains(path) => Ok(()),
            Err(DirError::LinkRefused(_)) => {
                Err("a link, whose own rule cannot be read, stands at a granted path".into())
            }
            Err(error) => Err(detail(&error)),
            Ok(object) => close(&object, participant, &mut known),
        };
        if let Err(reason) = closed {
            left.push(at(path, reason));
        }
        Ok(())
    };
    let open = |access| scratch.open_dir(Path::new(name), access).map_err(failed);
    visit(Path::new(""), Ok(Object::Directory(open(Access::Manage)?)))?;
    walk(open(Access::Read)?, &owner, visit)?;
    left.first().map_or(Ok(()), |first| {
        Err(refusal(format!(
            "{} objects may stay open to the loop, the first is {first}",
            left.len()
        )))
    })
}

fn record_name(key: &str) -> String {
    format!("{key}.json")
}

fn lock_name(key: &str) -> String {
    format!("{key}.lock")
}

/// The keys of all markers. A file of another kind refuses.
fn marker_keys(markers: &Dir) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    for entry in markers.read_dir().map_err(failed)? {
        let name = entry.name.to_str().and_then(|name| name.rsplit_once('.'));
        match name {
            Some((key, "json")) if entry.kind == EntryKind::File => keys.push(key.to_owned()),
            Some((_, "lock" | "new")) if entry.kind == EntryKind::File => {}
            _ => {
                return Err(refusal(format!("unsafe marker {}", entry.name.display())));
            }
        }
    }
    Ok(keys)
}

/// Read a marker and hold the workspace that it names. An absent marker is `None`.
fn read_marker(
    scratch: &Dir,
    markers: &Dir,
    key: &str,
    access: Access,
) -> Result<Option<Marked>, String> {
    let file = match markers.open_file(Path::new(&record_name(key)), Access::Read) {
        Err(DirError::NotFound) => return Ok(None),
        opened => opened.map_err(failed)?,
    };
    let owner = current_owner().map_err(refusal)?;
    verify_private(file.as_handle(), &owner)
        .map_err(|error| refusal(format!("unsafe marker {key}: {error}")))?;
    if link_count(file.as_handle()).map_err(failed)? != 1 {
        return Err(refusal(format!("unsafe marker {key}: a second name")));
    }
    let mut bytes = Vec::new();
    (&file).read_to_end(&mut bytes).map_err(refusal)?;
    let record: serde_json::Value = serde_json::from_slice(&bytes).map_err(refusal)?;
    let field = |name: &str| {
        record[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| refusal(format!("stale workspace marker has no {name}")))
    };
    let (name, loop_name) = (field("workspace")?, field("loop")?);
    validate_component(OsStr::new(&name)).map_err(failed)?;
    let granted = serde_json::from_value(record["granted"].clone())
        .map_err(|error| refusal(format!("stale workspace marker names no paths: {error}")))?;
    let root = scratch
        .open_dir(Path::new(&name), access)
        .map_err(|error| {
            refusal(format!(
                "stale workspace marker: {name}: {}",
                detail(&error)
            ))
        })?;
    if identity(root.as_handle()).map_err(failed)?.to_string() != key {
        return Err(refusal(format!(
            "stale workspace marker names another directory than the present {name}"
        )));
    }
    Ok(Some(Marked {
        name,
        loop_name,
        granted,
        root,
    }))
}

/// Publish the marker of the workspace `name` whole, before the first change.
///
/// A granted path that is not Unicode refuses, because the record is text.
fn write_marker(
    markers: &Dir,
    key: &str,
    name: &str,
    loop_name: &str,
    granted: &HashSet<PathBuf>,
) -> Result<(), String> {
    let granted = serde_json::to_value(granted).map_err(refusal)?;
    let staged = format!("{key}.new");
    let staged = OsStr::new(&staged);
    match markers.remove(staged, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(failed(error)),
    }
    let rule = AccessPolicy::owner_only(current_owner().map_err(refusal)?);
    let record =
        serde_json::json!({"workspace": name, "loop": loop_name, "granted": granted}).to_string();
    stage(markers, staged, record.as_bytes(), &rule).map_err(failed)?;
    let target = record_name(key);
    publish(markers, staged, OsStr::new(&target), Existing::Refuse, true)
        .map(drop)
        .map_err(failed)
}

fn remove_marker(markers: &Dir, key: &str) -> Result<(), String> {
    markers
        .remove(OsStr::new(&record_name(key)), Kind::File)
        .map_err(failed)
}

/// The lane directory of a loop, which holds its workspaces and their markers.
pub fn lane_root(owner_home: &Path, loop_name: &str) -> PathBuf {
    let names = [".cache", "loops", loop_name, "tmp", "lanes"];
    owner_home
        .components()
        .map(Component::as_os_str)
        .chain(names.map(OsStr::new))
        .collect()
}

/// Read crash-left grants for a run, with their loops, without changing markers or rules.
///
/// # Errors
/// Refuses an unsafe or unreadable marker and one that names no present workspace.
pub fn stale_grants_for_run(scratch: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let held = match Dir::open_root_with(scratch, Access::Traverse) {
        Err(DirError::NotFound) => return Ok(Vec::new()),
        opened => opened.map_err(failed)?,
    };
    let markers = match open_child(&held, MARKERS, &current_owner().map_err(refusal)?) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        opened => opened.map_err(|error| refusal(format!("{MARKERS}: {error}")))?,
    };
    let mut stale = Vec::new();
    for key in marker_keys(&markers)? {
        let lock = OsStr::new(&lock_name(&key)).to_owned();
        let _lock = match FileLock::try_acquire_existing(&markers, &lock, LockMode::Shared) {
            Err(LockError::Busy) => continue,
            taken => taken.map_err(failed)?,
        };
        if let Some(marked) = read_marker(&held, &markers, &key, Access::Traverse)? {
            stale.push((scratch.join(marked.name), marked.loop_name));
        }
    }
    stale.sort();
    Ok(stale)
}

/// Take back what ended drivers of the loop left open. `own` is the key whose lock the
/// caller holds; the workspaces of live drivers are passed over.
fn reconcile(
    scratch: &Dir,
    markers: &Dir,
    loop_name: &str,
    participant: &Principal,
    own: &str,
) -> Result<(), String> {
    for key in marker_keys(markers)? {
        let _lock = if key == own {
            None
        } else {
            let name = lock_name(&key);
            match FileLock::try_acquire_existing(markers, OsStr::new(&name), LockMode::Exclusive) {
                Err(LockError::Busy) => continue,
                taken => Some(taken.map_err(failed)?),
            }
        };
        let Some(marked) = read_marker(scratch, markers, &key, Access::Traverse)? else {
            continue;
        };
        if marked.loop_name != loop_name {
            return Err(refusal(format!(
                "stale workspace marker of {} names loop {}",
                marked.name, marked.loop_name
            )));
        }
        // The held root keeps the name on the checked directory during the withdrawal.
        withdraw(scratch, &marked.name, participant, &marked.granted)?;
        drop(marked.root);
        remove_marker(markers, &key)?;
    }
    Ok(())
}

/// Hold the lane directory of the loop.
///
/// Its rule must be the owner's with a passage for exactly this loop. That entry shows
/// that the loop's area was prepared for its mark; a mark that can be named does not.
fn loop_scratch(
    owner_home: &Path,
    loop_name: &str,
    participant: &Principal,
) -> Result<Dir, String> {
    let path = lane_root(owner_home, loop_name);
    let trusted = owner_and_host().map_err(failed)?;
    let scratch = hold_trusted(&path, &trusted, Access::Write).map_err(|(reached, error)| {
        refusal(format!("{}: {}", reached.display(), detail(&error)))
    })?;
    let [owner, ..] = trusted;
    verify_exact(
        scratch.as_handle(),
        &AccessPolicy::traverse(owner, participant.clone()),
    )
    .map_err(|error| refusal(format!("{}: {}", path.display(), detail(&error))))?;
    Ok(scratch)
}

/// The name of the lane workspace that holds a working directory.
///
/// Both directories are opened without following a link and compared by their stored
/// paths, so spelling and short names do not matter.
fn workspace_name(scratch: &Dir, workdir: &Path) -> Result<String, String> {
    let workdir = std::path::absolute(workdir)
        .map_err(refusal)
        .and_then(|path| Dir::open_root_with(&path, Access::Traverse).map_err(failed))?
        .current_path()
        .map_err(failed)?;
    let scratch = scratch.current_path().map_err(failed)?;
    let relative = workdir
        .strip_prefix(&scratch)
        .map_err(|_| refusal("workdir is outside the loop lane root"))?;
    match relative.components().next() {
        Some(Component::Normal(name)) if !name.eq_ignore_ascii_case(MARKERS) => name
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| refusal("the workspace name is not Unicode")),
        _ => Err(refusal("workdir needs a lane workspace component")),
    }
}

fn ensure_markers(scratch: &Dir) -> Result<Dir, String> {
    let owner = current_owner().map_err(refusal)?;
    // A lock file takes the owner's entry from the directory.
    let rule = AccessPolicy::owner_only(owner.clone()).for_subtree();
    match create_dir_with(scratch, OsStr::new(MARKERS), &rule) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => open_child(scratch, MARKERS, &owner)
            .map_err(|error| refusal(format!("{MARKERS}: {error}"))),
        created => created.map_err(failed),
    }
}

impl WorkspaceGrant {
    /// Open the lane workspace of `workdir` to the entered processes of the loop.
    ///
    /// Only a loop with a mark of its own has somebody to grant to. Any other boundary, an
    /// entry service that does not answer and a mark that no measured form names refuse
    /// before a workspace is read or anything is made.
    pub(super) fn begin(
        owner_home: &Path,
        loop_name: &str,
        workdir: &Path,
    ) -> Result<Self, String> {
        Self::begin_asking(
            owner_home,
            loop_name,
            workdir,
            crate::credential::ask_service,
        )
    }

    fn begin_asking(
        owner_home: &Path,
        loop_name: &str,
        workdir: &Path,
        service: crate::credential::ServiceQuestion,
    ) -> Result<Self, String> {
        let registry_file = loop_home::registry_path(
            std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(),
            owner_home,
        );
        let registry = loop_home::load_registry(&registry_file).map_err(refusal)?;
        let boundary = registry
            .row(loop_name, owner_home)
            .map_err(refusal)?
            .boundary;
        let participant = crate::credential::require_service(
            "claude-workspace-grant",
            loop_name,
            boundary,
            service,
        )
        .map_err(|error| error.line())?;
        let scratch = loop_scratch(owner_home, loop_name, &participant)?;
        Self::begin_in(scratch, loop_name, participant, workdir, MAX_ENTRIES)
    }

    fn begin_in(
        scratch: Dir,
        loop_name: &str,
        participant: Principal,
        workdir: &Path,
        limit: usize,
    ) -> Result<Self, String> {
        let name = workspace_name(&scratch, workdir)?;
        let root = scratch
            .open_dir(Path::new(&name), Access::Traverse)
            .map_err(failed)?;
        if Principal::owner_of(root.as_handle()).map_err(failed)?
            != current_owner().map_err(refusal)?
        {
            return Err(refusal("lane workspace must be an owner-held directory"));
        }
        let key = identity(root.as_handle()).map_err(failed)?.to_string();
        let markers = ensure_markers(&scratch)?;
        let lock = FileLock::acquire(
            &markers,
            OsStr::new(&lock_name(&key)),
            LockMode::Exclusive,
            LOCK_WAIT,
        )
        .map_err(|error| match error {
            LockError::Timeout(_) => refusal(format!("another step holds workspace {name}")),
            error => failed(error),
        })?;
        reconcile(&scratch, &markers, loop_name, &participant, &key)?;
        let planned = plan(&scratch, &name, &participant, limit)?;
        let granted = planned.iter().map(|(path, ..)| path.clone()).collect();
        write_marker(&markers, &key, &name, loop_name, &granted)?;
        let grant = Self {
            scratch,
            markers,
            name,
            root,
            key,
            participant,
            granted,
            lock,
        };
        for (path, object, rule) in &planned {
            if let Err(error) = apply(object.handle(), rule) {
                let reason = refusal(at(path, detail(&error)));
                return Err(match grant.release() {
                    Ok(()) => reason,
                    Err(left) => format!("{reason}; {left}"),
                });
            }
        }
        Ok(grant)
    }

    /// Take the grant back. A failure leaves the marker for the next launch.
    pub(super) fn release(self) -> Result<(), String> {
        withdraw(&self.scratch, &self.name, &self.participant, &self.granted)?;
        drop(self.root);
        remove_marker(&self.markers, &self.key)?;
        self.lock.release().map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use superloop_cli_common::platform::access::{ObservedRule, grants};
    use superloop_cli_common::platform::identity::Role;

    use super::*;
    use crate::pinned::fixtures::{file, folder, junction, private, shared, system_program};

    /// A principal that no process of the test holds, in the place of the loop's mark.
    fn mark(run: &str) -> Principal {
        Principal::for_role("alpha", Role::Run(run)).expect("fixture principal")
    }

    fn tree() -> AccessPolicy {
        private().for_subtree()
    }

    /// The rule of a file or directory, read as the host stores it.
    fn rule(path: &Path) -> ObservedRule {
        observed(open(path).handle()).expect("rule")
    }

    fn open(path: &Path) -> Object {
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        let name = Path::new(path.file_name().expect("name"));
        if path.is_dir() {
            Object::Directory(parent.open_dir(name, Access::Traverse).expect("directory"))
        } else {
            Object::File(parent.open_file(name, Access::Traverse).expect("file"))
        }
    }

    fn open_to(path: &Path, principal: Principal) -> bool {
        let object = open(path);
        grants(object.handle(), object.rights(), &[principal]).expect("entries")
    }

    /// Change or list the rule of an object in ways that the platform layer does not name.
    fn icacls(path: &Path, arguments: &[&str]) -> String {
        let output = Command::new(system_program("icacls.exe"))
            .arg(path)
            .args(arguments)
            .output()
            .expect("icacls");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    struct Lanes {
        root: tempfile::TempDir,
        scratch: PathBuf,
        workspace: PathBuf,
    }

    impl Lanes {
        /// A lane directory with the workspace `one`: a file, a file with a further
        /// reader, and a directory with a file.
        fn new() -> Self {
            let root = tempfile::tempdir().expect("fixture");
            let me = Principal::current().expect("own identity");
            let passage = AccessPolicy::traverse(me, mark("one"));
            let scratch = folder(root.path(), "lanes", &passage);
            let workspace = folder(&scratch, "one", &tree());
            file(&workspace, "existing", &private(), b"old");
            file(&workspace, "read by others", &shared(), b"old");
            let inner = folder(&workspace, "inner", &tree());
            file(&inner, "deep", &private(), b"old");
            Self {
                root,
                scratch,
                workspace,
            }
        }

        fn objects(&self) -> [PathBuf; 5] {
            ["", "existing", "read by others", "inner", "inner/deep"]
                .map(|name| self.workspace.join(name).components().collect::<PathBuf>())
        }

        fn rules(&self) -> [ObservedRule; 5] {
            self.objects().map(|path| rule(&path))
        }

        fn begin(&self, workdir: &Path) -> Result<WorkspaceGrant, String> {
            self.begin_within(workdir, MAX_ENTRIES)
        }

        fn begin_within(&self, workdir: &Path, limit: usize) -> Result<WorkspaceGrant, String> {
            let scratch = Dir::open_root(&self.scratch).expect("held lanes");
            WorkspaceGrant::begin_in(scratch, "alpha", mark("one"), workdir, limit)
        }

        fn stale(&self) -> Vec<(PathBuf, String)> {
            stale_grants_for_run(&self.scratch).expect("inspection")
        }

        /// The only marker record.
        fn record(&self) -> PathBuf {
            let markers = self.scratch.join(MARKERS);
            let held = Dir::open_root(&markers).expect("held markers");
            let keys = marker_keys(&held).expect("markers");
            assert_eq!(keys.len(), 1);
            markers.join(record_name(&keys[0]))
        }
    }

    /// ´test:unit:windows-workspace-grant-opens-one-workspace-and-restores-every-rule´
    #[test]
    fn windows_workspace_grant_opens_one_workspace_and_restores_every_rule() {
        let lanes = Lanes::new();
        let neighbour = folder(&lanes.scratch, "two", &tree());
        let before = lanes.rules();
        let grant = lanes
            .begin(&lanes.workspace.join("inner"))
            .expect("grant from an inner workdir");
        for path in lanes.objects() {
            assert!(open_to(&path, mark("one")), "{}", path.display());
            assert!(!open_to(&path, mark("two")), "{}", path.display());
        }
        assert!(!open_to(&neighbour, mark("one")));
        assert_ne!(lanes.rules(), before);
        assert!(lanes.stale().is_empty(), "a live grant is not stale");

        // The step creates one file and moves another.
        let created = lanes.workspace.join("created");
        fs::write(&created, "new").expect("file of the step");
        let moved = lanes.workspace.join("inner").join("moved");
        fs::rename(lanes.workspace.join("existing"), &moved).expect("moved file");
        assert!(open_to(&moved, mark("one")));
        grant.release().expect("controlled release");
        assert!(!open_to(&moved, mark("one")));
        assert!(!open_to(&created, mark("one")));
        fs::write(&created, "owner").expect("the owner keeps what the step created");
        fs::rename(&moved, lanes.workspace.join("existing")).expect("restored name");
        assert_eq!(lanes.rules(), before);
        assert_eq!(lanes.stale(), Vec::new());

        // What the step created inherits its rule and stops the next grant.
        let refused = lanes.begin(&lanes.workspace).expect_err("inherited rule");
        assert!(refused.contains("created"), "{refused}");
        assert!(refused.contains("not expressible"), "{refused}");
        assert_eq!(lanes.stale(), Vec::new());
        assert_eq!(lanes.rules(), before);
        fs::remove_file(created).expect("removed file of the step");
        lanes
            .begin(&lanes.workspace)
            .expect("next step")
            .release()
            .expect("next release");
        assert_eq!(lanes.rules(), before);
    }

    /// ´test:unit:windows-workspace-grant-is-found-and-closed-after-a-crash´
    #[test]
    fn windows_workspace_grant_is_found_and_closed_after_a_crash() {
        let lanes = Lanes::new();
        let neighbour = folder(&lanes.scratch, "two", &tree());
        let before = lanes.rules();
        drop(lanes.begin(&lanes.workspace).expect("first grant"));
        let record = lanes.record();
        let bytes = fs::read(&record).expect("marker");
        let open = lanes.rules();
        assert_ne!(open, before);
        assert_eq!(
            lanes.stale(),
            [(lanes.workspace.clone(), "alpha".to_owned())]
        );
        assert_eq!(fs::read(&record).expect("kept marker"), bytes);
        assert_eq!(lanes.rules(), open, "an inspection changes no rule");

        // A step in another workspace closes what the ended one left.
        let other = lanes.begin(&neighbour).expect("neighbour");
        assert_eq!(lanes.rules(), before);
        assert!(!record.exists());
        drop(other);

        // A step in the same workspace closes its own remainder first.
        drop(lanes.begin(&lanes.workspace).expect("second grant"));
        let third = lanes.begin(&lanes.workspace).expect("grant after a crash");
        third.release().expect("release");
        assert_eq!(lanes.rules(), before);
        assert!(!open_to(&neighbour, mark("one")));
        assert_eq!(lanes.stale(), Vec::new());
    }

    /// ´test:unit:windows-workspace-grant-excludes-a-second-step´
    #[test]
    fn windows_workspace_grant_excludes_a_second_step() {
        let lanes = Lanes::new();
        let neighbour = folder(&lanes.scratch, "two", &tree());
        let first = lanes.begin(&lanes.workspace).expect("first step");
        let open = lanes.rules();
        assert_eq!(
            lanes.begin(&lanes.workspace).expect_err("second step"),
            "claude-workspace-grant: another step holds workspace one"
        );
        let other = lanes.begin(&neighbour).expect("step beside a live one");
        assert_eq!(lanes.rules(), open, "a live grant stays open");
        other.release().expect("neighbour release");
        assert_eq!(lanes.rules(), open);
        fs::rename(&lanes.workspace, lanes.scratch.join("moved"))
            .expect_err("a granted workspace keeps its name");
        first.release().expect("first release");
    }

    /// ´test:unit:windows-workspace-grant-refuses-other-working-directories´
    #[test]
    fn windows_workspace_grant_refuses_other_working_directories() {
        let lanes = Lanes::new();
        let outside = folder(lanes.root.path(), "outside", &tree());
        let link = lanes.scratch.join("link");
        junction(&link, &outside);
        for workdir in [
            &outside,
            &lanes.scratch,
            &link,
            &lanes.workspace.join("..").join("..").join("outside"),
            &lanes.scratch.join("absent"),
        ] {
            let refused = lanes.begin(workdir).expect_err("refused workdir");
            assert!(refused.starts_with("claude-workspace-grant: "), "{refused}");
        }
        assert!(!lanes.scratch.join(MARKERS).exists());
        assert!(!open_to(&outside, mark("one")));
        lanes
            .begin(&lanes.workspace)
            .expect("grant")
            .release()
            .expect("release");
        let refused = lanes
            .begin(&lanes.scratch.join(MARKERS))
            .expect_err("marker directory");
        assert!(
            refused.contains("needs a lane workspace component"),
            "{refused}"
        );
    }

    /// Every case refuses before the first change, also where the walk meets the object
    /// last, and leaves no marker.
    /// ´test:unit:windows-workspace-grant-refuses-rules-it-could-not-restore´
    #[test]
    fn windows_workspace_grant_refuses_rules_it_could_not_restore() {
        let refused = |reason: &str, limit: usize, spoil: &dyn Fn(&Path)| {
            let lanes = Lanes::new();
            spoil(&lanes.workspace);
            let before = lanes.rules();
            let refusal = lanes
                .begin_within(&lanes.workspace, limit)
                .expect_err("refused workspace");
            assert!(refusal.contains(reason), "{refusal}");
            assert_eq!(lanes.rules(), before);
            assert_eq!(lanes.stale(), Vec::new());
        };
        let me = || Principal::current().expect("own identity");
        refused("not expressible", MAX_ENTRIES, &|workspace| {
            fs::write(workspace.join("inherits"), "").expect("file without a rule of its own");
        });
        refused("does not pass the owner's entry on", MAX_ENTRIES, &|it| {
            folder(it, "closed", &private());
        });
        refused("names the loop already", MAX_ENTRIES, &|workspace| {
            let rule = AccessPolicy::owner_and_readers(me(), mark("one"));
            file(workspace, "named", &rule, b"");
        });
        refused("more than one name", MAX_ENTRIES, &|workspace| {
            fs::hard_link(workspace.join("existing"), workspace.join("second"))
                .expect("second name");
        });
        refused("exceeds 4 entries", 4, &|_| {});
        let lanes = Lanes::new();
        lanes
            .begin_within(&lanes.workspace, 5)
            .expect("exactly at the limit")
            .release()
            .expect("release");
    }

    /// ´test:unit:windows-workspace-grant-follows-no-link´
    #[test]
    fn windows_workspace_grant_follows_no_link() {
        let lanes = Lanes::new();
        let outside = folder(lanes.root.path(), "outside", &tree());
        let target = file(&outside, "target", &private(), b"");
        junction(&lanes.workspace.join("link"), &outside);
        let before = [rule(&outside), rule(&target)];
        let grant = lanes.begin(&lanes.workspace).expect("grant beside a link");
        assert_eq!([rule(&outside), rule(&target)], before);
        // The step puts a link at a new path and one in the place of a granted directory.
        junction(&lanes.workspace.join("new link"), &outside);
        let inner = lanes.workspace.join("inner");
        fs::remove_dir_all(&inner).expect("removed directory");
        junction(&inner, &outside);
        let refused = grant.release().expect_err("link at a granted path");
        assert!(refused.contains("1 objects may stay open"), "{refused}");
        assert!(refused.contains("inner: a link"), "{refused}");
        assert_eq!([rule(&outside), rule(&target)], before);
        assert!(!open_to(&lanes.workspace.join("existing"), mark("one")));
        assert_eq!(lanes.stale().len(), 1, "the marker stays");
        let refused = lanes
            .begin(&lanes.workspace)
            .expect_err("the marker still names the path");
        assert!(refused.contains("inner: a link"), "{refused}");
        fs::remove_dir(&inner).expect("removed link");
        lanes
            .begin(&lanes.workspace)
            .expect("closed remainder")
            .release()
            .expect("release beside other links");
        assert_eq!([rule(&outside), rule(&target)], before);
    }

    /// Each case makes the rule of a granted file one that cannot be restated.
    /// ´test:unit:windows-workspace-withdrawal-names-what-stays-open´
    #[test]
    fn windows_workspace_withdrawal_names_what_stays_open() {
        // A right without a name for a further principal, a denying entry for one that the
        // test does not carry, and the mark's own entry without the right to delete.
        let cases: [(&[&str], &[&str]); 3] = [
            (&["/grant", "*S-1-1-0:(R)"], &["/remove:g", "*S-1-1-0"]),
            (
                &["/deny", "*S-1-5-32-546:(WD)"],
                &["/remove:d", "*S-1-5-32-546"],
            ),
            (&["/grant:r", "*MARK:(R,W)"], &["/remove:g", "*MARK"]),
        ];
        for (spoil, mend) in cases {
            let lanes = Lanes::new();
            let existing = lanes.workspace.join("existing");
            let grant = lanes.begin(&lanes.workspace).expect("grant");
            let listed = icacls(&existing, &[]);
            let mark_text = listed
                .split_whitespace()
                .find_map(|word| {
                    word.split(':')
                        .next()
                        .filter(|sid| sid.starts_with("S-1-15-2-"))
                })
                .expect("entry of the mark");
            let change = |arguments: &[&str]| {
                let arguments = arguments
                    .iter()
                    .map(|argument| argument.replace("MARK", mark_text))
                    .collect::<Vec<_>>();
                icacls(
                    &existing,
                    &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
                );
            };
            change(spoil);
            let refused = grant.release().expect_err("object that stays open");
            assert!(refused.contains("1 objects may stay open"), "{refused}");
            assert!(refused.contains("existing"), "{refused}");
            assert!(
                icacls(&existing, &[]).contains(mark_text),
                "the entry of the mark is still there: {spoil:?}"
            );
            for path in lanes.objects().iter().filter(|path| **path != existing) {
                assert!(!open_to(path, mark("one")), "{}", path.display());
            }
            assert_eq!(lanes.stale().len(), 1, "the marker stays");
            lanes
                .begin(&lanes.workspace)
                .expect_err("no step beside an open remainder");
            change(mend);
            lanes
                .begin(&lanes.workspace)
                .expect("closed remainder")
                .release()
                .expect("release");
            assert!(!icacls(&existing, &[]).contains(mark_text));
        }
    }

    /// The test holds every object itself, so it names another principal as the owner.
    /// ´test:unit:windows-workspace-walk-changes-no-object-of-another-account´
    #[test]
    fn windows_workspace_walk_changes_no_object_of_another_account() {
        let lanes = Lanes::new();
        let (me, other) = (Principal::current().expect("own identity"), mark("two"));
        let parent = Dir::open_root(&lanes.workspace).expect("held workspace");
        let hold = |name: &str, owner| held(&parent, Path::new(name), Kind::File, owner);

        // An entry for the owner's rights takes the implied right to change the rule.
        let closed = file(&lanes.workspace, "closed", &private(), b"");
        let listed = icacls(&closed, &[]);
        let account = listed
            .strip_prefix(&closed.display().to_string())
            .and_then(|entries| entries.split_once(":("))
            .expect("entry of the owner")
            .0
            .trim();
        icacls(&closed, &["/grant", "*S-1-3-4:(R)"]);
        icacls(&closed, &["/remove:g", account]);
        hold("closed", &me).expect_err("own object without the right to change its rule");
        let object = hold("closed", &other).expect("object of another account");
        let rule = widened(&object, &other, &mark("one")).expect("passed over");
        assert_eq!(rule, None);
        drop(object);
        fs::remove_file(&closed).expect("removed file");

        // An entry of the mark on such an object is reported, not passed over.
        let mut known = vec![me.clone()];
        let mut close_as = |owner| {
            let object = hold("existing", owner).expect("object");
            close(&object, &mark("one"), &mut known)
        };
        close_as(&other).expect("no entry of the mark");
        drop(lanes.begin(&lanes.workspace).expect("grant"));
        close_as(&other).expect_err("entry that this handle cannot remove");
        close_as(&me).expect("closed by the owner");
        close_as(&other).expect("no entry of the mark");
    }

    /// ´test:unit:windows-workspace-marker-binds-one-directory-and-the-owner´
    #[test]
    fn windows_workspace_marker_binds_one_directory_and_the_owner() {
        let crashed = || {
            let lanes = Lanes::new();
            drop(lanes.begin(&lanes.workspace).expect("grant"));
            lanes
        };
        let refused = |lanes: &Lanes, reason: &str| {
            let inspected = stale_grants_for_run(&lanes.scratch).expect_err("unsafe marker");
            assert!(inspected.contains(reason), "{inspected}");
            let begun = lanes.begin(&lanes.workspace).expect_err("unsafe marker");
            assert!(begun.contains(reason), "{begun}");
        };

        let lanes = crashed();
        fs::rename(&lanes.workspace, lanes.scratch.join("moved")).expect("moved workspace");
        folder(&lanes.scratch, "one", &tree());
        refused(&lanes, "names another directory");

        let lanes = crashed();
        let record = lanes.record();
        let bytes = fs::read(&record).expect("marker");
        fs::remove_file(&record).expect("removed marker");
        let name = record.file_name().and_then(OsStr::to_str).expect("name");
        file(&lanes.scratch.join(MARKERS), name, &shared(), &bytes);
        refused(&lanes, "unsafe marker");

        let lanes = crashed();
        fs::write(lanes.scratch.join(MARKERS).join("foreign"), "").expect("foreign file");
        refused(&lanes, "unsafe marker foreign");

        let lanes = crashed();
        fs::write(
            lanes.record(),
            r#"{"workspace":"one","loop":"beta","granted":[]}"#,
        )
        .expect("other loop");
        let begun = lanes.begin(&lanes.workspace).expect_err("other loop");
        assert!(begun.contains("names loop beta"), "{begun}");
    }

    /// ´test:unit:windows-workspace-grant-needs-the-passage-of-its-loop´
    #[test]
    fn windows_workspace_grant_needs_the_passage_of_its_loop() {
        let home = tempfile::tempdir().expect("home");
        let temporary = home.path().join(".cache/loops/alpha/tmp");
        fs::create_dir_all(&temporary).expect("lane ancestors");
        let me = Principal::current().expect("own identity");
        let passage = AccessPolicy::traverse(me, mark("one"));
        for (rule, accepted) in [(passage, true), (private(), false), (shared(), false)] {
            let lanes = folder(&temporary, "lanes", &rule);
            let held = loop_scratch(home.path(), "alpha", &mark("one"));
            assert_eq!(held.is_ok(), accepted, "{held:?}");
            drop(held);
            loop_scratch(home.path(), "alpha", &mark("two")).expect_err("another loop");
            fs::remove_dir(lanes).expect("removed lanes");
        }
    }

    /// ´test:unit:windows-workspace-grant-refuses-a-loop-without-a-mark´
    #[test]
    fn windows_workspace_grant_refuses_a_loop_without_a_mark() {
        for boundary in ["owner", "lock", "entry-service"] {
            let home = tempfile::tempdir().expect("home");
            let workspace = home.path().join(".cache/loops/alpha/tmp/lanes/one");
            let config = home.path().join(".config/loops");
            for directory in [&workspace, &config] {
                fs::create_dir_all(directory).expect("fixture directory");
            }
            fs::write(
                config.join("registry.toml"),
                format!("namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", launch = \"src\", boundary = \"{boundary}\" }}]\n"),
            )
            .expect("registry");
            let refused = WorkspaceGrant::begin_asking(
                home.path(),
                "alpha",
                &workspace,
                crate::credential::answers::no,
            )
            .expect_err("loop without a mark");
            assert!(
                refused.starts_with("identity-strength-insufficient: claude-workspace-grant"),
                "{refused}"
            );
            assert!(
                refused.contains(&format!("declares {boundary}")),
                "{refused}"
            );
            let lanes = workspace.parent().expect("lanes");
            assert!(!lanes.join(MARKERS).exists());
        }
    }
}
