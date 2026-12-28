//! Windows sibling of the run table's lock, watermark and publication.
//!
//! The table, its lock and the claim watermark each carry the owner-only rule from their
//! first moment, and a file with any other rule is refused. They live in `runs`, which is
//! held during every change: no link leads there, and nobody but the owner can replace an
//! entry in it. In the area of a loop all of them take their rule from the area instead,
//! which names the loop and not the owner's account.
//!
//! The table names slots, not identities. A worker's identity follows from its loop, its
//! lane and the claim stamp of its row, so no file holds an account identifier.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Write as _};
use std::ops::Deref;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, create_new_inheriting, create_new_with, grant,
    open_area, revoke_principal, verify_exact, verify_inherits_area,
    verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, link_count};
use superloop_cli_common::platform::identity::{IdentityError, Principal, Role, profile_name};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, stage,
};
use superloop_cli_common::platform::{detail, validate_component};

use crate::error::WorkerError;

/// Longest wait of one replacement or move for a program that holds a file of it. A scanner or a
/// backup usually lets go within this time; the host's own hold can last for minutes, and other
/// callers wait at the lock meanwhile.
pub(crate) const HELD_WAIT: Duration = Duration::from_secs(10);
/// Longest wait for another change of the table.
const LOCK_WAIT: Duration = Duration::from_secs(30);
// The holder of the lock replaces two files at most, and the last try of each begins at the
// end of its wait and takes up to two seconds.
const _: () = assert!(LOCK_WAIT.as_secs() > 2 * (HELD_WAIT.as_secs() + 2));
/// Longest wait for the lock of one lane, whose holder keeps it for a whole command.
const LIFETIME_WAIT: Duration = Duration::from_secs(2);
const CLAIMED: &str = "claimed";
const CLAIMED_NEXT: &str = ".claimed.next";
const TABLE_NEXT: &str = ".table.next";
/// Longest accepted watermark file.
const CLAIMED_LIMIT: u64 = 128;

/// An absolute path, with the way in which its folders are opened.
///
/// The entry service closes the folders above a loop's area, also to the loop. A folder in
/// an area is therefore opened from the area itself, whose owner and rule each open compares
/// again, and never by another way when that fails. Every other folder is opened from its
/// drive down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    path: PathBuf,
    /// The folder of the area and the mark of its loop.
    area: Option<(PathBuf, Principal)>,
    /// Built for tests alone: the folder stands in for an area, whose owner no test can assign.
    #[cfg(test)]
    stand_in: bool,
}

impl Place {
    /// The area of the loop with this mark, as the entry service names its folder.
    #[must_use]
    pub fn area(path: PathBuf, mark: Principal) -> Self {
        Self {
            area: Some((path.clone(), mark)),
            path,
            #[cfg(test)]
            stand_in: false,
        }
    }

    /// The mark of the loop when this path lies in its area, where every new object takes
    /// its rule from the area.
    #[must_use]
    pub fn mark(&self) -> Option<&Principal> {
        let (_folder, mark) = self.area.as_ref()?;
        self.in_area(&self.path).then_some(mark)
    }

    /// Another path by the same way: a relative one below this place, or an absolute one.
    #[must_use]
    pub fn below(&self, path: impl AsRef<Path>) -> Self {
        Self {
            path: self.path.join(path),
            ..self.clone()
        }
    }

    /// Hold the folder without following a link. That of the area itself is held with
    /// [`Access::Write`], whatever `access` names.
    ///
    /// # Errors
    /// The errors of [`open_area`] in an area, and those of [`Dir::open_root_with`].
    pub fn open(&self, access: Access) -> Result<Dir, AccessError> {
        if let Some((folder, mark)) = &self.area
            && let Ok(relative) = self.path.strip_prefix(folder)
        {
            #[cfg(test)]
            if self.stand_in {
                return Ok(Dir::open_root_with(&self.path, access)?);
            }
            let area = open_area(folder, mark)?;
            return if relative.as_os_str().is_empty() {
                Ok(area)
            } else {
                Ok(area.open_dir(relative, access)?)
            };
        }
        Ok(Dir::open_root_with(&self.path, access)?)
    }

    /// Open the file of this path from its folder, which [`Place::open`] holds.
    ///
    /// # Errors
    /// The errors of [`Place::open`] and [`Dir::open_file`].
    pub fn open_file(&self, access: Access) -> Result<File, AccessError> {
        let (Some(folder), Some(name)) = (self.parent(), self.file_name()) else {
            return Err(DirError::PathForm.into());
        };
        let folder = self.below(folder).open(Access::Traverse)?;
        Ok(folder.open_file(Path::new(name), access)?)
    }

    /// Read the text file of this path. Only an absent one is nothing.
    pub(crate) fn read_text(&self, subject: &str) -> Result<Option<String>, WorkerError> {
        let mut file = match self.open_file(Access::Read) {
            Ok(file) => file,
            Err(AccessError::Dir(DirError::NotFound)) => return Ok(None),
            Err(error) => return Err(access_failure(subject, &error)),
        };
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|error| WorkerError::runtime(format!("{subject}: {error}")))?;
        Ok(Some(text))
    }

    /// Whether the path lies in the area of this place, below folders that are closed.
    pub(crate) fn in_area(&self, path: &Path) -> bool {
        self.area
            .as_ref()
            .is_some_and(|(folder, _mark)| folded(path).starts_with(folded(folder)))
    }
}

/// A path for comparing places, because the host ignores case in names.
pub(crate) fn folded(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

impl From<PathBuf> for Place {
    fn from(path: PathBuf) -> Self {
        Self {
            path,
            area: None,
            #[cfg(test)]
            stand_in: false,
        }
    }
}

impl Deref for Place {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Place {
    fn as_ref(&self) -> &Path {
        self
    }
}

/// Select the status of a failed open: 2 for a name or storage that this host cannot
/// carry, 4 for an object that is refused as it stands, 1 for any other failure.
pub(crate) fn dir_failure(subject: &str, error: &DirError) -> WorkerError {
    match error {
        DirError::NameRefused(refusal) => WorkerError::usage(format!("{refusal}: {subject}")),
        DirError::StorageUnsupported(found) => {
            WorkerError::host_unsupported(subject, &format!("local NTFS storage, found {found}"))
        }
        DirError::LinkRefused(_)
        | DirError::KindMismatch
        | DirError::AlreadyExists
        | DirError::PathForm => WorkerError::refusal(format!("{subject}: {error}")),
        _ => WorkerError::runtime(format!("{subject}: {}", detail(error))),
    }
}

/// Select the status of a failed rule: 4 for an object under a foreign rule, otherwise
/// that of [`dir_failure`] or 1.
pub(crate) fn access_failure(subject: &str, error: &AccessError) -> WorkerError {
    match error {
        AccessError::Dir(error) => dir_failure(subject, error),
        AccessError::Mismatch { .. } | AccessError::UntrustedReplacer { .. } => {
            WorkerError::refusal(format!("{subject}: {error}"))
        }
        _ => WorkerError::runtime(format!("{subject}: {}", detail(error))),
    }
}

pub(crate) fn publish_failure(subject: &str, error: &PublishError) -> WorkerError {
    match error {
        PublishError::Access(error) => access_failure(subject, error),
        PublishError::Dir(error) => dir_failure(subject, error),
        _ => WorkerError::runtime(format!("{subject}: {}", detail(error))),
    }
}

/// Select the status of an identity that cannot be named: 2 for a missing property of the
/// host or the name, 1 when the host fails to answer.
pub(crate) fn identity_failure(subject: &str, error: &IdentityError) -> WorkerError {
    match error {
        IdentityError::RoleUnavailable(role) => WorkerError::usage(format!(
            "identity-strength-insufficient: {subject} requires the {role} identity of the entry service"
        )),
        IdentityError::RoleName
        | IdentityError::StrengthInsufficient { .. }
        | IdentityError::EntryAbsent { .. }
        | IdentityError::EntryNotInForce => WorkerError::usage(format!("{error}: {subject}")),
        _ => WorkerError::runtime(format!("{subject}: {}", detail(error))),
    }
}

/// This process's own identity, which owns everything the launcher creates.
pub(crate) fn owner(subject: &str) -> Result<Principal, WorkerError> {
    Principal::current().map_err(|error| identity_failure(subject, &error))
}

/// Refuse a lane name that Windows cannot store as one directory name.
///
/// # Errors
///
/// Returns a status-two `name-not-representable` refusal.
pub fn admit_lane(lane: &str) -> Result<(), WorkerError> {
    validate_component(OsStr::new(lane))
        .map(|_name| ())
        .map_err(|refusal| WorkerError::usage(format!("{refusal}: lane {lane}")))
}

/// Derive the run name of one preparation, which names its worker identity.
///
/// A lane name holds no dot, so distinct preparations keep distinct names, and a claim
/// stamp is never issued twice. Callers derive the name again instead of storing it.
///
/// A clock stamp has nineteen digits. A caller derives the name with any such stamp before
/// it claims a slot, because a name that is refused after the claim leaves its row behind.
///
/// # Errors
///
/// Returns a status-two `name-not-representable` refusal when loop, lane and stamp do not
/// fit one identity together. Nothing is shortened.
pub fn run_name(loop_name: &str, lane: &str, claimed: &str) -> Result<String, WorkerError> {
    admit_lane(lane)?;
    let run = format!("{lane}.{claimed}");
    profile_name(loop_name, Role::Run(&run))
        .map_err(|error| identity_failure(&format!("worker {loop_name} {run}"), &error))?;
    Ok(run)
}

/// Take the lowest free slot of a loop that allows `workers` workers at once.
///
/// Slots count from one. The loop's ledger entry decides their number, because Windows
/// has no identity ranges that a slot could leave.
///
/// # Errors
///
/// Returns a status-four refusal when every slot is taken.
pub fn lowest_free_slot(workers: usize, taken: &[u32]) -> Result<u32, WorkerError> {
    (1..=u32::MAX)
        .take(workers)
        .find(|slot| !taken.contains(slot))
        .ok_or_else(|| {
            WorkerError::refusal(format!(
                "worker allocation of {workers} is full with {} live lanes",
                taken.len()
            ))
        })
}

/// Split the table's path into the run tree and the table's own name.
fn place(table: &Place) -> Result<(Place, &OsStr), WorkerError> {
    table
        .parent()
        .map(|runs| table.below(runs))
        .zip(table.file_name())
        .ok_or_else(|| WorkerError::refusal("run table parent absent"))
}

/// Open a file or a folder below a held one for one step on its handle.
pub(crate) fn on_object<T>(
    folder: &Dir,
    path: &Path,
    kind: Kind,
    access: Access,
    step: impl FnOnce(BorrowedHandle<'_>) -> Result<T, AccessError>,
) -> Result<T, AccessError> {
    match kind {
        Kind::Directory => step(folder.open_dir(path, access)?.as_handle()),
        Kind::File => step(folder.open_file(path, access)?.as_handle()),
    }
}

/// Create a folder or an empty file that takes its rule from the area of `mark`, and add the
/// entry of one worker. `false` says that the name is taken.
///
/// A rule of its own would give the owner's account every right, and with it every program
/// of the owner. The host passes the rule of the area on at the creation, so the account has
/// no entry at any moment. A folder that the worker writes also passes the worker's entry
/// on; that copy is withdrawn first, so `worker` alone states what the worker holds. Until
/// then the worker can hold the object, so a folder of a running worker is no place for this.
pub(crate) fn create_in_area(
    folder: &Dir,
    name: &OsStr,
    kind: Kind,
    mark: &Principal,
    worker: Option<&AccessEntry>,
    subject: &str,
) -> Result<bool, WorkerError> {
    match kind {
        Kind::File => match create_new_inheriting(folder, name) {
            Ok(_created) => {}
            Err(AccessError::Dir(DirError::AlreadyExists)) => return Ok(false),
            Err(error) => return Err(access_failure(subject, &error)),
        },
        Kind::Directory => {
            validate_component(name).map_err(|refusal| dir_failure(subject, &refusal.into()))?;
            // The platform layer creates no folder without a rule. The held parent keeps its
            // path, and the step below opens the new folder from it without following a link.
            let parent = folder
                .current_path()
                .map_err(|error| dir_failure(subject, &error))?;
            match fs::create_dir(parent.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => return Ok(false),
                Err(error) => return Err(WorkerError::runtime(format!("{subject}: {error}"))),
            }
        }
    }
    on_object(folder, Path::new(name), kind, Access::Manage, |object| {
        if let Some(entry) = worker {
            revoke_principal(object, &entry.principal)?;
        }
        verify_inherits_area(object, mark)?;
        if let Some(entry) = worker {
            // The entry stays with the row, whose worker is never named again.
            let _standing = grant(object, entry.clone())?;
        }
        Ok(true)
    })
    .map_err(|error| access_failure(subject, &error))
}

/// Write a new file by [`create_in_area`]. Its content comes after its complete rule.
pub(crate) fn stage_in_area(
    folder: &Dir,
    name: &OsStr,
    bytes: &[u8],
    mark: &Principal,
    worker: Option<&AccessEntry>,
    subject: &str,
) -> Result<(), WorkerError> {
    if !create_in_area(folder, name, Kind::File, mark, worker, subject)? {
        return Err(dir_failure(subject, &DirError::AlreadyExists));
    }
    let written = folder
        .open_file(Path::new(name), Access::Write)
        .map_err(|error| dir_failure(subject, &error))
        .and_then(|mut file| {
            file.write_all(bytes)
                .map_err(|error| WorkerError::runtime(format!("{subject}: {error}")))
        });
    if written.is_err() {
        // The write failure is the cause to report; the removal is cleanup.
        drop(folder.remove(name, Kind::File));
    }
    written
}

/// Compare the rule of a private object: what the area of `mark` passes on, or else the
/// owner's alone.
fn verify_private(
    object: BorrowedHandle<'_>,
    mark: Option<&Principal>,
    subject: &str,
) -> Result<(), WorkerError> {
    match mark {
        Some(mark) => verify_inherits_area(object, mark),
        None => verify_exact(object, &AccessPolicy::owner_only(owner(subject)?)),
    }
    .map_err(|error| access_failure(subject, &error))
}

/// Hold the run tree for a change, once nobody but the owner can replace its entries. In an
/// area it carries exactly what the area passes on.
fn hold_runs(runs: &Place) -> Result<Dir, WorkerError> {
    let subject = format!("run tree {}", runs.display());
    let held = runs
        .open(Access::Write)
        .map_err(|error| access_failure(&subject, &error))?;
    match runs.mark() {
        Some(mark) => verify_inherits_area(held.as_handle(), mark),
        None => verify_only_trusted_can_replace(held.as_handle(), &[owner(&subject)?]),
    }
    .map_err(|error| access_failure(&subject, &error))?;
    Ok(held)
}

/// Read one file of the run tree with exactly the rule of [`verify_private`] and one name.
fn read_private(
    runs: &Dir,
    mark: Option<&Principal>,
    name: &OsStr,
    subject: &str,
    limit: u64,
) -> Result<Option<String>, WorkerError> {
    let file = match runs.open_file(Path::new(name), Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(dir_failure(subject, &error)),
    };
    verify_private(file.as_handle(), mark, subject)?;
    let names = link_count(file.as_handle())
        .map_err(|error| WorkerError::runtime(format!("{subject}: {}", detail(&error))))?;
    if names != 1 {
        return Err(WorkerError::refusal(format!(
            "{subject}: the file has {names} names"
        )));
    }
    let mut text = String::new();
    file.take(limit)
        .read_to_string(&mut text)
        .map_err(|error| WorkerError::runtime(format!("{subject}: {error}")))?;
    Ok(Some(text))
}

/// Replace one file of the held run tree by a finished sibling with the private rule.
///
/// The table lock excludes another writer, so a staged file that is already there was left
/// by an interrupted one. While a program holds the final file, the rename is repeated for
/// [`HELD_WAIT`]; after that the old file stays complete and the staged one is left.
fn replace(
    runs: &Dir,
    mark: Option<&Principal>,
    staged: &str,
    target: &OsStr,
    subject: &str,
    text: &str,
) -> Result<(), WorkerError> {
    let staged = OsStr::new(staged);
    match runs.remove(staged, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(dir_failure(subject, &error)),
    }
    if let Some(mark) = mark {
        stage_in_area(runs, staged, text.as_bytes(), mark, None, subject)?;
    } else {
        let rule = AccessPolicy::owner_only(owner(subject)?);
        stage(runs, staged, text.as_bytes(), &rule)
            .map_err(|error| publish_failure(subject, &error))?;
    }
    repeat_while_busy(HELD_WAIT, || {
        publish(runs, staged, target, Existing::Replace, true)
    })
    .map(|_durability| ())
    .map_err(|error| publish_failure(subject, &error))
}

/// An exclusive lock beside the run table, with the run tree held in its place.
///
/// The host releases the lock of an ended process, so the lock file stays and says
/// nothing about a holder.
pub(crate) struct TableLock {
    // Released before the directory, in the order of the fields.
    _lock: FileLock,
    _runs: Dir,
}

impl TableLock {
    pub(crate) fn take(table: &Place) -> Result<Self, WorkerError> {
        let path = table.below(table.with_extension("lock"));
        Self::hold(&path, "run table lock", LOCK_WAIT, || {
            WorkerError::runtime(format!("run table stayed locked: {}", path.display()))
        })
    }

    /// Take the lock on one lane, held during its preparation, from its launch to the end of
    /// its worker, and during its close. The host also releases it when the holder is ended,
    /// which can precede the end of the worker's processes. Every failure to take it is a
    /// refusal, as on Unix.
    pub(crate) fn take_lifetime(table: &Place, lane: &str) -> Result<Self, WorkerError> {
        let path = table.below(table.with_file_name(format!(".lifetime-{lane}.lock")));
        Self::hold(&path, "worker lifetime lock", LIFETIME_WAIT, || {
            WorkerError::refusal(format!("worker lifetime is busy: lane {lane}"))
        })
        .map_err(|failure| match failure.status() {
            1 => WorkerError::refusal(failure.message()),
            _ => failure,
        })
    }

    fn hold(
        path: &Place,
        what: &str,
        wait: Duration,
        busy: impl FnOnce() -> WorkerError,
    ) -> Result<Self, WorkerError> {
        let subject = format!("{what} {}", path.display());
        let (runs, name) = place(path)?;
        let runs = hold_runs(&runs)?;
        // A lock file that exists is judged below, once its lock is held.
        if let Some(mark) = path.mark() {
            create_in_area(&runs, name, Kind::File, mark, None, &subject)?;
        } else {
            let rule = AccessPolicy::owner_only(owner(&subject)?);
            match create_new_with(&runs, name, &rule) {
                Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => {}
                Err(error) => return Err(access_failure(&subject, &error)),
            }
        }
        let lock = FileLock::acquire_existing(&runs, name, LockMode::Exclusive, wait).map_err(
            |error| match &error {
                LockError::Timeout(_) => busy(),
                LockError::Dir(error) => dir_failure(&subject, error),
                _ => WorkerError::runtime(format!("{subject}: {}", detail(&error))),
            },
        )?;
        verify_private(lock.as_handle(), path.mark(), &subject)?;
        Ok(Self {
            _lock: lock,
            _runs: runs,
        })
    }
}

/// Read the table's text, or nothing when the table or its directory is absent.
pub(crate) fn read_table(table: &Place) -> Result<Option<String>, WorkerError> {
    let subject = format!("run table {}", table.display());
    let (runs, name) = place(table)?;
    let runs = match runs.open(Access::Traverse) {
        Ok(runs) => runs,
        Err(AccessError::Dir(DirError::NotFound)) => return Ok(None),
        Err(error) => return Err(access_failure(&subject, &error)),
    };
    read_private(&runs, table.mark(), name, &subject, u64::MAX)
}

/// Replace the table. A program that holds it without sharing deletion for longer than
/// [`HELD_WAIT`] keeps the old one in place, and the change fails.
pub(crate) fn publish_table(table: &Place, source: &str) -> Result<(), WorkerError> {
    let (runs, name) = place(table)?;
    let subject = format!("run table {}", table.display());
    let held = hold_runs(&runs)?;
    replace(&held, table.mark(), TABLE_NEXT, name, &subject, source)
}

/// Advance the claim watermark, a private file only the run tree's owner can replace.
///
/// Write-through is requested. No measurement shows that the watermark survives a power
/// loss; the clock then still lies above every earlier stamp unless it ran backwards too.
pub(crate) fn reserve_claim(table: &Place, now: u128) -> Result<String, WorkerError> {
    const SUBJECT: &str = "preparation claim";
    let failure = |reason: &str| WorkerError::runtime(format!("{SUBJECT}: {reason}"));
    let (runs, _name) = place(table)?;
    let runs = hold_runs(&runs)?;
    let (mark, claimed) = (table.mark(), OsStr::new(CLAIMED));
    let prior = match read_private(&runs, mark, claimed, SUBJECT, CLAIMED_LIMIT)? {
        Some(text) => text
            .trim_end()
            .parse::<u128>()
            .map_err(|_| failure("invalid preparation claim watermark"))?,
        None => 0,
    };
    let next = now.max(
        prior
            .checked_add(1)
            .ok_or_else(|| failure("preparation claims exhausted"))?,
    );
    let text = format!("{next}\n");
    replace(&runs, mark, CLAIMED_NEXT, claimed, SUBJECT, &text)?;
    Ok(next.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::{self, File};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use superloop_cli_common::platform::access::{
        AccessEntry, AccessPolicy, Reach, Rights, apply, create_dir_with, grant, grants, observed,
        verify_inherits_area,
    };
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};

    use super::{
        Place, TableLock, admit_lane, lowest_free_slot, publish_table, read_table, reserve_claim,
        run_name,
    };
    use crate::error::WorkerError;
    use crate::table::{
        HEADER, Row, append_row, claim_slot, fill_commit, fill_launch, read_rows, remove_row,
    };

    /// Make a junction, the link kind that needs no privilege.
    pub fn junction(link: &Path, target: &Path) {
        let linked = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("junction command");
        assert!(linked.status.success(), "{linked:?}");
    }

    /// A loop home with the owner's rule in the temporary directory, removed with its content.
    pub struct Fixture {
        root: PathBuf,
        pub home: PathBuf,
    }

    impl Fixture {
        pub fn new(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("run-worker-{label}-{}", std::process::id()));
            fs::create_dir(&root).expect("fresh fixture");
            let home = root.join("home");
            private_dir(&home);
            Self { root, home }
        }

        /// Create the run tree and name its table.
        pub fn table(&self) -> Place {
            private_dir(&self.home.join("runs"));
            self.home.join("runs").join("table.tsv").into()
        }

        /// A directory beside the home, as the target of a link.
        pub fn beside(&self, name: &str) -> PathBuf {
            let path = self.root.join(name);
            fs::create_dir(&path).expect("directory beside the home");
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _removed = fs::remove_dir_all(&self.root);
        }
    }

    pub fn private_dir(path: &Path) {
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        let rule = AccessPolicy::owner_only(Principal::current().expect("own identity"));
        create_dir_with(&parent, path.file_name().expect("name"), &rule).expect("directory");
    }

    /// A group that every process of a test holds, in place of a loop's mark, which no
    /// ordinary process carries. Its principal is read from a rule that names it alone.
    pub fn group(fixture: &Fixture) -> Principal {
        let path = fixture.root.join("group");
        fs::write(&path, "").expect("file");
        let program = superloop_cli_common::platform::process::system_directory()
            .expect("system folder")
            .join("icacls.exe");
        let changed = std::process::Command::new(program)
            .arg(&path)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-11:F"])
            .output()
            .expect("icacls");
        assert!(changed.status.success(), "{changed:?}");
        let file = Dir::open_root(&fixture.root)
            .and_then(|root| root.open_file(Path::new("group"), Access::Traverse))
            .expect("file of the group");
        let rule = observed(file.as_handle())
            .and_then(|rule| rule.to_policy())
            .expect("rule of the group");
        let [entry] = rule.entries() else {
            panic!("another rule: {rule:?}");
        };
        entry.principal.clone()
    }

    /// Let a folder pass on what the area of a loop passes on, and name it as that area. The
    /// folder itself keeps the owner, because only `SYSTEM` can own a real one.
    pub fn stand_in_area(path: &Path, mark: &Principal) -> Place {
        let real = AccessPolicy::loop_area(mark.clone()).expect("area rule");
        let mut rule = AccessPolicy::owner_only(Principal::current().expect("own identity"));
        for entry in real.entries() {
            if entry.reach != Reach::Object {
                let below = AccessEntry {
                    reach: Reach::Below,
                    ..entry.clone()
                };
                rule = rule.with_entry(below).expect("entry of the area");
            }
        }
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        let name = Path::new(path.file_name().expect("name"));
        let folder = parent.open_dir(name, Access::Manage).expect("folder");
        apply(folder.as_handle(), &rule).expect("rule that passes on");
        let mut place = Place::area(path.to_owned(), mark.clone());
        place.stand_in = true;
        place
    }

    /// The objects below a folder that carry more or less than the area passes on, by path
    /// and in order. No object may have an entry for the owner's account.
    pub fn deviations(area: &Path, mark: &Principal) -> Vec<PathBuf> {
        let me = [Principal::current().expect("own identity")];
        let root = Dir::open_root(area).expect("held area");
        let mut found = Vec::new();
        let mut folders = vec![PathBuf::new()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(area.join(&folder)).expect("listing") {
                let entry = entry.expect("entry");
                let path = folder.join(entry.file_name());
                let kind = if entry.file_type().expect("kind").is_dir() {
                    folders.push(path.clone());
                    super::Kind::Directory
                } else {
                    super::Kind::File
                };
                let plain = super::on_object(&root, &path, kind, Access::Traverse, |object| {
                    assert!(
                        !grants(object, Rights::ReadRule, &me)?,
                        "{}",
                        path.display()
                    );
                    Ok(verify_inherits_area(object, mark).is_ok())
                });
                if !plain.expect("rule") {
                    found.push(path);
                }
            }
        }
        found.sort();
        found
    }

    /// The entry of a worker that no rule here names.
    pub fn stranger(rights: Rights) -> AccessEntry {
        AccessEntry {
            principal: Principal::for_role("beta", Role::Run("stranger.1")).expect("identity"),
            rights,
            reach: Reach::Object,
        }
    }

    /// Hold a file as a reader that does not share deletion, which stands for every hold that
    /// prevents its replacement.
    pub fn hold(path: &Path) -> File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        File::options()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(path)
            .expect("held file")
    }

    fn refused<T>(outcome: Result<T, WorkerError>, status: u8, text: &str) {
        let failure = outcome.map(|_| ()).expect_err(text);
        assert!(failure.message().contains(text), "{failure}");
        assert_eq!(failure.status(), status, "{failure}");
    }

    fn row(slot: u32, lane: &str) -> Row {
        Row {
            uid: slot,
            lane: lane.to_owned(),
            driver: String::new(),
            commit: String::new(),
            started: String::new(),
            claimed: String::from("1"),
        }
    }

    /// Two callers at once receive two slots, and a third finds none.
    ///
    /// ´claim:runworker:simultaneous-windows-claims-take-distinct-slots-within-the-allowed-number´
    /// ´test:unit:windows-simultaneous-claims-take-distinct-slots´
    #[test]
    fn windows_simultaneous_claims_take_distinct_slots() {
        let fixture = Fixture::new("claims");
        let table = fixture.table();
        let claim = |lane: &str| claim_slot(&table, lane, |taken| lowest_free_slot(2, taken));
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| claim("rw1").expect("first claim"));
            let second = scope.spawn(|| claim("rw2").expect("second claim"));
            (
                first.join().expect("first caller"),
                second.join().expect("second caller"),
            )
        });
        let mut slots = [first.uid, second.uid];
        slots.sort_unstable();
        assert_eq!(slots, [1, 2]);
        assert_ne!(first.claimed, second.claimed);
        refused(claim("rw3"), 4, "worker allocation of 2 is full");
        refused(claim("rw1"), 4, "lane rw1 is already live at slot ");
        assert_eq!(read_rows(&table).expect("table").len(), 2);

        remove_row(&table, "rw1").expect("released slot");
        let reused = claim("rw3").expect("claim of the released slot");
        assert_eq!(reused.uid, first.uid);
        assert_ne!(reused.claimed, first.claimed);
    }

    /// ´claim:runworker:a-windows-slot-is-the-lowest-free-number-from-one-to-the-allowed-workers´
    /// ´test:unit:windows-slots-count-from-one-to-the-allowed-workers´
    #[test]
    fn windows_slots_count_from_one_to_the_allowed_workers() {
        assert_eq!(lowest_free_slot(3, &[]), Ok(1));
        assert_eq!(lowest_free_slot(3, &[1, 3]), Ok(2));
        assert_eq!(lowest_free_slot(1, &[2]), Ok(1));
        refused(lowest_free_slot(1, &[1]), 4, "is full with 1 live lanes");
        refused(lowest_free_slot(0, &[]), 4, "is full with 0 live lanes");
    }

    /// The table keeps the row format and the refusals of the Unix table.
    ///
    /// ´claim:runworker:the-windows-run-table-records-a-lane-until-its-removal-and-refuses-a-second-launch´
    /// ´test:unit:windows-run-table-records-a-lane-from-claim-to-removal´
    #[test]
    fn windows_run_table_records_a_lane_from_claim_to_removal() {
        let fixture = Fixture::new("table");
        assert_eq!(
            read_rows(&fixture.home.join("runs").join("table.tsv").into())
                .expect("absent run tree"),
            [] as [Row; 0]
        );
        let table = fixture.table();
        assert_eq!(read_rows(&table).expect("absent table"), [] as [Row; 0]);
        append_row(&table, &row(1, "rw1")).expect("first row");
        assert_eq!(
            read_table(&table).expect("table"),
            Some(format!("{HEADER}\n1\trw1\t\t\t\t1\n"))
        );
        assert!(HEADER.starts_with("slot\t"), "{HEADER}");
        refused(
            append_row(&table, &row(1, "rw2")),
            4,
            "slot 1 is already live as lane rw1",
        );
        fill_commit(&table, "rw1", "c0ffee").expect("commit");
        let started = "2023-11-14T22:13:20Z";
        let filled = fill_launch(&table, "rw1", "claude", started).expect("launch");
        assert_eq!(read_rows(&table).expect("table"), [filled]);
        refused(
            fill_launch(&table, "rw1", "claude", started),
            4,
            "already launched",
        );
        remove_row(&table, "rw1").expect("removal");
        assert_eq!(
            read_table(&table).expect("table"),
            Some(format!("{HEADER}\n"))
        );
    }

    /// A lane name that Windows cannot store takes no lock, stamp or row.
    ///
    /// ´claim:runworker:a-windows-device-lane-is-refused-before-any-file-in-the-run-tree´
    /// ´test:unit:windows-device-lanes-refuse-before-the-table-changes´
    #[test]
    fn windows_device_lanes_refuse_before_the_table_changes() {
        let fixture = Fixture::new("device-lanes");
        let table = fixture.table();
        let claimed = claim_slot(&table, "nul", |taken| lowest_free_slot(1, taken));
        refused(claimed, 2, "lane nul");
        refused(append_row(&table, &row(1, "nul")), 2, "lane nul");
        let mut left = fs::read_dir(table.parent().expect("run tree")).expect("listing");
        assert!(left.next().is_none());
    }

    /// A Unix table is refused, also an empty one of the oldest form that Unix upgrades.
    ///
    /// ´claim:runworker:a-unix-run-table-is-refused-on-windows-and-left-unchanged´
    /// ´test:unit:windows-run-table-refuses-unix-headers´
    #[test]
    fn windows_run_table_refuses_unix_headers() {
        let fixture = Fixture::new("headers");
        let table = fixture.table();
        for source in [
            "uid\tlane\tdriver\tcommit\tstarted\tclaimed\n",
            "uid\tlane\tdriver\tcommit\tstarted\tclaimed\n40000\trw1\t\t\t\t1\n",
            "uid\tlane\tdriver\tcommit\tstarted\n",
        ] {
            publish_table(&table, source).expect("foreign table");
            refused(read_rows(&table), 4, "run table was not written on Windows");
            refused(
                claim_slot(&table, "rw1", |taken| lowest_free_slot(1, taken)),
                4,
                "run table was not written on Windows",
            );
            assert_eq!(read_table(&table), Ok(Some(source.to_owned())));
        }
        publish_table(&table, &format!("{HEADER}\n1\trw1\t\t\tnoon\t1\n")).expect("bad start");
        refused(read_rows(&table), 4, "not a valid UTC Z instant");
    }

    /// ´claim:runworker:the-windows-claim-watermark-rises-under-a-backward-clock-and-refuses-damage´
    /// ´test:unit:windows-claim-watermark-rises-under-a-backward-clock´
    #[test]
    fn windows_claim_watermark_rises_under_a_backward_clock() {
        let fixture = Fixture::new("watermark");
        let table = fixture.table();
        let runs = table.parent().expect("run tree");
        let claim = |now| reserve_claim(&table, now).expect("claim");
        assert_eq!(claim(100), "100");
        assert_eq!(claim(1), "101");
        assert_eq!(claim(101), "102");
        fs::write(runs.join(".claimed.next"), "1").expect("interrupted writer");
        assert_eq!(claim(1), "103");
        assert!(!runs.join(".claimed.next").exists());
        assert_eq!(
            fs::read_to_string(runs.join("claimed")).expect("watermark"),
            "103\n"
        );

        fs::write(runs.join("claimed"), "").expect("emptied watermark");
        refused(
            reserve_claim(&table, 200),
            1,
            "invalid preparation claim watermark",
        );
        fs::write(runs.join("claimed"), u128::MAX.to_string()).expect("last watermark");
        refused(reserve_claim(&table, 200), 1, "claims exhausted");
        // A new file takes the host's default rule instead of the owner's.
        fs::remove_file(runs.join("claimed")).expect("removal");
        fs::write(runs.join("claimed"), "5\n").expect("foreign watermark");
        refused(reserve_claim(&table, 200), 4, "access-policy-mismatch");
    }

    /// Links, foreign rules, second names and a replaceable run tree are refused.
    ///
    /// ´claim:runworker:a-windows-run-table-that-others-can-replace-is-refused´
    /// ´test:unit:windows-run-table-refuses-what-others-can-replace´
    #[test]
    fn windows_run_table_refuses_what_others_can_replace() {
        let fixture = Fixture::new("replaceable");
        let table = fixture.table();
        let runs = table.parent().expect("run tree").to_owned();
        append_row(&table, &row(1, "rw1")).expect("row");

        let link = fixture.home.join("linked");
        junction(&link, &runs);
        let through = Place::from(link.join("table.tsv"));
        assert!(through.is_file());
        refused(read_rows(&through), 4, "is a link");
        refused(append_row(&through, &row(2, "rw2")), 4, "is a link");
        fs::remove_dir(&link).expect("link removal");

        fs::hard_link(&table, runs.join("second")).expect("second name");
        refused(read_rows(&table), 4, "the file has 2 names");
        fs::remove_file(runs.join("second")).expect("removal of the second name");
        assert_eq!(read_rows(&table).expect("one name"), [row(1, "rw1")]);

        let source = fs::read(&table).expect("table bytes");
        fs::remove_file(&table).expect("removal");
        fs::write(&table, source).expect("table under the default rule");
        refused(read_rows(&table), 4, "access-policy-mismatch");

        fs::remove_file(runs.join("table.lock")).expect("lock removal");
        fs::write(runs.join("table.lock"), "").expect("lock under the default rule");
        refused(remove_row(&table, "rw1"), 4, "access-policy-mismatch");
        fs::remove_file(runs.join("table.lock")).expect("lock removal");

        let home = Dir::open_root(&fixture.home).expect("held home");
        let managed = home
            .open_dir(Path::new("runs"), Access::Manage)
            .expect("managed run tree");
        let _mark = grant(managed.as_handle(), stranger(Rights::Modify)).expect("foreign writer");
        refused(remove_row(&table, "rw1"), 4, "untrusted-replacer");
        assert!(!runs.join("table.lock").exists());
    }

    /// A place in an area is judged as an area and never opened from its drive, although that
    /// way succeeds here. The folder of this fixture is no area of the entry service.
    ///
    /// ´claim:runworker:a-windows-place-in-an-area-is-never-opened-from-its-drive´
    /// ´test:unit:windows-place-in-an-area-is-opened-from-the-area-alone´
    #[test]
    fn windows_place_in_an_area_is_opened_from_the_area_alone() {
        let fixture = Fixture::new("place");
        fixture.table();
        let beside = fixture.beside("beside");
        let mark = Principal::for_role("alpha", Role::Workers).expect("stand-in");
        let plain = Place::from(fixture.home.clone());
        let area = Place::area(fixture.home.clone(), mark);
        let runs = fixture.home.join("runs");
        for path in [&fixture.home, &runs] {
            plain.below(path).open(Access::Traverse).expect("plain way");
            let refusal = area
                .below(path)
                .open(Access::Traverse)
                .map_err(|error| super::access_failure("place", &error));
            assert_eq!(refusal.expect_err("no area").status(), 4);
        }
        refused(
            TableLock::take(&area.below("runs/table.tsv")),
            4,
            "run tree ",
        );
        assert!(!runs.join("table.lock").exists());
        // A path outside of the area keeps the plain way.
        area.below(beside)
            .open(Access::Traverse)
            .expect("folder beside");
    }

    /// The table, its lock and the watermark carry the rule of the area and no entry for the
    /// owner's account. The rule that is right outside of an area is refused there.
    ///
    /// ´claim:runworker:a-windows-run-table-in-an-area-carries-the-rule-of-the-area-alone´
    /// ´test:unit:windows-run-table-in-an-area-carries-the-rule-of-the-area´
    #[test]
    fn windows_run_table_in_an_area_carries_the_rule_of_the_area() {
        let fixture = Fixture::new("area-table");
        let mark = group(&fixture);
        let area = stand_in_area(&fixture.home, &mark);
        let runs = fixture.home.join("runs");
        fs::create_dir(&runs).expect("run tree by the rule of the area");
        let table = area.below(r"runs\table.tsv");
        let claim = |lane: &str| claim_slot(&table, lane, |taken| lowest_free_slot(9, taken));
        let first = claim("rw1").expect("first claim");
        drop(TableLock::take_lifetime(&table, "rw1").expect("lifetime"));
        assert_eq!(claim("rw2").expect("second claim").uid, 2);
        assert_eq!(read_rows(&table).expect("table")[0], first);
        for name in ["table.tsv", "table.lock", "claimed", ".lifetime-rw1.lock"] {
            assert!(runs.join(name).is_file(), "{name}");
        }
        assert_eq!(deviations(&fixture.home, &mark), [] as [PathBuf; 0]);

        for (name, text) in [
            ("table.tsv", "run table "),
            ("table.lock", "run table lock "),
        ] {
            let path = runs.join(name);
            let source = fs::read(&path).expect("content");
            let folder = Dir::open_root(&runs).expect("held run tree");
            let file = folder
                .open_file(Path::new(name), Access::Manage)
                .expect("managed file");
            let entry = AccessEntry {
                principal: Principal::current().expect("own identity"),
                ..stranger(Rights::Full)
            };
            let _mark = grant(file.as_handle(), entry).expect("entry of the account");
            drop(file);
            let refusal = claim("rw3").expect_err("entry of the account");
            assert!(refusal.message().starts_with(text), "{refusal}");
            assert!(refusal.message().contains("access-policy-mismatch"));
            assert_eq!(refusal.status(), 4);
            fs::remove_file(&path).expect("removal");
            fs::write(&path, source).expect("file by the rule of the area");
        }
        claim("rw3").expect("restored files");

        fs::remove_dir_all(&runs).expect("removal");
        private_dir(&runs);
        refused(claim("rw4"), 4, "run tree ");
        assert!(!runs.join("table.lock").exists());
    }

    /// ´claim:runworker:a-held-windows-table-lock-refuses-a-second-writer´
    /// ´test:unit:windows-held-table-lock-refuses-a-second-holder´
    #[test]
    fn windows_held_table_lock_refuses_a_second_holder() {
        let fixture = Fixture::new("lock");
        let table = fixture.table();
        let held = TableLock::take(&table).expect("lock");
        refused(
            append_row(&table, &row(1, "rw1")),
            1,
            "run table stayed locked",
        );
        assert_eq!(read_rows(&table).expect("unlocked read"), [] as [Row; 0]);
        drop(held);
        append_row(&table, &row(1, "rw1")).expect("released lock");
    }

    /// The first caller waits with the lock for the end of a hold on the table or the
    /// watermark, and the second one waits longer than that at the lock.
    ///
    /// ´claim:runworker:windows-table-changes-outlast-a-short-hold-on-the-table-or-the-watermark´
    /// ´test:unit:windows-table-changes-outlast-a-short-hold´
    #[test]
    fn windows_table_changes_outlast_a_short_hold() {
        // Longer than the pauses of one publication.
        const HELD: Duration = Duration::from_secs(4);
        let fixture = Fixture::new("short-hold");
        let table = fixture.table();
        let claim = |lane: &str| claim_slot(&table, lane, |taken| lowest_free_slot(9, taken));
        claim("rw0").expect("first claim");
        let watermark = table.with_file_name("claimed");
        for (round, path) in [table.to_path_buf(), watermark].into_iter().enumerate() {
            let held = hold(&path);
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    std::thread::sleep(HELD);
                    drop(held);
                });
                for caller in ["a", "b"] {
                    scope.spawn(move || claim(&format!("rw{round}{caller}")).expect("claim"));
                }
            });
            assert_eq!(read_rows(&table).expect("table").len(), 3 + 2 * round);
        }
    }

    /// A hold that stays ends the change by name. The table is unchanged, and the staged file
    /// that is left does not stop the next change.
    ///
    /// ´claim:runworker:a-windows-table-that-stays-held-keeps-its-rows-and-takes-the-next-change´
    /// ´test:unit:windows-table-that-stays-held-keeps-its-rows´
    #[test]
    fn windows_table_that_stays_held_keeps_its_rows() {
        let fixture = Fixture::new("long-hold");
        let table = fixture.table();
        append_row(&table, &row(1, "rw1")).expect("row");
        let held = hold(&table);
        refused(
            append_row(&table, &row(2, "rw2")),
            1,
            "another process holds the object",
        );
        assert_eq!(read_rows(&table).expect("table"), [row(1, "rw1")]);
        drop(held);
        append_row(&table, &row(2, "rw2")).expect("released table");
        assert_eq!(read_rows(&table).expect("table").len(), 2);
    }

    /// ´claim:runworker:windows-run-names-separate-preparations-and-refuse-unrepresentable-lanes´
    /// ´test:unit:windows-run-names-separate-lanes-and-preparations´
    #[test]
    fn windows_run_names_separate_lanes_and_preparations() {
        let stamp = "1700000000000000000";
        let name = run_name("alpha", "rw1", stamp).expect("run name");
        assert_eq!(name, format!("rw1.{stamp}"));
        let identity =
            |run: &str| Principal::for_role("alpha", Role::Run(run)).expect("worker identity");
        let next = run_name("alpha", "rw1", "1700000000000000001").expect("next preparation");
        assert_ne!(identity(&name), identity(&next));
        // 49 characters hold the loop, the lane, the dot and the stamp.
        assert!(run_name("alpha", &"a".repeat(24), stamp).is_ok());
        refused(
            run_name("alpha", &"a".repeat(25), stamp),
            2,
            "name-not-representable",
        );
        for lane in ["nul", "com1", "con"] {
            refused(run_name("alpha", lane, stamp), 2, "reserved for a device");
            refused(admit_lane(lane), 2, "reserved for a device");
        }
        assert_eq!(admit_lane("com10"), Ok(()));
        assert!(run_name("alpha", "Rw1", stamp).is_err());
    }
}
