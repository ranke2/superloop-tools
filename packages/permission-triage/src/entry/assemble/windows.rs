//! Windows siblings of the assembler's locks, generations, checks and refusals.
//!
//! A lock file stands for the lock on a directory. A complete generation beneath `generations` and
//! a pointer file that is replaced last take the place of the exchange of two directories: whoever
//! reads the pointer finds the earlier or the later generation, never a mixture. Every object
//! carries its finished access rule from its first moment. Flushes are requested; the host confirms
//! no durability.

use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use loop_home::allocations::{LoopAllocation, allocations_path};
use loop_home::registry::Boundary;
use permission_triage::role::{
    ALLOCATIONS_LOCK, DIRECTORY_LOCK, GENERATION_POINTER, GENERATIONS_DIRECTORY, HostRefusal,
    Registry, is_beneath, load_registry_with_estate_loop, local_path, may_be_beneath, reason,
    registry_from_rows,
};
use permission_triage::rubric::sha256_digest;
use permission_triage::{RegistryEntry, RegistryError};
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, observed, verify_exact,
    verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{
    Access, ChangeStamp, Dir, DirError, EntryKind, Kind, change_stamp, identity,
};
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, stage,
};
use superloop_cli_common::platform::validate_component;

use super::{ClassifierBinary, CommandError, NEXT_REGISTRY_TEMP, SnapshotPlan, infrastructure};

/// Start of the registry line that lists a loop's workers.
pub(super) const WORKERS_FIELD: &str = "LOOP_WORKERS=";
/// The declaration that admits an estate registry: the name of its loop.
pub(super) type EstateValue = String;

/// Longest wait for a lock. The host releases the lock of an ended process without naming a time,
/// so a single attempt could report a holder that has gone.
const LOCK_WAIT: Duration = Duration::from_secs(2);
/// Longest wait of one replacement for a program that holds the final file. The assembler keeps its
/// locks meanwhile, so another one reports the holder. The host's own hold can last for minutes and
/// still ends in a failure.
const HELD_WAIT: Duration = Duration::from_secs(10);
const MAX_POINTER_BYTES: u64 = 256;
const POINTER_TEMPORARY: &str = ".generation.";
const OUTPUT_FILES: [&str; 4] = [
    "settings-fragment.json",
    "permission-triage.env",
    "deployment-record.json",
    "assembly-marker.json",
];

/// Refuse a property that this host does not provide.
fn unsupported(property: &str) -> CommandError {
    CommandError::Unsupported(format!(
        "host-unsupported: permission-triage-assemble requires {property}"
    ))
}

fn failure(context: &str, error: &dyn Error) -> CommandError {
    infrastructure(format!("{context}: {}", reason(error)))
}

fn directory_failure(context: &str, error: &DirError) -> CommandError {
    match error {
        DirError::StorageUnsupported(_) => {
            unsupported(&format!("a local NTFS volume: {context}: {error}"))
        }
        error => failure(context, error),
    }
}

/// Hold a directory without following a link in any component.
fn hold(path: &Path, access: Access, context: &str) -> Result<Dir, CommandError> {
    let local = local_path(path)
        .ok_or_else(|| infrastructure(HostRefusal::PathForm(path.to_path_buf()).to_string()))?;
    Dir::open_root_with(&local, access).map_err(|error| directory_failure(context, &error))
}

/// The rule of modes 0600 and 0700.
fn private_rule() -> Result<AccessPolicy, CommandError> {
    Principal::current()
        .map(AccessPolicy::owner_only)
        .map_err(|error| failure("caller identity failed", &error))
}

/// Require that only the calling account, the system and the administrators can replace an object.
fn require_trusted_replacers(
    object: BorrowedHandle<'_>,
    context: &str,
) -> Result<(), CommandError> {
    let trusted = owner_and_host().map_err(|error| failure("caller identity failed", &error))?;
    verify_only_trusted_can_replace(object, &trusted).map_err(|error| failure(context, &error))
}

/// The owner's profile directory. `HOME` is not read.
pub(super) fn user_root(purpose: &str) -> Result<PathBuf, CommandError> {
    env::home_dir()
        .filter(|home| !home.as_os_str().is_empty())
        .ok_or_else(|| infrastructure(format!("a profile directory is required for {purpose}")))
}

/// Load a registry with the instance's estate declaration, a loop name.
pub(super) fn load_declared_registry(
    path: &Path,
    estate: Option<&EstateValue>,
) -> Result<Option<Registry>, RegistryError> {
    load_registry_with_estate_loop(
        Some(path.as_os_str().to_os_string()),
        estate.map(OsString::from),
    )
}

/// Report a refused registry. A property that the host lacks keeps its own name and status.
pub(super) fn registry_failure(context: &str, error: &RegistryError) -> CommandError {
    match error {
        RegistryError::Host(refusal @ HostRefusal::UidKey(_)) => {
            CommandError::Unsupported(refusal.to_string())
        }
        RegistryError::DeploymentEntry { entry, detail }
            if ["identity-strength-insufficient: ", "host-unsupported: "]
                .iter()
                .any(|refusal| detail.starts_with(refusal)) =>
        {
            CommandError::Unsupported(format!("{detail} for {entry}"))
        }
        error => infrastructure(format!("{context}: {error}")),
    }
}

/// Refuse a worker check in a home that a lock closes: its rubric and its verdict lie there, so the
/// outcome would depend on whether somebody has entered the home.
pub(super) fn require_open_home(entry: &RegistryEntry) -> Result<(), CommandError> {
    if entry.boundary() == Some(Boundary::Lock) {
        return Err(CommandError::Unsupported(format!(
            "host-unsupported: permission-triage-assemble --worker-rubric-check requires a worker rubric outside the lock for {}",
            entry.name()
        )));
    }
    Ok(())
}

/// Whether the row grants the loop workers, by their names.
pub(super) fn has_workers(entry: &RegistryEntry) -> bool {
    !entry.workers().is_empty()
}

/// Whether the row and the ledger name different workers. Their order has no meaning.
pub(super) fn workers_differ(entry: &RegistryEntry, expected: Option<&LoopAllocation>) -> bool {
    let expected = expected
        .map(|allocation| allocation.workers.iter().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    entry.workers().iter().collect::<BTreeSet<_>>() != expected
}

/// The ledger's workers in the form of a registry row.
pub(super) fn worker_list(allocation: &LoopAllocation) -> String {
    let names = allocation.workers.iter().map(String::as_str);
    names.collect::<Vec<_>>().join(",")
}

/// What tells one state of the allocation ledger from another. The open file keeps its identity
/// from being given to another file.
pub(super) struct LedgerView {
    /// Read before the stamp, so that a write in between shows in the comparison.
    modified: SystemTime,
    stamp: ChangeStamp,
    _file: File,
}

impl LedgerView {
    #[allow(clippy::unnecessary_wraps)] // The metadata of the Unix sibling can lack the time.
    pub(super) const fn modified(&self) -> io::Result<SystemTime> {
        Ok(self.modified)
    }
}

pub(super) fn view_ledger(path: &Path) -> io::Result<LedgerView> {
    let file = File::open(path)?;
    let modified = file.metadata()?.modified()?;
    let stamp = change_stamp(file.as_handle()).map_err(io::Error::other)?;
    Ok(LedgerView {
        modified,
        stamp,
        _file: file,
    })
}

/// Compare the stamps, which also differ where a writer restored length and modification time.
pub(super) fn same_ledger(before: &LedgerView, after: &LedgerView) -> bool {
    before.stamp == after.stamp
}

/// Whether `path` can be `root` or lie below it, in any letter case. The caller refuses an overlap.
pub(super) fn beneath(path: &Path, root: &Path) -> bool {
    may_be_beneath(path, root)
}

/// Whether two paths certainly name one place. Only the letter case of ASCII names is ignored.
pub(super) fn same_path(left: &Path, right: &Path) -> bool {
    is_beneath(left, right) && is_beneath(right, left)
}

/// Whether a path is a plain one on a local drive: no share, device, stream or parent component.
pub(super) fn absolute_normal_path(path: &Path) -> bool {
    local_path(path).is_some()
}

/// Refuse by name a path that the instance grammar cannot carry.
pub(super) fn require_representable_path(key: &str, value: &str) -> Result<(), CommandError> {
    let names_path = matches!(
        key,
        "PERMISSION_TRIAGE_STATE_ROOT"
            | "PERMISSION_TRIAGE_OWNER_RUBRIC"
            | "PERMISSION_TRIAGE_CLI"
            | "PERMISSION_TRIAGE_LOOP_REGISTRY"
    );
    if names_path && (value.contains([' ', '\\']) || !value.is_ascii()) {
        return Err(CommandError::Unsupported(format!(
            "name-not-representable: {key} holds a character that the instance file does not admit: write a path with forward slashes, without spaces and in ASCII"
        )));
    }
    Ok(())
}

/// Refuse every topology verdict: the pinned harness version and the trials behind the required
/// rows were measured on Linux and say nothing about a Windows harness.
pub(super) fn require_measured_topology() -> Result<(), CommandError> {
    Err(unsupported("a measured harness topology"))
}

/// Refuse the settings fragment: how the harness reads a hook command on Windows is not measured,
/// so no quoting of the adapter path is known to be right.
pub(super) fn settings_for_adapter(_adapter: &Path) -> Result<Vec<u8>, CommandError> {
    Err(unsupported("a measured hook command form"))
}

/// Accept a native program that only trusted identities can replace. Windows has no execute bit,
/// and a command script would run through a shell.
pub(super) fn inspect_classifier_binary(path: &Path) -> Result<ClassifierBinary, CommandError> {
    let program = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    let (Some(parent), Some(name), true) = (path.parent(), path.file_name(), program) else {
        return Err(unsupported(
            "a native .exe program in PERMISSION_TRIAGE_CLI",
        ));
    };
    let directory = hold(parent, Access::Read, "classifier directory open failed")?;
    let mut file = directory
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| directory_failure("classifier binary open failed", &error))?;
    require_trusted_replacers(directory.as_handle(), "classifier directory is replaceable")?;
    require_trusted_replacers(file.as_handle(), "classifier binary is replaceable")?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| infrastructure(format!("classifier binary read failed: {error}")))?;
    if !is_native_program(&bytes) {
        return Err(infrastructure("classifier binary is not a native program"));
    }
    Ok(ClassifierBinary {
        path: path.to_owned(),
        digest: sha256_digest(&bytes),
    })
}

/// Whether the bytes start as a portable executable: a DOS header whose field at 0x3c leads to the
/// PE signature.
fn is_native_program(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && bytes
            .get(0x3c..0x40)
            .and_then(|field| field.try_into().ok())
            .and_then(|field| usize::try_from(u32::from_le_bytes(field)).ok())
            .and_then(|offset| bytes.get(offset..))
            .is_some_and(|header| header.starts_with(b"PE\0\0"))
}

/// Publish the worker verdict with mode 0644's rule. Its readers run under the same account, so the
/// list of further readers is empty.
pub(super) fn write_worker_verdict(runs: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    let directory = hold(
        runs,
        Access::Write,
        "worker run tree is not a real directory",
    )?;
    let temporary = OsString::from(format!(".worker-rubric-verdict.{}.tmp", std::process::id()));
    match directory.remove(&temporary, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(error) => return Err(failure("worker verdict cleanup failed", &error)),
    }
    let owner = Principal::current().map_err(|error| failure("caller identity failed", &error))?;
    let written = stage(
        &directory,
        &temporary,
        bytes,
        &AccessPolicy::public_read(owner, []),
    )
    .and_then(|()| {
        repeat_while_busy(HELD_WAIT, || {
            publish(
                &directory,
                &temporary,
                OsStr::new("worker-rubric-verdict.json"),
                Existing::Replace,
                true,
            )
        })
    });
    written.map(drop).map_err(|error| {
        let _cleanup = directory.remove(&temporary, Kind::File);
        failure("worker verdict write failed", &error)
    })
}

/// The lock on a directory: its lock file, held with the directory.
pub(super) struct DirectoryLock {
    _lock: FileLock,
    directory: Dir,
}

/// Take a lock file, creating it with the owner's rule when it is absent.
fn lock_file(
    directory: &Dir,
    name: &str,
    mode: LockMode,
    subject: &str,
) -> Result<FileLock, CommandError> {
    let name = OsStr::new(name);
    match create_new_with(directory, name, &private_rule()?) {
        Ok(_) | Err(AccessError::Dir(DirError::AlreadyExists)) => {}
        Err(error) => return Err(failure(&format!("{subject} lock file failed"), &error)),
    }
    // A file that vanished meanwhile is not made again: it would take another rule.
    FileLock::acquire_existing(directory, name, mode, LOCK_WAIT).map_err(|error| match error {
        LockError::Timeout(_) => infrastructure(format!("assembly-busy: {subject}: {error}")),
        error => failure(&format!("{subject} lock failed"), &error),
    })
}

/// Take the exclusive lock beside the registry directory.
pub(super) fn lock_registry_parent(path: &Path) -> Result<DirectoryLock, CommandError> {
    let parent = path
        .parent()
        .ok_or_else(|| infrastructure("loop registry has no parent"))?;
    let directory = hold(parent, Access::Write, "assembly lock parent open failed")?;
    let lock = lock_file(
        &directory,
        DIRECTORY_LOCK,
        LockMode::Exclusive,
        "registry parent",
    )?;
    Ok(DirectoryLock {
        _lock: lock,
        directory,
    })
}

pub(super) fn lock_configuration_source(
    registry_parent_lock: &DirectoryLock,
) -> Result<Option<DirectoryLock>, CommandError> {
    lock_configuration_path(
        &user_root("allocation publication")?.join(".config/loops"),
        Some(registry_parent_lock),
    )
}

/// Take the shared lock in the configuration root, or none when the registry parent's lock already
/// covers the same directory.
fn lock_configuration_path(
    path: &Path,
    registry_parent_lock: Option<&DirectoryLock>,
) -> Result<Option<DirectoryLock>, CommandError> {
    let directory = hold(path, Access::Write, "configuration root open failed")?;
    verify_exact(directory.as_handle(), &private_rule()?)
        .map_err(|error| failure("configuration root is not an owner-only directory", &error))?;
    if let Some(held) = registry_parent_lock {
        let place = |directory: &Dir| {
            identity(directory.as_handle())
                .map_err(|error| failure("configuration root identity failed", &error))
        };
        if place(&directory)? == place(&held.directory)? {
            return Ok(None);
        }
    }
    let lock = lock_file(
        &directory,
        DIRECTORY_LOCK,
        LockMode::Shared,
        "configuration root",
    )?;
    Ok(Some(DirectoryLock {
        _lock: lock,
        directory,
    }))
}

pub(super) fn lock_allocation_source() -> Result<Option<FileLock>, CommandError> {
    lock_allocation_path(&allocations_path(&user_root("allocation publication")?))
}

/// Take the ledger's shared lock. An absent ledger has none: the configuration root's lock keeps
/// the first allocation out.
fn lock_allocation_path(path: &Path) -> Result<Option<FileLock>, CommandError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(infrastructure("allocation ledger has no parent"));
    };
    let directory = hold(
        parent,
        Access::Write,
        "allocation ledger directory open failed",
    )?;
    match directory.open_file(Path::new(name), Access::Traverse) {
        Ok(_ledger) => {}
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => {
            return Err(directory_failure(
                "allocation ledger lock open failed",
                &error,
            ));
        }
    }
    lock_file(
        &directory,
        ALLOCATIONS_LOCK,
        LockMode::Shared,
        "allocation ledger",
    )
    .map(Some)
}

/// The generation that the directory's pointer names, or `None` without a pointer.
fn pointed(root: &Dir) -> Result<Option<String>, CommandError> {
    let file = match root.open_file(Path::new(GENERATION_POINTER), Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(directory_failure("generation pointer open failed", &error)),
    };
    let mut text = String::new();
    file.take(MAX_POINTER_BYTES)
        .read_to_string(&mut text)
        .map_err(|error| infrastructure(format!("generation pointer read failed: {error}")))?;
    text.strip_suffix('\n')
        .filter(|name| validate_component(OsStr::new(name)).is_ok())
        .map(|name| Some(name.to_owned()))
        .ok_or_else(|| infrastructure("generation pointer is not one generation name"))
}

fn is_pointer_temporary(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| name.starts_with(POINTER_TEMPORARY))
}

/// The directory that holds the live rows of a registry.
pub(super) fn rows_directory(registry: &Path) -> Result<PathBuf, CommandError> {
    let root = hold(registry, Access::Read, "registry open failed")?;
    Ok(pointed(&root)?.map_or_else(
        || registry.to_path_buf(),
        |name| registry.join(GENERATIONS_DIRECTORY).join(name),
    ))
}

/// Directories that this run made, innermost first. Dropping removes those that are empty.
#[derive(Default)]
struct CreatedDirectories(Vec<PathBuf>);

impl Drop for CreatedDirectories {
    fn drop(&mut self) {
        for path in &self.0 {
            let _removed = fs::remove_dir(path);
        }
    }
}

/// A complete generation that no pointer names. Dropping removes it unless it was published.
pub(super) struct StagedGeneration {
    path: PathBuf,
    root: PathBuf,
    name: String,
    /// The rule of every object of the generation, which its pointer carries too.
    rule: AccessPolicy,
    created: CreatedDirectories,
    published: bool,
}

pub(super) type StagedSnapshot = StagedGeneration;
pub(super) type StagedOutputs = StagedGeneration;

impl Drop for StagedGeneration {
    fn drop(&mut self) {
        if !self.published {
            let _removed = fs::remove_dir_all(&self.path);
        }
    }
}

impl StagedGeneration {
    /// Leave the generation and its directories in place.
    fn keep(&mut self) {
        self.published = true;
        self.created.0.clear();
    }

    /// Name this generation in the pointer and return those that the earlier pointer did not name.
    ///
    /// The earlier generation stays, because a reader can still hold its name.
    fn point(&mut self) -> Result<Vec<PathBuf>, CommandError> {
        let root = hold(&self.root, Access::Write, "generation root open failed")?;
        let previous = pointed(&root)?;
        let older = root
            .open_dir(Path::new(GENERATIONS_DIRECTORY), Access::Read)
            .and_then(|generations| generations.read_dir())
            .map_err(|error| directory_failure("generation listing failed", &error))?
            .into_iter()
            .filter(|entry| {
                entry.kind == EntryKind::Directory
                    && entry.name != *self.name
                    && previous.as_deref().is_none_or(|name| entry.name != *name)
            })
            .map(|entry| self.root.join(GENERATIONS_DIRECTORY).join(entry.name))
            .collect();
        let line = format!("{}\n", self.name);
        let temporary = loop {
            let name = OsString::from(format!("{POINTER_TEMPORARY}{}.tmp", next_name()));
            match stage(&root, &name, line.as_bytes(), &self.rule) {
                Ok(()) => break name,
                Err(PublishError::Access(AccessError::Dir(DirError::AlreadyExists))) => {}
                Err(error) => return Err(failure("generation pointer staging failed", &error)),
            }
        };
        let published = repeat_while_busy(HELD_WAIT, || {
            publish(
                &root,
                &temporary,
                OsStr::new(GENERATION_POINTER),
                Existing::Replace,
                true,
            )
        });
        if let Err(error) = published {
            if error.is_unsettled() {
                // Only the flush after the rename failed. The generation is live and must stay.
                self.keep();
            } else {
                let _cleanup = root.remove(&temporary, Kind::File);
            }
            return Err(failure("generation publication failed", &error));
        }
        self.keep();
        Ok(older)
    }
}

/// A name that no other running assembler uses.
fn next_name() -> String {
    let suffix = NEXT_REGISTRY_TEMP.fetch_add(1, Ordering::Relaxed);
    format!("{}-{suffix}", std::process::id())
}

/// Write a complete generation below `root`, all of it under `rule`, without naming it in the
/// pointer.
///
/// Every held directory is closed before the generation can be dropped, because the host removes
/// no held directory.
fn stage_generation(
    mut created: CreatedDirectories,
    root: Dir,
    root_path: &Path,
    files: &[(OsString, Vec<u8>)],
    rule: AccessPolicy,
) -> Result<StagedGeneration, CommandError> {
    let generations_path = root_path.join(GENERATIONS_DIRECTORY);
    let name = OsStr::new(GENERATIONS_DIRECTORY);
    let generations = match root.open_dir(Path::new(name), Access::Write) {
        Ok(generations) => {
            verify_exact(generations.as_handle(), &rule)
                .map_err(|error| failure("generations directory has another rule", &error))?;
            generations
        }
        Err(DirError::NotFound) => {
            let generations = create_dir_with(&root, name, &rule)
                .map_err(|error| failure("generations directory creation failed", &error))?;
            created.0.insert(0, generations_path.clone());
            generations
        }
        Err(error) => {
            return Err(directory_failure(
                "generations directory open failed",
                &error,
            ));
        }
    };
    drop(root);
    let (name, directory) = loop {
        let name = next_name();
        match create_dir_with(&generations, OsStr::new(&name), &rule) {
            Ok(directory) => break (name, directory),
            Err(AccessError::Dir(DirError::AlreadyExists)) => {}
            Err(error) => return Err(failure("generation staging failed", &error)),
        }
    };
    drop(generations);
    let staged = StagedGeneration {
        path: generations_path.join(&name),
        root: root_path.to_path_buf(),
        name,
        rule,
        created,
        published: false,
    };
    write_files(directory, files, &staged.rule)?;
    Ok(staged)
}

/// Write the files of a generation. The directory is closed on return.
#[allow(clippy::needless_pass_by_value)] // Taking the directory closes it before its removal.
fn write_files(
    directory: Dir,
    files: &[(OsString, Vec<u8>)],
    rule: &AccessPolicy,
) -> Result<(), CommandError> {
    for (name, bytes) in files {
        let mut file = create_new_with(&directory, name, rule)
            .map_err(|error| failure("generation file creation failed", &error))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| infrastructure(format!("generation file write failed: {error}")))?;
    }
    Ok(())
}

/// Every file of the registry's next generation, held in memory.
pub(super) struct PlannedGeneration {
    pub(super) directory: PathBuf,
    /// The registry's rule, which its next generation gets.
    rule: AccessPolicy,
    files: Vec<(OsString, Vec<u8>)>,
}

impl PlannedGeneration {
    /// The registry that a reader of this generation would load.
    pub(super) fn registry(&self) -> Result<Registry, CommandError> {
        registry_from_rows(&self.files)
            .map_err(|error| registry_failure("loop registry inspection failed", &error))
    }
}

/// Hold a registry with the rule that a copy of its rows gets, so that a shared registry keeps its
/// readers and gains none.
fn hold_registry(path: &Path, access: Access) -> Result<(Dir, AccessPolicy), CommandError> {
    let root = hold(path, access, "registry open failed")?;
    require_trusted_replacers(root.as_handle(), "registry is replaceable")?;
    let rule = observed(root.as_handle())
        .and_then(|rule| rule.to_policy())
        .map_err(|error| match error {
            AccessError::NotExpressible { .. } => unsupported(&format!(
                "a registry whose access rule a copy can repeat: {error}"
            )),
            error => failure("registry access rule failed", &error),
        })?;
    Ok((root, rule))
}

/// Read the live files and put the planned rows in their places. Nothing is written.
pub(super) fn plan_generation(plan: &SnapshotPlan) -> Result<PlannedGeneration, CommandError> {
    let (root, rule) = hold_registry(&plan.directory, Access::Read)?;
    // The copy gives every row the registry's rule. In a shared registry an object under another
    // rule could have fewer readers, so it is refused; the owner's rule adds no reader to any.
    let shared = rule != private_rule()?;
    let require_rule = |object: BorrowedHandle<'_>, name: &OsStr| {
        if !shared {
            return Ok(());
        }
        verify_exact(object, &rule).map_err(|error| {
            let name = name.to_string_lossy();
            failure(&format!("{name} differs from the shared registry"), &error)
        })
    };
    let generation = pointed(&root)?
        .map(|name| root.open_dir(&Path::new(GENERATIONS_DIRECTORY).join(name), Access::Read))
        .transpose()
        .map_err(|error| directory_failure("registry generation open failed", &error))?;
    let rows = generation.as_ref().unwrap_or(&root);
    require_rule(rows.as_handle(), OsStr::new("registry generation"))?;
    let mut planned = plan.rows.clone();
    let mut files = Vec::new();
    for entry in rows
        .read_dir()
        .map_err(|error| directory_failure("registry listing failed", &error))?
    {
        if generation.is_none()
            && (entry.name == *GENERATIONS_DIRECTORY || is_pointer_temporary(&entry.name))
        {
            continue;
        }
        if entry.kind != EntryKind::File {
            return Err(infrastructure("registry contains a nonregular entry"));
        }
        let mut file = rows
            .open_file(Path::new(&entry.name), Access::Read)
            .map_err(|error| directory_failure("registry entry open failed", &error))?;
        require_rule(file.as_handle(), &entry.name)?;
        let row = entry.name.to_str().and_then(|name| planned.remove(name));
        let bytes = if let Some(bytes) = row {
            bytes
        } else {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|error| infrastructure(format!("registry entry read failed: {error}")))?;
            bytes
        };
        files.push((entry.name, bytes));
    }
    // The host opens a row in any letter case, so a planned row can lack a file of its own name.
    if let Some(name) = planned.keys().next() {
        return Err(infrastructure(format!(
            "allocation row {name} has no file of that exact name"
        )));
    }
    Ok(PlannedGeneration {
        directory: plan.directory.clone(),
        rule,
        files,
    })
}

/// Write the planned files as a new generation of the registry.
pub(super) fn stage_snapshot(planned: &PlannedGeneration) -> Result<StagedSnapshot, CommandError> {
    let (root, rule) = hold_registry(&planned.directory, Access::Write)?;
    if rule != planned.rule {
        return Err(infrastructure(
            "registry access rule changed during assembly",
        ));
    }
    stage_generation(
        CreatedDirectories::default(),
        root,
        &planned.directory,
        &planned.files,
        rule,
    )
}

/// Make the staged rows live and return the generations that can be removed.
pub(super) fn publish_staged_snapshot(
    staged: &mut StagedSnapshot,
) -> Result<Vec<PathBuf>, CommandError> {
    staged.point()
}

/// Accept an absent or empty output directory, or one that holds nothing but this program's
/// generations. Later publications remove earlier generations, so no other content may be there.
pub(super) fn validate_dedicated_output(out: &Path) -> Result<(), CommandError> {
    let foreign = || {
        CommandError::Blocked("deployment blocked: output is not a dedicated directory".to_owned())
    };
    let list = |directory: &Dir| {
        directory
            .read_dir()
            .map_err(|error| directory_failure("output directory read failed", &error))
    };
    match fs::symlink_metadata(out) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_other) => return Err(foreign()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(infrastructure(format!(
                "output directory metadata failed: {error}"
            )));
        }
    }
    let root = hold(out, Access::Read, "output directory open failed")?;
    let mut pointer = false;
    let mut generations = BTreeSet::new();
    for entry in list(&root)? {
        if entry.kind == EntryKind::File && entry.name == *GENERATION_POINTER {
            pointer = true;
        } else if entry.kind == EntryKind::Directory && entry.name == *GENERATIONS_DIRECTORY {
            let held = root
                .open_dir(Path::new(&entry.name), Access::Read)
                .map_err(|error| directory_failure("output directory read failed", &error))?;
            for generation in list(&held)? {
                if generation.kind != EntryKind::Directory {
                    return Err(foreign());
                }
                let files = held
                    .open_dir(Path::new(&generation.name), Access::Read)
                    .map_err(|error| directory_failure("output directory read failed", &error))?;
                if list(&files)?.iter().any(|file| {
                    file.kind != EntryKind::File
                        || !OUTPUT_FILES.iter().any(|known| file.name == **known)
                }) {
                    return Err(foreign());
                }
                generations.insert(generation.name);
            }
        } else if entry.kind != EntryKind::File || !is_pointer_temporary(&entry.name) {
            return Err(foreign());
        }
    }
    if pointer
        && !pointed(&root)?.is_some_and(|name| generations.contains(OsStr::new(name.as_str())))
    {
        return Err(foreign());
    }
    Ok(())
}

/// Write the four review files as one generation of the output directory.
pub(super) fn stage_outputs(
    out: &Path,
    settings: &[u8],
    record: &[u8],
    instance: &[u8],
    marker: &[u8],
) -> Result<StagedOutputs, CommandError> {
    validate_dedicated_output(out)?;
    let (Some(parent), Some(name)) = (out.parent(), out.file_name()) else {
        return Err(infrastructure("output path has no parent"));
    };
    let parent = hold(parent, Access::Traverse, "output parent open failed")?;
    let mut created = CreatedDirectories::default();
    let root = match parent.open_dir(Path::new(name), Access::Write) {
        Ok(root) => {
            require_trusted_replacers(root.as_handle(), "output directory is replaceable")?;
            root
        }
        Err(DirError::NotFound) => {
            let root = create_dir_with(&parent, name, &private_rule()?)
                .map_err(|error| failure("output directory creation failed", &error))?;
            created.0.push(out.to_path_buf());
            root
        }
        Err(error) => {
            return Err(directory_failure("output directory open failed", &error));
        }
    };
    let files = OUTPUT_FILES
        .into_iter()
        .zip([settings, instance, record, marker])
        .map(|(name, bytes)| (OsString::from(name), bytes.to_vec()))
        .collect::<Vec<_>>();
    stage_generation(created, root, out, &files, private_rule()?)
}

/// Make the staged review files current, then remove what the earlier pointer did not name.
pub(super) fn publish_staged_outputs(staged: &mut StagedOutputs) -> Result<(), CommandError> {
    validate_dedicated_output(&staged.root)?;
    for path in staged.point()? {
        let _retired = fs::remove_dir_all(path);
    }
    Ok(())
}

#[cfg(test)]
#[path = "windows/tests.rs"]
mod tests;
