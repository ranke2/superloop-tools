//! Custody of staged and retained files on Windows.
//!
//! Every object is opened below a held directory without following a link. The
//! caller must own it, and only the caller, `SYSTEM` and administrators may
//! change, delete or replace it. Directories, metadata and the lock of a retained
//! set carry one exact access rule from their first moment.
//!
//! Inventories keep the octal mode as their format. Windows has no execute bit, so
//! the mode is read from what the host does record: a program image reads as 0755
//! and every other file as 0644, a read-only file loses the write bits, and the
//! exact owner-only rule removes the bits of group and others. The content decides
//! and not the file name, so a renamed file keeps its mode.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io::{Cursor, ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::windows::io::AsHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use loop_home::program_selection::HeldDirectory;
use serde::Serialize;
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, verify_exact,
    verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{
    Access, ChangeStamp, Dir, DirError, EntryKind, FileIdentity, Kind, change_stamp, identity,
    link_count,
};
use superloop_cli_common::platform::identity::{Principal, Strength, owner_and_host, strength};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::publish::{
    self as platform_publish, Existing, move_between, repeat_while_busy, request_directory_flush,
};
use superloop_cli_common::platform::validate_component;

use super::{Entry, InstallationLockRole, InstallationReleaseFailure, Result};

const INSTALLATION_LOCK_NAME: &str = ".installation-maintenance.lock";

/// A held installation lock tied to its retained root and stable lock name.
///
/// While the value lives, the host refuses to rename or remove the root and the
/// lock file. The recorded identities are compared all the same.
pub(super) struct RetainedMaintenanceGuard {
    root: HeldDirectory,
    lock: FileLock,
    root_path: PathBuf,
    root_identity: FileIdentity,
    lock_identity: FileIdentity,
    #[cfg(test)]
    fail_unlock_for_test: bool,
}

impl RetainedMaintenanceGuard {
    pub(super) fn acquire(root_path: &Path, timeout: Duration) -> Result<Self> {
        let root = directory_with(root_path, Access::Write)?;
        let lock = maintenance_lock(&root, timeout)?;
        let guard = Self {
            root_identity: identity_of(&root)?,
            lock_identity: identity_of(&lock)?,
            root,
            lock,
            root_path: root_path.to_path_buf(),
            #[cfg(test)]
            fail_unlock_for_test: false,
        };
        if let Err(primary) = guard.check_held() {
            return Err(match guard.release() {
                Ok(()) => primary,
                Err(release) => format!("{primary}; {release}"),
            });
        }
        Ok(guard)
    }

    pub(super) const fn root(&self) -> &HeldDirectory {
        &self.root
    }

    pub(super) fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub(super) fn check_held(&self) -> Result<()> {
        owned_directory(&self.root)?;
        let named_root = directory(&self.root_path)?;
        if identity_of(&self.root)? != self.root_identity
            || identity_of(&named_root)? != self.root_identity
        {
            return Err(format!(
                "retained root {} no longer names the held installation root",
                self.root_path.display()
            ));
        }
        let named_lock = self
            .root
            .open_file(Path::new(INSTALLATION_LOCK_NAME), Access::Traverse)
            .map_err(|cause| error("inspect installation maintenance lock name", cause))?;
        if identity_of(&self.lock)? != self.lock_identity
            || identity_of(&named_lock)? != self.lock_identity
        {
            return Err(format!(
                "installation maintenance lock {} no longer names the held lock",
                self.root_path.join(INSTALLATION_LOCK_NAME).display()
            ));
        }
        require_shared_file(&self.lock, "installation maintenance lock")
    }

    /// Unlock and report the host's answer. The lock file is closed in either case,
    /// which also ends a lock whose release failed.
    pub(super) fn release(self) -> std::result::Result<(), InstallationReleaseFailure> {
        #[cfg(test)]
        if self.fail_unlock_for_test {
            return Err(release_failure(ErrorKind::Other.into()));
        }
        self.lock.release().map_err(|cause| {
            let code = match &cause {
                LockError::System(answer) => answer.code(),
                _ => None,
            };
            release_failure(code.map_or_else(
                || std::io::Error::other(cause),
                |code| std::io::Error::from_raw_os_error(code.cast_signed()),
            ))
        })
    }

    #[cfg(test)]
    pub(super) const fn fail_unlock_for_test(&mut self) {
        self.fail_unlock_for_test = true;
    }
}

const fn release_failure(unlock: std::io::Error) -> InstallationReleaseFailure {
    InstallationReleaseFailure {
        role: InstallationLockRole::Maintenance,
        unlock,
        close: None,
    }
}

/// Take the lock on a file that carries the shared rule from its creation.
fn maintenance_lock(root: &Dir, timeout: Duration) -> Result<FileLock> {
    let name = OsStr::new(INSTALLATION_LOCK_NAME);
    match create_new_with(root, name, &shared_rule()?) {
        Ok(file) => {
            file.sync_all()
                .map_err(|cause| error("sync installation maintenance lock", cause))?;
            sync_directory(root, "sync installation maintenance lock parent")?;
        }
        Err(AccessError::Dir(DirError::AlreadyExists)) => {}
        Err(cause) => return Err(error("create installation maintenance lock", cause)),
    }
    // Without the creation: a file that vanished in between would come back with the
    // rule of its folder.
    FileLock::acquire_existing(root, name, LockMode::Exclusive, timeout).map_err(
        |cause| match cause {
            LockError::Timeout(_) => "installation maintenance lock timed out".into(),
            cause => error("acquire installation maintenance lock", cause),
        },
    )
}

/// Accept a drive letter followed by named components that the host stores as
/// written. Shares, devices and verbatim forms are refused by their form.
pub(super) fn absolute(path: &Path) -> Result<()> {
    let mut parts = path.components();
    let on_drive = matches!(
        parts.next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    ) && parts.next() == Some(Component::RootDir);
    if !on_drive || !named(parts.as_path()) {
        return Err(format!(
            "path must be absolute on a drive letter and normalized: {}",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn relative(path: &Path) -> Result<()> {
    if !named(path) {
        return Err(format!(
            "destination must be a normalized relative path: {}",
            path.display()
        ));
    }
    Ok(())
}

/// Whether a path is one or more names that Windows stores without redirecting them.
fn named(path: &Path) -> bool {
    path.components().next().is_some()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(name) if validate_component(name).is_ok()))
}

pub(super) fn error(context: &str, error: impl std::fmt::Display) -> String {
    format!("{context}: {error}")
}

/// An error with the host's reason, which its own text leaves to the source.
fn reasoned(context: &str, cause: &dyn std::error::Error) -> String {
    cause.source().map_or_else(
        || error(context, cause),
        |source| error(context, format_args!("{cause}: {source}")),
    )
}

/// The path in the host's stored spelling and one letter case, for comparison.
///
/// The nearest existing directory supplies its stored path, which resolves short
/// names. The names below it are not directories and stay as given.
pub(super) fn stored_path(path: &Path) -> Result<PathBuf> {
    absolute(path)?;
    let failed =
        |cause: &dyn std::fmt::Display| error(&format!("resolve {}", path.display()), cause);
    for ancestor in path.ancestors() {
        match Dir::open_root_with(ancestor, Access::Traverse) {
            Ok(held) => {
                let below = path
                    .strip_prefix(ancestor)
                    .map_err(|cause| failed(&cause))?;
                let stored = held.current_path().map_err(|cause| failed(&cause))?;
                return Ok(crate::destination_key(&stored.join(below)));
            }
            Err(DirError::NotFound | DirError::KindMismatch) => {}
            // The drive root itself: nothing below it exists.
            Err(DirError::PathForm) => break,
            Err(cause) => return Err(failed(&cause)),
        }
    }
    Ok(crate::destination_key(path))
}

/// The form of separation that the installer runs with, for reports.
pub(super) fn identity_strength() -> &'static str {
    match strength() {
        Ok(Strength::Owner) => "owner",
        Ok(Strength::Container) => "container",
        Ok(Strength::Entry) => "entry",
        Err(_unreadable) => "unknown",
    }
}

/// The caller, and `SYSTEM` and administrators, who can reach every file of the host
/// anyway.
pub(super) fn trusted_principals() -> Result<[Principal; 3]> {
    owner_and_host().map_err(|cause| error("identify the caller and the host", cause))
}

/// The rule that stands for modes 0644 and 0755: the caller changes the object,
/// `SYSTEM` and administrators read it.
pub(super) fn shared_rule() -> Result<AccessPolicy> {
    let [caller, system, administrators] = trusted_principals()?;
    Ok(AccessPolicy::public_read(caller, [system, administrators]))
}

/// The rule that stands for modes 0600 and 0700.
pub(super) fn private_rule() -> Result<AccessPolicy> {
    let [caller, ..] = trusted_principals()?;
    Ok(AccessPolicy::owner_only(caller))
}

fn carries(object: &impl AsHandle, rule: &AccessPolicy) -> Result<bool> {
    match verify_exact(object.as_handle(), rule) {
        Ok(()) => Ok(true),
        Err(AccessError::Mismatch { .. }) => Ok(false),
        Err(cause) => Err(error("compare access rule", cause)),
    }
}

fn require_shared_rule(object: &impl AsHandle, what: &str) -> Result<()> {
    if carries(object, &shared_rule()?)? {
        return Ok(());
    }
    Err(format!(
        "{what} must carry the installer's exact shared access rule; ask the deployment owner to repair it under maintenance"
    ))
}

fn require_shared_file(object: &impl AsHandle, what: &str) -> Result<()> {
    require_shared_rule(object, what)?;
    if owned_file(object)?.mode != 0o644 {
        return Err(format!("{what} must have mode 0644"));
    }
    Ok(())
}

pub(super) fn identity_of(object: &impl AsHandle) -> Result<FileIdentity> {
    identity(object.as_handle()).map_err(|cause| error("read file identity", cause))
}

/// A second handle on the same open object, for the standard library's file calls.
fn as_file(object: &impl AsHandle) -> Result<File> {
    object
        .as_handle()
        .try_clone_to_owned()
        .map(File::from)
        .map_err(|cause| error("clone file handle", cause))
}

fn metadata_of(object: &impl AsHandle) -> Result<Metadata> {
    as_file(object)?
        .metadata()
        .map_err(|cause| error("inspect object", cause))
}

/// Whether the caller owns the object and nobody but the caller and the host's own
/// principals can change, delete or replace it.
fn held_by_caller(object: &impl AsHandle) -> Result<bool> {
    let trusted = trusted_principals()?;
    let owner = Principal::owner_of(object.as_handle())
        .map_err(|cause| error("read the object's owner", cause))?;
    if owner != trusted[0] {
        return Ok(false);
    }
    match verify_only_trusted_can_replace(object.as_handle(), &trusted) {
        Ok(()) => Ok(true),
        Err(AccessError::UntrustedReplacer { .. }) => Ok(false),
        Err(cause) => Err(error("read the object's access rule", cause)),
    }
}

/// What two observations of one object must agree on.
#[derive(Eq, PartialEq)]
struct Stamp {
    change: ChangeStamp,
    mode: u32,
}

fn stamp_of(object: &impl AsHandle, mode: u32) -> Result<Stamp> {
    let change =
        change_stamp(object.as_handle()).map_err(|cause| reasoned("read change stamp", &cause))?;
    Ok(Stamp { change, mode })
}

fn owned_directory(directory: &impl AsHandle) -> Result<Stamp> {
    let info = metadata_of(directory)?;
    if !info.is_dir() || !held_by_caller(directory)? {
        return Err("directory must be caller-owned and not writable by another account".into());
    }
    let private = carries(directory, &private_rule()?)?;
    stamp_of(directory, if private { 0o700 } else { 0o755 })
}

fn owned_file(file: &impl AsHandle) -> Result<Stamp> {
    let info = metadata_of(file)?;
    let links = link_count(file.as_handle()).map_err(|cause| error("count file names", cause))?;
    if !info.is_file() || links != 1 || !held_by_caller(file)? {
        return Err("file must be regular, caller-owned, exclusively linked and not writable by another account".into());
    }
    let mut mode = if is_program(file)? { 0o755 } else { 0o644 };
    if info.permissions().readonly() {
        mode &= !0o222;
    }
    if carries(file, &private_rule()?)? {
        mode &= 0o700;
    }
    stamp_of(file, mode)
}

/// Whether the content starts as a program image: the `MZ` header, and the `PE`
/// signature at the offset that it names.
fn is_program(file: &impl AsHandle) -> Result<bool> {
    let mut reader = as_file(file)?;
    let mut header = [0_u8; 64];
    let mut signature = [0_u8; 4];
    let read = reader
        .rewind()
        .and_then(|()| reader.read_exact(&mut header))
        .and_then(|()| {
            let [.., a, b, c, d] = header;
            reader.seek(SeekFrom::Start(u32::from_le_bytes([a, b, c, d]).into()))
        })
        .and_then(|_offset| reader.read_exact(&mut signature));
    match read {
        Ok(()) => Ok(header.starts_with(b"MZ") && signature == *b"PE\0\0"),
        Err(cause) if cause.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(cause) => Err(error("read program header", cause)),
    }
}

pub(super) fn digest(bytes: &[u8]) -> String {
    crate::hex_digest(bytes)
}

/// Ask the host to write a directory through; the handle carries the right to write.
pub(super) fn sync_directory(directory: &Dir, context: &str) -> Result<()> {
    request_directory_flush(directory)
        .map(|_requested| ())
        .map_err(|cause| reasoned(context, &cause))
}

/// Hold a caller-owned directory for reading.
pub(super) fn directory(path: &Path) -> Result<HeldDirectory> {
    directory_with(path, Access::Read)
}

/// Hold a caller-owned directory whose entries the caller moves away.
pub(super) fn managed_directory(path: &Path) -> Result<HeldDirectory> {
    directory_with(path, Access::Write)
}

fn directory_with(path: &Path, access: Access) -> Result<HeldDirectory> {
    absolute(path)?;
    let held = Dir::open_root_with(path, access)
        .map_err(|cause| error(&format!("open directory {}", path.display()), cause))?;
    owned_directory(&held)?;
    Ok(Arc::new(held))
}

pub(super) fn optional_directory(parent: &Dir, name: &Path) -> Result<Option<HeldDirectory>> {
    match parent.open_dir(name, Access::Read) {
        Ok(held) => {
            owned_directory(&held)?;
            Ok(Some(Arc::new(held)))
        }
        Err(DirError::NotFound) => Ok(None),
        Err(cause) => Err(error("open retained directory", cause)),
    }
}

/// Hold a file for reading. Nobody can write, rename or delete it while the value
/// lives, and a file that is open for writing is refused.
pub(super) fn optional_file(parent: &Dir, name: &Path) -> Result<Option<File>> {
    match parent.hold_file(name) {
        Ok(file) => Ok(Some(file)),
        Err(DirError::NotFound) => Ok(None),
        Err(cause) => Err(error(&format!("open file {}", name.display()), cause)),
    }
}

fn split(path: &Path) -> Result<(&Path, &OsStr)> {
    path.parent()
        .zip(path.file_name())
        .ok_or_else(|| format!("path names no file: {}", path.display()))
}

/// The bytes of a caller-owned file, as a reader.
pub(super) fn read_file(path: &Path) -> Result<Cursor<Vec<u8>>> {
    read_file_bytes(path).map(Cursor::new)
}

pub(super) fn read_file_bytes(path: &Path) -> Result<Vec<u8>> {
    absolute(path)?;
    let (parent, name) = split(path)?;
    let file = optional_file(&*directory(parent)?, Path::new(name))?
        .ok_or_else(|| format!("inventory absent: {}", path.display()))?;
    read_owned_bytes(&file)
}

/// Read a held file whose bytes stay the same for the length of the read.
///
/// The hold excludes writers but not a writable mapping that outlived its handle.
/// Such a mapping need not change the stamp, so the bytes are read twice.
fn read_owned_bytes(file: &File) -> Result<Vec<u8>> {
    let before = owned_file(file)?;
    let mut reader = as_file(file)?;
    let mut read = || -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reader
            .rewind()
            .and_then(|()| reader.read_to_end(&mut bytes))
            .map_err(|cause| error("read reviewed file", cause))?;
        Ok(bytes)
    };
    let bytes = read()?;
    if read()? != bytes || before != owned_file(file)? {
        return Err("reviewed file changed while its bytes were read".into());
    }
    Ok(bytes)
}

/// Read a file that must have the reviewed mode and digest.
fn verified_bytes(file: &File, entry: &Entry) -> Result<Vec<u8>> {
    let bytes = read_owned_bytes(file)?;
    if owned_file(file)?.mode != entry.mode || digest(&bytes) != entry.sha256 {
        return Err(format!(
            "reviewed digest or mode differs: {}",
            entry.destination.display()
        ));
    }
    Ok(bytes)
}

fn listing(root: &Dir) -> Result<Vec<(OsString, EntryKind)>> {
    let mut entries: Vec<_> = root
        .read_dir()
        .map_err(|cause| error("enumerate directory", cause))?
        .into_iter()
        .map(|entry| (entry.name, entry.kind))
        .collect();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

pub(super) fn directory_entries(root: &Dir) -> Result<Vec<OsString>> {
    Ok(listing(root)?.into_iter().map(|(name, _)| name).collect())
}

pub(super) fn inventory(root: &Dir, relative_root: &Path) -> Result<Vec<Entry>> {
    inventory_checked(root, relative_root, false)
}

pub(super) fn retained_payload(wrapper: &Dir) -> Result<Vec<Entry>> {
    let payload = wrapper
        .open_dir(Path::new("payload"), Access::Read)
        .map_err(|cause| error("open retained payload", cause))?;
    retained_inventory(&payload)
}

fn retained_inventory(payload: &Dir) -> Result<Vec<Entry>> {
    inventory_checked(payload, Path::new(""), true)
}

fn inventory_checked(root: &Dir, relative_root: &Path, retained: bool) -> Result<Vec<Entry>> {
    let before = owned_directory(root)?;
    if retained {
        require_shared_rule(root, "retained payload directory")?;
    }
    let mut result = Vec::new();
    for (name, kind) in listing(root)? {
        let destination = relative_root.join(&name);
        match kind {
            EntryKind::Directory => {
                let child = root
                    .open_dir(Path::new(&name), Access::Read)
                    .map_err(|cause| error("open staged subdirectory", cause))?;
                result.extend(inventory_checked(&child, &destination, retained)?);
            }
            EntryKind::File => {
                let file =
                    optional_file(root, Path::new(&name))?.ok_or("staged file disappeared")?;
                let sha256 = digest(&read_owned_bytes(&file)?);
                result.push(Entry {
                    destination,
                    sha256,
                    mode: owned_file(&file)?.mode,
                });
            }
            EntryKind::Link => {
                return Err(format!(
                    "staged inventory refuses links or special files: {}",
                    destination.display()
                ));
            }
        }
    }
    if before != owned_directory(root)? {
        return Err("staged directory changed during inventory".into());
    }
    Ok(result)
}

/// Write a new file that carries its rule from its first moment.
fn write_new(parent: &Dir, name: &OsStr, bytes: &[u8], mode: u32) -> Result<()> {
    let rule = if mode & 0o044 == 0 {
        private_rule()?
    } else {
        shared_rule()?
    };
    let mut file = create_new_with(parent, name, &rule)
        .map_err(|cause| error("create retained file", cause))?;
    file.write_all(bytes)
        .and_then(|()| crate::apply_mode(&file, mode))
        .and_then(|()| file.sync_all())
        .map_err(|cause| error("write retained file", cause))
}

/// Hold the retained directory of a file, creating missing ones with the shared rule.
fn ensure_parent(payload: &HeldDirectory, path: &Path) -> Result<HeldDirectory> {
    relative(path)?;
    let mut current = Arc::clone(payload);
    for name in split(path)?.0 {
        let next = match create_dir_with(&current, name, &shared_rule()?) {
            Ok(created) => {
                sync_directory(&current, "sync retained directory entry")?;
                created
            }
            Err(AccessError::Dir(DirError::AlreadyExists)) => current
                .open_dir(Path::new(name), Access::Write)
                .map_err(|cause| error("open retained parent", cause))?,
            Err(cause) => return Err(error("create retained parent", cause)),
        };
        owned_directory(&next)?;
        require_shared_rule(&next, "retained payload directory")?;
        current = Arc::new(next);
    }
    Ok(current)
}

/// Copy one reviewed file. Every directory above the source is held and checked
/// again, because its rule can change after the inventory.
fn copy_entry(source_root: &HeldDirectory, payload: &HeldDirectory, entry: &Entry) -> Result<()> {
    relative(&entry.destination)?;
    let (directories, name) = split(&entry.destination)?;
    let mut source_parent = Arc::clone(source_root);
    for directory in directories {
        source_parent = optional_directory(&source_parent, Path::new(directory))?
            .ok_or("reviewed source directory disappeared")?;
    }
    let source =
        optional_file(&source_parent, Path::new(name))?.ok_or("reviewed source disappeared")?;
    let bytes = verified_bytes(&source, entry)?;
    let parent = ensure_parent(payload, &entry.destination)?;
    write_new(&parent, name, &bytes, entry.mode)?;
    let target = optional_file(&parent, Path::new(name))?.ok_or("retained file disappeared")?;
    verified_bytes(&target, entry)?;
    sync_directory(&parent, "sync retained parent")
}

/// Copy the reviewed files to a sibling, verify it and give it its final name.
///
/// The host does not rename a directory while one of its objects is open, so every
/// handle below the sibling is closed first. The renamed directory is then compared
/// with the verified one. Durability is requested, never reported as reached.
pub(super) fn publish_retained_copy(
    root: &HeldDirectory,
    source: &HeldDirectory,
    entries: &[Entry],
    identity: &str,
    inventory_bytes: &[u8],
    descriptor_bytes: &[u8],
    report_bytes: &[u8],
) -> Result<()> {
    let temporary = sibling_name("retained")?;
    let staged = create_dir_with(root, &temporary, &shared_rule()?)
        .map_err(|cause| error("create retained staging directory", cause))?;
    let staged = Arc::new(staged);
    let verified = identity_of(&staged)?;
    let filled = fill_wrapper(
        &staged,
        source,
        entries,
        [
            ("inventory.json", inventory_bytes),
            ("set.json", descriptor_bytes),
            ("staging-report.json", report_bytes),
        ],
    )
    .and_then(|()| {
        verify_retained_wrapper(
            &staged,
            entries,
            inventory_bytes,
            descriptor_bytes,
            report_bytes,
        )
    });
    drop(staged);
    let published = filled.and_then(|()| {
        match platform_publish::publish(
            root,
            &temporary,
            OsStr::new(identity),
            Existing::Refuse,
            true,
        ) {
            Ok(_requested) => Ok(None),
            // The rename took place, so there is no sibling to remove.
            Err(cause) if cause.is_unsettled() => {
                Ok(Some(reasoned("sync published retained directory", &cause)))
            }
            Err(cause) => Err(error("publish retained directory", cause)),
        }
    });
    match published {
        Ok(None) => {}
        Ok(Some(unsettled)) => return Err(unsettled),
        Err(cause) => {
            remove_tree(root, &temporary).map_err(|cleanup| {
                format!(
                    "{cause}; remove incomplete retained sibling {}: {cleanup}",
                    temporary.display()
                )
            })?;
            sync_directory(root, "sync removed retained sibling")?;
            return Err(cause);
        }
    }
    let named = root
        .open_dir(Path::new(identity), Access::Traverse)
        .map_err(|cause| error("open published retained directory", cause))?;
    if identity_of(&named)? != verified {
        return Err("published wrapper is not the verified retained sibling".into());
    }
    sync_directory(root, "sync retained root")
}

fn fill_wrapper(
    staged: &HeldDirectory,
    source: &HeldDirectory,
    entries: &[Entry],
    metadata: [(&str, &[u8]); 3],
) -> Result<()> {
    let payload = create_dir_with(staged, OsStr::new("payload"), &shared_rule()?)
        .map_err(|cause| error("create retained payload directory", cause))?;
    let payload = Arc::new(payload);
    for entry in entries {
        copy_entry(source, &payload, entry)?;
    }
    if retained_inventory(&payload)? != entries {
        return Err("copied retained inventory differs from reviewed source".into());
    }
    for (name, bytes) in metadata {
        write_new(staged, OsStr::new(name), bytes, 0o644)?;
    }
    sync_directory(&payload, "sync retained payload")
}

fn sibling_name(purpose: &str) -> Result<OsString> {
    let stamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|cause| error("staging timestamp", cause))?
        .as_nanos();
    Ok(format!(".{purpose}-{}-{stamp}", std::process::id()).into())
}

/// Remove a directory and what it holds, each object below its held parent. A link
/// is removed itself, and its target is never opened.
pub(super) fn remove_tree(parent: &Dir, name: &OsStr) -> Result<()> {
    let removed = |cause: DirError| error(&name.display().to_string(), cause);
    let held = parent
        .open_dir(Path::new(name), Access::Read)
        .map_err(removed)?;
    for (child, kind) in listing(&held)? {
        match kind {
            EntryKind::Directory => remove_tree(&held, &child)?,
            EntryKind::File => held
                .remove(&child, Kind::File)
                .map_err(|cause| error(&child.display().to_string(), cause))?,
            EntryKind::Link => held
                .remove_link(&child)
                .map_err(|cause| error(&child.display().to_string(), cause))?,
        }
    }
    drop(held);
    parent.remove(name, Kind::Directory).map_err(removed)
}

pub(super) fn verify_retained_wrapper(
    wrapper: &Dir,
    entries: &[Entry],
    inventory_bytes: &[u8],
    descriptor_bytes: &[u8],
    report_bytes: &[u8],
) -> Result<()> {
    let actual = retained_metadata(wrapper)?;
    if actual.inventory_bytes != inventory_bytes
        || actual.descriptor_bytes != descriptor_bytes
        || actual.report_bytes != report_bytes
    {
        return Err("retained metadata differs from reviewed bytes".into());
    }
    if retained_payload(wrapper)? != entries {
        return Err("retained payload differs from reviewed inventory".into());
    }
    Ok(())
}

pub(super) struct RetainedMetadata {
    pub inventory_file: File,
    pub inventory_bytes: Vec<u8>,
    pub descriptor_bytes: Vec<u8>,
    pub report_bytes: Vec<u8>,
}

pub(super) fn retained_metadata(wrapper: &Dir) -> Result<RetainedMetadata> {
    let before = owned_directory(wrapper)?;
    require_shared_rule(wrapper, "retained wrapper")?;
    let expected = [
        "inventory.json",
        "payload",
        "set.json",
        "staging-report.json",
    ];
    if directory_entries(wrapper)? != expected {
        return Err("retained wrapper must contain exactly four members".into());
    }
    let read = |name: &str| -> Result<(File, Vec<u8>)> {
        let file = optional_file(wrapper, Path::new(name))?
            .ok_or_else(|| format!("retained metadata missing: {name}"))?;
        require_shared_file(&file, &format!("retained metadata {name}"))?;
        let bytes = read_owned_bytes(&file)?;
        Ok((file, bytes))
    };
    let (inventory_file, inventory_bytes) = read("inventory.json")?;
    let (_, descriptor_bytes) = read("set.json")?;
    let (_, report_bytes) = read("staging-report.json")?;
    retained_payload_root(wrapper)?;
    if before != owned_directory(wrapper)? {
        return Err("retained wrapper changed during metadata reading".into());
    }
    Ok(RetainedMetadata {
        inventory_file,
        inventory_bytes,
        descriptor_bytes,
        report_bytes,
    })
}

pub(super) fn retained_payload_root(wrapper: &Dir) -> Result<HeldDirectory> {
    let payload = wrapper
        .open_dir(Path::new("payload"), Access::Read)
        .map_err(|cause| error("open retained payload", cause))?;
    owned_directory(&payload)?;
    require_shared_rule(&payload, "retained payload directory")?;
    Ok(Arc::new(payload))
}

/// Hold one reviewed file against writing, renaming and deletion, and check its bytes.
///
/// The digest is taken from the held file, so it stays true while the pin lives.
pub(super) fn pin_retained_file_with(
    payload: &HeldDirectory,
    entry: &Entry,
    after_open: impl FnOnce(),
) -> Result<File> {
    relative(&entry.destination)?;
    let (directories, name) = split(&entry.destination)?;
    let mut parent = Arc::clone(payload);
    for directory in directories {
        parent = optional_directory(&parent, Path::new(directory))?
            .ok_or("retained file parent is absent")?;
        require_shared_rule(&parent, "retained payload directory")?;
    }
    let held = match parent.hold_file(Path::new(name)) {
        Ok(held) => held,
        Err(DirError::NotFound) => return Err("retained file is absent".into()),
        Err(cause) => return Err(error("hold retained file against changes", cause)),
    };
    after_open();
    verified_bytes(&held, entry)?;
    Ok(held)
}

pub(super) fn named_directory_still_matches(
    root: &Dir,
    name: &Path,
    held: &HeldDirectory,
) -> Result<()> {
    owned_directory(held)?;
    let named = root
        .open_dir(name, Access::Traverse)
        .map_err(|cause| error("inspect retained wrapper name", cause))?;
    if identity_of(&named)? != identity_of(held)? {
        return Err("retained wrapper name changed during inspection".into());
    }
    Ok(())
}

pub(super) fn directory_still_matches_path(held: &HeldDirectory, path: &Path) -> Result<()> {
    owned_directory(held)?;
    if identity_of(&directory(path)?)? != identity_of(held)? {
        return Err(format!(
            "retained root {} changed during pinning",
            path.display()
        ));
    }
    Ok(())
}

/// Hold the managed folder of a destination, or report that it is absent.
pub(super) fn optional_parent(root: &HeldDirectory, path: &Path) -> Result<Option<HeldDirectory>> {
    relative(path)?;
    let mut current = Arc::clone(root);
    for name in split(path)?.0 {
        let next = match current.open_dir(Path::new(name), Access::Write) {
            Ok(next) => next,
            Err(DirError::NotFound) => return Ok(None),
            Err(cause) => return Err(error("open destination parent", cause)),
        };
        owned_directory(&next)?;
        current = Arc::new(next);
    }
    Ok(Some(current))
}

/// Create or accept the recovery directory, which only the caller reaches.
pub(super) fn recovery(path: &Path) -> Result<HeldDirectory> {
    absolute(path)?;
    let (parent, name) = split(path)?;
    let parent = directory_with(parent, Access::Write)?;
    let recovery = match create_dir_with(&parent, name, &private_rule()?) {
        Ok(created) => created,
        Err(AccessError::Dir(DirError::AlreadyExists)) => parent
            .open_dir(Path::new(name), Access::Write)
            .map_err(|cause| error("open recovery directory", cause))?,
        Err(cause) => return Err(error("create recovery directory", cause)),
    };
    if owned_directory(&recovery)?.mode != 0o700 {
        return Err("recovery directory must carry the exact owner-only access rule".into());
    }
    sync_directory(&parent, "sync recovery parent")?;
    Ok(Arc::new(recovery))
}

pub(super) fn verify(file: &File, entry: &Entry) -> Result<()> {
    verified_bytes(file, entry).map(drop)
}

/// Whether two paths name one existing file, in any spelling.
pub(super) fn same_file(left: &Path, right: &Path) -> Result<bool> {
    let named = |path: &Path| -> Result<Option<File>> {
        absolute(path)?;
        let (parent, name) = split(path)?;
        match directory(parent)?.open_file(Path::new(name), Access::Traverse) {
            Ok(file) => Ok(Some(file)),
            Err(DirError::NotFound) => Ok(None),
            Err(cause) => Err(error(&format!("inspect {}", path.display()), cause)),
        }
    };
    // Both stay open for the comparison, because a number is reused after a deletion.
    Ok(match (named(left)?, named(right)?) {
        (Some(left), Some(right)) => identity_of(&left)? == identity_of(&right)?,
        _ => false,
    })
}

/// Move one reviewed file into the recovery directory and verify it there.
///
/// The hold on the source ends before the move, because it excludes the move as well.
/// The file is therefore verified once more under a new hold in its new place. It keeps
/// the access rule of its origin.
pub(super) fn move_verified(
    parent: &Dir,
    leaf: &Path,
    source: File,
    recovery: &Dir,
    destination: &Path,
    entry: &Entry,
) -> Result<()> {
    verify(&source, entry)?;
    let expected = identity_of(&source)?;
    // An open handle keeps the file's number from being reused. This one does not
    // stand in the way of the move.
    let named = parent
        .open_file(leaf, Access::Traverse)
        .map_err(|cause| error("inspect retirement source name", cause))?;
    if identity_of(&named)? != expected {
        return Err(format!(
            "source identity changed before retirement: {}",
            entry.destination.display()
        ));
    }
    // Only the owner-only rule can be demanded. The others come from the folder.
    let rule = (entry.mode & 0o044 == 0).then(private_rule).transpose()?;
    // The host does not open a read-only file for the write-through. Only that open
    // refuses a running program, so a read-only one is moved while it runs.
    let writable = entry.mode & 0o200 != 0;
    drop(source);
    move_between(
        parent,
        leaf.as_os_str(),
        expected,
        rule.as_ref(),
        recovery,
        destination.as_os_str(),
        writable,
    )
    .map_err(|cause| {
        let context = if cause.is_unsettled() {
            "the file was moved to recovery, but its write-through failed"
        } else {
            "exclusive retirement move"
        };
        reasoned(context, &cause)
    })?;
    let moved =
        optional_file(recovery, destination)?.ok_or("retired file disappeared from recovery")?;
    if identity_of(&moved)? != expected {
        return Err("moved recovery entry differs from the verified source identity".into());
    }
    verify(&moved, entry)?;
    if !writable {
        sync_directory(recovery, "sync recovery directory")?;
        sync_directory(parent, "sync retired source parent")?;
    }
    Ok(())
}

/// Write a report as an owner-only sibling and rename it over its final name.
///
/// A read-only report at that name is not replaced and keeps its bytes. Another program
/// that holds the old report delays the replacement for at most [`crate::HELD_WAIT`].
pub(super) fn publish(path: &Path, value: &impl Serialize) -> Result<()> {
    absolute(path)?;
    let (parent, name) = split(path)?;
    let parent = directory_with(parent, Access::Write)?;
    match parent.open_file(Path::new(name), Access::Read) {
        Ok(existing) => {
            owned_file(&existing)?;
        }
        Err(DirError::NotFound) => {}
        Err(cause) => return Err(error("open existing report", cause)),
    }
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|cause| error("serialize report", cause))?;
    bytes.push(b'\n');
    let temporary = sibling_name("retirement-report")?;
    platform_publish::stage(&parent, &temporary, &bytes, &private_rule()?)
        .map_err(|cause| error("stage report", cause))?;
    repeat_while_busy(crate::HELD_WAIT, || {
        platform_publish::publish(&parent, &temporary, name, Existing::Replace, true)
    })
    .map_err(|cause| {
        // The publication failure is the cause to report; the removal is cleanup.
        drop(parent.remove(&temporary, Kind::File));
        error("publish report", cause)
    })?;
    Ok(())
}
