//! Descriptor-relative transaction primitives; the caller supplies directory custody.

use std::fs::File;
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use nix::fcntl::{AtFlags, Flock, FlockArg, OFlag, openat, renameat};
#[cfg(unix)]
use nix::sys::stat::Mode;
#[cfg(unix)]
use nix::unistd::{UnlinkatFlags, unlinkat};

#[cfg(windows)]
use superloop_cli_common::platform::{
    access::{AccessError, AccessPolicy, verify_exact},
    dir::{self, Access, DirError, Kind},
    identity::Principal,
    lock::{FileLock, LockError, LockMode},
    publish::{Existing, publish},
};

#[cfg(windows)]
use crate::directory::{
    create_private, declared_durability, open_file, publication_failure, reason, representable,
};
use crate::{COLLECTION_STORAGE_CAP, Directory, Error};

const MAX_BYTES: u64 = COLLECTION_STORAGE_CAP;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn failure(error: impl std::fmt::Display) -> Error {
    Error::new("requests-storage", error.to_string())
}

fn filename(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.as_bytes().contains(&0)
    {
        Err(Error::new(
            "requests-storage",
            "transaction name is not a basename",
        ))
    } else {
        #[cfg(windows)]
        representable(name)?;
        Ok(())
    }
}

/// Whether two basenames select one file. Names compare byte for byte.
#[cfg(unix)]
fn names_coincide(left: &str, right: &str) -> bool {
    left == right
}

/// Whether two basenames select one file. The host ignores letter case.
#[cfg(windows)]
fn names_coincide(left: &str, right: &str) -> bool {
    left.to_uppercase() == right.to_uppercase()
}

/// An exclusive advisory lock held until the value drops.
#[cfg(unix)]
pub(crate) type HeldLock = Flock<File>;

/// An exclusive lock on a dedicated lock file, held until the value drops. The
/// holder shares no deletion, so the lock name keeps selecting the locked file.
#[cfg(windows)]
pub(crate) type HeldLock = FileLock;

/// Wait for the exclusive lock through the descriptor's advisory lock.
#[cfg(unix)]
fn lock_exclusive(_directory: &Directory, _name: &str, file: File) -> Result<HeldLock, Error> {
    Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, error)| failure(error))
}

/// Wait for the exclusive lock through the platform layer's lock file. The lock
/// opens the name a second time, so it must select the file whose custody was
/// checked; that file stays open for the comparison. A name removed after the
/// check is refused like a replaced one and is not created again.
#[cfg(windows)]
fn lock_exclusive(directory: &Directory, name: &str, file: File) -> Result<HeldLock, Error> {
    let lock = match FileLock::acquire_existing(
        directory.held(),
        name.as_ref(),
        LockMode::Exclusive,
        std::time::Duration::MAX,
    ) {
        Ok(lock) => lock_holds(&lock, &file)?.then_some(lock),
        Err(LockError::Dir(DirError::NotFound)) => None,
        Err(error) => return Err(failure(reason(&error))),
    };
    drop(file);
    lock.ok_or_else(|| Error::new("requests-conflict", "transaction lock identity changed"))
}

/// Whether the lock is held on this open file, by volume and file number.
#[cfg(windows)]
pub(crate) fn lock_holds(lock: &HeldLock, file: &File) -> Result<bool, Error> {
    let held = dir::identity(lock.as_handle()).map_err(|error| failure(reason(&error)))?;
    Ok(held == file_identity(file)?)
}

/// Whether the lock name still selects the held lock file, by device and inode.
#[cfg(unix)]
fn lock_is_named(directory: &Directory, name: &str, lock: &HeldLock) -> Result<bool, Error> {
    let held = lock.metadata().map_err(failure)?;
    let named =
        nix::sys::stat::fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(failure)?;
    Ok(held.dev() == named.st_dev && held.ino() == named.st_ino)
}

/// Whether the lock name still selects the held lock file, by volume and file number.
#[cfg(windows)]
pub(crate) fn lock_is_named(
    directory: &Directory,
    name: &str,
    lock: &HeldLock,
) -> Result<bool, Error> {
    let named = open_file(directory, name, Access::Traverse)
        .map_err(failure)?
        .ok_or_else(|| failure("transaction lock name is absent"))?;
    lock_holds(lock, &named)
}

/// The identity by which two open files compare.
#[cfg(unix)]
type Identity = (u64, u64);

/// The identity by which two open files compare.
#[cfg(windows)]
type Identity = dir::FileIdentity;

/// Device and inode of a held file.
#[cfg(unix)]
pub(crate) fn file_identity(file: &File) -> Result<Identity, Error> {
    let metadata = file.metadata().map_err(failure)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Volume and 128-bit file number of a held file.
#[cfg(windows)]
pub(crate) fn file_identity(file: &File) -> Result<Identity, Error> {
    dir::identity(file.as_handle()).map_err(|error| failure(reason(&error)))
}

/// Open an existing file without following a link in its name.
#[cfg(unix)]
fn open_existing(directory: &Directory, name: &str) -> Result<Option<File>, Error> {
    match openat(
        directory,
        name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    ) {
        Ok(descriptor) => Ok(Some(File::from(descriptor))),
        Err(nix::errno::Errno::ENOENT) => Ok(None),
        Err(error) => Err(failure(error)),
    }
}

/// Open an existing file relative to the held handle; a link in its name is refused.
#[cfg(windows)]
fn open_existing(directory: &Directory, name: &str) -> Result<Option<File>, Error> {
    open_file(directory, name, Access::Read).map_err(failure)
}

/// Open or create the stable lock file with owner-only mode.
#[cfg(unix)]
fn open_lock(directory: &Directory, name: &str) -> Result<File, Error> {
    openat(
        directory,
        name,
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::from_bits_truncate(0o600),
    )
    .map(File::from)
    .map_err(failure)
}

/// Open the stable lock file, or create it with its finished owner-only rule.
#[cfg(windows)]
fn open_lock(directory: &Directory, name: &str) -> Result<File, Error> {
    let open = || open_file(directory, name, Access::Write).map_err(failure);
    if let Some(file) = open()? {
        return Ok(file);
    }
    if let Some(file) = create_private(directory, name).map_err(failure)? {
        return Ok(file);
    }
    // Another writer created the file between the two attempts.
    open()?.ok_or_else(|| failure("transaction lock name is absent"))
}

/// Create a new owner-only staging file.
#[cfg(unix)]
fn create_staged(directory: &Directory, name: &str) -> Result<File, Error> {
    openat(
        directory,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map(File::from)
    .map_err(failure)
}

/// Create a new staging file with its finished owner-only rule.
#[cfg(windows)]
fn create_staged(directory: &Directory, name: &str) -> Result<File, Error> {
    create_private(directory, name)
        .map_err(failure)?
        .ok_or_else(|| failure("transaction staging name is occupied"))
}

/// Replace `to` atomically, relative to the held descriptor.
#[cfg(unix)]
fn rename_over(directory: &Directory, from: &str, to: &str) -> Result<(), Error> {
    renameat(directory, from, directory, to).map_err(failure)
}

/// Replace `to` atomically, relative to the held handle, and request that the
/// entry is written through. The host confirms no durability; the caller has
/// asked for its declaration before.
#[cfg(windows)]
fn rename_over(directory: &Directory, from: &str, to: &str) -> Result<(), Error> {
    publish(
        directory.held(),
        from.as_ref(),
        to.as_ref(),
        Existing::Replace,
        true,
    )
    .map(|_requested| ())
    .map_err(|error| publication_failure(&error))
}

/// Remove a staging name relative to the held descriptor.
#[cfg(unix)]
pub(crate) fn discard(directory: &Directory, name: &str) {
    let _removed = unlinkat(directory, name, UnlinkatFlags::NoRemoveDir);
}

/// Remove a staging name relative to the held handle.
#[cfg(windows)]
pub(crate) fn discard(directory: &Directory, name: &str) {
    let _removed = directory.held().remove(name.as_ref(), Kind::File);
}

/// Require one regular, singly linked, owner-only file of the directory's owner.
#[cfg(unix)]
pub(crate) fn validate_file(file: &File, directory: &Directory) -> Result<(), Error> {
    let metadata = file.metadata().map_err(failure)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != directory.metadata().map_err(failure)?.uid()
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(Error::new(
            "requests-storage",
            "transaction file custody differs",
        ));
    }
    Ok(())
}

/// Require one regular, singly linked file of the directory's owner whose complete
/// access rule grants that owner alone.
#[cfg(windows)]
pub(crate) fn validate_file(file: &File, directory: &Directory) -> Result<(), Error> {
    const DIFFERS: &str = "transaction file custody differs";
    if !file.metadata().map_err(failure)?.is_file()
        || dir::link_count(file.as_handle()).map_err(|error| failure(reason(&error)))? != 1
    {
        return Err(failure(DIFFERS));
    }
    let owner = Principal::owner_of(directory.held().as_handle())
        .map_err(|error| failure(reason(&error)))?;
    verify_exact(file.as_handle(), &AccessPolicy::owner_only(owner)).map_err(|error| match error {
        AccessError::Mismatch { .. } => failure(format!("{DIFFERS}: {error}")),
        _ => failure(reason(&error)),
    })
}

/// Read one atomic snapshot without creating a file or lock.
///
/// # Errors
/// Refuses a non-basename, symlink, unsafe file, oversized or unreadable snapshot.
pub fn read(directory: &Directory, name: &str) -> Result<Option<Vec<u8>>, Error> {
    Ok(snapshot(directory, name)?.map(|snapshot| snapshot.bytes))
}

/// A descriptor-pinned file identity and its observed bytes.
pub struct Snapshot {
    identity: Identity,
    bytes: Vec<u8>,
    _file: File,
}

impl Snapshot {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl PartialEq for Snapshot {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity && self.bytes == other.bytes
    }
}

impl Eq for Snapshot {}

/// Read without mutation, retaining the file descriptor for identity comparison.
///
/// # Errors
/// Refuses the same unsafe custody and read failures as [`read`].
pub fn snapshot(directory: &Directory, name: &str) -> Result<Option<Snapshot>, Error> {
    filename(name)?;
    let Some(file) = open_existing(directory, name)? else {
        return Ok(None);
    };
    validate_file(&file, directory)?;
    let identity = file_identity(&file)?;
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::new("requests-storage", "snapshot exceeds cap"));
    }
    Ok(Some(Snapshot {
        identity,
        bytes,
        _file: file,
    }))
}

/// Whether [`Transaction::replace`] can meet its durability contract here.
///
/// A writer asks before [`Transaction::open`], which creates the lock file. The
/// directory sync after the rename establishes the durability on this host.
///
/// # Errors
/// Never refuses on this host.
#[cfg(unix)]
pub const fn require_publication(_directory: &Directory) -> Result<(), Error> {
    Ok(())
}

/// Whether [`Transaction::replace`] can meet its durability contract here.
///
/// A writer asks before [`Transaction::open`], which creates the lock file.
///
/// # Errors
/// Always refuses with `durability-undeclared`, because this host confirms no
/// durability for a directory entry.
#[cfg(windows)]
pub fn require_publication(directory: &Directory) -> Result<(), Error> {
    declared_durability(directory)
}

/// A stable exclusive lock and the snapshot it guards.
pub struct Transaction<'a> {
    directory: &'a Directory,
    name: String,
    lock_name: String,
    before: Option<Snapshot>,
    lock: HeldLock,
}

impl<'a> Transaction<'a> {
    /// Lock one domain transaction and read its current bytes.
    ///
    /// An absent lock file is created and stays. A writer asks
    /// [`require_publication`] first, so that a refused replacement leaves none.
    /// The call waits for the lock without a limit, as long as its holder lives.
    ///
    /// # Errors
    /// Refuses unsafe names, lock custody, lock failure or invalid snapshot custody.
    pub fn open(directory: &'a Directory, name: &str, lock_name: &str) -> Result<Self, Error> {
        filename(name)?;
        filename(lock_name)?;
        if names_coincide(name, lock_name) {
            return Err(Error::new(
                "requests-storage",
                "data and lock names coincide",
            ));
        }
        let file = open_lock(directory, lock_name)?;
        validate_file(&file, directory)?;
        let lock = lock_exclusive(directory, lock_name, file)?;
        let before = snapshot(directory, name)?;
        Ok(Self {
            directory,
            name: name.to_owned(),
            lock_name: lock_name.to_owned(),
            before,
            lock,
        })
    }

    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        self.before
            .as_ref()
            .map(|snapshot| snapshot.bytes.as_slice())
    }

    /// Compare the locked file with a prior held snapshot, including its identity.
    #[must_use]
    pub fn matches_snapshot(&self, before: &Option<Snapshot>) -> bool {
        self.before == *before
    }

    /// Atomically publish a fully validated transaction while retaining the lock.
    ///
    /// # Errors
    /// Refuses changed preconditions and staging errors before rename. A directory
    /// sync failure after rename is explicitly `requests-commit-uncertain` and
    /// requires reading the durable snapshot before retrying a service effect.
    /// A host without declared durability refuses before staging, as
    /// [`require_publication`] does.
    pub fn replace(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() as u64 > MAX_BYTES {
            return Err(Error::new("requests-storage", "snapshot exceeds cap"));
        }
        #[cfg(windows)]
        declared_durability(self.directory)?;
        if !lock_is_named(self.directory, &self.lock_name, &self.lock)? {
            return Err(Error::new(
                "requests-conflict",
                "transaction lock identity changed",
            ));
        }
        if snapshot(self.directory, &self.name)? != self.before {
            return Err(Error::new(
                "requests-conflict",
                "snapshot changed under transaction lock",
            ));
        }
        let temporary = format!(
            ".request-transaction-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let mut staged = create_staged(self.directory, &temporary)?;
        let result = staged
            .write_all(bytes)
            .and_then(|()| staged.sync_all())
            .map_err(failure)
            .and_then(|()| rename_over(self.directory, &temporary, &self.name));
        if result.is_err() {
            discard(self.directory, &temporary);
            return result;
        }
        let identity = file_identity(&staged)
            .map_err(|error| Error::new("requests-commit-uncertain", error.detail))?;
        self.before = Some(Snapshot {
            identity,
            bytes: bytes.to_vec(),
            _file: staged,
        });
        self.directory
            .sync_all()
            .map_err(|error| Error::new("requests-commit-uncertain", error.to_string()))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::fs::{self, File};
    use std::io::Write as _;

    use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};

    use super::{
        Transaction, create_staged, discard, file_identity, lock_exclusive, lock_is_named,
        open_lock, read, rename_over, require_publication, snapshot,
    };
    use crate::Directory;
    use crate::directory::tests::junction;

    /// Place complete bytes under a name with the rule that a transaction gives.
    fn private(directory: &Directory, name: &str, bytes: &[u8]) {
        create_staged(directory, name)
            .and_then(|mut file| file.write_all(bytes).map_err(super::failure))
            .expect("private file");
    }

    /// ´test:unit:windows-transaction-locks-and-reads-a-private-record´
    #[test]
    fn windows_transaction_locks_and_reads_a_private_record() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        assert_eq!(read(&directory, "record"), Ok(None));
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 0);
        private(&directory, "record", b"old");
        let transaction = Transaction::open(&directory, "record", "lock").expect("transaction");
        assert_eq!(transaction.bytes(), Some(b"old".as_slice()));
        assert!(transaction.matches_snapshot(&snapshot(&directory, "record").expect("snapshot")));
        assert_eq!(
            lock_is_named(&directory, "lock", &transaction.lock),
            Ok(true)
        );
        assert_eq!(
            lock_is_named(&directory, "record", &transaction.lock),
            Ok(false)
        );
        assert!(fs::remove_file(directory.child("lock")).is_err());
        drop(transaction);
        Transaction::open(&directory, "record", "lock").expect("reused lock file");
    }

    /// ´test:unit:windows-transaction-refuses-inherited-rules-and-second-names´
    #[test]
    fn windows_transaction_refuses_inherited_rules_and_second_names() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let refused = |name: &str| {
            let error = read(&directory, name).expect_err("custody refusal");
            assert_eq!(error.class, "requests-storage");
            assert!(
                error.detail.starts_with("transaction file custody differs"),
                "{error}"
            );
        };
        fs::write(directory.child("inherited"), b"bytes").expect("inherited rule");
        refused("inherited");
        assert!(Transaction::open(&directory, "record", "inherited").is_err());
        private(&directory, "record", b"bytes");
        assert_eq!(read(&directory, "record"), Ok(Some(b"bytes".to_vec())));
        fs::hard_link(directory.child("record"), directory.child("second")).expect("second name");
        refused("record");
        fs::remove_file(directory.child("second")).expect("remove second name");
        assert_eq!(read(&directory, "record"), Ok(Some(b"bytes".to_vec())));
    }

    /// ´test:unit:windows-transaction-refuses-a-link-as-record-or-lock´
    #[test]
    fn windows_transaction_refuses_a_link_as_record_or_lock() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        fs::create_dir(directory.child("target")).expect("target");
        junction(temp.path(), "link", "target");
        for error in [
            read(&directory, "link").expect_err("linked record"),
            Transaction::open(&directory, "record", "link")
                .err()
                .expect("linked lock"),
        ] {
            assert_eq!(error.class, "requests-storage");
            assert!(error.detail.contains("is a link"), "{error}");
        }
        assert_eq!(
            fs::read_dir(directory.child("target"))
                .expect("target")
                .count(),
            0
        );
    }

    /// ´test:unit:windows-snapshot-differs-for-identical-bytes-in-another-file´
    #[test]
    fn windows_snapshot_differs_for_identical_bytes_in_another_file() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        private(&directory, "record", b"same bytes");
        let before = snapshot(&directory, "record").expect("snapshot");
        assert!(before == snapshot(&directory, "record").expect("unchanged"));
        private(&directory, "staged", b"same bytes");
        rename_over(&directory, "staged", "record").expect("replacement");
        let after = snapshot(&directory, "record").expect("snapshot");
        assert_eq!(
            after.as_ref().expect("replacement").bytes(),
            before.as_ref().expect("original").bytes()
        );
        assert!(before != after);
    }

    /// ´test:unit:windows-replace-refuses-undeclared-durability-without-effect´
    #[test]
    fn windows_replace_refuses_undeclared_durability_without_effect() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        private(&directory, "record", b"old");
        let refusal = require_publication(&directory).expect_err("refusal before opening");
        assert_eq!(
            refusal.to_string(),
            "durability-undeclared: request publication requires a declared durability for directory entries"
        );
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 1);
        let mut transaction = Transaction::open(&directory, "record", "lock").expect("transaction");
        assert_eq!(transaction.replace(b"new"), Err(refusal));
        assert_eq!(transaction.bytes(), Some(b"old".as_slice()));
        assert_eq!(fs::read(directory.child("record")).expect("record"), b"old");
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 2);
    }

    /// ´test:unit:windows-transaction-names-refuse-aliases-before-opening´
    #[test]
    fn windows_transaction_names_refuse_aliases_before_opening() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        for (name, lock, class) in [
            ("Collection", "collection", "requests-storage"),
            ("../collection", "lock", "requests-storage"),
            ("collection:stream", "lock", "name-not-representable"),
            ("collection", "nul", "name-not-representable"),
        ] {
            let error = Transaction::open(&directory, name, lock)
                .err()
                .expect("unsafe name");
            assert_eq!(error.class, class, "{name}");
        }
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 0);
    }

    /// ´test:unit:windows-lock-excludes-other-holders-until-dropped´
    #[test]
    fn windows_lock_excludes_other_holders_until_dropped() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let attempt =
            || FileLock::try_acquire(directory.held(), "lock".as_ref(), LockMode::Exclusive);
        let file = open_lock(&directory, "lock").expect("lock file");
        let held = lock_exclusive(&directory, "lock", file).expect("first lock");
        assert!(matches!(attempt(), Err(LockError::Busy)));
        drop(held);
        attempt().expect("released lock");
    }

    /// ´test:unit:windows-lock-refuses-another-file-than-the-checked-one´
    #[test]
    fn windows_lock_refuses_another_file_than_the_checked_one() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let checked = open_lock(&directory, "lock").expect("checked file");
        fs::rename(directory.child("lock"), directory.child("moved")).expect("moved lock");
        private(&directory, "lock", b"");
        assert_eq!(
            lock_exclusive(&directory, "lock", checked)
                .expect_err("replaced lock name")
                .to_string(),
            "requests-conflict: transaction lock identity changed"
        );
    }

    /// ´test:unit:windows-lock-refuses-a-removed-name-and-creates-none´
    #[test]
    fn windows_lock_refuses_a_removed_name_and_creates_none() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let checked = open_lock(&directory, "lock").expect("checked file");
        fs::remove_file(directory.child("lock")).expect("removed lock");
        assert_eq!(
            lock_exclusive(&directory, "lock", checked)
                .expect_err("removed lock name")
                .to_string(),
            "requests-conflict: transaction lock identity changed"
        );
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 0);
        Transaction::open(&directory, "record", "lock").expect("new private lock file");
    }

    /// ´test:unit:windows-rename-replaces-a-whole-file-with-its-writer-open´
    #[test]
    fn windows_rename_replaces_a_whole_file_with_its_writer_open() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        private(&directory, "record", b"old");
        let mut staged = create_staged(&directory, "staged").expect("staging file");
        assert!(create_staged(&directory, "staged").is_err());
        staged.write_all(b"new").expect("staged bytes");
        rename_over(&directory, "staged", "record").expect("replacement");
        let named = File::open(directory.child("record")).expect("record");
        assert_eq!(file_identity(&named), file_identity(&staged));
        drop((named, staged));
        assert_eq!(read(&directory, "record"), Ok(Some(b"new".to_vec())));
        assert!(rename_over(&directory, "staged", "record").is_err());
        discard(&directory, "record");
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 0);
    }
}
