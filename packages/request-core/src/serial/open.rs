//! Descriptor-held opening. An ordinary open neither creates nor repairs a store.

#[cfg(unix)]
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read as _;
#[cfg(any(unix, test))]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::fcntl::{OFlag, openat};
#[cfg(unix)]
use nix::sys::stat::{Mode, mkdirat};
#[cfg(unix)]
use nix::unistd::Uid;
use redb::backends::FileBackend;
use redb::{
    Builder, ConcurrencyMode, Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable as _,
    TableDefinition,
};
use serde_json::{Value, json};
#[cfg(windows)]
use superloop_cli_common::platform::{
    access::verify_only_trusted_can_replace,
    dir::{Access, DirError},
    identity::{Principal, owner_and_host},
};

#[cfg(any(unix, test))]
use super::envelope;
use super::{Key, NestedSchemas, Table, checked};
#[cfg(windows)]
use crate::directory::{open_file, reason, undeclared_durability};
use crate::{Directory, Error, hex, transaction};

const HEADER: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1a, 0x0a, 0xa9, 0x0d, 0x0a];
// redb 5.0.0 header.rs: a 64-byte header and two 128-byte commit slots.
const HEADER_BYTES: u64 = 64 + 2 * 128;
const METADATA: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("metadata");
/// The host's `ERROR_LOCK_VIOLATION`: another handle locks a part of the range.
#[cfg(windows)]
const LOCK_VIOLATION: i32 = 33;
/// The engine holds the header lock for single writes; a longer hold is a stopped peer.
#[cfg(windows)]
const HEADER_WAIT: Duration = Duration::from_secs(30);
#[cfg(windows)]
const HEADER_PAUSE: Duration = Duration::from_millis(1);

fn unavailable(detail: impl std::fmt::Display) -> Error {
    Error::new("request-store-unavailable", detail.to_string())
}

/// Hold a child directory of the parent's owner, writable by that owner alone.
#[cfg(unix)]
fn held_directory(parent: &Directory, name: &str) -> Result<Directory, Error> {
    let fd = openat(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(unavailable)?;
    let child = File::from(fd);
    let base = parent.metadata().map_err(unavailable)?;
    let meta = child.metadata().map_err(unavailable)?;
    if !base.is_dir()
        || !meta.is_dir()
        || base.uid() != meta.uid()
        || meta.permissions().mode() & 0o022 != 0
    {
        return Err(unavailable("store directory custody differs"));
    }
    Ok(child)
}

/// Hold a child directory that, like its parent, belongs to the process's user and
/// that only this user, the host and its administrators can write. A link in its
/// name is refused.
#[cfg(windows)]
fn held_directory(parent: &Directory, name: &str) -> Result<Directory, Error> {
    let child = parent
        .held()
        .open_dir(name.as_ref(), Access::Read)
        .map(Directory::from_held)
        .map_err(|error| unavailable(reason(&error)))?;
    for directory in [parent, &child] {
        require_own(directory, "store directory custody differs")?;
    }
    Ok(child)
}

/// Require that the process's user owns the directory and that nobody beside this
/// user, the host and its administrators can replace it or its entries.
#[cfg(windows)]
fn require_own(directory: &Directory, refusal: &str) -> Result<(), Error> {
    let trusted = owner_and_host().map_err(|error| unavailable(reason(&error)))?;
    let object = directory.held().as_handle();
    let owner = Principal::owner_of(object).map_err(|error| unavailable(reason(&error)))?;
    // The administrators may write here, but a store of theirs is not this user's.
    if owner != trusted[0] {
        return Err(unavailable(refusal));
    }
    verify_only_trusted_can_replace(object, &trusted)
        .map_err(|error| unavailable(format!("{refusal}: {}", reason(&error))))
}

/// Require a root of the effective user that no other user can write.
#[cfg(unix)]
fn checked_root(root: &Directory) -> Result<(), Error> {
    let meta = root.metadata().map_err(unavailable)?;
    if !meta.is_dir()
        || meta.uid() != Uid::effective().as_raw()
        || meta.permissions().mode() & 0o022 != 0
    {
        return Err(unavailable("registered root custody"));
    }
    Ok(())
}

/// Require a root of the process's user that no other user can write.
#[cfg(windows)]
fn checked_root(root: &Directory) -> Result<(), Error> {
    require_own(root, "registered root custody")
}

/// Create one private child directory that must not exist.
#[cfg(unix)]
fn new_directory(parent: &Directory, name: &str) -> Result<Directory, Error> {
    mkdirat(parent, name, Mode::from_bits_truncate(0o700)).map_err(|error| {
        if error == nix::errno::Errno::EEXIST {
            unavailable(format!("{name} already exists"))
        } else {
            unavailable(error)
        }
    })?;
    let child = held_directory(parent, name)?;
    child
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(unavailable)?;
    Ok(child)
}

/// Create one child directory that must not exist, with its finished owner-only rule.
#[cfg(all(test, windows))]
fn new_directory(parent: &Directory, name: &str) -> Result<Directory, Error> {
    use superloop_cli_common::platform::access::{AccessError, AccessPolicy, create_dir_with};
    let owner = Principal::current().map_err(|error| unavailable(reason(&error)))?;
    match create_dir_with(
        parent.held(),
        name.as_ref(),
        &AccessPolicy::owner_only(owner),
    ) {
        Ok(_created) => held_directory(parent, name),
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            Err(unavailable(format!("{name} already exists")))
        }
        Err(error) => Err(unavailable(reason(&error))),
    }
}

/// Create one private store file that must not exist.
#[cfg(unix)]
fn new_leaf(store: &Directory, name: &str) -> Result<File, Error> {
    let fd = openat(
        store,
        name,
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(unavailable)?;
    let file = File::from(fd);
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(unavailable)?;
    transaction::validate_file(&file, store).map_err(unavailable)?;
    Ok(file)
}

/// Create one store file that must not exist, with its finished owner-only rule.
#[cfg(all(test, windows))]
fn new_leaf(store: &Directory, name: &str) -> Result<File, Error> {
    let file = crate::directory::create_private(store, name)
        .map_err(unavailable)?
        .ok_or_else(|| unavailable(format!("{name} already exists")))?;
    transaction::validate_file(&file, store).map_err(unavailable)?;
    Ok(file)
}

/// Open one store file without following a link and check its custody.
#[cfg(unix)]
pub(super) fn leaf(store: &Directory, name: &str, write: bool) -> Result<File, Error> {
    let fd = openat(
        store,
        name,
        (if write {
            OFlag::O_RDWR
        } else {
            OFlag::O_RDONLY
        }) | OFlag::O_NOFOLLOW
            | OFlag::O_CLOEXEC
            | OFlag::O_NONBLOCK,
        Mode::empty(),
    )
    .map_err(unavailable)?;
    let file = File::from(fd);
    transaction::validate_file(&file, store).map_err(unavailable)?;
    if file.metadata().map_err(unavailable)?.permissions().mode() & 0o7777 != 0o600 {
        return Err(unavailable("store file mode"));
    }
    Ok(file)
}

/// Open one store file relative to the held store without following a link and
/// check its owner, complete access rule and link count.
#[cfg(windows)]
pub(super) fn leaf(store: &Directory, name: &str, write: bool) -> Result<File, Error> {
    let access = if write { Access::Write } else { Access::Read };
    let file = open_file(store, name, access)
        .map_err(unavailable)?
        .ok_or_else(|| unavailable(format!("store file {name} is absent")))?;
    transaction::validate_file(&file, store).map_err(unavailable)?;
    Ok(file)
}

fn format_identity(store: &Directory) -> Result<String, Error> {
    let file = leaf(store, "format", false)?;
    if file.metadata().map_err(unavailable)?.len() != 55 {
        return Err(unavailable("format length"));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(55)
        .read_to_end(&mut bytes)
        .map_err(unavailable)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(unavailable)?;
    let identity = value["store"]
        .as_str()
        .ok_or_else(|| unavailable("format identity"))?;
    if !crate::exact(&value, &["schema", "store"])
        || value["schema"] != 1
        || !hex(identity, 32)
        || serde_json::to_vec(&value).map_err(unavailable)? != bytes
    {
        return Err(unavailable("format content"));
    }
    Ok(identity.to_owned())
}

/// Read the first bytes of the data file. The engine's range locks are advisory
/// here and hold back no read.
#[cfg(unix)]
fn read_header(mut file: &File, header: &mut [u8]) -> Result<(), Error> {
    file.read_exact(header).map_err(unavailable)
}

/// Read the first bytes of the data file, waiting while a peer writes them. The
/// engine locks the header for each of its header writes, and this host refuses
/// every other handle's read of a locked range.
#[cfg(windows)]
fn read_header(file: &File, header: &mut [u8]) -> Result<(), Error> {
    read_header_within(file, header, HEADER_WAIT)
}

/// Read the first bytes of the data file, or refuse once their lock outlasts `wait`.
#[cfg(windows)]
fn read_header_within(mut file: &File, header: &mut [u8], wait: Duration) -> Result<(), Error> {
    let start = Instant::now();
    loop {
        match file.read_exact(header) {
            Err(error) if error.raw_os_error() == Some(LOCK_VIOLATION) => {}
            settled => return settled.map_err(unavailable),
        }
        if start.elapsed() >= wait {
            return Err(unavailable("database header stayed locked"));
        }
        std::thread::sleep(HEADER_PAUSE);
    }
}

fn data_file(store: &Directory, write: bool) -> Result<File, Error> {
    let file = leaf(store, "data.redb", write)?;
    if file.metadata().map_err(unavailable)?.len() < HEADER_BYTES {
        return Err(unavailable("database header truncated"));
    }
    let mut header = [0_u8; 9];
    read_header(&file, &mut header)?;
    if header != HEADER {
        return Err(unavailable("database header"));
    }
    Ok(file)
}

fn builder() -> Builder {
    let mut builder = Builder::new();
    builder.set_concurrency_mode(ConcurrencyMode::MultiWriter);
    builder.set_cache_size(8 * 1024 * 1024);
    builder.set_check_integrity_on_open(false);
    builder.set_repair_callback(redb::RepairSession::abort);
    builder
}

struct MetadataOnly;

impl NestedSchemas for MetadataOnly {
    fn kind(&self, _: &str) -> Option<bool> {
        None
    }
    fn valid(&self, _: super::DomainValue<'_>, _: &Value) -> bool {
        false
    }
    fn body(&self, _: &str, _: &Value) -> bool {
        false
    }
    fn answer(&self, _: &str, _: &Value, _: &Value) -> bool {
        false
    }
    fn door_class(&self, _: &str, _: &Value) -> Option<String> {
        None
    }
}

/// A checked engine handle. Raw table access stays inside the storage owner.
pub struct Opened {
    pub(super) database: Database,
    pub(super) identity: String,
    pub(super) store: Directory,
}

/// A checked read-only engine handle. It cannot begin a write transaction.
pub struct ReadOpened {
    pub(super) database: ReadOnlyDatabase,
    pub(super) identity: String,
    _store: Directory,
}

impl ReadOpened {
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Read checked generation metadata without retaining a guard.
    ///
    /// # Errors
    /// Refuses a damaged or unavailable metadata row.
    pub fn generation(&self) -> Result<u64, Error> {
        super::read::observe_read("generation", None, |_| {
            checked_generation(&self.database, &self.identity)
        })
    }
}

impl Opened {
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Read checked generation metadata without exposing a table guard.
    ///
    /// # Errors
    /// Refuses a damaged or unavailable metadata row.
    pub fn generation(&self) -> Result<u64, Error> {
        super::read::observe_read("generation", None, |_| {
            checked_generation(&self.database, &self.identity)
        })
    }
}

fn checked_generation(database: &impl ReadableDatabase, identity: &str) -> Result<u64, Error> {
    let read = database.begin_read().map_err(unavailable)?;
    let table = read.open_table(METADATA).map_err(unavailable)?;
    let key = Key::new(
        Table::Metadata,
        vec![super::Field::String("generation".into())],
    )?;
    let bytes = key.encode();
    let guard = table
        .get(bytes.as_slice())
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("generation metadata absent"))?;
    let value = checked(
        identity,
        Table::Metadata,
        &bytes,
        guard.value(),
        &MetadataOnly,
    )?;
    value
        .as_u64()
        .ok_or_else(|| unavailable("generation metadata"))
}

/// Open the engine under a caller-validated registered root descriptor.
///
/// The engine's own range locks wait without a limit on every host. An open write
/// transaction of any other handle, in this process too, holds the opening back
/// until it ends; a thread that keeps a mutation and opens the store again blocks
/// itself. A peer's header write also delays the opening. On Windows the header
/// check before the engine opens refuses after 30 seconds of that delay.
///
/// # Errors
/// Refuses missing or unsafe custody, a bad header or metadata, and repair-required
/// files. Opening performs no full-table integrity scan.
pub fn open(root: &Directory) -> Result<Opened, Error> {
    let store = checked_store(root)?;
    open_held(&store)
}

/// Open the registered store without write authority or automatic repair.
///
/// A peer's header write delays the opening: the engine's header lock waits without
/// a limit on every host, and on Windows the header check before it refuses after
/// 30 seconds. An open write transaction alone does not hold this opening back.
///
/// # Errors
/// Refuses missing or unsafe custody, a bad header or metadata, and files
/// requiring recovery. Opening performs no full-table integrity scan.
pub fn open_read_only(root: &Directory) -> Result<ReadOpened, Error> {
    let store = checked_store(root)?;
    let identity = format_identity(&store)?;
    let file = data_file(&store, false)?;
    let database = builder()
        .open_read_only_with_backend(FileBackend::new(file))
        .map_err(unavailable)?;
    checked_metadata(&database, &identity)?;
    Ok(ReadOpened {
        database,
        identity,
        _store: store,
    })
}

/// Whether the registered root already has a store directory. A missing store
/// carries no approval; a present but damaged store must still be opened and refused.
///
/// # Errors
/// Refuses unsafe root custody and errors other than an absent store.
#[cfg(unix)]
pub fn store_present(root: &Directory) -> Result<bool, Error> {
    checked_root(root)?;
    match openat(
        root,
        "store",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(_) => held_directory(root, "store").map(|_| true),
        Err(Errno::ENOENT) => Ok(false),
        Err(error) => Err(unavailable(error)),
    }
}

/// Whether the registered root already has a store directory. A missing store
/// carries no approval; a present but damaged store must still be opened and refused.
///
/// The name is opened relative to the held root and not followed as a link.
///
/// # Errors
/// Refuses unsafe root custody and errors other than an absent store.
#[cfg(windows)]
pub fn store_present(root: &Directory) -> Result<bool, Error> {
    checked_root(root)?;
    match root.held().open_dir("store".as_ref(), Access::Read) {
        Ok(_) => held_directory(root, "store").map(|_| true),
        Err(DirError::NotFound) => Ok(false),
        Err(error) => Err(unavailable(reason(&error))),
    }
}

/// Create one empty schema-1 store under a caller-excluded root.
///
/// The caller must hold conversion's exclusion and decide when to make the
/// store live; this library checks custody but cannot verify that exclusion.
/// A disposable fixture uses the same creation path. A stopped creation may
/// leave a partial `store` that both ordinary open and this initializer refuse.
/// The caller discards its preparation root after such a failure; this function
/// neither repairs nor removes it.
///
/// # Errors
/// Refuses unsafe custody, an existing store, unknown kinds, entropy, I/O,
/// synchronization or engine failures. No existing store is replaced.
#[cfg(unix)]
pub fn initialize_empty(
    root: &Directory,
    kinds: &[&str],
    domains: &dyn NestedSchemas,
) -> Result<Opened, Error> {
    let mut random = File::open("/dev/urandom").map_err(unavailable)?;
    let mut bytes = [0_u8; 16];
    random.read_exact(&mut bytes).map_err(unavailable)?;
    let mut identity = String::with_capacity(32);
    for byte in bytes {
        write!(&mut identity, "{byte:02x}").map_err(unavailable)?;
    }
    initialize_with_identity(root, &identity, kinds, domains)
}

/// Refuse to create a store before any effect.
///
/// A new store counts as created once the entries of its directories are durable,
/// and this host confirms that for no directory entry.
///
/// # Errors
/// Always refuses with `durability-undeclared`.
#[cfg(windows)]
pub fn initialize_empty(
    _root: &Directory,
    _kinds: &[&str],
    _domains: &dyn NestedSchemas,
) -> Result<Opened, Error> {
    Err(undeclared_durability("request store", "directory entries"))
}

/// Create the store's objects and initial rows, then open it. On Windows only
/// fixtures reach this function, because [`initialize_empty`] refuses there; it
/// synchronizes file content and no directory entry.
#[cfg(any(unix, test))]
fn initialize_with_identity(
    root: &Directory,
    identity: &str,
    kinds: &[&str],
    domains: &dyn NestedSchemas,
) -> Result<Opened, Error> {
    checked_root(root)?;
    let rows = super::initial::initial_rows(identity, kinds, domains)?;
    let store = new_directory(root, "store")?;
    let leases = new_directory(&store, "leases")?;
    #[cfg(unix)]
    leases.sync_all().map_err(unavailable)?;
    #[cfg(windows)]
    drop(leases);
    let mut format = new_leaf(&store, "format")?;
    let format_bytes =
        serde_json::to_vec(&json!({"schema":1,"store":identity})).map_err(unavailable)?;
    format.write_all(&format_bytes).map_err(unavailable)?;
    format.sync_all().map_err(unavailable)?;
    let lock = new_leaf(&store, "commit.lock")?;
    lock.sync_all().map_err(unavailable)?;
    let data = new_leaf(&store, "data.redb")?;
    let sync_data = data.try_clone().map_err(unavailable)?;
    let db = builder()
        .create_with_backend(FileBackend::new(data))
        .map_err(unavailable)?;
    let mut write = db.begin_write().map_err(unavailable)?;
    write
        .set_durability(redb::Durability::Immediate)
        .map_err(unavailable)?;
    for (key, value) in rows {
        let mut table = write
            .open_table(TableDefinition::<&[u8], &[u8]>::new(key.table().name()))
            .map_err(unavailable)?;
        let encoded = envelope(identity, &key, &value, domains)?;
        table
            .insert(key.encode().as_slice(), encoded.as_slice())
            .map_err(unavailable)?;
    }
    write
        .open_table(TableDefinition::<&[u8], &[u8]>::new(
            Table::GatewayMembers.name(),
        ))
        .map_err(unavailable)?;
    write.commit().map_err(unavailable)?;
    drop(db);
    sync_data.sync_all().map_err(unavailable)?;
    #[cfg(unix)]
    {
        store.sync_all().map_err(unavailable)?;
        root.sync_all().map_err(unavailable)?;
    }
    open_held(&store)
}

fn checked_store(root: &Directory) -> Result<Directory, Error> {
    checked_root(root)?;
    held_directory(root, "store")
}

fn open_held(store: &Directory) -> Result<Opened, Error> {
    let identity = format_identity(store)?;
    let file = data_file(store, true)?;
    let database = builder()
        .create_with_backend(FileBackend::new(file))
        .map_err(unavailable)?;
    checked_metadata(&database, &identity)?;
    Ok(Opened {
        database,
        identity,
        store: store.try_clone().map_err(unavailable)?,
    })
}

fn checked_metadata(database: &impl ReadableDatabase, identity: &str) -> Result<(), Error> {
    super::read::observe_read("open metadata", None, |_| {
        let read = database.begin_read().map_err(unavailable)?;
        let table = read.open_table(METADATA).map_err(unavailable)?;
        for name in [
            "identity",
            "generation",
            "approval-order",
            "policy-manifest",
        ] {
            let key = Key::new(Table::Metadata, vec![super::Field::String(name.into())])
                .map_err(unavailable)?;
            let encoded = key.encode();
            let guard = table
                .get(encoded.as_slice())
                .map_err(unavailable)?
                .ok_or_else(|| unavailable(format!("{name} metadata absent")))?;
            let value = checked(
                identity,
                Table::Metadata,
                &encoded,
                guard.value(),
                &MetadataOnly,
            )
            .map_err(unavailable)?;
            if name == "identity" && value != json!({"schema":1,"store":identity}) {
                return Err(unavailable("identity metadata mismatch"));
            }
        }
        Ok(())
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::directory::hold;
    #[cfg(windows)]
    use crate::directory::tests::junction;
    #[cfg(windows)]
    use redb::StorageBackend as _;
    use std::fs::{self, OpenOptions, TryLockError};
    #[cfg(windows)]
    use std::ops::Bound;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::process::{Child, Command, Output, Stdio};
    #[cfg(unix)]
    use std::time::{Duration, Instant};

    pub struct FixtureDomains;

    impl NestedSchemas for FixtureDomains {
        fn kind(&self, name: &str) -> Option<bool> {
            match name {
                "door-before-effect" | "gateway-proposal" => Some(true),
                "permission-case" | "door-after-effect" => Some(false),
                _ => None,
            }
        }

        fn valid(&self, domain: super::super::DomainValue<'_>, value: &Value) -> bool {
            match domain {
                super::super::DomainValue::DecisionAnswer { .. }
                | super::super::DomainValue::Payload { .. }
                | super::super::DomainValue::LearnedGroup
                | super::super::DomainValue::LearnedHistory
                | super::super::DomainValue::ModeSetting
                | super::super::DomainValue::PermissionJournal
                | super::super::DomainValue::OperationDocument { .. }
                | super::super::DomainValue::OperationResult { .. } => value.is_object(),
                super::super::DomainValue::ModeSettings => value.is_array(),
            }
        }
        fn body(&self, _: &str, body: &Value) -> bool {
            body.is_object()
        }
        fn answer(&self, _: &str, _: &Value, answer: &Value) -> bool {
            answer.is_object()
        }
        fn door_class(&self, kind: &str, body: &Value) -> Option<String> {
            kind.starts_with("door-")
                .then(|| body["class"].as_str().map(str::to_owned))
                .flatten()
        }

        fn permission_escalation(
            &self,
            journal: &Value,
        ) -> Result<Option<super::super::PermissionEscalation>, crate::Error> {
            if journal["event"] != "escalated" {
                return Ok(None);
            }
            let event_id = journal["event_id"].as_str().ok_or_else(|| {
                crate::Error::new("request-store-schema", "fixture escalation ID")
            })?;
            Ok(Some(super::super::PermissionEscalation {
                event_id: event_id.to_owned(),
                canonical_request_id: crate::request_id(event_id.as_bytes()),
            }))
        }

        fn permission_followup(
            &self,
            journal: &Value,
        ) -> Result<Option<super::super::PermissionFollowup>, crate::Error> {
            let kind = match journal["event"].as_str() {
                Some("disposition") => super::super::PermissionFollowupKind::Disposition {
                    eligible: journal["eligible"].as_bool().ok_or_else(|| {
                        crate::Error::new("request-store-schema", "fixture approval eligibility")
                    })?,
                },
                Some("approval-consumed") => super::super::PermissionFollowupKind::Consumption,
                _ => return Ok(None),
            };
            let event_id = journal["event_id"]
                .as_str()
                .ok_or_else(|| crate::Error::new("request-store-schema", "fixture followup ID"))?;
            Ok(Some(super::super::PermissionFollowup {
                event_id: event_id.to_owned(),
                canonical_request_id: crate::request_id(event_id.as_bytes()),
                kind,
            }))
        }

        fn permission_correlates(
            &self,
            source: &Value,
            disposition: &Value,
            consumption: Option<&Value>,
        ) -> Result<(), crate::Error> {
            let event_id = source["event_id"].as_str();
            if event_id.is_none()
                || disposition["event_id"].as_str() != event_id
                || consumption.is_some_and(|event| event["event_id"].as_str() != event_id)
            {
                return Err(crate::Error::new(
                    "request-store-conflict",
                    "fixture permission correlation differs",
                ));
            }
            Ok(())
        }
    }

    pub fn charged_initial(current: &mut Value, body: &Value, operation: &str) -> (Value, u64) {
        let id = current["id"].as_str().expect("fixture id");
        let role = current["body"].as_str().expect("fixture body role");
        let key = Key::new(
            Table::Requests,
            vec![super::super::Field::String(id.into())],
        )
        .expect("current key");
        let body_key = Key::new(
            Table::Payloads,
            vec![
                super::super::Field::String(id.into()),
                super::super::Field::String(role.into()),
            ],
        )
        .expect("body key");
        let history_key = Key::new(
            Table::History,
            vec![
                super::super::Field::String(id.into()),
                super::super::Field::Unsigned(0),
            ],
        )
        .expect("history key");
        let event =
            json!({"operation_id":operation,"previous":null,"current":current,"journal":null});
        let charge = super::super::entry_charge(&key, current).expect("current charge")
            + super::super::entry_charge(&body_key, body).expect("body charge")
            + super::super::entry_charge(&history_key, &event).expect("history charge");
        current["logical_bytes"] = json!(charge);
        (
            json!({"operation_id":operation,"previous":null,"current":current,"journal":null}),
            charge,
        )
    }

    pub fn fixture(root: &Path) {
        let held = hold(root).expect("fixture root descriptor");
        let identity = "00000000000000000000000000000000";
        initialize_with_identity(
            &held,
            identity,
            &[
                "gateway-proposal",
                "permission-case",
                "door-before-effect",
                "door-after-effect",
            ],
            &FixtureDomains,
        )
        .expect("fixture initialized store");
    }

    /// ´test:unit:empty-store-initializer-creates-checked-state-once´
    #[cfg(unix)]
    #[test]
    fn empty_store_initializer_creates_checked_state_once() {
        let temp = tempfile::tempdir().expect("fixture root");
        let root = hold(temp.path()).expect("root descriptor");
        assert!(initialize_empty(&root, &["unknown-kind"], &FixtureDomains).is_err());
        assert!(!temp.path().join("store").exists());
        let kinds = ["permission-case"];
        let opened = initialize_empty(&root, &kinds, &FixtureDomains).expect("new store");
        let identity = opened.identity().to_owned();
        assert!(hex(&identity, 32));
        assert_eq!(opened.generation(), Ok(0));
        drop(opened);
        assert_eq!(
            open(&root).expect("ordinary checked open").identity(),
            identity
        );
        assert_eq!(
            fs::read_to_string(temp.path().join("store/format")).expect("format"),
            format!("{{\"schema\":1,\"store\":\"{identity}\"}}")
        );
        for (name, mode) in [
            ("store", 0o700),
            ("store/leases", 0o700),
            ("store/format", 0o600),
            ("store/commit.lock", 0o600),
            ("store/data.redb", 0o600),
        ] {
            assert_eq!(
                fs::metadata(temp.path().join(name))
                    .expect("created object")
                    .permissions()
                    .mode()
                    & 0o7777,
                mode,
                "{name} custody mode"
            );
        }
        let error = initialize_empty(&root, &kinds, &FixtureDomains)
            .err()
            .expect("occupied store refuses");
        assert_eq!(error.class, "request-store-unavailable");
        assert_eq!(error.detail, "store already exists");
        assert_eq!(open(&root).expect("store retained").identity(), identity);
    }

    /// ´test:unit:partial-store-initialization-refuses-without-replacement´
    #[cfg(unix)]
    #[test]
    fn partial_store_initialization_refuses_without_replacement() {
        let temp = tempfile::tempdir().expect("fixture root");
        let partial = temp.path().join("store");
        fs::create_dir(&partial).expect("interrupted store directory");
        fs::write(partial.join("sentinel"), b"prior bytes").expect("prior partial bytes");
        let root = hold(temp.path()).expect("root descriptor");
        let error = initialize_empty(&root, &["permission-case"], &FixtureDomains)
            .err()
            .expect("partial store refuses creation");
        assert_eq!(error.class, "request-store-unavailable");
        assert_eq!(error.detail, "store already exists");
        assert!(
            open(&root).is_err(),
            "ordinary open cannot repair a partial store"
        );
        assert_eq!(
            fs::read(partial.join("sentinel")).expect("partial bytes retained"),
            b"prior bytes"
        );
        assert!(!partial.join("format").exists());
        assert!(!partial.join("data.redb").exists());
    }

    /// ´test:unit:ordinary-open-of-absent-store-creates-nothing´
    #[test]
    fn ordinary_open_of_absent_store_creates_nothing() {
        let temp = tempfile::tempdir().expect("fixture root");
        let root = hold(temp.path()).expect("root descriptor");
        assert!(open(&root).is_err());
        assert!(!temp.path().join("store").exists());
    }

    /// ´test:unit:read-only-opening-sees-a-peer-commit-without-write-authority´
    #[test]
    fn read_only_opening_sees_a_peer_commit_without_write_authority() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let reader = open_read_only(&root).expect("read-only participant");
        assert_eq!(reader.generation(), Ok(0));
        let held = reader.database.begin_read().expect("held read snapshot");
        let writer = open(&root).expect("writing participant");
        let next = json!({"phase":"incomplete","run":"run","reason":"repair","rollback":"not-required","at_unix_ns":1});
        let mut mutation = writer.begin_mutation(&MetadataOnly).expect("write lock");
        mutation
            .set_attempt("incomplete", &Value::Null, &next)
            .expect("attempt");
        assert_eq!(mutation.commit(), Ok(1));
        let generation = Key::new(
            Table::Metadata,
            vec![super::super::Field::String("generation".into())],
        )
        .expect("generation key");
        let table = held.open_table(METADATA).expect("held metadata");
        let encoded = generation.encode();
        let old = table
            .get(encoded.as_slice())
            .expect("held generation")
            .expect("present");
        assert_eq!(
            checked(
                &reader.identity,
                Table::Metadata,
                &encoded,
                old.value(),
                &MetadataOnly
            ),
            Ok(json!(0))
        );
        drop(old);
        drop(table);
        drop(held);
        assert_eq!(reader.generation(), Ok(1));
    }

    /// ´test:unit:read-only-open-refuses-interrupted-write-needing-recovery´
    #[test]
    fn read_only_open_refuses_interrupted_write_needing_recovery() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let stderr_path = temp.path().join("fixture-child.stderr");
        let stderr = File::create(&stderr_path).expect("fixture child stderr file");
        let mut child = spawn_peer_with_stdio(
            temp.path(),
            "leave-unfinished-write",
            Stdio::null(),
            Stdio::from(stderr),
        );
        wait_for_ready(
            &mut child,
            temp.path(),
            &stderr_path,
            Duration::from_secs(60),
        );
        child.kill().expect("stop before cleanup");
        assert!(!child.wait().expect("stopped child").success());
        let root = hold(temp.path()).expect("root descriptor");
        let error = open_read_only(&root)
            .err()
            .expect("read-only opening cannot repair an interrupted write");
        assert_eq!(error.class, "request-store-unavailable");
        assert!(
            error.detail.to_ascii_lowercase().contains("repair"),
            "recovery refusal must name the repair: {error}"
        );
    }

    /// ´test:unit:commit-lock-deadline-refuses-before-write-transaction´
    #[test]
    fn commit_lock_deadline_refuses_before_write_transaction() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let writer = open(&root).expect("writer");
        let held = File::open(temp.path().join("store/commit.lock")).expect("lock descriptor");
        held.lock().expect("held application lock");
        let mut checks = 0;
        let mut waits = Vec::new();
        let poll_interval = Duration::from_millis(7);
        let error = writer
            .begin_mutation_with_deadline(
                &FixtureDomains,
                Instant::now() + Duration::from_secs(5),
                poll_interval,
                |_| {
                    checks += 1;
                    checks >= 3
                },
                |duration| waits.push(duration),
            )
            .err()
            .expect("expired contention refuses");
        assert_eq!(error.class, "request-store-unavailable");
        assert_eq!(error.detail, "commit lock deadline");
        assert_eq!(checks, 3);
        assert_eq!(waits, [poll_interval]);
        drop(held);
        #[cfg(unix)]
        let invalid = writer.begin_mutation_until(
            &FixtureDomains,
            Instant::now() + Duration::from_secs(5),
            Duration::ZERO,
        );
        // The public entry refuses undeclared durability first on this host.
        #[cfg(windows)]
        let invalid = writer.begin_mutation_with_deadline(
            &FixtureDomains,
            Instant::now() + Duration::from_secs(5),
            Duration::ZERO,
            |_| false,
            |_| {},
        );
        let invalid = invalid.err().expect("zero polling interval refuses");
        assert_eq!(
            invalid.detail,
            "commit lock polling interval must be nonzero"
        );
        assert_eq!(writer.generation(), Ok(0));
    }

    /// Lock the header of a fixture store as a writing engine does.
    #[cfg(windows)]
    fn locked_header(root: &Path) -> FileBackend {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("store/data.redb"))
            .expect("peer data file");
        let peer = FileBackend::new(file);
        let locked = peer.try_lock_range(Bound::Included(0), Bound::Excluded(HEADER_BYTES));
        assert!(locked.expect("header lock"), "free header");
        peer
    }

    /// ´test:unit:windows-open-waits-while-a-peer-writes-the-header´
    #[cfg(windows)]
    #[test]
    fn windows_open_waits_while_a_peer_writes_the_header() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        for read_only in [false, true] {
            let peer = locked_header(temp.path());
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    peer.close().expect("header release");
                });
                let generation = if read_only {
                    open_read_only(&root).and_then(|opened| opened.generation())
                } else {
                    open(&root).and_then(|opened| opened.generation())
                };
                assert_eq!(generation, Ok(0));
            });
        }
    }

    /// ´test:unit:windows-header-wait-ends-with-a-named-refusal´
    #[cfg(windows)]
    #[test]
    fn windows_header_wait_ends_with_a_named_refusal() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let peer = locked_header(temp.path());
        let file = File::open(temp.path().join("store/data.redb")).expect("data file");
        let mut header = [0_u8; 9];
        let wait = Duration::from_millis(60);
        let error = read_header_within(&file, &mut header, wait).expect_err("lasting header lock");
        assert_eq!(error.class, "request-store-unavailable");
        assert_eq!(error.detail, "database header stayed locked");
        peer.close().expect("header release");
        read_header_within(&file, &mut header, Duration::ZERO).expect("released header");
        assert_eq!(header, HEADER);
    }

    fn spawn_peer(root: &Path, action: &str) -> Child {
        spawn_peer_with_stdio(root, action, Stdio::piped(), Stdio::piped())
    }

    fn spawn_peer_with_stdio(root: &Path, action: &str, stdout: Stdio, stderr: Stdio) -> Child {
        let mut command = Command::new(std::env::current_exe().expect("request-core test image"));
        command
            .arg("--exact")
            .arg("serial::open::tests::independent_process_child")
            .arg("--nocapture")
            .env("REQUEST_CORE_PEER_ROOT", root)
            .env("REQUEST_CORE_PEER_ACTION", action)
            .stdout(stdout)
            .stderr(stderr);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("RUST_TEST_") {
                command.env_remove(key);
            }
        }
        command.spawn().expect("peer test image")
    }

    fn wait_for_ready(child: &mut Child, root: &Path, stderr_path: &Path, limit: Duration) {
        let marker = root.join("recovery-ready");
        let deadline = Instant::now() + limit;
        loop {
            if fs::read(&marker).is_ok_and(|bytes| bytes == b"ready") {
                return;
            }
            let before_stop = child.try_wait().expect("fixture child state");
            if before_stop.is_some() || Instant::now() >= deadline {
                if before_stop.is_none() {
                    child.kill().expect("stop stalled fixture child");
                }
                let after_stop = child.wait().expect("reap fixture child");
                let stderr = fs::read_to_string(stderr_path).expect("fixture child stderr");
                let marker_state = fs::read(&marker);
                panic!(
                    "fixture child did not publish readiness; before stop: {before_stop:?}; after stop: {after_stop}; marker: {marker_state:?}; stderr: {stderr}"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn fixture_stage(stage: &str) {
        writeln!(std::io::stderr(), "fixture stage: {stage}").expect("fixture stage output");
    }

    pub fn peer(root: &Path, action: &str) -> Output {
        let output = spawn_peer(root, action)
            .wait_with_output()
            .expect("peer output");
        let marker = format!("REQUEST_CORE_PEER_COMPLETED:{action}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(&marker),
            "the child ran nothing or did not complete {action}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// ´test:unit:independent-process-child´
    #[test]
    fn independent_process_child() {
        let Some(root_path) = std::env::var_os("REQUEST_CORE_PEER_ROOT") else {
            return;
        };
        let action = std::env::var("REQUEST_CORE_PEER_ACTION").expect("peer action");
        let root_path = Path::new(&root_path);
        if action == "leave-unfinished-write" {
            fixture_stage("opening root");
        }
        let root = hold(root_path).expect("independent root descriptor");
        match action.as_str() {
            "read-diagnostics" => super::super::read::tests::capture_read_diagnostics(&root),
            "read-no-false-deadline" => {
                super::super::read::tests::capture_no_false_deadline();
            }
            "leave-unfinished-write" => {
                fixture_stage("opening writable store");
                let writer = open(&root).expect("independent writer");
                fixture_stage("beginning write");
                let write = writer.database.begin_write().expect("unfinished write");
                fixture_stage("opening metadata table");
                let mut table = write.open_table(METADATA).expect("metadata table");
                fixture_stage("inserting metadata row");
                table
                    .insert(b"unfinished".as_slice(), b"pending".as_slice())
                    .expect("unfinished row");
                fixture_stage("signaling readiness");
                fs::write(root_path.join("recovery-ready"), b"ready").expect("ready marker");
                std::thread::park();
            }
            "write" => {
                let attempt = File::open(root_path.join("store/commit.lock"))
                    .expect("independent lock descriptor")
                    .try_lock();
                assert!(
                    matches!(attempt, Err(TryLockError::WouldBlock)),
                    "other process must hold commit lock"
                );
                fs::write(root_path.join("peer-ready"), b"busy").expect("ready marker");
                let before = open_read_only(&root).expect("independent reader before commit");
                assert_eq!(before.generation(), Ok(0));
                drop(before);
                let writer = open(&root).expect("independent writable open");
                let next = json!({"phase":"incomplete","run":"run","reason":"repair","rollback":"not-required","at_unix_ns":1});
                let mut mutation = writer
                    .begin_mutation(&MetadataOnly)
                    .expect("serialized write");
                mutation
                    .set_attempt("incomplete", &Value::Null, &next)
                    .expect("attempt");
                assert_eq!(mutation.commit(), Ok(1));
                let after = open_read_only(&root).expect("independent reader after commit");
                assert_eq!(after.generation(), Ok(1));
            }
            "refuse-lock" => {
                let writer = open(&root).expect("independent writable open");
                let error = writer
                    .begin_mutation(&MetadataOnly)
                    .err()
                    .expect("replaced lock name refuses");
                assert_eq!(error.class, "request-store-unavailable");
            }
            "refuse-damage" => {
                let error = open_read_only(&root)
                    .err()
                    .expect("damaged metadata refuses independent open");
                assert_eq!(error.class, "request-store-unavailable");
                assert!(error.detail.contains("checksum"));
            }
            _ => panic!("unknown peer action"),
        }
        writeln!(std::io::stdout(), "REQUEST_CORE_PEER_COMPLETED:{action}")
            .expect("peer completion output");
    }

    /// ´test:unit:independent-processes-serialize-and-refuse-damage´
    #[test]
    fn independent_processes_serialize_and_refuse_damage() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let reader = open_read_only(&root).expect("read-only participant");
        let old_view = reader.database.begin_read().expect("held old snapshot");
        let writer = open(&root).expect("writing participant");
        let held = writer
            .begin_mutation(&MetadataOnly)
            .expect("first process lock");
        let lock_path = temp.path().join("store/commit.lock");
        let identity_of_lock =
            || transaction::file_identity(&File::open(&lock_path).expect("lock file"));
        let lock_identity = identity_of_lock().expect("lock identity");
        let mut child = spawn_peer(temp.path(), "write");
        // The separate child must report the kernel's busy-lock result before the
        // parent releases its transaction. The deadline only bounds a broken fixture.
        let due = Instant::now() + Duration::from_secs(5);
        while !temp.path().join("peer-ready").exists() {
            assert!(
                child.try_wait().expect("peer state").is_none(),
                "peer exited before lock evidence"
            );
            assert!(Instant::now() < due, "peer did not reach the lock");
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(held);
        let output = child.wait_with_output().expect("peer output");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(identity_of_lock(), Ok(lock_identity));
        let key = Key::new(
            Table::Metadata,
            vec![super::super::Field::String("generation".into())],
        )
        .expect("generation key");
        let table = old_view.open_table(METADATA).expect("old metadata");
        let encoded = key.encode();
        let old = table
            .get(encoded.as_slice())
            .expect("old generation")
            .expect("present");
        assert_eq!(
            checked(
                &reader.identity,
                Table::Metadata,
                &encoded,
                old.value(),
                &MetadataOnly
            ),
            Ok(json!(0))
        );
        drop(old);
        drop(table);
        drop(old_view);
        assert_eq!(reader.generation(), Ok(1));

        fs::rename(&lock_path, temp.path().join("store/saved.lock")).expect("move lock");
        #[cfg(unix)]
        symlink("saved.lock", &lock_path).expect("replace with link");
        #[cfg(windows)]
        junction(&temp.path().join("store"), "commit.lock", "leases");
        let output = peer(temp.path(), "refuse-lock");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        #[cfg(unix)]
        fs::remove_file(&lock_path).expect("remove link");
        #[cfg(windows)]
        fs::remove_dir(&lock_path).expect("remove link");
        fs::rename(temp.path().join("store/saved.lock"), &lock_path).expect("restore lock");

        let raw = writer
            .database
            .begin_write()
            .expect("test-only damage transaction");
        {
            let mut table = raw.open_table(METADATA).expect("metadata table");
            let mut stored = table
                .get(encoded.as_slice())
                .expect("generation")
                .expect("present")
                .value()
                .to_vec();
            *stored.last_mut().expect("generation byte") = b'2';
            table
                .insert(encoded.as_slice(), stored.as_slice())
                .expect("test-only alteration");
        }
        raw.commit().expect("damage fixture");
        let output = peer(temp.path(), "refuse-damage");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// ´test:unit:ordinary-open-checks-custody-and-metadata´
    #[cfg(unix)]
    #[test]
    fn ordinary_open_checks_custody_and_metadata() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let opened = open(&root).expect("valid fixture");
        assert_eq!(opened.identity(), "00000000000000000000000000000000");
        assert_eq!(opened.generation().expect("checked generation"), 0);
        drop(opened);
        let data = temp.path().join("store/data.redb");
        fs::set_permissions(&data, fs::Permissions::from_mode(0o644)).expect("wrong mode");
        assert!(open(&root).is_err());
        fs::set_permissions(&data, fs::Permissions::from_mode(0o600)).expect("restore mode");
        fs::hard_link(&data, temp.path().join("store/extra")).expect("extra link");
        assert!(open(&root).is_err());
        fs::remove_file(temp.path().join("store/extra")).expect("remove link");
        fs::remove_file(&data).expect("remove data");
        symlink("format", &data).expect("symlink");
        assert!(open(&root).is_err());
        fs::remove_file(&data).expect("remove link");
        assert!(open(&root).is_err());
        fs::write(&data, b"redb").expect("truncated file");
        fs::set_permissions(&data, fs::Permissions::from_mode(0o600)).expect("truncated mode");
        assert!(open(&root).is_err());
        fs::write(
            &data,
            vec![0; usize::try_from(HEADER_BYTES).expect("header size")],
        )
        .expect("wrong header");
        assert!(open(&root).is_err());
        fs::remove_file(&data).expect("remove truncated");
        fs::create_dir(&data).expect("nonregular entry");
        assert!(open(&root).is_err());
    }

    /// ´test:unit:format-length-refuses-before-json-decoding´
    #[test]
    fn format_length_refuses_before_json_decoding() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let format = temp.path().join("store/format");
        let original = fs::read(&format).expect("format bytes");
        for bytes in [
            original[..54].to_vec(),
            [original.as_slice(), b"\n"].concat(),
        ] {
            fs::write(&format, bytes).expect("changed format");
            let root = hold(temp.path()).expect("root descriptor");
            let error = open(&root).err().expect("wrong format length");
            assert!(error.detail.contains("format length"));
        }
    }

    /// ´test:unit:checked-attempt-batch-aborts-before-commit´
    #[test]
    fn checked_attempt_batch_aborts_before_commit() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let opened = open(&root).expect("fixture open");
        let attempt_key = Key::new(
            Table::Policy,
            vec![
                super::super::Field::String("attempt".into()),
                super::super::Field::String("incomplete".into()),
                super::super::Field::String(String::new()),
            ],
        )
        .expect("attempt key");
        let next = json!({"phase":"incomplete","run":"run","reason":"repair","rollback":"not-required","at_unix_ns":1});
        let invalid = json!({"phase":"incomplete","run":null,"reason":"repair","rollback":"not-required","at_unix_ns":1});
        {
            let mut mutation = opened.begin_mutation(&MetadataOnly).expect("write lock");
            mutation
                .set_attempt("incomplete", &Value::Null, &next)
                .expect("first change");
            assert!(mutation.set_attempt("incomplete", &next, &invalid).is_err());
            assert!(mutation.commit().is_err());
        }
        assert_eq!(opened.generation().expect("unchanged generation"), 0);
        assert_eq!(
            opened
                .row(&attempt_key, &MetadataOnly)
                .expect("checked row"),
            Some(Value::Null)
        );
        let mut mutation = opened.begin_mutation(&MetadataOnly).expect("write lock");
        mutation
            .set_attempt("incomplete", &Value::Null, &next)
            .expect("attempt transition");
        assert_eq!(mutation.commit().expect("durable attempt"), 1);
        assert_eq!(opened.row(&attempt_key, &MetadataOnly), Ok(Some(next)));
        assert_eq!(opened.generation(), Ok(1));
    }

    /// ´test:unit:phase-attempts-are-loop-wide-and-independent´
    #[allow(clippy::too_many_lines)] // Four phase rows and the invalid combinations share one store.
    #[test]
    fn phase_attempts_are_loop_wide_and_independent() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let opened = open(&root).expect("fixture open");
        let phases = ["withdrawn", "withdrawal-failed", "repaired", "incomplete"];
        let mut write = opened.begin_mutation(&FixtureDomains).expect("write lock");
        for phase in phases {
            let (run, rollback) = if phase == "repaired" {
                (Value::Null, Value::Null)
            } else if phase == "incomplete" {
                (json!("run-a"), json!("not-required"))
            } else {
                (json!("run-a"), json!("completed"))
            };
            let next = json!({"phase":phase,"run":run,"reason":"fixture","rollback":rollback,"at_unix_ns":1});
            write
                .set_attempt(phase, &Value::Null, &next)
                .expect("independent phase");
        }
        assert_eq!(write.commit(), Ok(1));
        let incomplete = Key::new(
            Table::Policy,
            vec![
                super::super::Field::String("attempt".into()),
                super::super::Field::String("incomplete".into()),
                super::super::Field::String(String::new()),
            ],
        )
        .expect("incomplete key");
        let before = opened
            .row(&incomplete, &FixtureDomains)
            .expect("checked status row")
            .expect("initialized row");
        assert_eq!(before["run"], "run-a");
        let mut next = before.clone();
        next["run"] = json!("run-b");
        let mut write = opened.begin_mutation(&FixtureDomains).expect("write lock");
        write
            .set_attempt("incomplete", &before, &next)
            .expect("replace phase across runs");
        assert_eq!(write.commit(), Ok(2));
        assert_eq!(
            opened.row(&incomplete, &FixtureDomains),
            Ok(Some(next.clone()))
        );
        let mut wrong = next.clone();
        wrong["phase"] = json!("withdrawn");
        let mut write = opened.begin_mutation(&FixtureDomains).expect("write lock");
        assert!(write.set_attempt("incomplete", &next, &wrong).is_err());
        assert!(write.commit().is_err());
        assert_eq!(opened.row(&incomplete, &FixtureDomains), Ok(Some(next)));
        for (phase, run, rollback) in [
            ("repaired", json!("run-b"), Value::Null),
            ("withdrawn", Value::Null, json!("completed")),
        ] {
            let key = Key::new(
                Table::Policy,
                vec![
                    super::super::Field::String("attempt".into()),
                    super::super::Field::String(phase.into()),
                    super::super::Field::String(String::new()),
                ],
            )
            .expect("phase key");
            let prior = opened
                .row(&key, &FixtureDomains)
                .expect("checked phase")
                .expect("initialized phase");
            let invalid = json!({"phase":phase,"run":run,"reason":"fixture","rollback":rollback,"at_unix_ns":2});
            let mut write = opened.begin_mutation(&FixtureDomains).expect("write lock");
            assert!(write.set_attempt(phase, &prior, &invalid).is_err());
            assert!(write.commit().is_err());
            assert_eq!(opened.row(&key, &FixtureDomains), Ok(Some(prior)));
        }
    }

    /// ´test:unit:checked-row-refuses-valid-change-with-stale-checksum´
    #[test]
    fn checked_row_refuses_valid_change_with_stale_checksum() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let opened = open(&root).expect("fixture open");
        let key = Key::new(
            Table::Policy,
            vec![
                super::super::Field::String("attempt".into()),
                super::super::Field::String("incomplete".into()),
                super::super::Field::String(String::new()),
            ],
        )
        .expect("attempt key");
        let value = json!({"phase":"incomplete","run":"run","reason":"repair","rollback":"not-required","at_unix_ns":1});
        let mut mutation = opened.begin_mutation(&MetadataOnly).expect("write lock");
        mutation
            .set_attempt("incomplete", &Value::Null, &value)
            .expect("valid attempt");
        mutation.commit().expect("durable attempt");

        let write = opened.database.begin_write().expect("raw test write");
        {
            let mut table = write
                .open_table(TableDefinition::<&[u8], &[u8]>::new("policy"))
                .expect("policy table");
            let encoded = key.encode();
            let mut bytes = table
                .get(encoded.as_slice())
                .expect("read stored attempt")
                .expect("attempt row")
                .value()
                .to_vec();
            let offset = bytes
                .windows(6)
                .position(|window| window == b"repair")
                .expect("reason bytes");
            bytes[offset..offset + 6].copy_from_slice(b"review");
            table
                .insert(encoded.as_slice(), bytes.as_slice())
                .expect("test-only alteration");
        }
        write.commit().expect("test-only commit");
        let failure = opened
            .row(&key, &MetadataOnly)
            .expect_err("stale checksum refuses schema-valid value");
        assert_eq!(failure.class, "request-store-integrity");
    }

    /// ´test:unit:membership-and-counter-change-refuses-without-request´
    #[test]
    fn membership_and_counter_change_refuses_without_request() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let opened = open(&root).expect("fixture open");
        let id = "0".repeat(64);
        let mut current = json!({
            "id":id,"kind":"permission-case","worker":"actor","run":"run","filed_ns":1,
            "state":"filed","waiter_gone":false,"body":"body/0","decision":null,
            "decision_state":null,"review":null,"service_claim":null,"service_result":null,
            "history_tip":0,"logical_bytes":0,
        });
        let body = json!({});
        let (history, charge) = charged_initial(&mut current, &body, &"1".repeat(32));
        let mut setup = opened.begin_mutation(&FixtureDomains).expect("setup lock");
        setup.add_payload(&id, "body/0", &body).expect("body");
        setup.set_current(&id, None, &current).expect("current");
        setup.append_history(&id, 0, &history).expect("history");
        setup
            .set_pending("permission-case", "filed", 1, &id, true)
            .expect("pending");
        setup.add_run_member("run", &id).expect("run member");
        setup
            .set_run("run", None, &json!({"state":"live","custody":".launch-run","live":1,"pending":1,"corrections":0,"unpublished":0,"logical_bytes":charge}))
            .expect("run charge");
        assert_eq!(
            setup.adjust_kind_count("permission-case", "filed", 1),
            Ok(1)
        );
        assert_eq!(setup.commit(), Ok(1));
        let member = Key::new(
            Table::ShapeMembers,
            vec![
                super::super::Field::String("class".into()),
                super::super::Field::String("operation".into()),
                super::super::Field::String("shape".into()),
                super::super::Field::String(id),
            ],
        )
        .expect("membership key");
        let count = Key::new(
            Table::Policy,
            vec![
                super::super::Field::String("counts".into()),
                super::super::Field::String("permission-case".into()),
                super::super::Field::String("filed".into()),
            ],
        )
        .expect("count key");
        let mut mutation = opened.begin_mutation(&FixtureDomains).expect("write lock");
        mutation
            .replace(&member, None, Some(&Value::Null))
            .expect("insert membership");
        mutation
            .replace(&count, Some(&json!(1)), Some(&json!(0)))
            .expect("decrement count");
        assert_eq!(
            mutation
                .commit()
                .expect_err("counter needs a request change")
                .detail,
            "kind and state counter differs from changed requests"
        );
        assert_eq!(opened.row(&member, &FixtureDomains), Ok(None));
        assert_eq!(opened.row(&count, &FixtureDomains), Ok(Some(json!(1))));
        assert_eq!(opened.generation(), Ok(1));
    }

    /// ´test:unit:required-metadata-checksum-refuses-open´
    #[test]
    fn required_metadata_checksum_refuses_open() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let data = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.path().join("store/data.redb"))
            .expect("fixture data");
        let db = builder()
            .create_with_backend(FileBackend::new(data))
            .expect("fixture database");
        let mut write = db.begin_write().expect("fixture write");
        write
            .set_durability(redb::Durability::Immediate)
            .expect("fixture durability");
        {
            let mut table = write.open_table(METADATA).expect("fixture metadata");
            let key = Key::new(
                Table::Metadata,
                vec![super::super::Field::String("generation".into())],
            )
            .expect("generation key");
            let encoded = key.encode();
            let mut stored = table
                .get(encoded.as_slice())
                .expect("read generation")
                .expect("generation row")
                .value()
                .to_vec();
            *stored.last_mut().expect("generation byte") = b'1';
            table
                .insert(encoded.as_slice(), stored.as_slice())
                .expect("stale checksum row");
        }
        write.commit().expect("fixture commit");
        drop(db);
        let root = hold(temp.path()).expect("root descriptor");
        assert_eq!(
            open(&root).err().expect("refused required metadata").class,
            "request-store-unavailable"
        );
    }

    /// ´test:unit:held-store-directory-does-not-follow-replacement´
    #[cfg(unix)]
    #[test]
    fn held_store_directory_does_not_follow_replacement() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("root descriptor");
        let held = held_directory(&root, "store").expect("held store");
        fs::rename(temp.path().join("store"), temp.path().join("saved")).expect("rename store");
        fs::create_dir(temp.path().join("store")).expect("replacement");
        let marker = temp.path().join("store/data.redb");
        fs::write(&marker, b"replacement").expect("marker");
        let opened = open_held(&held).expect("original descriptor");
        assert_eq!(opened.generation().expect("original metadata"), 0);
        assert_eq!(
            fs::read(&marker).expect("replacement remains"),
            b"replacement"
        );
    }

    /// ´test:unit:windows-store-creation-refuses-undeclared-durability´
    #[cfg(windows)]
    #[test]
    fn windows_store_creation_refuses_undeclared_durability() {
        let temp = tempfile::tempdir().expect("fixture root");
        let root = hold(temp.path()).expect("held root");
        assert_eq!(
            initialize_empty(&root, &["permission-case"], &FixtureDomains)
                .err()
                .expect("creation refusal")
                .to_string(),
            "durability-undeclared: request store requires a declared durability for directory entries"
        );
        assert_eq!(fs::read_dir(temp.path()).expect("entries").count(), 0);
    }

    /// ´test:unit:windows-store-fixture-keeps-an-existing-store´
    #[cfg(windows)]
    #[test]
    fn windows_store_fixture_keeps_an_existing_store() {
        let temp = tempfile::tempdir().expect("fixture root");
        let partial = temp.path().join("store");
        fs::create_dir(&partial).expect("interrupted store directory");
        fs::write(partial.join("sentinel"), b"prior bytes").expect("prior partial bytes");
        let root = hold(temp.path()).expect("held root");
        let error = initialize_with_identity(&root, &"0".repeat(32), &[], &FixtureDomains)
            .err()
            .expect("partial store refuses creation");
        assert_eq!(error.detail, "store already exists");
        assert!(open(&root).is_err());
        assert_eq!(fs::read_dir(&partial).expect("entries").count(), 1);
    }

    /// ´test:unit:windows-store-open-checks-rule-links-and-content´
    #[cfg(windows)]
    #[test]
    fn windows_store_open_checks_rule_links_and_content() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("held root");
        assert_eq!(open(&root).expect("valid fixture").generation(), Ok(0));
        let store = temp.path().join("store");
        let data = store.join("data.redb");
        let saved = store.join("saved");
        let refusal = |expected: &str| {
            for error in [open(&root).err(), open_read_only(&root).err()] {
                let error = error.expect("refused store");
                assert_eq!(error.class, "request-store-unavailable");
                assert!(error.detail.contains(expected), "{error}");
            }
        };
        fs::hard_link(&data, store.join("extra")).expect("second name");
        refusal("custody differs");
        fs::remove_file(store.join("extra")).expect("remove second name");
        fs::rename(&data, &saved).expect("move data");
        refusal("is absent");
        // The same bytes under the rule that the directory passes on.
        fs::write(&data, fs::read(&saved).expect("data bytes")).expect("inherited rule");
        refusal("custody differs");
        fs::remove_file(&data).expect("remove copy");
        junction(&store, "data.redb", "leases");
        refusal("is a link");
        fs::remove_dir(&data).expect("remove link");
        fs::create_dir(&data).expect("nonregular entry");
        refusal("a file where a directory is required, or the reverse");
        fs::remove_dir(&data).expect("remove directory");
        fs::rename(&saved, &data).expect("restore data");
        assert_eq!(open(&root).expect("restored store").generation(), Ok(0));
        fs::write(&data, vec![0; 512]).expect("wrong header");
        refusal("database header");
        fs::write(&data, b"redb").expect("truncated file");
        refusal("database header truncated");
    }

    /// ´test:unit:windows-store-refuses-a-linked-store-directory´
    #[cfg(windows)]
    #[test]
    fn windows_store_refuses_a_linked_store_directory() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("held root");
        fs::rename(temp.path().join("store"), temp.path().join("saved")).expect("move store");
        junction(temp.path(), "store", "saved");
        assert!(temp.path().join("store/data.redb").is_file());
        let error = open(&root).err().expect("linked store");
        assert!(error.detail.contains("is a link"), "{error}");
    }

    /// ´test:unit:windows-store-presence-separates-absence-from-damage´
    #[cfg(windows)]
    #[test]
    fn windows_store_presence_separates_absence_from_damage() {
        let temp = tempfile::tempdir().expect("fixture root");
        let root = hold(temp.path()).expect("held root");
        assert_eq!(store_present(&root), Ok(false));
        let store = temp.path().join("store");
        fs::write(&store, b"no directory").expect("nonregular store");
        assert!(store_present(&root).is_err());
        fs::remove_file(&store).expect("remove file");
        fixture(temp.path());
        assert_eq!(store_present(&root), Ok(true));
        fs::rename(&store, temp.path().join("saved")).expect("move store");
        junction(temp.path(), "store", "saved");
        let error = store_present(&root).expect_err("linked store");
        assert!(error.detail.contains("is a link"), "{error}");
    }

    /// ´test:unit:windows-store-directory-refuses-another-writer´
    #[cfg(windows)]
    #[test]
    fn windows_store_directory_refuses_another_writer() {
        use superloop_cli_common::platform::access::{AccessEntry, Reach, Rights, grant, revoke};
        use superloop_cli_common::platform::identity::Role;

        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("held root");
        for (name, refusal) in [
            ("", "registered root custody"),
            ("store", "store directory custody differs"),
        ] {
            let path = fs::canonicalize(temp.path().join(name)).expect("resolved path");
            let managed =
                superloop_cli_common::platform::dir::Dir::open_root_with(&path, Access::Manage)
                    .expect("managed directory");
            let entry = |rights| AccessEntry {
                principal: Principal::for_role("alpha", Role::Workers).expect("worker"),
                rights,
                reach: Reach::Object,
            };
            let reader = grant(managed.as_handle(), entry(Rights::Read)).expect("reader");
            open(&root).expect("a reader replaces nothing");
            revoke(managed.as_handle(), &reader).expect("withdrawn reader");
            let writer = grant(managed.as_handle(), entry(Rights::Modify)).expect("writer");
            let error = open(&root).err().expect("another writer");
            assert!(error.detail.contains(refusal), "{error}");
            revoke(managed.as_handle(), &writer).expect("withdrawn writer");
            open(&root).expect("restored rule");
        }
    }

    /// ´test:unit:windows-held-store-directory-refuses-replacement´
    #[cfg(windows)]
    #[test]
    fn windows_held_store_directory_refuses_replacement() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("held root");
        let opened = open(&root).expect("held store");
        let (store, saved) = (temp.path().join("store"), temp.path().join("saved"));
        assert!(fs::rename(&store, &saved).is_err());
        assert_eq!(opened.generation(), Ok(0));
        drop(opened);
        fs::rename(&store, &saved).expect("released store");
    }

    /// ´test:unit:windows-public-mutation-refuses-undeclared-durability´
    #[cfg(windows)]
    #[test]
    fn windows_public_mutation_refuses_undeclared_durability() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("held root");
        let writer = open(&root).expect("writer");
        // The refusal precedes the lock, so its absence goes unnoticed.
        fs::remove_file(temp.path().join("store/commit.lock")).expect("remove lock");
        assert_eq!(
            writer
                .begin_mutation_until(
                    &FixtureDomains,
                    Instant::now() + Duration::from_secs(5),
                    Duration::from_millis(1),
                )
                .err()
                .expect("mutation refusal")
                .to_string(),
            "durability-undeclared: request store mutation requires a declared durability for the data file"
        );
        assert_eq!(writer.generation(), Ok(0));
    }

    /// ´test:unit:windows-mutation-refuses-a-lock-with-an-inherited-rule´
    #[cfg(windows)]
    #[test]
    fn windows_mutation_refuses_a_lock_with_an_inherited_rule() {
        let temp = tempfile::tempdir().expect("fixture root");
        fixture(temp.path());
        let root = hold(temp.path()).expect("held root");
        let writer = open(&root).expect("writer");
        drop(
            writer
                .begin_mutation(&FixtureDomains)
                .expect("private lock"),
        );
        let lock = temp.path().join("store/commit.lock");
        fs::remove_file(&lock).expect("remove lock");
        let refusal = |expected: &str| {
            let error = writer
                .begin_mutation(&FixtureDomains)
                .err()
                .expect("refused lock");
            assert!(error.detail.contains(expected), "{error}");
        };
        refusal("is absent");
        assert!(!lock.exists(), "a refusal creates no lock file");
        fs::write(&lock, b"").expect("inherited rule");
        refusal("custody differs");
        assert_eq!(writer.generation(), Ok(0));
    }
}
