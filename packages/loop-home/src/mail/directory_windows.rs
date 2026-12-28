//! Windows custody of the participant directory.
//!
//! The Unix sibling takes a worker's identity from the owner of its outbox and proves
//! custody by owner, group and mode. Here an identity follows from the names of loop
//! and worker, both reserved in the ledger, and custody is a comparison of access
//! rules. Paths are followed by name; a held directory keeps its place meanwhile.
//!
//! No active participant is admitted on this host. A loop with the boundary `owner` has the
//! owner's identity, which collides with that of every such loop. The mailboxes of a loop
//! with the boundary `lock` or `entry-service` lie in its closed area and refuse; the
//! folder that the profile may hold for a service loop is never read. Any other worker
//! passes the comparison of its folders and then refuses for [`UNPROVEN_MAILBOX`]. A
//! service with the owner's identity, or one that may hold a loop's identity, is given no
//! participant at all.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{
    self, AccessEntry, AccessError, AccessPolicy, Reach, Rights,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Role, TokenIdentity, owner_and_host,
};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};

use super::super::configuration_store::{CONFIGURATION, LOCK, configuration_bytes, verify_lock};
use super::super::journal::{Directory as Held, MailError, Result, digest};
use super::super::notify::Notifications;
use super::super::publication::{Durability, Endpoint};
use super::super::{Address, acl, configuration::Configuration, io};
use super::{Inventory, collect_retired, directory_bound, inventory_trace, observe_admission};
use crate::allocations::Allocations;
use crate::registry::{Boundary, hold_trusted_directory, parse_registry};
use crate::runner::identity_reason;
use crate::{LoopRecord, Registry};

const MAX_REGISTRY_BYTES: u64 = 65_536;

/// The refusal of every mailbox in the area of a loop with the boundary `lock`. It
/// follows from the boundary alone: an open entry exposes the area only until it ends.
const BEHIND_LOCK: &str = "host-unsupported: mail endpoint requires a mailbox outside the lock";

/// The refusal of every mailbox in the area of a loop with the boundary `entry-service`.
/// The area admits entered processes of that loop alone, so no process outside delivers
/// there.
const INSIDE_AREA: &str = "host-unsupported: mail endpoint requires a mailbox outside the area";

/// The refusal of every participant while the service is the owner's own identity.
const SHARED_SERVICE: &str = "identity-strength-insufficient: mail delivery requires a service identity apart from the owner";

/// The refusal of every participant while the service may hold a loop's identity.
const UNVERIFIED_SERVICE: &str = "unsafe-storage: service credentials not verified";

/// The refusal of every active participant whose folders carry their rules.
///
/// 1. The platform layer names it unmeasured that a container removes entries of the
///    service from a shared folder, so a participant might never empty its inbox.
/// 2. A letter that a foreign writer placed under a wider rule looks like the
///    participant's once the rule is repaired, and nothing records such entries.
const UNPROVEN_MAILBOX: &str = "host-unsupported: mail endpoint requires measured participant access to shared folders and a record of foreign outbox entries";

/// The identity that a loop's own processes hold.
///
/// # Errors
/// Refuses the boundary `lock`, whose area is closed to the service, and
/// `entry-service` while the platform layer cannot name the identity. A named identity
/// says nothing about a service that answers.
pub fn loop_identity(row: &LoopRecord) -> Result<Principal> {
    Ok(match row.boundary {
        Boundary::Owner => Principal::current()?,
        Boundary::Lock => return Err(MailError::Invalid(BEHIND_LOCK)),
        Boundary::EntryService => Principal::for_role(&row.name, Role::Loop)?,
    })
}

/// The home that holds a loop's mail state.
///
/// # Errors
/// Refuses the boundary `entry-service`: the row names a folder in the owner's profile,
/// and the loop's home is its area.
pub fn mail_home(row: &LoopRecord) -> Result<&Path> {
    if row.boundary == Boundary::EntryService {
        return Err(MailError::Invalid(INSIDE_AREA));
    }
    Ok(&row.home)
}

/// Derive a worker's identity from its loop and its name, both reserved in the ledger.
pub fn worker_identity(
    allocations: &Allocations,
    loop_name: &str,
    worker: &str,
) -> Result<Principal> {
    if !allocations
        .get(loop_name)
        .is_some_and(|reserved| reserved.mailbox && reserved.workers.contains(worker))
    {
        return Err(MailError::Invalid(
            "unsafe-storage: worker identity outside allocation",
        ));
    }
    Ok(Principal::for_role(loop_name, Role::Run(worker))?)
}

/// Require the loop as the owner of an object and the exact service grant on it.
fn loop_object(
    object: &impl AsHandle,
    owner: &Principal,
    service: &Principal,
    directory: bool,
) -> Result<()> {
    if Principal::owner_of(object.as_handle())? != *owner {
        return Err(MailError::Invalid(
            "unsafe-storage: mail configuration owner",
        ));
    }
    acl::verify(object, service, directory)
}

fn snapshot_bytes(file: &File) -> Result<Vec<u8>> {
    configuration_bytes(file).map_err(|error| {
        directory_bound(
            error,
            "invalid-directory: mail configuration exceeds its bound",
        )
    })
}

/// One loop's configuration under the shared form of its writer's lock.
pub struct Snapshot {
    pub config: Configuration,
    pub digest: String,
    _lock: FileLock,
    /// `private/.config/mail`, which keeps its name and place while it is held.
    directory: Held,
    /// The file that was read. Its identity stays its own while it is open.
    file: File,
    service: Principal,
    owner: Principal,
}

impl Snapshot {
    pub fn open(row: &LoopRecord, service: &Principal) -> Result<Self> {
        let owner = loop_identity(row)?;
        let mut directory = io::search_directory(&mail_home(row)?.join("private"))?;
        loop_object(&directory, &owner, service, true)?;
        for name in [".config", "mail"] {
            directory = io::search_child(&directory, name.as_ref())?;
            loop_object(&directory, &owner, service, true)?;
        }
        // The platform creates an absent lock file; a missing one is lost state here.
        drop(io::child(&directory, LOCK.as_ref(), false)?);
        let lock = FileLock::try_acquire(&directory, LOCK.as_ref(), LockMode::Shared).map_err(
            |error| match error {
                // Refuse only this candidate; a loop writer cannot stall the service.
                LockError::Busy | LockError::Dir(DirError::Busy) => {
                    MailError::Invalid("changed-source: configuration update in progress")
                }
                error => error.into(),
            },
        )?;
        verify_lock(&lock, service)?;
        let file = io::child(&directory, CONFIGURATION.as_ref(), false)?;
        loop_object(&file, &owner, service, false)?;
        let bytes = snapshot_bytes(&file)?;
        Ok(Self {
            config: Configuration::parse(&bytes)?,
            digest: digest(&bytes),
            _lock: lock,
            directory,
            file,
            service: service.clone(),
            owner,
        })
    }

    pub fn current(&self) -> Result<()> {
        let file = io::child(&self.directory, CONFIGURATION.as_ref(), false)?;
        loop_object(&file, &self.owner, &self.service, false)?;
        if io::identified(&file)? != io::identified(&self.file)?
            || digest(&snapshot_bytes(&file)?) != self.digest
        {
            return Err(MailError::Invalid(
                "changed-source: configuration replaced before acceptance",
            ));
        }
        Ok(())
    }
}

/// Open a file of the owner's configuration. No link leads to it, and only the owner,
/// `SYSTEM` and administrators can replace a directory on the way below the drive root.
pub fn configuration_file(path: &Path) -> Result<File> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(MailError::Invalid("unsafe-storage: absolute path required"));
    };
    let directory =
        hold_trusted_directory(parent, &owner_and_host()?).map_err(|(_directory, error)| error)?;
    io::child(&directory, name.as_ref(), false)
}

/// Read the registry, which the same three identities may write.
fn registry_bytes(file: &File) -> Result<Vec<u8>> {
    io::bounded_settled(file, MAX_REGISTRY_BYTES, &owner_and_host()?).map_err(|error| {
        directory_bound(error, "invalid-directory: loop registry exceeds its bound")
    })
}

pub struct Decision {
    pub registry_digest: String,
    pub configs: Vec<Snapshot>,
    registry_path: PathBuf,
    registry: File,
}

impl Decision {
    pub fn current(&self) -> Result<()> {
        let file = configuration_file(&self.registry_path)?;
        if io::identified(&file)? != io::identified(&self.registry)?
            || digest(&registry_bytes(&file)?) != self.registry_digest
        {
            return Err(MailError::Invalid(
                "changed-source: registry replaced before acceptance",
            ));
        }
        self.configs.iter().try_for_each(Snapshot::current)
    }

    pub fn digests(&self) -> Vec<String> {
        self.configs
            .iter()
            .map(|config| config.digest.clone())
            .collect()
    }
}

/// One admitted participant with the directories that the service works in.
pub struct Actor {
    pub endpoint: Endpoint,
    pub outbox: Held,
    pub staging: Held,
    pub inbox: Held,
    pub participant: Principal,
    /// The service that the outbox admits beside the participant.
    pub service: Principal,
    pub active: bool,
}

pub struct Directory {
    pub home: PathBuf,
    /// The identity that the access rules name for the delivery service. The caller
    /// states it, because the ledger reserves none on this host. With the owner's
    /// identity the service is not separated from the owner's other processes.
    pub service: Principal,
    pub durability: Durability,
}

/// Require exactly the rule of ``draft``, ``read`` or ``outbox``: the participant creates
/// and removes entries, and so does ``service`` where the outbox names it. The running
/// identity holds everything and gets no second entry.
fn participant_custody(
    folder: &Held,
    participant: &Principal,
    service: Option<&Principal>,
) -> Result<()> {
    let owner = Principal::current()?;
    let mut rule = AccessPolicy::shared_folder(owner.clone(), participant.clone());
    if let Some(service) = service.filter(|service| **service != owner) {
        rule = rule.with_entry(AccessEntry {
            principal: service.clone(),
            rights: Rights::Populate,
            reach: Reach::Object,
        })?;
    }
    Ok(access::verify_exact(folder.as_handle(), &rule)?)
}

/// Require that nobody but the owner and the named identities changes the folder.
fn verify_writers(folder: &Held, others: &[&Principal], refusal: &'static str) -> Result<()> {
    let writers: Vec<_> = std::iter::once(Principal::current()?)
        .chain(others.iter().copied().cloned())
        .collect();
    match access::verify_only_trusted_can_replace(folder.as_handle(), &writers) {
        Err(AccessError::UntrustedReplacer { .. }) => Err(MailError::Invalid(refusal)),
        settled => Ok(settled?),
    }
}

/// Recheck the held outbox at admission rather than trusting scan-time rules.
///
/// Who can add a letter proves its sender, because the owner of a file on this host is
/// the account and not the participant.
///
/// # Errors
/// Refuses another writer than the participant and the service, any other difference from
/// the outbox's rule and any grant after retirement.
pub fn verify_outbox(
    outbox: &Held,
    participant: &Principal,
    service: &Principal,
    active: bool,
) -> Result<()> {
    if !active {
        return retired_custody(outbox);
    }
    verify_writers(
        outbox,
        &[participant, service],
        "unsafe-storage: actor outbox custody",
    )?;
    participant_custody(outbox, participant, Some(service))
}

/// After retirement every folder is private to the running identity.
fn retired_custody(folder: &Held) -> Result<()> {
    match access::verify_exact(folder.as_handle(), &io::private_rule()?) {
        Err(AccessError::Mismatch { .. }) => Err(MailError::Invalid(
            "unsafe-storage: retired mailbox custody",
        )),
        settled => Ok(settled?),
    }
}

impl Directory {
    /// Compare the owner's configuration with the previous pass.
    pub fn watch_configuration(&self, notifications: &mut Notifications) -> Result<()> {
        for name in ["registry.toml", "allocations.toml"] {
            let path = self.home.join(".config/loops").join(name);
            let file = configuration_file(&path)?;
            notifications.hint(&path, &file);
            if io::identified(&configuration_file(&path)?)? != io::identified(&file)? {
                notifications.reconcile();
            }
        }
        Ok(())
    }

    pub fn watch_roots(&self, notifications: &mut Notifications) -> Result<()> {
        self.watch_configuration(notifications)?;
        notifications.path(&self.home.join(".var/loops"), true)?;
        let (registry, _, _) = self.registry()?;
        for row in registry.rows(&self.home) {
            // A mailbox that refuses in every pass gives no hint.
            let Ok(home) = mail_home(&row) else {
                continue;
            };
            notifications.path(home, true)?;
            notifications.path(&home.join("workers"), true)?;
            notifications.path(&home.join("private/.config/mail/loop.toml"), false)?;
        }
        Ok(())
    }

    fn registry(&self) -> Result<(Registry, Vec<u8>, File)> {
        let file = configuration_file(&self.home.join(".config/loops/registry.toml"))?;
        let bytes = registry_bytes(&file)?;
        let registry = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|source| parse_registry(source).ok())
            .ok_or(MailError::Invalid("invalid-directory: global registry"))?;
        Ok((registry, bytes, file))
    }

    pub fn decision(&self, sender: &Address, recipient: &Address) -> Result<Decision> {
        let (registry, bytes, file) = self.registry()?;
        let mut configs = Vec::new();
        for address in [sender, recipient] {
            let row = registry
                .row(address.loop_name(), &self.home)
                .map_err(|_| MailError::Invalid("unknown-recipient: loop is not registered"))?;
            if let Some(worker) = address.worker() {
                let snapshot =
                    Snapshot::open(&row, &self.service).map_err(|error| match error {
                        MailError::Io(_) => MailError::Invalid(
                            "invalid-directory: mail configuration is absent or unreadable",
                        ),
                        error => error,
                    })?;
                snapshot.config.active(worker)?;
                if address == sender {
                    snapshot.config.authorize(sender, recipient)?;
                }
                configs.push(snapshot);
            }
        }
        Ok(Decision {
            registry_digest: digest(&bytes),
            configs,
            registry_path: self.home.join(".config/loops/registry.toml"),
            registry: file,
        })
    }

    /// Read the ledger, which compares its own complete rule.
    fn allocations(&self) -> Result<Allocations> {
        Allocations::read(&crate::allocations::allocations_path(&self.home))
            .map_err(|error| MailError::Entry(format!("invalid-directory: {error}")))
    }

    /// Require that this process holds the service identity and no identity of a
    /// participant. The ledger names no service identity to compare with. The owner's
    /// identity is left out, because every process of the owner holds it; a loop that
    /// has it, with the boundary `owner` or `lock`, refuses in the scan instead.
    ///
    /// Returns one failure for each loop whose identity the platform layer cannot
    /// derive: the entry service can issue it, so this process may hold it unnoticed.
    fn verify_credentials(
        &self,
        rows: &[LoopRecord],
        allocations: &Allocations,
    ) -> Result<Vec<String>> {
        let loops = rows
            .iter()
            .filter(|row| row.boundary == Boundary::EntryService)
            .map(|row| (row.name.as_str(), Role::Loop));
        let workers = allocations.iter().flat_map(|(name, reserved)| {
            std::iter::once((name, Role::Workers)).chain(
                reserved
                    .workers
                    .iter()
                    .map(move |worker| (name, Role::Run(worker.as_str()))),
            )
        });
        let mut private = HashSet::new();
        let mut unverified = Vec::new();
        for (name, role) in loops.chain(workers) {
            match Principal::for_role(name, role) {
                Ok(principal) => {
                    private.insert(principal);
                }
                // No container profile can have this name, so no process holds it.
                Err(IdentityError::RoleName) if role != Role::Loop => {}
                Err(error @ (IdentityError::RoleName | IdentityError::RoleUnavailable(_))) => {
                    unverified.push(format!(
                        "{name}: unsafe-storage: service credentials not verified: {}",
                        identity_reason("mail", &error)
                    ));
                }
                Err(error) => return Err(error.into()),
            }
        }
        if private.contains(&self.service) {
            return Err(MailError::Invalid(
                "unsafe-storage: mail credential collides with actor identity",
            ));
        }
        let token = TokenIdentity::current()?;
        let held: HashSet<_> = token
            .groups
            .into_iter()
            .chain(token.container)
            .chain([token.user])
            .collect();
        if !held.is_disjoint(&private) {
            return Err(MailError::Invalid(
                "unsafe-storage: service holds an actor private credential",
            ));
        }
        if !held.contains(&self.service) {
            return Err(MailError::Invalid(
                "unsafe-storage: process lacks the service identity",
            ));
        }
        Ok(unverified)
    }

    /// Turn every admitted participant into a refusal unless the service is proven apart
    /// from the owner and from every loop, so that no letter moves although the scan goes
    /// on. Without a separate identity any process of the account could act as the service.
    fn withhold_unseparated(&self, inventory: &mut Inventory, verified: bool) -> Result<()> {
        let reason = if self.service == Principal::current()? {
            SHARED_SERVICE
        } else if verified {
            return Ok(());
        } else {
            UNVERIFIED_SERVICE
        };
        for address in std::mem::take(&mut inventory.actors).into_keys() {
            inventory.failures.push(format!("{address}: {reason}"));
        }
        Ok(())
    }

    pub fn inventory(&self) -> Result<Inventory> {
        let _span = tracing::debug_span!("mail.inventory", home = %self.home.display()).entered();
        let (registry, _, _) = self.registry()?;
        self.inventory_with(&registry, &self.allocations()?, None)
    }

    /// Resolve named transport endpoints with the same per-actor custody verifier.
    /// The global capacity census separately retains cross-mailbox identity admission.
    pub fn resolve(&self, selected: &BTreeSet<Address>) -> Result<Inventory> {
        if selected.is_empty() {
            return Ok(empty(BTreeSet::new()));
        }
        let (registry, _, _) = self.registry()?;
        self.inventory_with(&registry, &self.allocations()?, Some(selected))
    }

    /// Share fresh authorization files between transport resolution and accounting.
    pub fn resolve_for_admission(
        &self,
        selected: &BTreeSet<Address>,
    ) -> Result<(Inventory, Inventory)> {
        let (registry, _, _) = self.registry()?;
        let allocations = self.allocations()?;
        let targets = self.inventory_with(&registry, &allocations, Some(selected))?;
        let accounting = self.inventory_with(&registry, &allocations, None)?;
        Ok((targets, accounting))
    }

    fn inventory_with(
        &self,
        registry: &Registry,
        allocations: &Allocations,
        selected: Option<&BTreeSet<Address>>,
    ) -> Result<Inventory> {
        let mut rows = registry.rows(&self.home);
        let unverified = self.verify_credentials(&rows, allocations)?;
        let verified = unverified.is_empty();
        let mut inventory = empty(rows.iter().map(|row| row.name.clone()).collect());
        inventory.failures = unverified;
        if let Some(selected) = selected {
            let wanted: BTreeSet<_> = selected.iter().map(Address::loop_name).collect();
            rows.retain(|row| wanted.contains(row.name.as_str()));
        }
        let mut identities = HashSet::from([self.service.clone(), Principal::current()?]);
        for row in &rows {
            let _span =
                tracing::debug_span!("mail.inventory.loop", loop_name = %row.name).entered();
            let address = Address::parse(&row.name)
                .map_err(|_| MailError::Invalid("invalid-name: registered loop"))?;
            if selected.is_none_or(|selected| selected.contains(&address)) {
                let label = address.to_string();
                let added = if allocations
                    .get(&row.name)
                    .is_some_and(|reserved| reserved.mailbox)
                {
                    loop_identity(row).and_then(|participant| {
                        mail_home(row)?;
                        self.add_actor(&mut inventory, &mut identities, address, participant, true)
                    })
                } else {
                    Err(MailError::Invalid(
                        "unsafe-storage: loop mailbox is not reserved",
                    ))
                };
                observe_admission(&added, &row.name, &label, "loop");
                record_failure(&mut inventory, &label, added);
            }
            if selected.is_none_or(|selected| {
                selected
                    .iter()
                    .any(|address| address.loop_name() == row.name && address.worker().is_some())
            }) && let Ok(snapshot) = Snapshot::open(row, &self.service)
            {
                collect_retired(&row.name, &snapshot, &mut inventory.retired)?;
            }
            for name in worker_names(row, selected, &mut inventory.failures) {
                let label = format!("{}+{}", row.name, name.to_string_lossy());
                let _span =
                    tracing::debug_span!("mail.inventory.worker", worker = %label).entered();
                let added =
                    self.add_worker(&mut inventory, &mut identities, allocations, row, &name);
                observe_admission(&added, &row.name, &label, "worker");
                record_failure(&mut inventory, &label, added);
            }
        }
        self.withhold_unseparated(&mut inventory, verified)?;
        inventory_trace(
            inventory.loops.len(),
            inventory.actors.len(),
            inventory.failures.len(),
            inventory.retired.len(),
        );
        Ok(inventory)
    }

    fn add_worker(
        &self,
        inventory: &mut Inventory,
        identities: &mut HashSet<Principal>,
        allocations: &Allocations,
        row: &LoopRecord,
        name: &OsString,
    ) -> Result<()> {
        if row.boundary == Boundary::Lock {
            return Err(MailError::Invalid(BEHIND_LOCK));
        }
        mail_home(row)?;
        let name = name
            .to_str()
            .ok_or(MailError::Invalid("unsafe-storage: worker folder encoding"))?;
        let address = Address::parse(&format!("{}+{name}", row.name))
            .map_err(|_| MailError::Invalid("unsafe-storage: worker folder name"))?;
        let active = !inventory.retired.contains(&address);
        let participant = worker_identity(allocations, &row.name, name)?;
        self.add_actor(inventory, identities, address, participant, active)
    }

    /// Hold a retired participant's mailbox, or check an active one and refuse it.
    ///
    /// # Errors
    /// Every defect with its own reason, and [`UNPROVEN_MAILBOX`] for an active
    /// participant without one.
    fn add_actor(
        &self,
        inventory: &mut Inventory,
        identities: &mut HashSet<Principal>,
        address: Address,
        participant: Principal,
        active: bool,
    ) -> Result<()> {
        if active && !identities.insert(participant.clone()) {
            return Err(MailError::Invalid(
                "unsafe-storage: colliding actor identities",
            ));
        }
        let root = self.home.join(".var/loops");
        let path = root.join(address.relative_mailbox());
        let parent = path.parent().ok_or(MailError::Invalid("endpoint parent"))?;
        let mut trusted = owner_and_host()?.to_vec();
        trusted.push(self.service.clone());
        let home =
            hold_trusted_directory(parent, &trusted).map_err(
                |(_directory, error)| match error {
                    AccessError::UntrustedReplacer { .. } => {
                        MailError::Invalid("unsafe-storage: actor-replaceable mailbox ancestor")
                    }
                    error => error.into(),
                },
            )?;
        let mailbox = io::child_directory(&home, "mail".as_ref(), Access::Read)?;
        let mut names = io::names(&mailbox)?;
        names.sort();
        if names != ["draft", "inbox", "outbox", "read", "sent"].map(OsString::from) {
            return Err(MailError::Invalid(
                "unsafe-storage: incomplete mailbox folder",
            ));
        }
        let folder = |name: &str| io::child_directory(&mailbox, name.as_ref(), Access::Write);
        let outbox = folder("outbox")?;
        for name in ["draft", "read"] {
            let folder = folder(name)?;
            if active {
                verify_writers(
                    &folder,
                    &[&participant],
                    "unsafe-storage: actor private mail directory",
                )?;
                participant_custody(&folder, &participant, None)?;
            } else {
                retired_custody(&folder)?;
            }
        }
        verify_outbox(&outbox, &participant, &self.service, active)?;
        let open = if active {
            Endpoint::open
        } else {
            Endpoint::open_retired
        };
        let endpoint = open(&root, address.clone(), participant.clone(), self.durability)?;
        if active {
            return Err(MailError::Invalid(UNPROVEN_MAILBOX));
        }
        let actor = Actor {
            endpoint,
            outbox,
            staging: io::child_directory(&home, ".mail-staging".as_ref(), Access::Write)?,
            inbox: folder("inbox")?,
            participant,
            service: self.service.clone(),
            active,
        };
        inventory.actors.insert(address, actor);
        Ok(())
    }
}

const fn empty(loops: BTreeSet<String>) -> Inventory {
    Inventory {
        loops,
        actors: BTreeMap::new(),
        failures: Vec::new(),
        retired: BTreeSet::new(),
    }
}

/// Exclude one endpoint from the scan. No refusal ends the scan: a link or a foreign
/// rule in one mailbox must not stop the mail of the others.
fn record_failure(inventory: &mut Inventory, label: &str, result: Result<()>) {
    if let Err(error) = result {
        inventory.failures.push(format!("{label}: {error}"));
    }
}

fn worker_names(
    row: &LoopRecord,
    selected: Option<&BTreeSet<Address>>,
    failures: &mut Vec<String>,
) -> Vec<OsString> {
    if let Some(selected) = selected {
        return selected
            .iter()
            .filter(|address| address.loop_name() == row.name)
            .filter_map(|address| address.worker().map(OsString::from))
            .collect();
    }
    // Without a home to list, the refusal of the loop itself stands for its workers.
    let Ok(home) = mail_home(row) else {
        return Vec::new();
    };
    let listed = match Dir::open_root_with(&home.join("workers"), Access::Read) {
        Ok(workers) => io::names(&workers),
        Err(DirError::NotFound) => {
            tracing::trace!(loop_name = %row.name, "no worker directory");
            return Vec::new();
        }
        Err(error) => Err(error.into()),
    };
    listed.unwrap_or_else(|error| {
        tracing::warn!(loop_name = %row.name, reason = %error, "workers skipped");
        failures.push(format!("{}: {error}", row.name));
        Vec::new()
    })
}

#[cfg(test)]
#[path = "directory_windows_tests.rs"]
mod tests;
