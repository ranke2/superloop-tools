//! Windows custody of one actor's publication directories.
//!
//! The Unix sibling proves custody by owner, group and mode. Here each object
//! carries one exact access rule that names the service and the participant.

use std::fs::{File, Metadata};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{self, AccessError, AccessPolicy};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;

pub use superloop_cli_common::platform::Durability;

use super::super::journal::{Directory, MailError, Result};
use super::super::refusal::{HostRefusalReadCustody, RefusalCustody, RefusalReadCustody};
use super::super::{Address, io, store};
use super::PublicationEndpoint;

/// The service holds everything and one participant reads: modes 0750 and 0640.
pub(super) fn readable_by(participant: &Principal) -> Result<AccessPolicy> {
    Ok(AccessPolicy::owner_and_readers(
        Principal::current()?,
        participant.clone(),
    ))
}

/// The mailbox root: readable for its participant, or private after retirement.
fn mailbox_custody(mailbox: &Directory, participant: &Principal, retired: bool) -> Result<()> {
    let rule = if retired {
        io::private_rule()?
    } else {
        readable_by(participant)?
    };
    Ok(access::verify_exact(mailbox.as_handle(), &rule)?)
}

/// The rule of a folder that service and participant fill and empty together: mode 0770
/// of ``inbox`` and ``sent``. Nothing in it proves who made an entry. That a container
/// can remove a letter of the service under this rule is unmeasured.
pub(in crate::mail) fn shared_by(participant: &Principal) -> Result<AccessPolicy> {
    Ok(AccessPolicy::shared_folder(
        Principal::current()?,
        participant.clone(),
    ))
}

/// The descent from the drive root refuses links and mount points, so all
/// directories below one root lie on one local volume.
fn folder(parent: &Directory, name: &str) -> Result<Directory> {
    io::child_directory(parent, name.as_ref(), Access::Write)
}

/// Pinned service publication directories for one registered actor.
///
/// The held directories keep their names and places while the value lives. The
/// participant's identity comes from the caller's registry, not from a letter.
pub struct Endpoint {
    retired: bool,
    address: Address,
    participant: Principal,
    mailbox_path: PathBuf,
    staging_path: PathBuf,
    inbox: Directory,
    sent: Directory,
    outbox: Directory,
    staging: Directory,
}

impl Endpoint {
    /// Open the exact service-owned publication tree and its staging directory.
    ///
    /// ``inbox`` and ``sent`` carry exactly the rule of a shared folder, or the private
    /// rule after retirement. That a container can empty them under this rule is
    /// unmeasured, so the participant directory admits no active participant.
    ///
    /// # Errors
    /// Refuses with ``durability-undeclared`` unless write-through is requested,
    /// with ``name-not-representable`` for an address that the host cannot store,
    /// and links, foreign access rules and storage other than local NTFS.
    pub fn open(
        loops_root: &Path,
        address: Address,
        participant: Principal,
        durability: Durability,
    ) -> Result<Self> {
        Self::open_with(loops_root, address, participant, durability, false)
    }

    pub(in crate::mail) fn open_retired(
        loops_root: &Path,
        address: Address,
        participant: Principal,
        durability: Durability,
    ) -> Result<Self> {
        if address.worker().is_none() {
            return Err(MailError::Invalid(
                "unsafe-storage: retired worker endpoint required",
            ));
        }
        Self::open_with(loops_root, address, participant, durability, true)
    }

    fn open_with(
        loops_root: &Path,
        address: Address,
        participant: Principal,
        durability: Durability,
        retired: bool,
    ) -> Result<Self> {
        // Survival of a power loss is unmeasured here, so no stronger claim passes.
        if durability != Durability::Requested {
            return Err(MailError::Invalid(
                "durability-undeclared: mail publication requires requested write-through",
            ));
        }
        let endpoint = Self::hold(loops_root, address, participant, retired)?;
        endpoint.shared_custody()?;
        for directory in [&endpoint.inbox, &endpoint.sent, &endpoint.staging] {
            io::sync_directory(directory)?;
        }
        Ok(endpoint)
    }

    /// Hold the directories and check every rule except that of the shared folders.
    pub(super) fn hold(
        loops_root: &Path,
        address: Address,
        participant: Principal,
        retired: bool,
    ) -> Result<Self> {
        let relative = address.relative_mailbox();
        let mailbox_path = loops_root.join(&relative);
        let staging_path = mailbox_path
            .parent()
            .ok_or(MailError::Invalid("endpoint parent"))?
            .join(".mail-staging");
        let root = Dir::open_root_with(loops_root, Access::Traverse)?;
        let mailbox = io::search_child(&root, &relative)?;
        mailbox_custody(&mailbox, &participant, retired)?;
        let staging = Dir::open_root(&staging_path)?;
        store::private(&staging, true)?;
        Ok(Self {
            retired,
            address,
            participant,
            inbox: folder(&mailbox, "inbox")?,
            sent: folder(&mailbox, "sent")?,
            outbox: folder(&mailbox, "outbox")?,
            staging,
            mailbox_path,
            staging_path,
        })
    }

    fn shared_custody(&self) -> Result<()> {
        let rule = if self.retired {
            io::private_rule()?
        } else {
            shared_by(&self.participant)?
        };
        for directory in [&self.inbox, &self.sent] {
            access::verify_exact(directory.as_handle(), &rule)?;
        }
        Ok(())
    }

    /// Check that the recorded paths still lead to the held directories and that
    /// mailbox root and staging keep their rules.
    pub(super) fn unmoved(&self) -> Result<()> {
        let mailbox = io::search_directory(&self.mailbox_path)?;
        mailbox_custody(&mailbox, &self.participant, self.retired)?;
        store::private(&self.staging, true)?;
        for (name, pinned) in [
            ("inbox", &self.inbox),
            ("sent", &self.sent),
            ("outbox", &self.outbox),
        ] {
            let found = io::search_child(&mailbox, name.as_ref())?;
            if io::identified(&found)? != io::identified(pinned)? {
                return Err(MailError::Invalid("endpoint identity changed"));
            }
        }
        let staging = io::search_directory(&self.staging_path)?;
        if io::identified(&staging)? != io::identified(&self.staging)? {
            return Err(MailError::Invalid("staging identity changed"));
        }
        Ok(())
    }
}

impl PublicationEndpoint for Endpoint {
    fn key(&self) -> String {
        self.address.to_string()
    }
    /// A digest-like value for comparison in this process only: a principal has no
    /// public text form. A collision refuses the pair of mailboxes.
    fn read_custody_id(&self) -> String {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};
        let mut hasher = DefaultHasher::new();
        self.participant.hash(&mut hasher);
        format!("host-participant:{:016x}", hasher.finish())
    }
    fn staging_path(&self) -> &Path {
        &self.staging_path
    }
    fn inbox(&self) -> &Directory {
        &self.inbox
    }
    fn sent(&self) -> &Directory {
        &self.sent
    }
    fn outbox(&self) -> &Directory {
        &self.outbox
    }
    fn staging(&self) -> &Directory {
        &self.staging
    }
    fn fresh(&self) -> Result<()> {
        self.unmoved()?;
        self.shared_custody()
    }
    fn create_payload(&self, name: &str) -> Result<File> {
        Ok(access::create_new_with(
            &self.staging,
            name.as_ref(),
            &readable_by(&self.participant)?,
        )?)
    }
    fn payload_access(&self, file: &File, _info: &Metadata) -> Result<bool> {
        match access::verify_exact(file.as_handle(), &readable_by(&self.participant)?) {
            Ok(()) => Ok(true),
            Err(AccessError::Mismatch { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
    fn owns_unpublished(&self, file: &File) -> Result<bool> {
        HostRefusalReadCustody.staging_owned(file)
    }
}

impl RefusalReadCustody for Endpoint {
    fn protected(&self, file: &File) -> Result<bool> {
        HostRefusalReadCustody.protected(file)
    }
    fn staging_owned(&self, file: &File) -> Result<bool> {
        HostRefusalReadCustody.staging_owned(file)
    }
}

impl RefusalCustody for Endpoint {
    fn create(&self, staging: &Directory, name: &str) -> Result<File> {
        Ok(access::create_new_with(
            staging,
            name.as_ref(),
            &readable_by(&self.participant)?,
        )?)
    }
}
