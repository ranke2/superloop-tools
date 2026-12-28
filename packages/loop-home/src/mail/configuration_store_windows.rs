//! Loop-identity configuration replacement on Windows, serialized against delivery
//! decisions.
//!
//! The Unix sibling locks `loop.toml` itself. A lock on this host also blocks reads
//! through every other handle, so the writer and the delivery decisions lock
//! `loop.lock` and nobody locks the configuration. The service therefore reads both
//! files, and both carry the same rule.

use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::access::{self, AccessError, AccessPolicy};
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::lock::{FileLock, LockMode};

use super::directory::MAX_CONFIGURATION_BYTES;
use super::journal::{Directory, MailError, Result};
use super::{acl, configuration::Configuration, io};

pub(super) const CONFIGURATION: &str = "loop.toml";
pub(super) const LOCK: &str = "loop.lock";
const BACKUP: &str = "loop.toml.backup";

pub struct ConfigurationStore {
    directory: Directory,
    private: PathBuf,
    _writer: FileLock,
    current: Option<File>,
    pub configuration: Configuration,
    service: Principal,
    failed: bool,
}

/// Hold `private/.config/mail` and compare the complete rule of every directory from
/// `private` down. With `prepare` an absent directory is created with its final rule
/// and a private one receives the service grant.
fn mail_directory(private: &Path, service: &Principal, prepare: bool) -> Result<Directory> {
    let mut directory = if prepare {
        let directory = Dir::open_root(private)?;
        // The held directory keeps its name, so the second open finds the same one.
        acl::ensure_private(
            &Dir::open_root_with(private, Access::Manage)?,
            service,
            true,
        )?;
        directory
    } else {
        io::search_directory(private)?
    };
    acl::verify(&directory, service, true)?;
    for name in [".config", "mail"] {
        if prepare {
            let rule = acl::service_rule(service, true)?;
            match access::create_dir_with(&directory, name.as_ref(), &rule) {
                Ok(_created) => io::sync_directory(&directory)?,
                Err(AccessError::Dir(DirError::AlreadyExists)) => acl::ensure_private(
                    &io::child_directory(&directory, name.as_ref(), Access::Manage)?,
                    service,
                    true,
                )?,
                Err(error) => return Err(error.into()),
            }
        }
        directory = io::child_directory(&directory, name.as_ref(), Access::Write)?;
        acl::verify(&directory, service, true)?;
    }
    Ok(directory)
}

/// Read the configuration, whose rule leaves the loop's own identity as its writer.
pub(super) fn configuration_bytes(file: &File) -> Result<Vec<u8>> {
    io::bounded_settled(file, MAX_CONFIGURATION_BYTES, &[Principal::current()?])
}

/// Check the lock file through the handle that holds the lock.
pub(super) fn verify_lock(lock: &FileLock, service: &Principal) -> Result<()> {
    acl::verify(lock, service, false)?;
    if dir::link_count(lock.as_handle())? != 1 {
        return Err(MailError::Invalid(
            "unsafe-storage: configuration writer lock",
        ));
    }
    Ok(())
}

fn lock(parent: &Directory, service: &Principal, create_missing: bool) -> Result<FileLock> {
    if create_missing {
        let rule = acl::service_rule(service, false)?;
        match access::create_new_with(parent, LOCK.as_ref(), &rule) {
            Ok(_created) => io::sync_directory(parent)?,
            Err(AccessError::Dir(DirError::AlreadyExists)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    // The platform creates an absent lock file; a missing one is lost state here.
    drop(io::child(parent, LOCK.as_ref(), false)?);
    let lock = FileLock::acquire(parent, LOCK.as_ref(), LockMode::Exclusive, Duration::MAX)?;
    verify_lock(&lock, service)?;
    Ok(lock)
}

pub(super) fn temporary(
    parent: &Directory,
    prefix: &str,
    rule: &AccessPolicy,
) -> Result<(String, File)> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    loop {
        let nonce = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!(".{prefix}-{}-{nonce}", std::process::id());
        match access::create_new_with(parent, name.as_ref(), rule) {
            Ok(file) => return Ok((name, file)),
            Err(AccessError::Dir(DirError::AlreadyExists)) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Write a complete file with its final rule and give it its name. The returned
/// handle reads the file that this call wrote.
pub(super) fn replace(
    parent: &Directory,
    prefix: &str,
    target: &str,
    bytes: &[u8],
    rule: &AccessPolicy,
) -> Result<File> {
    let (name, mut file) = temporary(parent, prefix, rule)?;
    file.write_all(bytes)?;
    let written = io::identified(&file)?;
    drop(file);
    io::rename(parent, &name, target, true)?;
    io::sync_directory(parent)?;
    let published = io::child(parent, target.as_ref(), false)?;
    if io::identified(&published)? != written {
        return Err(MailError::Invalid(
            "changed-source: configuration replaced outside its writer lock",
        ));
    }
    Ok(published)
}

pub(super) fn present(parent: &Directory, name: &str) -> Result<Option<File>> {
    match io::child(parent, name.as_ref(), false) {
        Ok(file) => Ok(Some(file)),
        Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Start an empty configuration only where nothing indicates an earlier one.
fn initial(directory: &Directory, private: &Path) -> Result<Configuration> {
    let mut history = present(directory, BACKUP)?.is_some();
    let loop_root = private
        .parent()
        .ok_or(MailError::Invalid("private home parent"))?;
    for name in ["workers", ".mail-births", ".mail-worker-staging"] {
        match std::fs::symlink_metadata(loop_root.join(name)) {
            Ok(_) => history = true,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    if history {
        return Err(MailError::Invalid(
            "invalid-directory: missing configuration requires backup reconciliation",
        ));
    }
    Configuration::parse(b"workers=[]\n[mail]\nversion=1\nallow=[]\n")
}

impl ConfigurationStore {
    /// Open only as the owning loop; a missing configuration is initialized only
    /// when neither worker history nor a configuration backup indicates prior state.
    ///
    /// `private` is an absolute path. The directory must carry the private rule or the
    /// finished service grant. A rule that passes to its content, which `ensure-roots`
    /// gives to a loop's private directories, refuses: `ensure-roots` compares that rule
    /// exactly before each entry and would take the grant away again.
    ///
    /// # Errors
    /// Refuses wrong ownership, unexpected grants, corrupt or missing prior state.
    pub fn open(private: &Path, service: &Principal) -> Result<Self> {
        Self::open_with_initialization(private, service, true)
    }

    /// Open a provisioned configuration without inspecting the loop's history.
    /// # Errors
    /// Refuses an absent configuration rather than authorizing its initialization.
    pub(super) fn open_prepared(private: &Path, service: &Principal) -> Result<Self> {
        Self::open_with_initialization(private, service, false)
    }

    fn open_with_initialization(
        private: &Path,
        service: &Principal,
        initialize: bool,
    ) -> Result<Self> {
        let directory = mail_directory(private, service, true)?;
        let writer = lock(&directory, service, true)?;
        let current = present(&directory, CONFIGURATION)?;
        let configuration = if let Some(file) = &current {
            let configuration = Configuration::parse(&configuration_bytes(file)?)?;
            let managed = directory.open_file(CONFIGURATION.as_ref(), Access::Manage)?;
            if io::identified(&managed)? != io::identified(file)? {
                return Err(MailError::Invalid(
                    "changed-source: configuration replaced outside its writer lock",
                ));
            }
            acl::ensure_private(&managed, service, false)?;
            configuration
        } else if initialize {
            initial(&directory, private)?
        } else {
            return Err(MailError::Invalid(
                "invalid-directory: missing prepared configuration",
            ));
        };
        let mut store = Self {
            directory,
            private: private.to_path_buf(),
            _writer: writer,
            current,
            configuration,
            service: service.clone(),
            failed: false,
        };
        if store.current.is_none() {
            store.publish()?;
        }
        Ok(store)
    }

    /// Open retained configuration without creating files or repairing grants.
    ///
    /// # Errors
    /// Refuses missing state, unsafe custody or a drifted rule of an ancestor or file.
    pub(super) fn open_existing(private: &Path, service: &Principal) -> Result<Self> {
        let directory = mail_directory(private, service, false)?;
        let writer = lock(&directory, service, false)?;
        let current = io::child(&directory, CONFIGURATION.as_ref(), false)?;
        acl::verify(&current, service, false)?;
        let configuration = Configuration::parse(&configuration_bytes(&current)?)?;
        Ok(Self {
            directory,
            private: private.to_path_buf(),
            _writer: writer,
            current: Some(current),
            configuration,
            service: service.clone(),
            failed: false,
        })
    }

    /// Prevent an in-memory mutation from standing in for an uncertain write.
    pub(crate) const fn available(&self) -> Result<()> {
        if self.failed {
            return Err(MailError::Invalid(
                "invalid-directory: reopen configuration after an uncertain write",
            ));
        }
        Ok(())
    }

    /// Atomically replace the complete validated configuration.
    ///
    /// Write-through is requested; survival of a power loss is not established.
    ///
    /// # Errors
    /// Refuses changed custody or any write failure; an uncertain write requires a fresh handle.
    pub fn publish(&mut self) -> Result<()> {
        self.available()?;
        self.failed = true;
        let result = self.publish_checked();
        self.failed = result.is_err();
        result
    }

    fn publish_checked(&mut self) -> Result<()> {
        self.configuration.validate()?;
        let bytes = toml::to_string(&self.configuration)
            .map_err(|_| MailError::Invalid("invalid-directory: configuration serialization"))?;
        let found = mail_directory(&self.private, &self.service, false)?;
        if io::identified(&found)? != io::identified(&self.directory)? {
            return Err(MailError::Invalid(
                "changed-source: configuration directory replaced",
            ));
        }
        if let Some(previous) = &self.current {
            let old = io::child(&self.directory, CONFIGURATION.as_ref(), false)?;
            if io::identified(&old)? != io::identified(previous)? {
                return Err(MailError::Invalid(
                    "changed-source: configuration replaced outside its writer lock",
                ));
            }
            replace(
                &self.directory,
                "loop.backup",
                BACKUP,
                &configuration_bytes(&old)?,
                &io::private_rule()?,
            )?;
        }
        self.current = Some(replace(
            &self.directory,
            CONFIGURATION,
            CONFIGURATION,
            bytes.as_bytes(),
            &acl::service_rule(&self.service, false)?,
        )?);
        Ok(())
    }

    #[must_use]
    pub fn path(private: &Path) -> PathBuf {
        private.join(".config/mail/loop.toml")
    }
}

#[cfg(test)]
#[path = "configuration_store_windows_tests.rs"]
pub(super) mod tests;
