//! Mail provisioning of one loop on Windows.
//!
//! The Unix sibling runs as namespace root and enters each identity in a child process.
//! Here the owner's account owns every object, and each object carries its final access
//! rule from its first moment. Only a loop whose identity this process holds is
//! provisioned; outside an entry that is the boundary `owner`. An entered process has its
//! mail state in its area, which no step here provisions. Whether a participant's
//! container can work under the rules of the five mailbox folders is unmeasured, so the
//! command refuses before it changes anything.

use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::Duration;

use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::lock::{FileLock, LockMode};

use super::command::{INITIAL_SETTINGS, SETTINGS, holds, journal_root, require_service, settings};
use super::configuration_store::{ConfigurationStore, present, replace};
use super::journal::{Directory, Journal, MailError, Result};
use super::{directory, io, store};
use crate::LoopRecord;
use crate::allocations::{Allocations, MAX_ALLOCATIONS, allocations_path};
use crate::registry::hold_trusted_directory;

/// The lock file that stands for `.config/loops`, which Windows cannot lock.
/// `permission-triage-assemble` takes both files shared under the same names; a writer
/// takes them exclusively, this one first.
const DIRECTORY_LOCK: &str = ".directory.lock";
/// The lock file that stands for the ledger, whose own lock would keep its readers out.
const LEDGER_LOCK: &str = ".allocations.lock";

pub(super) fn refused(error: impl std::fmt::Display) -> MailError {
    MailError::Entry(error.to_string())
}

pub(super) fn text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or(MailError::Invalid("invalid-name: operand encoding"))
}

/// The step that creates, checks or takes back the mailbox folders below a loop's
/// directory.
pub(super) type FolderStep = fn(&Directory) -> Result<()>;

/// Return the folder step. Callers ask for it before their first change.
///
/// # Errors
/// Always refuses: in `draft`, `read`, `outbox`, `inbox` and `sent` a participant removes
/// entries of the service, and the platform layer names it unmeasured that a container can
/// do so under the rule of a shared folder.
pub(super) const fn participant_folders() -> Result<FolderStep> {
    Err(MailError::Invalid(
        "host-unsupported: mailbox provisioning requires measured participant access to shared folders",
    ))
}

/// Hold a directory for changes after a link-free descent in which only the owner,
/// `SYSTEM` and administrators can replace a directory.
pub(super) fn owned(path: &Path) -> Result<Directory> {
    let _ancestors =
        hold_trusted_directory(path, &owner_and_host()?).map_err(|(_directory, error)| error)?;
    Ok(Dir::open_root(path)?)
}

/// Create a private directory or require that an existing one is private.
pub(super) fn private_directory(parent: &Directory, name: &str) -> Result<Directory> {
    match store::directory(parent, name) {
        Err(MailError::Io(error)) if error.kind() == ErrorKind::AlreadyExists => {
            store::open_directory(parent, name)
        }
        created => created,
    }
}

/// Wait for a private lock file that exists.
pub(super) fn retained_lock(parent: &Directory, name: &str, mode: LockMode) -> Result<FileLock> {
    // The platform creates an absent lock file; a missing one is lost state here.
    drop(store::open(parent, name, false)?);
    let lock = FileLock::acquire(parent, name.as_ref(), mode, Duration::MAX)?;
    store::private(&lock, false)?;
    Ok(lock)
}

/// Wait for the exclusive lock on a private lock file, creating it when absent.
pub(super) fn exclusive_lock(parent: &Directory, name: &str) -> Result<FileLock> {
    match io::create_new(parent, name) {
        Ok(created) => {
            drop(created);
            io::sync_directory(parent)?;
        }
        Err(MailError::Io(error)) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    retained_lock(parent, name, LockMode::Exclusive)
}

/// Hold the owner's configuration directory.
fn configuration_root(home: &Path) -> Result<Directory> {
    let parent = owned(&home.join(".config/loops"))?;
    store::private(&parent, true)?;
    Ok(parent)
}

/// Return the ledger that records the loop's mailboxes, or nothing when the file already
/// does. This only reads. The ledger names the workers, so a loop without an allocation
/// refuses, as do service settings that are present and not valid.
fn reservation(home: &Path, name: &str, parent: &Directory) -> Result<Option<String>> {
    if present(parent, SETTINGS)?.is_some() {
        settings(home)?;
    }
    let mut allocations = Allocations::read_or_empty(&allocations_path(home)).map_err(refused)?;
    if !allocations.reserve_mailbox(name).map_err(refused)? {
        return Ok(None);
    }
    let source = allocations.to_toml();
    if source.len() as u64 > MAX_ALLOCATIONS {
        return Err(MailError::Invalid("invalid-directory: allocations size"));
    }
    Ok(Some(source))
}

/// Write absent service settings and record in the ledger that the loop has mailboxes.
/// The ledger comes last, because its entry stops the loop's workers.
fn reserve(home: &Path, name: &str) -> Result<()> {
    let parent = configuration_root(home)?;
    let _directory = exclusive_lock(&parent, DIRECTORY_LOCK)?;
    let _ledger = exclusive_lock(&parent, LEDGER_LOCK)?;
    let ledger = reservation(home, name, &parent)?;
    if present(&parent, SETTINGS)?.is_none() {
        replace(
            &parent,
            "mail-service",
            SETTINGS,
            INITIAL_SETTINGS.as_bytes(),
            &io::private_rule()?,
        )?;
        settings(home)?;
    }
    if let Some(source) = ledger {
        replace(
            &parent,
            "allocations",
            "allocations.toml",
            source.as_bytes(),
            &io::private_rule()?,
        )?;
    }
    Ok(())
}

/// Create an empty journal or require that the existing one opens.
///
/// `provision` calls this as the owner: the service adds a mark to the token of the same
/// account, and the journal's rule names that account, so the service opens the result
/// as its own.
fn journal(home: &Path) -> Result<()> {
    let root = journal_root(home)?;
    if store::names(&root)?.is_empty() {
        Journal::create(root)
    } else {
        Journal::open(root)
    }
    .map(drop)
}

/// Provision one loop's mail state. Every step accepts its own finished result, so a
/// repeated call completes an interrupted one. The mailbox folders come last: a loop
/// without them is no participant.
pub(super) fn provision(
    home: &Path,
    name: &str,
    service: &Principal,
    folders: FolderStep,
) -> Result<()> {
    let row = crate::load_registry(&home.join(".config/loops/registry.toml"))
        .and_then(|registry| registry.row(name, home))
        .map_err(refused)?;
    if own_loop_identity(&row)? == *service {
        return Err(MailError::Invalid(
            "unsafe-storage: loop and service identity collision",
        ));
    }
    require_loop(service)?;
    let loop_home = directory::mail_home(&row)?;
    let root = owned(loop_home)?;
    // Refuse what reading alone shows; `reserve` decides again under its locks.
    reservation(home, name, &configuration_root(home)?)?;
    drop(ConfigurationStore::open(
        &loop_home.join("private"),
        service,
    )?);
    reserve(home, name)?;
    private_directory(&owned(&home.join(".var/loops"))?, ".mail-service")?;
    private_directory(&root, ".mail-staging")?;
    journal(home)?;
    folders(&root)
}

/// Run one private provisioning form. No form names the service: its identity is derived.
pub(super) fn run(arguments: &[OsString], service: &Principal) -> Result<()> {
    match arguments {
        [mode, home, name] if mode == "_mail-provision" => provision(
            Path::new(home),
            text(name)?,
            service,
            participant_folders()?,
        ),
        [mode, private] if mode == "_mail-configure" => {
            require_loop(service)?;
            ConfigurationStore::open(Path::new(private), service).map(drop)
        }
        [mode, home] if mode == "_mail-journal" => {
            require_service(service)?;
            journal(Path::new(home))
        }
        _ => Err(MailError::Invalid(
            "usage: private mail provisioning {_mail-provision HOME LOOP|_mail-configure PRIVATE|_mail-journal HOME}",
        )),
    }
}

/// The loop's identity, which this process must hold to act as the loop.
///
/// # Errors
/// The refusals of [`directory::loop_identity`], the identity of an entry that this
/// process is not in, and an entered loop, whose mail state lies in its area.
pub(super) fn own_loop_identity(row: &LoopRecord) -> Result<Principal> {
    let identity = directory::loop_identity(row)?;
    admit_loop(row, holds(&identity)?)?;
    Ok(identity)
}

/// Admit a loop whose identity this process has or has not `held`.
fn admit_loop(row: &LoopRecord, held: bool) -> Result<()> {
    if !held {
        return Err(MailError::Invalid(
            "identity-strength-insufficient: mail provisioning requires an entry into the loop",
        ));
    }
    directory::mail_home(row).map(drop)
}

/// Require that this process, which acts as the loop, is not also the service.
pub(super) fn require_loop(service: &Principal) -> Result<()> {
    if holds(service)? {
        return Err(MailError::Invalid(
            "unsafe-storage: loop and service identity collision",
        ));
    }
    Ok(())
}

/// Execute only explicit private provisioning forms; never enable a service.
pub fn entry(arguments: &[OsString], _output: &mut dyn Write, report: &mut dyn Write) -> u8 {
    super::worker_provision::refusing_entry(arguments, report, run)
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use superloop_cli_common::platform::identity::{Role, TokenIdentity};

    use super::super::configuration_store::tests as configuration;
    use super::*;

    /// Stand-in for a service whose identity no ordinary process holds.
    ///
    /// # Panics
    /// Panics if the host does not derive the identity.
    pub fn stranger() -> Principal {
        Principal::for_role("omega", Role::Workers).expect("service stand-in")
    }

    /// The refusal of a loop that this process has not entered, whose identity the
    /// platform layer can or cannot name.
    pub const fn loop_refusal(nameable: bool) -> &'static str {
        if nameable {
            "identity-strength-insufficient: mail provisioning requires an entry into the loop"
        } else {
            "identity-strength-insufficient: mail requires the loop identity of the entry service"
        }
    }

    /// A folder step that succeeds without folders.
    #[expect(clippy::unnecessary_wraps, reason = "the form of a folder step")]
    pub const fn settled(_root: &Directory) -> Result<()> {
        Ok(())
    }

    /// A folder step that is interrupted.
    pub const fn interrupted(_root: &Directory) -> Result<()> {
        Err(MailError::Invalid("injected folder interruption"))
    }

    /// Four registered loops; all but `delta` have a ledger entry without mailboxes.
    pub struct Fixture {
        pub home: PathBuf,
    }

    impl Fixture {
        /// # Panics
        /// Panics if the fixture cannot be written.
        pub fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let home = std::env::temp_dir().join(format!(
                "mail-provision-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            configuration::private_directory(&home);
            let fixture = Self { home };
            for name in [".config", ".config/loops", ".var", ".var/loops"] {
                fixture.private(name);
            }
            for name in ["alpha", "delta"] {
                fixture.private(&format!(".var/loops/{name}"));
                fixture.private(&format!(".var/loops/{name}/private"));
            }
            fixture.configure(
                "registry.toml",
                "namespace='org.superloop-tools.loophome.registry'\nversion=[1,0,0]\nloops=[{name='alpha',boundary='owner',launch='work/alpha'},{name='beta',boundary='lock',launch='work/beta'},{name='gamma',boundary='entry-service',launch='work/gamma'},{name='delta',boundary='owner',launch='work/delta'}]\n",
            );
            fixture.configure(
                "allocations.toml",
                "[alpha]\nworkers = [\"worker-1\", \"worker-2\"]\n[beta]\nworkers = [\"worker-1\"]\n[gamma]\nworkers = [\"worker-1\"]\n",
            );
            fixture
        }

        /// Create one private directory below the home.
        pub fn private(&self, name: &str) {
            configuration::private_directory(&self.home.join(name));
        }

        /// Write one private file into the owner's configuration.
        ///
        /// # Panics
        /// Panics if the name is taken or the file cannot be written.
        pub fn configure(&self, name: &str, source: &str) {
            let parent = Dir::open_root(&self.home.join(".config/loops")).expect("configuration");
            io::create_new(&parent, name)
                .expect("configuration file")
                .write_all(source.as_bytes())
                .expect("configuration");
        }

        /// Every path below the home with the content of the files.
        ///
        /// # Panics
        /// Panics if the tree cannot be read.
        pub fn content(&self) -> Vec<(PathBuf, Vec<u8>)> {
            let mut pending = vec![self.home.clone()];
            let mut content = Vec::new();
            while let Some(path) = pending.pop() {
                if path.is_dir() {
                    for entry in fs::read_dir(&path).expect("directory") {
                        pending.push(entry.expect("entry").path());
                    }
                    content.push((path, Vec::new()));
                } else {
                    let bytes = fs::read(&path).expect("file");
                    content.push((path, bytes));
                }
            }
            content.sort();
            content
        }

        /// # Panics
        /// Panics if the ledger is invalid.
        pub fn has_mailbox(&self, name: &str) -> bool {
            Allocations::read(&allocations_path(&self.home))
                .expect("ledger")
                .get(name)
                .expect("allocation")
                .mailbox
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _removed = fs::remove_dir_all(&self.home);
        }
    }

    fn refusal(result: Result<()>) -> String {
        result.expect_err("refusal").to_string()
    }

    /// ´claim:loophome:windows-mail-provisioning-completes-after-an-interruption´
    /// ´test:unit:windows-mail-provisioning-completes-after-an-interruption´
    #[test]
    fn windows_mail_provisioning_completes_after_an_interruption() {
        let fixture = Fixture::new();
        assert_eq!(
            refusal(provision(&fixture.home, "alpha", &stranger(), interrupted)),
            "injected folder interruption"
        );
        assert!(fixture.has_mailbox("alpha"));
        assert!(!fixture.has_mailbox("beta"));
        for name in [".var/loops/.mail-service", ".var/loops/alpha/.mail-staging"] {
            let held = Dir::open_root(&fixture.home.join(name)).expect("service directory");
            store::private(&held, true).expect("private rule");
        }
        let before = fixture.content();
        provision(&fixture.home, "alpha", &stranger(), settled).expect("completed");
        assert_eq!(fixture.content(), before);
    }

    /// ´claim:loophome:windows-mail-provisioning-command-refuses-before-any-change´
    /// ´test:unit:windows-mail-provisioning-command-changes-nothing´
    #[test]
    fn windows_mail_provisioning_command_changes_nothing() {
        let fixture = Fixture::new();
        let before = fixture.content();
        let home = fixture.home.clone().into_os_string();
        let provision = ["_mail-provision".into(), home, "alpha".into()];
        assert_eq!(
            refusal(run(&provision, &stranger())),
            "host-unsupported: mailbox provisioning requires measured participant access to shared folders"
        );
        assert!(refusal(run(&provision[..2], &stranger())).starts_with("usage: "));
        assert_eq!(fixture.content(), before);
    }

    /// Only the boundary `owner` gives the loop's identity to this process, the service is
    /// neither the account nor a mark in the token, and a loop without an allocation has
    /// no worker names to record.
    ///
    /// ´claim:loophome:windows-mail-provisioning-refuses-unprovisionable-loops´
    /// ´test:unit:windows-mail-provisioning-refuses-unprovisionable-loops´
    #[test]
    fn windows_mail_provisioning_refuses_unprovisionable_loops() {
        let fixture = Fixture::new();
        let before = fixture.content();
        let nameable = Principal::for_role("gamma", Role::Loop).is_ok();
        for (name, reason) in [
            ("beta", "host-unsupported: mail endpoint "),
            ("gamma", loop_refusal(nameable)),
            ("omega", "unknown loop: omega"),
            ("delta", "missing worker allocation for loop: delta"),
        ] {
            let found = refusal(provision(&fixture.home, name, &stranger(), settled));
            assert!(found.starts_with(reason), "{name}: {found}");
        }
        let token = TokenIdentity::current().expect("token");
        let mark = token.groups.into_iter().next().expect("group mark");
        for service in [token.user, mark] {
            assert_eq!(
                refusal(provision(&fixture.home, "alpha", &service, settled)),
                "unsafe-storage: loop and service identity collision"
            );
        }
        assert_eq!(fixture.content(), before);
    }

    /// The question whether the process has entered comes first, so an entered process
    /// meets the second refusal instead of a folder in the profile.
    ///
    /// ´claim:loophome:windows-mail-provisioning-never-uses-the-profile-folder-of-a-service-loop´
    /// ´test:unit:windows-mail-provisioning-refuses-an-entered-service-loop´
    #[test]
    fn windows_mail_provisioning_refuses_an_entered_service_loop() {
        const IN_AREA: &str = "host-unsupported: mail endpoint requires a mailbox outside the area";
        let fixture = Fixture::new();
        let registry = crate::load_registry(&fixture.home.join(".config/loops/registry.toml"))
            .expect("registry");
        let row = |name| registry.row(name, &fixture.home).expect("row");
        let service = row("gamma");
        assert_eq!(refusal(admit_loop(&service, false)), loop_refusal(true));
        assert_eq!(refusal(admit_loop(&service, true)), IN_AREA);
        assert_eq!(
            directory::mail_home(&service)
                .expect_err("no home")
                .to_string(),
            IN_AREA
        );
        let owner = row("alpha");
        admit_loop(&owner, true).expect("own loop");
        assert_eq!(directory::mail_home(&owner).expect("home"), owner.home);
    }

    /// ´claim:loophome:windows-mail-provisioning-waits-for-both-configuration-locks´
    /// ´test:unit:windows-mail-provisioning-waits-for-both-configuration-locks´
    #[test]
    fn windows_mail_provisioning_waits_for_both_configuration_locks() {
        for name in [DIRECTORY_LOCK, LEDGER_LOCK] {
            let fixture = Fixture::new();
            let parent = configuration_root(&fixture.home).expect("configuration");
            let prepared = ConfigurationStore::path(&fixture.home.join(".var/loops/alpha/private"));
            std::thread::scope(|scope| {
                let held = exclusive_lock(&parent, name).expect("held lock");
                let (sender, receiver) = std::sync::mpsc::channel();
                let home = &fixture.home;
                scope.spawn(move || {
                    let result = provision(home, "alpha", &stranger(), settled);
                    sender.send(result).expect("result");
                });
                // The loop's configuration is the last step before the locks.
                let start = std::time::Instant::now();
                while !prepared.exists() {
                    assert!(start.elapsed() < Duration::from_secs(30), "{name}");
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(
                    receiver.recv_timeout(Duration::from_millis(300)).is_err(),
                    "{name}"
                );
                assert!(!fixture.has_mailbox("alpha"), "{name}");
                let ledger_lock = fixture.home.join(".config/loops").join(LEDGER_LOCK);
                assert_eq!(ledger_lock.exists(), name == LEDGER_LOCK);
                drop(held);
                receiver.recv().expect("end").expect("provisioned");
            });
            assert!(fixture.has_mailbox("alpha"), "{name}");
        }
    }

    /// ´claim:loophome:windows-mail-provisioning-refuses-and-keeps-foreign-settings´
    /// ´test:unit:windows-mail-provisioning-keeps-foreign-settings´
    #[test]
    fn windows_mail_provisioning_keeps_foreign_settings() {
        let fixture = Fixture::new();
        let settings = "version = 1\nrole = \"mail\"\ndurability = \"synced\"\n";
        fixture.configure(SETTINGS, settings);
        let before = fixture.content();
        assert!(
            refusal(provision(&fixture.home, "alpha", &stranger(), settled))
                .starts_with("durability-undeclared: ")
        );
        assert_eq!(fixture.content(), before);
        // Settings that appear after the first check refuse under the locks as well.
        assert!(refusal(reserve(&fixture.home, "alpha")).starts_with("durability-undeclared: "));
        assert!(!fixture.has_mailbox("alpha"));
    }

    /// ´claim:loophome:windows-mail-steps-check-the-identity-they-run-under´
    /// ´test:unit:windows-mail-steps-check-the-identity-they-run-under´
    #[test]
    fn windows_mail_steps_check_the_identity_they_run_under() {
        let fixture = Fixture::new();
        fixture.private(".var/loops/.mail-service");
        let held = Principal::current().expect("identity");
        let private = fixture.home.join(".var/loops/alpha/private");
        let configure = ["_mail-configure".into(), private.clone().into_os_string()];
        let journal = [
            "_mail-journal".into(),
            fixture.home.clone().into_os_string(),
        ];
        let before = fixture.content();
        assert_eq!(
            refusal(run(&configure, &held)),
            "unsafe-storage: loop and service identity collision"
        );
        assert_eq!(
            refusal(run(&journal, &stranger())),
            "unsafe-storage: dedicated service identity required"
        );
        assert_eq!(fixture.content(), before);
        run(&configure, &stranger()).expect("configuration of the loop");
        assert!(ConfigurationStore::path(&private).exists());
        run(&journal, &held).expect("new journal");
        run(&journal, &held).expect("existing journal");
    }
}
