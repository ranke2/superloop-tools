//! Worker identity receipts and mailbox lifetimes on Windows.
//!
//! The Unix sibling runs as namespace root and enters the loop's identity in a child
//! process. Here only a loop with the boundary `owner` is coordinated, whose identity is
//! that of this process. A lock file inside the receipt directory stands for the lock on
//! that directory. Paths are followed by name after a check of every ancestor; no
//! capability passes between processes.
//!
//! The command refuses before its first change: a container's work under the rules of the
//! mailbox folders is unmeasured, and the platform layer has no count of the processes
//! that hold a worker's identity.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::os::windows::io::AsHandle as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use superloop_cli_common::platform::access::verify_only_trusted_can_replace;
use superloop_cli_common::platform::dir::Access;
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::lock::LockMode;

use super::birth::{self, Identity};
use super::command::{journal_root, require_service, service_identity};
use super::configuration_store::{ConfigurationStore, temporary};
use super::journal::{Directory, MailError, Result, release_reservation_family};
use super::provision::{
    FolderStep, exclusive_lock, own_loop_identity, owned, participant_folders, private_directory,
    refused, require_loop, retained_lock, text,
};
use super::{directory, io, store};
use crate::LoopRecord;
use crate::allocations::{Allocations, allocations_path};

const BIRTHS: &str = ".mail-births";
/// The lock file that stands for the receipt directory. The prefix marks every entry
/// that is no receipt.
const BIRTH_LOCK: &str = ".birth-lock";
/// Implementation bound for protected receipt metadata, not a lexical name bound.
const MAX_RECEIPT_BYTES: u64 = 4096;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    identity: Identity,
    retired: bool,
}

fn receipt_name(identity: &Identity) -> String {
    format!(
        "name-{}.toml",
        super::journal::digest(identity.name.as_bytes())
    )
}

const fn invalid() -> MailError {
    MailError::Invalid("unsafe-storage: worker birth receipt")
}

fn admit(prior: Option<&Receipt>, identity: &Identity, phase: &str) -> Result<()> {
    if let Some(saved) = prior {
        if saved.retired && phase != "retire" {
            return Err(MailError::Invalid(
                "retired-worker: this worker birth name is retired; prepare a fresh worker lifetime",
            ));
        }
        if saved.identity != *identity {
            return Err(invalid());
        }
    }
    Ok(())
}

fn read_receipts(root: &Directory) -> Result<Vec<Receipt>> {
    store::private(root, true)?;
    let mut receipts = Vec::new();
    let mut names = BTreeSet::new();
    let mut references = BTreeSet::new();
    let mut uids = BTreeSet::new();
    for name in io::names(root)? {
        let name = name.to_str().ok_or_else(invalid)?;
        if name.starts_with(".birth-") {
            continue;
        }
        let bytes = io::bounded_own(&store::open(root, name, false)?, MAX_RECEIPT_BYTES)?;
        let receipt: Receipt = toml::from_str(std::str::from_utf8(&bytes).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        let identity = &receipt.identity;
        birth::validate(identity)?;
        if name != receipt_name(identity)
            || !names.insert(identity.name.clone())
            || !references.insert(identity.reservation.clone())
            || (!receipt.retired && !uids.insert(identity.uid))
        {
            return Err(invalid());
        }
        receipts.push(receipt);
    }
    Ok(receipts)
}

/// Write one receipt. Only retirement replaces an earlier one.
fn write_receipt(root: &Directory, identity: &Identity, retired: bool) -> Result<()> {
    let bytes = toml::to_string(&Receipt {
        identity: identity.clone(),
        retired,
    })
    .map_err(|_| invalid())?;
    let (staged, mut file) = temporary(root, "birth", &io::private_rule()?)?;
    file.write_all(bytes.as_bytes())?;
    drop(file);
    io::rename(root, &staged, &receipt_name(identity), retired)?;
    io::sync_directory(root)
}

fn registered(home: &Path, name: &str) -> Result<LoopRecord> {
    let canonical = home.join(".config/loops/registry.toml");
    let row = |path: &Path| {
        crate::load_registry(path)
            .and_then(|registry| registry.row(name, home))
            .map_err(refused)
    };
    let found = row(&canonical)?;
    let selected = crate::registry_path(std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(), home);
    if selected != canonical {
        let selected = row(&selected)?;
        if selected.boundary != found.boundary || selected.home != found.home {
            return Err(MailError::Invalid(
                "invalid-directory: worker birth registry differs from service registry",
            ));
        }
    }
    Ok(found)
}

/// Require a receipt for every worker directory.
fn history(parent: &Directory, receipts: &[Receipt]) -> Result<()> {
    let workers = match io::child_directory(parent, "workers".as_ref(), Access::Read) {
        Ok(workers) => workers,
        Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    verify_only_trusted_can_replace(workers.as_handle(), &owner_and_host()?)?;
    let expected = receipts
        .iter()
        .map(|receipt| receipt.identity.name.as_str())
        .collect::<BTreeSet<_>>();
    for name in io::names(&workers)? {
        if !name.to_str().is_some_and(|name| expected.contains(name)) {
            return Err(MailError::Invalid(
                "invalid-directory: worker history requires reconciliation",
            ));
        }
    }
    Ok(())
}

/// Read the reservation numbers of live workers from the registered loop's directory.
/// On this host no identity follows from a number.
///
/// # Errors
/// Refuses unsafe receipts, a missing lock file, worker directories without a receipt and
/// a loop with the boundary `entry-service`, whose receipts would lie in its area.
pub fn reserved_uids(home: &Path, loop_name: &str) -> Result<BTreeSet<u32>> {
    let row = registered(home, loop_name)?;
    let parent = match owned(directory::mail_home(&row)?) {
        Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            return Ok(BTreeSet::new());
        }
        held => held?,
    };
    let births = match store::open_directory(&parent, BIRTHS) {
        Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            history(&parent, &[])?;
            return Ok(BTreeSet::new());
        }
        held => held?,
    };
    let _lifetimes = retained_lock(&births, BIRTH_LOCK, LockMode::Shared)?;
    let receipts = read_receipts(&births)?;
    history(&parent, &receipts)?;
    Ok(receipts
        .into_iter()
        .filter(|receipt| !receipt.retired)
        .map(|receipt| receipt.identity.uid)
        .collect())
}

/// The step that requires that no process holds a worker's identity.
type QuietStep = fn(&Principal) -> Result<()>;

/// Return the step that retirement runs under the receipt lock, directly before it takes
/// the mailbox back. Callers ask for it before their first change.
///
/// # Errors
/// Always refuses: the platform layer has no such count, and an unknown count must not
/// pass for none.
const fn worker_quiet() -> Result<QuietStep> {
    Err(MailError::Invalid(
        "host-unsupported: worker retirement requires a count of the worker's processes",
    ))
}

/// Run one step of the loop-owned configuration transaction.
fn state(private: &Path, service: &Principal, phase: &str, identity: &Identity) -> Result<()> {
    let mut store = if phase == "verify-only" {
        ConfigurationStore::open_existing(private, service)?
    } else {
        ConfigurationStore::open_prepared(private, service)?
    };
    match phase {
        "reserve" => birth::reserve(&mut store, identity),
        "activate" => birth::activate(&mut store, identity),
        "retire" => birth::retire(&mut store, identity),
        "verify" | "verify-only" => birth::verify(&store, identity),
        "verify-retired" => birth::verify_retired(&store, identity),
        "unreserved" => birth::unreserved(&store, identity),
        _ => Err(invalid()),
    }
}

/// One worker lifetime of an admitted loop.
struct Lifetime<'a> {
    home: &'a Path,
    row: &'a LoopRecord,
    service: &'a Principal,
    worker: &'a Principal,
    identity: &'a Identity,
}

impl Lifetime<'_> {
    fn state(&self, phase: &str) -> Result<()> {
        state(
            &directory::mail_home(self.row)?.join("private"),
            self.service,
            phase,
            self.identity,
        )
    }

    /// Reserve, finish, verify or retire the lifetime under the receipt lock. A repeated
    /// call completes an interrupted one: the receipt precedes the loop's configuration
    /// at birth and follows it at retirement, which refuses without a `quiet` step.
    fn settle(&self, phase: &str, folders: FolderStep, quiet: Option<QuietStep>) -> Result<()> {
        let parent = owned(directory::mail_home(self.row)?)?;
        let (births, _lifetime) = if phase == "verify-only" {
            let births = store::open_directory(&parent, BIRTHS)?;
            let lock = retained_lock(&births, BIRTH_LOCK, LockMode::Exclusive)?;
            (births, lock)
        } else {
            let births = private_directory(&parent, BIRTHS)?;
            let lock = exclusive_lock(&births, BIRTH_LOCK)?;
            (births, lock)
        };
        let receipts = read_receipts(&births)?;
        let prior = receipts
            .iter()
            .find(|saved| saved.identity.name == self.identity.name);
        admit(prior, self.identity, phase)?;
        if prior.is_none() {
            if phase != "reserve"
                || receipts.iter().any(|saved| {
                    (!saved.retired && saved.identity.uid == self.identity.uid)
                        || saved.identity.reservation == self.identity.reservation
                })
            {
                return Err(invalid());
            }
            history(&parent, &receipts)?;
            // A missing receipt cannot stand for an older binding that survives in the
            // loop's configuration.
            self.state("unreserved")?;
            write_receipt(&births, self.identity, false)?;
        }
        match phase {
            "retire" => {
                if prior.is_some_and(|receipt| receipt.retired) {
                    return Ok(());
                }
                quiet.ok_or_else(invalid)?(self.worker)?;
                folders(&parent)?;
                self.state("retire")?;
                release_pins(self.home, &self.row.name, self.identity)?;
                write_receipt(&births, self.identity, true)
            }
            "verify" | "verify-only" => {
                folders(&parent)?;
                self.state(phase)
            }
            _ => {
                self.state("reserve")?;
                folders(&parent)?;
                if phase == "finish" {
                    self.state("activate")?;
                }
                Ok(())
            }
        }
    }
}

fn release_pins(home: &Path, loop_name: &str, identity: &Identity) -> Result<()> {
    release_reservation_family(&journal_root(home)?, &identity.pin_family(loop_name))
}

/// Check loop, worker and host before the first change of a lifetime.
fn coordinate(
    home: &Path,
    loop_name: &str,
    identity: &Identity,
    phase: &str,
    service: &Principal,
) -> Result<()> {
    if !matches!(
        phase,
        "reserve" | "finish" | "retire" | "verify" | "verify-only"
    ) {
        return Err(invalid());
    }
    birth::validate(identity)?;
    let row = registered(home, loop_name)?;
    own_loop_identity(&row)?;
    let allocations = Allocations::read(&allocations_path(home)).map_err(refused)?;
    let worker = directory::worker_identity(&allocations, loop_name, &identity.name)?;
    let quiet = if phase == "retire" {
        Some(worker_quiet()?)
    } else {
        None
    };
    let folders = participant_folders()?;
    Lifetime {
        home,
        row: &row,
        service,
        worker: &worker,
        identity,
    }
    .settle(phase, folders, quiet)
}

/// Run one private worker form. No form names the service: its identity is derived.
pub(super) fn run(arguments: &[OsString], service: &Principal) -> Result<()> {
    let [mode, scope @ .., name, uid, reservation] = arguments else {
        return Err(invalid());
    };
    let identity = Identity {
        name: text(name)?.into(),
        uid: text(uid)?.parse().map_err(|_| invalid())?,
        reservation: text(reservation)?.into(),
    };
    match scope {
        [home, loop_name, phase] if mode == "_mail-worker-birth" => {
            require_loop(service)?;
            coordinate(
                Path::new(home),
                text(loop_name)?,
                &identity,
                text(phase)?,
                service,
            )
        }
        [private, phase] if mode == "_mail-worker-state" => {
            require_loop(service)?;
            state(Path::new(private), service, text(phase)?, &identity)
        }
        [home, loop_name] if mode == "_mail-worker-pins" => {
            require_service(service)?;
            let loop_name = text(loop_name)?;
            crate::registry::validate_name(loop_name).map_err(refused)?;
            release_pins(Path::new(home), loop_name, &identity)
        }
        _ => Err(invalid()),
    }
}

/// Derive the service identity for a private form, run it and report a refusal.
pub(super) fn refusing_entry(
    arguments: &[OsString],
    report: &mut dyn Write,
    run: fn(&[OsString], &Principal) -> Result<()>,
) -> u8 {
    let word = arguments
        .first()
        .map(|word| word.to_string_lossy())
        .unwrap_or_default();
    match service_identity(&word).and_then(|service| run(arguments, &service)) {
        Ok(()) => 0,
        Err(error) => {
            let _written = writeln!(report, "{error}");
            2
        }
    }
}

/// Dispatch the private worker forms without activating a service.
pub fn entry(arguments: &[OsString], report: &mut dyn Write) -> u8 {
    refusing_entry(arguments, report, run)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use superloop_cli_common::platform::access::{AccessEntry, Reach, Rights, grant};
    use superloop_cli_common::platform::dir::Dir;
    use superloop_cli_common::platform::identity::Role;

    use super::super::provision::provision;
    use super::super::provision::tests::{Fixture, interrupted, loop_refusal, settled, stranger};
    use super::*;

    fn identity(name: &str, uid: u32) -> Identity {
        Identity {
            name: name.into(),
            uid,
            reservation: format!("lane:{name}"),
        }
    }

    /// A home whose loop `alpha` has mail state.
    fn provisioned() -> Fixture {
        let fixture = Fixture::new();
        provision(&fixture.home, "alpha", &stranger(), settled).expect("provisioned");
        fixture
    }

    fn settle(
        fixture: &Fixture,
        identity: &Identity,
        phase: &str,
        folders: FolderStep,
    ) -> Result<()> {
        settle_counted(fixture, identity, phase, folders, Some(vacant))
    }

    fn settle_counted(
        fixture: &Fixture,
        identity: &Identity,
        phase: &str,
        folders: FolderStep,
        quiet: Option<QuietStep>,
    ) -> Result<()> {
        let allocations = Allocations::read(&allocations_path(&fixture.home)).expect("ledger");
        Lifetime {
            home: &fixture.home,
            row: &registered(&fixture.home, "alpha").expect("row"),
            service: &stranger(),
            worker: &directory::worker_identity(&allocations, "alpha", &identity.name)
                .expect("worker"),
            identity,
        }
        .settle(phase, folders, quiet)
    }

    /// A count that finds no process.
    #[expect(clippy::unnecessary_wraps, reason = "the form of a quiet step")]
    const fn vacant(_worker: &Principal) -> Result<()> {
        Ok(())
    }

    /// A count that finds a process.
    const fn occupied(_worker: &Principal) -> Result<()> {
        Err(MailError::Invalid("injected running worker"))
    }

    fn refusal(result: Result<()>) -> String {
        result.expect_err("refusal").to_string()
    }

    fn births(fixture: &Fixture) -> Dir {
        Dir::open_root(&fixture.home.join(".var/loops/alpha").join(BIRTHS)).expect("receipts")
    }

    fn uids(fixture: &Fixture) -> Result<BTreeSet<u32>> {
        reserved_uids(&fixture.home, "alpha")
    }

    /// ´claim:loophome:windows-worker-lifetime-keeps-its-receipt-to-the-end´
    /// ´test:unit:windows-worker-lifetime-keeps-its-receipt-to-the-end´
    #[test]
    fn windows_worker_lifetime_keeps_its_receipt_to_the_end() {
        let fixture = provisioned();
        let worker = identity("worker-1", 3000);
        assert!(uids(&fixture).expect("fresh history").is_empty());
        for phase in ["reserve", "finish", "verify", "verify-only"] {
            settle(&fixture, &worker, phase, settled).expect(phase);
            assert_eq!(uids(&fixture).expect("live"), BTreeSet::from([3000]));
        }
        for _ in 0..2 {
            settle(&fixture, &worker, "retire", settled).expect("retirement and its retry");
            assert!(uids(&fixture).expect("released").is_empty());
        }
        let private = fixture.home.join(".var/loops/alpha/private");
        state(&private, &stranger(), "verify-retired", &worker).expect("terminal binding");
        assert!(
            refusal(settle(&fixture, &worker, "reserve", settled)).starts_with("retired-worker:")
        );

        // The number is free again, the name and its reservation stay taken.
        settle(&fixture, &identity("worker-2", 3000), "reserve", settled).expect("reused number");
        let receipts = read_receipts(&births(&fixture)).expect("receipts");
        assert_eq!(receipts.len(), 2);
        assert!(
            receipts
                .iter()
                .any(|receipt| receipt.retired && receipt.identity == worker)
        );
    }

    /// ´claim:loophome:windows-worker-lifetime-resumes-after-an-interruption´
    /// ´test:unit:windows-worker-lifetime-resumes-after-an-interruption´
    #[test]
    fn windows_worker_lifetime_resumes_after_an_interruption() {
        let fixture = provisioned();
        let worker = identity("worker-1", 3000);
        for (phase, live) in [("reserve", true), ("finish", true), ("retire", false)] {
            assert_eq!(
                refusal(settle(&fixture, &worker, phase, interrupted)),
                "injected folder interruption"
            );
            assert_eq!(uids(&fixture).expect("kept"), BTreeSet::from([3000]));
            assert!(
                phase == "retire" || settle(&fixture, &worker, "verify", settled).is_err(),
                "{phase} must not activate the worker"
            );
            settle(&fixture, &worker, phase, settled).expect(phase);
            assert_eq!(uids(&fixture).expect("completed").contains(&3000), live);
        }
    }

    /// The count precedes the return of the folders, and a finished retirement needs none.
    ///
    /// ´claim:loophome:windows-worker-retirement-counts-processes-before-any-change´
    /// ´test:unit:windows-worker-retirement-counts-processes-before-any-change´
    #[test]
    fn windows_worker_retirement_counts_processes_before_any_change() {
        let fixture = provisioned();
        let worker = identity("worker-1", 3000);
        settle(&fixture, &worker, "reserve", settled).expect("reserve");
        settle(&fixture, &worker, "finish", settled).expect("finish");
        let before = fixture.content();
        for (quiet, reason) in [
            (Some(occupied as QuietStep), "injected running worker"),
            (None, "unsafe-storage: worker birth receipt"),
        ] {
            let refused = settle_counted(&fixture, &worker, "retire", interrupted, quiet);
            assert_eq!(refusal(refused), reason);
            assert_eq!(fixture.content(), before);
        }
        settle(&fixture, &worker, "retire", settled).expect("retirement");
        settle_counted(&fixture, &worker, "retire", interrupted, Some(occupied))
            .expect("finished retirement");
    }

    /// ´claim:loophome:windows-worker-birth-refuses-changed-and-duplicate-identities´
    /// ´test:unit:windows-worker-birth-refuses-changed-and-duplicate-identities´
    #[test]
    fn windows_worker_birth_refuses_changed_and_duplicate_identities() {
        let fixture = provisioned();
        let worker = identity("worker-1", 3000);
        for phase in ["finish", "retire", "verify", "verify-only"] {
            assert!(
                settle(&fixture, &worker, phase, settled).is_err(),
                "{phase}"
            );
        }
        assert!(uids(&fixture).expect("no birth").is_empty());
        settle(&fixture, &worker, "reserve", settled).expect("birth");
        let shared_reservation = Identity {
            reservation: worker.reservation.clone(),
            ..identity("worker-2", 3001)
        };
        for other in [
            identity("worker-1", 3001),
            identity("worker-2", 3000),
            shared_reservation,
        ] {
            assert_eq!(
                refusal(settle(&fixture, &other, "reserve", settled)),
                "unsafe-storage: worker birth receipt"
            );
        }
        assert_eq!(read_receipts(&births(&fixture)).expect("one").len(), 1);

        // A lost receipt does not free a binding that the configuration still holds.
        fs::remove_file(
            fixture
                .home
                .join(".var/loops/alpha")
                .join(BIRTHS)
                .join(receipt_name(&worker)),
        )
        .expect("lost receipt");
        assert!(settle(&fixture, &worker, "reserve", settled).is_err());
        assert!(read_receipts(&births(&fixture)).expect("none").is_empty());
    }

    /// ´claim:loophome:windows-worker-receipts-refuse-foreign-rules-and-unknown-workers´
    /// ´test:unit:windows-worker-receipts-refuse-foreign-rules-and-unknown-workers´
    #[test]
    fn windows_worker_receipts_refuse_foreign_rules_and_unknown_workers() {
        let fixture = provisioned();
        let worker = identity("worker-1", 3000);
        settle(&fixture, &worker, "reserve", settled).expect("birth");
        fixture.private(".var/loops/alpha/workers");
        fixture.private(".var/loops/alpha/workers/worker-1");
        assert_eq!(uids(&fixture).expect("known"), BTreeSet::from([3000]));
        fixture.private(".var/loops/alpha/workers/worker-2");
        assert_eq!(
            uids(&fixture).expect_err("unknown worker").to_string(),
            "invalid-directory: worker history requires reconciliation"
        );
        fs::remove_dir(fixture.home.join(".var/loops/alpha/workers/worker-2")).expect("removal");
        uids(&fixture).expect("reconciled");

        let receipt = births(&fixture)
            .open_file(receipt_name(&worker).as_ref(), Access::Manage)
            .expect("receipt");
        let _entry = grant(
            receipt.as_handle(),
            AccessEntry {
                principal: stranger(),
                rights: Rights::Read,
                reach: Reach::Object,
            },
        )
        .expect("foreign entry");
        assert!(
            uids(&fixture)
                .expect_err("foreign rule")
                .to_string()
                .starts_with("unsafe-storage: access-policy-mismatch: ")
        );
    }

    /// ´claim:loophome:windows-worker-preview-creates-no-receipt-storage´
    /// ´test:unit:windows-worker-preview-creates-no-receipt-storage´
    #[test]
    fn windows_worker_preview_creates_no_receipt_storage() {
        let fixture = provisioned();
        let worker = identity("worker-1", 3000);
        let before = fixture.content();
        assert!(settle(&fixture, &worker, "verify-only", settled).is_err());
        assert_eq!(fixture.content(), before);
        // Receipts without their lock file are lost state, not a fresh history.
        fixture.private(&format!(".var/loops/alpha/{BIRTHS}"));
        let before = fixture.content();
        assert!(uids(&fixture).is_err());
        assert!(settle(&fixture, &worker, "verify-only", settled).is_err());
        assert_eq!(fixture.content(), before);
    }

    /// ´claim:loophome:windows-worker-command-refuses-before-any-change´
    /// ´test:unit:windows-worker-command-refuses-before-any-change´
    #[test]
    fn windows_worker_command_refuses_before_any_change() {
        const NO_RULE: &str = "host-unsupported: mailbox provisioning requires measured participant access to shared folders";
        let fixture = provisioned();
        let before = fixture.content();
        let birth = |loop_name: &str, phase: &str, name: &str| {
            let home = fixture.home.clone().into_os_string();
            let mut arguments = vec!["_mail-worker-birth".into(), home];
            arguments.extend([loop_name, phase, name, "3000", "lane:1"].map(OsString::from));
            refusal(run(&arguments, &stranger()))
        };
        for (phase, reason) in [
            ("reserve", NO_RULE),
            ("finish", NO_RULE),
            ("verify", NO_RULE),
            ("verify-only", NO_RULE),
            (
                "retire",
                "host-unsupported: worker retirement requires a count of the worker's processes",
            ),
            ("unreserved", "unsafe-storage: worker birth receipt"),
        ] {
            assert_eq!(birth("alpha", phase, "worker-1"), reason, "{phase}");
        }
        assert_eq!(
            birth("alpha", "reserve", "worker-3"),
            "unsafe-storage: worker identity outside allocation"
        );
        assert!(birth("alpha", "reserve", "nul").starts_with("name-not-representable: "));
        assert!(birth("beta", "reserve", "worker-1").starts_with("host-unsupported: "));
        let nameable = Principal::for_role("gamma", Role::Loop).is_ok();
        assert_eq!(
            birth("gamma", "reserve", "worker-1"),
            loop_refusal(nameable)
        );
        assert_eq!(fixture.content(), before);
    }

    /// The profile holds folders under the service loop's name, which are not its home.
    ///
    /// ´claim:loophome:windows-worker-receipts-of-a-service-loop-are-never-read-from-the-profile´
    /// ´test:unit:windows-worker-receipts-refuse-a-service-loop´
    #[test]
    fn windows_worker_receipts_refuse_a_service_loop() {
        const IN_AREA: &str = "host-unsupported: mail endpoint requires a mailbox outside the area";
        let fixture = provisioned();
        fixture.private(".var/loops/gamma");
        fixture.private(".var/loops/gamma/private");
        let before = fixture.content();
        let found = reserved_uids(&fixture.home, "gamma").expect_err("service loop");
        assert_eq!(found.to_string(), IN_AREA);
        let identity = identity("worker-1", 3000);
        let service = stranger();
        let lifetime = Lifetime {
            home: &fixture.home,
            row: &registered(&fixture.home, "gamma").expect("row"),
            service: &service,
            worker: &service,
            identity: &identity,
        };
        for phase in ["reserve", "finish", "retire", "verify", "verify-only"] {
            assert_eq!(
                refusal(lifetime.settle(phase, settled, Some(vacant))),
                IN_AREA
            );
        }
        assert_eq!(refusal(lifetime.state("reserve")), IN_AREA);
        assert_eq!(fixture.content(), before);
        assert!(uids(&fixture).expect("owner loop").is_empty());
    }

    /// ´claim:loophome:windows-worker-steps-check-the-identity-they-run-under´
    /// ´test:unit:windows-worker-steps-check-the-identity-they-run-under´
    #[test]
    fn windows_worker_steps_check_the_identity_they_run_under() {
        let fixture = provisioned();
        let held = Principal::current().expect("identity");
        let words = |mode: &str, scope: [OsString; 2]| {
            let mut arguments = vec![OsString::from(mode)];
            arguments.extend(scope);
            arguments.extend(["worker-1", "3000", "lane:worker-1"].map(OsString::from));
            arguments
        };
        let private = fixture.home.join(".var/loops/alpha/private");
        let reserve = words(
            "_mail-worker-state",
            [private.clone().into_os_string(), "reserve".into()],
        );
        let pins = words(
            "_mail-worker-pins",
            [fixture.home.clone().into_os_string(), "alpha".into()],
        );
        let before = fixture.content();
        assert_eq!(
            refusal(run(&reserve, &held)),
            "unsafe-storage: loop and service identity collision"
        );
        assert_eq!(
            refusal(run(&pins, &stranger())),
            "unsafe-storage: dedicated service identity required"
        );
        assert_eq!(fixture.content(), before);
        run(&reserve, &stranger()).expect("reserved binding");
        let worker = identity("worker-1", 3000);
        assert!(state(&private, &stranger(), "unreserved", &worker).is_err());
        run(&pins, &held).expect("empty pin family");
    }
}
