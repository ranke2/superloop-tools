//! The Windows participant directory on real NTFS directories.

use std::fs;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_cli_common::platform::access::{AccessEntry, AccessPolicy, Reach, Rights, grant};

use super::*;
use crate::allocations::tests::junction;
use crate::mail::acl::service_rule;
use crate::mail::configuration_store::ConfigurationStore;
use crate::mail::configuration_store::tests::{
    directory_with, lose_grant, private_directory, service,
};
use crate::mail::directory::MAX_CONFIGURATION_BYTES;
use crate::mail::publication::tests::{Fixture as Mailboxes, first_reader};

const EMPTY: &str = "workers=[]\n[mail]\nversion=1\nallow=[]\n";
const ACTIVE: &str = "workers=[{name='build-1',state='active'}]\n[mail]\nversion=1\nallow=[]\n";
const RETIRED: &str = "workers=[{name='build-1',state='retired'}]\n[mail]\nversion=1\nallow=[]\n";
const LEDGER: &str = "[alpha]\nworkers = [\"build-1\"]\nmailbox = true\n";
const UNNAMED: &str =
    "identity-strength-insufficient: mail requires the loop identity of the entry service";
const UNVERIFIED_BETA: &str = "beta: unsafe-storage: service credentials not verified: identity-strength-insufficient: mail requires the loop identity of the entry service";

fn current() -> Principal {
    Principal::current().expect("identity")
}

fn private() -> AccessPolicy {
    io::private_rule().expect("private rule")
}

fn run(name: &str) -> Principal {
    Principal::for_role("alpha", Role::Run(name)).expect("run identity")
}

/// Whether the platform layer can name the identity of an entered loop. Each case that
/// depends on it states both outcomes.
fn nameable() -> bool {
    Principal::for_role("beta", Role::Loop).is_ok()
}

fn row(name: &str, boundary: &str) -> String {
    format!("{{name='{name}',boundary='{boundary}',launch='work/{name}'}}")
}

/// A home with the loops root and an empty configuration directory.
struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let home = std::env::temp_dir().join(format!(
            "mail-directory-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_directory(&home);
        for name in [".config", ".config/loops", ".var", ".var/loops"] {
            private_directory(&home.join(name));
        }
        Self(home)
    }

    /// Create or replace one file with the rule.
    fn place(&self, path: &str, source: &str, rule: &AccessPolicy) {
        let path = self.0.join(path);
        let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("name");
        access::create_new_with(&parent, "replacement".as_ref(), rule)
            .expect("replacement")
            .write_all(source.as_bytes())
            .expect("content");
        io::rename(&parent, "replacement", name, true).expect("replaced file");
    }

    fn registry(&self, rows: &[String]) {
        self.place(
            ".config/loops/registry.toml",
            &format!(
                "namespace='org.superloop-tools.loophome.registry'\nversion=[1,0,0]\nloops=[{}]\n",
                rows.join(",")
            ),
            &private(),
        );
    }

    fn ledger(&self, source: &str) {
        self.place(".config/loops/allocations.toml", source, &private());
    }

    /// Give loop `alpha` a configuration that the named service reads.
    fn configure(&self, source: &str, service: &Principal) {
        let home = self.loop_home();
        if !home.exists() {
            private_directory(&home);
            private_directory(&home.join("private"));
            drop(ConfigurationStore::open(&home.join("private"), service).expect("configuration"));
        }
        self.reconfigure(source, &service_rule(service, false).expect("file rule"));
    }

    fn reconfigure(&self, source: &str, rule: &AccessPolicy) {
        self.place(
            ".var/loops/alpha/private/.config/mail/loop.toml",
            source,
            rule,
        );
    }

    fn loop_home(&self) -> PathBuf {
        self.0.join(".var/loops/alpha")
    }

    fn loop_row(&self) -> LoopRecord {
        self.record("owner")
    }

    fn record(&self, boundary: &str) -> LoopRecord {
        let source = format!(
            "namespace='org.superloop-tools.loophome.registry'\nversion=[1,0,0]\nloops=[{}]\n",
            row("alpha", boundary)
        );
        parse_registry(&source)
            .expect("registry")
            .row("alpha", &self.0)
            .expect("row")
    }

    /// A registered loop with one worker whose mailbox has every folder.
    fn with_worker(source: &str) -> Self {
        let fixture = Self::new();
        fixture.registry(&[row("alpha", "owner")]);
        fixture.ledger(LEDGER);
        fixture.configure(source, &current());
        let worker = fixture.worker();
        private_directory(worker.parent().expect("workers"));
        private_directory(&worker);
        private_directory(&worker.join(".mail-staging"));
        private_directory(&worker.join("mail"));
        for name in ["draft", "inbox", "outbox", "read", "sent"] {
            private_directory(&worker.join("mail").join(name));
        }
        fixture
    }

    fn worker(&self) -> PathBuf {
        self.loop_home().join("workers").join("build-1")
    }

    fn directory(&self, service: Principal) -> Directory {
        Directory {
            home: self.0.clone(),
            service,
            durability: Durability::Requested,
        }
    }

    fn inventory(&self) -> Inventory {
        self.directory(current()).inventory().expect("inventory")
    }

    /// The one refusal of the worker beside that of its loop.
    fn worker_refusal(&self) -> String {
        let inventory = self.inventory();
        assert!(inventory.actors.is_empty());
        let [first, second] = inventory.failures.as_slice() else {
            panic!("two refusals: {:?}", inventory.failures);
        };
        assert_eq!(first, "alpha: unsafe-storage: colliding actor identities");
        second
            .strip_prefix("alpha+build-1: ")
            .expect("worker refusal")
            .to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// Let one more identity change a directory's entries.
fn admit(path: &Path, principal: Principal) {
    let held = Dir::open_root_with(path, Access::Manage).expect("managed directory");
    let entry = AccessEntry {
        principal,
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let _mark = grant(held.as_handle(), entry).expect("entry");
}

fn set_rule(path: &Path, rule: &AccessPolicy) {
    let held = Dir::open_root_with(path, Access::Manage).expect("managed directory");
    access::apply(held.as_handle(), rule).expect("rule");
}

/// The rule of a folder that the worker `build-1` fills and empties.
fn worker_folder() -> AccessPolicy {
    AccessPolicy::shared_folder(current(), run("build-1"))
}

/// Give the worker's mailbox and its folders their rules.
fn open_to_worker(fixture: &Fixture) {
    let mailbox = fixture.worker().join("mail");
    for folder in ["draft", "inbox", "outbox", "read", "sent"] {
        set_rule(&mailbox.join(folder), &worker_folder());
    }
    set_rule(
        &mailbox,
        &AccessPolicy::owner_and_readers(current(), run("build-1")),
    );
}

/// # Panics
/// Panics if the operation succeeds.
fn refusal<T>(result: Result<T>) -> String {
    result.err().expect("refusal").to_string()
}

/// ´claim:loophome:windows-mail-snapshot-reads-the-loops-own-configuration-only´
/// ´test:unit:windows-mail-snapshot-reads-the-loops-own-configuration-only´
#[test]
fn windows_mail_snapshot_reads_the_loops_own_configuration_only() {
    let fixture = Fixture::new();
    fixture.configure(ACTIVE, &service());
    fixture.place(".config/loops/loop.toml", EMPTY, &private());
    let row = fixture.loop_row();
    let snapshot = Snapshot::open(&row, &service()).expect("snapshot");
    snapshot.config.active("build-1").expect("active worker");
    snapshot.current().expect("unchanged");
    drop(snapshot);

    // Another service, a lost grant on the way and a foreign rule all refuse.
    refusal(Snapshot::open(&row, &run("build-1")));
    lose_grant(&row.home.join("private/.config"));
    refusal(Snapshot::open(&row, &service()));
    drop(ConfigurationStore::open(&row.home.join("private"), &service()).expect("restored grant"));
    Snapshot::open(&row, &service()).expect("restored grant");
    fixture.reconfigure(ACTIVE, &private());
    refusal(Snapshot::open(&row, &service()));

    fs::remove_file(row.home.join("private/.config/mail/loop.toml")).expect("lost file");
    refusal(Snapshot::open(&row, &service()));
}

/// ´claim:loophome:windows-mail-snapshot-refuses-while-a-writer-works´
/// ´test:unit:windows-mail-snapshot-refuses-while-a-writer-works´
#[test]
fn windows_mail_snapshot_refuses_while_a_writer_works() {
    let fixture = Fixture::new();
    fixture.configure(ACTIVE, &service());
    let row = fixture.loop_row();
    let private = row.home.join("private");
    let writer = ConfigurationStore::open(&private, &service()).expect("writer");
    assert_eq!(
        refusal(Snapshot::open(&row, &service())),
        "changed-source: configuration update in progress"
    );
    drop(writer);
    let first = Snapshot::open(&row, &service()).expect("snapshot");
    let second = Snapshot::open(&row, &service()).expect("readers share the lock");
    let mail = Dir::open_root(&private.join(".config/mail")).expect("mail directory");
    let exclusive = || FileLock::try_acquire(&mail, LOCK.as_ref(), LockMode::Exclusive);
    exclusive().expect_err("a writer waits for readers");
    drop((first, second));
    exclusive().expect("free lock");
}

/// ´claim:loophome:windows-mail-snapshot-notices-replacement-growth-and-lost-grants´
/// ´test:unit:windows-mail-snapshot-notices-replacement-growth-and-lost-grants´
#[test]
fn windows_mail_snapshot_notices_replacement_growth_and_lost_grants() {
    let fixture = Fixture::new();
    fixture.configure(ACTIVE, &service());
    let row = fixture.loop_row();
    let path = row.home.join("private/.config/mail/loop.toml");
    let rule = service_rule(&service(), false).expect("file rule");
    let changed = "changed-source: configuration replaced before acceptance";

    // The same bytes in another file are a replacement too.
    let snapshot = Snapshot::open(&row, &service()).expect("snapshot");
    fixture.reconfigure(ACTIVE, &rule);
    assert_eq!(refusal(snapshot.current()), changed);
    drop(snapshot);

    let snapshot = Snapshot::open(&row, &service()).expect("snapshot");
    fs::write(&path, RETIRED).expect("rewritten in place");
    assert_eq!(refusal(snapshot.current()), changed);
    drop(snapshot);

    let snapshot = Snapshot::open(&row, &service()).expect("snapshot");
    let size = usize::try_from(MAX_CONFIGURATION_BYTES).expect("bounded size") + 1;
    fs::write(&path, format!("{EMPTY}#{}", "x".repeat(size))).expect("grown in place");
    let bound = "invalid-directory: mail configuration exceeds its bound";
    assert_eq!(refusal(snapshot.current()), bound);
    assert_eq!(refusal(Snapshot::open(&row, &service())), bound);
    drop(snapshot);

    fixture.reconfigure(ACTIVE, &rule);
    let snapshot = Snapshot::open(&row, &service()).expect("snapshot");
    let mail = Dir::open_root(path.parent().expect("parent")).expect("mail directory");
    let file = mail
        .open_file(CONFIGURATION.as_ref(), Access::Manage)
        .expect("managed file");
    access::apply(file.as_handle(), &private()).expect("lost grant");
    refusal(snapshot.current());
}

/// ´claim:loophome:windows-mail-decision-refuses-a-replaced-registry-and-names-each-inadmissible-recipient´
/// ´test:unit:windows-mail-decision-binds-registry-and-configuration´
#[test]
fn windows_mail_decision_binds_registry_and_configuration() {
    let fixture = Fixture::new();
    fixture.registry(&[row("alpha", "owner"), row("beta", "entry-service")]);
    fixture.configure(ACTIVE, &service());
    let directory = fixture.directory(service());
    let address = |text: &str| Address::parse(text).expect("address");
    let decision = directory
        .decision_key("alpha", "alpha+build-1")
        .expect("active recipient");
    assert_eq!(decision.digests().len(), 1);
    decision.current().expect("unchanged");
    fixture.registry(&[row("alpha", "owner"), row("beta", "entry-service")]);
    assert_eq!(
        refusal(decision.current()),
        "changed-source: registry replaced before acceptance"
    );
    drop(decision);

    for (sender, recipient, reason) in [
        (
            "alpha",
            "gamma",
            "unknown-recipient: loop is not registered",
        ),
        (
            "alpha",
            "alpha+absent",
            "unknown-recipient: worker is not registered",
        ),
        (
            "alpha+build-1",
            "beta",
            "outside-estate: worker recipient belongs to another loop",
        ),
        (
            "alpha",
            "beta+build-1",
            if nameable() { INSIDE_AREA } else { UNNAMED },
        ),
    ] {
        assert_eq!(
            refusal(directory.decision(&address(sender), &address(recipient))),
            reason,
            "{sender} to {recipient}"
        );
    }
    assert_eq!(
        refusal(Snapshot::open(&fixture.record("entry-service"), &service())),
        if nameable() { INSIDE_AREA } else { UNNAMED }
    );
}

/// ´claim:loophome:windows-mail-registry-refuses-foreign-writers-and-excess´
/// ´test:unit:windows-mail-registry-refuses-foreign-writers-and-excess´
#[test]
fn windows_mail_registry_refuses_foreign_writers_and_excess() {
    let fixture = Fixture::new();
    fixture.registry(&[]);
    fixture.ledger("");
    let directory = fixture.directory(current());
    assert!(
        directory
            .inventory()
            .expect("empty registry")
            .loops
            .is_empty()
    );
    let folder = fixture.0.join(".config/loops");
    let held = Dir::open_root(&folder).expect("configuration");
    let file = held
        .open_file("registry.toml".as_ref(), Access::Manage)
        .expect("managed registry");
    let entry = AccessEntry {
        principal: run("build-1"),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let mark = grant(file.as_handle(), entry).expect("foreign writer");
    let reason = refusal(directory.inventory());
    assert!(reason.contains("untrusted-replacer"), "{reason}");
    access::revoke(file.as_handle(), &mark).expect("withdrawn");
    directory.inventory().expect("trusted registry");

    fixture.ledger("[alpha]\nworkers = []\n");
    let reason = refusal(directory.inventory());
    assert!(reason.starts_with("invalid-directory: "), "{reason}");
    fixture.ledger("");
    fs::write(folder.join("registry.toml"), "#".repeat(65_537)).expect("grown in place");
    assert_eq!(
        refusal(directory.inventory()),
        "invalid-directory: loop registry exceeds its bound"
    );
}

/// ´claim:loophome:windows-mail-service-identity-is-held-by-the-process-and-is-no-worker-identity´
/// ´test:unit:windows-mail-service-identity-excludes-every-participant´
#[test]
fn windows_mail_service_identity_excludes_every_participant() {
    let fixture = Fixture::new();
    fixture.registry(&[row("alpha", "owner")]);
    fixture.ledger(LEDGER);
    let shared = Principal::for_role("alpha", Role::Workers).expect("worker identity");
    for (service, reason) in [
        (
            run("build-1"),
            "unsafe-storage: mail credential collides with actor identity",
        ),
        (
            shared,
            "unsafe-storage: mail credential collides with actor identity",
        ),
        (
            run("unlisted"),
            "unsafe-storage: process lacks the service identity",
        ),
    ] {
        assert_eq!(refusal(fixture.directory(service).inventory()), reason);
    }
    fixture.inventory();
}

/// The service may hold the identity of a loop that the platform layer cannot derive.
/// Each pass says so, also when it resolves another loop or the loop has no mailbox.
///
/// ´claim:loophome:windows-mail-service-names-loops-it-cannot-exclude´
/// ´test:unit:windows-mail-service-names-loops-it-cannot-exclude´
#[test]
fn windows_mail_service_names_loops_it_cannot_exclude() {
    let fixture = Fixture::new();
    fixture.registry(&[row("alpha", "owner"), row("beta", "entry-service")]);
    fixture.ledger(LEDGER);
    let selected = BTreeSet::from(["alpha".to_owned()]);
    let directory = fixture.directory(current());
    let (targets, accounting) = directory
        .resolve_for_admission_keys(&selected)
        .expect("resolution");
    for inventory in [targets, accounting, fixture.inventory().into_keys()] {
        assert_eq!(
            inventory
                .failures
                .iter()
                .any(|failure| failure == UNVERIFIED_BETA),
            !nameable(),
            "{:?}",
            inventory.failures
        );
    }

    fixture.registry(&[row("alpha", "owner")]);
    assert_eq!(
        fixture.inventory().failures,
        ["alpha: unsafe-storage: colliding actor identities"]
    );
}

/// The participant is complete, so only the service decides the refusal.
///
/// ´claim:loophome:windows-mail-directory-withholds-participants-from-an-unproven-service´
/// ´test:unit:windows-mail-directory-withholds-participants-from-an-unproven-service´
#[test]
fn windows_mail_directory_withholds_participants_from_an_unproven_service() {
    let fixture = Fixture::new();
    for (service, verified, reason) in [
        (current(), true, Some(SHARED_SERVICE)),
        (service(), false, Some(UNVERIFIED_SERVICE)),
        (service(), true, None),
    ] {
        let mailboxes = Mailboxes::new();
        let mut inventory = empty(BTreeSet::from(["alpha".to_owned()]));
        let address = Address::parse("alpha").expect("address");
        let actor = mailboxes.actor("alpha", &first_reader());
        inventory.actors.insert(address, actor);
        fixture
            .directory(service)
            .withhold_unseparated(&mut inventory, verified)
            .expect("identity");
        assert_eq!(inventory.actors.is_empty(), reason.is_some());
        let expected: Vec<_> = reason
            .map(|reason| format!("alpha: {reason}"))
            .into_iter()
            .collect();
        assert_eq!(inventory.failures, expected);
        // A withheld inbox is unavailable and not empty, so its history stays pinned.
        assert!(inventory.into_keys().could_have_active_inbox("alpha"));
    }
}

/// ´claim:loophome:windows-mail-inventory-refuses-each-loop-for-itself´
/// ´test:unit:windows-mail-inventory-refuses-each-loop-for-itself´
#[test]
fn windows_mail_inventory_refuses_each_loop_for_itself() {
    let fixture = Fixture::new();
    fixture.registry(&[
        row("alpha", "owner"),
        row("beta", "entry-service"),
        row("gamma", "owner"),
    ]);
    fixture.ledger(&format!(
        "{LEDGER}[beta]\nworkers = [\"build-1\"]\nmailbox = true\n[gamma]\nworkers = [\"build-1\"]\n"
    ));
    // The folders of the service loop in the profile stand for nothing.
    let beta_home = fixture.0.join(".var/loops/beta");
    for folder in ["", "mail", "workers", "workers/build-1"] {
        private_directory(&beta_home.join(folder));
    }
    let inventory = fixture.inventory();
    let absent = format!("beta: {INSIDE_AREA}");
    let unnamed = format!("beta: {UNNAMED}");
    let (unverified, beta) = if nameable() {
        (None, absent)
    } else {
        (Some(UNVERIFIED_BETA), unnamed)
    };
    let expected: Vec<_> = unverified
        .into_iter()
        .chain([
            "alpha: unsafe-storage: colliding actor identities",
            beta.as_str(),
            "gamma: unsafe-storage: loop mailbox is not reserved",
        ])
        .collect();
    assert_eq!(inventory.failures, expected);
    assert!(inventory.actors.is_empty());
    assert_eq!(inventory.loops.len(), 3);

    let directory = fixture.directory(current());
    let selected = BTreeSet::from(["beta".to_owned()]);
    let (targets, accounting) = directory
        .resolve_for_admission_keys(&selected)
        .expect("resolution");
    let unverified = usize::from(!nameable());
    assert_eq!(
        (targets.failures.len(), accounting.failures.len()),
        (1 + unverified, 3 + unverified)
    );
    let none = directory
        .resolve_keys(&BTreeSet::new())
        .expect("no address");
    assert!(none.loops.is_empty() && none.failures.is_empty());
}

/// The area is open here, as it is during an entry, and refuses all the same.
///
/// ´claim:loophome:windows-mail-refuses-every-mailbox-behind-the-lock´
/// ´test:unit:windows-mail-refuses-every-mailbox-behind-the-lock´
#[test]
fn windows_mail_refuses_every_mailbox_behind_the_lock() {
    let fixture = Fixture::with_worker(ACTIVE);
    fixture.registry(&[row("alpha", "lock")]);
    let inventory = fixture.inventory();
    assert_eq!(
        inventory.failures,
        [
            format!("alpha: {BEHIND_LOCK}"),
            format!("alpha+build-1: {BEHIND_LOCK}"),
        ]
    );
    assert!(inventory.actors.is_empty());
    assert_eq!(
        refusal(Snapshot::open(&fixture.record("lock"), &current())),
        BEHIND_LOCK
    );
}

/// Every defect refuses with its own reason, and the sound mailbox with the property that
/// nothing establishes, so no defect hides behind the refusal that always follows.
///
/// ´claim:loophome:windows-mail-inventory-names-each-mailbox-defect´
/// ´test:unit:windows-mail-inventory-names-each-mailbox-defect´
#[test]
fn windows_mail_inventory_names_each_mailbox_defect() {
    let sound = Fixture::with_worker(ACTIVE);
    open_to_worker(&sound);
    assert_eq!(sound.worker_refusal(), UNPROVEN_MAILBOX);
    for folder in ["draft", "inbox", "outbox", "read", "sent"] {
        let folder = sound.worker().join("mail").join(folder);
        set_rule(&folder, &private());
        let reason = sound.worker_refusal();
        assert!(reason.contains("access-policy-mismatch"), "{reason}");
        set_rule(&folder, &worker_folder());
    }

    for (folder, reason) in [
        ("draft", "unsafe-storage: actor private mail directory"),
        ("read", "unsafe-storage: actor private mail directory"),
        ("outbox", "unsafe-storage: actor outbox custody"),
    ] {
        let fixture = Fixture::with_worker(ACTIVE);
        open_to_worker(&fixture);
        admit(&fixture.worker().join("mail").join(folder), run("other"));
        assert_eq!(fixture.worker_refusal(), reason, "{folder}");
    }

    let fixture = Fixture::with_worker(ACTIVE);
    admit(&fixture.worker(), run("build-1"));
    assert_eq!(
        fixture.worker_refusal(),
        "unsafe-storage: actor-replaceable mailbox ancestor"
    );

    let fixture = Fixture::with_worker(ACTIVE);
    fs::remove_dir(fixture.worker().join("mail/sent")).expect("missing folder");
    let incomplete = "unsafe-storage: incomplete mailbox folder";
    assert_eq!(fixture.worker_refusal(), incomplete);
    fs::create_dir(fixture.worker().join("mail/sent")).expect("restored folder");
    fs::create_dir(fixture.worker().join("mail/extra")).expect("additional folder");
    assert_eq!(fixture.worker_refusal(), incomplete);

    let fixture = Fixture::with_worker(ACTIVE);
    fixture.ledger("[alpha]\nworkers = [\"other\"]\nmailbox = true\n");
    assert_eq!(
        fixture.worker_refusal(),
        "unsafe-storage: worker identity outside allocation"
    );
}

/// A foreign letter that came in under a wider rule stays after the repair of the rule. No
/// check of the folders can see it any more, so the worker is refused all the same.
///
/// ´claim:loophome:windows-mail-admits-no-active-worker-although-its-folders-carry-their-rules´
/// ´test:unit:windows-mail-refuses-a-worker-after-a-repaired-outbox-rule´
#[test]
fn windows_mail_refuses_a_worker_after_a_repaired_outbox_rule() {
    let fixture = Fixture::with_worker(ACTIVE);
    open_to_worker(&fixture);
    let address = Address::parse("alpha+build-1").expect("address");
    let refused = || {
        let mut inventory = empty(BTreeSet::new());
        let added = fixture.directory(service()).add_actor(
            &mut inventory,
            &mut HashSet::new(),
            address.clone(),
            run("build-1"),
            true,
        );
        assert!(inventory.actors.is_empty());
        refusal(added)
    };
    // The outbox names a service apart from the owner, and no other folder does.
    let reason = refused();
    assert!(reason.contains("access-policy-mismatch"), "{reason}");
    let with_service = worker_folder()
        .with_entry(AccessEntry {
            principal: service(),
            rights: Rights::Populate,
            reach: Reach::Object,
        })
        .expect("three principals");
    let outbox = fixture.worker().join("mail/outbox");
    set_rule(&outbox, &with_service);
    assert_eq!(refused(), UNPROVEN_MAILBOX);

    admit(&outbox, run("other"));
    assert_eq!(refused(), "unsafe-storage: actor outbox custody");
    fs::write(outbox.join("alpha.01.letter"), b"foreign").expect("foreign letter");
    set_rule(&outbox, &with_service);
    assert_eq!(refused(), UNPROVEN_MAILBOX);
}

/// ´claim:loophome:windows-mail-inventory-refuses-a-linked-worker-and-still-completes´
/// ´test:unit:windows-mail-inventory-survives-a-linked-worker´
#[test]
fn windows_mail_inventory_survives_a_linked_worker() {
    let fixture = Fixture::with_worker(ACTIVE);
    let moved = fixture.loop_home().join("held-worker");
    fs::rename(fixture.worker(), &moved).expect("moved worker");
    junction(&fixture.worker(), &moved);
    let reason = fixture.worker_refusal();
    fs::remove_dir(fixture.worker()).expect("link removal");
    assert!(reason.contains("is a link"), "{reason}");
}

/// ´claim:loophome:windows-mail-inventory-lists-retired-workers-and-refuses-their-open-mailboxes´
/// ´test:unit:windows-mail-inventory-keeps-retired-workers-private´
#[test]
fn windows_mail_inventory_keeps_retired_workers_private() {
    let fixture = Fixture::with_worker(RETIRED);
    assert_eq!(fixture.worker_refusal(), SHARED_SERVICE);
    let address = Address::parse("alpha+build-1").expect("address");
    assert!(fixture.inventory().retired.contains(&address));
    let keys = fixture.directory(current()).inventory_keys().expect("keys");
    assert!(!keys.could_have_active_inbox("alpha+build-1"));
    assert!(keys.could_have_active_inbox("alpha+other"));

    admit(&fixture.worker().join("mail/outbox"), run("build-1"));
    assert_eq!(
        fixture.worker_refusal(),
        "unsafe-storage: retired mailbox custody"
    );
}

/// ´claim:loophome:windows-mail-worker-names-must-fit-an-identity´
/// ´test:unit:windows-mail-worker-names-must-fit-an-identity´
#[test]
fn windows_mail_worker_names_must_fit_an_identity() {
    let name = crate::mail::birth::Identity::for_reservation(3000, "fixture:R".into()).name;
    let source = format!("[alpha]\nworkers = [\"{name}\"]\nmailbox = true\n");
    let allocations = Allocations::parse(&source).expect("ledger");
    assert_eq!(
        refusal(worker_identity(&allocations, "alpha", &name)),
        "name-not-representable: the role name does not fit a container profile"
    );
    let allocations = Allocations::parse(LEDGER).expect("ledger");
    assert_eq!(
        worker_identity(&allocations, "alpha", "build-1").expect("identity"),
        run("build-1")
    );
}

/// ´claim:loophome:windows-mail-directory-passes-notice-a-new-registry´
/// ´test:unit:windows-mail-directory-passes-notice-a-new-registry´
#[test]
fn windows_mail_directory_passes_notice_a_new_registry() {
    let fixture = Fixture::with_worker(ACTIVE);
    let directory = fixture.directory(current());
    let mut notifications = Notifications::new();
    directory
        .watch_roots(&mut notifications)
        .expect("first pass");
    let first = notifications.configuration();
    directory
        .watch_roots(&mut notifications)
        .expect("second pass");
    assert_eq!(notifications.configuration(), first);
    fixture.registry(&[row("alpha", "owner")]);
    directory
        .watch_roots(&mut notifications)
        .expect("third pass");
    assert_ne!(notifications.configuration(), first);
}

/// ´claim:loophome:windows-mail-settled-read-is-repeatable-bounded-and-limited-to-trusted-writers´
/// ´test:unit:windows-mail-settled-read-starts-at-the-first-byte´
#[test]
fn windows_mail_settled_read_starts_at_the_first_byte() {
    let fixture = Fixture::new();
    fixture.place("source", "content", &private());
    let home = Dir::open_root(&fixture.0).expect("home");
    let file = io::child(&home, "source".as_ref(), false).expect("source");
    for _ in 0..2 {
        let bytes = io::bounded_settled(&file, 7, &[current()]).expect("settled content");
        assert_eq!(bytes, b"content");
    }
    refusal(io::bounded_settled(&file, 6, &[current()]));
    refusal(io::bounded_settled(&file, 7, &[service()]));
    directory_with(
        &fixture.0.join("open"),
        &AccessPolicy::drop_box(current(), service()),
    );
    let open = Dir::open_root(&fixture.0.join("open")).expect("drop box");
    verify_writers(&open, &[], "foreign").expect_err("depositor");
    verify_writers(&open, &[&service()], "foreign").expect("named depositor");
}
