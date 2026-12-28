//! The Windows store on real NTFS directories.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_cli_common::platform::access::{AccessEntry, Reach, Rights, apply, grant};
use superloop_cli_common::platform::lock::LockError;

use super::*;
use crate::mail::configuration::{Worker, WorkerState};

/// Stand-in for a service that is not the running identity.
///
/// # Panics
/// Panics if the host does not supply the group.
pub fn service() -> Principal {
    Principal::administrators().expect("service stand-in")
}

/// # Panics
/// Panics if the directory cannot be created with the rule.
pub fn directory_with(path: &Path, rule: &AccessPolicy) {
    let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
    access::create_dir_with(&parent, path.file_name().expect("name"), rule).expect("directory");
}

/// # Panics
/// Panics if the private directory cannot be created.
pub fn private_directory(path: &Path) {
    directory_with(path, &io::private_rule().expect("private rule"));
}

/// Reset one directory to the private rule.
///
/// # Panics
/// Panics if the rule cannot be replaced.
pub fn lose_grant(path: &Path) {
    let held = Dir::open_root_with(path, Access::Manage).expect("managed directory");
    apply(held.as_handle(), &io::private_rule().expect("private rule")).expect("lost grant");
}

struct Fixture {
    root: PathBuf,
    private: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mail-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let private = root.join("private");
        private_directory(&root);
        private_directory(&private);
        Self { root, private }
    }
    fn open(&self) -> ConfigurationStore {
        ConfigurationStore::open(&self.private, &service()).expect("loop configuration")
    }
    fn refusal(&self) -> String {
        ConfigurationStore::open(&self.private, &service())
            .err()
            .expect("configuration refusal")
            .to_string()
    }
    fn preview(&self) -> Result<ConfigurationStore> {
        ConfigurationStore::open_existing(&self.private, &service())
    }
    fn path(&self) -> PathBuf {
        ConfigurationStore::path(&self.private)
    }
    fn mail(&self) -> Dir {
        Dir::open_root(&self.private.join(".config/mail")).expect("mail directory")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.root);
    }
}

fn retired(name: &str) -> Worker {
    Worker {
        name: name.into(),
        state: WorkerState::Retired,
    }
}

/// ´claim:loophome:windows-mail-store-creates-an-explicit-empty-configuration-and-preserves-valid-retries´
/// ´test:unit:windows-mail-store-creates-an-explicit-empty-configuration´
#[test]
fn windows_mail_store_creates_an_explicit_empty_configuration() {
    let fixture = Fixture::new();
    let mut store = fixture.open();
    let source = fs::read_to_string(fixture.path()).expect("explicit source");
    assert!(source.contains("workers = []") && source.contains("allow = []"));
    store.configuration.workers.push(retired("retained"));
    store.configuration.other.insert(
        "private-preference".into(),
        toml::Value::String("retained".into()),
    );
    store.publish().expect("complete snapshot");
    drop(store);
    let before = fs::read(fixture.path()).expect("before retry");
    let store = fixture.open();
    assert_eq!(store.configuration.workers[0].name, "retained");
    assert_eq!(fs::read(fixture.path()).expect("after retry"), before);
    drop(store);

    let mail = fixture.mail();
    for name in [CONFIGURATION, LOCK] {
        let file = io::child(&mail, name.as_ref(), false).expect("shared file");
        acl::verify(&file, &service(), false).expect("read grant");
    }
    let backup = io::child(&mail, BACKUP.as_ref(), false).expect("backup");
    access::verify_exact(
        backup.as_handle(),
        &io::private_rule().expect("private rule"),
    )
    .expect("private backup");
    assert_eq!(
        fs::read_to_string(mail_path(&mail, BACKUP)).expect("backup"),
        source
    );
    assert_eq!(io::names(&mail).expect("listing").len(), 3, "no leftover");
}

fn mail_path(mail: &Dir, name: &str) -> PathBuf {
    mail.current_path().expect("mail path").join(name)
}

/// ´claim:loophome:windows-mail-store-never-resets-lost-history´
/// ´test:unit:windows-mail-store-never-resets-lost-history´
#[test]
fn windows_mail_store_never_resets_lost_history() {
    let fixture = Fixture::new();
    let mut store = fixture.open();
    store.configuration.workers.push(retired("reserved"));
    store.publish().expect("reserved name");
    drop(store);
    fs::remove_file(fixture.path()).expect("lost primary");
    let refusal = "invalid-directory: missing configuration requires backup reconciliation";
    assert_eq!(fixture.refusal(), refusal);
    assert!(!fixture.path().exists());

    let other = Fixture::new();
    fs::create_dir(other.root.join("workers")).expect("prior worker homes");
    assert_eq!(other.refusal(), refusal);
    assert!(!other.path().exists());

    let absent = Fixture::new();
    let prepared = ConfigurationStore::open_prepared(&absent.private, &service());
    assert_eq!(
        prepared.err().expect("absent state").to_string(),
        "invalid-directory: missing prepared configuration"
    );
    assert!(!absent.path().exists());
    drop(absent.open());
    ConfigurationStore::open_prepared(&absent.private, &service()).expect("prepared state");
}

/// ´claim:loophome:windows-mail-store-writers-preserve-each-others-reservations´
/// ´test:unit:windows-mail-store-writers-wait-for-each-other´
#[test]
fn windows_mail_store_writers_wait_for_each_other() {
    let fixture = Fixture::new();
    let mut first = fixture.open();
    assert!(matches!(
        FileLock::try_acquire(&fixture.mail(), LOCK.as_ref(), LockMode::Shared),
        Err(LockError::Busy)
    ));
    let private = fixture.private.clone();
    let second = std::thread::spawn(move || {
        let mut store =
            ConfigurationStore::open(&private, &service()).expect("serialized second writer");
        assert_eq!(store.configuration.workers[0].name, "first");
        store.configuration.workers.push(retired("second"));
        store.publish().expect("second reservation");
    });
    first.configuration.workers.push(retired("first"));
    first.publish().expect("first reservation");
    drop(first);
    second.join().expect("writer completed");
    assert_eq!(fixture.open().configuration.workers.len(), 2);
}

/// ´claim:loophome:windows-mail-store-publication-refuses-a-lost-ancestor-grant-and-a-replaced-file´
/// ´test:unit:windows-mail-store-replacement-rechecks-every-grant´
#[test]
fn windows_mail_store_replacement_rechecks_every_grant() {
    let fixture = Fixture::new();
    let mut store = fixture.open();
    let before = fs::read(fixture.path()).expect("prior source");
    lose_grant(&fixture.private);
    store.configuration.workers.push(retired("reserved"));
    store.publish().expect_err("lost ancestor grant");
    assert_eq!(
        store.publish().expect_err("uncertain write").to_string(),
        "invalid-directory: reopen configuration after an uncertain write"
    );
    assert_eq!(fs::read(fixture.path()).expect("unchanged source"), before);
    drop(store);

    // A fresh open restores the lost grant; a file put in the writer's place refuses.
    let mut store = fixture.open();
    assert!(store.configuration.workers.is_empty());
    let mail = fixture.mail();
    let rule = acl::service_rule(&service(), false).expect("file rule");
    replace(&mail, "foreign", CONFIGURATION, &before, &rule).expect("foreign replacement");
    assert_eq!(
        store.publish().expect_err("replaced file").to_string(),
        "changed-source: configuration replaced outside its writer lock"
    );
    assert_eq!(fs::read(fixture.path()).expect("foreign source"), before);
}

/// ´claim:loophome:windows-mail-store-preview-creates-and-repairs-nothing´
/// ´test:unit:windows-mail-store-preview-creates-and-repairs-nothing´
#[test]
fn windows_mail_store_preview_creates_and_repairs_nothing() {
    let fixture = Fixture::new();
    fixture.preview().err().expect("absent grant");
    assert!(!fixture.private.join(".config").exists());
    drop(fixture.open());
    let bytes = fs::read(fixture.path()).expect("source");
    drop(fixture.preview().expect("existing state"));
    for path in [
        fixture.private.clone(),
        fixture.private.join(".config"),
        fixture.private.join(".config/mail"),
    ] {
        lose_grant(&path);
        fixture.preview().err().expect("lost grant");
        let held = Dir::open_root_with(&path, Access::Traverse).expect("directory");
        acl::verify(&held, &service(), true).expect_err("the preview repairs nothing");
        drop(held);
        drop(fixture.open());
        drop(fixture.preview().expect("restored grant"));
    }
    fs::remove_file(fixture.private.join(".config/mail/loop.lock")).expect("lost lock file");
    fixture.preview().err().expect("lost lock file");
    assert!(!fixture.private.join(".config/mail/loop.lock").exists());
    assert_eq!(fs::read(fixture.path()).expect("source"), bytes);
}

/// ´claim:loophome:windows-mail-store-refuses-foreign-and-inheriting-rules´
/// ´test:unit:windows-mail-store-refuses-foreign-and-inheriting-rules´
#[test]
fn windows_mail_store_refuses_foreign_and_inheriting_rules() {
    let owner = Principal::current().expect("identity");
    let foreign = AccessPolicy::owner_and_readers(owner.clone(), service());
    // The rule that `ensure-roots` gives to a loop's private directories.
    let inheriting = AccessPolicy::owner_only(owner).for_subtree();
    for rule in [foreign, inheriting] {
        let fixture = Fixture::new();
        let path = fixture.root.join("other");
        directory_with(&path, &rule);
        let refusal = ConfigurationStore::open(&path, &service())
            .err()
            .expect("foreign rule")
            .to_string();
        assert!(refusal.contains("access-policy-mismatch"), "{refusal}");
        assert!(!path.join(".config").exists());
        let held = Dir::open_root_with(&path, Access::Traverse).expect("directory");
        access::verify_exact(held.as_handle(), &rule).expect("unchanged rule");
    }

    let fixture = Fixture::new();
    drop(fixture.open());
    let file = fixture
        .mail()
        .open_file(CONFIGURATION.as_ref(), Access::Manage)
        .expect("managed configuration");
    let entry = AccessEntry {
        principal: service(),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let _mark = grant(file.as_handle(), entry).expect("foreign writer");
    let refusal = fixture.refusal();
    assert!(refusal.contains("untrusted-replacer"), "{refusal}");

    let relative = ConfigurationStore::open(Path::new("."), &service());
    let refusal = relative.err().expect("relative path").to_string();
    assert!(refusal.starts_with("unsafe-storage: "), "{refusal}");
}

/// ´claim:loophome:windows-mail-store-serves-a-service-with-the-owners-identity´
/// ´test:unit:windows-mail-store-serves-a-service-with-the-owners-identity´
#[test]
fn windows_mail_store_serves_a_service_with_the_owners_identity() {
    let fixture = Fixture::new();
    let owner = Principal::current().expect("identity");
    drop(ConfigurationStore::open(&fixture.private, &owner).expect("one identity"));
    drop(ConfigurationStore::open_existing(&fixture.private, &owner).expect("same rule"));
    // The private rule names nobody else, so another service has no access.
    fixture.preview().err().expect("another service");
}

/// ´claim:loophome:windows-mail-lifetime-lock-refuses-a-second-holder´
/// ´test:unit:windows-mail-lifetime-lock-refuses-a-second-holder´
#[test]
fn windows_mail_lifetime_lock_refuses_a_second_holder() {
    use crate::mail::birth::lock_lifetime;

    let fixture = Fixture::new();
    let path = fixture.root.join(".lifetime-fixture.lock");
    let open = || {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .expect("lifetime file")
    };
    let held = lock_lifetime(open()).expect("first holder");
    assert!(matches!(
        lock_lifetime(open()),
        Err(MailError::Io(error)) if error.kind() == ErrorKind::WouldBlock
    ));
    drop(held);
    lock_lifetime(open()).expect("successor");
}
