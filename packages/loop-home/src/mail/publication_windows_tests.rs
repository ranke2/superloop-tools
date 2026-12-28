//! Windows delivery on real NTFS directories, between identities that stand in for
//! participants. No container takes part, so nothing here shows what one may do.

use std::fs;
use std::io::ErrorKind;
use std::os::windows::io::AsHandle as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_cli_common::platform::access::{self, AccessPolicy};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;

use super::endpoint::{readable_by, shared_by};
use super::*;
use crate::allocations::tests::junction;
use crate::mail::directory::Actor;
use crate::mail::{Address, HostAddressDomain};

/// A private directory whose content is removed with it.
pub struct Fixture(PathBuf);

impl Fixture {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mail-delivery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        create(&root, &private());
        Self(root)
    }

    /// Keep the mailboxes below an existing private directory, which is removed too.
    pub const fn within(root: PathBuf) -> Self {
        Self(root)
    }

    /// Provision a mailbox and hold it as the directory would admit it.
    pub fn actor(&self, name: &str, participant: &Principal) -> Actor {
        let Mailbox(endpoint) = self.mailbox(name, participant);
        let held = |directory: &Directory| {
            Dir::open_root(&directory.current_path().expect("folder path")).expect("held folder")
        };
        Actor {
            outbox: held(endpoint.outbox()),
            staging: held(endpoint.staging()),
            inbox: held(endpoint.inbox()),
            participant: participant.clone(),
            service: Principal::current().expect("identity"),
            active: true,
            endpoint,
        }
    }

    /// Provision the mailbox of one actor and return its path.
    fn provision(&self, name: &str, participant: &Principal) -> PathBuf {
        let mailbox = self.0.join(address(name).relative_mailbox());
        let home = mailbox.parent().expect("actor home");
        fs::create_dir_all(home).expect("actor home");
        create(&mailbox, &readable_by(participant).expect("mailbox rule"));
        for folder in ["inbox", "sent", "outbox"] {
            create(
                &mailbox.join(folder),
                &shared_by(participant).expect("shared folder rule"),
            );
        }
        create(&home.join(".mail-staging"), &private());
        mailbox
    }

    pub fn mailbox(&self, name: &str, participant: &Principal) -> Mailbox {
        self.provision(name, participant);
        Mailbox(
            Endpoint::hold(&self.0, address(name), participant.clone(), false)
                .expect("held mailbox"),
        )
    }

    pub fn journal(&self) -> Journal {
        let root = self.0.join(".mail-service");
        create(&root, &private());
        Journal::create(Dir::open_root(&root).expect("journal root")).expect("journal")
    }

    pub fn reopen(&self) -> Journal {
        Journal::open(Dir::open_root(&self.0.join(".mail-service")).expect("journal root"))
            .expect("recovered journal")
    }

    /// Change the rule of one existing file or directory below the fixture.
    pub fn set_rule(&self, path: &Path, policy: &AccessPolicy) {
        let parent = Dir::open_root_with(path.parent().expect("parent"), Access::Traverse)
            .expect("held parent");
        let name = Path::new(path.file_name().expect("name"));
        if path.is_dir() {
            let object = parent.open_dir(name, Access::Manage).expect("directory");
            access::apply(object.as_handle(), policy).expect("rule");
        } else {
            let object = parent.open_file(name, Access::Manage).expect("file");
            access::apply(object.as_handle(), policy).expect("rule");
        }
        assert!(path.starts_with(&self.0));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        STOP.with(|stop| stop.set(None));
        let _removed = fs::remove_dir_all(&self.0);
    }
}

/// A held endpoint, as [`Endpoint::open`] returns it.
pub struct Mailbox(pub Endpoint);

impl PublicationEndpoint for Mailbox {
    fn key(&self) -> String {
        self.0.key()
    }
    fn read_custody_id(&self) -> String {
        self.0.read_custody_id()
    }
    fn staging_path(&self) -> &Path {
        self.0.staging_path()
    }
    fn inbox(&self) -> &Directory {
        self.0.inbox()
    }
    fn sent(&self) -> &Directory {
        self.0.sent()
    }
    fn outbox(&self) -> &Directory {
        self.0.outbox()
    }
    fn staging(&self) -> &Directory {
        self.0.staging()
    }
    fn fresh(&self) -> Result<()> {
        self.0.fresh()
    }
    fn create_payload(&self, name: &str) -> Result<File> {
        self.0.create_payload(name)
    }
    fn payload_access(&self, file: &File, info: &Metadata) -> Result<bool> {
        self.0.payload_access(file, info)
    }
    fn owns_unpublished(&self, file: &File) -> Result<bool> {
        self.0.owns_unpublished(file)
    }
}

/// # Panics
/// Panics if the directory cannot be created with the rule.
fn create(path: &Path, policy: &AccessPolicy) {
    let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
    access::create_dir_with(&parent, path.file_name().expect("name"), policy).expect("directory");
}

fn address(name: &str) -> Address {
    Address::parse(name).expect("address")
}

fn private() -> AccessPolicy {
    mail_io::private_rule().expect("private rule")
}

/// Stand-in for a participant that is not the running identity.
pub fn first_reader() -> Principal {
    Principal::administrators().expect("group")
}

fn second_reader() -> Principal {
    Principal::system().expect("host identity")
}

fn now() -> Instant {
    Instant::parse("2026-01-01T00:00:00.001Z").expect("instant")
}

/// Place a claimed letter in the sender's staging directory.
fn source(sender: &Mailbox, recipient: &Mailbox, bytes: &[u8]) -> String {
    let outgoing = format!("{}.01.letter", recipient.key());
    fs::write(sender.staging_path().join(&outgoing), bytes).expect("claimed source");
    outgoing
}

fn accept(journal: &mut Journal, prepared: Prepared) -> Result<Record> {
    prepared.accept(
        journal,
        now(),
        digest(b"registry"),
        vec![digest(b"configuration")],
    )
}

fn accepted(
    journal: &mut Journal,
    sender: &Mailbox,
    recipient: &Mailbox,
    outgoing: &str,
) -> Record {
    let prepared = prepare(journal, sender, recipient, outgoing).expect("copies");
    accept(journal, prepared).expect("acceptance")
}

/// Interrupt the next operation at one of its steps.
fn interrupt(step: u8) {
    STOP.with(|stop| stop.set(Some(step)));
}

/// # Panics
/// Panics if the operation succeeds or refuses for another reason than a held object.
fn busy<T>(result: Result<T>) {
    let error = result.err().expect("refusal");
    assert!(
        matches!(&error, MailError::Io(error) if error.kind() == ErrorKind::ResourceBusy),
        "{error}"
    );
}

/// # Panics
/// Panics if the operation succeeds or its message differs.
fn refused<T>(result: Result<T>, message: &str) {
    assert_eq!(
        result.err().expect("refusal").to_string(),
        message,
        "refusal text"
    );
}

fn listing(directory: &Directory) -> Vec<String> {
    store::names(directory).expect("listing")
}

/// ´claim:loophome:windows-endpoint-requires-requested-durability-and-the-shared-folder-rule´
/// ´test:unit:windows-endpoint-requires-the-shared-folder-rule´
#[test]
fn windows_endpoint_requires_the_shared_folder_rule() {
    let fixture = Fixture::new();
    let mailbox = fixture.provision("alpha", &first_reader());
    let open =
        |durability| Endpoint::open(&fixture.0, address("alpha"), first_reader(), durability);
    for claimed in [Durability::NotRequested, Durability::DirectorySynced] {
        refused(
            open(claimed),
            "durability-undeclared: mail publication requires requested write-through",
        );
    }
    let shared = shared_by(&first_reader()).expect("folder rule");
    for folder in ["inbox", "sent"].map(|name| mailbox.join(name)) {
        for foreign in [
            private(),
            readable_by(&first_reader()).expect("reader rule"),
            shared_by(&second_reader()).expect("other participant"),
        ] {
            fixture.set_rule(&folder, &foreign);
            let error = open(Durability::Requested).err().expect("foreign rule");
            assert!(
                error.to_string().contains("access-policy-mismatch"),
                "{error}"
            );
        }
        fixture.set_rule(&folder, &shared);
    }
    let held = open(Durability::Requested).expect("held");
    held.fresh().expect("same directories and rules");
    fixture.set_rule(&mailbox.join("sent"), &private());
    held.fresh().expect_err("rule changed after opening");
    // The held folder keeps its place, so nobody can put another one there.
    fs::rename(mailbox.join("inbox"), mailbox.join("moved")).expect_err("held folder");
}

/// ´claim:loophome:windows-endpoint-refuses-foreign-mailbox-rules´
/// ´test:unit:windows-endpoint-refuses-foreign-mailbox-rules´
#[test]
fn windows_endpoint_refuses_foreign_mailbox_rules() {
    let fixture = Fixture::new();
    let mailbox = fixture.provision("alpha", &first_reader());
    let staging = fixture.0.join("alpha").join(".mail-staging");
    let hold = || Endpoint::hold(&fixture.0, address("alpha"), first_reader(), false);
    let expected = readable_by(&first_reader()).expect("mailbox rule");
    let widened = AccessPolicy::public_read(
        Principal::current().expect("identity"),
        [first_reader(), second_reader()],
    );
    for (path, wrong, right) in [
        (&mailbox, &widened, &expected),
        (&mailbox, &private(), &expected),
        (&staging, &expected, &private()),
    ] {
        fixture.set_rule(path, wrong);
        let error = hold().err().expect("foreign rule").to_string();
        assert!(
            error.starts_with("unsafe-storage: access-policy-mismatch"),
            "{error}"
        );
        fixture.set_rule(path, right);
        drop(hold().expect("restored rule"));
    }
    let endpoint = hold().expect("held");
    fixture.set_rule(&mailbox, &widened);
    endpoint.unmoved().expect_err("rule changed after opening");
}

/// ´claim:loophome:windows-endpoint-refuses-links-and-unrepresentable-addresses´
/// ´test:unit:windows-endpoint-refuses-links-and-unrepresentable-addresses´
#[test]
fn windows_endpoint_refuses_links_and_unrepresentable_addresses() {
    let fixture = Fixture::new();
    let mailbox = fixture.provision("alpha", &first_reader());
    let elsewhere = fixture.0.join("elsewhere");
    let hold = |root: &Path, name: &str| {
        Endpoint::hold(root, address(name), first_reader(), false)
            .err()
            .expect("refusal")
    };
    let sent = mailbox.join("sent");
    fs::rename(&sent, &elsewhere).expect("moved folder");
    assert!(
        matches!(hold(&fixture.0, "alpha"), MailError::Io(error) if error.kind() == ErrorKind::NotFound)
    );
    junction(&sent, &elsewhere);
    let error = hold(&fixture.0, "alpha").to_string();
    assert!(
        error.starts_with("unsafe-storage: ") && error.contains("link"),
        "{error}"
    );
    fs::remove_dir(&sent).expect("remove the junction itself");

    // The names are valid addresses; only this host reserves them.
    for name in ["con", "alpha+nul"] {
        let error = hold(&fixture.0, name).to_string();
        assert!(error.starts_with("name-not-representable"), "{error}");
    }
    for root in ["relative", r"\\server\share\loops"] {
        let error = hold(Path::new(root), "alpha").to_string();
        assert!(error.starts_with("unsafe-storage"), "{root}: {error}");
    }
}

/// ´claim:loophome:windows-retired-endpoint-requires-a-sealed-mailbox´
/// ´test:unit:windows-retired-endpoint-requires-a-sealed-mailbox´
#[test]
fn windows_retired_endpoint_requires_a_sealed_mailbox() {
    let fixture = Fixture::new();
    let mailbox = fixture.provision("alpha+worker", &first_reader());
    fixture.provision("beta", &first_reader());
    let retired = |name: &str| {
        Endpoint::open_retired(
            &fixture.0,
            address(name),
            first_reader(),
            Durability::Requested,
        )
    };
    refused(
        retired("beta"),
        "unsafe-storage: retired worker endpoint required",
    );
    let error = retired("alpha+worker").err().expect("open mailbox");
    assert!(
        error
            .to_string()
            .starts_with("unsafe-storage: access-policy-mismatch"),
        "{error}"
    );
    fixture.set_rule(&mailbox, &private());
    let error = retired("alpha+worker").err().expect("open folders");
    assert!(
        error.to_string().contains("access-policy-mismatch"),
        "{error}"
    );
    for folder in ["inbox", "sent"] {
        fixture.set_rule(&mailbox.join(folder), &private());
    }
    retired("alpha+worker").expect("sealed mailbox");
}

/// ´claim:loophome:windows-payload-carries-the-reader-rule-from-creation´
/// ´test:unit:windows-payload-carries-the-reader-rule-from-creation´
#[test]
fn windows_payload_carries_the_reader_rule_from_creation() {
    let fixture = Fixture::new();
    let endpoint = fixture.mailbox("alpha", &first_reader());
    let rule = readable_by(&first_reader()).expect("payload rule");
    // The interruption lies between creation and content.
    interrupt(1);
    temporary(&endpoint, "early", b"body").expect_err("interruption");
    let early = child(endpoint.staging(), "early", false).expect("created file");
    assert_eq!(early.metadata().expect("metadata").len(), 0);
    access::verify_exact(early.as_handle(), &rule).expect("rule before content");

    let written = temporary(&endpoint, "payload-0", b"body").expect("payload");
    let file = child(endpoint.staging(), "payload-0", false).expect("payload file");
    assert_eq!(written.identity, identified(&file).expect("identity"));
    assert_eq!(
        Path::new(&written.path),
        endpoint.staging_path().join("payload-0")
    );
    access::verify_exact(file.as_handle(), &rule).expect("payload rule");
    assert!(
        matches!(temporary(&endpoint, "payload-0", b"other"), Err(MailError::Io(error))
            if error.kind() == ErrorKind::AlreadyExists)
    );
    assert_eq!(
        fs::read(endpoint.staging_path().join("payload-0")).expect("kept"),
        b"body"
    );
    for name in ["nul", "payload:stream", "payload."] {
        let error = temporary(&endpoint, name, b"").expect_err("host name rule");
        assert!(
            error.to_string().starts_with("name-not-representable"),
            "{error}"
        );
    }
    refused(
        temporary(&endpoint, "a/b", b""),
        "invalid staging component",
    );
}

/// ´claim:loophome:windows-self-letter-becomes-two-files´
/// ´test:unit:windows-self-letter-becomes-two-files´
#[test]
fn windows_self_letter_becomes_two_files() {
    let fixture = Fixture::new();
    let endpoint = fixture.mailbox("alpha", &first_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&endpoint, &endpoint, b"\0\xffbody\n");
    let mut record = accepted(&mut journal, &endpoint, &endpoint, &outgoing);
    let copy = record.sender_temporary.clone().expect("separate sent copy");
    assert_ne!(copy.identity, record.recipient_temporary.identity);
    for path in [&copy.path, &record.recipient_temporary.path] {
        assert_eq!(fs::read(path).expect("copy"), b"\0\xffbody\n");
    }
    assert_eq!(
        staging_bytes(&[&endpoint, &endpoint]).expect("source and two copies"),
        7 * 3
    );
    assert!(!record.sent_name.contains(':') && !record.inbox_name.contains(':'));
    record.sender_temporary = None;
    refused(
        sent(&endpoint, &endpoint, &record),
        "transaction lacks the separate sent copy of this host",
    );
}

/// ´claim:loophome:windows-preparation-refuses-a-letter-that-a-writer-holds-open´
/// ´test:unit:windows-preparation-refuses-an-open-writer´
#[test]
fn windows_preparation_refuses_an_open_writer() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta", &second_reader());
    let peer = fixture.mailbox("gamma", &first_reader());
    let journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(sender.staging_path().join(&outgoing))
        .expect("writer of the letter");
    busy(prepare(&journal, &sender, &recipient, &outgoing));
    drop(writer);
    refused(
        prepare(&journal, &sender, &peer, &source(&sender, &peer, b"body")),
        "peer actors share a mailbox group",
    );
    refused(
        prepare(&journal, &sender, &peer, &outgoing),
        "recipient binding",
    );

    let claimed = sender.staging_path().join(&outgoing);
    let alias = fixture.0.join("alias");
    fs::hard_link(&claimed, &alias).expect("second name");
    refused(
        prepare(&journal, &sender, &recipient, &outgoing),
        "invalid-file",
    );
    fs::remove_file(&alias).expect("single name");
    fs::remove_file(&claimed).expect("removed source");
    junction(&claimed, &fixture.0);
    let error = prepare(&journal, &sender, &recipient, &outgoing)
        .err()
        .expect("link");
    assert!(error.to_string().contains("link"), "{error}");
    fs::remove_dir(&claimed).expect("remove the junction itself");

    // No refusal leaves an intent or a copy behind.
    assert_eq!(
        pending_preparation_keys(&journal).expect("intents").len(),
        0
    );
    assert_eq!(listing(recipient.staging()).len(), 0);
    let outgoing = source(&sender, &recipient, b"body");
    prepare(&journal, &sender, &recipient, &outgoing).expect("closed letter");
    assert_eq!(listing(recipient.staging()).len(), 1);
}

/// The hold does not exclude a second name, so each comparison after a read must see it.
///
/// ´claim:loophome:windows-snapshot-and-restoration-refuse-a-letter-that-changed-during-the-read´
/// ´test:unit:windows-preparation-notices-a-name-added-during-the-read´
#[test]
fn windows_preparation_notices_a_name_added_during_the_read() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta", &second_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    let claimed = sender.staging_path().join(&outgoing);
    let alias = fixture.0.join("alias");
    refused(
        mail_io::with_late_name(&claimed, &alias, 0, || {
            prepare(&journal, &sender, &recipient, &outgoing)
        }),
        "changed-source",
    );
    assert_eq!(listing(recipient.staging()).len(), 0);
    drop(prepare(&journal, &sender, &recipient, &outgoing).expect("quiet letter"));

    // The intent compares first and the move back a second time.
    for (earlier, reason) in [
        (0, "changed-source"),
        (1, "source restoration requires reconciliation"),
    ] {
        refused(
            mail_io::with_late_name(&claimed, &alias, earlier, || {
                reconcile_unpublished(&mut journal, &sender, &recipient, &outgoing)
            }),
            reason,
        );
        assert!(claimed.is_file(), "{reason}");
    }
    reconcile_unpublished(&mut journal, &sender, &recipient, &outgoing).expect("restoration");
    assert_eq!(listing(sender.outbox()), [outgoing]);
}

/// ´claim:loophome:windows-witness-detects-every-changed-payload´
/// ´test:unit:windows-witness-detects-every-changed-payload´
#[test]
fn windows_witness_detects_every_changed_payload() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta", &second_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    let record = accepted(&mut journal, &sender, &recipient, &outgoing);
    let observe = || witness(&recipient, &record).expect("witness");
    assert!(matches!(observe(), Witness::Present { bytes: 4, .. }));

    let path = PathBuf::from(&record.recipient_temporary.path);
    let rule = readable_by(&second_reader()).expect("payload rule");
    let widened = AccessPolicy::public_read(
        Principal::current().expect("identity"),
        [first_reader(), second_reader()],
    );
    for foreign in [
        &widened,
        &readable_by(&first_reader()).expect("other reader"),
    ] {
        fixture.set_rule(&path, foreign);
        assert_eq!(observe(), Witness::Invalid);
    }
    fixture.set_rule(&path, &rule);
    fs::write(&path, b"BODY").expect("changed bytes");
    assert_eq!(observe(), Witness::Invalid);
    fs::write(&path, b"body").expect("former bytes");
    assert!(matches!(observe(), Witness::Present { .. }));

    // The same bytes under the same name and rule are still another file.
    let kept = fixture.0.join("kept");
    fs::rename(&path, &kept).expect("kept original");
    assert_eq!(observe(), Witness::Absent);
    recipient
        .create_payload("payload-0")
        .expect("replacement")
        .write_all(b"body")
        .expect("content");
    assert_eq!(observe(), Witness::Invalid);

    let mut elsewhere = record.clone();
    elsewhere.recipient_temporary.path = format!(r"{}\payload-0", fixture.0.display());
    refused(
        witness(&recipient, &elsewhere),
        "temporary belongs to another endpoint",
    );
}

/// ´claim:loophome:windows-publication-moves-both-copies-and-resumes-after-each-move´
/// ´test:unit:windows-publication-resumes-after-each-move´
#[test]
fn windows_publication_resumes_after_each_move() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta+worker", &second_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    let record = accepted(&mut journal, &sender, &recipient, &outgoing);
    refused(
        cleanup_source_in(&HostAddressDomain, &sender, &recipient, &record),
        "source cleanup before publication",
    );

    // A stop right after each move, before the journal records it, and a restart.
    for (step, phase, delivered) in [(5, Phase::Accepted, 0), (8, Phase::Sent, 1)] {
        interrupt(step);
        publish(&mut journal, &sender, &recipient, &record.delivery).expect_err("interruption");
        assert_eq!(
            journal.record(&record.delivery).expect("record").phase,
            phase
        );
        assert_eq!(listing(sender.sent()), [record.sent_name.as_str()]);
        assert_eq!(listing(recipient.inbox()).len(), delivered);
        drop(journal);
        journal = fixture.reopen();
    }
    publish(&mut journal, &sender, &recipient, &record.delivery).expect("finished delivery");
    let record = journal.record(&record.delivery).expect("record");
    assert_eq!(record.phase, Phase::Inbox);
    let delivered = child(recipient.inbox(), &record.inbox_name, false).expect("letter");
    assert!(
        recipient
            .payload_access(&delivered, &delivered.metadata().expect("metadata"))
            .expect("rule after the move")
    );
    cleanup_source_in(&HostAddressDomain, &sender, &recipient, &record).expect("source cleanup");
    assert_eq!(listing(sender.staging()).len(), 0);
    journal
        .advance(&record.delivery, Phase::Complete, &Witness::Absent, now())
        .expect("complete");
    publish(&mut journal, &sender, &recipient, &record.delivery).expect("no second delivery");
    assert_eq!(listing(recipient.inbox()), [record.inbox_name]);
}

/// ´claim:loophome:windows-source-cleanup-keeps-another-file-of-the-same-name´
/// ´test:unit:windows-source-cleanup-keeps-another-file-of-the-same-name´
#[test]
fn windows_source_cleanup_keeps_another_file_of_the_same_name() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let claimed = sender.staging_path().join("claimed");
    fs::write(&claimed, b"body").expect("source");
    let file = child(sender.staging(), "claimed", false).expect("source file");
    let expected = identified(&file).expect("identity");
    fs::rename(&claimed, fixture.0.join("kept")).expect("kept original");
    fs::write(&claimed, b"body").expect("another file");
    refused(
        remove_matching(sender.staging(), "claimed", &expected),
        "cleanup identity changed",
    );
    assert!(claimed.is_file());
    let other =
        identified(&child(sender.staging(), "claimed", false).expect("file")).expect("identity");
    remove_matching(sender.staging(), "claimed", &other).expect("removal");
    remove_matching(sender.staging(), "claimed", &other).expect("repeated removal");
    assert!(!claimed.exists());
}

/// ´claim:loophome:windows-discard-keeps-payloads-until-the-source-is-back´
/// ´test:unit:windows-discard-keeps-payloads-until-the-source-is-back´
#[test]
fn windows_discard_keeps_payloads_until_the_source_is_back() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta", &second_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    let record = accepted(&mut journal, &sender, &recipient, &outgoing);
    let delivery = record.delivery.clone();
    refused(
        discard(&mut journal, &sender, &recipient, &delivery),
        "discard decision is not durable",
    );
    let present = witness(&recipient, &record).expect("witness");
    journal
        .discard(&delivery, &present, "refused")
        .expect("decision");
    // A taken name in the outbox stays, and so does everything in staging.
    let taken = sender
        .outbox()
        .current_path()
        .expect("outbox path")
        .join(&outgoing);
    fs::write(&taken, b"other").expect("taken name");
    let error = discard(&mut journal, &sender, &recipient, &delivery).expect_err("taken name");
    assert!(matches!(error, MailError::Io(error) if error.kind() == ErrorKind::AlreadyExists));
    assert_eq!(fs::read(&taken).expect("kept"), b"other");
    assert_eq!(listing(recipient.staging()).len(), 1);
    assert_eq!(listing(sender.staging()).len(), 2);
    fs::remove_file(&taken).expect("free name");

    interrupt(11);
    discard(&mut journal, &sender, &recipient, &delivery).expect_err("interruption");
    assert_eq!(fs::read(&taken).expect("restored source"), b"body");
    assert_eq!(listing(recipient.staging()).len(), 1);
    discard(&mut journal, &sender, &recipient, &delivery).expect("cleaned payloads");
    assert_eq!(listing(recipient.staging()).len(), 0);
    assert_eq!(listing(sender.staging()).len(), 0);
    assert_eq!(listing(sender.outbox()), [outgoing]);
}

/// ´claim:loophome:windows-preparation-intent-survives-an-interrupted-acceptance´
/// ´test:unit:windows-preparation-intent-survives-an-interrupted-acceptance´
#[test]
fn windows_preparation_intent_survives_an_interrupted_acceptance() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta", &second_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    let prepared = prepare(&journal, &sender, &recipient, &outgoing).expect("copies");
    let claimed = child(sender.staging(), &outgoing, false).expect("source");
    let origin = identified(&claimed).expect("identity");
    assert!(prepared.matches_source(&origin, 4, &digest(b"body")));
    assert!(!prepared.matches_source(&prepared.recipient_temporary.identity, 4, &digest(b"body")));
    refused(
        prepare(&journal, &sender, &recipient, &outgoing),
        "source preparation requires recovery",
    );
    interrupt(17);
    accept(&mut journal, prepared).expect_err("interruption after acceptance");
    drop(journal);

    let journal = fixture.reopen();
    assert_eq!(
        pending_preparation_keys(&journal).expect("intents"),
        [("alpha".to_owned(), "beta".to_owned(), outgoing.clone())]
    );
    assert_eq!(
        reconcile_accepted_preparation(&journal, &sender, &recipient, &outgoing)
            .expect("known acceptance"),
        now()
    );
    assert_eq!(
        pending_preparation_keys(&journal).expect("intents").len(),
        0
    );
    reconcile_retry_preparation(&journal, &sender, &recipient, &outgoing).expect("nothing left");
    refused(
        reconcile_accepted_preparation(&journal, &sender, &recipient, &outgoing),
        "missing preparation",
    );
}

/// ´claim:loophome:windows-restoration-refuses-an-open-writer-before-recording-an-intent´
/// ´test:unit:windows-restoration-refuses-an-open-writer´
#[test]
fn windows_restoration_refuses_an_open_writer() {
    let fixture = Fixture::new();
    let sender = fixture.mailbox("alpha", &first_reader());
    let recipient = fixture.mailbox("beta", &second_reader());
    let mut journal = fixture.journal();
    let outgoing = source(&sender, &recipient, b"body");
    drop(prepare(&journal, &sender, &recipient, &outgoing).expect("copies"));
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(sender.staging_path().join(&outgoing))
        .expect("writer of the letter");
    busy(reconcile_unpublished(
        &mut journal,
        &sender,
        &recipient,
        &outgoing,
    ));
    assert_eq!(
        pending_restoration_keys(&journal).expect("intents").len(),
        0
    );
    assert_eq!(
        pending_preparation_keys(&journal).expect("intents").len(),
        1
    );
    assert_eq!(listing(sender.staging()).len(), 2);
    assert_eq!(listing(recipient.staging()).len(), 1);

    drop(writer);
    reconcile_unpublished(&mut journal, &sender, &recipient, &outgoing).expect("restoration");
    assert_eq!(listing(sender.outbox()), [outgoing]);
    assert_eq!(listing(sender.staging()).len(), 0);
    assert_eq!(listing(recipient.staging()).len(), 0);
    assert_eq!(
        pending_preparation_keys(&journal).expect("intents").len(),
        0
    );
}
