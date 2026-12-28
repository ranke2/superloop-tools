//! The Windows delivery service on real NTFS directories.
//!
//! The directory admits no active participant on this host, so most cases hand the
//! service complete participants themselves.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_cli_common::platform::Durability;
use superloop_cli_common::platform::access::{AccessEntry, Reach, Rights, grant};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{Principal, Role};

use super::*;
use crate::allocations::tests::junction;
use crate::mail::HostAddressDomain;
use crate::mail::configuration_store::tests::private_directory;
use crate::mail::journal::Temporary;
use crate::mail::notify::Notifications;
use crate::mail::publication::tests::{Fixture as Mailboxes, first_reader};

const LETTER: &str = "beta.01.letter";

/// A home whose registry and ledger name the loops `alpha` and `beta`.
struct Fixture {
    home: PathBuf,
    mailboxes: Mailboxes,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let home = std::env::temp_dir().join(format!(
            "mail-service-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_directory(&home);
        for name in [".config", ".config/loops", ".var", ".var/loops"] {
            private_directory(&home.join(name));
        }
        let configuration = Dir::open_root(&home.join(".config/loops")).expect("configuration");
        for (name, source) in [
            (
                "registry.toml",
                "namespace='org.superloop-tools.loophome.registry'\nversion=[1,0,0]\nloops=[{name='alpha',boundary='owner',launch='work/alpha'},{name='beta',boundary='owner',launch='work/beta'}]\n",
            ),
            (
                "allocations.toml",
                "[alpha]\nworkers = [\"build-1\"]\nmailbox = true\n[beta]\nworkers = [\"build-1\"]\nmailbox = true\n",
            ),
        ] {
            io::create_new(&configuration, name)
                .expect("configuration file")
                .write_all(source.as_bytes())
                .expect("configuration");
        }
        Self {
            mailboxes: Mailboxes::within(home.join(".var/loops")),
            home,
        }
    }

    fn service(&self, journal: Journal) -> Service {
        Service::new(
            Directory {
                home: self.home.clone(),
                service: Principal::current().expect("identity"),
                durability: Durability::Requested,
            },
            journal,
        )
    }

    fn outbox(&self, name: &str) -> PathBuf {
        self.home.join(".var/loops/alpha/mail/outbox").join(name)
    }

    /// Both loops with complete mailboxes and different participants.
    fn participants(&self) -> KeyedInventory {
        inventory([
            ("alpha", self.mailboxes.actor("alpha", &first_reader())),
            ("beta", self.mailboxes.actor("beta", &second_reader())),
        ])
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.home);
    }
}

/// # Panics
/// Panics if the host does not supply the identity.
fn second_reader() -> Principal {
    Principal::system().expect("host identity")
}

fn inventory<const N: usize>(actors: [(&str, Actor); N]) -> KeyedInventory {
    KeyedInventory {
        loops: BTreeSet::from(["alpha".to_owned(), "beta".to_owned()]),
        actors: actors
            .into_iter()
            .map(|(name, actor)| (name.to_owned(), actor))
            .collect(),
        failures: Vec::new(),
        retired: BTreeSet::new(),
    }
}

/// # Panics
/// Panics if the text is no instant.
fn instant(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

/// # Panics
/// Panics if the operation succeeds.
fn refusal<T>(result: Result<T>) -> String {
    result.err().expect("refusal").to_string()
}

/// A clock whose monotonic time stands still and whose UTC follows a script.
struct Script {
    monotonic: Monotonic,
    times: VecDeque<Instant>,
}

impl Script {
    fn new(times: impl Into<VecDeque<Instant>>) -> Self {
        Self {
            monotonic: Monotonic::now(),
            times: times.into(),
        }
    }
}

impl Clock for Script {
    fn now(&mut self) -> Result<Instant> {
        self.times
            .pop_front()
            .ok_or(MailError::Invalid("script ended"))
    }
    fn wait(&mut self) {}
    fn monotonic(&self) -> Monotonic {
        self.monotonic
    }
}

/// Write one payload into the staging directory of an actor.
///
/// # Panics
/// Panics if the payload cannot be written.
fn payload(actor: &Actor, name: &str) -> Temporary {
    let mut file = actor.endpoint.create_payload(name).expect("payload");
    file.write_all(b"body").expect("content");
    Temporary {
        path: actor
            .endpoint
            .staging_path()
            .join(name)
            .to_str()
            .expect("staging path")
            .to_owned(),
        identity: io::identified(&file).expect("identity"),
    }
}

/// Accept a claimed letter from `alpha` to `beta` and bring the journal to a phase.
///
/// # Panics
/// Panics if the journal refuses a step.
fn accepted(journal: &mut Journal, participants: &KeyedInventory, phase: Phase) -> Record {
    let sender = &participants.actors["alpha"];
    let source = payload(sender, LETTER);
    let copy = payload(sender, "copy-0");
    let recipient = payload(&participants.actors["beta"], "payload-0");
    let delivery = journal
        .reserve(instant("2026-01-01T00:00:00.001Z"))
        .expect("reserved instant");
    let name = |address| {
        HostAddressDomain
            .delivery_name(address, &delivery)
            .expect("delivery name")
    };
    let record = Record {
        version: 1,
        acceptance: delivery.clone(),
        sender: "alpha".into(),
        recipient: "beta".into(),
        outgoing: LETTER.into(),
        bytes: 4,
        digest: digest(b"body"),
        registry_digest: digest(b"registry"),
        configuration_digests: Vec::new(),
        source_path: source.path,
        source_identity: source.identity,
        recipient_temporary: recipient,
        sender_temporary: Some(copy),
        sent_name: name("beta"),
        inbox_name: name("alpha"),
        phase: Phase::Accepted,
        completed: None,
        pending_error: None,
        discard_disposition: None,
        delivery,
    };
    journal.accept(&record).expect("acceptance");
    let present = Witness::Present {
        identity: record.recipient_temporary.identity.clone(),
        bytes: record.bytes,
        digest: record.digest.clone(),
    };
    let steps: &[(Phase, &Witness)] = match phase {
        Phase::Accepted => &[],
        Phase::Discarded => {
            journal
                .discard(&record.delivery, &present, "refused")
                .expect("discard decision");
            &[]
        }
        Phase::Sent => &[(Phase::Sent, &present)],
        Phase::Inbox => &[(Phase::Inbox, &Witness::Absent)],
        Phase::Complete => &[
            (Phase::Inbox, &Witness::Absent),
            (Phase::Complete, &Witness::Absent),
        ],
    };
    for (phase, witness) in steps {
        journal
            .advance(&record.delivery, *phase, witness, record.delivery.clone())
            .expect("phase");
    }
    journal.record(&record.delivery).expect("record")
}

/// The directory admits nobody, and a pass over real mailboxes changes no letter.
///
/// ´claim:loophome:windows-mail-service-pass-leaves-every-letter-in-place´
/// ´test:unit:windows-mail-service-pass-leaves-every-letter-in-place´
#[test]
fn windows_mail_service_pass_leaves_every_letter_in_place() {
    let fixture = Fixture::new();
    drop(fixture.participants());
    fs::write(fixture.outbox(LETTER), b"body").expect("letter");
    let mut service = fixture.service(fixture.mailboxes.journal());
    let mut notifications = Notifications::new();
    for _ in 0..2 {
        assert_eq!(
            service.scan_watching(&mut notifications).expect("pass"),
            [
                "alpha: unsafe-storage: colliding actor identities",
                "beta: unsafe-storage: colliding actor identities",
            ]
        );
    }
    assert_eq!(service.attempts, 0);
    assert_eq!(service.journal.records().expect("journal").len(), 0);
    assert_eq!(
        fs::read(fixture.outbox(LETTER)).expect("kept letter"),
        b"body"
    );
}

/// ´claim:loophome:windows-mail-service-wakes-for-the-fallback-pass´
/// ´test:unit:windows-mail-service-wakes-for-the-fallback-pass´
#[test]
fn windows_mail_service_wakes_for_the_fallback_pass() {
    let fixture = Fixture::new();
    let mut service = fixture.service(fixture.mailboxes.journal());
    let mut notifications = Notifications::new();
    service
        .scan_watching(&mut notifications)
        .expect("first pass");
    let started = Monotonic::now();
    service.last_full_scan = Some(
        started
            .checked_sub(Duration::from_secs(4))
            .expect("earlier pass"),
    );
    let wake = service.wait_for_change(&mut notifications).expect("wake");
    assert!(matches!(wake, Wake::Scan));
    assert!(started.elapsed() >= Duration::from_millis(950));
}

/// ´claim:loophome:windows-mail-refused-letter-waits-for-a-change´
/// ´test:unit:windows-mail-refused-letter-waits-for-a-change´
#[test]
fn windows_mail_refused_letter_waits_for_a_change() {
    let fixture = Fixture::new();
    let participants = fixture.participants();
    let mut service = fixture.service(fixture.mailboxes.journal());
    service.clock = Box::new(Script::new([]));
    let sender = "alpha".to_owned();
    let name = OsStr::new(LETTER);
    fs::write(fixture.outbox(LETTER), b"body").expect("letter");
    assert_eq!(
        refusal(service.candidate(&sender, name)),
        "io-failure: unavailable endpoint alpha"
    );
    service.candidate(&sender, name).expect("unchanged letter");
    assert_eq!(service.attempts, 1);
    fs::write(fixture.outbox(LETTER), b"longer").expect("rewritten letter");
    refusal(service.candidate(&sender, name));
    assert_eq!(service.attempts, 2);

    // The look refuses a link; its refusal is remembered like that of a file.
    fs::remove_file(fixture.outbox(LETTER)).expect("withdrawn letter");
    junction(&fixture.outbox(LETTER), &fixture.home);
    refusal(service.candidate(&sender, name));
    service.candidate(&sender, name).expect("unchanged link");
    assert_eq!(service.attempts, 3);
    service.forget_absent_refusals(&participants);
    assert_eq!(service.refused.len(), 1);
    fs::remove_dir(fixture.outbox(LETTER)).expect("remove the junction itself");
    service.forget_absent_refusals(&participants);
    assert!(service.refused.is_empty());
    assert_eq!(service.retries.wait(service.clock.monotonic()), None);
}

/// ´claim:loophome:windows-mail-refused-letter-is-tried-again-after-a-change-of-its-access-rule´
/// ´test:unit:windows-mail-repaired-rule-ends-the-wait-of-a-letter´
#[test]
fn windows_mail_repaired_rule_ends_the_wait_of_a_letter() {
    let fixture = Fixture::new();
    let actor = fixture.mailboxes.actor("alpha", &first_reader());
    let mut service = fixture.service(fixture.mailboxes.journal());
    service.clock = Box::new(Script::new([]));
    let sender = "alpha".to_owned();
    let name = OsStr::new(LETTER);
    fs::write(fixture.outbox(LETTER), b"body").expect("letter");
    let look = || match source_observation(&actor.outbox, name).expect("observation") {
        SourceObservation::Seen(seen) => seen,
        SourceObservation::Unopened(reason) => panic!("{reason}"),
    };
    let before = look();
    refusal(service.candidate(&sender, name));
    service.candidate(&sender, name).expect("unchanged letter");
    assert_eq!(service.attempts, 1);
    fixture.mailboxes.set_rule(
        &fixture.outbox(LETTER),
        &io::private_rule().expect("private rule"),
    );
    let mut after = look();
    assert_ne!(after, before);
    refusal(service.candidate(&sender, name));
    assert_eq!(service.attempts, 2);
    // Nothing but the rule differs.
    after.rule = before.rule.clone();
    assert_eq!(after, before);
}

/// ´claim:loophome:windows-mail-service-sees-names-that-no-open-accepts´
/// ´test:unit:windows-mail-service-sees-names-that-no-open-accepts´
#[test]
fn windows_mail_service_sees_names_that_no_open_accepts() {
    let fixture = Fixture::new();
    let actor = fixture.mailboxes.actor("alpha", &first_reader());
    let mut verbatim = OsString::from(r"\\?\");
    verbatim.push(actor.outbox.current_path().expect("outbox path"));
    let stored = PathBuf::from(verbatim).join("trailing.");
    let name = OsStr::new("trailing.");
    assert!(!present(&actor.outbox, name).expect("free name"));
    fs::write(&stored, b"body").expect("letter");
    assert!(present(&actor.outbox, name).expect("listed name"));
    assert!(matches!(
        source_observation(&actor.outbox, name).expect("observation"),
        SourceObservation::Unopened(_)
    ));
    fs::remove_file(&stored).expect("withdrawn letter");
    assert!(matches!(
        source_observation(&actor.outbox, name),
        Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound
    ));
}

/// Whoever keeps the service from a look at one entry must not end the pass by it.
///
/// ´claim:loophome:windows-mail-entry-awaiting-deletion-counts-as-present´
/// ´test:unit:windows-mail-entry-awaiting-deletion-counts-as-present´
#[test]
fn windows_mail_entry_awaiting_deletion_counts_as_present() {
    const DELETE_ON_CLOSE: u32 = 0x0400_0000;
    let fixture = Fixture::new();
    let participants = fixture.participants();
    let mut journal = fixture.mailboxes.journal();
    let record = accepted(&mut journal, &participants, Phase::Complete);
    let inbox = &participants.actors["beta"].inbox;
    let name = OsStr::new(&record.inbox_name);
    let path = fixture.home.join(".var/loops/beta/mail/inbox").join(name);
    fs::write(&path, b"body").expect("delivered letter");
    let reader = File::open(&path).expect("reader");
    drop(
        File::options()
            .read(true)
            .custom_flags(DELETE_ON_CLOSE)
            .open(&path)
            .expect("deletion"),
    );
    assert!(matches!(
        io::observe(inbox, Path::new(name)),
        Err(MailError::Io(error)) if error.kind() == ErrorKind::ResourceBusy
    ));
    assert!(present(inbox, name).expect("listed entry"));
    assert!(matches!(
        source_observation(inbox, name).expect("observation"),
        SourceObservation::Unopened(_)
    ));
    let pins = Service::pins(&participants, std::slice::from_ref(&record)).expect("pins");
    assert!(pins.active_inboxes.contains(&record.delivery));
    drop(reader);
    assert!(!present(inbox, name).expect("free name"));

    let confined_kind = |kind: ErrorKind| confined(&MailError::Io(kind.into()));
    assert!(confined_kind(ErrorKind::PermissionDenied));
    assert!(!confined_kind(ErrorKind::NotFound) && !confined_kind(ErrorKind::Other));
}

/// ´claim:loophome:windows-mail-unreadable-receipt-stops-no-other-letter´
/// ´test:unit:windows-mail-unreadable-receipt-stops-no-other-letter´
#[test]
fn windows_mail_unreadable_receipt_stops_no_other_letter() {
    let fixture = Fixture::new();
    let participants = fixture.participants();
    let service = fixture.service(fixture.mailboxes.journal());
    let sender = &participants.actors["alpha"];
    let (staged, name) = refusal::bind(
        &service.journal,
        &sender.outbox,
        &sender.staging,
        refusal::Projection {
            sender: "alpha",
            name: OsStr::new("invalid"),
            custody: &sender.endpoint,
            observation: None,
            code: "invalid-name",
            reason: "outgoing name is invalid",
            now: instant("2026-01-01T00:00:00.001Z"),
            delivery: None,
            staging_bytes: 0,
        },
    )
    .expect("bound receipt");
    let receipt = fixture.outbox(&name);
    fs::rename(sender.endpoint.staging_path().join(staged), &receipt).expect("carried receipt");
    fs::write(fixture.outbox(LETTER), b"body").expect("letter");
    let failures = || {
        let mut failures = Vec::new();
        let queues = service
            .candidates(&participants, None, &mut failures)
            .expect("pass");
        assert_eq!(queues["alpha"], [OsString::from(LETTER)]);
        failures
    };
    assert_eq!(failures().len(), 0);
    let reader = File::options()
        .read(true)
        .share_mode(0)
        .open(&receipt)
        .expect("reader without sharing");
    assert_eq!(
        failures(),
        ["alpha: io-failure: another process holds the object"]
    );
    drop(reader);
    fs::remove_file(&receipt).expect("removed receipt");
    junction(&receipt, &fixture.home);
    let linked = failures();
    fs::remove_dir(&receipt).expect("remove the junction itself");
    assert!(
        matches!(linked.as_slice(), [failure] if failure.starts_with("alpha: unsafe-storage: ")),
        "{linked:?}"
    );
}

/// Every defect refuses with its own reason.
///
/// ´claim:loophome:windows-mail-look-names-each-letter-and-outbox-defect´
/// ´test:unit:windows-mail-service-inspects-kind-and-outbox-before-the-claim´
#[test]
fn windows_mail_service_inspects_kind_and_outbox_before_the_claim() {
    let fixture = Fixture::new();
    let actor = fixture.mailboxes.actor("alpha", &first_reader());
    let look = || observe(&actor, OsStr::new(LETTER));
    let single = "invalid-file: single-link regular submission required";
    assert!(matches!(look(), Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound));
    let path = fixture.outbox(LETTER);
    fs::create_dir(&path).expect("directory");
    assert_eq!(refusal(look()), single);
    fs::remove_dir(&path).expect("free name");
    junction(&path, &fixture.home);
    let reason = refusal(look());
    assert!(
        reason.starts_with("unsafe-storage: ") && reason.contains("link"),
        "{reason}"
    );
    fs::remove_dir(&path).expect("remove the junction itself");
    fs::write(&path, b"body").expect("letter");
    assert_eq!(look().expect("sound letter"), (4, digest(b"body")));
    fs::hard_link(&path, fixture.outbox("alias")).expect("second name");
    assert_eq!(refusal(look()), single);
    fs::remove_file(fixture.outbox("alias")).expect("single name");

    // The folder is held while its rule changes.
    let managed = Dir::open_root_with(path.parent().expect("outbox"), Access::Manage)
        .expect("managed outbox");
    let entry = AccessEntry {
        principal: Principal::for_role("alpha", Role::Run("other")).expect("other participant"),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let _mark = grant(managed.as_handle(), entry).expect("foreign writer");
    assert_eq!(refusal(look()), "unsafe-storage: actor outbox custody");
}

/// ´claim:loophome:windows-mail-service-notices-a-letter-exchanged-after-the-look´
/// ´test:unit:windows-mail-service-notices-a-letter-exchanged-after-the-look´
#[test]
fn windows_mail_service_notices_a_letter_exchanged_after_the_look() {
    let fixture = Fixture::new();
    let actor = fixture.mailboxes.actor("alpha", &first_reader());
    let path = fixture.outbox(LETTER);
    fs::write(&path, b"body").expect("letter");
    let name = OsStr::new(LETTER);
    let observed = io::observe(&actor.outbox, Path::new(name))
        .expect("look")
        .expect("letter");
    open_observed(&actor, name, &observed).expect("same letter");
    // The original stays alive, so the host cannot give its number to the other file.
    fs::rename(&path, fixture.home.join("kept")).expect("kept original");
    fs::write(&path, b"body").expect("another letter");
    assert_eq!(
        refusal(open_observed(&actor, name, &observed)),
        "changed-source: outbox entry replaced during inspection"
    );
}

/// ´claim:loophome:windows-mail-admission-compares-both-views´
/// ´test:unit:windows-mail-admission-compares-both-views´
#[test]
fn windows_mail_admission_compares_both_views() {
    let fixture = Fixture::new();
    let key = "alpha".to_owned();
    let actor = |name: &str, participant: &Principal| fixture.mailboxes.actor(name, participant);
    let targets = inventory([("alpha", actor("alpha", &first_reader()))]);
    let admit = |accounting: &KeyedInventory| refusal(admitted_actor(&targets, accounting, &key));
    admitted_actor(&targets, &targets, &key).expect("admitted participant");

    let changed = "changed-source: endpoint admission changed";
    let other = inventory([("alpha", actor("beta", &second_reader()))]);
    assert_eq!(admit(&other), changed);
    let mut elsewhere = inventory([("alpha", actor("gamma", &first_reader()))]);
    assert_eq!(
        admit(&elsewhere),
        "changed-source: endpoint replaced during admission"
    );
    elsewhere.actors.get_mut("alpha").expect("actor").active = false;
    assert_eq!(admit(&elsewhere), changed);
    assert_eq!(
        admit(&inventory([])),
        "io-failure: unavailable endpoint alpha"
    );
}

/// ´claim:loophome:windows-mail-delivery-moves-a-sound-letter-only´
/// ´test:unit:windows-mail-delivery-moves-a-sound-letter-only´
#[test]
fn windows_mail_delivery_moves_a_sound_letter_only() {
    let fixture = Fixture::new();
    let participants = fixture.participants();
    let mut service = fixture.service(fixture.mailboxes.journal());
    for (name, reason) in [
        (
            "gamma.01.letter",
            "unknown-recipient: loop is not registered",
        ),
        ("invalid", "invalid-name: outgoing filename"),
    ] {
        fs::write(fixture.outbox(name), b"body").expect("letter");
        assert_eq!(
            refusal(service.deliver(
                &participants,
                &participants,
                &"alpha".to_owned(),
                OsStr::new(name)
            )),
            reason
        );
        assert!(fixture.outbox(name).is_file(), "{name}");
    }
    let unpaired = OsString::from_wide(&[0xd800, u16::from(b'x')]);
    assert_eq!(
        refusal(service.deliver(&participants, &participants, &"alpha".to_owned(), &unpaired)),
        "invalid-name: outgoing filename is not UTF-8"
    );
    let staging = &participants.actors["alpha"].staging;
    assert_eq!(io::names(staging).expect("staging").len(), 0);
    assert_eq!(service.journal.records().expect("journal").len(), 0);

    fs::write(fixture.outbox(LETTER), b"body").expect("letter");
    service
        .deliver(
            &participants,
            &participants,
            &"alpha".to_owned(),
            OsStr::new(LETTER),
        )
        .expect("delivery");
    assert!(!fixture.outbox(LETTER).exists());
    assert_eq!(io::names(staging).expect("staging").len(), 0);
    let records = service.journal.records().expect("journal");
    let [record] = records.as_slice() else {
        panic!("one delivery: {}", records.len());
    };
    assert!(record.completed.is_some());
    let mailboxes = fixture.home.join(".var/loops");
    for (folder, name) in [
        ("alpha/mail/sent", &record.sent_name),
        ("beta/mail/inbox", &record.inbox_name),
    ] {
        let copy = mailboxes.join(folder).join(name);
        assert_eq!(fs::read(copy).expect("copy"), b"body");
    }
}

/// ´claim:loophome:windows-mail-letter-in-use-stays-without-a-receipt´
/// ´test:unit:windows-mail-letter-in-use-stays-without-a-receipt´
#[test]
fn windows_mail_letter_in_use_stays_without_a_receipt() {
    let fixture = Fixture::new();
    let participants = fixture.participants();
    let mut service = fixture.service(fixture.mailboxes.journal());
    let sender = "alpha".to_owned();
    let name = OsStr::new(LETTER);
    let writer = File::options()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(fixture.outbox(LETTER))
        .expect("letter under construction");
    let busy = || observe(&participants.actors["alpha"], name).expect_err("letter in use");
    let in_use = busy().to_string();
    assert!(timed_retry(&busy()), "{in_use}");
    let mut refuse =
        |error| refusal(service.refuse_candidate(&participants, &sender, name, None, error));
    assert_eq!(refuse(busy()), in_use);
    assert!(!fixture.outbox("beta.01.letter.reason.toml").exists());
    // Every other failure writes a receipt. That holds for another held object too,
    // although the letter is still in the outbox.
    let held = MailError::from(DirError::Busy).to_string();
    for (error, reason) in [
        (MailError::Invalid("oversize"), "oversize"),
        (DirError::Busy.into(), held.as_str()),
    ] {
        assert_eq!(refuse(error), reason);
        assert!(fixture.outbox("beta.01.letter.reason.toml").is_file());
    }
    drop(writer);
    assert_eq!(service.activity.counters.refusals_written, 2);
}

/// ´claim:loophome:windows-mail-recovery-completes-every-unfinished-phase´
/// ´test:unit:windows-mail-recovery-completes-every-phase´
#[test]
fn windows_mail_recovery_completes_every_phase() {
    for phase in [Phase::Accepted, Phase::Sent, Phase::Inbox, Phase::Discarded] {
        let fixture = Fixture::new();
        let participants = fixture.participants();
        let mut journal = fixture.mailboxes.journal();
        let record = accepted(&mut journal, &participants, phase);
        if phase == Phase::Inbox {
            // This phase is recorded after both moves.
            for (actor, name, target) in [
                ("alpha", "copy-0", &record.sent_name),
                ("beta", "payload-0", &record.inbox_name),
            ] {
                let endpoint = &participants.actors[actor].endpoint;
                let folder = if actor == "alpha" {
                    endpoint.sent()
                } else {
                    endpoint.inbox()
                };
                io::transfer(endpoint.staging(), name, folder, target).expect("recorded move");
            }
        }
        drop(journal);
        // Each round is a restart: the journal alone names the unfinished letter.
        for _ in 0..2 {
            let mut service = fixture.service(fixture.mailboxes.reopen());
            assert_eq!(
                service.recover(&participants).expect("recovery"),
                Vec::<String>::new(),
                "{phase:?}"
            );
            let ended = service.journal.record(&record.delivery).expect("record");
            assert!(ended.completed.is_some(), "{phase:?}");
        }
        assert!(!Path::new(&record.source_path).exists(), "{phase:?}");
        let restored = fixture.outbox(LETTER);
        assert_eq!(restored.is_file(), phase == Phase::Discarded, "{phase:?}");
        let delivered = &participants.actors["beta"].inbox;
        assert_eq!(
            io::names(delivered).expect("inbox").len(),
            usize::from(phase != Phase::Discarded),
            "{phase:?}"
        );
    }
}

/// ´claim:loophome:windows-mail-retention-follows-the-recorded-inbox-name´
/// ´test:unit:windows-mail-retention-follows-the-recorded-inbox-name´
#[test]
fn windows_mail_retention_follows_the_recorded_inbox_name() {
    let fixture = Fixture::new();
    let mut participants = fixture.participants();
    let mut journal = fixture.mailboxes.journal();
    let record = accepted(&mut journal, &participants, Phase::Complete);
    let mut service = fixture.service(journal);
    let mut compacted = |participants: &KeyedInventory, day: &str| {
        service
            .journal
            .prune_projected(&instant(day), |records| {
                Service::pins(participants, records)
            })
            .expect("compaction")
    };
    let elapsed = "2026-02-01T00:00:00.001Z";
    let letter = fixture
        .home
        .join(".var/loops/beta/mail/inbox")
        .join(&record.inbox_name);
    fs::write(&letter, b"body").expect("delivered letter");
    assert_eq!(compacted(&participants, elapsed), 0);
    fs::remove_file(&letter).expect("extracted letter");
    junction(&letter, &fixture.home);
    assert_eq!(compacted(&participants, elapsed), 0, "a link is no absence");
    fs::remove_dir(&letter).expect("remove the junction itself");

    // An unavailable inbox may still hold the letter until its retirement.
    let recipient = participants.actors.remove("beta").expect("recipient");
    assert_eq!(compacted(&participants, elapsed), 0);
    participants.actors.insert("beta".to_owned(), recipient);
    assert_eq!(compacted(&participants, elapsed), 1);
    assert!(service.journal.record(&record.delivery).is_err());
}

/// ´claim:loophome:windows-mail-service-waits-for-a-later-utc´
/// ´test:unit:windows-mail-service-waits-for-a-later-utc´
#[test]
fn windows_mail_service_waits_for_a_later_utc() {
    let fixture = Fixture::new();
    let mut journal = fixture.mailboxes.journal();
    let first = instant("2026-01-01T00:00:00.000Z");
    let next = instant("2026-01-01T00:00:00.001Z");
    journal.reserve(first.clone()).expect("watermark");
    let mut service = fixture.service(journal);
    service.clock = Box::new(Script::new([
        first,
        instant("2025-01-01T00:00:00.000Z"),
        next.clone(),
    ]));
    assert_eq!(service.tick().expect("later observation"), next);
}

/// ´claim:loophome:windows-mail-service-distinguishes-unpaired-names-and-retries-host-failures-but-not-unsafe-storage´
/// ´test:unit:windows-mail-service-orders-and-retries-host-failures´
#[test]
fn windows_mail_service_orders_and_retries_host_failures() {
    let unpaired = |unit| OsString::from_wide(&[unit, u16::from(b'x')]);
    let key = |name: &OsStr| sort_key(&HostAddressDomain, name);
    assert_ne!(key(&unpaired(0xd800)), key(&unpaired(0xd801)));
    assert!(key(&unpaired(0xd800)) < key(OsStr::new("alpha.a.letter")));
    assert!(key(OsStr::new("beta.a.letter")) < key(OsStr::new("alpha.b.letter")));

    let link = MailError::Entry("unsafe-storage: component \"x\" is a link".into());
    assert!(!timed_retry(&link));
    assert!(!timed_retry(&MailError::Invalid(
        "unsafe-storage: actor outbox custody"
    )));
    assert!(timed_retry(&MailError::Io(ErrorKind::ResourceBusy.into())));
    assert!(timed_retry(&MailError::Invalid(
        "host-unsupported: fixture"
    )));
}
