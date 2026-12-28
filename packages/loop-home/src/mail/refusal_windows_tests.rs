//! Windows receipts: exact names, access rules and the steps of their publication.

use std::fs;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use superloop_cli_common::platform::access::AccessPolicy;

use super::super::publication::tests::{Fixture, Mailbox, first_reader};
use super::super::publication::{PublicationEndpoint as _, staging_bytes};
use super::*;

fn projection<'a>(mailbox: &'a Mailbox, name: &'a OsStr) -> Result<Projection<'a>> {
    Ok(Projection {
        sender: "alpha",
        name,
        custody: &mailbox.0,
        observation: Some((4, digest(b"body"))),
        code: "invalid-name",
        reason: "outgoing name is invalid",
        now: Instant::parse("2026-01-01T00:00:00.001Z")?,
        delivery: None,
        staging_bytes: staging_bytes(&[mailbox])?,
    })
}

/// The part of a projection before the receipt moves to the outbox.
fn bind_receipt(journal: &Journal, mailbox: &Mailbox, name: &OsStr) -> Result<PathBuf> {
    let (staged, _) = bind(
        journal,
        mailbox.outbox(),
        mailbox.staging(),
        projection(mailbox, name)?,
    )?;
    Ok(mailbox.staging_path().join(staged))
}

fn bound_receipt(journal: &Journal, mailbox: &Mailbox, name: &OsStr) -> PathBuf {
    bind_receipt(journal, mailbox, name).expect("bound receipt")
}

fn staged_entries(mailbox: &Mailbox) -> usize {
    io::names(mailbox.staging()).expect("staging").len()
}

fn clear(journal: &Journal, mailbox: &Mailbox, name: &OsStr) -> Result<()> {
    clear_in(
        &mailbox.0,
        journal,
        mailbox.outbox(),
        mailbox.staging(),
        "alpha",
        name,
    )
}

fn maintain(journal: &Journal, mailbox: &Mailbox) -> Result<()> {
    maintain_in(
        &mailbox.0,
        journal,
        mailbox.outbox(),
        mailbox.staging(),
        "alpha",
    )
}

fn recognized(journal: &Journal, mailbox: &Mailbox, name: &str) -> bool {
    recognized_in(
        &mailbox.0,
        journal,
        mailbox.outbox(),
        "alpha",
        OsStr::new(name),
    )
    .expect("recognition")
}

fn receipts(journal: &Journal) -> usize {
    store::names(journal.publication_root())
        .expect("journal listing")
        .iter()
        .filter(|name| name.starts_with("refusal-"))
        .count()
}

/// ´claim:loophome:windows-refusal-names-keep-every-unit´
/// ´test:unit:windows-refusal-names-keep-every-unit´
#[test]
fn windows_refusal_names_keep_every_unit() {
    let unpaired = OsString::from_wide(&[0xd800, u16::from(b'x')]);
    assert_eq!(hex(&encoded(&unpaired)), "00d87800");
    for name in [OsString::from("\u{e4}.letter"), unpaired.clone()] {
        assert_eq!(raw_name(&hex(&encoded(&name))).expect("name"), name);
    }
    let other = OsString::from_wide(&[0xd801, u16::from(b'x')]);
    assert_ne!(key("alpha", &unpaired), key("alpha", &other));
    assert_ne!(sidecar(&unpaired), sidecar(&other));
    // Empty, half a unit, NUL, slash and backslash.
    for damaged in ["", "61", "0000", "2f00", "5c00", "610g"] {
        raw_name(damaged).expect_err("damaged name");
    }
    // The slash byte inside another unit is no separator.
    assert_eq!(raw_name("612f").expect("name"), OsString::from("\u{2f61}"));
}

/// ´claim:loophome:windows-refusal-sidecar-avoids-unstorable-names´
/// ´test:unit:windows-refusal-sidecar-avoids-unstorable-names´
#[test]
fn windows_refusal_sidecar_avoids_unstorable_names() {
    assert_eq!(sidecar(OsStr::new("invalid")), "invalid.reason.toml");
    let fitting = "\u{e4}".repeat(255 - 12);
    assert_eq!(
        sidecar(OsStr::new(&fitting)),
        format!("{fitting}.reason.toml")
    );
    for name in ["nul.letter", "a:b", &"a".repeat(255 - 11)] {
        let receipt = sidecar(OsStr::new(name));
        assert!(receipt.starts_with("refusal-"), "{receipt}");
        validate_component(OsStr::new(&receipt)).expect("storable receipt");
    }
}

/// ´claim:loophome:windows-refusal-code-keeps-unsafe-storage-apart´
/// ´test:unit:windows-refusal-code-keeps-unsafe-storage-apart´
#[test]
fn windows_refusal_code_keeps_unsafe_storage_apart() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let foreign = io::create_new(mailbox.staging(), "own").expect("private file");
    let rule =
        AccessPolicy::owner_and_readers(Principal::current().expect("identity"), first_reader());
    let mismatch = MailError::from(
        access::verify_exact(foreign.as_handle(), &rule).expect_err("private rule"),
    );
    assert_eq!(code(&mismatch), "unsafe-storage");
    let unstorable = exists(mailbox.staging(), "nul").expect_err("device name");
    assert_eq!(code(&unstorable), "entry-refusal");
    assert_eq!(
        code(&MailError::Invalid("host-unsupported: fixture")),
        "io-failure"
    );
}

/// ´claim:loophome:windows-refusal-projection-publishes-a-receipt-beside-its-letter´
/// ´test:unit:windows-refusal-projection-publishes-its-receipt´
#[test]
fn windows_refusal_projection_publishes_its_receipt() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let outbox = mailbox.outbox().current_path().expect("outbox path");
    for (name, count) in [("first", 1), ("second", 2)] {
        fs::write(outbox.join(name), b"body").expect("source");
        project(
            &journal,
            mailbox.outbox(),
            mailbox.staging(),
            projection(&mailbox, OsStr::new(name)).expect("projection"),
        )
        .expect("receipt");
        let receipt = format!("{name}.reason.toml");
        assert!(recognized(&journal, &mailbox, &receipt));
        let file = io::child(mailbox.outbox(), receipt.as_ref(), false).expect("receipt");
        assert!(mailbox.0.protected(&file).expect("receipt rule"));
        assert_eq!((receipts(&journal), staged_entries(&mailbox)), (count, 0));
    }
    // An unchanged letter keeps its receipt, and a changed one loses it.
    fs::write(outbox.join("second"), b"BODY").expect("changed letter");
    maintain(&journal, &mailbox).expect("maintenance");
    assert!(outbox.join("first.reason.toml").is_file());
    assert!(!outbox.join("second.reason.toml").exists());
    clear(&journal, &mailbox, OsStr::new("first")).expect("cleared receipt");
    assert!(!outbox.join("first.reason.toml").exists());
    assert_eq!((receipts(&journal), staged_entries(&mailbox)), (0, 0));
}

/// ´claim:loophome:windows-refusal-binding-replaces-its-leftovers-and-clears´
/// ´test:unit:windows-refusal-binding-replaces-its-leftovers-and-clears´
#[test]
fn windows_refusal_binding_replaces_its_leftovers_and_clears() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let name = OsStr::new("withdrawn");
    bound_receipt(&journal, &mailbox, name);
    assert_eq!((receipts(&journal), staged_entries(&mailbox)), (1, 1));
    drop(journal);
    let journal = fixture.reopen();
    bound_receipt(&journal, &mailbox, name);
    assert_eq!((receipts(&journal), staged_entries(&mailbox)), (1, 1));
    maintain(&journal, &mailbox).expect("withdrawn source");
    assert_eq!((receipts(&journal), staged_entries(&mailbox)), (0, 0));
}

/// ´claim:loophome:windows-refusal-withdrawal-compares-exact-names´
/// ´test:unit:windows-refusal-withdrawal-compares-exact-names´
#[test]
fn windows_refusal_withdrawal_compares_exact_names() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let outbox = mailbox.outbox().current_path().expect("outbox path");
    // The verbatim form stores names that the platform layer refuses to open.
    let mut verbatim = OsString::from(r"\\?\");
    verbatim.push(&outbox);
    let verbatim = PathBuf::from(verbatim);
    for name in [
        OsString::from("nul.letter"),
        OsString::from("trailing."),
        OsString::from_wide(&[0xd800, u16::from(b'x')]),
    ] {
        fs::write(verbatim.join(&name), b"body").expect("source");
        bound_receipt(&journal, &mailbox, &name);
        maintain(&journal, &mailbox).expect("present source");
        assert_eq!((receipts(&journal), staged_entries(&mailbox)), (1, 1));
        fs::remove_file(verbatim.join(&name)).expect("withdrawn source");
        maintain(&journal, &mailbox).expect("withdrawn source");
        assert_eq!((receipts(&journal), staged_entries(&mailbox)), (0, 0));
    }

    // Another case is another submission, although a lookup finds it.
    fs::write(outbox.join("Letter"), b"body").expect("source");
    bound_receipt(&journal, &mailbox, OsStr::new("Letter"));
    fs::rename(outbox.join("Letter"), outbox.join("letter")).expect("other case");
    maintain(&journal, &mailbox).expect("former name");
    assert_eq!((receipts(&journal), staged_entries(&mailbox)), (0, 0));
    bound_receipt(&journal, &mailbox, OsStr::new("letter"));
}

/// ´claim:loophome:windows-refusal-receipt-name-taken-by-the-actor-refuses´
/// ´test:unit:windows-refusal-receipt-name-taken-by-the-actor-refuses´
#[test]
fn windows_refusal_receipt_name_taken_by_the_actor_refuses() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let outbox = mailbox.outbox().current_path().expect("outbox path");
    fs::create_dir(outbox.join("folder.reason.toml")).expect("actor directory");
    let _held = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(outbox.join("held.reason.toml"))
        .expect("actor file without sharing");
    for name in ["folder", "held"] {
        assert_eq!(
            bind_receipt(&journal, &mailbox, OsStr::new(name))
                .expect_err("taken name")
                .to_string(),
            "unsafe-storage: sidecar destination collision"
        );
        assert_eq!((receipts(&journal), staged_entries(&mailbox)), (0, 0));
    }
}

/// ´claim:loophome:windows-refusal-recognizes-only-the-bound-file´
/// ´test:unit:windows-refusal-recognizes-only-the-bound-file´
#[test]
fn windows_refusal_recognizes_only_the_bound_file() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let name = OsStr::new("invalid");
    let outbox = mailbox.outbox().current_path().expect("outbox path");
    let receipt = outbox.join("invalid.reason.toml");
    fs::write(outbox.join("actor.reason.toml"), b"actor bytes").expect("fake receipt");
    let staged = bound_receipt(&journal, &mailbox, name);
    assert!(!recognized(&journal, &mailbox, "actor.reason.toml"));
    assert!(!recognized(&journal, &mailbox, "invalid.reason.toml"));

    fs::rename(&staged, &receipt).expect("carried receipt");
    assert!(recognized(&journal, &mailbox, "invalid.reason.toml"));
    let text = fs::read_to_string(&receipt).expect("receipt");
    assert!(!text.contains("body") && text.contains("code = \"invalid-name\""));
    assert_eq!(receipts(&journal), 1);

    // Only the identity differs, then only the bytes: the access rule stays right.
    let refuses_foreign = || {
        let file =
            io::child(mailbox.outbox(), Path::new("invalid.reason.toml"), false).expect("receipt");
        assert!(mailbox.0.protected(&file).expect("receipt rule"));
        assert!(!recognized(&journal, &mailbox, "invalid.reason.toml"));
        assert_eq!(
            clear(&journal, &mailbox, name)
                .expect_err("foreign receipt")
                .to_string(),
            "unsafe-storage: refusal sidecar replaced by actor"
        );
    };
    let saved = outbox.join("saved");
    fs::rename(&receipt, &saved).expect("moved receipt");
    mailbox
        .0
        .create(mailbox.staging(), "other")
        .expect("replacement")
        .write_all(text.as_bytes())
        .expect("same bytes");
    fs::rename(mailbox.staging_path().join("other"), &receipt).expect("carried replacement");
    refuses_foreign();
    assert_eq!(fs::read_to_string(&receipt).expect("kept"), text);

    fs::remove_file(&receipt).expect("removed replacement");
    fs::rename(&saved, &receipt).expect("bound receipt");
    assert!(recognized(&journal, &mailbox, "invalid.reason.toml"));
    fs::write(&receipt, text.replace("invalid-name", "invalid-file")).expect("other bytes");
    refuses_foreign();
    fs::write(&receipt, &text).expect("former bytes");
    assert!(recognized(&journal, &mailbox, "invalid.reason.toml"));
    clear(&journal, &mailbox, name).expect("bound receipt");
    assert!(!receipt.exists() && receipts(&journal) == 0);
}

/// ´claim:loophome:windows-refusal-custody-refuses-foreign-writers´
/// ´test:unit:windows-refusal-custody-refuses-foreign-writers´
#[test]
fn windows_refusal_custody_refuses_foreign_writers() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let name = OsStr::new("invalid");
    let staged = bound_receipt(&journal, &mailbox, name);
    let entry = staged.file_name().expect("staged name");
    let managed = mailbox
        .staging()
        .open_file(
            Path::new(entry),
            superloop_cli_common::platform::dir::Access::Manage,
        )
        .expect("managed receipt");
    let custody = HostRefusalReadCustody;
    assert!(custody.protected(&managed).expect("reader only"));
    assert!(custody.staging_owned(&managed).expect("own file"));
    let grant = access::grant(
        managed.as_handle(),
        access::AccessEntry {
            principal: first_reader(),
            rights: access::Rights::Modify,
            reach: access::Reach::Object,
        },
    )
    .expect("foreign writer");
    assert!(!custody.protected(&managed).expect("writer"));
    let readable = io::child(mailbox.staging(), Path::new(entry), false).expect("receipt");
    io::bounded_own(&readable, RECORD_MAX_BYTES).expect_err("foreign writer");
    assert_eq!(
        clear(&journal, &mailbox, name)
            .expect_err("foreign writer")
            .to_string(),
        "unsafe-storage: refusal staging mismatch"
    );
    assert!(staged.is_file());
    access::revoke(managed.as_handle(), &grant).expect("withdrawn writer");
    let rule =
        AccessPolicy::owner_and_readers(Principal::current().expect("identity"), first_reader());
    access::verify_exact(managed.as_handle(), &rule).expect("receipt rule");
    drop(managed);
    assert_eq!(
        io::bounded_own(&readable, 1)
            .expect_err("bound")
            .to_string(),
        "oversize: bounded metadata"
    );
    clear(&journal, &mailbox, name).expect("own receipt");
}

/// ´claim:loophome:windows-refusal-maintenance-never-guesses-an-unchanged-source´
/// ´test:unit:windows-refusal-maintenance-never-guesses-an-unchanged-source´
#[test]
fn windows_refusal_maintenance_never_guesses_an_unchanged_source() {
    let fixture = Fixture::new();
    let mailbox = fixture.mailbox("alpha", &first_reader());
    let journal = fixture.journal();
    let name = OsStr::new("invalid");
    let outbox = mailbox.outbox().current_path().expect("outbox path");
    fs::write(outbox.join(name), b"body").expect("source");
    let staged = bound_receipt(&journal, &mailbox, name);
    maintain(&journal, &mailbox).expect("present source");
    assert!(staged.is_file());
    // Nobody can read what a writer has open, so the receipt stays.
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .open(outbox.join(name))
        .expect("writer");
    writer.write_all(b"BODY").expect("other bytes");
    maintain(&journal, &mailbox).expect("held source");
    assert!(staged.is_file());
    drop(writer);
    fs::remove_file(outbox.join(name)).expect("withdrawn source");

    // An unbound leftover goes only while it has a single name.
    let leftover = mailbox.staging_path().join("reason-leftover");
    drop(io::create_new(mailbox.staging(), "reason-leftover").expect("leftover"));
    let alias = outbox.join("alias");
    fs::hard_link(&leftover, &alias).expect("second name");
    assert_eq!(
        maintain(&journal, &mailbox)
            .expect_err("second name")
            .to_string(),
        "unsafe-storage: unbound refusal staging"
    );
    fs::remove_file(&alias).expect("single name");
    maintain(&journal, &mailbox).expect("cleaned staging");
    assert!(!leftover.exists() && !staged.exists());
    assert_eq!(receipts(&journal), 0);
}
