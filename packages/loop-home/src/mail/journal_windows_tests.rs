//! Windows fixtures and refusals of the journal and its storage helpers.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::time::Duration;

use superloop_cli_common::platform::access::{self, AccessPolicy};
use superloop_cli_common::platform::clock::awake_clock;
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::lock::{FileLock, LockMode};

use super::super::{
    Directory, Identity, Journal, MailError, bind_reservation, record_name,
    release_reservation_family, store, verify_reservation,
};
use super::{Fixture, accept, complete, first, held, identity, present, record};
use crate::allocations::tests::junction;
use crate::mail::{acl, io};

/// # Panics
/// Panics if the file cannot be identified.
pub(super) fn identity_at(path: &Path) -> Identity {
    let file = File::open(path).expect("identified file");
    io::identity(file.as_handle()).expect("file identity")
}

pub(super) fn admission_is_taken(root: &Directory) -> bool {
    FileLock::try_acquire(root, ".admission.lock".as_ref(), LockMode::Exclusive).is_err()
}

/// # Panics
/// Panics if the rule cannot be replaced.
fn set_rule(root: &Path, name: &str, policy: &AccessPolicy) {
    let file = held(root)
        .open_file(name.as_ref(), Access::Manage)
        .expect("managed file");
    access::apply(file.as_handle(), policy).expect("fixture rule");
}

/// # Panics
/// Panics if the current identity is unavailable.
fn readable_by_administrators() -> AccessPolicy {
    AccessPolicy::owner_and_readers(
        Principal::current().expect("identity"),
        Principal::administrators().expect("group"),
    )
}

/// # Panics
/// Panics if the journal opens.
fn refusal(fixture: &Fixture) -> MailError {
    Journal::open(fixture.directory())
        .err()
        .expect("journal refusal")
}

/// ´claim:loophome:windows-journal-refuses-a-second-writer´
/// ´test:unit:windows-journal-refuses-a-second-writer´
#[test]
fn windows_journal_refuses_a_second_writer() {
    let fixture = Fixture::new();
    let journal = fixture.create();
    assert!(
        matches!(refusal(&fixture), MailError::Io(error) if error.kind() == ErrorKind::WouldBlock)
    );
    drop(journal);
    fixture.open();
}

/// ´claim:loophome:windows-journal-never-invents-lost-state´
/// ´test:unit:windows-journal-never-invents-lost-state´
#[test]
fn windows_journal_never_invents_lost_state() {
    for name in [
        "writer.lock",
        ".admission.lock",
        "state.toml",
        "checkpoint.toml",
    ] {
        let fixture = Fixture::new();
        drop(fixture.create());
        let path = fixture.0.join(name);
        fs::remove_file(&path).expect("lost state");
        assert!(
            matches!(refusal(&fixture), MailError::Io(error) if error.kind() == ErrorKind::NotFound),
            "{name}"
        );
        assert!(!path.exists(), "{name}");
    }
    let fixture = Fixture::new();
    drop(fixture.create());
    fs::write(fixture.0.join("state.toml"), b"version = 2\n").expect("corrupt state");
    assert!(matches!(refusal(&fixture), MailError::Invalid(_)));
}

/// ´claim:loophome:windows-reservation-refusals-leave-a-foreign-directory-unchanged´
/// ´test:unit:windows-reservation-refusals-leave-a-foreign-directory-unchanged´
#[test]
fn windows_reservation_refusals_leave_a_foreign_directory_unchanged() {
    let fixture = Fixture::new();
    let root = fixture.directory();
    let missing = |result: Result<(), MailError>| {
        assert!(matches!(result, Err(MailError::Io(error)) if error.kind() == ErrorKind::NotFound));
    };
    let refuse_both = || {
        missing(verify_reservation(
            &root,
            "alpha:run",
            "step",
            &first(),
            |_| Ok(()),
        ));
        missing(bind_reservation(
            &root,
            "alpha:run",
            "step",
            &first(),
            |_| Ok(()),
        ));
    };
    refuse_both();
    release_reservation_family(&root, "alpha:run").expect("nothing to release");
    assert_eq!(io::names(&root).expect("listing").len(), 0);
    drop(io::create_new(&root, "other").expect("unrelated file"));
    refuse_both();
    missing(release_reservation_family(&root, "alpha:run"));
    assert_eq!(io::names(&root).expect("listing"), ["other"]);
}

/// ´claim:loophome:windows-journal-refuses-a-foreign-access-rule´
/// ´test:unit:windows-journal-refuses-a-foreign-access-rule´
#[test]
fn windows_journal_refuses_a_foreign_access_rule() {
    let private = io::private_rule().expect("private rule");
    let fixture = Fixture::new();
    drop(fixture.create());
    for name in ["writer.lock", "state.toml", ".admission.lock"] {
        set_rule(&fixture.0, name, &readable_by_administrators());
        let error = refusal(&fixture).to_string();
        assert!(
            error.starts_with("unsafe-storage: access-policy-mismatch"),
            "{name}: {error}"
        );
        set_rule(&fixture.0, name, &private);
        fixture.open();
    }
    // A lock file from another writer carries the host's default rule.
    let lock = fixture.0.join(".admission.lock");
    fs::remove_file(&lock).expect("removed lock file");
    fs::write(&lock, b"").expect("foreign lock file");
    assert!(
        refusal(&fixture)
            .to_string()
            .starts_with("unsafe-storage: access-policy-mismatch")
    );
}

/// ´claim:loophome:windows-journal-refuses-a-junction-to-its-own-records´
/// ´test:unit:windows-journal-refuses-a-junction-to-its-own-records´
#[test]
fn windows_journal_refuses_a_junction_to_its_own_records() {
    let fixture = Fixture::new();
    let elsewhere = Fixture::new();
    drop(fixture.create());
    let records = fixture.0.join("deliveries");
    let moved = elsewhere.0.join("deliveries");
    // The moved directory keeps its private rule, so only the link differs.
    fs::rename(&records, &moved).expect("moved records");
    junction(&records, &moved);
    let error = refusal(&fixture).to_string();
    assert!(
        error.starts_with("unsafe-storage: ") && error.contains("link"),
        "{error}"
    );
    fs::remove_dir(&records).expect("remove the junction itself");
    fs::rename(&moved, &records).expect("records back");
    fixture.open();
}

/// ´claim:loophome:windows-journal-refuses-a-second-hard-link´
/// ´test:unit:windows-journal-refuses-a-second-hard-link´
#[test]
fn windows_journal_refuses_a_second_hard_link() {
    let fixture = Fixture::new();
    let elsewhere = Fixture::new();
    drop(fixture.create());
    let alias = elsewhere.0.join("alias");
    fs::hard_link(fixture.0.join("state.toml"), &alias).expect("second name");
    assert_eq!(
        refusal(&fixture).to_string(),
        "unsafe-storage: service-private object required"
    );
    fs::remove_file(&alias).expect("single name again");
    fixture.open();
}

/// ´claim:loophome:windows-record-names-replace-colons-and-refuse-streams´
/// ´test:unit:windows-record-names-replace-colons-and-refuse-streams´
#[test]
fn windows_record_names_replace_colons_and_refuse_streams() {
    let fixture = Fixture::new();
    let mut journal = fixture.create();
    accept(&mut journal);
    assert_eq!(record_name(&first()), "2026-01-01T00-00-00.000Z.toml");
    let stored = fs::read_to_string(fixture.0.join("deliveries").join(record_name(&first())))
        .expect("stored record");
    assert!(
        stored.contains("delivery = \"2026-01-01T00:00:00.000Z\""),
        "{stored}"
    );
    drop(journal);
    let canonical = format!("{}.toml", first());
    assert!(
        matches!(store::open(&fixture.directory(), &canonical, false), Err(MailError::Entry(error))
            if error.starts_with("name-not-representable"))
    );
    // A colon spelling creates a stream on a file with a truncated name.
    fs::write(
        fixture.0.join("deliveries").join("2026-01-01T00:00.toml"),
        b"",
    )
    .expect("stream fixture");
    assert_eq!(refusal(&fixture).to_string(), "record filename");
}

/// ´claim:loophome:windows-recorded-identity-is-fixed-hexadecimal-text´
/// ´test:unit:windows-recorded-identity-is-fixed-hexadecimal-text´
#[test]
fn windows_recorded_identity_is_fixed_hexadecimal_text() {
    let encoded = String::from_utf8(store::encode(&identity(3)).expect("encoding")).expect("text");
    assert_eq!(
        encoded,
        "volume = \"0000000000000001\"\nfile = \"00000000000000000000000000000003\"\n"
    );
    assert_eq!(
        toml::from_str::<Identity>(&encoded).expect("identity"),
        identity(3)
    );
    for damaged in [
        encoded.replace("0000000000000001", "000000000000001"),
        encoded.replace("0000000000000001", "000000000000000A"),
        encoded.replace("00000000000000000000000000000003", "3"),
        format!("{encoded}extra = 1\n"),
        "device = 1\ninode = 3\n".to_owned(),
    ] {
        assert!(toml::from_str::<Identity>(&damaged).is_err(), "{damaged}");
    }
    let fixture = Fixture::new();
    drop(fixture.create());
    let state = identity_at(&fixture.0.join("state.toml"));
    assert_eq!(state, identity_at(&fixture.0.join("state.toml")));
    assert_ne!(state, identity_at(&fixture.0.join("checkpoint.toml")));
    let encoded = String::from_utf8(store::encode(&state).expect("encoding")).expect("text");
    assert_eq!(
        toml::from_str::<Identity>(&encoded).expect("host identity"),
        state
    );
}

/// ´claim:loophome:windows-binding-refuses-a-widened-journal-root´
/// ´test:unit:windows-binding-refuses-a-widened-journal-root´
#[test]
fn windows_binding_refuses_a_widened_journal_root() {
    let fixture = Fixture::new();
    let mut journal = fixture.create();
    let item = record(&journal.reserve(first()).expect("reserve"));
    journal.accept(&item).expect("accept");
    assert_eq!(
        present(&item),
        present(&journal.record(&first()).expect("record"))
    );
    complete(&mut journal, &item);
    let root = fixture.directory();
    let parent = held(fixture.0.parent().expect("parent"));
    let name = Path::new(fixture.0.file_name().expect("name"));
    let managed = parent.open_dir(name, Access::Manage).expect("managed root");
    access::apply(managed.as_handle(), &readable_by_administrators()).expect("widened root");
    let error = bind_reservation::<()>(&root, "alpha:run", "step", &first(), |_| {
        panic!("a widened root reached verification")
    })
    .expect_err("widened root");
    assert!(
        error
            .to_string()
            .starts_with("unsafe-storage: access-policy-mismatch"),
        "{error}"
    );
    let private = io::private_rule().expect("private rule");
    access::apply(managed.as_handle(), &private).expect("private root");
    bind_reservation(&root, "alpha:run", "step", &first(), |_| Ok(())).expect("bound");
}

/// ´claim:loophome:windows-storage-helpers-keep-a-taken-name-unless-replacement-is-requested´
/// ´test:unit:windows-storage-helpers-keep-a-taken-name´
#[test]
fn windows_storage_helpers_keep_a_taken_name() {
    let fixture = Fixture::new();
    let root = fixture.directory();
    fs::write(fixture.0.join("taken"), b"old").expect("taken name");
    fs::write(fixture.0.join("staged"), b"new").expect("staged file");
    let taken = |result: Result<(), MailError>| {
        assert!(
            matches!(result, Err(MailError::Io(error)) if error.kind() == ErrorKind::AlreadyExists)
        );
    };
    taken(io::create_new(&root, "taken").map(drop));
    taken(io::rename(&root, "staged", "taken", false));
    assert_eq!(fs::read(fixture.0.join("taken")).expect("kept"), b"old");
    io::rename(&root, "staged", "taken", true).expect("replacement");
    assert_eq!(fs::read(fixture.0.join("taken")).expect("replaced"), b"new");
    io::sync_directory(&root).expect("accepted request");
    io::unlink(&root, "taken").expect("removal");
    assert_eq!(io::names(&root).expect("listing").len(), 0);
}

/// ´claim:loophome:windows-storage-helpers-observe-without-following´
/// ´test:unit:windows-storage-helpers-observe-without-following´
#[test]
fn windows_storage_helpers_observe_without_following() {
    let fixture = Fixture::new();
    let elsewhere = Fixture::new();
    let root = fixture.directory();
    fs::write(fixture.0.join("file"), b"abc").expect("file");
    fs::create_dir(fixture.0.join("folder")).expect("folder");
    junction(&fixture.0.join("link"), &elsewhere.0);

    let observe = |name: &str| io::observe(&root, Path::new(name));
    let file = observe("file").expect("observation").expect("present");
    assert_eq!((file.directory, file.bytes, file.links), (false, 3, 1));
    assert_eq!(file.identity, identity_at(&fixture.0.join("file")));
    assert_ne!(file.written, 0);
    assert!(
        observe("folder")
            .expect("observation")
            .expect("present")
            .directory
    );
    assert_eq!(observe("absent").expect("observation"), None);
    observe("link").expect_err("link");
    io::unlink(&root, "link").expect_err("link removal");
    fs::remove_dir(fixture.0.join("link")).expect("remove the junction itself");

    let opened = io::absolute(&fixture.0.join("file"), false).expect("file by path");
    assert_eq!(
        io::identity(opened.as_handle()).expect("identity"),
        file.identity
    );
    let folder = io::absolute(&fixture.0.join("folder"), true).expect("folder by path");
    assert!(folder.metadata().expect("metadata").is_dir());
    io::absolute(Path::new("file"), false).expect_err("relative path");
    let parent = io::search_directory(fixture.0.parent().expect("parent")).expect("parent");
    let name = Path::new(fixture.0.file_name().expect("name"));
    let searched = io::search_child(&parent, name).expect("searched");
    io::names(&searched).expect_err("a search handle lists nothing");
    io::child(&searched, Path::new("file"), false).expect("descent");
}

/// ´claim:loophome:windows-bounded-reads-keep-writers-out´
/// ´test:unit:windows-bounded-reads-keep-writers-out´
#[test]
fn windows_bounded_reads_keep_writers_out() {
    let fixture = Fixture::new();
    let root = fixture.directory();
    let path = fixture.0.join("file");
    fs::write(&path, b"abc").expect("file");
    let hold = || io::held(&root, Path::new("file"));
    let writer = || fs::OpenOptions::new().write(true).open(&path);
    let file = hold().expect("held file");
    writer().expect_err("held against writing");
    assert_eq!(io::bounded(&file, 3).expect("bytes"), b"abc");
    drop(file);
    assert_eq!(
        io::bounded(&hold().expect("held file"), 2)
            .expect_err("bound")
            .to_string(),
        "oversize: bounded metadata"
    );
    let alias = fixture.0.join("alias");
    assert_eq!(
        io::with_late_name(&path, &alias, 0, || {
            io::bounded(&hold().expect("held file"), 64)
        })
        .expect_err("second name during the read")
        .to_string(),
        "changed-source: opened file changed"
    );
    let open = writer().expect("writer");
    assert!(matches!(hold(), Err(MailError::Io(error)) if error.kind() == ErrorKind::ResourceBusy));
    drop(open);
    fs::hard_link(&path, &alias).expect("second name");
    assert_eq!(
        io::bounded(&hold().expect("held file"), 64)
            .expect_err("second name")
            .to_string(),
        "invalid-file: single-link regular file required"
    );
}

/// ´claim:loophome:windows-transfers-keep-the-file-and-a-taken-name´
/// ´test:unit:windows-transfers-keep-the-file-and-a-taken-name´
#[test]
fn windows_transfers_keep_the_file_and_a_taken_name() {
    let fixture = Fixture::new();
    let folders = ["from", "to"].map(|name| {
        fs::create_dir(fixture.0.join(name)).expect("folder");
        io::child_directory(&fixture.directory(), name.as_ref(), Access::Write).expect("held")
    });
    let [from, to] = &folders;
    fs::write(fixture.0.join("from/letter"), b"body").expect("letter");
    fs::write(fixture.0.join("to/taken"), b"other").expect("taken name");
    let identity = |folder: &Dir, name: &str| {
        io::identified(&io::child(folder, name.as_ref(), false).expect("file")).expect("identity")
    };
    let letter = identity(from, "letter");
    let refused = io::transfer(from, "letter", to, "taken").expect_err("taken name");
    assert!(matches!(refused, MailError::Io(error) if error.kind() == ErrorKind::AlreadyExists));
    assert_eq!(identity(from, "letter"), letter);
    io::transfer(from, "letter", to, "moved").expect("move");
    assert_eq!(identity(to, "moved"), letter);
    assert!(!fixture.0.join("from/letter").exists());
    let absent = io::transfer(from, "letter", to, "again").expect_err("absent source");
    assert!(matches!(absent, MailError::Io(error) if error.kind() == ErrorKind::NotFound));
}

/// The folder with an old `record` and its new `staged` sibling, and a holder that shares
/// reading and writing but not deletion.
///
/// # Panics
/// Panics if a file cannot be written or held.
fn held_record(fixture: &Fixture) -> (Directory, File) {
    const SHARE_READ_AND_WRITE: u32 = 3;
    fs::write(fixture.0.join("record"), b"old").expect("old record");
    fs::write(fixture.0.join("staged"), b"new").expect("staged record");
    let holder = File::options()
        .read(true)
        .share_mode(SHARE_READ_AND_WRITE)
        .open(fixture.0.join("record"))
        .expect("holder");
    (fixture.directory(), holder)
}

/// The hold ends a second after the start, later than one publication tries by itself.
///
/// ´claim:loophome:a-windows-mail-rename-outlasts-a-short-hold-on-the-final-file´
/// ´test:unit:windows-mail-rename-outlasts-a-short-hold´
#[test]
fn windows_mail_rename_outlasts_a_short_hold() {
    let fixture = Fixture::new();
    let (root, holder) = held_record(&fixture);
    std::thread::scope(|scope| {
        let renaming = scope.spawn(|| io::rename(&root, "staged", "record", true));
        std::thread::sleep(Duration::from_secs(1));
        drop(holder);
        renaming.join().expect("thread").expect("rename");
    });
    assert_eq!(fs::read(fixture.0.join("record")).expect("record"), b"new");
    assert!(!fixture.0.join("staged").exists());
}

/// ´claim:loophome:a-windows-mail-rename-gives-up-after-its-wait-and-keeps-both-files´
/// ´test:unit:windows-mail-rename-gives-up-after-its-wait´
#[test]
fn windows_mail_rename_gives_up_after_its_wait() {
    let fixture = Fixture::new();
    let (root, _holder) = held_record(&fixture);
    let started = awake_clock().expect("clock");
    let error = io::rename(&root, "staged", "record", true).expect_err("held record");
    assert!(awake_clock().expect("clock") >= started + io::HELD_WAIT);
    assert!(
        matches!(&error, MailError::Io(error) if error.kind() == ErrorKind::ResourceBusy),
        "{error}"
    );
    for (name, content) in [("record", b"old"), ("staged", b"new")] {
        assert_eq!(fs::read(fixture.0.join(name)).expect(name), content);
    }
}

/// ´claim:loophome:windows-service-grant-extends-only-the-private-rule´
/// ´test:unit:windows-service-grant-extends-only-the-private-rule´
#[test]
fn windows_service_grant_extends_only_the_private_rule() {
    let fixture = Fixture::new();
    let root: Dir = fixture.directory();
    let service = Principal::administrators().expect("service stand-in");
    let managed = |name: &str| {
        root.open_file(name.as_ref(), Access::Manage)
            .expect("managed file")
    };
    drop(io::create_new(&root, "private").expect("private file"));
    let file = managed("private");
    acl::verify(&file, &service, false).expect_err("absent grant");
    acl::ensure_private(&file, &service, false).expect("grant");
    acl::ensure_private(&file, &service, false).expect("finished grant");
    acl::verify(&file, &service, false).expect("exact grant");
    acl::verify(&file, &service, true).expect_err("file as a directory");
    let other = Principal::system().expect("other principal");
    acl::verify(&file, &other, false).expect_err("grant for another service");
    acl::ensure_private(&file, &other, false).expect_err("foreign grant is kept");
    acl::verify(&file, &service, false).expect("unchanged grant");

    drop(store::directory(&root, "folder").expect("private folder"));
    let folder = root
        .open_dir(Path::new("folder"), Access::Manage)
        .expect("managed folder");
    acl::install(&folder, &service, false).expect_err("folder as a file");
    acl::ensure_private(&folder, &service, true).expect("search grant");
    acl::verify(&folder, &service, true).expect("exact search grant");
    store::private(&folder, true).expect_err("the grant is no private rule");
}
