//! Acceptance of `superloop-mail` on Windows, where no command starts delivery:
//! the built program leaves a waiting letter alone, and the mail journal survives
//! the hard end of the process that holds it. No case here delivers a letter.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use loop_home::mail::Address;
use loop_home::mail::instant::Instant;
use loop_home::mail::journal::{
    Identity, Journal, MailError, Phase, Record, Recovery, Temporary, Verification, Witness,
    digest, recover,
};
use loop_home::mail::publication::{Durability, Endpoint};
use superloop_cli_common::platform::access::{self, AccessPolicy};
use superloop_cli_common::platform::dir::{self, Access, Dir};
use superloop_cli_common::platform::identity::Principal;

/// Names the home whose journal the second process holds.
const HOME: &str = "SUPERLOOP_MAIL_TEST_HOME";
/// Names the last step of the second process, one of the three below.
const STEP: &str = "SUPERLOOP_MAIL_TEST_STEP";
const ACCEPTED: &str = "accepted";
const SENT: &str = "sent";
const RENAMED: &str = "renamed";
/// The line with which the second process reports that it holds the journal.
const HELD: &str = "journal held";
const LETTER: &[u8] = b"\0\xffletter\n";
const OUTGOING: &str = "beta.01.letter";

/// An invented host home with two mailboxes and one letter from alpha to beta.
struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture root");
        let configuration = root.path().join(".config").join("loops");
        fs::create_dir(root.path().join(".config")).expect("configuration parent");
        create(&configuration, &private());
        let held = Dir::open_root(&configuration).expect("held configuration");
        for (name, source) in [
            (
                "registry.toml",
                "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"work\", boundary = \"owner\" }, { name = \"beta\", launch = \"work\", boundary = \"owner\" }]\n",
            ),
            (
                "mail-service.toml",
                "version = 1\nrole = \"mail\"\ndurability = \"requested\"\n",
            ),
        ] {
            access::create_new_with(&held, name.as_ref(), &private())
                .expect("configuration file")
                .write_all(source.as_bytes())
                .expect("configuration");
        }
        // The service settings pass the same descent and the same check of writers.
        loop_home::load_registry(&configuration.join("registry.toml"))
            .expect("admitted configuration");
        let home = Self(root);
        let loops = home.loops();
        fs::create_dir_all(&loops).expect("loops directory");
        create(&loops.join(".mail-service"), &private());
        let readable =
            AccessPolicy::owner_and_readers(Principal::current().expect("identity"), participant());
        for name in ["alpha", "beta"] {
            let actor = loops.join(name);
            fs::create_dir(&actor).expect("actor home");
            create(&actor.join(".mail-staging"), &private());
            create(&actor.join("mail"), &readable);
            for folder in ["inbox", "sent", "outbox"] {
                create(&actor.join("mail").join(folder), &private());
            }
        }
        fs::write(loops.join("alpha/mail/outbox").join(OUTGOING), LETTER).expect("letter");
        home
    }

    fn loops(&self) -> PathBuf {
        self.0.path().join(".var").join("loops")
    }

    /// Run the built program for this home.
    fn mail(&self, command: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_superloop-mail"))
            .arg(command)
            .arg(self.0.path())
            .current_dir(self.0.path())
            .env("USERPROFILE", self.0.path())
            .stdin(Stdio::null())
            .output()
            .expect("built mail program")
    }

    /// Every path below the home with the content of the files.
    fn content(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut found = BTreeMap::new();
        let mut pending = vec![self.0.path().to_owned()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).expect("listing") {
                let path = entry.expect("entry").path();
                let content = if path.is_dir() {
                    pending.push(path.clone());
                    None
                } else {
                    Some(fs::read(&path).expect("file"))
                };
                found.insert(path, content);
            }
        }
        found
    }
}

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("identity"))
}

/// Stand-in for a participant that is not the running identity.
fn participant() -> Principal {
    Principal::administrators().expect("group")
}

fn create(path: &Path, policy: &AccessPolicy) {
    let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
    access::create_dir_with(&parent, path.file_name().expect("name"), policy).expect("directory");
}

fn service(loops: &Path) -> Dir {
    Dir::open_root(&loops.join(".mail-service")).expect("journal root")
}

fn instant(value: &str) -> Instant {
    Instant::parse(value).expect("instant")
}

fn accepted_at() -> Instant {
    instant("2026-01-01T00:00:00.000Z")
}

fn payload(loops: &Path) -> PathBuf {
    loops.join("beta/.mail-staging/payload")
}

fn identity(path: &Path) -> Identity {
    let file = File::open(path).expect("identified file");
    dir::identity(file.as_handle())
        .expect("file identity")
        .into()
}

/// What the staging directory shows about the recipient's copy.
fn witness(loops: &Path) -> Witness {
    let path = payload(loops);
    match fs::read(&path) {
        Ok(bytes) => Witness::Present {
            identity: identity(&path),
            bytes: bytes.len() as u64,
            digest: digest(&bytes),
        },
        Err(error) if error.kind() == ErrorKind::NotFound => Witness::Absent,
        Err(error) => panic!("staged copy: {error}"),
    }
}

/// Stage the recipient's copy and describe its delivery.
fn staged(loops: &Path) -> Record {
    let source = loops.join("alpha/mail/outbox").join(OUTGOING);
    let copy = payload(loops);
    fs::copy(&source, &copy).expect("staged copy");
    let delivery = accepted_at();
    Record {
        version: 1,
        acceptance: delivery.clone(),
        sender: "alpha".into(),
        recipient: "beta".into(),
        outgoing: OUTGOING.into(),
        bytes: LETTER.len() as u64,
        digest: digest(LETTER),
        registry_digest: digest(b"registry"),
        configuration_digests: vec![digest(b"configuration")],
        source_path: source.to_str().expect("Unicode fixture").into(),
        source_identity: identity(&source),
        recipient_temporary: Temporary {
            path: copy.to_str().expect("Unicode fixture").into(),
            identity: identity(&copy),
        },
        sender_temporary: None,
        sent_name: format!("beta.{}.letter", delivery.component()),
        inbox_name: format!("alpha.{}.letter", delivery.component()),
        phase: Phase::Accepted,
        completed: None,
        pending_error: None,
        discard_disposition: None,
        delivery,
    }
}

/// Record the sent phase; the recipient's copy stays staged.
fn record_sent(journal: &mut Journal, loops: &Path, record: &Record) {
    journal
        .advance(
            &record.delivery,
            Phase::Sent,
            &witness(loops),
            accepted_at(),
        )
        .expect("sent phase");
}

/// Move the staged copy into the inbox. The move stands in for the transfer by the
/// service, which admits no active participant on this host.
fn rename(loops: &Path, record: &Record) {
    let target = loops.join("beta/mail/inbox").join(&record.inbox_name);
    fs::rename(payload(loops), target).expect("inbox entry");
}

/// Start this test program as the holder of the journal and wait for its report.
/// The holder ends with its standard input, so it cannot outlive a failed test.
fn holder(home: &Home, step: &str) -> Child {
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", "windows_mail_journal_holder_fixture"])
        .arg("--nocapture")
        .env(HOME, home.loops())
        .env(STEP, step)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("journal holder");
    let report = BufReader::new(child.stdout.take().expect("holder output"));
    assert!(
        report
            .lines()
            .map_while(Result::ok)
            .any(|line| line == HELD),
        "the holder ended before its report"
    );
    child
}

/// Takes one delivery to the named step and keeps the journal open, only as the process started above.
/// ´claim:superloop:windows-mail-journal-holder-fixture-stops-at-the-named-step´
/// ´test:integration:windows-mail-journal-holder-fixture´
#[test]
fn windows_mail_journal_holder_fixture() {
    let Some(loops) = std::env::var_os(HOME).map(PathBuf::from) else {
        return;
    };
    let mut journal = Journal::open(service(&loops)).expect("journal");
    let record = staged(&loops);
    journal.reserve(accepted_at()).expect("reserved instant");
    journal.accept(&record).expect("acceptance");
    let step = std::env::var(STEP).expect("last step");
    if step != ACCEPTED {
        record_sent(&mut journal, &loops, &record);
    }
    if step == RENAMED {
        rename(&loops, &record);
    }
    // The harness can leave an unfinished line before the report.
    write!(std::io::stdout(), "\n{HELD}\n").expect("report");
    std::io::stdin()
        .read_to_end(&mut Vec::new())
        .expect("end of input");
}

fn assert_refused(home: &Home, command: &str, property: &str) {
    let output = home.mail(command);
    assert_eq!(output.status.code(), Some(2), "{command}: {output:?}");
    assert_eq!(output.stdout, b"", "{command}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("host-unsupported: superloop-mail {command} requires {property}\n")
    );
}

/// Without the refusal, `initialize` and `_mail-journal` would find what they need to
/// fill the empty journal directory, so the unchanged content shows that they stop
/// before it. `scan` and `serve` would find valid settings and a finished journal, but
/// no participant that the service admits: for them the refusal itself is the evidence,
/// and the content shows only that the refused command changes nothing.
/// ´claim:superloop:windows-refused-mail-commands-leave-the-home-unchanged´
/// ´test:integration:windows-mail-commands-leave-a-waiting-letter´
#[test]
fn windows_mail_commands_leave_a_waiting_letter() {
    let home = Home::new();
    let before = home.content();
    for command in ["initialize", "_mail-journal"] {
        assert_refused(&home, command, "mail-service-identity");
        assert_eq!(home.content(), before, "{command}");
    }

    drop(Journal::create(service(&home.loops())).expect("journal"));
    let before = home.content();
    for (command, property) in [
        ("scan", "mail-service-identity"),
        ("serve", "mail-service-identity"),
        ("_serve", "namespace-entry"),
    ] {
        assert_refused(&home, command, property);
        assert_eq!(home.content(), before, "{command}");
    }
}

/// The fixture's folders are private, so the endpoint refuses until both `inbox` and
/// `sent` carry the rule of a shared folder. An endpoint that opens admits nobody: the
/// participant directory of `loop-home` decides that and tests its own refusal.
/// ´claim:superloop:windows-mail-endpoint-names-each-refusal-and-changes-nothing´
/// ´test:integration:windows-mail-endpoint-names-each-refusal´
#[test]
fn windows_mail_endpoint_names_each_refusal() {
    let home = Home::new();
    let before = home.content();
    let open = |name: &str, durability| {
        Endpoint::open(
            &home.loops(),
            Address::parse(name).expect("address"),
            participant(),
            durability,
        )
    };
    let foreign_rule = "unsafe-storage: access-policy-mismatch: ";
    for (name, durability, reason) in [
        ("beta", Durability::NotRequested, "durability-undeclared: "),
        (
            "beta",
            Durability::DirectorySynced,
            "durability-undeclared: ",
        ),
        ("con", Durability::Requested, "name-not-representable"),
        ("beta", Durability::Requested, foreign_rule),
    ] {
        let error = open(name, durability)
            .err()
            .expect("refused endpoint")
            .to_string();
        assert!(error.starts_with(reason), "{name}: {error}");
    }

    let shared =
        AccessPolicy::shared_folder(Principal::current().expect("identity"), participant());
    for folder in ["inbox", "sent"] {
        let error = open("beta", Durability::Requested)
            .err()
            .expect("private folder")
            .to_string();
        assert!(error.starts_with(foreign_rule), "{folder}: {error}");
        let path = home.loops().join("beta/mail").join(folder);
        let held = Dir::open_root_with(&path, Access::Manage).expect("managed folder");
        access::apply(held.as_handle(), &shared).expect("shared folder rule");
    }
    drop(open("beta", Durability::Requested).expect("endpoint with both rules"));
    assert_eq!(home.content(), before);
}

/// The holder is killed while it waits after its last step. The phase alone does not
/// tell the last two cases apart, the staged copy does.
/// ´claim:superloop:windows-mail-journal-recovers-its-record-after-the-holder-is-killed´
/// ´test:integration:windows-mail-journal-survives-the-hard-end-of-its-holder´
#[test]
fn windows_mail_journal_survives_the_hard_end_of_its_holder() {
    for (step, phase, decision) in [
        (ACCEPTED, Phase::Accepted, Recovery::Publish),
        (SENT, Phase::Sent, Recovery::Publish),
        (RENAMED, Phase::Sent, Recovery::Finish),
    ] {
        let home = Home::new();
        let loops = home.loops();
        drop(Journal::create(service(&loops)).expect("journal"));
        let mut child = holder(&home, step);
        assert!(
            matches!(Journal::open(service(&loops)), Err(MailError::Io(error))
                if error.kind() == ErrorKind::WouldBlock),
            "{step}: second holder"
        );
        assert_refused(&home, "serve", "mail-service-identity");
        child.kill().expect("hard end");
        child.wait().expect("ended holder");

        let mut journal = Journal::open(service(&loops)).expect("recovered journal");
        let records = journal.records().expect("records");
        let [record] = records.as_slice() else {
            panic!("{step}: one record expected: {records:?}");
        };
        assert_eq!(record.phase, phase, "{step}");
        assert_eq!(
            recover(record, &witness(&loops)).expect("decision"),
            decision,
            "{step}"
        );
        assert!(matches!(
            journal.reserve(accepted_at()),
            Err(MailError::ClockWait)
        ));
        let verdict = |journal: &Journal| {
            journal
                .verify(
                    &Address::parse("beta").expect("address"),
                    &record.delivery,
                    &record.inbox_name,
                    LETTER.len() as u64,
                    &digest(LETTER),
                    &witness(&loops),
                )
                .expect("verdict")
        };
        if decision == Recovery::Publish {
            assert_eq!(
                verdict(&journal),
                Verification::ForgedLocalEntry,
                "{step}: staged copy"
            );
            if phase == Phase::Accepted {
                record_sent(&mut journal, &loops, record);
            }
            rename(&loops, record);
        }
        // The outbox still holds the letter, so the record must not reach `Complete`.
        journal
            .advance(
                &record.delivery,
                Phase::Inbox,
                &witness(&loops),
                accepted_at(),
            )
            .expect("inbox phase");
        drop(journal);

        let journal = Journal::open(service(&loops)).expect("reopened journal");
        let records = journal.records().expect("records");
        assert_eq!(records.len(), 1, "{step}");
        assert_eq!(records[0].phase, Phase::Inbox, "{step}");
        assert_eq!(verdict(&journal), Verification::Delivered, "{step}");
    }
}
