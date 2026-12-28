//! Windows journal, lock and outbox tests.
//!
//! A junction carries every proof that a link is refused, because it needs no privilege. A test
//! that needs a second process starts its own program again with one test selected.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use request_core::serial::{DomainValue, NestedSchemas};
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessError, AccessPolicy, verify_exact};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity};

use super::super::{
    AddressedChange, DispositionDetail, DispositionOutcome, HookTransportError, LOCK_BUDGET_FLOOR,
    LOCK_NAME, MAX_JOURNAL_RECORD_BYTES, ReviewJournal, RoutedJournal, VERDICTS_LOCK_NAME,
    VERDICTS_NAME, complete_lines, complete_record, read_journal_bytes, string_field,
};
use super::{
    Journal, JournalError, OutboxDestination, RootShape, Scope, acquire_lock, acquire_lock_at,
    configured_path, create_root_below, establish_root, event_creation_error, open_outbox,
    outbox_event_rule, outbox_rule, private_rule, request_lock, write_outbox_file,
};
use crate::hook::{EscalationRecord, EscalationSink as _, HookTiming, ModelStage, adapt_hook};
use crate::role::{
    Fixture, HostRefusal, RegistryError, junction, make_directory, make_file, readable,
};
use crate::{CallerRole, Registry, decode_request, parse_registry, resolve_role};

const JOURNAL: &str = "escalations.jsonl";
const CHILD_ROOT: &str = "PERMISSION_TRIAGE_TEST_CHILD_ROOT";
/// Bounds a broken fixture; no assertion depends on the elapsed time.
const HANG_GUARD: Duration = Duration::from_secs(120);
const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn state_root(fixture: &Fixture) -> PathBuf {
    let root = fixture.path().join("state");
    establish_root(&root, None).expect("private root");
    root
}

fn names(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .expect("listing")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn carries_private_rule(root: &Path, name: &str) -> bool {
    let held = Dir::open_root_with(root, Access::Read).expect("held root");
    let file = held
        .open_file(Path::new(name), Access::Read)
        .expect("private file");
    verify_exact(file.as_handle(), &private_rule().expect("rule")).is_ok()
}

fn event_ids(bytes: &[u8]) -> BTreeSet<String> {
    assert!(bytes.ends_with(b"\n"));
    complete_lines(bytes)
        .map(|line| {
            let record = complete_record(line).expect("one whole record in each line");
            string_field(&record, "event_id")
                .expect("identifier")
                .to_owned()
        })
        .collect()
}

/// This test program with one test selected.
fn child_command(test: &str, root: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("test program"));
    command
        .args(["--exact", &format!("journal::windows::tests::{test}")])
        .env(CHILD_ROOT, root)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

fn child(test: &str, root: &Path) -> Child {
    child_command(test, root).spawn().expect("child")
}

fn child_root() -> Option<PathBuf> {
    std::env::var_os(CHILD_ROOT).map(PathBuf::from)
}

fn is_exhausted(error: &JournalError) -> bool {
    matches!(error, JournalError::Lock { source, .. } if source.kind() == io::ErrorKind::WouldBlock)
}

/// The caller that the registration of the record fixtures resolves to.
fn orchestrator(root: &Path) -> CallerRole {
    let row = format!(
        "LOOP_NAME=orchestration\nLOOP_CWD=C:\\work\\project\nLOOP_SID=main\nLOOP_STATE_ROOT={}\n",
        root.display()
    );
    let entries = BTreeMap::from([("orchestration.env".to_owned(), row.into_bytes())]);
    let registry = parse_registry(b"orchestration.env\n", &entries);
    let caller = resolve_role(
        Some(&registry),
        TokenIdentity::current().expect("own identity"),
        "main",
        r"C:\work\project",
        None,
        false,
    );
    assert!(caller.is_orchestrator());
    caller
}

/// ´test:unit:windows-journal-creates-private-objects-and-reads-its-records´
#[test]
fn windows_journal_creates_private_objects_and_reads_its_records() {
    let fixture = Fixture::new("journal-create");
    let root = fixture.path().join("state");
    assert!(matches!(
        read_journal_bytes(&root),
        Err(JournalError::RootMetadata(error)) if error.kind() == io::ErrorKind::NotFound
    ));
    assert!(!root.exists());

    let journal = Journal::from_state_root(&root);
    journal
        .append_test_escalation("printf one", "first")
        .expect("first record");
    journal
        .append_test_escalation("printf two", "second")
        .expect("second record");
    let bytes = read_journal_bytes(&root).expect("journal");
    assert_eq!(event_ids(&bytes).len(), 2);
    assert_eq!(names(&root), [JOURNAL, LOCK_NAME]);
    for name in [JOURNAL, LOCK_NAME] {
        assert!(carries_private_rule(&root, name), "{name}");
    }
    let registered = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    assert_eq!(registered.read().expect("held journal"), bytes);
}

/// ´test:unit:windows-journal-root-below-an-alias-is-refused-before-it-is-created´
#[test]
fn windows_journal_root_below_an_alias_is_refused_before_it_is_created() {
    let fixture = Fixture::new("journal-alias");
    let parent = fixture.path().join("state-parent-long");
    fs::create_dir(&parent).expect("parent");
    // The volume decides whether it generates short names. Without one the path is absent.
    let alias = fixture.path().join("STATE-~1");
    establish_root(&alias.join("state"), None).expect_err("alias of the parent");
    assert_eq!(names(&parent), Vec::<String>::new());

    // A held directory under another spelling is what a short name leads to.
    let held = Dir::open_root_with(&parent, Access::Traverse).expect("held parent");
    let name = OsStr::new("state");
    assert!(matches!(
        create_root_below(&held, &alias, name),
        Err(JournalError::RootRefused(RegistryError::Host(HostRefusal::Alias(path)))) if path == alias
    ));
    assert_eq!(names(&parent), Vec::<String>::new());
    create_root_below(&held, &parent, name).expect("own path of the parent");
    assert_eq!(names(&parent), ["state"]);
}

/// ´test:unit:windows-addressed-verdicts-have-their-own-private-stream-and-lock´
#[test]
fn windows_addressed_verdicts_have_their_own_private_stream_and_lock() {
    let fixture = Fixture::new("journal-verdicts");
    let root = state_root(&fixture);
    let mut journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    journal.set_test_lock_wait(Duration::from_millis(20));
    let verdict = crate::hook::addressed_approval_verdict_fixture();
    journal.record(&verdict).expect("legacy verdict");
    let legacy = journal.read().expect("legacy evidence");

    let held = acquire_lock(&root, &journal).expect("journal lock");
    journal
        .append_addressed_verdict(&verdict)
        .expect("independent lock");
    drop(held);
    let held = acquire_lock_at(&root, &journal, VERDICTS_LOCK_NAME).expect("verdict lock");
    let error = journal
        .append_addressed_verdict(&verdict)
        .expect_err("held lock");
    assert!(is_exhausted(&error), "{error}");
    drop(held);

    assert!(matches!(
        journal.append_addressed_verdict(&crate::hook::addressed_escalation_fixture()),
        Err(JournalError::RecordShape("escalation is request authority"))
    ));
    assert_eq!(journal.read().expect("unchanged evidence"), legacy);
    for name in [VERDICTS_NAME, VERDICTS_LOCK_NAME] {
        assert!(carries_private_rule(&root, name), "{name}");
    }
    let sources = ReviewJournal { journal }
        .read_audit_verdicts()
        .expect("both streams")
        .iter()
        .map(|verdict| verdict.source)
        .collect::<Vec<_>>();
    assert_eq!(sources, [JOURNAL, VERDICTS_NAME]);
}

/// ´test:unit:windows-addressed-verdict-of-another-scope-creates-no-file´
#[test]
fn windows_addressed_verdict_of_another_scope_creates_no_file() {
    let fixture = Fixture::new("journal-verdict-scope");
    let root = state_root(&fixture);
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    assert!(matches!(
        journal.append_addressed_verdict(&estate_record()),
        Err(JournalError::RecordShape(
            "verdict scope differs from journal"
        ))
    ));
    assert_eq!(names(&root), Vec::<String>::new());
}

/// ´test:unit:windows-audit-reading-skips-a-torn-verdict-line´
#[test]
fn windows_audit_reading_skips_a_torn_verdict_line() {
    let fixture = Fixture::new("journal-verdict-torn");
    let root = state_root(&fixture);
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    let verdict = crate::hook::addressed_approval_verdict_fixture();
    journal
        .append_addressed_verdict(&verdict)
        .expect("first verdict");
    fs::OpenOptions::new()
        .append(true)
        .open(root.join(VERDICTS_NAME))
        .expect("verdict stream")
        .write_all(b"{\"event\":")
        .expect("torn tail");
    journal
        .append_addressed_verdict(&verdict)
        .expect("verdict after the torn tail");
    let bytes = fs::read(root.join(VERDICTS_NAME)).expect("verdict stream");
    assert_eq!(complete_lines(&bytes).count(), 3);
    let sources = ReviewJournal { journal }
        .read_audit_verdicts()
        .expect("whole verdicts")
        .iter()
        .map(|verdict| verdict.source)
        .collect::<Vec<_>>();
    assert_eq!(sources, [VERDICTS_NAME; 2]);
}

/// The hook runs in its own process, because it reads its settings from the environment.
/// ´test:unit:windows-addressed-hook-entry-writes-one-estate-verdict´
#[test]
fn windows_addressed_hook_entry_writes_one_estate_verdict() {
    if child_root().is_some() {
        let input = serde_json::to_vec(&json!({
            "session_id":"fixture","cwd":"/unregistered","permission_mode":"manual",
            "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"audit-use",
            "tool_input":{"command":"printf audit"}
        }))
        .expect("request JSON");
        let output = crate::hook_entry::execute_addressed_invocation(
            crate::hook::Mode::Audit,
            &["hook".into()],
            Ok(&input),
            None,
            &Instant::now(),
            RoutedJournal::from_environment(),
            |_: &[u8], _: Instant, _: usize| Err(HookTransportError::WrongHelper),
        );
        assert_eq!(output.status(), 0);
        return;
    }
    let fixture = Fixture::new("journal-hook-entry");
    let root = state_root(&fixture);
    let test = "windows_addressed_hook_entry_writes_one_estate_verdict";
    let mut command = child_command(test, &root);
    for (name, _) in std::env::vars_os() {
        // No setting of the calling environment may select a registry or a classifier.
        if name.to_string_lossy().starts_with("PERMISSION_TRIAGE_") {
            command.env_remove(name);
        }
    }
    let status = command
        .env("PERMISSION_TRIAGE_STATE_ROOT", &root)
        .status()
        .expect("hook process");
    assert!(status.success());

    let files = ["estate-verdicts.jsonl", "estate-verdicts.lock"];
    assert_eq!(names(&root), files);
    for name in files {
        assert!(carries_private_rule(&root, name), "{name}");
    }
    let bytes = fs::read(root.join("estate-verdicts.jsonl")).expect("estate verdicts");
    assert_eq!(complete_lines(&bytes).count(), 1);
    let journal = Journal::from_registered_root(&root, Scope::Estate).expect("estate root");
    let verdicts = ReviewJournal { journal }
        .read_audit_verdicts()
        .expect("estate verdict");
    let [verdict] = verdicts.as_slice() else {
        panic!("one verdict expected");
    };
    assert_eq!(verdict.source, "estate-verdicts.jsonl");
    assert_eq!(verdict.record.get("tool_use_id"), Some(&json!("audit-use")));
}

/// ´test:unit:windows-journal-reading-creates-nothing´
#[test]
fn windows_journal_reading_creates_nothing() {
    let fixture = Fixture::new("journal-read");
    let root = state_root(&fixture);
    assert_eq!(read_journal_bytes(&root).expect("empty journal"), b"");
    assert_eq!(names(&root), Vec::<String>::new());
    assert!(matches!(
        read_journal_bytes(Path::new("state")),
        Err(JournalError::StateRootNotAbsolute)
    ));
}

/// ´test:unit:windows-journal-separates-a-torn-tail-from-the-next-record´
#[test]
fn windows_journal_separates_a_torn_tail_from_the_next_record() {
    let fixture = Fixture::new("journal-torn");
    let root = state_root(&fixture);
    make_file(
        &root,
        JOURNAL,
        &private_rule().expect("rule"),
        b"{\"torn\":",
    );
    Journal::from_state_root(&root)
        .append_test_escalation("printf next", "whole")
        .expect("record");
    let bytes = read_journal_bytes(&root).expect("journal");
    let lines = complete_lines(&bytes).collect::<Vec<_>>();
    let [torn, whole] = lines.as_slice() else {
        panic!("two lines expected");
    };
    assert_eq!(*torn, b"{\"torn\":");
    complete_record(whole).expect("whole record");
}

/// ´test:unit:windows-journal-caps-an-oversized-record´
#[test]
fn windows_journal_caps_an_oversized_record() {
    let fixture = Fixture::new("journal-cap");
    let root = state_root(&fixture);
    Journal::from_state_root(&root)
        .append_test_escalation(&"x".repeat(4 * MAX_JOURNAL_RECORD_BYTES), "long")
        .expect("capped record");
    let bytes = read_journal_bytes(&root).expect("journal");
    assert!(bytes.len() <= MAX_JOURNAL_RECORD_BYTES);
    let line = complete_lines(&bytes).next().expect("one record");
    assert_eq!(
        complete_record(line).expect("record").get("truncated"),
        Some(&Value::Bool(true))
    );
}

/// ´test:unit:windows-journal-keeps-whole-records-from-sixteen-threads´
#[test]
fn windows_journal_keeps_whole_records_from_sixteen_threads() {
    let fixture = Fixture::new("journal-threads");
    let root = state_root(&fixture);
    let mut journal = Journal::from_state_root(&root);
    journal.set_test_lock_wait(HANG_GUARD);
    thread::scope(|scope| {
        for writer in 0..16 {
            let journal = &journal;
            scope.spawn(move || {
                for index in 0..4 {
                    journal
                        .append_test_escalation(&format!("printf {writer}-{index}"), "thread")
                        .expect("record");
                }
            });
        }
    });
    let bytes = read_journal_bytes(&root).expect("journal");
    assert_eq!(event_ids(&bytes).len(), 64);
}

/// ´test:unit:windows-journal-keeps-whole-records-from-two-processes´
#[test]
fn windows_journal_keeps_whole_records_from_two_processes() {
    if let Some(root) = child_root() {
        let mut journal = Journal::from_state_root(&root);
        journal.set_test_lock_wait(HANG_GUARD);
        for index in 0..20 {
            journal
                .append_test_escalation(&format!("printf {index}"), "process")
                .expect("record");
        }
        return;
    }
    let fixture = Fixture::new("journal-processes");
    let root = state_root(&fixture);
    let test = "windows_journal_keeps_whole_records_from_two_processes";
    let children = [child(test, &root), child(test, &root)];
    for mut child in children {
        assert!(child.wait().expect("child status").success());
    }
    let bytes = read_journal_bytes(&root).expect("journal");
    assert_eq!(event_ids(&bytes).len(), 40);
}

/// ´test:unit:windows-journal-lock-excludes-journal-and-request-writers´
#[test]
fn windows_journal_lock_excludes_journal_and_request_writers() {
    let fixture = Fixture::new("journal-lock");
    let root = state_root(&fixture);
    let mut journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    journal.set_test_lock_wait(Duration::from_millis(20));
    let directory = journal.request_directory().expect("request directory");

    let held = acquire_lock(&root, &journal).expect("journal lock");
    let error = journal
        .append_test_escalation("printf blocked", "held")
        .expect_err("held lock");
    assert!(is_exhausted(&error), "{error}");
    let error = request_lock::acquire(&directory, &journal).expect_err("held lock");
    assert!(error.detail.contains("wait budget=20 ms"), "{error}");
    assert!(!root.join(JOURNAL).exists());

    // The estate stream has its own lock.
    let mut estate = Journal::from_registered_root(&root, Scope::Estate).expect("estate root");
    estate.set_test_lock_wait(Duration::from_millis(20));
    drop(acquire_lock(&root, &estate).expect("independent lock"));
    drop(held);

    let held = request_lock::acquire(&directory, &journal).expect("request lock");
    assert!(is_exhausted(
        &acquire_lock(&root, &journal).expect_err("held request lock")
    ));
    drop(held);
    journal
        .append_test_escalation("printf free", "released")
        .expect("released lock");
}

/// ´test:unit:windows-journal-lock-of-an-ended-process-is-free´
#[test]
fn windows_journal_lock_of_an_ended_process_is_free() {
    if let Some(root) = child_root() {
        let _held = acquire_lock(&root, &Journal::from_state_root(&root)).expect("child lock");
        fs::write(root.join("held"), b"").expect("signal");
        thread::sleep(HANG_GUARD);
        return;
    }
    let fixture = Fixture::new("journal-ended");
    let root = state_root(&fixture);
    let mut holder = child("windows_journal_lock_of_an_ended_process_is_free", &root);
    let started = Instant::now();
    while !root.join("held").exists() {
        assert!(started.elapsed() < HANG_GUARD, "the child took no lock");
        thread::sleep(Duration::from_millis(10));
    }
    let mut journal = Journal::from_state_root(&root);
    journal.set_test_lock_wait(Duration::from_millis(20));
    let blocked = journal.append_test_escalation("printf blocked", "held");
    holder.kill().expect("end of the holder");
    holder.wait().expect("holder status");
    assert!(is_exhausted(&blocked.expect_err("held lock")));

    journal.set_test_lock_wait(HANG_GUARD);
    journal
        .append_test_escalation("printf free", "ended")
        .expect("lock of an ended process");
}

/// ´test:unit:windows-journal-refuses-links-in-place-of-root-journal-and-lock´
#[test]
fn windows_journal_refuses_links_in_place_of_root_journal_and_lock() {
    let fixture = Fixture::new("journal-links");
    let root = state_root(&fixture);
    let link = fixture.path().join("link");
    junction(&link, &root);
    assert!(matches!(
        Journal::from_state_root(&link).append_test_escalation("x", "y"),
        Err(JournalError::RootRefused(_))
    ));
    assert_eq!(names(&root), Vec::<String>::new());

    let target = make_directory(fixture.path(), "target", &private_rule().expect("rule"));
    // The lock comes first, because the attempt on the journal creates the lock file.
    for name in [LOCK_NAME, JOURNAL] {
        junction(&root.join(name), &target);
        assert!(
            matches!(
                Journal::from_state_root(&root).append_test_escalation("x", "y"),
                Err(JournalError::FinalSymlink)
            ),
            "{name}"
        );
        fs::remove_dir(root.join(name)).expect("remove junction");
    }
    assert_eq!(names(&target), Vec::<String>::new());
}

/// ´test:unit:windows-journal-refuses-rules-wider-than-the-owner´
#[test]
fn windows_journal_refuses_rules_wider_than_the_owner() {
    let fixture = Fixture::new("journal-rules");
    let wide = make_directory(fixture.path(), "wide", &readable());
    let journal = Journal::from_state_root(&wide);
    assert!(matches!(
        journal.append_test_escalation("x", "y"),
        Err(JournalError::RootRefused(_))
    ));
    assert!(matches!(
        read_journal_bytes(&wide),
        Err(JournalError::RootRefused(_))
    ));
    assert_eq!(names(&wide), Vec::<String>::new());

    let root = state_root(&fixture);
    let journal = Journal::from_state_root(&root);
    make_file(&root, JOURNAL, &readable(), b"kept\n");
    for refused in [
        journal.append_test_escalation("x", "y"),
        read_journal_bytes(&root).map(drop),
    ] {
        assert!(matches!(refused, Err(JournalError::FileRule(_))));
    }
    assert_eq!(fs::read(root.join(JOURNAL)).expect("journal"), b"kept\n");

    let locked = make_directory(fixture.path(), "locked", &private_rule().expect("rule"));
    make_file(&locked, LOCK_NAME, &readable(), b"");
    assert!(matches!(
        Journal::from_state_root(&locked).append_test_escalation("x", "y"),
        Err(JournalError::FileRule(_))
    ));
    assert!(!locked.join(JOURNAL).exists());
}

/// ´test:unit:windows-public-journal-admits-readers-but-no-other-writer´
#[test]
fn windows_public_journal_admits_readers_but_no_other_writer() {
    let fixture = Fixture::new("journal-public");
    let append = |root: &Path| {
        let directory = Dir::open_root(root).expect("held root");
        Journal::from_registered_descriptor(directory, root, Scope::Loop, RootShape::Public)
            .expect("public journal")
            .append_test_escalation("printf public", "worker")
    };
    let root = make_directory(fixture.path(), "run", &readable());
    make_file(&root, JOURNAL, &readable(), b"");
    append(&root).expect("record beside a reader");

    let depositors = Principal::for_role("alpha", Role::Workers).expect("depositors");
    let open = AccessPolicy::drop_box(Principal::current().expect("own identity"), depositors);
    let root = make_directory(fixture.path(), "open", &open);
    assert!(matches!(append(&root), Err(JournalError::RootRefused(_))));
    assert_eq!(names(&root), Vec::<String>::new());
}

/// ´test:unit:windows-held-root-keeps-its-name-and-refuses-another-directory´
#[test]
fn windows_held_root_keeps_its_name_and_refuses_another_directory() {
    let fixture = Fixture::new("journal-held");
    let root = state_root(&fixture);
    let moved = fixture.path().join("moved");
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    fs::rename(&root, &moved).expect_err("held root");
    drop(journal);
    fs::rename(&root, &moved).expect("released root");

    let other = state_root(&fixture);
    let directory = Dir::open_root(&moved).expect("held root");
    let journal =
        Journal::from_registered_descriptor(directory, &other, Scope::Loop, RootShape::Private)
            .expect("journal");
    assert!(matches!(
        journal.append_test_escalation("x", "y"),
        Err(JournalError::RootReplaced)
    ));
    assert!(matches!(journal.read(), Err(JournalError::RootReplaced)));
    assert!(journal.root_descriptor().is_none());
    for root in [&moved, &other] {
        assert_eq!(names(root), Vec::<String>::new());
    }
}

/// ´test:unit:windows-disposition-joins-its-escalation-once´
#[test]
fn windows_disposition_joins_its_escalation_once() {
    let fixture = Fixture::new("journal-disposition");
    let root = state_root(&fixture);
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    journal
        .append_test_escalation("printf ask", "question")
        .expect("escalation");
    let ids = event_ids(&journal.read().expect("journal"));
    let id = ids.first().expect("identifier");
    let reject = |caller: &CallerRole| {
        journal.append_disposition(
            caller,
            id,
            DispositionOutcome::AdjudicatedRejected,
            DispositionDetail::Rejection("no".to_owned()),
        )
    };
    let before = journal.read().expect("journal");
    reject(&CallerRole::Unknown).expect_err("foreign caller");
    assert_eq!(journal.read().expect("journal"), before);
    let caller = orchestrator(&root);
    reject(&caller).expect("disposition");
    assert!(matches!(
        reject(&caller),
        Err(JournalError::AlreadyAdjudicated)
    ));
    let bytes = journal.read().expect("journal");
    assert_eq!(complete_lines(&bytes).count(), 2);
}

/// ´test:unit:windows-request-change-refuses-undeclared-durability-before-any-effect´
#[test]
fn windows_request_change_refuses_undeclared_durability_before_any_effect() {
    let fixture = Fixture::new("journal-requests");
    let root = state_root(&fixture);
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    let error = journal
        .requests(&orchestrator(&root), "file", None, None, false)
        .expect_err("undeclared durability");
    assert_eq!(error.class, "durability-undeclared");
    assert_eq!(names(&root), Vec::<String>::new());

    // The journal's own files have the custody that the request operations require.
    journal
        .append_test_escalation("printf shared", "custody")
        .expect("record");
    assert_eq!(
        journal.request_bytes().expect("request bytes"),
        journal.read().expect("journal")
    );
}

/// Domains that no refused change consults.
struct UnreachedDomains;

impl NestedSchemas for UnreachedDomains {
    fn kind(&self, _: &str) -> Option<bool> {
        None
    }

    fn valid(&self, _: DomainValue<'_>, _: &Value) -> bool {
        false
    }

    fn body(&self, _: &str, _: &Value) -> bool {
        false
    }

    fn answer(&self, _: &str, _: &Value, _: &Value) -> bool {
        false
    }

    fn door_class(&self, _: &str, _: &Value) -> Option<String> {
        None
    }
}

/// ´test:unit:windows-addressed-mutation-leaves-no-lock-file-when-refused´
#[test]
fn windows_addressed_mutation_leaves_no_lock_file_when_refused() {
    let fixture = Fixture::new("journal-addressed");
    let root = state_root(&fixture);
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    let error = ReviewJournal { journal }
        .addressed_change(
            &orchestrator(&root),
            &UnreachedDomains,
            AddressedChange::Triage(&json!({"items":[]})),
            &BTreeMap::new(),
            &"1".repeat(32),
            Instant::now() + HANG_GUARD,
            |_| Ok(()),
        )
        .expect_err("undeclared durability");
    assert_eq!(error.class, "durability-undeclared");
    assert_eq!(names(&root), Vec::<String>::new());
}

/// ´test:unit:windows-owner-commit-leaves-no-lock-file-when-refused´
#[test]
fn windows_owner_commit_leaves_no_lock_file_when_refused() {
    let fixture = Fixture::new("journal-owner");
    let root = state_root(&fixture);
    let journal = Journal::from_registered_root(&root, Scope::Loop).expect("registered root");
    let input = serde_json::to_vec(&json!({
        "schema":1,
        "scope":{"kinds":["door-after-effect"],"operations":["file"]},
        "preimages":[],"records":[],"document":null,"id":null,"pending":false,
        "now_ns":1,"publication":null
    }))
    .expect("scoped envelope");
    let error = journal
        .owner_scoped_transaction(&orchestrator(&root), "file", &input, true)
        .expect_err("undeclared durability");
    assert_eq!(error.class, "durability-undeclared", "{error}");
    assert_eq!(names(&root), Vec::<String>::new());
}

/// ´test:unit:windows-outbox-requires-its-complete-drop-box-rule´
#[test]
fn windows_outbox_requires_its_complete_drop_box_rule() {
    let fixture = Fixture::new("outbox-rule");
    let open = |path: PathBuf, loop_name: &str| {
        open_outbox(&OutboxDestination {
            path,
            loop_name: loop_name.to_owned(),
        })
    };
    let rule = outbox_rule("alpha").expect("rule");
    let path = make_directory(fixture.path(), "alpha", &rule);
    let outbox = open(path.clone(), "alpha").expect("outbox");
    // Depositors may not list, so the open must not request it even where the owner calls.
    outbox.read_dir().expect_err("handle without listing");
    // The depositors of another loop are not these depositors.
    assert!(matches!(
        open(path.clone(), "beta"),
        Err(JournalError::OutboxRule(_))
    ));
    let private = make_directory(fixture.path(), "private", &private_rule().expect("rule"));
    assert!(matches!(
        open(private, "alpha"),
        Err(JournalError::OutboxRule(_))
    ));
    let link = fixture.path().join("link");
    junction(&link, &path);
    for refused in [link, fixture.path().join("absent")] {
        assert!(matches!(
            open(refused, "alpha"),
            Err(JournalError::OutboxUnavailable { .. })
        ));
    }
}

/// ´test:unit:windows-outbox-keeps-a-taken-name-and-removes-a-partial-event´
#[test]
fn windows_outbox_keeps_a_taken_name_and_removes_a_partial_event() {
    let fixture = Fixture::new("outbox-write");
    let path = make_directory(
        fixture.path(),
        "alpha",
        &outbox_rule("alpha").expect("rule"),
    );
    let directory = Dir::open_root_with(&path, Access::Traverse).expect("outbox");
    let write = |bytes: &[u8]| {
        write_outbox_file(&directory, &path, ID, bytes, |file, line| {
            file.write_all(line)
        })
    };
    let partial = write_outbox_file(&directory, &path, ID, b"line\n", |file, line| {
        file.write_all(line)?;
        Err(io::Error::other("injected write failure"))
    });
    assert!(matches!(partial, Err(JournalError::OutboxWrite(_))));
    assert_eq!(names(&path), Vec::<String>::new());

    write(b"first\n").expect("event");
    assert!(matches!(
        write(b"second\n"),
        Err(JournalError::OutboxCollision { event_id }) if event_id == ID
    ));
    let mut file = directory
        .open_file(Path::new(ID), Access::Read)
        .expect("event file");
    let mut text = String::new();
    io::Read::read_to_string(&mut file, &mut text).expect("event text");
    assert_eq!(text, "first\n");
    verify_exact(file.as_handle(), &outbox_event_rule().expect("rule")).expect("event rule");
}

/// ´test:unit:windows-outbox-frees-the-name-of-an-event-under-another-rule´
#[test]
fn windows_outbox_frees_the_name_of_an_event_under_another_rule() {
    let fixture = Fixture::new("outbox-mismatch");
    let rule = outbox_rule("alpha").expect("rule");
    let path = make_directory(fixture.path(), "alpha", &rule);
    let directory = Dir::open_root_with(&path, Access::Traverse).expect("outbox");
    make_file(&path, ID, &readable(), b"");
    let failure = |error| event_creation_error(&directory, &path, ID, error);
    let taken = failure(AccessError::Dir(DirError::AlreadyExists));
    assert!(matches!(taken, JournalError::OutboxCollision { .. }));
    assert_eq!(names(&path), [ID]);
    let mismatch = failure(AccessError::Mismatch {
        expected: "the event rule".to_owned(),
        found: "another rule".to_owned(),
    });
    assert!(matches!(mismatch, JournalError::OutboxRule(_)));
    assert_eq!(names(&path), Vec::<String>::new());
}

/// A deployed loop with one worker, and the places that its registration names.
struct Deployment {
    fixture: Fixture,
    state: PathBuf,
    run: PathBuf,
    outbox: PathBuf,
    row: String,
}

impl Deployment {
    fn new(label: &str) -> Self {
        let fixture = Fixture::new(label);
        let runs = fixture.path().join("home").join("runs");
        let outboxes = fixture.path().join("estate").join("outboxes");
        for parent in [&runs, &outboxes] {
            fs::create_dir_all(parent).expect("fixture parents");
        }
        let state = state_root(&fixture);
        let row = format!(
            "LOOP_NAME=alpha\nLOOP_CWD=C:\\work\\alpha\nLOOP_SID=main\nLOOP_STATE_ROOT={}\nLOOP_HOME={}\nLOOP_BOUNDARY=owner\nLOOP_WORKERS=build-1\nLOOP_ALLOCATIONS_SHA256={ID}\nLOOP_ALLOCATIONS_COPIED_AT=2026-01-01T00:00:00.000000000Z\n",
            state.display(),
            fixture.path().join("home").display(),
        );
        Self {
            run: make_directory(&runs, "build-1", &readable()),
            outbox: make_directory(&outboxes, "alpha", &outbox_rule("alpha").expect("rule")),
            state,
            row,
            fixture,
        }
    }

    /// A sink with this deployment's registry path and with `estate_root` as configured.
    fn sink(&self, estate_root: &str) -> RoutedJournal {
        let mut sink = RoutedJournal::from_environment();
        sink.test_set_registry_path(self.fixture.path().join("estate").join("registry"));
        sink.test_set_estate_root(configured_path(estate_root.into()));
        sink
    }
}

fn registry_of(row: &str) -> Registry {
    let entries = BTreeMap::from([("alpha.env".to_owned(), row.as_bytes().to_vec())]);
    let registry = parse_registry(b"alpha.env\n", &entries);
    assert_eq!(registry.entries().len(), 1);
    registry
}

fn caller_of(registry: &Registry, identity: TokenIdentity, session: &str) -> CallerRole {
    let cwd = r"C:\work\alpha";
    resolve_role(Some(registry), identity, session, cwd, None, false)
}

/// A token of the test's own account that carries the marker of the registered worker.
fn worker_token(confined: bool) -> TokenIdentity {
    let marker = Principal::for_role("alpha", Role::Run("build-1")).expect("run marker");
    let (container, groups) = if confined {
        (Some(marker), Vec::new())
    } else {
        (None, vec![marker])
    };
    TokenIdentity {
        user: Principal::current().expect("own identity"),
        container,
        groups,
    }
}

fn estate_record() -> EscalationRecord {
    let input = serde_json::to_vec(&json!({
        "session_id":"test","cwd":"/unregistered","permission_mode":"manual",
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"use-estate",
        "tool_input":{"command":"printf estate"}
    }))
    .expect("request JSON");
    let verdict = adapt_hook(
        &decode_request(&input),
        None,
        ModelStage::NotRun,
        HookTiming::default(),
    );
    assert_eq!(verdict.record().scope(), "estate");
    verdict.record().clone()
}

/// ´test:unit:windows-confined-worker-is-refused-by-name´
#[test]
fn windows_confined_worker_is_refused_by_name() {
    let deployment = Deployment::new("sink-confined");
    let registry = registry_of(&deployment.row);
    let role = caller_of(&registry, worker_token(true), "");
    let mut sink = deployment.sink("");
    assert!(!sink.configure_as(Some(&registry), &role, || Ok(worker_token(true))));
    assert!(sink.reader_is_worker());
    assert_eq!(
        sink.configuration_error(),
        Some(
            "host-unsupported: permission-triage-hook requires opening a run root whose parent directories admit no confined worker"
        )
    );
    assert!(sink.test_loop_journal().is_none());
    assert_eq!(names(&deployment.run), Vec::<String>::new());
}

/// ´test:unit:windows-worker-writes-to-its-run-root-and-outbox´
#[test]
fn windows_worker_writes_to_its_run_root_and_outbox() {
    let deployment = Deployment::new("sink-worker");
    let registry = registry_of(&deployment.row);
    let role = caller_of(&registry, worker_token(false), "");
    let mut sink = deployment.sink("");
    assert!(sink.configure_as(Some(&registry), &role, || Ok(worker_token(false))));
    assert_eq!(sink.configuration_error(), None);
    assert_eq!(sink.destination(Scope::Estate), Some("loop-outbox"));
    assert!(!sink.reader_is_estate_owner());
    sink.test_loop_journal()
        .expect("run journal")
        .append_test_escalation("printf worker", "loop verdict")
        .expect("loop record");
    assert_eq!(names(&deployment.run), [JOURNAL, LOCK_NAME]);

    let record = estate_record();
    sink.record(&record).expect("estate record");
    assert_eq!(names(&deployment.outbox), [record.event_id()]);
    assert_eq!(names(&deployment.state), Vec::<String>::new());
}

/// ´test:unit:windows-sink-selects-the-estate-root-in-another-spelling´
#[test]
fn windows_sink_selects_the_estate_root_in_another_spelling() {
    let deployment = Deployment::new("sink-estate");
    let registry = registry_of(&deployment.row);
    let ordinary = TokenIdentity::current().expect("own identity");
    let role = caller_of(&registry, ordinary, "main");
    assert!(role.is_orchestrator());
    let (drive, rest) = deployment
        .state
        .to_str()
        .and_then(|state| state.split_at_checked(1))
        .expect("drive letter");
    let spelling = format!("{}{}", drive.to_ascii_lowercase(), rest.replace('\\', "/"));
    let mut sink = deployment.sink(&spelling);

    // A refused registration selects no stream.
    let undeclared = registry_of(&deployment.row.replace("LOOP_BOUNDARY=owner\n", ""));
    assert!(!sink.configure(Some(&undeclared), &role));
    let refusal = sink.configuration_error().expect("refused registration");
    assert!(refusal.contains("LOOP_BOUNDARY is required"), "{refusal}");
    assert_eq!(sink.destination(Scope::Estate), None);

    assert!(sink.configure(Some(&registry), &role));
    assert_eq!(sink.configuration_error(), None);
    assert!(sink.reader_is_estate_owner());
    assert_eq!(sink.destination(Scope::Loop), Some("caller-loop-journal"));
    assert_eq!(sink.destination(Scope::Estate), Some("estate-journal"));

    let estate =
        Journal::from_registered_root(&deployment.state, Scope::Estate).expect("estate root");
    let held = acquire_lock(&deployment.state, &estate).expect("estate lock");
    let record = estate_record();
    sink.set_lock_budget(Duration::ZERO);
    let error = sink.record(&record).expect_err("held lock");
    assert!(is_exhausted(&error), "{error}");
    assert_eq!(sink.exhausted_lock_wait(), Some(LOCK_BUDGET_FLOOR));
    drop(held);
    sink.set_lock_budget(HANG_GUARD);
    sink.record(&record).expect("released lock");
    assert_eq!(sink.exhausted_lock_wait(), None);
    assert_eq!(event_ids(&estate.read().expect("estate journal")).len(), 1);
}

/// ´test:unit:windows-configured-root-takes-the-form-of-registered-roots´
#[test]
fn windows_configured_root_takes_the_form_of_registered_roots() {
    assert_eq!(
        configured_path("c:/estate/state".into()).as_os_str(),
        r"C:\estate\state"
    );
    for refused in [r"\\server\share\state", "state"] {
        assert_eq!(configured_path(refused.into()).as_os_str(), refused);
    }
}
