//! The store's custody on Windows: private records, the request lock and leases.

use std::io::Read as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use superloop_cli_common::platform::dir::Dir;

use super::super::tests::waiting;
use super::{
    AFTER_READER_LOCK_CONTENTION, BEFORE_LEAF_SYNC, LOCK_EVENTS, LOCK_FILE, Mode,
    READER_LOCK_WAIT_OVERRIDE, RUN_FILE, SHAPES_FILE, Store, WRITER_LOCK_WAIT,
    WRITER_LOCK_WAIT_OVERRIDE, checked_dir, is_lock_contention, pin_root, problem, read_leaf,
    remove_leaf, replace_leaf, with_fixture_lock_clock,
};
use crate::held::{LockFile, LockMode, current_owner, holds};
use crate::pinned::fixtures::{
    file, folder, junction, open_folder, open_to_stranger, private, shared,
};

/// A store over its own private roots. The store drops first, because a held folder
/// cannot be removed.
pub(super) struct Fixture {
    pub(super) store: Store,
    runs: PathBuf,
    pub(super) state: PathBuf,
    pub(super) root: tempfile::TempDir,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture");
        let runs = folder(root.path(), "runs", &private());
        let state = folder(root.path(), "state", &private());
        let hold = |path: &Path| Arc::new(Dir::open_root(path).expect("held root"));
        let store = Store {
            runs: hold(&runs),
            state: hold(&state),
            owner: current_owner().expect("owner"),
            boundary: loop_home::registry::Boundary::EntryService,
            service: crate::credential::answers::no,
            loop_name: "alpha".into(),
            floor: Mode::Allow,
            state_path: state.join(SHAPES_FILE),
            loop_root: root.path().join("home"),
            registry_digest: String::new(),
            reader_deadline: None,
            reader_budget: None,
            writer_deadline: None,
            strict_writer_deadline: false,
            request_id: None,
            wait_credit: None,
            stop_observer: None,
        };
        Self {
            store,
            runs,
            state,
            root,
        }
    }

    fn custody(&self, run: &str) -> PathBuf {
        folder(&self.runs, &format!(".launch-{run}"), &private())
    }

    fn write(&self, bytes: &[u8]) -> Result<(), crate::error::LaneError> {
        replace_leaf(
            self.store.state_dir(),
            "record",
            bytes,
            self.store.owner(),
            16,
        )
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, crate::error::LaneError> {
        read_leaf(self.store.state_dir(), name, self.store.owner(), 16)
    }
}

/// Exclude every other open of a file, as a scanner does for a moment.
fn exclude(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .expect("exclusive open")
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(directory)
        .expect("listing")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    names.sort();
    names
}

/// The replaced record keeps its content for a reader that opened it before.
///
/// ´test:unit:windows-store-record-is-replaced-below-an-open-reader´
#[test]
fn windows_store_record_is_replaced_below_an_open_reader() {
    let fixture = Fixture::new();
    assert_eq!(fixture.read("record").expect("absent record"), None);
    fixture.write(b"first").expect("new record");
    let mut reader = std::fs::File::open(fixture.state.join("record")).expect("open reader");
    fixture.write(b"second").expect("replaced record");
    let mut old = String::new();
    reader.read_to_string(&mut old).expect("old content");
    assert_eq!(old, "first");
    assert_eq!(
        fixture.read("record").expect("record").as_deref(),
        Some(b"second".as_slice())
    );
    assert_eq!(names(&fixture.state), ["record"]);
}

/// The second write runs into the short limit itself: a wait of the long one would not
/// end within a test run.
///
/// ´test:unit:windows-store-record-waits-for-a-hold-within-the-short-limit´
#[test]
fn windows_store_record_waits_for_a_hold_within_the_short_limit() {
    let fixture = Fixture::new();
    fixture.write(b"first").expect("new record");
    let path = fixture.state.join("record");
    holds::hold(&path, holds::Until::Refused(2));
    fixture.write(b"second").expect("record after the hold");
    assert!(!holds::holding());

    let holder = holds::open(&path);
    let error = fixture.write(b"third").expect_err("held for good");
    assert_eq!(error.kind, "requests-record-refusal");
    assert!(
        error.detail.starts_with("record: ") && error.detail.contains("holds the object"),
        "{}",
        error.detail
    );
    drop(holder);
    assert_eq!(
        fixture.read("record").expect("kept record").as_deref(),
        Some(b"second".as_slice())
    );
    assert_eq!(names(&fixture.state), ["record"]);
}

/// The held shape record refuses twice, once as a change and once as the withdrawal of the
/// run, and both share the limit of the request lock.
///
/// ´test:unit:windows-request-lock-ends-before-its-waiters-give-up´
#[test]
fn windows_request_lock_ends_before_its_waiters_give_up() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let custody = fixture.custody("R1");
    let commit = |old: Option<&[u8]>, revision, ids: &[&str]| {
        let records: Vec<_> = ids
            .iter()
            .map(|id| waiting("R1", id, 1000, Mode::Allow))
            .collect();
        let _lock = store.write_lock("test")?;
        let started = Instant::now();
        let outcome = store.commit_run("R1", old, revision, &records);
        assert!(
            started.elapsed() < WRITER_LOCK_WAIT,
            "{:?}",
            started.elapsed()
        );
        outcome
    };
    commit(None, 1, &["1a"]).expect("first revision");
    let run = std::fs::read(custody.join(RUN_FILE)).expect("run record");
    let shapes = fixture.state.join(SHAPES_FILE);
    let before = std::fs::read(&shapes).expect("shape record");

    let holder = holds::open(&shapes);
    let error = commit(Some(&run), 2, &["1a", "1b"]).expect_err("held for good");
    assert!(error.detail.contains("holds the object"), "{error}");
    drop(holder);
    assert_eq!(
        std::fs::read(custody.join(RUN_FILE)).expect("withdrawn run"),
        run
    );
    assert_eq!(std::fs::read(&shapes).expect("kept shapes"), before);

    // The next lock has its own limit.
    holds::hold(&shapes, holds::Until::Refused(2));
    commit(Some(&run), 2, &["1a", "1b"]).expect("revision after the hold");
    assert!(!holds::holding());
}

/// ´test:unit:windows-store-record-honors-its-limit´
#[test]
fn windows_store_record_honors_its_limit() {
    let fixture = Fixture::new();
    fixture.write(&[b'x'; 16]).expect("record at the limit");
    let error = fixture.write(&[b'y'; 17]).expect_err("excess record");
    assert_eq!(error.kind, "requests-record-refusal");
    assert_eq!(
        fixture.read("record").expect("kept record"),
        Some(vec![b'x'; 16])
    );
    file(&fixture.state, "long", &private(), &[b'z'; 17]);
    fixture.read("long").expect_err("excess stored record");
}

/// The writer stops after the complete sibling exists and before it gets the name.
///
/// ´test:unit:windows-store-interrupted-publication-keeps-the-old-record´
#[test]
fn windows_store_interrupted_publication_keeps_the_old_record() {
    let fixture = Fixture::new();
    fixture.write(b"first").expect("new record");
    BEFORE_LEAF_SYNC.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| std::panic::panic_any("interrupted")));
    });
    let interrupted =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fixture.write(b"second")));
    assert!(interrupted.is_err(), "the writer reached its publication");
    assert_eq!(
        fixture.read("record").expect("old record").as_deref(),
        Some(b"first".as_slice())
    );
    assert_eq!(names(&fixture.state).len(), 2, "the sibling was complete");
    fixture.write(b"third").expect("later writer");
    assert_eq!(
        fixture.read("record").expect("later record").as_deref(),
        Some(b"third".as_slice())
    );
}

/// Each refused object differs from an accepted one by its rule or its kind.
///
/// ´test:unit:windows-store-refuses-a-foreign-rule-and-a-junction´
#[test]
fn windows_store_refuses_a_foreign_rule_and_a_junction() {
    let fixture = Fixture::new();
    file(&fixture.state, "own", &private(), b"own");
    file(&fixture.state, "readable", &shared(), b"readable");
    folder(&fixture.state, "folder", &private());
    junction(&fixture.state.join("linked"), &fixture.state.join("folder"));
    fixture.read("own").expect("private record");
    fixture.read("linked").expect_err("junction as record");
    fixture.read("readable").expect_err("readable record");
    replace_leaf(
        fixture.store.state_dir(),
        "readable",
        b"next",
        fixture.store.owner(),
        16,
    )
    .expect_err("a foreign record is not replaced");
    assert_eq!(
        std::fs::read(fixture.state.join("readable")).expect("untouched record"),
        b"readable"
    );

    let hold = |path: &Path| Dir::open_root(path).expect("held folder");
    let wide = folder(fixture.root.path(), "wide", &shared());
    checked_dir(&hold(&fixture.state.join("folder")), fixture.store.owner())
        .expect("private folder");
    checked_dir(&hold(&wide), fixture.store.owner()).expect_err("readable folder");
}

/// A registry that others can read is accepted; one that others can change is not.
///
/// ´test:unit:windows-store-registry-refuses-foreign-writers-and-links´
#[test]
fn windows_store_registry_refuses_foreign_writers_and_links() {
    let root = tempfile::tempdir().expect("fixture");
    let owner = current_owner().expect("owner");
    let read = |parent: &Path| super::read_registry(parent, &owner);
    let source = concat!(
        "namespace = \"org.superloop-tools.loophome.registry\"\n",
        "version = [1, 0, 0]\n",
        "loops = [{ name = 'alpha', launch = 'work/alpha', boundary = 'owner' }]\n",
    );

    let written = folder(root.path(), "written", &private().for_subtree());
    let path = written.join("registry.toml");
    std::fs::write(&path, source).expect("registry with an inherited rule");
    read(&written).expect("inherited rule");
    junction(&root.path().join("linked"), &written);
    read(&root.path().join("linked")).expect_err("junction as folder");
    open_to_stranger(&path);
    let error = read(&written).expect_err("foreign writer");
    assert_eq!(error.kind, "requests-record-refusal");

    let readable = folder(root.path(), "readable", &private());
    file(&readable, "registry.toml", &shared(), source.as_bytes());
    read(&readable).expect("foreign reader");

    let replaced = folder(root.path(), "replaced", &private());
    junction(&replaced.join("registry.toml"), &readable);
    read(&replaced).expect_err("junction as registry");
}

/// ´test:unit:windows-store-removal-tells-required-from-optional-records´
#[test]
fn windows_store_removal_tells_required_from_optional_records() {
    let fixture = Fixture::new();
    let state = fixture.store.state_dir();
    fixture.write(b"first").expect("record");
    let _reader = std::fs::File::open(fixture.state.join("record")).expect("open reader");
    remove_leaf(state, "record", true).expect("removed record");
    assert_eq!(fixture.read("record").expect("free name"), None);
    remove_leaf(state, "record", false).expect("optional record");
    remove_leaf(state, "record", true).expect_err("required record");
}

/// A holder's lock excludes readers of the file, so presence comes from the name.
///
/// ´test:unit:windows-request-lock-is-present-and-busy-while-held´
#[test]
fn windows_request_lock_is_present_and_busy_while_held() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    READER_LOCK_WAIT_OVERRIDE.with(|wait| wait.set(Some(Duration::from_millis(50))));
    WRITER_LOCK_WAIT_OVERRIDE.with(|wait| wait.set(Some(Duration::from_millis(50))));
    assert!(!store.lock_file_present().expect("absent lock file"));
    let absent = store.lock(false).expect_err("a reader creates no lock");
    assert!(!is_lock_contention(&absent), "{}", absent.detail);
    drop(store.write_lock("test").expect("a writer creates the lock"));
    assert!(store.lock_file_present().expect("free lock file"));

    let other = LockFile::open(store.state_dir(), LOCK_FILE, store.owner()).expect("lock file");
    let writer = other.try_lock(LockMode::Exclusive).expect("other writer");
    assert!(store.lock_file_present().expect("held lock file"));
    for changing in [false, true] {
        let (refused, clock) = with_fixture_lock_clock(|| store.lock(changing));
        let error = refused.expect_err("excluded by the writer");
        assert!(is_lock_contention(&error), "{}", error.detail);
        assert_eq!(clock.waited.get(), Duration::from_millis(50));
    }
    drop(writer);

    let reader = other.try_lock(LockMode::Shared).expect("other reader");
    drop(store.lock(false).expect("a second reader"));
    let error = store
        .write_lock("test")
        .expect_err("excluded by the reader");
    assert!(is_lock_contention(&error), "{}", error.detail);
    drop(reader);
    drop(store.write_lock("collection_triage").expect("free again"));
    let release = super::hold::take_last_release().expect("release line");
    assert!(release.starts_with("door-request-lock "), "{release}");
}

/// ´test:unit:windows-request-lock-open-waits-for-an-excluding-program´
#[test]
fn windows_request_lock_open_waits_for_an_excluding_program() {
    let mut fixture = Fixture::new();
    let wait = Duration::from_millis(50);
    READER_LOCK_WAIT_OVERRIDE.with(|slot| slot.set(Some(wait)));
    WRITER_LOCK_WAIT_OVERRIDE.with(|slot| slot.set(Some(wait)));
    let path = file(&fixture.state, LOCK_FILE, &private(), b"");

    let scanner = exclude(&path);
    for (changing, operation) in [(false, "read"), (true, "write")] {
        LOCK_EVENTS.with(|events| events.borrow_mut().clear());
        let (refused, clock) = with_fixture_lock_clock(|| fixture.store.lock(changing));
        let error = refused.expect_err("excluded for the whole wait");
        assert!(is_lock_contention(&error), "{}", error.detail);
        assert!(error.detail.contains("; wait_seconds="), "{}", error.detail);
        assert_eq!(clock.waited.get(), wait);
        let events = LOCK_EVENTS.with(|events| events.borrow().clone());
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["operation"], operation);
        assert_eq!(events[0]["outcome"], "timeout");
    }

    fixture.store.reader_budget = Some(Duration::from_millis(20));
    let (refused, clock) = with_fixture_lock_clock(|| fixture.store.lock(false));
    refused.expect_err("excluded until the caller's deadline");
    assert!(clock.waited.get() < wait, "{:?}", clock.waited.get());
    fixture.store.reader_budget = None;

    AFTER_READER_LOCK_CONTENTION.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || drop(scanner)));
    });
    let (held, clock) = with_fixture_lock_clock(|| fixture.store.lock(false));
    drop(held.expect("released during the wait"));
    assert_eq!(clock.waited.get(), Duration::from_millis(10));
}

/// ´test:unit:windows-request-lock-refusals-are-no-contention´
#[test]
fn windows_request_lock_refusals_are_no_contention() {
    let place = |make: &dyn Fn(&Path)| {
        let fixture = Fixture::new();
        make(&fixture.state);
        assert!(fixture.store.lock_file_present().expect("present"));
        for changing in [false, true] {
            let error = fixture
                .store
                .lock(changing)
                .expect_err("unsafe request lock");
            assert_eq!(error.kind, "requests-record-refusal");
            assert!(!is_lock_contention(&error), "{}", error.detail);
        }
    };
    place(&|state| {
        file(state, LOCK_FILE, &private(), b"");
        std::fs::hard_link(state.join(LOCK_FILE), state.join("second")).expect("second name");
    });
    place(&|state| {
        file(state, LOCK_FILE, &shared(), b"");
    });
    place(&|state| {
        folder(state, "folder", &private());
        junction(&state.join(LOCK_FILE), &state.join("folder"));
    });

    let accepted = Fixture::new();
    file(&accepted.state, LOCK_FILE, &private(), b"");
    drop(accepted.store.lock(false).expect("private lock file"));
    let denied = problem("requests-record-refusal", "request lock: access is denied");
    assert!(!is_lock_contention(&denied));
}

/// The host opens a folder under every spelling of its name.
///
/// ´test:unit:windows-run-custody-requires-the-stored-spelling´
#[test]
fn windows_run_custody_requires_the_stored_spelling() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let path = fixture.custody("Run");
    store.custody("Run").expect("stored spelling");
    assert!(path.with_file_name(".launch-run").is_dir());
    let error = store.custody("run").expect_err("another spelling");
    assert!(error.detail.contains("spelling"), "{}", error.detail);
    assert!(store.find_custody("absent").expect("absent run").is_none());
    store.custody("absent").expect_err("required run");
    store.custody("../Run").expect_err("no run name");

    folder(&fixture.runs, ".launch-wide", &shared());
    store.custody("wide").expect_err("readable custody");
    junction(&fixture.runs.join(".launch-linked"), &path);
    store.custody("linked").expect_err("junction as custody");
}

/// ´test:unit:windows-run-names-skip-other-objects-and-refuse-bad-runs´
#[test]
fn windows_run_names_skip_other_objects_and_refuse_bad_runs() {
    let fixture = Fixture::new();
    fixture.custody("R2");
    fixture.custody("R1");
    folder(&fixture.runs, "other", &private());
    assert_eq!(fixture.store.run_names().expect("runs"), ["R1", "R2"]);
    fixture.custody("bad name");
    fixture.store.run_names().expect_err("bad run name");
}

/// ´test:unit:windows-retirement-requires-the-stores-own-runs-folder´
#[test]
fn windows_retirement_requires_the_stores_own_runs_folder() {
    let fixture = Fixture::new();
    let again = Dir::open_root(&fixture.runs).expect("second handle");
    assert!(super::same_directory(&again, fixture.store.runs_dir()).expect("same folder"));
    let other = Dir::open_root(&fixture.state).expect("other folder");
    let error = fixture
        .store
        .retirement_guard("R1", &other, true)
        .expect_err("another folder");
    assert!(error.detail.contains("differs from request custody"));
}

/// The first and last numbers of the general range are accepted. The numbers beside
/// them and the reserved one name no worker.
///
/// ´test:unit:windows-run-record-requires-a-worker-number´
#[test]
fn windows_run_record_requires_a_worker_number() {
    let fixture = Fixture::new();
    let custody = fixture.custody("R1");
    for (number, accepted) in [
        (999, false),
        (1000, true),
        (65_533, true),
        (65_534, false),
        (65_535, true),
        (65_536, false),
    ] {
        let mut record = waiting("R1", "1a", 1000, Mode::Allow).into_value();
        record["worker_uid"] = number.into();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema":1,"run":"R1","revision":1,"requests":[record]
        }))
        .expect("run record");
        let path = custody.join(RUN_FILE);
        if path.exists() {
            std::fs::remove_file(&path).expect("earlier record");
        }
        file(&custody, RUN_FILE, &private(), &bytes);
        let held = fixture.store.custody("R1").expect("custody");
        let read = fixture.store.read_run_from_custody("R1", &held, None);
        assert_eq!(read.is_ok(), accepted, "{number}");
    }
}

/// The door's own refusal of a departed waiter ends a request that nobody claimed, and a
/// second outcome is refused.
///
/// ´test:unit:windows-waiter-refusal-records-an-unperformed-effect´
#[test]
fn windows_waiter_refusal_records_an_unperformed_effect() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    fixture.custody("R1");
    store
        .file(waiting("R1", "1a", 1000, Mode::Allow))
        .expect("request");
    let effect = crate::door::waiter_refusal_fixture();
    assert!(execute_command::door_record::unclaimed_withdrawal_effect(
        &effect
    ));
    store
        .record_effect("R1:1a", effect.clone())
        .expect("waiter refusal");
    let stored = store.request("R1:1a").expect("stored request");
    assert_eq!(stored.value()["effect"]["state"], "refused");
    assert_eq!(
        stored.value()["effect"]["reason"],
        "door-disconnect-refusal"
    );
    assert_eq!(stored.value()["effect"]["exit_status"], 125);
    store
        .record_effect("R1:1a", effect)
        .expect_err("a second outcome");
}

/// ´test:unit:windows-publication-lease-excludes-a-second-holder´
#[test]
fn windows_publication_lease_excludes_a_second_holder() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let custody = fixture.custody("R1");
    let attempt = |create| store.try_publication_activity("R1:1a", create);
    let without = attempt(false).expect("no lease file").expect("no holder");
    assert!(without.lock.is_none());
    assert!(names(&custody).is_empty(), "a reader creates no lease file");

    let lease = store.publication_activity("R1:1a").expect("first holder");
    assert!(attempt(false).expect("held lease").is_none());
    assert!(attempt(true).expect("held lease").is_none());
    store
        .publication_activity("R1:1a")
        .err()
        .expect("second holder");
    store
        .publication_activity("R1:1b")
        .expect("lease of another request");
    drop(lease);
    let after = attempt(false).expect("free lease").expect("no holder");
    assert!(after.lock.is_some());
}

/// ´test:unit:windows-publication-lease-counts-an-excluded-open-as-held´
#[test]
fn windows_publication_lease_counts_an_excluded_open_as_held() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let custody = fixture.custody("R1");
    let path = file(&custody, "door-publication-1a.lock", &private(), b"");
    let record = waiting("R1", "1a", 1000, Mode::Allow);
    let status = || store.unpublished_status(&record)["publication_status"].clone();

    let scanner = exclude(&path);
    for create in [false, true] {
        let attempt = store.try_publication_activity("R1:1a", create);
        assert!(attempt.expect("excluded open").is_none());
    }
    assert_eq!(status(), "running");
    drop(scanner);
    assert_eq!(status(), "awaiting-recovery");
}

/// ´test:unit:windows-publication-lease-refuses-a-changed-file´
#[test]
fn windows_publication_lease_refuses_a_changed_file() {
    let fixture = Fixture::new();
    let custody = fixture.custody("R1");
    let lease = |nonce: &str| format!("door-publication-{nonce}.lock");
    file(&custody, &lease("1a"), &private(), b"");
    file(&custody, &lease("1b"), &private(), b"x");
    file(&custody, &lease("1c"), &shared(), b"");
    file(&custody, &lease("1d"), &private(), b"");
    std::fs::hard_link(custody.join(lease("1d")), custody.join("second")).expect("second name");
    for create in [false, true] {
        let attempt = |id| fixture.store.try_publication_activity(id, create);
        assert!(attempt("R1:1a").expect("empty private file").is_some());
        for id in ["R1:1b", "R1:1c", "R1:1d"] {
            assert!(attempt(id).is_err(), "{id}");
        }
    }
}

/// ´test:unit:windows-store-root-refuses-a-link-and-a-foreign-writer´
#[test]
fn windows_store_root_refuses_a_link_and_a_foreign_writer() {
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let foreign = folder(root, "foreign", &open_folder());
    let linked = root.join("linked");
    junction(&linked, &fixture.runs);
    for path in [foreign, linked, root.join("absent")] {
        let error = pin_root(&path, fixture.store.owner()).expect_err("unsafe root");
        assert_eq!(
            (error.status, error.kind),
            (2, "unsafe-path"),
            "{}",
            path.display()
        );
    }
    pin_root(&fixture.runs, fixture.store.owner()).expect("private root");
}
