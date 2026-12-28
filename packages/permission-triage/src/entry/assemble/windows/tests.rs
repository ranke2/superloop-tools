//! Windows assembler tests: locks, generations, checks and refusals.

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use loop_home::allocations::Allocations;
use permission_triage::role::{
    ALLOCATIONS_LOCK, DIRECTORY_LOCK, GENERATION_POINTER, GENERATIONS_DIRECTORY, Registry,
    RegistryError, local_path,
};
use permission_triage::rubric::sha256_digest;
use superloop_cli_common::platform::access::{
    AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant, verify_exact,
};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};

use super::super::{
    CommandError, SnapshotPlan, StagedSnapshot, parse_instance_values, parse_verdict,
    planned_allocation_rows, publish_generation, recheck_allocation_path, validate_instance,
};
use super::{
    inspect_classifier_binary, load_declared_registry, lock_allocation_path,
    lock_configuration_path, lock_registry_parent, plan_generation, publish_staged_outputs,
    publish_staged_snapshot, registry_failure, require_measured_topology, rows_directory,
    same_ledger, same_path, settings_for_adapter, stage_outputs, stage_snapshot,
    validate_dedicated_output, view_ledger, write_worker_verdict,
};

const LEDGER: &str = "[alpha]\nworkers = [\"one\", \"two\"]\n";

/// A private directory below the temporary directory that is removed with its content.
struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        // The canonical form has no link and no short name in it.
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("temporary directory");
        let base = local_path(&base).expect("local temporary directory");
        let name = format!("triage-assemble-{label}-{}", std::process::id());
        Self(directory(&base, &name, &private()))
    }

    fn directory(&self, name: &str) -> PathBuf {
        directory(&self.0, name, &private())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// An identity that owns nothing and that no check trusts.
fn stranger() -> Principal {
    Principal::for_role("stranger", Role::Run("one")).expect("run marker")
}

fn directory(parent: &Path, name: &str, policy: &AccessPolicy) -> PathBuf {
    let held = Dir::open_root(parent).expect("held parent");
    create_dir_with(&held, OsStr::new(name), policy).expect("directory");
    parent.join(name)
}

fn file(parent: &Path, name: &str, content: &[u8]) -> PathBuf {
    file_with(parent, name, content, &private())
}

fn file_with(parent: &Path, name: &str, content: &[u8], policy: &AccessPolicy) -> PathBuf {
    let held = Dir::open_root(parent).expect("held parent");
    create_new_with(&held, OsStr::new(name), policy)
        .expect("file")
        .write_all(content)
        .expect("content");
    parent.join(name)
}

fn row(name: &str, session: &str) -> String {
    format!("LOOP_NAME={name}\nLOOP_SID={session}\nLOOP_CWD=C:\\work\\{name}\n")
}

/// A registry of two rows that name the same session.
fn registry(fixture: &Fixture, session: &str) -> PathBuf {
    let registry = fixture.directory("loops.d");
    for name in ["alpha", "beta"] {
        file(
            &registry,
            &format!("{name}.env"),
            row(name, session).as_bytes(),
        );
    }
    registry
}

fn plan(registry: &Path, session: &str) -> SnapshotPlan {
    SnapshotPlan {
        directory: registry.to_path_buf(),
        rows: ["alpha", "beta"]
            .map(|name| (format!("{name}.env"), row(name, session).into_bytes()))
            .into(),
        ledger_digest: "a".repeat(64),
        copied_at: "2026-01-01T00:00:00.000000000Z".to_owned(),
    }
}

fn staged(registry: &Path, session: &str) -> Result<StagedSnapshot, CommandError> {
    stage_snapshot(&plan_generation(&plan(registry, session))?)
}

fn load(registry: &Path) -> Result<Registry, RegistryError> {
    load_declared_registry(registry, None).map(|loaded| loaded.expect("configured registry"))
}

fn sessions(registry: &Registry) -> Vec<&str> {
    registry
        .entries()
        .iter()
        .filter_map(|entry| entry.identifier())
        .collect()
}

fn publish(registry: &Path, session: &str) -> (PathBuf, Vec<PathBuf>) {
    let mut staged = staged(registry, session).expect("staged registry");
    let older = publish_staged_snapshot(&mut staged).expect("published registry");
    (staged.path.clone(), older)
}

fn reason<T>(result: Result<T, CommandError>) -> String {
    match result {
        Ok(_) => panic!("the operation must refuse"),
        Err(CommandError::Usage) => "usage".to_owned(),
        Err(CommandError::Blocked(reason)) => format!("blocked: {reason}"),
        Err(CommandError::Infrastructure(reason)) => format!("infrastructure: {reason}"),
        Err(CommandError::Unsupported(reason)) => reason,
    }
}

fn exclusive(path: &Path, name: &str) -> Result<FileLock, LockError> {
    let held = Dir::open_root(path).expect("held directory");
    FileLock::try_acquire(&held, OsStr::new(name), LockMode::Exclusive)
}

/// ´test:unit:windows-assembler-locks-one-directory-once´
#[test]
fn windows_assembler_locks_one_directory_once() {
    let fixture = Fixture::new("one-lock");
    let shared = fixture.directory("shared");
    let other = fixture.directory("other");
    let guard = lock_registry_parent(&shared.join("loops.d")).expect("registry parent lock");
    // A second lock on the same directory would wait for the first and report it as busy.
    let upper = PathBuf::from(shared.to_string_lossy().to_uppercase());
    assert!(
        lock_configuration_path(&upper, Some(&guard))
            .expect("covered configuration root")
            .is_none()
    );
    assert!(reason(lock_configuration_path(&shared, None)).contains("assembly-busy"));

    let distinct = lock_configuration_path(&other, Some(&guard))
        .expect("distinct configuration root")
        .expect("its own lock");
    assert!(matches!(
        exclusive(&other, DIRECTORY_LOCK),
        Err(LockError::Busy)
    ));
    let second = lock_configuration_path(&other, None).expect("a second reader");
    drop((distinct, second));
    exclusive(&other, DIRECTORY_LOCK).expect("a writer after the readers");

    let held = Dir::open_root(&other).expect("held directory");
    let lock = held
        .open_file(Path::new(DIRECTORY_LOCK), Access::Read)
        .expect("lock file");
    verify_exact(lock.as_handle(), &private()).expect("private lock file");
}

/// ´test:unit:windows-second-assembly-waits-then-reports-the-holder´
#[test]
fn windows_second_assembly_waits_then_reports_the_holder() {
    let fixture = Fixture::new("wait");
    let path = fixture.0.join("loops.d");
    let first = lock_registry_parent(&path).expect("first assembly");
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(first);
        });
        lock_registry_parent(&path).expect("second assembly after the first");
    });
    let _holder = lock_registry_parent(&path).expect("holder");
    assert!(reason(lock_registry_parent(&path)).starts_with("infrastructure: assembly-busy: "));
}

/// ´test:unit:windows-configuration-lock-requires-a-private-directory´
#[test]
fn windows_configuration_lock_requires_a_private_directory() {
    let fixture = Fixture::new("open-root");
    let policy =
        AccessPolicy::owner_and_readers(Principal::current().expect("own identity"), stranger());
    let open = directory(&fixture.0, "open", &policy);
    assert!(
        reason(lock_configuration_path(&open, None))
            .contains("configuration root is not an owner-only directory")
    );
    assert!(!open.join(DIRECTORY_LOCK).exists());
}

/// ´test:unit:windows-ledger-lock-keeps-a-writer-out-and-recheck-finds-a-change´
#[test]
fn windows_ledger_lock_keeps_a_writer_out_and_recheck_finds_a_change() {
    let fixture = Fixture::new("ledger");
    let path = fixture.0.join("allocations.toml");
    assert!(
        lock_allocation_path(&path)
            .expect("absent ledger")
            .is_none()
    );
    assert!(!fixture.0.join(ALLOCATIONS_LOCK).exists());
    recheck_allocation_path(&path, None).expect("still absent");

    file(&fixture.0, "allocations.toml", LEDGER.as_bytes());
    let digest = sha256_digest(LEDGER.as_bytes());
    assert!(reason(recheck_allocation_path(&path, None)).contains("changed during assembly"));
    let lock = lock_allocation_path(&path)
        .expect("ledger lock")
        .expect("present ledger");
    assert!(matches!(
        exclusive(&fixture.0, ALLOCATIONS_LOCK),
        Err(LockError::Busy)
    ));
    recheck_allocation_path(&path, Some(&digest)).expect("readable under the lock");
    drop(lock);
    exclusive(&fixture.0, ALLOCATIONS_LOCK).expect("writer after the assembly");

    fs::write(&path, "[alpha]\nworkers = [\"three\"]\n").expect("changed ledger");
    assert!(
        reason(recheck_allocation_path(&path, Some(&digest))).contains("changed during assembly")
    );
}

/// ´test:unit:windows-abandoned-stage-leaves-the-earlier-registry-live´
#[test]
fn windows_abandoned_stage_leaves_the_earlier_registry_live() {
    let fixture = Fixture::new("abandoned");
    let registry = registry(&fixture, "zero");
    let abandoned = staged(&registry, "one").expect("staged registry");
    assert_eq!(
        sessions(&load(&abandoned.path).expect("staged rows")),
        ["one", "one"]
    );
    assert_eq!(
        sessions(&load(&registry).expect("flat registry")),
        ["zero", "zero"]
    );
    drop(abandoned);
    assert!(!registry.join(GENERATIONS_DIRECTORY).exists());

    let (first, _older) = publish(&registry, "one");
    let abandoned = staged(&registry, "two").expect("second stage");
    let path = abandoned.path.clone();
    drop(abandoned);
    assert!(!path.exists());
    assert_eq!(rows_directory(&registry).expect("live rows"), first);
    assert_eq!(
        sessions(&load(&registry).expect("live registry")),
        ["one", "one"]
    );
}

/// ´test:unit:windows-planned-generation-is-judged-without-a-write´
#[test]
fn windows_planned_generation_is_judged_without_a_write() {
    let fixture = Fixture::new("planned");
    let registry = registry(&fixture, "zero");
    let planned = plan_generation(&plan(&registry, "one")).expect("planned files");
    assert_eq!(
        sessions(&planned.registry().expect("planned registry")),
        ["one", "one"]
    );

    let refusal = |text: String| {
        let mut plan = plan(&registry, "one");
        plan.rows.insert("beta.env".to_owned(), text.into_bytes());
        reason(plan_generation(&plan).and_then(|planned| planned.registry()))
    };
    assert_eq!(
        refusal(format!("{}LOOP_UID=3000\n", row("beta", "one"))),
        "host-unsupported: LOOP_UID requires numeric user identities"
    );
    for text in [
        "LOOP_NAME=beta\n".to_owned(),
        // A second row of the same loop.
        row("Alpha", "one"),
        row("beta", &"s".repeat(64 * 1_024)),
    ] {
        assert!(refusal(text).starts_with("infrastructure: loop registry inspection failed: "));
    }
    assert_eq!(fs::read_dir(&registry).expect("listing").count(), 2);
}

/// ´test:unit:windows-planned-row-needs-a-file-of-its-exact-name´
#[test]
fn windows_planned_row_needs_a_file_of_its_exact_name() {
    let fixture = Fixture::new("row-name");
    let registry = registry(&fixture, "zero");
    fs::rename(registry.join("alpha.env"), registry.join("Alpha.env")).expect("renamed row");
    assert_eq!(
        reason(plan_generation(&plan(&registry, "one"))),
        "infrastructure: allocation row alpha.env has no file of that exact name"
    );
}

/// ´test:unit:windows-publication-keeps-the-previous-generation-alone´
#[test]
fn windows_publication_keeps_the_previous_generation_alone() {
    let fixture = Fixture::new("retain");
    let registry = registry(&fixture, "zero");
    file(&registry, "notes.txt", b"kept");
    assert_eq!(rows_directory(&registry).expect("flat rows"), registry);
    let (first, older) = publish(&registry, "one");
    assert_eq!(older, [] as [PathBuf; 0]);
    let (second, older) = publish(&registry, "two");
    assert_eq!(older, [] as [PathBuf; 0]);
    let (third, older) = publish(&registry, "three");
    assert_eq!(older, [first]);
    assert!(second.exists());
    assert_eq!(rows_directory(&registry).expect("live rows"), third);
    assert_eq!(
        fs::read(third.join("notes.txt")).expect("copied entry"),
        b"kept"
    );
    assert!(!third.join(GENERATIONS_DIRECTORY).exists());
    let pointer = fs::read_to_string(registry.join(GENERATION_POINTER)).expect("pointer");
    assert_eq!(
        third.file_name(),
        Some(OsStr::new(pointer.trim_end_matches('\n')))
    );
}

/// ´test:unit:windows-reader-never-sees-two-generations-mixed´
#[test]
fn windows_reader_never_sees_two_generations_mixed() {
    let fixture = Fixture::new("reader");
    let registry = registry(&fixture, "g0");
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut complete = 0;
            while !done.load(Ordering::Relaxed) {
                match load(&registry) {
                    Ok(loaded) => {
                        let sessions = sessions(&loaded);
                        assert_eq!(sessions.len(), 2);
                        assert_eq!(sessions.first(), sessions.last());
                        complete += 1;
                    }
                    // The pointer moved on during each of the reader's attempts.
                    Err(RegistryError::GenerationChanged) => {}
                    Err(error) => panic!("{error}"),
                }
            }
            complete
        });
        for round in 1..=20 {
            let (_live, older) = publish(&registry, &format!("g{round}"));
            for path in older {
                let _retired = fs::remove_dir_all(path);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        done.store(true, Ordering::Relaxed);
        assert!(reader.join().expect("reader") > 0);
    });
    assert_eq!(
        sessions(&load(&registry).expect("last generation")),
        ["g20", "g20"]
    );
}

/// The rule of a shared registry: the owner's, and one reader.
fn readable() -> AccessPolicy {
    AccessPolicy::owner_and_readers(Principal::current().expect("own identity"), stranger())
}

/// ´test:unit:windows-shared-registry-generation-keeps-the-registry-rule´
#[test]
fn windows_shared_registry_generation_keeps_the_registry_rule() {
    let fixture = Fixture::new("shared-registry");
    let shared = directory(&fixture.0, "loops.d", &readable());
    for name in ["alpha", "beta"] {
        let text = row(name, "zero");
        file_with(
            &shared,
            &format!("{name}.env"),
            text.as_bytes(),
            &readable(),
        );
    }
    file_with(&shared, "notes.txt", b"kept", &readable());
    // The second round copies out of a generation, the first one out of the directory itself.
    for session in ["one", "two"] {
        let (live, _older) = publish(&shared, session);
        let estate = load_declared_registry(&shared, Some(&"alpha".to_owned()))
            .expect("estate registry")
            .expect("configured registry");
        assert_eq!(sessions(&estate), [session, session]);

        let root = Dir::open_root(&shared).expect("held registry");
        let generations = Path::new(GENERATIONS_DIRECTORY);
        let generation = generations.join(live.file_name().expect("generation name"));
        for path in [generations, &generation] {
            let held = root.open_dir(path, Access::Read).expect("held directory");
            verify_exact(held.as_handle(), &readable()).expect("rule of the registry");
        }
        for path in [
            PathBuf::from(GENERATION_POINTER),
            generation.join("alpha.env"),
            generation.join("notes.txt"),
        ] {
            let held = root.open_file(&path, Access::Read).expect("held file");
            verify_exact(held.as_handle(), &readable()).expect("rule of the registry");
        }
    }
}

/// ´test:unit:windows-shared-registry-copy-gives-no-object-another-reader´
#[test]
fn windows_shared_registry_copy_gives_no_object_another_reader() {
    let fixture = Fixture::new("narrow-row");
    let shared = directory(&fixture.0, "loops.d", &readable());
    // A planned row counts too: its new content would reach the registry's readers.
    file(&shared, "alpha.env", row("alpha", "zero").as_bytes());
    file_with(
        &shared,
        "beta.env",
        row("beta", "zero").as_bytes(),
        &readable(),
    );
    let refusal = reason(staged(&shared, "one"));
    assert!(
        refusal.starts_with("infrastructure: alpha.env differs from the shared registry: "),
        "{refusal}"
    );
    assert_eq!(fs::read_dir(&shared).expect("listing").count(), 2);
}

/// ´test:unit:windows-registry-with-an-unusable-rule-is-not-copied´
#[test]
fn windows_registry_with_an_unusable_rule_is_not_copied() {
    let fixture = Fixture::new("unusable-rule");
    // A directory made without a rule takes the default one, which no copy can repeat.
    let plain = fixture.0.join("plain");
    fs::create_dir(&plain).expect("plain directory");
    let refusal = reason(staged(&plain, "one"));
    assert!(
        refusal.starts_with(
            "host-unsupported: permission-triage-assemble requires a registry whose access rule a copy can repeat"
        ),
        "{refusal}"
    );
    let writable =
        AccessPolicy::owner_and_writer(Principal::current().expect("own identity"), stranger());
    let replaceable = directory(&fixture.0, "replaceable", &writable);
    let refusal = reason(staged(&replaceable, "one"));
    assert!(refusal.contains("untrusted-replacer"), "{refusal}");
    for registry in [plain, replaceable] {
        assert_eq!(fs::read_dir(&registry).expect("listing").count(), 0);
    }
}

/// ´test:unit:windows-registry-rule-changed-after-planning-is-refused´
#[test]
fn windows_registry_rule_changed_after_planning_is_refused() {
    let fixture = Fixture::new("changed-rule");
    let registry = registry(&fixture, "zero");
    let planned = plan_generation(&plan(&registry, "one")).expect("planned files");
    let held = Dir::open_root_with(&registry, Access::Manage).expect("held registry");
    let entry = AccessEntry {
        principal: stranger(),
        rights: Rights::Read,
        reach: Reach::Object,
    };
    let _granted = grant(held.as_handle(), entry).expect("further reader");
    drop(held);
    assert_eq!(
        reason(stage_snapshot(&planned)),
        "infrastructure: registry access rule changed during assembly"
    );
    assert!(!registry.join(GENERATIONS_DIRECTORY).exists());
}

/// ´test:unit:windows-ledger-stamp-shows-a-write-that-restored-length-and-time´
#[test]
fn windows_ledger_stamp_shows_a_write_that_restored_length_and_time() {
    let fixture = Fixture::new("ledger-stamp");
    let path = file(&fixture.0, "allocations.toml", LEDGER.as_bytes());
    let before = view_ledger(&path).expect("first view");
    // Control: a reader alone changes nothing.
    assert_eq!(fs::read_to_string(&path).expect("ledger"), LEDGER);
    assert!(same_ledger(&before, &view_ledger(&path).expect("reread")));

    let modified = before.modified().expect("write time");
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("writer");
    writer
        .write_all(LEDGER.replace("two", "six").as_bytes())
        .expect("equal length");
    writer.set_modified(modified).expect("restored time");
    drop(writer);
    let after = view_ledger(&path).expect("second view");
    assert_eq!(after.modified().expect("write time"), modified);
    assert!(!same_ledger(&before, &after));
}

/// ´test:unit:windows-ledger-refreshes-the-worker-names-of-a-row´
#[test]
fn windows_ledger_refreshes_the_worker_names_of_a_row() {
    let fixture = Fixture::new("rows");
    let registry = fixture.directory("loops.d");
    let digest = sha256_digest(b"an earlier ledger");
    let text = format!(
        "{}LOOP_WORKERS=one\nLOOP_ALLOCATIONS_SHA256={digest}\nLOOP_ALLOCATIONS_COPIED_AT=2026-01-02T00:00:00.000000000Z\n",
        row("alpha", "main")
    );
    file(&registry, "alpha.env", text.as_bytes());
    let loaded = load(&registry).expect("registry");
    let ledger = Allocations::parse(LEDGER).expect("ledger");
    let current = sha256_digest(LEDGER.as_bytes());
    let rows = |modified: &str| {
        planned_allocation_rows(
            &registry,
            &loaded,
            &ledger,
            &current,
            modified,
            "2026-01-04T00:00:00.000000000Z",
        )
    };
    let planned = rows("2026-01-03T00:00:00.000000000Z").expect("newer ledger");
    assert_eq!(
        planned.get("alpha.env").map(Vec::as_slice),
        Some(
            format!(
                "{}LOOP_WORKERS=one,two\nLOOP_ALLOCATIONS_SHA256={current}\nLOOP_ALLOCATIONS_COPIED_AT=2026-01-04T00:00:00.000000000Z\n",
                row("alpha", "main")
            )
            .as_bytes()
        )
    );
    assert!(
        reason(rows("2026-01-01T00:00:00.000000000Z"))
            .contains("allocation row disagrees with ledger for alpha")
    );
}

/// ´test:unit:windows-output-directory-publishes-complete-review-sets´
#[test]
fn windows_output_directory_publishes_complete_review_sets() {
    let fixture = Fixture::new("output");
    let out = fixture.0.join("out");
    let stage = |record: &str| {
        stage_outputs(&out, b"settings", record.as_bytes(), b"instance", b"marker")
            .expect("staged review files")
    };
    drop(stage("abandoned"));
    assert!(!out.exists());

    let record = || {
        let pointer = fs::read_to_string(out.join(GENERATION_POINTER)).expect("pointer");
        let live = out.join(GENERATIONS_DIRECTORY).join(pointer.trim_end());
        assert_eq!(fs::read_dir(&live).expect("review files").count(), 4);
        fs::read_to_string(live.join("deployment-record.json")).expect("record")
    };
    for text in ["one", "two", "three"] {
        let mut staged = stage(text);
        publish_staged_outputs(&mut staged).expect("published review files");
        drop(staged);
        assert_eq!(record(), text);
    }
    let generations = out.join(GENERATIONS_DIRECTORY);
    assert_eq!(fs::read_dir(generations).expect("listing").count(), 2);
    drop(stage("abandoned"));
    assert_eq!(record(), "three");
}

/// ´test:unit:windows-output-directory-with-other-content-is-blocked´
#[test]
fn windows_output_directory_with_other_content_is_blocked() {
    let fixture = Fixture::new("foreign-output");
    let refusal = "blocked: deployment blocked: output is not a dedicated directory";
    validate_dedicated_output(&fixture.directory("empty")).expect("empty output");
    let beside = fixture.directory("beside");
    file(&beside, "letter.txt", b"mine");
    let flat = fixture.directory("flat");
    file(&flat, "deployment-record.json", b"{}");
    let inside = fixture.directory("inside");
    let generation = directory(
        &directory(&inside, GENERATIONS_DIRECTORY, &private()),
        "one",
        &private(),
    );
    file(&generation, "letter.txt", b"mine");
    let dangling = fixture.directory("dangling");
    file(&dangling, GENERATION_POINTER, b"one\n");
    for out in [
        &beside,
        &flat,
        &inside,
        &dangling,
        &beside.join("letter.txt"),
    ] {
        assert_eq!(
            reason(validate_dedicated_output(out)),
            refusal,
            "{}",
            out.display()
        );
    }
    assert_eq!(
        fs::read(generation.join("letter.txt")).expect("kept letter"),
        b"mine"
    );
}

/// ´test:unit:windows-failed-output-publication-retires-no-registry-generation´
#[test]
fn windows_failed_output_publication_retires_no_registry_generation() {
    let fixture = Fixture::new("retire");
    let registry = registry(&fixture, "zero");
    let (first, _older) = publish(&registry, "one");
    let (_second, _older) = publish(&registry, "two");
    let out = fixture.0.join("out");
    let stage = || stage_outputs(&out, b"s", b"r", b"i", b"m").expect("staged review files");

    let mut outputs = stage();
    let obstacle = file(&out, "letter.txt", b"mine");
    let third = staged(&registry, "three").expect("staged registry");
    assert!(reason(publish_generation(Some(third), &mut outputs)).starts_with("blocked: "));
    assert!(first.exists());
    assert!(!out.join(GENERATION_POINTER).exists());
    drop(outputs);
    fs::remove_file(obstacle).expect("removed obstacle");

    let fourth = staged(&registry, "four").expect("staged registry");
    publish_generation(Some(fourth), &mut stage()).expect("complete publication");
    assert!(!first.exists());
    assert_eq!(
        sessions(&load(&registry).expect("live registry")),
        ["four", "four"]
    );
}

/// The smallest bytes that the classifier check accepts as a program.
fn program() -> Vec<u8> {
    let mut bytes = b"MZ".to_vec();
    bytes.resize(0x3c, 0);
    bytes.extend_from_slice(&0x40_u32.to_le_bytes());
    bytes.extend_from_slice(b"PE\0\0");
    bytes
}

/// ´test:unit:windows-classifier-check-accepts-only-a-trusted-native-program´
#[test]
fn windows_classifier_check_accepts_only_a_trusted_native_program() {
    let fixture = Fixture::new("classifier");
    let accepted = file(&fixture.0, "claude.exe", &program());
    let binary = inspect_classifier_binary(&accepted).expect("native program");
    assert_eq!(binary.path, accepted);
    assert_eq!(binary.digest, sha256_digest(&program()));

    let mut truncated = program();
    truncated.pop();
    let mut distant = b"MZ".to_vec();
    distant.resize(0x3c, 0);
    distant.extend_from_slice(&u32::MAX.to_le_bytes());
    for (name, bytes) in [
        ("empty.exe", Vec::new()),
        ("script.exe", b"#!/bin/sh\n".to_vec()),
        ("truncated.exe", truncated),
        ("distant.exe", distant),
    ] {
        let path = file(&fixture.0, name, &bytes);
        assert_eq!(
            reason(inspect_classifier_binary(&path)),
            "infrastructure: classifier binary is not a native program",
            "{name}"
        );
    }
    // The bytes are a program's, so only the name refuses them.
    for name in ["claude.cmd", "claude.bat", "claude"] {
        let path = file(&fixture.0, name, &program());
        assert_eq!(
            reason(inspect_classifier_binary(&path)),
            "host-unsupported: permission-triage-assemble requires a native .exe program in PERMISSION_TRIAGE_CLI",
            "{name}"
        );
    }

    let held = Dir::open_root(&fixture.0).expect("held directory");
    let replaceable = held
        .open_file(Path::new("claude.exe"), Access::Manage)
        .expect("program");
    let entry = AccessEntry {
        principal: stranger(),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let _granted = grant(replaceable.as_handle(), entry).expect("foreign replacer");
    let refusal = reason(inspect_classifier_binary(&accepted));
    assert!(refusal.contains("untrusted-replacer"), "{refusal}");
}

/// ´test:unit:windows-classifier-directory-admits-no-foreign-replacer´
#[test]
fn windows_classifier_directory_admits_no_foreign_replacer() {
    let fixture = Fixture::new("classifier-directory");
    let programs = fixture.directory("programs");
    let path = file(&programs, "claude.exe", &program());
    inspect_classifier_binary(&path).expect("private directory");
    let held = Dir::open_root_with(&programs, Access::Manage).expect("held directory");
    let entry = AccessEntry {
        principal: stranger(),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    let _granted = grant(held.as_handle(), entry).expect("foreign replacer");
    let refusal = reason(inspect_classifier_binary(&path));
    assert!(
        refusal.contains("classifier directory is replaceable"),
        "{refusal}"
    );
}

/// ´test:unit:windows-instance-names-what-it-cannot-represent´
#[test]
fn windows_instance_names_what_it_cannot_represent() {
    let parse = |line: &str| parse_instance_values(line.as_bytes()).map(drop);
    for key in [
        "PERMISSION_TRIAGE_STATE_ROOT",
        "PERMISSION_TRIAGE_OWNER_RUBRIC",
        "PERMISSION_TRIAGE_CLI",
        "PERMISSION_TRIAGE_LOOP_REGISTRY",
    ] {
        parse(&format!("{key}=C:/work/state\n")).expect("representable path");
        for value in ["C:/my work/state", "C:\\work\\state", "C:/w\u{f6}rk/state"] {
            let refusal = reason(parse(&format!("{key}={value}\n")));
            assert!(
                refusal.starts_with(&format!("name-not-representable: {key} ")),
                "{refusal}"
            );
            assert!(!refusal.contains(value), "{refusal}");
        }
    }
    // The grammar stays closed for everything that is no path.
    for line in [
        "PERMISSION_TRIAGE_MODEL=a b\n",
        "PERMISSION_TRIAGE_CLI=C:/a;b.exe\n",
        "PERMISSION_TRIAGE_CLI=\n",
    ] {
        assert_eq!(
            reason(parse(line)),
            "infrastructure: instance file value is malformed"
        );
    }
}

/// The adapter `superloop-claude-hook` judges the same table in its test
/// `windows_instance_paths_have_the_judgement_of_the_assembler`. One spelling is judged apart: the
/// backslash, which the adapter accepts and this program refuses.
/// ´test:unit:windows-instance-paths-have-the-judgement-of-the-hook-adapter´
#[test]
fn windows_instance_paths_have_the_judgement_of_the_hook_adapter() {
    const MALFORMED: Result<(), &str> = Err("infrastructure: ");
    const UNREPRESENTABLE: Result<(), &str> = Err("name-not-representable: ");
    const KEYS: [&str; 4] = [
        "PERMISSION_TRIAGE_STATE_ROOT",
        "PERMISSION_TRIAGE_OWNER_RUBRIC",
        "PERMISSION_TRIAGE_CLI",
        "PERMISSION_TRIAGE_LOOP_REGISTRY",
    ];
    for (value, expected) in [
        ("C:/work/local/x.exe", Ok(())),
        ("C:/work/local/./x.exe", Ok(())),
        ("C:/work/local//x.exe", Ok(())),
        ("C:/work/local/a,b@c%d+e-f_g.exe", Ok(())),
        ("work/local/x.exe", MALFORMED),
        ("C:work/local/x.exe", MALFORMED),
        ("/work/local/x.exe", MALFORMED),
        ("//host/share/x.exe", MALFORMED),
        ("C:/work/local/../x.exe", MALFORMED),
        ("C:/work/local/nul.exe", MALFORMED),
        ("C:/work/local/x.exe.", MALFORMED),
        ("C:/work/local/x.exe:stream", MALFORMED),
        ("C:/work/local/x~1.exe", MALFORMED),
        ("C:/work/local/x;y.exe", MALFORMED),
        ("C:/work/local/my x.exe", UNREPRESENTABLE),
        ("C:/work/local/my x;y.exe", UNREPRESENTABLE),
        ("C:/work/local/\u{f6}.exe", UNREPRESENTABLE),
        // The adapter accepts the first two and calls the others malformed.
        (r"C:\work\local\x.exe", UNREPRESENTABLE),
        (r"C:/work\local/x.exe", UNREPRESENTABLE),
        (r"C:\work\..\x.exe", UNREPRESENTABLE),
        (r"\\host\share\x.exe", UNREPRESENTABLE),
    ] {
        for varied in KEYS {
            let mut text = "PERMISSION_TRIAGE_MODE=audit\n".to_owned();
            for key in KEYS {
                let path = if key == varied {
                    value
                } else {
                    "C:/work/local/plain"
                };
                text.extend([key, "=", path, "\n"]);
            }
            let judged = validate_instance(text.as_bytes(), Path::new("C:\\work")).map(drop);
            match expected {
                Ok(()) => assert!(judged.is_ok(), "{varied}={value}: {}", reason(judged)),
                Err(start) => {
                    let refusal = reason(judged);
                    assert!(refusal.starts_with(start), "{varied}={value}: {refusal}");
                }
            }
        }
    }
    for model in ["a\\b", "a b"] {
        let text = format!("PERMISSION_TRIAGE_MODEL={model}\n");
        assert_eq!(
            reason(parse_instance_values(text.as_bytes())),
            "infrastructure: instance file value is malformed"
        );
    }
}

/// ´test:unit:windows-instance-declares-the-estate-by-loop-name´
#[test]
fn windows_instance_declares_the_estate_by_loop_name() {
    let text = "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_STATE_ROOT=C:/work/state\nPERMISSION_TRIAGE_CLI=C:/work/claude.exe\nPERMISSION_TRIAGE_ESTATE_LOOP=alpha\n";
    let instance =
        validate_instance(text.as_bytes(), Path::new("C:\\work")).expect("valid instance");
    assert_eq!(instance.estate.as_deref(), Some("alpha"));
    assert!(
        reason(parse_instance_values(
            format!("{text}PERMISSION_TRIAGE_ESTATE_LOOP=beta\n").as_bytes()
        ))
        .contains("repeats PERMISSION_TRIAGE_ESTATE_LOOP")
    );
    assert_eq!(
        reason(parse_instance_values(
            b"PERMISSION_TRIAGE_ESTATE_UID=1000\n"
        )),
        "host-unsupported: PERMISSION_TRIAGE_ESTATE_UID requires numeric user identities"
    );
    for state in [
        "//server/share/state",
        "C:state",
        "C:/work/../state",
        "/work/state",
    ] {
        let text = text.replace("C:/work/state", state);
        assert!(
            reason(validate_instance(text.as_bytes(), Path::new("C:\\work")))
                .contains("instance state root must be absolute"),
            "{state}"
        );
    }
}

/// ´test:unit:windows-registry-refusals-of-the-host-keep-their-name´
#[test]
fn windows_registry_refusals_of_the_host_keep_their_name() {
    let fixture = Fixture::new("uid-row");
    let registry = fixture.directory("loops.d");
    let text = format!("{}LOOP_UID=3000\n", row("alpha", "main"));
    file(&registry, "alpha.env", text.as_bytes());
    let error = load(&registry).expect_err("uid row");
    assert_eq!(
        reason::<()>(Err(registry_failure("context", &error))),
        "host-unsupported: LOOP_UID requires numeric user identities"
    );
    let entry = |detail: &str| RegistryError::DeploymentEntry {
        entry: "alpha".to_owned(),
        detail: detail.to_owned(),
    };
    assert_eq!(
        reason::<()>(Err(registry_failure(
            "context",
            &entry("identity-strength-insufficient: no marker")
        ))),
        "identity-strength-insufficient: no marker for alpha"
    );
    assert!(
        reason::<()>(Err(registry_failure("context", &entry("a wrong root"))))
            .starts_with("infrastructure: context: ")
    );
    let error = load(&fixture.0.join("absent")).expect_err("absent registry");
    assert!(
        reason::<()>(Err(registry_failure("context", &error)))
            .starts_with("infrastructure: context: ")
    );
}

/// ´test:unit:windows-deployment-needs-a-measured-harness-and-command-form´
#[test]
fn windows_deployment_needs_a_measured_harness_and_command_form() {
    assert_eq!(
        reason(require_measured_topology()),
        "host-unsupported: permission-triage-assemble requires a measured harness topology"
    );
    assert_eq!(
        reason(settings_for_adapter(Path::new("C:\\adapter.exe"))),
        "host-unsupported: permission-triage-assemble requires a measured hook command form"
    );
}

/// ´test:unit:windows-verdict-refuses-fake-and-foreign-harnesses´
#[test]
fn windows_verdict_refuses_fake_and_foreign_harnesses() {
    let verdict = |path: &str, kind: &str| {
        let value = serde_json::json!({
            "schema": 2, "audit": [], "bypass": [], "settings_deny_wins": [], "infrastructure": [],
            "table_confirmation": [], "friction": {}, "deployment_blocked": false,
            "selected_topology": "bypass", "roster_selection": "full",
            "harness_version": "1.0.0", "harness_binary": path,
            "harness_provenance": {
                "kind": kind, "path": path, "version": "1.0.0", "sha256": "0".repeat(64),
                "fake_name_match": false, "fake_bytes_match": false,
            },
        });
        parse_verdict(&serde_json::to_vec(&value).expect("verdict"))
    };
    verdict("C:/programs/claude.exe", "real").expect("shape of a native harness");
    for (path, kind) in [
        ("C:/programs/claude.exe", "fake"),
        ("C:/fixture/fake-harness.sh", "real"),
    ] {
        assert_eq!(
            reason(verdict(path, kind)),
            "blocked: deployment blocked: harness: fake"
        );
    }
    // The path of a harness that was measured on Linux.
    assert!(
        reason(verdict("/usr/local/bin/claude", "real"))
            .contains("does not identify the pinned real harness")
    );
}

/// ´test:unit:windows-worker-verdict-replaces-an-earlier-one-and-its-leftover´
#[test]
fn windows_worker_verdict_replaces_an_earlier_one_and_its_leftover() {
    let fixture = Fixture::new("verdict");
    let runs = fixture.directory("runs");
    let leftover = format!(".worker-rubric-verdict.{}.tmp", std::process::id());
    file(&runs, &leftover, b"stale");
    for text in ["first", "second"] {
        write_worker_verdict(&runs, text.as_bytes()).expect("published verdict");
        let path = runs.join("worker-rubric-verdict.json");
        assert_eq!(fs::read_to_string(path).expect("verdict"), text);
        assert_eq!(fs::read_dir(&runs).expect("listing").count(), 1);
    }
    let link = fixture.0.join("link");
    let linked = std::process::Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .args([&link, &runs])
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
    assert!(
        reason(write_worker_verdict(&link, b"third"))
            .contains("worker run tree is not a real directory")
    );
    fs::remove_dir(&link).expect("removed junction");
}

/// The hold lasts longer than the attempts of a single replacement.
/// ´test:unit:windows-replacement-outlasts-a-program-that-holds-the-final-file´
#[test]
fn windows_replacement_outlasts_a_program_that_holds_the_final_file() {
    let fixture = Fixture::new("held");
    let registry = registry(&fixture, "zero");
    publish(&registry, "one");
    let runs = fixture.directory("runs");
    write_worker_verdict(&runs, b"first").expect("first verdict");
    let verdict = runs.join("worker-rubric-verdict.json");

    let while_held = |path: &Path, replace: &dyn Fn()| {
        const HOLD: Duration = Duration::from_secs(4);
        // Readers are admitted, a replacement is not.
        let holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .expect("holder");
        let started = Instant::now();
        let release = std::thread::spawn(move || {
            std::thread::sleep(HOLD);
            drop(holder);
        });
        replace();
        assert!(started.elapsed() >= HOLD, "the hold must end first");
        release.join().expect("released file");
    };
    while_held(&registry.join(GENERATION_POINTER), &|| {
        publish(&registry, "two");
    });
    assert_eq!(
        sessions(&load(&registry).expect("live registry")),
        ["two", "two"]
    );
    while_held(&verdict, &|| {
        write_worker_verdict(&runs, b"second").expect("second verdict");
    });
    assert_eq!(fs::read(&verdict).expect("verdict"), b"second");
}

/// ´test:unit:windows-paths-compare-without-letter-case´
#[test]
fn windows_paths_compare_without_letter_case() {
    let left = Path::new("C:/Work/Alpha");
    assert!(same_path(left, Path::new("c:\\work\\ALPHA")));
    assert!(!same_path(left, Path::new("C:/Work/Alpha/state")));
    assert!(!same_path(left, Path::new("D:/Work/Alpha")));
}
