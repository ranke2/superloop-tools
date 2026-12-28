//! Retirement of recorded runs on a fixture home. The profiles, units and processes are
//! those of the host.

use std::path::{Path, PathBuf};

use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, Reach, Rights, grant, revoke_principal,
};
use superloop_cli_common::platform::process::random_bytes;
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, spawn};

use super::super::{never_started_preparation, retired_name, run};
use super::*;
use crate::dead_pid::DEAD_LOCK_PID;
use crate::engine::run_profile;
use crate::launch::reaping::tests::Owner;
use crate::launch::{
    RECORD_HOST, launch_process_start, lock_run_preparation, publish_reservation, read_reservation,
};
use crate::pinned::fixtures::{file, folder, junction, private, system_program};

const RUN: &str = "aside-5d0c91e7a24b"; // Its profile is removed, so no run of the account.

/// A settled run whose processes have ended, with everything that a run keeps.
fn settled(owner: &Owner, run: &str) -> Value {
    let above = folder(&owner.home, ".cache", &private());
    let above = folder(&above, "tmp", &private());
    let home = folder(&above, &format!("lane-alpha-{run}"), &private());
    file(&home, "work.txt", &private(), b"work");
    let driver = folder(&owner.runs, run, &private());
    folder(&owner.runs, &format!(".launch-{run}"), &private());
    file(
        &owner.runs,
        &format!(".prepare-{run}.lock"),
        &private(),
        b"",
    );
    file(
        &owner.runs,
        &format!(".observed-{run}.txt"),
        &private(),
        b"host",
    );
    let record = json!({
        "schema": 1,
        "host": RECORD_HOST,
        "phase": "settled",
        "loop": "alpha",
        "run": run,
        "worker_profile": run_profile("alpha", run).expect("profile"),
        "plan": {
            "loop": "alpha", "run": run, "backend": "codex",
            "image_digest": format!("sha256:{}", "b".repeat(64)),
            "home": home, "driver_dir": driver,
            "confinement": {"job": job_name("alpha", run), "grants": [{"path": home}]},
        },
        "launcher_pid": DEAD_LOCK_PID, "launcher_start": 1,
        "driver_entry_pid": DEAD_LOCK_PID, "driver_entry_start": 1,
        "helper_parent_pid": DEAD_LOCK_PID, "helper_parent_start": 1,
        "helper_spawn_state": "running",
        "observer_state": "not-started",
        "observer_end": {"state":"not-started","socket":{"state":"not-applicable"}},
        "settlement_uncertain": false,
        "rounds": [{"reply_designation":{"state":"unmeasured"},"step":"dispatch","phase":"settled"}],
        "imports": [], "harvest_agreement": null, "collection": null,
    });
    store(owner, run, &record);
    record
}

/// The same run after its launcher was ended by force.
fn started(owner: &Owner, run: &str) -> Value {
    let mut record = settled(owner, run);
    record["phase"] = json!("started");
    record["rounds"][0]["phase"] = json!("running");
    record
        .as_object_mut()
        .expect("record")
        .remove("observer_end");
    store(owner, run, &record);
    record
}

/// A run whose launcher was ended by force before the worker started, with a helper and
/// without a driver in the record.
fn preparing(owner: &Owner) -> Value {
    let mut record = started(owner, RUN);
    record["phase"] = json!("preparing");
    let members = record.as_object_mut().expect("record");
    for key in [
        "driver_entry_pid",
        "driver_entry_start",
        "settlement_uncertain",
    ] {
        members.remove(key);
    }
    store(owner, RUN, &record);
    record
}

/// The same run before its helper was started.
fn unstarted(owner: &Owner) -> Value {
    let mut record = preparing(owner);
    record["helper_spawn_state"] = json!("not-started");
    let members = record.as_object_mut().expect("record");
    members.remove("helper_parent_pid");
    members.remove("helper_parent_start");
    store(owner, RUN, &record);
    record
}

/// Preview and retire the stored preparation and return the archived record.
fn retire_preparation(owner: &Owner) -> Value {
    let path = reservation_path(&owner.runs, RUN);
    let before = fs::read(&path).expect("record");
    let preview = retire(owner, &["alpha", RUN, "--dry-run"]).expect("preview");
    assert_eq!(preview["retirement"]["state"], "would-retire");
    assert_eq!(fs::read(&path).expect("kept record"), before);
    let digest = preview["preview_sha256"].as_str().expect("digest");
    let done = retire(owner, &["alpha", RUN, "--expect-digest", digest]).expect("retirement");
    assert!(!path.exists());
    let archive = Path::new(done["retirement"]["record"].as_str().expect("archive"));
    let saved = read_reservation(archive).expect("read").expect("archive");
    assert_eq!(saved["phase"], "retired");
    assert_eq!(saved["current_retirement"]["prior_phase"], "failed");
    assert_eq!(saved["reconciliation"]["cause"], "driver-death");
    saved
}

/// Name this process, which lives, in one role of a record.
fn living(record: &Value, role: &str) -> Value {
    let own = std::process::id();
    let mut changed = record.clone();
    changed[format!("{role}_pid")] = json!(own);
    changed[format!("{role}_start")] = json!(launch_process_start(own).expect("own stamp"));
    changed
}

fn store(owner: &Owner, run: &str, record: &Value) {
    publish_reservation(&reservation_path(&owner.runs, run), record).expect("reservation");
}

fn request(words: &[&str]) -> RetireRequest {
    let words = words.iter().map(|word| (*word).to_owned());
    RetireRequest::parse(&words.collect::<Vec<_>>()).expect("request")
}

fn retire(owner: &Owner, words: &[&str]) -> Result<Value, LaneError> {
    run(&owner.home, &request(words))
}

/// The names in the runs root without the lock files, which a refused command can create.
fn names(owner: &Owner) -> BTreeSet<String> {
    fs::read_dir(&owner.runs)
        .expect("listing")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .filter(|name| !name.ends_with("lock"))
        .collect()
}

/// Require a refusal of the kind that leaves the record and every name as they were.
fn assert_refused(owner: &Owner, record: &Value, words: &[&str], kind: &str) -> LaneError {
    store(owner, RUN, record);
    let path = reservation_path(&owner.runs, RUN);
    let before = (names(owner), fs::read(&path).expect("record"));
    let error = retire(owner, words).expect_err(kind);
    assert_eq!((error.status, error.kind), (2, kind), "{error}");
    let after = (names(owner), fs::read(&path).expect("kept record"));
    assert_eq!(before, after, "{kind}");
    error
}

/// Require that the census reads the archived record as the retirement wrote it.
fn assert_listed(owner: &Owner, run: &str) {
    let report = crate::launch::census::run(&owner.home, "alpha").expect("census");
    assert_eq!(report["reservations"], json!([]));
    assert_eq!(report["retired_records"][0]["run"], run);
}

/// ´test:unit:windows-retirement-names-the-projection-and-refuses-a-linked-state´
#[test]
fn windows_retirement_names_the_projection_and_refuses_a_linked_state() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let home = Path::new(record["plan"]["home"].as_str().expect("home"));
    let projection = || {
        retire(&owner, &["alpha", RUN, "--dry-run"])
            .map(|preview| preview["retirement"]["worker_projection"].clone())
    };
    assert_eq!(projection().expect("no state"), json!({"present":false}));
    let state = folder(home, ".codex", &private());
    assert_eq!(projection().expect("no file"), json!({"present":false}));
    file(&state, "auth.json", &private(), b"x");
    assert_eq!(
        projection().expect("projection"),
        json!({"present":true,"regular":true,"name":"auth.json"})
    );
    let elsewhere = home.join("elsewhere");
    fs::rename(&state, &elsewhere).expect("moved state");
    junction(&state, &elsewhere);
    let error = projection().expect_err("linked state");
    assert_eq!((error.status, error.kind), (2, "retire-projection"));
}

/// ´test:unit:windows-retirement-moves-a-settled-run-aside-once´
#[test]
fn windows_retirement_moves_a_settled_run_aside_once() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let before = names(&owner);
    let preview = retire(&owner, &["alpha", RUN, "--dry-run"]).expect("preview");
    assert_eq!(preview["retirement"]["state"], "would-retire");
    assert!(preview[WORKER_RELEASED].is_null());
    assert_eq!(names(&owner), before, "a preview changes nothing");

    let digest = preview["preview_sha256"].as_str().expect("digest");
    let done = retire(&owner, &["alpha", RUN, "--expect-digest", digest]).expect("retirement");
    assert_eq!(done[WORKER_RELEASED], record[WORKER]);
    let archive = Path::new(done["retirement"]["record"].as_str().expect("archive"));
    assert!(retired_name(
        &archive.file_name().expect("name").to_string_lossy()
    ));
    let saved = read_reservation(archive).expect("read").expect("archive");
    assert_eq!(saved["phase"], "retired");
    let journal = &saved["current_retirement"];
    assert_eq!(journal["container_presence"], "absent-by-run-unit");
    assert_eq!(journal[WORKER], record[WORKER]);
    assert_eq!(
        journal["worker_profile_disposition"],
        json!({"state":"removed","access_entries":"withdrawn"})
    );
    let moved = journal["retired_paths"].as_array().expect("paths");
    assert_eq!(moved.len(), 4, "run, home, custody and observation");
    for path in moved {
        assert!(Path::new(path.as_str().expect("path")).exists(), "{path}");
    }
    assert_listed(&owner, RUN);
    let home = Path::new(moved[1].as_str().expect("home"));
    assert_eq!(fs::read(home.join("work.txt")).expect("kept work"), b"work");
    for gone in [owner.runs.join(RUN), reservation_path(&owner.runs, RUN)] {
        assert!(!gone.exists(), "{}", gone.display());
    }

    let error = retire(&owner, &["alpha", RUN]).expect_err("second retirement");
    assert_eq!((error.status, error.kind), (2, "retire-record"));
    assert!(error.detail.contains("is absent"), "{error}");
    crate::launch::report::rewrite(&owner.home, "alpha", true).expect("reports of the archive");
    // The archived record has a node part without a debt.
    let error = retire(&owner, &["alpha", RUN, "--node"]).expect_err("no node was registered");
    assert_eq!((error.status, error.kind), (2, "retire-node-not-owed"));
}

fn worker_of(run: &str) -> Principal {
    Principal::for_role("alpha", Role::Run(run)).expect("worker identity")
}

/// Count and take the entries of a principal on one object.
fn taken(path: &Path, principal: &Principal) -> usize {
    let folder = Dir::open_root(path.parent().expect("parent")).expect("folder");
    let name = Path::new(path.file_name().expect("name"));
    if path.is_dir() {
        let object = folder.open_dir(name, Access::Manage).expect("object");
        revoke_principal(object.as_handle(), principal).expect("entries")
    } else {
        let object = folder.open_file(name, Access::Manage).expect("object");
        revoke_principal(object.as_handle(), principal).expect("entries")
    }
}

fn give(path: &Path, principal: &Principal) {
    let folder = Dir::open_root(path.parent().expect("parent")).expect("folder");
    let object = folder
        .open_file(Path::new(path.file_name().expect("name")), Access::Manage)
        .expect("object");
    let entry = AccessEntry {
        principal: principal.clone(),
        rights: Rights::Read,
        reach: Reach::Object,
    };
    let _mark = grant(object.as_handle(), entry).expect("entry");
}

/// A settled run whose home names it as `make-home` does and holds what its worker made,
/// and whose plan grants one program that another run uses too. Returns the record, the
/// program and the names below the home.
fn granted(owner: &Owner) -> (Value, PathBuf, [&'static str; 5]) {
    let mut record = settled(owner, RUN);
    let home = PathBuf::from(record["plan"]["home"].as_str().expect("home"));
    let me = Principal::current().expect("own identity");
    let rule = AccessPolicy::owner_and_writer(me, worker_of(RUN)).for_subtree();
    let outbox = folder(&home, "outbox", &rule);
    // The rule of the folder passes the worker's entry on, as to what the worker creates.
    fs::create_dir(outbox.join("later")).expect("later folder");
    fs::write(outbox.join(r"later\reply"), b"reply").expect("later file");
    give(&home.join("work.txt"), &worker_of(RUN));
    give(&home.join("work.txt"), &worker_of("other"));
    let tools = folder(&owner.home, "tools", &private());
    let program = file(&tools, "program.exe", &private(), b"program");
    give(&program, &worker_of("other"));
    give(&program, &worker_of(RUN));
    record["plan"]["confinement"]["grants"] = json!([
        {"path": home}, {"path": home.join("outbox")}, {"path": program},
        {"path": tools.join("absent.exe")},
    ]);
    store(owner, RUN, &record);
    let below = [
        "work.txt",
        "outbox",
        r"outbox\later",
        r"outbox\later\reply",
        ".",
    ];
    (record, program, below)
}

/// A later run of the same name has the same identity, so an object without an entry for it
/// is closed to that run. Entries of others stay.
///
/// ´test:unit:windows-retirement-withdraws-every-entry-of-the-run´
#[test]
fn windows_retirement_withdraws_every_entry_of_the_run() {
    let owner = Owner::new();
    let (record, program, below) = granted(&owner);
    let done = retire(&owner, &["alpha", RUN]).expect("retirement");
    assert_eq!(
        done["retirement"]["journal"]["worker_profile_disposition"]["access_entries"],
        "withdrawn"
    );
    let moved = done["retirement"]["journal"]["retired_paths"].clone();
    let home = PathBuf::from(moved[1].as_str().expect("retired home"));
    assert_ne!(
        Some(home.as_path()),
        record["plan"]["home"].as_str().map(Path::new)
    );
    let later = worker_of(RUN);
    for name in below {
        let path = if name == "." {
            home.clone()
        } else {
            home.join(name)
        };
        assert_eq!(taken(&path, &later), 0, "{name}");
    }
    assert_eq!(taken(&program, &later), 0);
    let other = worker_of("other");
    assert_eq!(taken(&program, &other), 1, "the other run keeps its entry");
    assert_eq!(taken(&home.join("work.txt"), &other), 1);
    assert_eq!(
        fs::read(home.join(r"outbox\later\reply")).expect("reply"),
        b"reply"
    );
}

/// An object that cannot be cleaned is named and keeps the run in its retirement. The same
/// command completes the rest later.
///
/// ´test:unit:windows-retirement-repeats-an-interrupted-withdrawal´
#[test]
fn windows_retirement_repeats_an_interrupted_withdrawal() {
    let owner = Owner::new();
    let (record, program, _) = granted(&owner);
    let link = Path::new(record["plan"]["home"].as_str().expect("home")).join(r"outbox\link");
    let target = folder(&owner.home, "elsewhere", &private());
    junction(&link, &target);
    for _ in 0..2 {
        let error = retire(&owner, &["alpha", RUN]).expect_err("a link in the home");
        assert_eq!((error.status, error.kind), (1, "access-entries"), "{error}");
        assert!(error.detail.contains(r"outbox\link: "), "{error}");
        let saved = read_reservation(&reservation_path(&owner.runs, RUN));
        let saved = saved.expect("read").expect("record");
        assert_eq!(saved["phase"], "retiring");
        let released = &saved["current_retirement"]["worker_profile_disposition"];
        assert!(released.is_null(), "{released}");
        let home = &saved["current_retirement"]["planned_paths"][1]["target"];
        let link = Path::new(home.as_str().expect("home")).join(r"outbox\link");
        assert!(link.exists());
    }
    let saved = read_reservation(&reservation_path(&owner.runs, RUN));
    let saved = saved.expect("read").expect("record");
    let home = &saved["current_retirement"]["planned_paths"][1]["target"];
    let home = PathBuf::from(home.as_str().expect("home"));
    fs::remove_dir(home.join(r"outbox\link")).expect("removed link");
    retire(&owner, &["alpha", RUN]).expect("completed retirement");
    for path in [program, home.join(r"outbox\later\reply"), home] {
        assert_eq!(taken(&path, &worker_of(RUN)), 0, "{}", path.display());
    }
}

/// Change the rule of a folder with a tool that turns the entries below it into inherited
/// ones.
fn inherit_below(folder: &Path) {
    // Everyone, by the number that every host gives it.
    let changed = std::process::Command::new(system_program("icacls.exe"))
        .arg(folder)
        .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
        .output()
        .expect("icacls");
    assert!(changed.status.success(), "{changed:?}");
}

/// Another tool can turn the entries below a folder into inherited ones, which cannot be
/// taken out alone. The object then receives the owner's rule and stays readable.
///
/// ´test:unit:windows-retirement-replaces-a-rule-with-inherited-entries´
#[test]
fn windows_retirement_replaces_a_rule_with_inherited_entries() {
    let owner = Owner::new();
    let (record, _, _) = granted(&owner);
    let outbox = Path::new(record["plan"]["home"].as_str().expect("home")).join("outbox");
    inherit_below(&outbox);
    let held = Dir::open_root(&outbox).expect("outbox");
    let later = held
        .open_dir(Path::new("later"), Access::Manage)
        .expect("later folder");
    let error = revoke_principal(later.as_handle(), &worker_of(RUN)).expect_err("inherited");
    assert!(
        matches!(error, AccessError::EntryInherited { .. }),
        "{error}"
    );
    drop((later, held));

    let done = retire(&owner, &["alpha", RUN]).expect("retirement");
    let home = done["retirement"]["journal"]["retired_paths"][1].as_str();
    let outbox = Path::new(home.expect("retired home")).join("outbox");
    for path in [outbox.join("later"), outbox.join(r"later\reply"), outbox] {
        assert_eq!(taken(&path, &worker_of(RUN)), 0, "{}", path.display());
        if path.is_file() {
            assert_eq!(fs::read(path).expect("reply"), b"reply");
        }
    }
}

/// Other runs use a granted program too, so its rule is never replaced. An entry that cannot
/// be taken out alone stays, is named and keeps the run in its retirement.
///
/// ´test:unit:windows-retirement-keeps-the-rule-of-a-shared-object´
#[test]
fn windows_retirement_keeps_the_rule_of_a_shared_object() {
    let owner = Owner::new();
    let (mut record, _, _) = granted(&owner);
    let me = Principal::current().expect("own identity");
    let rule = AccessPolicy::owner_and_writer(me, worker_of(RUN)).for_subtree();
    let shared = folder(&owner.home, "shared", &rule);
    let program = shared.join("program.exe");
    fs::write(&program, b"program").expect("shared program");
    give(&program, &worker_of("other"));
    inherit_below(&shared);
    record["plan"]["confinement"]["grants"] = json!([{"path": program}]);
    store(&owner, RUN, &record);

    let error = retire(&owner, &["alpha", RUN]).expect_err("an inherited entry");
    assert_eq!((error.status, error.kind), (1, "access-entries"), "{error}");
    assert!(error.detail.contains(r"shared\program.exe: "), "{error}");
    let saved = read_reservation(&reservation_path(&owner.runs, RUN));
    assert_eq!(saved.expect("read").expect("record")["phase"], "retiring");
    assert_eq!(taken(&program, &worker_of("other")), 1);
}

/// A plan without its grants does not show where the entries stand.
///
/// ´test:unit:windows-retirement-needs-the-recorded-grants´
#[test]
fn windows_retirement_needs_the_recorded_grants() {
    let owner = Owner::new();
    let mut record = settled(&owner, RUN);
    record["plan"]["confinement"] = json!({"job": job_name("alpha", RUN)});
    store(&owner, RUN, &record);
    let error = retire(&owner, &["alpha", RUN]).expect_err("unknown grants");
    assert_eq!((error.status, error.kind), (2, "retire-record"), "{error}");
    let saved = read_reservation(&reservation_path(&owner.runs, RUN));
    assert_eq!(saved.expect("read").expect("record")["phase"], "retiring");
}

/// One process of a made-up list.
fn listed(process_id: u32, line: &str) -> ListedProcess {
    ListedProcess {
        process_id,
        stamp: launch_process_start(process_id)
            .ok()
            .map(ProcessStamp::from_raw),
        command_line: CommandLine::Known(line.into()),
    }
}

/// The lease is lost, so only the command lines of the host show that nothing of the run
/// is about to start. A line that is not shown counts as one of the run.
///
/// ´test:unit:windows-retirement-confirms-a-missing-lease-by-the-process-list´
#[test]
fn windows_retirement_confirms_a_missing_lease_by_the_process_list() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let lease = owner.runs.join(format!(".prepare-{RUN}.lock"));
    let flag = "--confirm-missing-lease";
    let confirm = |words: &[&str], processes: Vec<ListedProcess>| {
        let request = request(&[&["alpha", RUN, flag], words].concat());
        run_beside(&owner.home, &request, None, Duration::ZERO, || {
            Ok(processes)
        })
    };
    let own = std::process::id();
    let quiet = || {
        vec![
            listed(own, &format!("superloop-lane retire alpha {RUN} {flag}")),
            listed(DEAD_LOCK_PID, &format!("other.exe x{RUN} {RUN}-2")),
        ]
    };
    let refused = |words: &[&str], processes, kind: &str| {
        let before = (names(&owner), lease.exists());
        let error = confirm(words, processes).expect_err(kind);
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        assert_eq!((names(&owner), lease.exists()), before, "{kind}");
        error
    };
    refused(&["--dry-run"], quiet(), "retire-absence");
    fs::remove_file(&lease).expect("lost lease");

    let mut closed = quiet();
    closed[1].command_line = CommandLine::Unknown("access denied".into());
    let error = refused(&["--dry-run"], closed, "host-unsupported");
    assert_eq!(
        error.detail,
        format!("{MISSING_LEASE} requires {PROCESS_TABLE}")
    );
    let home = record["plan"]["home"].as_str().expect("home");
    for line in [
        format!("superloop-lane launch alpha {}", RUN.to_uppercase()),
        format!("tool.exe \"{}\\work.txt\"", home.replace('\\', "/")),
        format!("tool.exe lane-alpha-{RUN}\\work.txt"),
        format!("tool.exe .reservation-{RUN}.json"),
        format!("tool.exe .prepare-{RUN}.lock"),
        format!("tool.exe .launch-{RUN}"),
        format!("tool.exe .observed-{RUN}.txt"),
        format!("tool.exe {}", job_name("alpha", RUN)),
        format!("tool.exe .container-{RUN}-attempt-2.id"),
        format!("tool.exe .retired-{RUN}-1-2-3\\work.txt"),
        format!("tool.exe .handover-{RUN}-17.md"),
        format!("tool.exe {}", record[WORKER].as_str().expect("profile")),
    ] {
        let mut named = quiet();
        named.push(listed(DEAD_LOCK_PID, &line));
        let error = refused(&["--dry-run"], named, "retire-busy");
        assert!(error.detail.contains("names the run"), "{line}: {error}");
    }
    refused(&[], quiet(), "retire-absence");
    let other = "a".repeat(64);
    refused(&["--expect-digest", &other], quiet(), "retire-digest");

    let preview = confirm(&["--dry-run"], quiet()).expect("preview");
    assert!(!lease.exists(), "a preview creates no lease");
    let digest = preview["preview_sha256"].as_str().expect("digest");
    let done = confirm(&["--expect-digest", digest], quiet()).expect("retirement");
    let archive = Path::new(done["retirement"]["record"].as_str().expect("archive"));
    let saved = read_reservation(archive).expect("read").expect("archive");
    assert_eq!(saved["phase"], "retired");
    assert_eq!(saved["missing_lease_confirmation"]["flag"], flag);
    assert!(lease.exists());
    assert_listed(&owner, RUN);
}

/// The harvest removed the home, so the retirement moves everything but the home.
///
/// ´test:unit:windows-retirement-takes-a-harvested-run-after-its-collection´
#[test]
fn windows_retirement_takes_a_harvested_run_after_its_collection() {
    let owner = Owner::new();
    let mut record = settled(&owner, RUN);
    record["harvest_agreement"] = json!({"checkpoint_index":1});
    assert_refused(&owner, &record, &["alpha", RUN], "harvest-record");
    let object = "a".repeat(40);
    let identity = json!({"file": format!("{}-{}", "1".repeat(16), "2".repeat(32))});
    record["harvest_agreement"] = json!({
        "checkpoint_index": 1, "preserved_object": object, "gate_object": object,
        "instant_unix_ns": 1,
    });
    record["collection"] = json!({
        "checkpoint_index": 1, "state": "removing", "instant_unix_ns": 2,
        "planned": ["work.txt", "."], "writable_collected_first": null,
        "remaining": null, "refusal": null, "component": null, "token": "a".repeat(32),
        "parent_identity": identity, "home_identity": identity,
    });
    assert_refused(
        &owner,
        &record,
        &["alpha", RUN],
        "retire-collection-pending",
    );

    record["collection"]["state"] = json!("collected");
    record["collection"]["remaining"] = json!([]);
    store(&owner, RUN, &record);
    let home = Path::new(record["plan"]["home"].as_str().expect("home"));
    fs::remove_dir_all(home).expect("collected home");
    let done = retire(&owner, &["alpha", RUN]).expect("retirement");
    let archive = Path::new(done["retirement"]["record"].as_str().expect("archive"));
    let saved = read_reservation(archive).expect("read").expect("archive");
    assert_eq!(saved["phase"], "retired");
    assert_eq!(saved["collection"], record["collection"]);
    let moved = saved["current_retirement"]["retired_paths"].as_array();
    assert_eq!(moved.map(Vec::len), Some(3), "run, custody and observation");
}

/// The profile folder shows whether the host still has the profile.
///
/// ´test:unit:windows-retirement-removes-a-leftover-profile´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_retirement_removes_a_leftover_profile() {
    let owner = Owner::new();
    let random = u64::from_le_bytes(random_bytes().expect("random"));
    let run = format!("left-{random:016x}");
    let mut record = settled(&owner, &run);
    let profile = record[WORKER].as_str().expect("profile").to_owned();
    confine::ensure_profile(&profile).expect("profile");
    let packages = std::env::var_os("LOCALAPPDATA").expect("local folder");
    let folder = PathBuf::from(packages).join("Packages").join(&profile);
    assert!(folder.exists(), "the host made the profile");
    retire(&owner, &["alpha", &run]).expect("retirement");
    let kept = folder.exists();
    record["current_retirement"] = json!({"planned_paths":[]});
    // Runs without a profile are released as well.
    release_worker(&mut record).expect("absent profile");
    assert!(!kept, "the profile is gone");
}

/// ´test:unit:windows-retirement-refuses-a-living-or-unobservable-process´
#[test]
fn windows_retirement_refuses_a_living_or_unobservable_process() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let own = std::process::id();
    let stamp = launch_process_start(own).expect("own stamp");
    for role in ["launcher", "driver_entry", "helper_parent"] {
        let mut living = record.clone();
        living[format!("{role}_pid")] = json!(own);
        living[format!("{role}_start")] = json!(stamp);
        assert_refused(&owner, &living, &["alpha", RUN], "retire-busy");
        // The number zero names no process, so nothing shows its absence.
        let mut unseen = record.clone();
        unseen[format!("{role}_pid")] = json!(0);
        assert_refused(&owner, &unseen, &["alpha", RUN], "retire-uncertain");
        // Another process has the number now.
        living[format!("{role}_start")] = json!(1);
        store(&owner, RUN, &living);
        retire(&owner, &["alpha", RUN, "--dry-run"]).expect("reused number");
    }
}

/// ´test:unit:windows-retirement-refuses-a-unit-that-still-has-its-name´
#[test]
fn windows_retirement_refuses_a_unit_that_still_has_its_name() {
    let owner = Owner::new();
    let run = format!("unit-{}", std::process::id());
    let record = settled(&owner, &run);
    let words = ["alpha", run.as_str(), "--dry-run"];
    let name = job_name("alpha", &run).replace("attempt-1", "attempt-2");
    let unit = spawn(StartRecord {
        program: system_program("ping.exe"),
        arguments: ["-n", "120", "127.0.0.1"].map(Into::into).into(),
        environment: ["PATH", "SystemRoot"]
            .into_iter()
            .filter_map(|kept| Some((kept.into(), std::env::var_os(kept)?)))
            .collect(),
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Null,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: Some(name.clone()),
    })
    .expect("unit of a later attempt");
    let measured = payload_measure(&record).expect("measurement");
    assert_eq!(
        (&measured["state"], &measured["unit"]),
        (&json!("present"), &json!(name))
    );
    let error = retire(&owner, &words).expect_err("living unit");
    assert_eq!((error.status, error.kind), (2, "retire-busy"));
    assert!(unit.end(1, Duration::from_secs(30)).expect("end"));
    drop(unit);
    retire(&owner, &words).expect("ended unit");
}

/// ´test:unit:windows-retirement-names-the-unit-from-the-record´
#[test]
fn windows_retirement_names_the_unit_from_the_record() {
    let owner = Owner::new();
    let mut record = settled(&owner, RUN);
    assert_eq!(run_units(&record).expect("attempts").len(), 4);
    record["run_scope"] = json!({"unit":"superloop-lane-run-fixture"});
    assert_eq!(
        run_units(&record)
            .expect("enclosing unit")
            .last()
            .map(String::as_str),
        Some(r"Global\superloop-lane-run-fixture")
    );
    for unit in ["superloop-lane-run-", r"superloop-lane-run-a\b", "other"] {
        record["run_scope"] = json!({ "unit": unit });
        assert_refused(&owner, &record, &["alpha", RUN], "retire-uncertain");
    }
    record["run_scope"] = Value::Null;
    record["plan"]["confinement"]["job"] = json!(job_name("alpha", "other"));
    assert_refused(&owner, &record, &["alpha", RUN], "retire-uncertain");
}

/// ´test:unit:windows-retirement-reconciles-a-dead-driver´
#[test]
fn windows_retirement_reconciles_a_dead_driver() {
    let owner = Owner::new();
    let record = started(&owner, RUN);
    let next = retirement_reconciliation(&record, &owner.home).expect("dead driver");
    assert_eq!(next["phase"], "failed");
    assert_eq!(next["reconciliation"]["retirement"], "dead-driver");
    let payload = &next["reconciliation"]["reaping"]["container_payload"];
    assert_eq!(
        (&payload["state"], &payload["by"]),
        (&json!("absent"), &json!("run-unit"))
    );
    let done = retire(&owner, &["alpha", RUN]).expect("retirement");
    assert_eq!(done["retirement"]["journal"]["prior_phase"], "failed");

    // A finished driver keeps its reply for the settlement.
    let other = Owner::new();
    let mut ended = started(&other, RUN);
    ended["driver_end"] = json!({"state":"completed"});
    assert_refused(&other, &ended, &["alpha", RUN], "interrupted-settlement");
}

/// ´test:unit:windows-retirement-judgments-read-the-record-alone´
#[test]
fn windows_retirement_judgments_read_the_record_alone() {
    let fresh = json!({"phase":"preparing","helper_spawn_state":"not-started"});
    assert!(never_started_preparation(&fresh));
    assert!(proof::needed(&fresh));
    for (key, value) in [
        ("phase", json!("started")),
        ("helper_spawn_state", json!("starting")),
        ("driver_entry_pid", json!(7)),
        ("helper_parent_pid", json!(7)),
        ("helper_end", json!({"state":"completed"})),
    ] {
        let mut changed = fresh.clone();
        changed[key] = value;
        assert!(!never_started_preparation(&changed), "{key}");
    }
    let mut named = fresh;
    named["launcher_pid"] = json!(7);
    assert!(!proof::needed(&named));
    named["phase"] = json!("started");
    named["driver_entry_pid"] = json!(7);
    named["helper_parent_pid"] = json!(7);
    assert!(!proof::needed(&named));
    for key in STARTED_IDENTITIES {
        let mut lost = named.clone();
        lost[*key] = Value::Null;
        assert!(proof::needed(&lost), "{key}");
        lost["phase"] = json!("settled");
        assert!(!proof::needed(&lost), "{key}");
    }
}

/// ´test:unit:windows-retirement-takes-a-never-started-preparation´
#[test]
fn windows_retirement_takes_a_never_started_preparation() {
    let owner = Owner::new();
    unstarted(&owner);
    let saved = retire_preparation(&owner);
    assert_eq!(
        saved["reconciliation"]["retirement"],
        "never-started-preparation"
    );
    assert_eq!(saved["helper_end"], json!({"state":"not-started"}));
    assert_eq!(saved["driver_end"], json!({"state":"not-started"}));
    let identities = &saved["current_retirement"]["identities"];
    assert_eq!(identities["run_scope"]["state"], "absent");
    assert_eq!(identities["launcher"]["presence"], "absent");

    // The record names the home of its owner, so another owner needs one of its own.
    let other = Owner::new();
    let changed = living(&unstarted(&other), "launcher");
    assert_refused(&other, &changed, &["alpha", RUN], "retire-busy");
}

/// ´test:unit:windows-retirement-takes-a-preparation-with-an-ended-helper´
#[test]
fn windows_retirement_takes_a_preparation_with_an_ended_helper() {
    let owner = Owner::new();
    let record = preparing(&owner);
    assert!(record["run_scope"].is_null(), "no enclosing unit");
    let saved = retire_preparation(&owner);
    assert_eq!(saved["pre_driver_failure"], "driver-death");
    assert!(saved["reconciliation"]["retirement"].is_null());
    let identities = &saved["current_retirement"]["identities"];
    assert_eq!(identities["helper_parent"]["presence"], "absent");

    // The launcher ended between the record of its driver and the start of the worker.
    let other = Owner::new();
    let mut entered = preparing(&other);
    entered["driver_entry_pid"] = json!(DEAD_LOCK_PID);
    entered["driver_entry_start"] = json!(1);
    store(&other, RUN, &entered);
    let saved = retire_preparation(&other);
    let identities = &saved["current_retirement"]["identities"];
    assert_eq!(identities["driver"]["presence"], "absent");
}

/// ´test:unit:windows-retirement-keeps-a-preparation-it-cannot-judge´
#[test]
fn windows_retirement_keeps_a_preparation_it_cannot_judge() {
    let owner = Owner::new();
    let record = preparing(&owner);
    for role in ["launcher", "driver_entry", "helper_parent"] {
        let changed = living(&record, role);
        assert_refused(&owner, &changed, &["alpha", RUN], "retire-busy");
    }
    // The launcher ended before it could record the helper that it was starting.
    let mut unnamed = record;
    unnamed["helper_parent_pid"] = Value::Null;
    unnamed["helper_parent_start"] = Value::Null;
    unnamed["helper_spawn_state"] = json!("starting");
    let error = assert_refused(&owner, &unnamed, &["alpha", RUN], "retire-uncertain");
    assert!(error.detail.contains("helper has no recorded"), "{error}");
}

/// ´test:unit:windows-retirement-refuses-by-name-what-it-cannot-measure´
#[test]
fn windows_retirement_refuses_by_name_what_it_cannot_measure() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let digest = "a".repeat(64);
    for words in [
        &["alpha", RUN, "--confirm-missing-harvest-fields"][..],
        &["rewrite", "alpha", RUN, "--expect-digest", &digest],
    ] {
        assert_refused(&owner, &record, words, "host-unsupported");
    }
    let mut mail = record;
    mail["mail_birth"] = json!({"name":"worker"});
    let error = assert_refused(&owner, &mail, &["alpha", RUN], "host-unsupported");
    assert!(error.detail.contains("a mail store"), "{error}");

    let other = Owner::new();
    let mut lost = started(&other, RUN);
    for role in ["launcher", "driver_entry", "helper_parent"] {
        let mut changed = lost.clone();
        changed[format!("{role}_pid")] = Value::Null;
        changed[format!("{role}_start")] = Value::Null;
        let error = assert_refused(&other, &changed, &["alpha", RUN], "host-unsupported");
        assert!(error.detail.contains(PROCESS_TABLE), "{error}");
    }
    // A settled run is not measured again, but its launcher must have a name.
    lost["phase"] = json!("settled");
    lost["launcher_pid"] = Value::Null;
    lost["launcher_start"] = Value::Null;
    assert_refused(&other, &lost, &["alpha", RUN], "retire-uncertain");
}

/// ´test:unit:windows-retirement-admits-no-observer-of-another-host´
#[test]
fn windows_retirement_admits_no_observer_of_another_host() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let mut running = record.clone();
    running["observer_state"] = json!("running");
    let mut socket = record;
    socket["observer_end"]["socket"]["state"] = json!("removed");
    for changed in [running, socket] {
        assert_refused(&owner, &changed, &["alpha", RUN], "retire-uncertain");
    }
}

/// ´test:unit:windows-retirement-lease-is-found-and-free´
#[test]
fn windows_retirement_lease_is_found_and_free() {
    let owner = Owner::new();
    let record = settled(&owner, RUN);
    let lease = lock_run_preparation(&owner.runs, RUN, caller()).expect("lease");
    assert_refused(&owner, &record, &["alpha", RUN], "retire-busy");
    drop(lease);
    let mailbox = lock_mailbox(&owner.runs, RUN, caller()).expect("mailbox");
    assert_refused(&owner, &record, &["alpha", RUN, "--dry-run"], "retire-busy");
    drop(mailbox);
    retire(&owner, &["alpha", RUN, "--dry-run"]).expect("free locks");
    fs::remove_file(owner.runs.join(format!(".prepare-{RUN}.lock"))).expect("lost lease");
    assert_refused(&owner, &record, &["alpha", RUN], "retire-lease");
}

/// ´test:unit:windows-retirement-applies-only-the-previewed-record´
#[test]
fn windows_retirement_applies_only_the_previewed_record() {
    let owner = Owner::new();
    let mut record = settled(&owner, RUN);
    let preview = retire(&owner, &["alpha", RUN, "--dry-run"]).expect("preview");
    let digest = preview["preview_sha256"].as_str().expect("digest");
    record["active_round"] = json!("later");
    let words = ["alpha", RUN, "--expect-digest", digest];
    assert_refused(&owner, &record, &words, "retire-digest");
}

/// ´test:unit:windows-retirement-moves-only-the-planned-object´
#[test]
fn windows_retirement_moves_only_the_planned_object() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let first = file(root, "first", &private(), b"first");
    let second = file(root, "second", &private(), b"second");
    let plan = |path| {
        planned_retirement(path, RUN, 3)
            .expect("plan")
            .expect("pair")
    };
    assert_eq!(
        planned_retirement(&root.join("absent"), RUN, 3).expect("absent"),
        None
    );
    let journal = json!({"current_retirement":{"planned_paths":[plan(&first), plan(&second)]}});
    // The first object keeps its number under another name, so the new one differs.
    fs::rename(&second, root.join("elsewhere")).expect("moved away");
    file(root, "second", &private(), b"another");
    let error = apply_retirement_paths(&journal).expect_err("another object");
    assert_eq!((error.status, error.kind), (2, "launch-recover"));
    assert!(!first.exists(), "the first object was retired");
    assert_eq!(fs::read(&second).expect("kept"), b"another");

    // A repetition passes over the finished path and completes the rest.
    fs::remove_file(&second).expect("replacement");
    fs::rename(root.join("elsewhere"), &second).expect("planned object");
    assert_eq!(
        apply_retirement_paths(&journal).expect("completed").len(),
        2
    );
    assert!(!second.exists());

    let mut outside = journal;
    outside["current_retirement"]["planned_paths"][0]["target"] =
        json!(root.join("folder").join(".retired-x"));
    apply_retirement_paths(&outside).expect_err("another directory");
}

/// ´test:unit:windows-retirement-lists-and-moves-unreferenced-generations´
#[test]
fn windows_retirement_lists_and_moves_unreferenced_generations() {
    let owner = Owner::new();
    settled(&owner, RUN);
    let registry = crate::read_plan_registry(&owner.home).expect("registry");
    let row = registry.row("alpha", &owner.home).expect("row");
    let templates = templates_folder(&owner.home, &row).join("codex");
    // The settled run names the second digest.
    let (free, used) = ("a".repeat(64), "b".repeat(64));
    for digest in [&free, &used] {
        let template = templates.join(digest);
        fs::create_dir_all(&template).expect("template");
        let manifest = json!({"image_digest":format!("sha256:{digest}")});
        fs::write(template.join("manifest"), manifest.to_string()).expect("manifest");
        fs::create_dir_all(tool_folder::tool_folder(&owner.home, "alpha", digest))
            .expect("tool folder");
    }
    let words = ["alpha", "--generations", "--dry-run"];
    let preview = retire(&owner, &words).expect("preview");
    let candidates = &preview["candidates"];
    let tools = tool_folder::tool_folder(&owner.home, "alpha", &free);
    assert_eq!(
        candidates["images"],
        json!([{"image_digest":format!("sha256:{free}"),"tool_folder":tools}])
    );
    assert_eq!(candidates["templates"].as_array().map(Vec::len), Some(1));
    assert!(templates.join(&free).exists());

    let done = retire(&owner, &words[..2]).expect("retirement");
    assert_eq!(done["changed"], true);
    assert!(!templates.join(&free).exists());
    assert!(templates.join(&used).exists());
    assert!(tools.exists(), "a tool folder is only named");
}
