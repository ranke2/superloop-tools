use super::super::reaping::tests::{Owner, collect, held_unit};
use super::shared_tests::failed_record;
use super::*;
use crate::build::hex_digest;
use crate::engine::run_profile;
use crate::launch::RECORD_HOST;
use crate::pinned::fixtures::{file, folder, open_to_stranger, private, shared};

/// The failed round `work` of the run `r`, as its launcher left it.
fn failed(owner: &Owner) -> Value {
    let (plan, _) = crate::load_plan_for_record(&owner.home, "alpha", "r").expect("plan");
    let mut record = failed_record(0);
    record
        .as_object_mut()
        .expect("record")
        .retain(|key, _| key != "worker_uid");
    record["host"] = json!(RECORD_HOST);
    record["loop"] = json!("alpha");
    record["run"] = json!("r");
    record["worker_profile"] = json!(run_profile("alpha", "r").expect("profile"));
    record["plan"] = json!({"loop":"alpha","run":"r","backend":"codex",
        "home":plan.home,"driver_dir":plan.driver_dir});
    record
}

/// Give the failed round its own evidence, with the report's last words.
fn evidenced(owner: &Owner, end: &str) -> Value {
    let round = folder(&owner.runs, "r", &private());
    let step = folder(&round, "1-1-1-work", &private());
    let line = format!("RUN-REPORT lane=work {end} dir={}\n", step.display());
    file(&step, "run-report.txt", &private(), line.as_bytes());
    file(&step, ".event-start", &private(), b"0\n");
    file(
        &step,
        "events.jsonl",
        &private(),
        b"{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n",
    );
    let mut record = failed(owner);
    record["thread_id"] = json!("thread-1");
    record["mail"] = json!([]);
    record["rounds"][0]["driver_dir"] = json!(step);
    record["driver_end"]["successful"] = json!(end.starts_with("exit=0"));
    record
}

/// Retain a reply of the round and bind it to the run's own worker.
fn replied(owner: &Owner, record: &mut Value) {
    file(&owner.runs.join("r"), "reply-work.txt", &private(), b"done");
    record["mail_replies"] = json!([{"step":"work","worker_profile":record["worker_profile"],
        "bytes":4,"evidence_digest":hex_digest(b"done")}]);
}

fn attempt(owner: &Owner, words: &[&str]) -> Result<Value, LaneError> {
    let words = ["alpha", "r", "--round", "work"]
        .iter()
        .chain(words)
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let request = SettleRequest::parse(&words).expect("request");
    run_with_failure_report(&owner.home, &request, &mut |_| {
        panic!("no settlement leaves its report unsaved")
    })
}

fn settle(owner: &Owner, words: &[&str]) -> LaneError {
    attempt(owner, words).expect_err("no settlement")
}

/// Preview the record, apply the preview, and return the report and the settled record.
///
/// # Panics
/// Panics if the preview or a wrong digest writes, or if the settlement refuses.
fn apply(owner: &Owner, record: &Value) -> (Value, Value) {
    let before = owner.store(record);
    let preview = attempt(owner, &["--dry-run"]).expect("preview");
    let wrong = settle(owner, &["--expect-digest", &"0".repeat(64)]);
    assert_eq!((wrong.status, wrong.kind), (2, "settle-preview-refusal"));
    assert_eq!(owner.bytes(), before);
    let published = owner.runs.join(".report=r.json");
    assert!(!published.exists());

    let digest = preview["preview_sha256"].as_str().expect("digest");
    let report = attempt(owner, &["--expect-digest", digest]).expect("settlement");
    assert_eq!(report["phase"], "settled");
    assert_eq!(report["settlement"]["owner_role"], "owner");
    let bytes = std::fs::read(published).expect("published report");
    let published: Value = serde_json::from_slice(&bytes).expect("report");
    assert_eq!(
        published["interrupted_settlement"]["state"],
        "completed-settle-round"
    );
    let settled = serde_json::from_slice(&owner.bytes()).expect("record");
    (report, settled)
}

/// # Panics
/// Panics if a preview or a changing settlement refuses otherwise or touches the record.
fn assert_unchanged(owner: &Owner, record: &Value, kind: &str) -> LaneError {
    let before = owner.store(record);
    let digest = "0".repeat(64);
    let applied = settle(owner, &["--expect-digest", &digest]);
    let error = settle(owner, &["--dry-run"]);
    for refusal in [&applied, &error] {
        assert_eq!((refusal.status, refusal.kind), (2, kind), "{refusal}");
    }
    assert_eq!(owner.bytes(), before, "{kind}");
    error
}

/// ´test:unit:windows-settle-judges-the-recorded-state´
#[test]
fn windows_settle_judges_the_recorded_state() {
    let owner = Owner::new();
    let absent = settle(&owner, &["--dry-run"]);
    assert_eq!((absent.status, absent.kind), (2, "settle-record"));

    let mut settled = failed(&owner);
    settled["phase"] = json!("settled");
    settled["rounds"][0]["phase"] = json!("settled");
    assert_unchanged(&owner, &settled, "settle-state-refusal");

    let mut started = failed(&owner);
    started["phase"] = json!("started");
    started["rounds"][0]["phase"] = json!("running");
    assert_unchanged(&owner, &started, "settle-state-refusal");

    let mut living = failed(&owner);
    let own = std::process::id();
    living["driver_entry_pid"] = json!(own);
    living["driver_entry_start"] =
        json!(crate::launch::launch_process_start(own).expect("own stamp"));
    assert_unchanged(&owner, &living, "settle-live-refusal");

    let mut unseen = failed(&owner);
    unseen["driver_entry_pid"] = json!(0);
    assert_unchanged(&owner, &unseen, "settle-presence-refusal");

    let mut moved = failed(&owner);
    moved["plan"]["driver_dir"] = json!(owner.home.join("other"));
    assert_unchanged(&owner, &moved, "settle-record");
}

/// ´test:unit:windows-settle-completes-a-failed-round-with-its-reply´
#[test]
fn windows_settle_completes_a_failed_round_with_its_reply() {
    let owner = Owner::new();
    let mut record = evidenced(&owner, "exit=0 verdict=ok");
    replied(&owner, &mut record);
    let (report, settled) = apply(&owner, &record);
    assert_eq!(report["settlement"]["ended_by"], "by-report");
    assert_eq!(settled["phase"], "settled");
    assert_eq!(settled["readback_end"], "completed");
    let round = &settled["rounds"][0];
    assert_eq!(round["phase"], "settled");
    assert_eq!(round["reply"]["sha256"], hex_digest(b"done"));
    assert_eq!(round["settle_attempts"][0]["phase"], "complete");
    // A settled round is settled once.
    assert_unchanged(&owner, &settled, "settle-state-refusal");
}

/// ´test:unit:windows-settle-completes-a-failed-round-without-a-reply´
#[test]
fn windows_settle_completes_a_failed_round_without_a_reply() {
    for verdict in ["FAILED", "RATE-LIMITED"] {
        let owner = Owner::new();
        let mut record = evidenced(&owner, &format!("exit=1 verdict={verdict}"));
        let (_, settled) = apply(&owner, &record);
        assert_eq!(settled["phase"], "settled");
        let round = &settled["rounds"][0];
        assert_eq!(round["phase"], "failed");
        assert_eq!(
            round["thread"],
            json!({"id":"thread-1","provenance":"observed"})
        );
        // The recorded end of the driver must match its report.
        std::fs::remove_file(owner.runs.join(".report=r.json")).expect("report");
        record["driver_end"]["successful"] = json!(true);
        assert_unchanged(&owner, &record, "readback");
    }
}

/// ´test:unit:windows-settle-refuses-evidence-that-others-can-replace´
#[test]
fn windows_settle_refuses_evidence_that_others_can_replace() {
    let owner = Owner::new();
    let mut record = evidenced(&owner, "exit=0 verdict=ok");
    replied(&owner, &mut record);
    open_to_stranger(&owner.runs.join(r"r\1-1-1-work\run-report.txt"));
    assert_unchanged(&owner, &record, "round-directory");

    let owner = Owner::new();
    folder(&owner.runs, "r", &shared());
    assert_unchanged(&owner, &failed(&owner), "driver-dir");
}

/// ´test:unit:windows-settle-of-an-interrupted-run-needs-its-unit-gone´
#[test]
fn windows_settle_of_an_interrupted_run_needs_its_unit_gone() {
    let owner = Owner::new();
    let mut interrupted = evidenced(&owner, "exit=0 verdict=ok");
    replied(&owner, &mut interrupted);
    collect(&mut interrupted);

    let mut foreign = interrupted.clone();
    foreign["reaping_recovery"]["container_payload"]["by"] = json!("loop-and-run-label");
    assert_unchanged(&owner, &foreign, "run-reaping");

    let (holder, unit) = held_unit("settle");
    let mut held = interrupted.clone();
    held["run_scope"]["unit"] = json!(unit);
    held["reaping_recovery"]["unit"] = json!(unit);
    held["reaping_recovery"]["scope"] = held["run_scope"].clone();
    let error = assert_unchanged(&owner, &held, "settle-live-refusal");
    assert_eq!(error.detail, "run unit is still present");
    drop(holder);

    let (_, settled) = apply(&owner, &held);
    assert_eq!(settled["phase"], "settled");
    assert_eq!(settled["rounds"][0]["phase"], "settled");
}

/// The delivery names the retained bytes in every case, so the worker alone decides.
///
/// ´test:unit:windows-settle-refuses-a-reply-of-another-worker´
#[test]
fn windows_settle_refuses_a_reply_of_another_worker() {
    let owner = Owner::new();
    let (plan, _) = crate::load_plan_for_record(&owner.home, "alpha", "r").expect("plan");
    let round = folder(&owner.runs, "r", &private());
    assert_eq!(round, plan.driver_dir);
    file(&round, "reply-work.txt", &private(), b"done");
    let mut record = failed(&owner);
    let mut read = |profile: Value| {
        record["mail_replies"] = json!([{"step":"work","worker_profile":profile,
            "bytes":4,"evidence_digest":hex_digest(b"done")}]);
        owner.store(&record);
        settlement_readback(&plan, "alpha", "r", false, caller(), &record)
    };
    let other = run_profile("alpha", "s").expect("profile");
    for foreign in [json!(other), Value::Null] {
        assert_eq!(
            read(foreign).expect_err("reply").line(),
            "readback: verified reply worker identity differs from reservation"
        );
    }
    let own = run_profile("alpha", "r").expect("profile");
    let readback = read(json!(own)).expect("reply of the run's worker");
    assert_eq!(readback["worker_profile"], json!(own));
}

/// The reply is bound to the same foreign worker, so the comparison of both would pass.
///
/// ´test:unit:windows-settle-refuses-the-record-of-another-worker´
#[test]
fn windows_settle_refuses_the_record_of_another_worker() {
    let owner = Owner::new();
    let mut record = evidenced(&owner, "exit=0 verdict=ok");
    assert!(!worker_differs(&record));
    record["worker_profile"] = json!(run_profile("alpha", "s").expect("profile"));
    replied(&owner, &mut record);
    assert!(worker_differs(&record));
    // The reader of the record refuses first.
    assert_unchanged(&owner, &record, "uid-table");
    for field in ["worker_profile", "loop", "run"] {
        let mut unnamed = failed(&owner);
        unnamed[field] = Value::Null;
        assert!(worker_differs(&unnamed), "{field}");
    }
}

/// ´test:unit:windows-launch-report-names-settle-only-where-its-preview-passes´
#[test]
fn windows_launch_report_names_settle_only_where_its_preview_passes() {
    let owner = Owner::new();
    let record = evidenced(&owner, "exit=1 verdict=FAILED");
    let advised = |record: &Value| {
        let refusal = Err(LaneError::input("readback", "fixture"));
        super::super::report::settlement_result(&refusal, "alpha", "r", "work", record)
            .expect("settlement of the report")["next_command"]
            .clone()
    };
    owner.store(&record);
    assert_eq!(
        advised(&record),
        "settle alpha r --round work --dry-run",
        "{record}"
    );
    attempt(&owner, &["--dry-run"]).expect("advised preview");

    let reply = file(&owner.runs.join("r"), "reply-work.txt", &private(), b"done");
    assert_eq!(advised(&record), Value::Null);
    settle(&owner, &["--dry-run"]);
    std::fs::remove_file(reply).expect("reply");

    let mut unrecorded = record.clone();
    unrecorded["rounds"][0]["driver_dir"] = Value::Null;
    owner.store(&unrecorded);
    assert_eq!(advised(&unrecorded), Value::Null);
    settle(&owner, &["--dry-run"]);

    owner.store(&record);
    std::fs::remove_file(owner.runs.join(r"r\1-1-1-work\run-report.txt")).expect("report");
    assert_eq!(advised(&record), Value::Null);
    settle(&owner, &["--dry-run"]);
}

/// ´test:unit:windows-reply-absence-counts-every-entry-of-the-name´
#[test]
fn windows_reply_absence_counts_every_entry_of_the_name() {
    let fixture = tempfile::tempdir().expect("round");
    let held = HeldDir::open_root(fixture.path()).expect("held round");
    assert!(reply_absent(&held, "reply-work.txt").expect("absent"));
    std::fs::create_dir(fixture.path().join("reply-work.txt")).expect("folder");
    assert!(!reply_absent(&held, "reply-work.txt").expect("a folder has the name"));
}
