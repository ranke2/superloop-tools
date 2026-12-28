use std::fs;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::account::caller;
use crate::held::HeldDir;
use crate::plan::Plan;

#[cfg(windows)]
use crate::pinned::fixtures::{file, junction, open_to_stranger, private, shared};

use super::{MAX_LAUNCH_REPORT_BYTES, finish, finish_with_fallback, name, read_bound, round_dir};

/// A driver directory that no test opens.
#[cfg(unix)]
const RUN: &str = "/runs/R";
#[cfg(windows)]
const RUN: &str = "C:/runs/R";

fn first() -> Value {
    json!({"schema":1,"command":"launch","dry_run":false,"observe":false,"enforcing":true,"observed":null,"home":"/home/run","driver_dir":"/runs/R","round_dir":"/runs/R/first-dispatch","preparation":"ready","credential_publication":{"source_inode":42,"published_unix_ns":100},"driver_report":"RUN-REPORT lane=dispatch","settlement":{},"evidence":"driver directory outside home","wall_seconds":1.5})
}

fn resumed() -> Value {
    json!({"schema":1,"command":"launch","dry_run":false,"round":"review","round_dir":"/runs/R/first-dispatch","budget_seconds":3600,"letter":"review.md","letter_reconciliation":[],"thread_id":"thread","credential_publication":{"source_inode":42,"published_unix_ns":100},"driver_report":"RUN-REPORT lane=review","settlement":{},"wall_seconds":2.5})
}

/// # Panics
/// Panics only if the strict reader accepts absent or malformed publication evidence.
/// ´test:unit:launch-report-requires-measured-credential-publication´
#[test]
fn launch_report_requires_measured_credential_publication() {
    let (fixture, runs) = held();
    for (step, original) in [(None, first()), (Some("review"), resumed())] {
        let mut old = original.clone();
        old.as_object_mut()
            .expect("report")
            .remove("credential_publication");
        replace(&fixture, step, old.to_string().as_bytes());
        let error = read_bound(&runs, "R", step, caller()).expect_err("old report");
        assert_eq!(error.kind, "read-launch-report");
        assert!(error.detail.contains("credential_publication is absent"));
        assert!(
            error
                .detail
                .contains("rewrite-launch-reports LOOP --dry-run")
        );
        for evidence in [
            json!(null),
            json!({"source_inode":42}),
            json!({"source_inode":0,"published_unix_ns":100}),
            json!({"source_inode":42,"published_unix_ns":"100"}),
            json!({"source_inode":42,"published_unix_ns":100,"extra":true}),
        ] {
            let mut invalid = original.clone();
            invalid["credential_publication"] = evidence;
            replace(&fixture, step, invalid.to_string().as_bytes());
            assert_eq!(
                read_bound(&runs, "R", step, caller())
                    .expect_err("malformed publication")
                    .kind,
                "read-launch-report"
            );
        }
    }
}

#[cfg(unix)]
fn held() -> (tempfile::TempDir, HeldDir) {
    let fixture = tempfile::tempdir().expect("runs root");
    let runs = File::open(fixture.path()).expect("held runs root").into();
    (fixture, runs)
}

#[cfg(windows)]
fn held() -> (tempfile::TempDir, HeldDir) {
    let fixture = tempfile::tempdir().expect("runs root");
    let runs = HeldDir::open_root(fixture.path()).expect("held runs root");
    (fixture, runs)
}

/// # Panics
/// Panics only if the explicit conversion invents measurements or admits a malformed marker.
/// ´test:unit:launch-report-rewrite-keeps-unmeasured-evidence-distinct´
#[test]
fn launch_report_rewrite_keeps_unmeasured_evidence_distinct() {
    let (fixture, runs) = held();
    for (step, mut old) in [(None, first()), (Some("review"), resumed())] {
        old.as_object_mut()
            .expect("report object")
            .remove("credential_publication");
        let after = super::converted_report(&old, step)
            .expect("known predecessor")
            .expect("conversion");
        replace(&fixture, step, after.to_string().as_bytes());
        assert_eq!(
            read_bound(&runs, "R", step, caller()).expect("strict rewritten reader"),
            after
        );
        assert!(
            super::converted_report(&after, step)
                .expect("repeat conversion")
                .is_none()
        );
        let record = json!({"rounds":[{"credential_publication":after["credential_publication"]}]});
        assert!(super::credential_publication(&record).is_err());
        let mut invalid = after;
        invalid["credential_publication"]["reason"] = json!("unknown");
        assert!(super::converted_report(&invalid, step).is_err());
        invalid["credential_publication"] = json!({"state":"unmeasured","reason":"written before publication evidence existed","source_inode":42,"published_unix_ns":null});
        assert!(super::converted_report(&invalid, step).is_err());
    }
}

/// Write a report whose access rule names the owner alone in place of an earlier one.
#[cfg(windows)]
fn replace(fixture: &tempfile::TempDir, step: Option<&str>, bytes: &[u8]) {
    let name = name("R", step).expect("report name");
    match fs::remove_file(fixture.path().join(&name)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => panic!("{error}"),
        _ => {}
    }
    file(fixture.path(), &name, &private(), bytes);
}

#[cfg(unix)]
fn replace(fixture: &tempfile::TempDir, step: Option<&str>, bytes: &[u8]) {
    let path = fixture.path().join(name("R", step).expect("report name"));
    fs::write(&path, bytes).expect("replace report");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("private report mode");
}

/// ´test:unit:launch-report-is-durable-before-return-and-rounds-retain-their-own-bytes´
#[test]
fn launch_report_is_durable_before_return_and_rounds_retain_their_own_bytes() {
    let (fixture, runs) = held();
    let first = first();
    let returned = finish(&runs, "R", None, first.clone()).expect("first return");
    let first_path = fixture.path().join(name("R", None).expect("first name"));
    assert_eq!(
        fs::read(&first_path).expect("first persisted before return"),
        returned.to_string().as_bytes()
    );
    assert_eq!(
        read_bound(&runs, "R", None, caller()).expect("first reader"),
        returned
    );
    let returned_round = finish(&runs, "R", Some("review"), resumed()).expect("round return");
    let round_path = fixture
        .path()
        .join(name("R", Some("review")).expect("round name"));
    assert_eq!(
        fs::read(&round_path).expect("round persisted before return"),
        returned_round.to_string().as_bytes()
    );
    assert_eq!(
        fs::read(&first_path).expect("first retained"),
        first.to_string().as_bytes()
    );
    assert_eq!(
        read_bound(&runs, "R", Some("review"), caller()).expect("round reader"),
        returned_round
    );
}

/// ´test:unit:launch-report-round-directory-matches-recorded-rows-after-readback´
#[test]
fn launch_report_round_directory_matches_recorded_rows_after_readback() {
    let (_fixture, runs) = held();
    let plan = Plan {
        home: "/home/run".into(),
        driver_dir: RUN.into(),
        letter: PathBuf::default(),
        document: json!({}),
    };
    let record = json!({"rounds":[
        {"step":"dispatch","phase":"settled","driver_dir":format!("{RUN}/first-dispatch")},
        {"step":"review","phase":"settled","driver_dir":format!("{RUN}/later-review")}
    ]});
    assert_ne!(
        record["rounds"][0]["driver_dir"],
        record["rounds"][1]["driver_dir"]
    );
    let mut first_report = first();
    first_report["round_dir"] =
        json!(round_dir(&plan, &record, Some("dispatch")).expect("first directory"));
    let mut resumed_report = resumed();
    resumed_report["round_dir"] =
        json!(round_dir(&plan, &record, Some("review")).expect("resumed directory"));
    finish(&runs, "R", None, first_report).expect("first report");
    finish(&runs, "R", Some("review"), resumed_report).expect("resumed report");
    let owner = caller();
    for (step, index) in [(None, 0), (Some("review"), 1)] {
        let readback = read_bound(&runs, "R", step, owner).expect("strict readback");
        assert_eq!(readback["round_dir"], record["rounds"][index]["driver_dir"]);
        if step.is_none() {
            assert_eq!(readback["driver_dir"], "/runs/R");
        }
    }
}

/// ´test:unit:launch-report-reader-refuses-unknown-missing-and-wrong-round-keys´
#[test]
fn launch_report_reader_refuses_unknown_missing_and_wrong_round_keys() {
    let (fixture, runs) = held();
    let owner = caller();
    let mut first_report = first();
    first_report["surprise"] = json!(true);
    replace(&fixture, None, first_report.to_string().as_bytes());
    let error = read_bound(&runs, "R", None, owner).expect_err("extra key refused");
    assert_eq!(error.kind, "read-launch-report");
    assert!(error.line().contains(".report=R.json"));
    first_report
        .as_object_mut()
        .expect("object")
        .remove("surprise");
    first_report
        .as_object_mut()
        .expect("object")
        .remove("settlement");
    replace(&fixture, None, first_report.to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", None, owner)
            .expect_err("missing key refused")
            .kind,
        "read-launch-report"
    );
    let mut missing_round_dir = first();
    missing_round_dir
        .as_object_mut()
        .expect("object")
        .remove("round_dir");
    replace(&fixture, None, missing_round_dir.to_string().as_bytes());
    let error = read_bound(&runs, "R", None, owner).expect_err("missing round_dir refused");
    assert_eq!(error.kind, "read-launch-report");
    assert!(error.detail.contains("round_dir is absent"));
    let mut round = resumed();
    round["round"] = json!("other");
    replace(&fixture, Some("review"), round.to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", Some("review"), owner)
            .expect_err("wrong step refused")
            .kind,
        "read-launch-report"
    );
    replace(&fixture, Some("review"), first().to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", Some("review"), owner)
            .expect_err("first shape refused for round")
            .kind,
        "read-launch-report"
    );
}

/// ´test:unit:launch-report-reader-refuses-oversize-garble-and-missing-file-by-name´
#[test]
fn launch_report_reader_refuses_oversize_garble_and_missing_file_by_name() {
    let (fixture, runs) = held();
    let owner = caller();
    let missing = read_bound(&runs, "R", None, owner).expect_err("missing report refused");
    assert!(missing.line().contains(".report=R.json"));
    replace(&fixture, None, b"{garbled");
    let garbled = read_bound(&runs, "R", None, owner).expect_err("garbled report refused");
    assert!(garbled.line().contains(".report=R.json"));
    replace(
        &fixture,
        None,
        &vec![b'x'; usize::try_from(MAX_LAUNCH_REPORT_BYTES + 1).expect("bound fits usize")],
    );
    let oversized = read_bound(&runs, "R", None, owner).expect_err("oversized report refused");
    assert!(oversized.line().contains(".report=R.json"));
}

/// ´test:unit:launch-report-names-distinguish-hyphenated-run-from-resumed-step´
#[test]
fn launch_report_names_distinguish_hyphenated_run_from_resumed_step() {
    let (_fixture, runs) = held();
    let round = resumed();
    let launch = first();
    finish(&runs, "R", Some("review"), round.clone()).expect("resumed report");
    finish(&runs, "R-review", None, launch.clone()).expect("other launch report");
    let owner = caller();
    assert_eq!(
        read_bound(&runs, "R", Some("review"), owner).expect("resumed readback"),
        round
    );
    assert_eq!(
        read_bound(&runs, "R-review", None, owner).expect("launch readback"),
        launch
    );
    assert_ne!(
        name("R", Some("review")).expect("round name"),
        name("R-review", None).expect("launch name")
    );
    assert_ne!(
        name("report-R.json", None).expect("identity collision name"),
        ".launch-report-R.json"
    );
}

/// ´test:unit:launch-report-reader-refuses-wrong-owner-mode-and-link-count´
#[cfg(unix)]
#[test]
fn launch_report_reader_refuses_wrong_owner_mode_and_link_count() {
    let (fixture, runs) = held();
    let owner = caller();
    let path = fixture.path().join(name("R", None).expect("report name"));
    finish(&runs, "R", None, first()).expect("report file");
    assert_eq!(
        read_bound(&runs, "R", None, owner + 1)
            .expect_err("wrong owner")
            .kind,
        "read-launch-report"
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("public mode");
    assert_eq!(
        read_bound(&runs, "R", None, owner)
            .expect_err("public mode")
            .kind,
        "read-launch-report"
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private mode");
    fs::hard_link(&path, fixture.path().join("other-link")).expect("second link");
    assert_eq!(
        read_bound(&runs, "R", None, owner)
            .expect_err("hard link")
            .kind,
        "read-launch-report"
    );
}

/// ´test:unit:interrupted-settlement-report-has-its-own-strict-shape´
#[test]
fn interrupted_settlement_report_has_its_own_strict_shape() {
    let (fixture, runs) = held();
    let launch_recovery = json!({"state":"completed-interrupted-settlement","phase":"settled","ended_by":"by-report","attempt_evidence":{"state":"complete","attempts":[{"attempt":1,"status":0,"removal":"removed","error_free":true,"capacity_evidence":false}],"container_absence_checked":false},"observer_socket":{"state":"not-applicable"}});
    let report = json!({"schema":1,"command":"launch","dry_run":false,"interrupted_settlement":launch_recovery,"home":"/home/run","driver_dir":"/runs/R","round_dir":"/runs/R/first-dispatch","wall_seconds":1.0});
    finish(&runs, "R", None, report.clone()).expect("recovery report");
    let owner = caller();
    assert_eq!(
        read_bound(&runs, "R", None, owner).expect("recovery readback"),
        report
    );
    let mut failed_launch = report.clone();
    failed_launch["interrupted_settlement"]["phase"] = json!("failed");
    failed_launch["interrupted_settlement"]["ended_by"] = Value::Null;
    failed_launch["interrupted_settlement"]["attempt_evidence"]["state"] =
        json!("absence-confirmed-with-missing-evidence");
    failed_launch["interrupted_settlement"]["attempt_evidence"]["attempts"] = json!([]);
    failed_launch["interrupted_settlement"]["attempt_evidence"]["container_absence_checked"] =
        json!(true);
    replace(&fixture, None, failed_launch.to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", None, owner).expect("failed launch recovery readback"),
        failed_launch
    );
    let mut extra = report.clone();
    extra["extra"] = json!(true);
    replace(&fixture, None, extra.to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", None, owner)
            .expect_err("unknown key")
            .kind,
        "read-launch-report"
    );
    let settle_recovery = json!({"state":"completed-settle-round","preview_sha256":"a".repeat(64),"phase":"complete","detail":null});
    let resumed_recovery = json!({"schema":1,"command":"launch","dry_run":false,"interrupted_settlement":settle_recovery,"home":"/home/run","driver_dir":"/runs/R","round_dir":"/runs/R/first-dispatch","wall_seconds":2.0});
    finish(&runs, "R", Some("review"), resumed_recovery.clone()).expect("resumed recovery report");
    assert_eq!(
        read_bound(&runs, "R", Some("review"), owner).expect("resumed recovery readback"),
        resumed_recovery
    );
    let mut extra = resumed_recovery.clone();
    extra["round"] = json!("review");
    replace(&fixture, Some("review"), extra.to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", Some("review"), owner)
            .expect_err("extra resumed recovery key")
            .kind,
        "read-launch-report"
    );
    let mut false_launch = report;
    false_launch["interrupted_settlement"]["attempt_evidence"] =
        json!({"preview_sha256":"a".repeat(64),"phase":"complete","detail":null});
    replace(&fixture, None, false_launch.to_string().as_bytes());
    assert_eq!(
        read_bound(&runs, "R", None, owner)
            .expect_err("settle journal cannot pass as launch attempt evidence")
            .kind,
        "read-launch-report"
    );
    let mut false_settle = resumed_recovery;
    false_settle["interrupted_settlement"]["attempt_evidence"] =
        json!({"state":"complete","attempts":[],"container_absence_checked":false});
    replace(
        &fixture,
        Some("review"),
        false_settle.to_string().as_bytes(),
    );
    assert_eq!(
        read_bound(&runs, "R", Some("review"), owner)
            .expect_err("launch attempt evidence cannot pass as settle journal")
            .kind,
        "read-launch-report"
    );
}

/// ´test:unit:occupied-valid-report-refuses-replacement-and-delivers-unsaved-value´
#[test]
fn occupied_valid_report_refuses_replacement_and_delivers_unsaved_value() {
    let (fixture, runs) = held();
    let first = first();
    finish(&runs, "R", None, first.clone()).expect("first publication");
    let path = fixture.path().join(name("R", None).expect("first name"));
    let bytes = fs::read(&path).expect("first bytes");
    let mut later = first.clone();
    later["driver_report"] = json!("later report");
    let mut delivered = None;
    let error = finish_with_fallback(&runs, "R", None, later.clone(), &mut |report| {
        delivered = Some(report.clone());
    })
    .expect_err("occupied report refuses publication");
    assert_eq!(error.kind, "launch-report");
    assert!(error.line().contains(".report=R.json"));
    assert_eq!(delivered, Some(later));
    assert_eq!(fs::read(path).expect("first bytes retained"), bytes);
    assert_eq!(
        read_bound(&runs, "R", None, caller()).expect("first readback"),
        first
    );
}

/// ´test:unit:publication-refusal-delivers-unsaved-report-before-returning-refusal´
#[test]
fn publication_refusal_delivers_unsaved_report_before_returning_refusal() {
    let (fixture, runs) = held();
    replace(&fixture, None, b"{garbled");
    let report = first();
    let mut delivered = None;
    let error = finish_with_fallback(&runs, "R", None, report.clone(), &mut |value| {
        delivered = Some(value.clone());
    })
    .expect_err("occupied report refuses publication");
    assert_eq!(error.kind, "launch-report");
    assert_eq!(delivered, Some(report));
}

/// ´test:unit:failed-report-archive-refuses-a-replaced-inode-with-equal-bytes´
#[test]
fn failed_report_archive_refuses_a_replaced_inode_with_equal_bytes() {
    let (fixture, runs) = held();
    finish(&runs, "R", None, first()).expect("report");
    let (held, preview, bytes) = super::archive_source(&runs, "R", None).expect("archive source");
    let source = fixture.path().join(name("R", None).expect("name"));
    fs::remove_file(&source).expect("remove name");
    replace(&fixture, None, &bytes);
    let error = super::rename_archive(&runs, &held, &preview).expect_err("replacement");
    assert_eq!(error.kind, "launch-report");
    assert_eq!(error.detail, "failed recovery report identity changed");
    assert_eq!(fs::read(source).expect("replacement retained"), bytes);
    assert!(
        !fixture
            .path()
            .join(preview["target"].as_str().expect("target"))
            .exists()
    );
}

fn refused_record(step: &str) -> Value {
    json!({"phase":"failed","active_round":step,"mail_replies":[],
        "driver_entry_pid":3001,"driver_entry_start":1,
        "driver_end":{"state":"completed"},"helper_end":{"state":"completed"},
        "observation_end":"completed","observer_state":"not-started",
        "observer_end":{"state":"not-started","socket":{"state":"not-applicable"}},
        "settlement_uncertain":false,
        "reaping":{"state":"verified-empty","container_payload":{"state":"absent"}},
        "rounds":[{"step":step,"phase":"failed","reply":null,
            "settlement_error":format!("readback: {}", super::super::steering::MISSING_REPLY_BINDING)}]})
}

/// # Panics
/// Panics only if refusal reports lose their cause, remedy, or bounded reader admission.
/// ´test:unit:launch-readback-refusal-report-retains-cause-and-remedy´
#[cfg(unix)]
#[test]
fn launch_readback_refusal_report_retains_cause_and_remedy() {
    let (fixture, runs) = held();
    for (step, mut report) in [(None, first()), (Some("review"), resumed())] {
        let active = step.unwrap_or("dispatch");
        let error = crate::error::LaneError::operation(
            "settle-evidence",
            super::super::steering::MISSING_REPLY_BINDING,
        );
        let line = error.line();
        report["settlement"] =
            super::settlement_result(&Err(error), "alpha", "R", active, &refused_record(active))
                .expect("refusal report");
        if step.is_some() {
            report["thread_id"] = Value::Null;
        }
        replace(&fixture, step, report.to_string().as_bytes());
        let read = read_bound(&runs, "R", step, caller()).expect("read refusal");
        assert_eq!(read, report);
        assert_eq!(read["settlement"]["state"], "refused");
        assert_eq!(read["settlement"]["detail"], line);
        assert_eq!(
            read["settlement"]["next_command"],
            format!("bind-reply alpha R --step {active} --delivery UTC_INSTANT"),
            "report retains the released binding action"
        );
        let terminal = super::reported_refusal(
            crate::error::LaneError::operation("settle-evidence", "original refusal"),
            &read,
            fixture.path(),
            "alpha",
            "R",
            step,
        );
        assert_eq!(terminal.status, 1);
        assert!(terminal.detail.starts_with("original refusal;"));
        assert!(terminal.detail.contains("launch report:"));
        assert!(terminal.detail.contains("This refusal removed no letter from the loop inbox; any delivered reply remains unverified"),
            "does not assume delivery when the inbox has no letter");
        let printed = format!("{} wall_seconds=0.125000", terminal.line());
        let tail = printed
            .split_once("; next command: ")
            .expect("command marker")
            .1;
        let mut command = serde_json::Deserializer::from_str(tail).into_iter::<String>();
        assert_eq!(
            command
                .next()
                .expect("command value")
                .expect("self-delimited JSON command"),
            if step.is_some() {
                "superloop-lane read-launch-report alpha R --round review"
            } else {
                "superloop-lane read-launch-report alpha R"
            }
        );
        assert_eq!(&tail[command.byte_offset()..], " wall_seconds=0.125000");
        writeln!(
            std::io::stdout().lock(),
            "REPORT-OWNER-{active} {}",
            read["settlement"]
        )
        .expect("report evidence");
        writeln!(
            std::io::stdout().lock(),
            "TERMINAL-OWNER-{active} {printed}"
        )
        .expect("terminal evidence");
    }
}

/// # Panics
/// Panics only if binding advice promises settlement that the saved observer refuses.
/// ´test:unit:launch-binding-advice-withholds-unadmitted-settlement´
#[cfg(unix)]
#[test]
fn launch_binding_advice_withholds_unadmitted_settlement() {
    let mut record = refused_record("dispatch");
    record["observer_state"] = json!("failed");
    record["observer_end"] = json!({"state":"failed","socket":{"state":"uncertain"}});
    assert!(super::super::settle::recovery_record_basis(&record, "dispatch").is_err());
    let result = super::settlement_result(
        &Err(crate::error::LaneError::input("readback", "binding absent")),
        "alpha",
        "R",
        "dispatch",
        &record,
    )
    .expect("binding remedy");
    assert_eq!(
        result["next_command"],
        "bind-reply alpha R --step dispatch --delivery UTC_INSTANT"
    );
    let guidance = result["guidance"].as_str().expect("guidance");
    assert!(guidance.contains("the report's next_command"));
    assert!(guidance.contains("does not currently admit a settlement preview"));
    assert!(!guidance.contains("preview settlement with superloop-lane settle"));
    assert_eq!(
        result["recorded_cause"],
        record["rounds"][0]["settlement_error"]
    );
    writeln!(std::io::stdout().lock(), "BIND-OBSERVER-REPORT {result}")
        .expect("binding report evidence");

    record["reply_candidate_observation"] = json!({
        "window":{"start_utc":"2026-01-01T00:00:00.000Z","end_utc":"2026-01-01T00:00:01.000Z"},
        "candidate_count":0,"candidate_deliveries":[]
    });
    let observed = super::settlement_result(
        &Err(crate::error::LaneError::input("readback", "binding absent")),
        "alpha",
        "R",
        "dispatch",
        &record,
    )
    .expect("zero-candidate refusal");
    assert_eq!(observed["candidate_count"], 0);
    assert_eq!(
        observed["candidate_commands"]
            .as_array()
            .expect("commands")
            .len(),
        0
    );
    let guidance = observed["guidance"].as_str().expect("guidance");
    assert!(guidance.contains("found 0 candidate(s)"));
    assert!(guidance.contains("read the box's outbox report by hand"));
    assert!(guidance.contains("does not currently admit a settlement preview"));
    assert!(!guidance.contains("preview null-readback recovery with"));
    writeln!(
        std::io::stdout().lock(),
        "BIND-OBSERVER-ZERO-REPORT {observed}"
    )
    .expect("zero-candidate report evidence");
}

/// # Panics
/// Panics only if another readback refusal loses its admitted settle preview.
/// ´test:unit:launch-nonbinding-refusal-prescribes-settle-preview´
#[cfg(unix)]
#[test]
fn launch_nonbinding_refusal_prescribes_settle_preview() {
    let mut record = refused_record("review");
    record["rounds"][0]["settlement_error"] = json!("readback: reply custody differs");
    record["reply_candidate_observation"] = json!({
        "window":{"start_utc":"2026-01-01T00:00:00.000Z","end_utc":"2026-01-01T00:00:01.000Z"},
        "candidate_count":1,"candidate_deliveries":["2026-01-01T00:00:00.500Z"]
    });
    assert!(super::super::settle::recovery_record_basis(&record, "review").is_ok());
    let result = super::settlement_result(
        &Err(crate::error::LaneError::input(
            "readback",
            "reply custody differs",
        )),
        "alpha",
        "R",
        "review",
        &record,
    )
    .expect("settlement remedy");
    assert_eq!(
        result["next_command"],
        "settle alpha R --round review --dry-run"
    );
    assert_eq!(result["recorded_cause"], "readback: reply custody differs");
    assert!(result["candidate_count"].is_null());
    assert_eq!(
        result["candidate_commands"]
            .as_array()
            .expect("commands")
            .len(),
        0
    );
    assert!(result["guidance"].as_str().expect("guidance").contains(
        "preview settlement with superloop-lane settle alpha R --round review --dry-run"
    ));
    writeln!(std::io::stdout().lock(), "SETTLE-REPORT {result}")
        .expect("settlement report evidence");
}

/// # Panics
/// Panics only if stale in-memory readback errors prescribe an inadmissible binding.
/// ´test:unit:launch-refusal-advice-follows-recorded-admission´
#[cfg(unix)]
#[test]
fn launch_refusal_advice_follows_recorded_admission() {
    for step in ["dispatch", "review"] {
        let mut record = refused_record(step);
        record["rounds"][0]["settlement_error"] = json!("run-reaping: worker absence is uncertain");
        record["reaping"] = json!({"state":"failed","container_payload":{"state":"unknown"}});
        assert!(super::super::settle::recovery_record_basis(&record, step).is_err());
        let result = super::settlement_result(
            &Err(crate::error::LaneError::input(
                "readback",
                super::super::steering::MISSING_REPLY_BINDING,
            )),
            "alpha",
            "R",
            step,
            &record,
        )
        .expect("report keeps both causes");
        assert!(
            result["next_command"].is_null(),
            "reaping supersedes binding admission"
        );
        assert_eq!(
            result["recorded_cause"],
            record["rounds"][0]["settlement_error"]
        );
        assert!(
            result["detail"]
                .as_str()
                .expect("original refusal")
                .contains("reply has no verified mail binding")
        );
        assert!(
            !result["guidance"]
                .as_str()
                .expect("guidance")
                .contains("bind-reply")
        );
        assert!(
            result["guidance"]
                .as_str()
                .expect("guidance")
                .contains("admits neither late reply binding nor a settlement preview")
        );
        writeln!(std::io::stdout().lock(), "REAPING-REPORT-{step} {result}")
            .expect("reaping evidence");
    }
}

/// On Linux the first record admits `bind-reply`, which this host refuses. Its round has no
/// directory, so `settle` would refuse it. The second one admits `settle` until a reply
/// lies in the run directory, and the third one neither.
///
/// # Panics
/// Panics if the advice names a command that this host refuses, or loses the cause.
/// ´test:unit:windows-launch-refusal-prescribes-no-refused-command´
#[cfg(windows)]
#[test]
fn windows_launch_refusal_prescribes_no_refused_command() {
    let (fixture, _runs) = held();
    file(fixture.path(), "run-report.txt", &private(), b"");
    let unbound = refused_record("dispatch");
    let mut differing = refused_record("dispatch");
    differing["plan"] = json!({"driver_dir":fixture.path()});
    differing["rounds"][0]["driver_dir"] = json!(fixture.path());
    differing["rounds"][0]["settlement_error"] = json!("readback: reply custody differs");
    let mut unreaped = differing.clone();
    unreaped["reaping"] = json!({"state":"failed","container_payload":{"state":"unknown"}});
    let answered = tempfile::tempdir().expect("run directory");
    file(answered.path(), "reply-dispatch.txt", &private(), b"done");
    let mut replied = differing.clone();
    replied["plan"]["driver_dir"] = json!(answered.path());
    for (record, next, guidance) in [
        (&unbound, Value::Null, "no recovery command"),
        (
            &differing,
            json!("settle alpha R --round dispatch --dry-run"),
            "preview its settlement",
        ),
        (&unreaped, Value::Null, "no recovery command"),
        (&replied, Value::Null, "no recovery command"),
    ] {
        let error = crate::error::LaneError::input(
            "readback",
            super::super::steering::MISSING_REPLY_BINDING,
        );
        let mut result = super::settlement_result(&Err(error), "alpha", "R", "dispatch", record)
            .expect("refusal report");
        let advice = result["guidance"].take();
        assert!(
            advice.as_str().expect("guidance").contains(guidance),
            "{advice}"
        );
        assert_eq!(
            result,
            json!({
                "state":"refused",
                "detail":"readback: reply has no verified mail binding, and this host keeps no mail store that gives one",
                "run_phase":"failed", "round_phase":"failed", "next_command":next,
                "recorded_cause":record["rounds"][0]["settlement_error"], "guidance":null,
                "window":null, "candidate_count":null, "candidate_deliveries":[],
                "candidate_commands":[], "candidate_scan_error":null,
            })
        );
    }
}

/// ´test:unit:windows-launch-report-reader-refuses-other-rules-links-and-second-names´
#[cfg(windows)]
#[test]
fn windows_launch_report_reader_refuses_other_rules_links_and_second_names() {
    let (fixture, runs) = held();
    let filename = name("R", None).expect("report name");
    let path = fixture.path().join(&filename);
    let bytes = first().to_string();
    let read =
        || read_bound(&runs, "R", None, caller()).map_err(|error| (error.status, error.kind));
    let refused = (2, "read-launch-report");

    let made = file(fixture.path(), &filename, &shared(), bytes.as_bytes());
    assert_eq!(read().expect_err("a second reader"), refused);
    fs::remove_file(&made).expect("remove shared report");

    file(fixture.path(), &filename, &private(), bytes.as_bytes());
    assert_eq!(read().expect("the owner's report"), first());
    open_to_stranger(&path);
    assert_eq!(read().expect_err("a foreign writer"), refused);

    replace(&fixture, None, bytes.as_bytes());
    let second = fixture.path().join("second-name");
    fs::hard_link(&path, &second).expect("second name");
    assert_eq!(read().expect_err("two names"), refused);
    fs::remove_file(second).expect("remove second name");
    read().expect("one name again");

    fs::remove_file(&path).expect("remove report");
    let elsewhere = tempfile::tempdir().expect("link target");
    junction(&path, elsewhere.path());
    assert_eq!(read().expect_err("a link"), refused);
    // A link occupies the name for a publication as well.
    let error = finish(&runs, "R", None, first()).expect_err("occupied by a link");
    assert_eq!(error.kind, "launch-report");
}

/// ´test:unit:windows-report-publication-leaves-no-temporary-file´
#[cfg(windows)]
#[test]
fn windows_report_publication_leaves_no_temporary_file() {
    let (fixture, runs) = held();
    let filename = name("R", None).expect("report name");
    finish(&runs, "R", None, first()).expect("report");
    let error = super::place_new_report(&runs, ".report-tmp=1-1.tmp", &filename, b"{}")
        .expect_err("occupied at the rename");
    assert_eq!(error.kind, "launch-report");
    assert_eq!(
        read_bound(&runs, "R", None, caller()).expect("first report"),
        first()
    );
    let names = fs::read_dir(fixture.path())
        .expect("runs root")
        .map(|entry| entry.expect("entry").file_name())
        .collect::<Vec<_>>();
    assert_eq!(names, [std::ffi::OsString::from(filename)]);
}

/// ´test:unit:windows-report-rewrite-replaces-only-the-opened-file´
#[cfg(windows)]
#[test]
fn windows_report_rewrite_replaces_only_the_opened_file() {
    let (fixture, runs) = held();
    let filename = name("R", None).expect("report name");
    let mut old = first();
    old.as_object_mut()
        .expect("report")
        .remove("credential_publication");
    replace(&fixture, None, old.to_string().as_bytes());
    let after = super::converted_report(&old, None)
        .expect("known predecessor")
        .expect("conversion");
    let (opened, _, _) = super::read_named(&runs, &filename, caller()).expect("old report");
    replace(&fixture, None, old.to_string().as_bytes());
    super::replace_report(&runs, &filename, &opened, &after).expect_err("another file");
    assert_eq!(
        fs::read(fixture.path().join(&filename)).expect("kept report"),
        old.to_string().as_bytes()
    );
    let (opened, _, _) = super::read_named(&runs, &filename, caller()).expect("old report");
    super::replace_report(&runs, &filename, &opened, &after).expect("replacement");
    assert_eq!(
        read_bound(&runs, "R", None, caller()).expect("rewritten report"),
        after
    );
}

/// ´test:unit:windows-report-inventory-follows-retired-records-that-name-themselves´
#[cfg(windows)]
#[test]
fn windows_report_inventory_follows_retired_records_that_name_themselves() {
    let (fixture, runs) = held();
    let inventory = || super::report_inventory(&runs, fixture.path(), "alpha", caller());
    replace(&fixture, Some("review"), b"{}");
    assert_eq!(
        inventory().expect("one report").into_values().next(),
        Some(("R".to_owned(), Some("review".to_owned())))
    );
    let root = fixture.path();
    let archive = root.join(".retired-R-20-1-2");
    let record = |target: &std::path::Path| {
        json!({"schema": 1, "loop": "alpha", "run": "R", "phase": "retired",
        "current_retirement": {
            "reservation_path": {"target": target},
            "planned_paths": [{"source": root.join(".report=R.json"),
                "target": root.join(".retired-R-3-1-2")}],
        }})
        .to_string()
    };
    for foreign in ["{}".to_owned(), record(&root.join(".retired-R-20-3-4"))] {
        file(root, ".retired-R-20-1-2", &private(), foreign.as_bytes());
        let error = inventory().expect_err("a record that does not name itself");
        assert_eq!((error.status, error.kind), (2, "rewrite-launch-reports"));
        assert!(error.detail.contains("identity differs"), "{error}");
        fs::remove_file(&archive).expect("removed record");
    }
    let own = record(&archive);
    file(root, ".retired-R-20-1-2", &private(), own.as_bytes());
    let error = inventory().expect_err("a retired report that is gone");
    assert!(error.detail.contains("neither retained report"), "{error}");
    file(root, ".retired-R-3-1-2", &private(), b"{}");
    assert_eq!(
        inventory()
            .expect("a retired report")
            .get(".retired-R-3-1-2"),
        Some(&("R".to_owned(), None))
    );
}
