//! A child process of these tests is this test program again, limited to one test.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::json;
use superloop_cli_common::platform::unit::{Priority, Unit};

use super::super::{
    UnsettledDriverCheck, check_unsettled_driver, reaping_verdict, reconcile_loaded_with,
    reconcile_public, recovery_verdict,
};
use super::*;
use crate::account::caller;
use crate::dead_pid::DEAD_LOCK_PID;
use crate::engine::run_profile;
use crate::launch::{
    RECORD_HOST, launch_process_start, lock_mailbox, publish_reservation, read_reservation,
    reservation_path,
};
use crate::pinned::fixtures::{file, folder, image, open_to_stranger, private};

/// Selects what the test program does as the launcher of a run.
const ROLE: &str = "SUPERLOOP_LANE_RUN_UNIT_ROLE";
/// The variable in which a launcher finds the name of its unit.
const CLAIMED: &str = "SUPERLOOP_RUN_SCOPE_UNIT";
/// The file in which a launcher names the process that it leaves behind.
const LEFT: &str = "SUPERLOOP_LANE_RUN_UNIT_LEFT";
const PATIENCE: Duration = Duration::from_secs(30);

/// An owner's home with the loop `alpha` and its runs root.
pub struct Owner {
    _fixture: tempfile::TempDir,
    pub home: PathBuf,
    pub runs: PathBuf,
}

impl Owner {
    pub fn new() -> Self {
        let fixture = tempfile::tempdir().expect("home");
        // The temporary folder may be named by a short name, which the settings refuse.
        let long = std::fs::canonicalize(fixture.path()).expect("long name");
        let long = long.to_str().expect("fixture path");
        let home = PathBuf::from(long.strip_prefix(r"\\?\").unwrap_or(long));
        let runs = folder(&home, "runs", &private());
        let loops = folder(&folder(&home, ".config", &private()), "loops", &private());
        let registry = format!(
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{}' }}]\n",
            runs.display()
        );
        file(&loops, "registry.toml", &private(), registry.as_bytes());
        let settings = format!(
            "runs_root = '{}'\nbackend_argv = {{ codex = ['C:\\tools\\codex.exe'] }}\nretention = 'keep'\n",
            runs.display()
        );
        let configuration = folder(&loops, "alpha", &private());
        file(
            &configuration,
            "workers.toml",
            &private(),
            settings.as_bytes(),
        );
        Self {
            _fixture: fixture,
            home,
            runs,
        }
    }

    /// Publish the record of the run `r` and return its bytes.
    pub fn store(&self, record: &Value) -> Vec<u8> {
        publish_reservation(&self.record_path(), record).expect("reservation");
        self.bytes()
    }

    pub fn record_path(&self) -> PathBuf {
        reservation_path(&self.runs, "r")
    }

    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.record_path()).expect("record")
    }

    fn saved(&self) -> Value {
        read_reservation(&self.record_path())
            .expect("read")
            .expect("record")
    }
}

/// A run in the given phase whose launcher ended without a trace.
fn record(phase: &str) -> Value {
    json!({
        "schema": 1,
        "host": RECORD_HOST,
        "phase": phase,
        "loop": "alpha",
        "run": "r",
        "worker_profile": run_profile("alpha", "r").expect("profile"),
        "plan": {"loop":"alpha","run":"r","backend":"codex"},
        "launcher_pid": DEAD_LOCK_PID,
        "launcher_start": 1,
        "rounds": [{"reply_designation":{"state":"unmeasured"},"step":"dispatch","phase":"running"}],
        "run_scope": {"unit":"superloop-lane-run-fixture"},
    })
}

/// Add the complete proof that every process and the unit of the run are gone.
pub fn collect(record: &mut Value) {
    let dead = json!([DEAD_LOCK_PID, 1]);
    for role in ["launcher", "driver_entry", "helper", "helper_parent"] {
        record[format!("{role}_pid")] = json!(DEAD_LOCK_PID);
        record[format!("{role}_start")] = json!(1);
    }
    record["run_scope"] = json!({"unit":"superloop-lane-run-fixture"});
    record["reaping_recovery"] = json!({
        "state": "collected",
        "unit": "superloop-lane-run-fixture",
        "scope": record["run_scope"],
        "presence": "all-absent",
        "container_payload": {"state":"absent","by":"run-unit"},
        "identities": {"launcher":dead,"driver":dead,"helper":dead,"helper_parent":dead,"observer":null},
    });
}

fn child_arguments() -> [String; 4] {
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    [
        format!("{module}::windows_run_unit_child_role"),
        "--exact".into(),
        "--ignored".into(),
        "--nocapture".into(),
    ]
}

fn claimed_unit() -> String {
    std::env::var(CLAIMED).expect("claimed unit")
}

/// The name of a unit of these tests as a record keeps it.
fn unit_name(name: &str) -> String {
    format!("{SCOPE_PREFIX}{name}-{}", std::process::id())
}

/// A run unit with this name that somebody holds while its first process sleeps.
pub fn held_unit(name: &str) -> (Unit, String) {
    let unit = spawn(start(name, "sleep", Path::new("unused"))).expect("held unit");
    (unit, unit_name(name))
}

/// A start of [`windows_run_unit_child_role`] in the named unit.
fn start(name: &str, role: &str, left: &Path) -> StartRecord {
    StartRecord {
        program: std::env::current_exe().expect("test program"),
        arguments: child_arguments().map(Into::into).into(),
        environment: ["PATH", "SystemRoot", "TEMP"]
            .into_iter()
            .filter_map(|kept| Some((kept.into(), std::env::var_os(kept)?)))
            .chain([(ROLE.into(), role.into()), (LEFT.into(), left.into())])
            .collect(),
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Null,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: Some(format!("{OBJECT_PREFIX}{}", unit_name(name))),
    }
}

/// Child side of the tests in this module.
///
/// ´test:unit:windows-run-unit-child-role´
#[test]
#[ignore = "the other tests of this module start it as their launcher"]
#[expect(
    clippy::zombie_processes,
    reason = "the launcher leaves its child running for the unit to end"
)]
fn windows_run_unit_child_role() {
    match std::env::var(ROLE).as_deref() {
        Ok("sleep") => std::thread::sleep(PATIENCE * 4),
        Ok("fail") => panic!("the launcher fails on request"),
        Ok("member") => {
            let scope = current_scope("alpha").expect("own unit");
            assert_eq!(scope, json!({"unit":claimed_unit()}));
        }
        Ok("outside") => {
            let error = current_scope("alpha").expect_err("another unit");
            assert_eq!(
                error.line(),
                "run-scope: launcher is outside its named unit"
            );
        }
        Ok("leave") => {
            let program = std::env::current_exe().expect("test program");
            let left = Command::new(program)
                .args(child_arguments())
                .env(ROLE, "sleep")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("grandchild");
            let stamp = launch_process_start(left.id()).expect("stamp");
            let path = std::env::var_os(LEFT).expect("file name");
            std::fs::write(path, format!("{} {stamp}", left.id())).expect("identity");
        }
        _ => {}
    }
}

/// # Panics
/// Panics if a process that outlives the launcher outlives the run.
/// ´test:unit:windows-run-unit-takes-the-grandchildren-with-the-launcher´
#[test]
fn windows_run_unit_takes_the_grandchildren_with_the_launcher() {
    let fixture = tempfile::tempdir().expect("fixture");
    let left = fixture.path().join("left");
    assert_eq!(run_unit(start("left", "leave", &left)).expect("run"), 0);
    let identity = std::fs::read_to_string(&left).expect("grandchild was started");
    let (pid, stamp) = identity.split_once(' ').expect("number and stamp");
    assert_eq!(
        process_presence(
            pid.parse().expect("number"),
            stamp.parse().expect("creation time")
        ),
        ProcessPresence::Absent
    );
}

/// ´test:unit:windows-run-unit-returns-the-status-of-the-launcher´
#[test]
fn windows_run_unit_returns_the_status_of_the_launcher() {
    let nowhere = Path::new("unused");
    // The test program ends with this status after a failed test.
    assert_eq!(
        run_unit(start("status", "fail", nowhere)).expect("run"),
        101
    );
}

/// ´test:unit:windows-run-unit-refuses-a-launch-at-a-terminal´
#[test]
fn windows_run_unit_refuses_a_launch_at_a_terminal() {
    check_console(false).expect("no terminal");
    let error = check_console(true).expect_err("terminal");
    assert_eq!(error.status, 2);
    assert_eq!(
        error.line(),
        "host-unsupported: launch requires foreground-console"
    );
}

/// ´test:unit:windows-run-unit-holds-its-checked-program´
#[test]
fn windows_run_unit_holds_its_checked_program() {
    let fixture = tempfile::tempdir().expect("fixture");
    let bytes = image(0x8664, 0x0022);
    let program = file(fixture.path(), "program.exe", &private(), &bytes);
    let moved = fixture.path().join("moved.exe");
    let held = held_program(&program, caller()).expect("own program");
    std::fs::write(&program, b"other").expect_err("held content");
    std::fs::rename(&program, &moved).expect_err("held name");
    std::fs::remove_file(&program).expect_err("held file");
    assert_eq!(std::fs::read(&program).expect("content"), bytes);
    drop(held);
    std::fs::rename(&program, &moved).expect("released name");
    open_to_stranger(&moved);
    let error = held_program(&moved, caller()).expect_err("replaceable program");
    assert_eq!((error.status, error.kind), (2, "owner-program"));
}

/// ´test:unit:windows-run-unit-refuses-a-taken-name´
#[test]
fn windows_run_unit_refuses_a_taken_name() {
    let nowhere = Path::new("unused");
    let holder = spawn(start("taken", "sleep", nowhere)).expect("first unit");
    let error = run_unit(start("taken", "sleep", nowhere)).expect_err("taken name");
    assert_eq!(error.kind, "run-scope");
    assert!(!holder.is_empty().expect("count"), "the first unit runs on");
    assert!(holder.end(STOPPED, PATIENCE).expect("end"));
}

/// ´test:unit:windows-run-scope-record-names-a-plain-unit-only´
#[test]
fn windows_run_scope_record_names_a_plain_unit_only() {
    let valid = record("started");
    let scope = scope_fields(&valid).expect("plain unit");
    assert_eq!(scope.unit, "superloop-lane-run-fixture");
    assert_eq!(scope.place(), ("unit", "superloop-lane-run-fixture"));
    for unit in [
        json!(null),
        json!("superloop-lane-run-"),
        json!("other-fixture"),
        json!("superloop-lane-run-fixture.service"),
        json!(r"Global\superloop-lane-run-fixture"),
        json!(r"superloop-lane-run-a\b"),
    ] {
        let mut changed = valid.clone();
        changed["run_scope"]["unit"] = unit.clone();
        let error = scope_fields(&changed).err().expect("no plain unit");
        assert_eq!(
            (error.status, error.kind),
            (2, "run-scope-record"),
            "{unit}"
        );
    }
    for (key, value) in [
        ("cgroup", json!("/superloop-lane-run-fixture.service/work")),
        ("device", json!(1)),
        ("inode", json!(1)),
    ] {
        let mut changed = valid.clone();
        changed["run_scope"][key] = value;
        let error = scope_fields(&changed).err().expect("scope of another host");
        assert_eq!((error.status, error.kind), (2, "run-scope-record"), "{key}");
    }
    for key in ["proxy_unit", "proxy_invocation"] {
        let mut changed = valid.clone();
        changed["run_scope"][key] = json!("fixture");
        let error = scope_fields(&changed).err().expect("bound proxy");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"), "{key}");
    }
    let mut planned = valid;
    planned["plan"]["vendor_hosts"] = json!([]);
    scope_fields(&planned).expect("a run without vendor hosts");
    for hosts in [json!(["vendor.example"]), json!("vendor.example")] {
        planned["plan"]["vendor_hosts"] = hosts;
        let error = scope_fields(&planned).err().expect("unnamed proxy");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));
    }
}

/// ´test:unit:windows-recovery-proof-names-the-unit-and-every-identity´
#[test]
fn windows_recovery_proof_names_the_unit_and_every_identity() {
    let mut proved = record("failed");
    collect(&mut proved);
    recovery_verdict(&proved).expect("complete proof");
    for (pointer, value) in [
        ("/reaping_recovery/state", json!("unmeasured")),
        ("/reaping_recovery/unit", json!("superloop-lane-run-other")),
        ("/reaping_recovery/presence", json!("unknown")),
        (
            "/reaping_recovery/container_payload/state",
            json!("present"),
        ),
        (
            "/reaping_recovery/container_payload/by",
            json!("loop-and-run-label"),
        ),
        ("/reaping_recovery/identities/helper", Value::Null),
        ("/launcher_start", json!(2)),
    ] {
        let mut changed = proved.clone();
        *changed.pointer_mut(pointer).expect(pointer) = value;
        assert_eq!(
            recovery_verdict(&changed).expect_err(pointer).kind,
            "run-reaping",
            "{pointer}"
        );
    }
}

/// ´test:unit:windows-absent-run-unit-counts-only-with-its-processes´
#[test]
fn windows_absent_run_unit_counts_only_with_its_processes() {
    let home = Path::new(r"C:\profiles\owner");
    let mut record = record("started");
    record["run_scope"]["unit"] = json!(unit_name("absent"));
    assert!(run_unit_absent(&record).expect("absence"));
    let report = reap_interrupted_scope(&record, home).expect("collected unit");
    assert_eq!(report["state"], "collected");
    assert_eq!(
        report["container_payload"],
        json!({"state":"absent","by":"run-unit"})
    );
    // The left access entries are named, not reported withdrawn.
    assert_eq!(report["access_entries"], json!({"state":"unmeasured"}));

    let own = std::process::id();
    record["helper_pid"] = json!(own);
    record["helper_start"] = json!(launch_process_start(own).expect("own stamp"));
    assert!(!run_unit_absent(&record).expect("living helper"));
    let error = reap_interrupted_scope(&record, home).expect_err("living helper");
    assert_eq!(
        error.line(),
        "run-reaping: a recorded process lives outside the ended run unit"
    );
    // The number zero names no process that a record could mean.
    record["helper_pid"] = json!(0);
    assert_eq!(
        run_unit_absent(&record).expect_err("unseen helper").kind,
        "run-presence"
    );
    assert_eq!(
        run_unit_absent(&json!({})).expect_err("no unit").kind,
        "run-scope-record"
    );
}

/// ´test:unit:windows-reaping-ends-the-unit-of-a-recorded-process-only´
#[test]
fn windows_reaping_ends_the_unit_of_a_recorded_process_only() {
    let home = Path::new(r"C:\profiles\owner");
    let (holder, unit) = held_unit("reaped");
    let mut record = record("started");
    record["run_scope"]["unit"] = json!(unit);
    record["launcher_pid"] = json!(holder.process_id());
    record["launcher_start"] = json!(holder.stamp().as_raw() - 1);
    let still_held = "run-reaping: the run unit is still held, and no recorded process lives in it";
    let error = reap_interrupted_scope(&record, home).expect_err("later process");
    assert_eq!(error.line(), still_held);
    assert!(!holder.is_empty().expect("count"), "the other unit runs on");

    record["launcher_start"] = json!(holder.stamp().as_raw());
    assert!(!run_unit_absent(&record).expect("held unit"));
    let mut effects = HostEffects {
        owner_home: home,
        reaped: None,
    };
    assert_eq!(effects.show(&unit).expect("state").0, "active");
    let payload = effects.payload(&record).expect("measured payload");
    assert_eq!(payload, json!({"state":"absent","by":"run-unit"}));
    let report = effects.reap(&record).expect("kept report");
    assert_eq!(report["state"], "survivors-reaped");
    assert_eq!(report["before"][0]["pid"], holder.process_id());
    assert_eq!(report["after"], json!([]));
    reaping_verdict(&report).expect_err("survivors are no clean end");
    assert!(holder.is_empty().expect("count"));

    // The owner's handle keeps the name, so nothing shows whose unit it is.
    let error = reap_interrupted_scope(&record, home).expect_err("held name");
    assert_eq!(error.line(), still_held);
    drop(holder);
    let report = reap_interrupted_scope(&record, home).expect("collected unit");
    assert_eq!(report["state"], "collected");
    assert_eq!(effects.show(&unit).expect("state").0, "inactive");
}

/// ´test:unit:windows-launcher-reports-only-a-seen-end-as-empty´
#[test]
fn windows_launcher_reports_only_a_seen_end_as_empty() {
    reaping_verdict(&own_units_report(true)).expect("both units were seen empty");
    let error = reaping_verdict(&own_units_report(false)).expect_err("unseen end");
    assert_eq!(error.kind, "run-reaping");
}

/// ´test:unit:windows-current-scope-requires-membership´
#[test]
fn windows_current_scope_requires_membership() {
    let run = |name: &str, role: &str, claimed: String| {
        let mut record = start(name, role, Path::new("unused"));
        record.environment.push((CLAIMED.into(), claimed.into()));
        run_unit(record).expect("run")
    };
    assert_eq!(run("own", "member", unit_name("own")), 0);
    let (_holder, taken) = held_unit("foreign");
    assert_eq!(run("beside", "outside", taken), 0);
    assert_eq!(run("beside", "outside", unit_name("nowhere")), 0);
}

/// ´test:unit:windows-reconciliation-leaves-finished-and-living-runs-alone´
#[test]
fn windows_reconciliation_leaves_finished_and_living_runs_alone() {
    let owner = Owner::new();
    let reconcile = || reconcile_public(&owner.home, "alpha", "r");
    reconcile().expect("no record");
    let mut living = record("started");
    let own = std::process::id();
    living["launcher_pid"] = json!(own);
    living["launcher_start"] = json!(launch_process_start(own).expect("own stamp"));
    let mut unstarted = record("preparing");
    unstarted["run_scope"] = Value::Null;
    unstarted["launcher_pid"] = Value::Null;
    unstarted["launcher_start"] = Value::Null;
    for (case, record) in [
        ("settled", record("settled")),
        ("failed", record("failed")),
        ("living", living),
        ("unstarted", unstarted),
    ] {
        let before = owner.store(&record);
        reconcile().expect(case);
        assert_eq!(owner.bytes(), before, "{case}");
    }
}

/// ´test:unit:windows-reconciliation-keeps-an-interrupted-run-for-its-settlement´
#[test]
fn windows_reconciliation_keeps_an_interrupted_run_for_its_settlement() {
    let owner = Owner::new();
    owner.store(&record("started"));
    let error = reconcile_public(&owner.home, "alpha", "r").expect_err("ended launcher");
    assert_eq!((error.status, error.kind), (2, "interrupted-settlement"));
    let saved = owner.saved();
    assert_eq!(saved["phase"], "started");
    assert_eq!(
        saved["reconciliation"],
        json!({"cause":"driver-death","scope":"superloop-lane-run-fixture","state":"awaiting-interrupted-settlement"})
    );
}

/// ´test:unit:windows-reconciliation-settles-an-abandoned-preparation-as-failed´
#[test]
fn windows_reconciliation_settles_an_abandoned_preparation_as_failed() {
    let owner = Owner::new();
    let mut abandoned = record("preparing");
    abandoned["run_scope"]["unit"] = json!(unit_name("abandoned"));
    owner.store(&abandoned);
    reconcile_public(&owner.home, "alpha", "r").expect("absent unit");
    let saved = owner.saved();
    assert_eq!(saved["phase"], "failed");
    assert_eq!(saved["pre_driver_failure"], "driver-death");
    assert_eq!(saved["reconciliation"]["state"], "verified");
    let reaping = &saved["reconciliation"]["reaping"];
    assert_eq!(reaping["state"], "collected");
    assert_eq!(reaping["access_entries"]["state"], "unmeasured");
}

/// A held unit without a recorded process cannot be judged, so no end is recorded.
///
/// ´test:unit:windows-reconciliation-records-an-unmeasured-preparation-as-attempt´
#[test]
fn windows_reconciliation_records_an_unmeasured_preparation_as_attempt() {
    let owner = Owner::new();
    let (_holder, unit) = held_unit("unmeasured");
    let mut held = record("preparing");
    held["run_scope"]["unit"] = json!(unit);
    owner.store(&held);
    let error = reconcile_public(&owner.home, "alpha", "r").expect_err("held unit");
    assert_eq!(error.kind, "run-reaping");
    let saved = owner.saved();
    assert_eq!(saved["phase"], "preparing");
    assert!(saved["reconciliation"].is_null());
    assert_eq!(saved["reconciliation_attempt"]["state"], "failed");
    assert_eq!(saved["reconciliation_attempt"]["error"], error.line());
    let _free = lock_mailbox(&owner.runs, "r", caller()).expect("released lock");
}

/// ´test:unit:windows-reconciliation-refuses-what-it-cannot-judge´
#[test]
fn windows_reconciliation_refuses_what_it_cannot_judge() {
    let judge = |record: &mut Value| {
        let home = Path::new(r"C:\profiles\owner");
        let mut effects = HostEffects {
            owner_home: home,
            reaped: None,
        };
        reconcile_loaded_with(record, "alpha", &mut effects, |_| {
            panic!("an unjudged record is not written")
        })
        .expect_err("no judgment")
    };
    let mut other = record("started");
    other["loop"] = json!("beta");
    assert_eq!(judge(&mut other).kind, "run-scope-record");
    let mut proxied = record("started");
    proxied["run_scope"]["proxy_unit"] = json!("fixture");
    assert_eq!(judge(&mut proxied).kind, "host-unsupported");
    // The number zero names no process that a record could mean.
    let mut unseen = record("started");
    unseen["launcher_pid"] = json!(0);
    assert_eq!(judge(&mut unseen).kind, "run-presence");
}

/// ´test:unit:windows-unsettled-driver-check-reads-the-launch-report´
#[test]
fn windows_unsettled_driver_check_reads_the_launch_report() {
    let owner = Owner::new();
    let mut record = record("started");
    record["plan"]["driver_dir"] = json!(owner.runs.join("r"));
    assert!(matches!(
        check_unsettled_driver(&record),
        Ok(UnsettledDriverCheck::Absent)
    ));
    file(&owner.runs, ".report=r.json", &private(), b"{");
    assert!(matches!(
        check_unsettled_driver(&record),
        Ok(UnsettledDriverCheck::Unreadable(_))
    ));
    record["driver_end"] = json!({"state":"completed"});
    let error = check_unsettled_driver(&record).err().expect("ended driver");
    assert_eq!(error.kind, "interrupted-settlement");
}
