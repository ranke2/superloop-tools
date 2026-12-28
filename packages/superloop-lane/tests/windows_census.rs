//! The census of a loop on Windows, asked of the built command below an invented profile.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use superloop_cli_common::bound_roots::{ProcessObservation, pid_live_from_proc};
use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;
use superloop_lane::held::{LockFile, LockMode, current_owner};

/// No process has this number.
const DEAD: u32 = 2_147_483_640;

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

fn folder(parent: &Path, name: &str) -> PathBuf {
    let held = Dir::open_root(parent).expect("held folder");
    create_dir_with(&held, OsStr::new(name), &private()).expect("folder");
    parent.join(name)
}

fn file(parent: &Path, name: &str, text: &str) -> PathBuf {
    let held = Dir::open_root(parent).expect("held folder");
    create_new_with(&held, OsStr::new(name), &private())
        .expect("file")
        .write_all(text.as_bytes())
        .expect("content");
    parent.join(name)
}

/// A profile with the loop `alpha` and its empty runs root.
struct Stage {
    _fixture: tempfile::TempDir,
    home: PathBuf,
    runs: PathBuf,
}

impl Stage {
    fn new() -> Self {
        let fixture = tempfile::tempdir().expect("profile");
        // The temporary folder may be named by a short name, which the settings refuse.
        let long = fs::canonicalize(fixture.path()).expect("long name");
        let long = long.to_str().expect("fixture path");
        let home = PathBuf::from(long.strip_prefix(r"\\?\").unwrap_or(long));
        let loops = home.join(r".config\loops");
        fs::create_dir_all(&loops).expect("configuration");
        let runs = folder(&home, "runs");
        let root = runs.display();
        file(
            &loops,
            "registry.toml",
            &format!(
                "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{root}' }}]\n"
            ),
        );
        file(
            &folder(&loops, "alpha"),
            "workers.toml",
            &format!("runs_root = '{root}'\nretention = 'keep'\n"),
        );
        Self {
            _fixture: fixture,
            home,
            runs,
        }
    }

    fn lane(&self, words: &[&str]) -> (Option<i32>, String, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_superloop-lane"))
            .args(words)
            .env("USERPROFILE", &self.home)
            .env_remove("ENTER_LOOP_REGISTRY")
            .output()
            .expect("lane entry");
        (
            output.status.code(),
            String::from_utf8(output.stdout).expect("UTF-8 report"),
            String::from_utf8(output.stderr).expect("UTF-8 refusal"),
        )
    }

    fn census(&self) -> Value {
        let (status, report, refusal) = self.lane(&["census", "alpha"]);
        assert_eq!(status, Some(0), "{refusal}");
        serde_json::from_str(&report).expect("JSON report")
    }

    fn reservation(&self, record: &Value) -> PathBuf {
        let name = format!(".reservation-{}.json", record["run"].as_str().expect("run"));
        file(&self.runs, &name, &record.to_string())
    }

    /// Every file of the runs root with its content. Lock files are named only.
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(&self.runs)
            .expect("listing")
            .map(|entry| {
                let entry = entry.expect("entry");
                let name = entry.file_name().into_string().expect("fixture name");
                let readable = entry.file_type().expect("type").is_file()
                    && Path::new(&name)
                        .extension()
                        .is_none_or(|extension| extension != "lock");
                let content = if readable {
                    fs::read(entry.path()).expect("content")
                } else {
                    Vec::new()
                };
                (name, content)
            })
            .collect()
    }
}

fn record(run: &str, phase: &str) -> Value {
    json!({
        "schema": 1, "host": "windows", "phase": phase, "loop": "alpha", "run": run,
        "worker_profile": format!("superloop.alpha.run.{run}"),
        "plan": {"loop": "alpha", "run": run},
        "rounds": [{"reply_designation": {"state": "unmeasured"}, "step": "dispatch"}],
    })
}

/// Record a process in one role.
fn with_process(mut record: Value, role: &str, pid: u32, start: u64) -> Value {
    record[format!("{role}_pid")] = json!(pid);
    record[format!("{role}_start")] = json!(start);
    record
}

/// The retired record of a run together with its file name.
fn retired(stage: &Stage, run: &str) -> (String, Value) {
    let name = format!(".retired-{run}-20-1-2");
    let mut record = record(run, "retired");
    record["current_retirement"] = json!({
        "reservation_path": {"target": stage.runs.join(&name)},
        "planned_paths": [{
            "source": stage.runs.join(run),
            "target": stage.runs.join(format!(".retired-{run}-0-1-2")),
        }],
    });
    (name, record)
}

fn runs(rows: &Value) -> Vec<&str> {
    rows.as_array()
        .expect("rows")
        .iter()
        .map(|row| row["run"].as_str().expect("run"))
        .collect()
}

/// # Panics
/// Panics if the census misses a run or its state, counts a lock file, a folder or another
/// file as a run, or changes anything in the runs root but its own lock.
/// ´test:integration:windows-census-reports-every-run-of-a-mixed-root´
#[test]
fn windows_census_reports_every_run_of_a_mixed_root() {
    let stage = Stage::new();
    let own = std::process::id();
    let ProcessObservation::Alive { start_ticks } = pid_live_from_proc(own) else {
        panic!("own process is not observed");
    };
    let live = with_process(record("live", "started"), "launcher", own, start_ticks);
    let mut live = with_process(live, "driver_entry", DEAD, 1);
    live["plan"]["door"] = json!({"schema": 1});
    stage.reservation(&live);
    stage.reservation(&record("done", "settled"));
    let (name, record) = retired(&stage, "old");
    file(&stage.runs, &name, &record.to_string());
    for name in ["live", ".launch-live", ".retired-old-0-1-2", "stray"] {
        folder(&stage.runs, name);
    }
    for name in [
        ".letter-live.lock",
        ".prepare-old.lock",
        ".prepare-orphan.lock",
        "notes.txt",
    ] {
        file(&stage.runs, name, "");
    }

    let before = stage.files();
    let report = stage.census();
    let mut after = stage.files();
    assert_eq!(after.remove(".runs.lock"), Some(Vec::new()));
    assert_eq!(after, before);

    assert_eq!(report["schema"], 1);
    assert_eq!(report["loop"], "alpha");
    assert_eq!(report["admission"]["state"], "running");
    assert_eq!(report["allocation"], Value::Null);
    assert_eq!(runs(&report["reservations"]), ["done", "live"]);
    assert_eq!(runs(&report["retired_records"]), ["old"]);
    let live = &report["reservations"][1];
    assert_eq!(live["phase"], "started");
    assert_eq!(live["worker_profile"], "superloop.alpha.run.live");
    assert_eq!(live.get("worker_uid"), None);
    assert_eq!(live["identities"]["launcher"]["presence"], "present");
    assert_eq!(live["identities"]["driver"]["presence"], "absent");
    assert_eq!(live["identities"]["helper"]["presence"], "not-recorded");
    assert_eq!(
        live["round_door_pins"],
        json!([{"step": "dispatch", "door": {"schema": 1}}])
    );
    assert_eq!(live["credential_refresh"]["state"], "unmeasured");
    assert_eq!(
        live["credential_refresh"]["reason"],
        "not-recorded-on-this-host"
    );
    assert_eq!(
        report["retired_records"][0]["journaled_names"],
        json!([".prepare-old.lock", ".retired-old-0-1-2"])
    );
    assert_eq!(
        report["skipped_names"],
        json!([
            ".launch-live",
            ".letter-live.lock",
            ".prepare-orphan.lock",
            "live",
            "notes.txt",
            "stray"
        ])
    );
    let readiness = &report["reply_designation_readiness"];
    assert_eq!(readiness["retained_records"], 3);
    assert_eq!(readiness["blockers"], json!([]));

    let (status, _, refusal) = stage.lane(&["pause", "alpha"]);
    assert_eq!(status, Some(0), "{refusal}");
    assert_eq!(stage.census()["admission"]["state"], "paused");
}

/// # Panics
/// Panics if a preparation that nobody continues is not named, one that is held or whose lease
/// another program excludes is, or the advice names a rewrite, which this host refuses.
/// ´test:integration:windows-census-names-abandoned-preparations´
#[test]
fn windows_census_names_abandoned_preparations() {
    let stage = Stage::new();
    for run in ["excluded", "held", "left", "missing"] {
        let record = with_process(record(run, "preparing"), "launcher", DEAD, 1);
        stage.reservation(&record);
    }
    stage.reservation(&record("unnamed", "preparing"));
    for run in ["excluded", "held", "left"] {
        file(&stage.runs, &format!(".prepare-{run}.lock"), "");
    }
    let root = Dir::open_root(&stage.runs).expect("held root");
    let owner = current_owner().expect("own identity");
    let lease = LockFile::open(&root, ".prepare-held.lock", &owner)
        .expect("lease")
        .try_lock(LockMode::Exclusive)
        .expect("held lease");
    // Another program that shares its open with nobody.
    let excluded = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(stage.runs.join(".prepare-excluded.lock"))
        .expect("excluding open");

    let report = stage.census();
    drop((lease, excluded));
    assert_eq!(
        runs(&report["reservations"]),
        ["excluded", "held", "left", "missing", "unnamed"]
    );
    let blockers = &report["reply_designation_readiness"]["blockers"];
    let found = blockers
        .as_array()
        .expect("blockers")
        .iter()
        .map(|row| json!([row["run"], row["kind"], row["lease"], row["next_command"]]))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [
            json!([
                "left",
                "preparing-without-launch",
                "unheld",
                "superloop-lane retire alpha left --dry-run"
            ]),
            json!([
                "missing",
                "preparing-without-launch",
                "absent",
                "superloop-lane retire alpha missing --confirm-missing-lease --dry-run"
            ]),
            json!([
                "unnamed",
                "preparing-without-lease-or-launcher",
                "absent",
                null
            ]),
        ]
    );
    assert!(
        !blockers.to_string().contains("census rewrite"),
        "{blockers}"
    );
    assert!(!stage.runs.join(".prepare-missing.lock").exists());
}

/// # Panics
/// Panics if the census reads the loop while another command changes its settings.
/// ´test:integration:windows-census-refuses-beside-a-writer-of-the-settings´
#[test]
fn windows_census_refuses_beside_a_writer_of_the_settings() {
    let stage = Stage::new();
    let alpha = stage.home.join(r".config\loops\alpha");
    file(&alpha, "loop-config.lock", "");
    let held = Dir::open_root(&alpha).expect("held folder");
    let owner = current_owner().expect("own identity");
    let writer = LockFile::open(&held, "loop-config.lock", &owner)
        .expect("lock file")
        .try_lock(LockMode::Exclusive)
        .expect("held lock");
    let (status, report, refusal) = stage.lane(&["census", "alpha"]);
    assert_eq!(status, Some(2), "{refusal}");
    assert!(report.is_empty(), "{report}");
    assert!(refusal.starts_with("install-busy: "), "{refusal}");
    drop(writer);
    assert_eq!(runs(&stage.census()["reservations"]), [""; 0]);
}

/// # Panics
/// Panics if one damaged or foreign entry leaves a report that looks complete.
/// ´test:integration:windows-census-refuses-a-damaged-entry´
#[test]
fn windows_census_refuses_a_damaged_entry() {
    let stage = Stage::new();
    stage.reservation(&record("done", "settled"));
    let changed = |key: &str, value: Value| {
        let mut record = record("bad", "settled");
        record[key] = value;
        record.to_string()
    };
    let bad = ".reservation-bad.json";
    let (name, mut moved) = retired(&stage, "bad");
    moved["current_retirement"]["reservation_path"]["target"] = json!(stage.runs.join("other"));
    let journal = json!({"schema": 1, "phase": "complete"}).to_string();
    for (name, text) in [
        (bad, "{".to_owned()),
        (".reservation--bad.json", changed("schema", json!(1))),
        (".reservation-other.json", changed("schema", json!(1))),
        (bad, changed("phase", json!("unknown"))),
        (bad, changed("host", json!("linux"))),
        (bad, changed("worker_uid", json!(3000))),
        (bad, changed("loop", json!("beta"))),
        (bad, changed("rounds", json!([{"step": "dispatch"}]))),
        (bad, changed("door_pin_history", json!([]))),
        (bad, changed("launcher_pid", json!(7))),
        (name.as_str(), moved.to_string()),
        (name.as_str(), "{".to_owned()),
        (".census-rewrite-bad.json", journal.clone()),
        (".retire-rewrite-bad.json", journal.clone()),
        (".retire-node-rewrite.json", journal.clone()),
        (".census-replies-pending.json", journal),
    ] {
        let path = file(&stage.runs, name, &text);
        let (status, report, refusal) = stage.lane(&["census", "alpha"]);
        assert_eq!(status, Some(2), "{name} {text}: {refusal}");
        assert!(report.is_empty(), "{name} {text}: {report}");
        assert!(
            refusal.starts_with("census-record: "),
            "{name} {text}: {refusal}"
        );
        fs::remove_file(path).expect("removed entry");
    }
    let mut beta = record("bad", "settled");
    beta["loop"] = json!("beta");
    beta["worker_profile"] = json!("superloop.beta.run.bad");
    let path = stage.reservation(&beta);
    let (status, _, refusal) = stage.lane(&["census", "alpha"]);
    assert_eq!(status, Some(2), "{refusal}");
    assert!(refusal.contains("names another loop"), "{refusal}");
    fs::remove_file(path).expect("removed entry");

    // A record with the rule of its folder can have another writer.
    let path = stage.runs.join(bad);
    fs::write(&path, record("bad", "settled").to_string()).expect("record");
    let (status, _, refusal) = stage.lane(&["census", "alpha"]);
    assert_eq!(status, Some(2), "{refusal}");
    assert!(refusal.starts_with("census-record: "), "{refusal}");
    fs::remove_file(path).expect("removed entry");
    assert_eq!(runs(&stage.census()["reservations"]), ["done"]);
}
