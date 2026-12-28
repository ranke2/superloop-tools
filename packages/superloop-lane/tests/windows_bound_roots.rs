//! `bound-roots` answers on Windows with the reports and statuses of the Unix form.
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");

fn invoke(root: &Path, clone: &Path) -> Output {
    Command::new(LANE)
        .args(["bound-roots", "--runs-root"])
        .arg(root)
        .arg(clone)
        .output()
        .expect("bound-roots dispatch")
}

/// The report of a finding on standard output, or the diagnostic of a failure on
/// standard error.
fn answer(output: &Output, status: i32) -> Value {
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    let (used, empty) = if matches!(status, 0 | 3) {
        (&output.stdout, &output.stderr)
    } else {
        (&output.stderr, &output.stdout)
    };
    assert!(empty.is_empty(), "{output:?}");
    serde_json::from_slice(used).expect("one JSON line")
}

/// The fixture folder as the host resolves it, without its verbatim prefix.
fn resolved(folder: &Path) -> PathBuf {
    let path = fs::canonicalize(folder).expect("canonical fixture");
    let text = path.to_str().expect("UTF-8 fixture");
    PathBuf::from(text.strip_prefix(r"\\?\").expect("verbatim form"))
}

/// # Panics
/// Panics if a live run clears its root, a dead one blocks it, or the scan changes a run.
/// ´test:integration:windows-bound-roots-report-and-status´
#[test]
fn windows_bound_roots_report_and_status() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = resolved(fixture.path());
    let clone = root.join("clone");
    let run = root.join("runs").join("recorded");
    fs::create_dir_all(&run).expect("run");
    fs::create_dir(&clone).expect("clone");
    let runs = root.join("runs");
    let record = run.join("bound-roots.json");
    let lock = run.join(".codex-lane.lock");
    // The recorded spelling differs from the requested one in letter case alone.
    let bound = clone.join(".git").to_str().expect("path").to_lowercase();
    let bytes = json!({"schema":1,"roots":[bound]}).to_string();
    fs::write(&record, &bytes).expect("record");
    fs::write(&lock, format!("{}\n", std::process::id())).expect("live lock");
    assert_eq!(
        answer(&invoke(&runs, &clone), 3),
        json!({
            "schema":1,
            "paths":[{"path":clone,"runs":[{"run":"recorded","lock":".codex-lane.lock","driver_pid":std::process::id(),"child_pid":null,"live":true}]}],
            "unrecorded_live_runs":[],
            "verdict":"refused",
            "refusal":{"kind":"bound-roots-live","runs":["recorded"]}
        })
    );
    assert_eq!(fs::read_to_string(&record).expect("record"), bytes);
    assert_eq!(fs::read_dir(&run).expect("run entries").count(), 2);

    // The kept value holds the identifier, so no later process takes it over.
    let mut child = Command::new(LANE)
        .arg("--version")
        .stdout(Stdio::null())
        .spawn()
        .expect("child");
    assert!(child.wait().expect("child end").success());
    fs::write(&lock, format!("{}\n", child.id())).expect("dead lock");
    let report = answer(&invoke(&runs, &clone), 0);
    assert_eq!(report["verdict"], "clear");
    assert_eq!(report["paths"][0]["runs"][0]["live"], false);

    fs::remove_file(&record).expect("remove record");
    fs::write(&lock, format!("{}\n", std::process::id())).expect("live lock");
    let report = answer(&invoke(&runs, &clone), 3);
    assert_eq!(report["refusal"]["kind"], "bound-roots-unrecorded");
    fs::write(&record, b"{").expect("malformed record");
    let diagnostic = answer(&invoke(&runs, &clone), 1);
    assert_eq!(diagnostic["kind"], "bound-roots-shape");
}

/// # Panics
/// Panics if a path that no record would match, or an unread root, is called clear.
/// ´test:integration:windows-bound-roots-refuses-unresolved-paths´
#[test]
fn windows_bound_roots_refuses_unresolved_paths() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = resolved(fixture.path());
    let runs = root.join("runs");
    let clone = root.join("clone");
    fs::create_dir(&runs).expect("runs");
    fs::create_dir(&clone).expect("clone");
    let link = root.join("link");
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&link)
        .arg(&clone)
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
    assert_eq!(answer(&invoke(&runs, &clone), 0)["verdict"], "clear");
    let share = clone.to_str().expect("UTF-8 clone").replacen(':', "$", 1);
    let share = PathBuf::from(format!(r"\\localhost\{share}"));
    for path in [
        &link,
        &share,
        &root.join("missing"),
        &PathBuf::from("clone"),
    ] {
        let diagnostic = answer(&invoke(&runs, path), 2);
        assert_eq!(diagnostic["kind"], "bound-roots-path", "{path:?}");
    }
    let diagnostic = answer(&invoke(&root.join("missing"), &clone), 1);
    assert_eq!(diagnostic["kind"], "bound-roots-read");
    let output = Command::new(LANE)
        .args(["bound-roots", "--unknown"])
        .output()
        .expect("usage");
    assert_eq!(
        answer(&output, 2),
        json!({"schema":1,"command":"superloop-lane bound-roots","class":"usage","kind":"bound-roots-usage"})
    );
}
