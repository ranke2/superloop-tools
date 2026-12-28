//! A finished run with the evidence that its driver leaves, and a launch that each test
//! puts in the place of the refused one.

use std::fs;

use serde_json::json;

use super::super::{
    FAIL_INTENT_SYNC_ONCE, FAIL_SOURCE_UNLINK_ONCE, REPLACE_INTENT_AFTER_PUBLICATION_ONCE,
    execute_rotation, lock_mailbox, publish_reservation, read_reservation, reservation_path,
};
use super::*;
use crate::engine::run_profile;
use crate::launch::{LaunchRequest, RUNS_LOCK, lock_runs_root, rotation_source_bytes};
use crate::pinned::fixtures::{file, folder, junction, open_to_stranger, private, shared};

const REPLY: &[u8] = b"First reply.\n";
const LETTER: &[u8] = b"Round letter.\n";
const NEW_RUN: &str = "r-rotation-1";
const SOURCE: &str = "handover-r-rotation-1.md";

struct Run {
    home: tempfile::TempDir,
}

fn digest(bytes: &[u8]) -> String {
    build::sha256_bytes(bytes, Path::new("")).expect("digest")
}

fn names(folder: &Path) -> Vec<String> {
    let mut names = fs::read_dir(folder)
        .expect("listing")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.into_string().expect("name")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

impl Run {
    fn new() -> Self {
        let run = Self {
            home: tempfile::tempdir().expect("fixture home"),
        };
        let runs = folder(run.home.path(), "runs", &private());
        let driver = folder(&runs, "r", &private());
        let round = folder(&driver, "round-review", &private());
        file(&driver, "reply-review.txt", &private(), REPLY);
        file(&round, "step-review.txt", &private(), LETTER);
        file(
            &round,
            "context.jsonl",
            &private(),
            b"{\"state\":\"measured\",\"fraction\":0.5}\n{\"state\":\"measured\",\"fraction\":0.7}\n",
        );
        let mut config = run.home.path().to_path_buf();
        for name in [".config", "loops", "alpha"] {
            config = folder(&config, name, &private());
        }
        let record = json!({
            "schema": 1,
            "host": "windows",
            "phase": "settled",
            "loop": "alpha",
            "run": "r",
            "worker_profile": run_profile("alpha", "r").expect("profile"),
            "door_scope": "review",
            "plan": {
                "engine": "confined",
                "home": run.plan().home,
                "driver_dir": run.plan().driver_dir,
            },
            "model_selection": {"model": "gpt-6-sol", "effort": "high"},
            "rounds": [{
                "step": "review",
                "phase": "settled",
                "ended_by": "by-report-after-stop",
                "driver_dir": round,
                "reply": {"bytes": REPLY.len(), "sha256": digest(REPLY)},
                "reply_designation": {"state": "unmeasured"},
            }],
            "mail": [{
                "step": "review",
                "name": "review-1.md",
                "stop": true,
                "state": "placed",
                "placed_at_unix_ns": 1,
                "bytes": LETTER.len(),
                "evidence_digest": digest(LETTER),
            }],
        });
        run.publish("r", &record);
        // An earlier writer left the lock file of the runs root.
        drop(lock_runs_root(&runs, true, caller()).expect("runs lock"));
        run
    }

    fn runs(&self) -> PathBuf {
        self.home.path().join("runs")
    }

    fn config(&self) -> PathBuf {
        self.home.path().join(".config").join("loops").join("alpha")
    }

    fn driver(&self, name: &str) -> PathBuf {
        self.runs().join("r").join(name)
    }

    fn plan(&self) -> Plan {
        let home = self.home.path().join("worker");
        Plan {
            letter: home.join("brief.txt"),
            home,
            driver_dir: self.runs().join("r"),
            document: json!({"schema": 1, "loop": "alpha", "run": "r"}),
        }
    }

    fn publish(&self, run: &str, record: &Value) {
        publish_reservation(&reservation_path(&self.runs(), run), record).expect("record");
    }

    fn record(&self, run: &str) -> Value {
        read_reservation(&reservation_path(&self.runs(), run))
            .expect("readable record")
            .expect("present record")
    }

    fn record_bytes(&self) -> Vec<u8> {
        fs::read(reservation_path(&self.runs(), "r")).expect("record bytes")
    }

    fn handover(&self) -> Result<Value, LaneError> {
        collect_handover(
            self.home.path(),
            &self.plan(),
            &self.runs(),
            &self.record("r"),
            caller(),
        )
    }

    /// Rotate as the command does once it holds the directories.
    fn rotate(&self, request: &RotateRequest, threshold: Option<f64>) -> Result<Value, LaneError> {
        rotate_held(
            self.home.path(),
            request,
            &self.plan(),
            &self.runs(),
            threshold,
            &test_directory(self.home.path()),
            &test_directory(&self.runs()),
        )
    }

    fn preview_digest(&self) -> String {
        let report = self.rotate(&request(None), None).expect("preview");
        report["handover_sha256"].as_str().expect("digest").into()
    }

    /// Change the run with the digest of its preview and this launch.
    fn change(
        &self,
        after_publication: impl FnOnce(&Path) -> Result<(), LaneError>,
        provision: impl FnOnce(&Path, &LaunchRequest) -> Result<Value, LaneError>,
    ) -> Result<Value, LaneError> {
        let request = request(Some(self.preview_digest()));
        let mailbox = lock_mailbox(&self.runs(), "r", caller()).expect("mailbox");
        execute_rotation(
            self.home.path(),
            &self.runs(),
            &request,
            self.record("r"),
            self.handover().expect("handover"),
            None,
            PathBuf::new(),
            Some(mailbox),
            |_| panic!("a changing rotation previews no worker"),
            after_publication,
            provision,
        )
    }

    /// Publish the record of a new run whose first round has settled.
    fn settle_successor(&self, letter: &Path, digest: &str) {
        self.publish(
            NEW_RUN,
            &json!({
                "schema": 1,
                "host": "windows",
                "phase": "settled",
                "loop": "alpha",
                "run": NEW_RUN,
                "worker_profile": run_profile("alpha", NEW_RUN).expect("profile"),
                "plan": {"engine": "confined"},
                "letter_source": letter,
                "initial_brief": {
                    "step": "dispatch",
                    "name": "brief.txt",
                    "state": "placed",
                    "sha256": digest,
                },
                "mail": [],
                "rounds": [{
                    "step": "dispatch",
                    "phase": "settled",
                    "reply": {"sha256": "new-digest"},
                    "reply_designation": {"state": "unmeasured"},
                }],
            }),
        );
    }
}

/// A dry run, or a change that names the digest of one.
fn request(expect_digest: Option<String>) -> RotateRequest {
    RotateRequest {
        loop_name: "alpha".into(),
        run: "r".into(),
        dry_run: expect_digest.is_none(),
        force: Some("host measurement".into()),
        expect_digest,
        next: None,
    }
}

fn no_launch(_: &Path, _: &LaunchRequest) -> Result<Value, LaneError> {
    panic!("a refused rotation started a launch")
}

/// ´test:unit:windows-rotation-preview-names-the-profile-and-changes-nothing´
#[test]
fn windows_rotation_preview_names_the_profile_and_changes_nothing() {
    let run = Run::new();
    let record = run.record_bytes();
    let report = run.rotate(&request(None), None).expect("preview");
    assert_eq!(report["new_run"], NEW_RUN);
    assert_eq!(
        report["worker_profile"],
        run_profile("alpha", NEW_RUN).expect("profile")
    );
    assert!(report.get("worker_uid").is_none());
    assert_eq!(report["changed"], false);
    let letter = report["handover_letter"].as_str().expect("letter");
    for part in ["First reply.", "Round letter.", "Model: gpt-6-sol"] {
        assert!(letter.contains(part), "{letter}");
    }
    assert_eq!(report["handover_sha256"], digest(letter.as_bytes()));
    assert_eq!(run.record_bytes(), record);
    assert_eq!(names(&run.config()), [""; 0]);
    assert_eq!(names(&run.runs()), [".reservation-r.json", RUNS_LOCK, "r"]);

    let mut measured = request(None);
    measured.force = None;
    run.rotate(&measured, Some(0.7)).expect("reached threshold");
    let error = run.rotate(&measured, Some(0.8)).expect_err("low context");
    assert_eq!((error.status, error.kind), (2, "rotate-threshold"));

    fs::remove_file(run.runs().join(RUNS_LOCK)).expect("free lock file");
    let error = run
        .rotate(&request(None), None)
        .expect_err("no earlier writer");
    assert_eq!((error.status, error.kind), (2, "rotate-record"));
    assert!(error.detail.starts_with(".runs.lock: "), "{error}");
    assert_eq!(names(&run.runs()), [".reservation-r.json", "r"]);
}

/// The refused change leaves its two empty lock files and nothing else.
///
/// ´test:unit:windows-changing-rotation-refuses-before-its-letter-and-intent´
#[test]
fn windows_changing_rotation_refuses_before_its_letter_and_intent() {
    let run = Run::new();
    let record = run.record_bytes();
    let change = request(Some(run.preview_digest()));
    let _held = configuration_hold(run.home.path(), &change).expect("free configuration");
    let error = run.rotate(&change, None).expect_err("no worker can start");
    assert_eq!(error.status, 2);
    assert_eq!(
        error.line(),
        "host-unsupported: rotate requires a confined worker runtime"
    );
    assert_eq!(run.record_bytes(), record);
    assert_eq!(names(&run.config()), ["loop-config.lock"]);
    assert_eq!(
        names(&run.runs()),
        [".letter-r.lock", ".reservation-r.json", RUNS_LOCK, "r"]
    );

    let mut malformed = request(None);
    malformed.loop_name = "../alpha".into();
    let error = super::run(run.home.path(), &malformed).expect_err("loop name");
    assert_eq!((error.status, error.kind), (2, "loop-name"));
}

/// The evidence may have a further reader, but no further writer and no second name.
///
/// ´test:unit:windows-rotation-reads-only-the-recorded-evidence´
#[test]
fn windows_rotation_reads_only_the_recorded_evidence() {
    let refusal = |spoil: &dyn Fn(&Run)| {
        let run = Run::new();
        run.handover().expect("evidence before the change");
        spoil(&run);
        let error = run.handover().expect_err("changed evidence");
        assert_eq!(error.status, 2);
        error.kind
    };
    assert_eq!(
        refusal(
            &|run| fs::write(run.driver("reply-review.txt"), b"First reply!\n").expect("bytes")
        ),
        "rotate-reply"
    );
    assert_eq!(
        refusal(&|run| open_to_stranger(&run.driver("reply-review.txt"))),
        "rotate-reply"
    );
    assert_eq!(
        refusal(&|run| {
            let round = run.driver("round-review");
            fs::hard_link(round.join("step-review.txt"), round.join("second")).expect("name");
        }),
        "rotate-reply"
    );
    assert_eq!(
        refusal(&|run| open_to_stranger(&run.driver(r"round-review\context.jsonl"))),
        "rotate-context"
    );
    assert_eq!(
        refusal(&|run| {
            let moved = run.driver("moved");
            fs::rename(run.driver("round-review"), &moved).expect("move");
            junction(&run.driver("round-review"), &moved);
        }),
        "unsafe-path"
    );

    let run = Run::new();
    fs::remove_file(run.driver("reply-review.txt")).expect("private reply");
    file(&run.runs().join("r"), "reply-review.txt", &shared(), REPLY);
    run.handover().expect("a further reader");
}

/// ´test:unit:windows-rotation-links-both-runs-after-the-launch´
#[test]
fn windows_rotation_links_both_runs_after_the_launch() {
    let run = Run::new();
    let expected = run.preview_digest();
    let report = run
        .change(
            |_| Ok(()),
            |home, launch| {
                assert_eq!(launch.run, NEW_RUN);
                assert_eq!(launch.letter, run.config().join(SOURCE));
                assert_eq!(run.record("r")["rotation_intent"]["new_run"], NEW_RUN);
                let source = launch.rotation_source.as_ref().expect("held letter");
                let bytes = rotation_source_bytes(&source.file, &expected, home, caller())?;
                assert_eq!(digest(&bytes), expected);
                run.settle_successor(&launch.letter, &source.digest);
                Ok(json!({"changed": true}))
            },
        )
        .expect("rotation");
    assert_eq!(report["changed"], true);
    let old = run.record("r");
    assert!(old.get("rotation_intent").is_none());
    assert_eq!(old["rotation"], report["rotation"]);
    assert_eq!(run.record(NEW_RUN)["rotation"], report["rotation"]);
}

/// An intent without its run is a rotation that ended between the two. It stays until the
/// new run has settled, and completing it starts no launch.
///
/// ´test:unit:windows-rotation-completes-an-interrupted-intent´
#[test]
fn windows_rotation_completes_an_interrupted_intent() {
    let run = Run::new();
    let error = run
        .change(|_| Ok(()), |_, _| Ok(json!({})))
        .expect_err("no new run");
    assert_eq!((error.status, error.kind), (2, "rotate-pending"));
    let pending = run.record_bytes();
    let intent = run.record("r")["rotation_intent"].clone();
    let expected = intent["letter_sha256"].as_str().expect("digest").to_owned();
    for request in [request(None), request(Some(expected.clone()))] {
        let error = run.rotate(&request, None).expect_err("no new run");
        assert_eq!(error.kind, "rotate-pending");
        assert_eq!(run.record_bytes(), pending);
    }

    // The record repeats the path as text, so its separators count.
    let source = intent["letter_source"].as_str().expect("letter path");
    run.settle_successor(Path::new(source), &expected);
    let preview = run.rotate(&request(None), None).expect("pending preview");
    assert_eq!(preview["handover_letter_matches_intent"], true);
    assert_eq!(preview["would_link_new"], true);
    assert_eq!(run.record_bytes(), pending);
    let error = run
        .rotate(&request(Some("0".repeat(64))), None)
        .expect_err("another digest");
    assert_eq!(error.kind, "rotate-handover");
    let report = run
        .rotate(&request(Some(expected)), None)
        .expect("completed rotation");
    assert_eq!(report["reconciled"], true);
    assert!(run.record("r").get("rotation_intent").is_none());
    assert_eq!(run.record("r")["rotation"], intent["rotation"]);
    assert_eq!(run.record(NEW_RUN)["rotation"], intent["rotation"]);
}

/// ´test:unit:windows-rotation-never-replaces-a-letter´
#[test]
fn windows_rotation_never_replaces_a_letter() {
    let run = Run::new();
    let source = file(&run.config(), SOURCE, &private(), b"existing");
    let error = run
        .change(|_| panic!("a refused letter is not pinned"), no_launch)
        .expect_err("taken name");
    assert_eq!(error.kind, "rotate-letter");
    assert_eq!(fs::read(&source).expect("letter"), b"existing");
    let stage = format!(".handover-{NEW_RUN}-{}.md", std::process::id());
    assert!(!run.config().join(stage).exists());
    let record = run.record("r");
    assert!(record.get("rotation_intent").is_none());
    assert_eq!(record["rotation_attempts"][0]["refusal"], "rotate-letter");
    assert!(record["rotation_attempts"][0]["source_residue"].is_null());
}

/// Equal bytes in another file are refused too.
///
/// ´test:unit:windows-rotation-pins-the-staged-letter-and-not-its-name´
#[test]
fn windows_rotation_pins_the_staged_letter_and_not_its_name() {
    for changed in [false, true] {
        let run = Run::new();
        let error = run
            .change(
                |source| {
                    let mut bytes = fs::read(source).expect("letter");
                    if changed {
                        bytes.push(b'\n');
                    }
                    test_directory(&run.config())
                        .remove(OsStr::new(SOURCE), Kind::File)
                        .expect("free name");
                    file(&run.config(), SOURCE, &private(), &bytes);
                    Ok(())
                },
                no_launch,
            )
            .expect_err("replaced letter");
        assert_eq!((error.status, error.kind), (2, "rotate-source"));
        assert_eq!(error.detail.contains("source digest"), changed, "{error}");
        assert!(!run.config().join(SOURCE).exists());
        let record = run.record("r");
        assert!(record.get("rotation_intent").is_none());
        assert_eq!(record["rotation_attempts"][0]["refusal"], "rotate-source");
    }
}

/// ´test:unit:windows-rotation-records-a-letter-that-it-cannot-withdraw´
#[test]
fn windows_rotation_records_a_letter_that_it_cannot_withdraw() {
    let run = Run::new();
    let error = run
        .change(
            |_| {
                FAIL_SOURCE_UNLINK_ONCE.set(true);
                Err(LaneError::input("fixture-stop", "stop"))
            },
            no_launch,
        )
        .expect_err("stopped rotation");
    assert_eq!(error.kind, "fixture-stop");
    assert_eq!(
        run.record("r")["rotation_attempts"][0]["source_residue"],
        json!({"name": SOURCE, "step": "source-pin", "errno": SHARING_VIOLATION})
    );
    let config = test_directory(&run.config());
    assert!(source_present(&config, SOURCE).expect("residue"));
    config
        .remove(OsStr::new(SOURCE), Kind::File)
        .expect("removal");
    assert!(!source_present(&config, SOURCE).expect("no residue"));
    junction(&run.config().join(SOURCE), &run.runs());
    assert!(source_present(&config, SOURCE).expect("a link counts"));
}

/// ´test:unit:windows-rotation-keeps-an-intent-whose-write-through-failed´
#[test]
fn windows_rotation_keeps_an_intent_whose_write_through_failed() {
    let run = Run::new();
    let error = run
        .change(
            |_| {
                FAIL_INTENT_SYNC_ONCE.set(true);
                Ok(())
            },
            no_launch,
        )
        .expect_err("failed write-through");
    assert_eq!((error.status, error.kind), (1, "rotate-record"));
    let record = run.record("r");
    assert_eq!(record["rotation_intent"]["new_run"], NEW_RUN);
    assert_eq!(record["rotation_attempts"][0]["refusal"], "rotate-record");
    assert!(run.config().join(SOURCE).exists());
}

/// Only the identity of the file tells the records apart: their bytes are equal.
///
/// ´test:unit:windows-rotation-refuses-a-record-that-was-replaced-by-equal-bytes´
#[test]
fn windows_rotation_refuses_a_record_that_was_replaced_by_equal_bytes() {
    let run = Run::new();
    let error = run
        .change(
            |_| {
                REPLACE_INTENT_AFTER_PUBLICATION_ONCE.set(true);
                Ok(())
            },
            no_launch,
        )
        .expect_err("replaced after the intent");
    assert_eq!((error.status, error.kind), (2, "rotate-record"));
    assert!(error.detail.contains("identity differs"), "{error}");

    let run = Run::new();
    let error = run
        .change(
            |_| Ok(()),
            |_, _| {
                run.publish("r", &run.record("r"));
                Err(LaneError::input("fixture-launch", "stop"))
            },
        )
        .expect_err("replaced during the launch");
    assert_eq!(error.kind, "rotate-record");
    let record = run.record("r");
    assert!(record["rotation_intent"].is_object());
    assert!(record.get("rotation_attempts").is_none());
}

/// ´test:unit:windows-next-task-refuses-links-sign-in-files-and-foreign-writers´
#[test]
fn windows_next_task_refuses_links_sign_in_files_and_foreign_writers() {
    let run = Run::new();
    let home = run.home.path();
    let read = |path: &Path| next_task(Some(path), home, "alpha", caller());
    let refusal = |path: &Path| {
        let error = read(path).expect_err("refused task");
        assert_eq!(error.status, 2);
        error
    };
    assert_eq!(
        next_task(None, home, "alpha", caller()).expect("no task")["state"],
        "absent"
    );
    let tasks = folder(home, "tasks", &private());
    let path = file(&tasks, "next.md", &private(), b"abc");
    let task = read(&path).expect("task");
    assert_eq!(task["body"], "abc");
    assert_eq!(task["sha256"], digest(b"abc"));
    assert_eq!(refusal(&tasks.join("absent.md")).kind, "rotate-next");

    junction(&home.join("linked"), &tasks);
    assert_eq!(
        refusal(&home.join("linked").join("next.md")).kind,
        "unsafe-path"
    );

    let lanes = folder(&run.config(), "lanes", &private());
    let sign_in = folder(&lanes, "codex", &private());
    let note = file(&sign_in, "note.md", &private(), b"note");
    file(&tasks, "auth.json", &private(), b"{}");
    for path in [
        note,
        home.join(r".CONFIG\Loops\alpha\LANES\Codex\NOTE.md"),
        tasks.join("auth.json"),
        tasks.join("AUTH.JSON"),
    ] {
        let error = refusal(&path);
        assert_eq!(error.kind, "rotate-next");
        assert!(error.detail.contains("sign-in input"), "{error}");
    }

    let second = tasks.join("second.md");
    fs::hard_link(&path, &second).expect("second name");
    assert_eq!(refusal(&path).kind, "rotate-next");
    fs::remove_file(second).expect("one name");
    read(&path).expect("task with one name");
    open_to_stranger(&path);
    assert_eq!(refusal(&path).kind, "rotate-next");
}

/// ´test:unit:windows-changing-rotation-shares-the-configuration-with-readers-only´
#[test]
fn windows_changing_rotation_shares_the_configuration_with_readers_only() {
    let run = Run::new();
    let hold = |request: &RotateRequest| configuration_hold(run.home.path(), request);
    let change = request(Some("0".repeat(64)));
    let writer = crate::door_node::lock_loop_config(&run.config(), false).expect("writer");
    let error = hold(&change).expect_err("held configuration");
    assert_eq!((error.status, error.kind), (2, "install-busy"));
    assert!(
        hold(&request(None))
            .expect("a dry run takes no hold")
            .is_none()
    );
    drop(writer);
    let _held = hold(&change).expect("free configuration");
    crate::door_node::lock_loop_config(&run.config(), true).expect("another reader");
    let error = crate::door_node::lock_loop_config(&run.config(), false).expect_err("a writer");
    assert_eq!(error.kind, "install-busy");
}
