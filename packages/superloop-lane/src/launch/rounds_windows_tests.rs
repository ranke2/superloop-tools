//! The owner's own files take the role of the loop's, because the driver runs as the owner.
//! No test starts a driver or a helper; a system program takes the role of a living helper.

use std::cell::Cell;
use std::fs;
use std::process::{Child, Command, Stdio};

use superloop_cli_common::platform::channel;
use superloop_cli_common::platform::dir::Dir;

use super::super::reaping::tests::Owner;
use super::super::{RECORD_HOST, launch_process_start, select_launch_model};
use super::choice_tests::record as failed_record;
use super::host::{
    Continuation, HelperReceipt, Restoration, record_round, resume_with, verify_delivery,
    worker_command,
};
use super::*;
use crate::dead_pid::DEAD_LOCK_PID;
use crate::engine::run_profile;
use crate::engine_gate::fixtures::{CLAUDE, CODEX, document};
use crate::pinned::fixtures::{
    accept_program, file, folder, image, junction, open_to_stranger, private, shared,
    system_program,
};
use crate::settings::BoxBackend;

const STEP: &str = "review";
const ENTRY: &str = r"C:\fixture\entry.exe";

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(folder)
        .expect("listing")
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
        .collect();
    names.sort();
    names
}

/// A run of an owner after its first round, with a letter for the next one. The channel
/// names of a run are shared by the whole host, so each test names a run of its own.
struct Run {
    name: &'static str,
    owner: Owner,
    plan: Plan,
    first: PathBuf,
}

impl Run {
    fn new(name: &'static str) -> Self {
        let owner = Owner::new();
        let directory = folder(&owner.runs, name, &private().for_subtree());
        let first = folder(&directory, "1-1-1-dispatch", &private().for_subtree());
        let plan = Plan {
            home: owner.home.join("lane"),
            driver_dir: directory,
            letter: PathBuf::new(),
            document: json!({"backend":"codex"}),
        };
        Self {
            name,
            owner,
            plan,
            first,
        }
    }

    fn request(&self, words: &[&str]) -> LaunchRequest {
        let words = ["alpha", self.name, "--round", STEP]
            .iter()
            .chain(words)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        LaunchRequest::parse(&words).expect("continuation")
    }

    fn record_path(&self) -> PathBuf {
        reservation_path(&self.owner.runs, self.name)
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(self.record_path()).expect("record")
    }

    /// Publish the record of the run and return its bytes.
    fn store(&self, record: &Value) -> Vec<u8> {
        publish_reservation(&self.record_path(), record).expect("reservation");
        self.bytes()
    }

    /// Turn a record of either host into one of this run.
    fn own(&self, mut record: Value) -> Value {
        record
            .as_object_mut()
            .expect("record")
            .retain(|key, _| key != "worker_uid");
        record["host"] = json!(RECORD_HOST);
        record["run"] = json!(self.name);
        record["worker_profile"] = json!(run_profile("alpha", self.name).expect("profile"));
        record["plan"] = json!({"backend":"codex","home":self.plan.home,
            "driver_dir":self.plan.driver_dir});
        record["rounds"][0]["driver_dir"] = json!(self.first);
        record["mail"][0]["delivery"] = json!("2026-01-01T00:00:00.000Z");
        record
    }

    fn settled(&self) -> Value {
        let mut record = self.own(failed_record());
        record["rounds"][0]["phase"] = json!("settled");
        record["rounds"][0]["reply"] = json!({"bytes":1});
        record["rounds"][0]["ended_by"] = json!("by-report");
        record
    }

    fn request_path(&self) -> PathBuf {
        self.plan.driver_dir.join("round-launch-review.json")
    }

    /// Reserve the next round as its launcher does, and return the settled bytes and the
    /// name of the attempt.
    fn attempt(&self) -> (Vec<u8>, String) {
        let mut saved = self.settled();
        let before = self.store(&saved);
        let request = self.request(&[]);
        let round = continuation_round(&saved, &request, &self.first, &saved["mail"][0])
            .expect("next round");
        begin_round(&mut saved, &self.plan, "alpha", STEP, round).expect("preparing record");
        let text = request_text(&self.plan, &saved, STEP, request.budget).expect("request");
        let nonce =
            rollback::prepare(&mut saved, &before, &format!("{text}\n")).expect("before-image");
        self.store(&saved);
        (before, nonce)
    }

    fn undo(&self, nonce: &str, helper: &HelperReceipt) -> String {
        let runs = Dir::open_root(&self.owner.runs).expect("held runs");
        Restoration {
            path: &self.record_path(),
            nonce,
            plan: &self.plan,
            root: &self.owner.runs,
            runs: &runs,
        }
        .refuse(LaneError::input("fixture", "primary"), helper)
        .line()
    }

    fn budget(&self) -> u64 {
        self.request(&[]).budget
    }
}

/// ´test:unit:windows-thread-choice-takes-the-two-options-only´
#[test]
fn windows_thread_choice_takes_the_two_options_only() {
    for choice in [ThreadChoice::Fresh, ThreadChoice::Resume] {
        assert_eq!(ThreadChoice::parse(choice.flag()).expect("option"), choice);
    }
    let error = ThreadChoice::parse("--thread").expect_err("unknown choice");
    assert_eq!((error.status, error.kind), (2, "round-choice"));
}

/// ´test:unit:windows-round-thread-comes-from-the-current-step-only´
#[test]
fn windows_round_thread_comes_from_the_current_step_only() {
    let run = Run::new("round-evidence");
    let read = || observed_step_thread(BoxBackend::Codex, &run.first, caller());
    assert_eq!(read().expect("no events"), None);

    let old = "{\"type\":\"thread.started\",\"thread_id\":\"old\"}\n";
    let new = "{\"type\":\"thread.started\",\"thread_id\":\"new\"}\n";
    file(
        &run.first,
        "events.jsonl",
        &private(),
        format!("{old}{new}").as_bytes(),
    );
    let marker = run.first.join(".event-start");
    file(
        &run.first,
        ".event-start",
        &private(),
        format!("{}\n", old.len()).as_bytes(),
    );
    assert_eq!(
        read().expect_err("start without a chain").kind,
        "round-thread"
    );

    let archive = folder(&run.first, "steps", &private().for_subtree());
    let earlier = folder(&archive, "dispatch", &private().for_subtree());
    file(&earlier, "event-start.txt", &private(), b"0\n");
    file(
        &earlier,
        "event-end.txt",
        &private(),
        format!("{}\n", old.len()).as_bytes(),
    );
    assert_eq!(read().expect("current step").as_deref(), Some("new"));

    fs::remove_dir_all(&archive).expect("remove archive");
    fs::write(&marker, b"0\n").expect("one step");
    let error = read().expect_err("two threads");
    assert_eq!(error.line(), "round-thread: step contains two thread ids");
}

/// ´test:unit:windows-round-evidence-refuses-links-and-foreign-writers´
#[test]
fn windows_round_evidence_refuses_links_and_foreign_writers() {
    let run = Run::new("round-links");
    let read = || observed_step_thread(BoxBackend::Codex, &run.first, caller());
    let events = file(
        &run.first,
        "events.jsonl",
        &private(),
        b"{\"type\":\"thread.started\",\"thread_id\":\"own\"}\n",
    );
    let marker = file(&run.first, ".event-start", &private(), b"0\n");
    assert_eq!(read().expect("own evidence").as_deref(), Some("own"));

    open_to_stranger(&marker);
    assert_eq!(read().expect_err("foreign boundary").kind, "round-thread");
    fs::remove_file(&marker).expect("remove boundary");
    file(&run.first, ".event-start", &private(), b"0\n");
    read().expect("own boundary");

    open_to_stranger(&events);
    assert_eq!(read().expect_err("foreign events").kind, "round-thread");
    fs::remove_file(&events).expect("remove events");
    junction(&events, &run.owner.home);
    assert_eq!(read().expect_err("linked events").kind, "round-thread");
    fs::remove_dir(&events).expect("remove link");

    let row = json!({"step":"dispatch","driver_dir":run.first});
    let record = json!({"rounds":[row]});
    let recorded = || recorded_step_dir(&run.plan, &record, &record["rounds"][0]);
    assert_eq!(recorded().expect("own directory"), run.first);
    let moved = run.owner.home.join("moved");
    fs::rename(&run.first, &moved).expect("move round");
    assert_eq!(recorded().expect_err("absent directory").status, 2);
    junction(&run.first, &moved);
    assert_eq!(recorded().expect_err("linked directory").status, 2);
    assert_eq!(read().expect_err("linked round").status, 2);
}

/// ´test:unit:windows-round-request-is-private-and-replaces-nothing´
#[test]
fn windows_round_request_is_private_and_replaces_nothing() {
    let run = Run::new("round-request");
    let (_, nonce) = run.attempt();
    let path = run.record_path();
    let publish = || record_round(&run.plan, &path, STEP, run.budget());
    let read = |prompt: &str| {
        crate::container_helper::requested_thread(&run.plan.driver_dir, prompt.as_bytes())
    };
    let prompt = "Read /mail/inbox/alpha.2026-01-01T00:00:00.000Z.letter. Step review.";
    assert_eq!(
        read(prompt).expect_err("absent request").kind,
        "round-thread"
    );

    assert_eq!(
        record_round(&run.plan, &path, STEP, run.budget() + 1)
            .expect_err("another budget")
            .kind,
        "round-evidence"
    );
    publish().expect("request");
    assert_eq!(read(prompt).expect("thread").as_deref(), Some("old-thread"));
    assert_eq!(
        read(&prompt.replace("alpha.", "beta."))
            .expect_err("another letter")
            .kind,
        "round-thread"
    );
    let request = run.request_path();
    let bytes = fs::read(&request).expect("request bytes");
    assert_eq!(
        publish().expect_err("second request").kind,
        "round-evidence"
    );
    assert_eq!(fs::read(&request).expect("kept request"), bytes);

    fs::remove_file(&request).expect("remove request");
    let temporary = format!(".round-launch-review-{nonce}.tmp");
    let foreign = file(&run.plan.driver_dir, &temporary, &private(), b"other");
    assert_eq!(publish().expect_err("taken name").kind, "round-evidence");
    assert_eq!(fs::read(&foreign).expect("kept file"), b"other");
    assert!(!request.exists());
    fs::remove_file(&foreign).expect("remove file");

    file(
        &run.plan.driver_dir,
        "round-launch-review.json",
        &shared(),
        &bytes,
    );
    assert_eq!(
        read(prompt).expect_err("foreign reader").kind,
        "round-thread"
    );
}

/// ´test:unit:windows-round-rollback-restores-the-exact-bytes´
#[test]
fn windows_round_rollback_restores_the_exact_bytes() {
    // The attempt can fail after each of its writes: the record, the request's temporary
    // name and the request itself.
    for written in 0..3 {
        let run = Run::new("round-restore");
        let (before, nonce) = run.attempt();
        let path = run.record_path();
        if written > 0 {
            record_round(&run.plan, &path, STEP, run.budget()).expect("request");
        }
        if written == 1 {
            fs::rename(
                run.request_path(),
                run.plan
                    .driver_dir
                    .join(format!(".round-launch-review-{nonce}.tmp")),
            )
            .expect("unpublished request");
        }
        let line = run.undo(&nonce, &HelperReceipt::default());
        assert_eq!(line, "fixture: primary; rollback: restored", "{written}");
        assert_eq!(run.bytes(), before);
        assert_eq!(names(&run.plan.driver_dir), ["1-1-1-dispatch"]);
        let evidence = run
            .owner
            .runs
            .join(format!(".round-refusal-{}-{nonce}.json", run.name));
        let evidence: Value =
            serde_json::from_slice(&fs::read(evidence).expect("evidence")).expect("JSON");
        assert_eq!(evidence["reason"], "fixture: primary");
    }
}

/// ´test:unit:windows-round-rollback-keeps-what-it-cannot-prove´
#[test]
fn windows_round_rollback_keeps_what_it_cannot_prove() {
    let kept = |change: &dyn Fn(&Run, &str), expected: &str| {
        let run = Run::new("round-kept");
        let (before, nonce) = run.attempt();
        record_round(&run.plan, &run.record_path(), STEP, run.budget()).expect("request");
        change(&run, &nonce);
        let attempt = run.bytes();
        let line = run.undo(&nonce, &HelperReceipt::default());
        assert!(line.starts_with("fixture: primary; retained: "), "{line}");
        assert!(line.contains(expected), "{expected}: {line}");
        assert_eq!(run.bytes(), attempt, "{expected}");
        assert_ne!(attempt, before);
        assert!(run.request_path().exists(), "{expected}");
    };
    kept(
        &|run, nonce| rollback::intent(&run.record_path(), nonce).expect("intent"),
        "dispatch-intent",
    );
    kept(
        &|run, _| {
            fs::remove_file(run.request_path()).expect("remove request");
            file(
                &run.plan.driver_dir,
                "round-launch-review.json",
                &private(),
                b"other",
            );
        },
        "request bytes differ",
    );
    kept(
        &|run, _| open_to_stranger(&run.request_path()),
        "request custody differs",
    );
    kept(
        &|run, _| {
            fs::hard_link(run.request_path(), run.owner.home.join("second")).expect("second name");
        },
        "request custody differs",
    );
    kept(
        &|run, nonce| {
            file(
                &run.owner.runs,
                &format!(".reservation-{nonce}.tmp"),
                &private(),
                b"",
            );
        },
        "reservation temporary retained",
    );
    kept(
        &|run, _| {
            let mut record: Value = serde_json::from_slice(&run.bytes()).expect("record");
            record["round_rollback"]["before"] = json!("{}");
            run.store(&record);
        },
        "before-image differs",
    );
}

/// A process that ends with its test, also when the test fails.
struct Holder(Child);

impl Drop for Holder {
    fn drop(&mut self) {
        let _ended = self.0.kill();
        let _status = self.0.wait();
    }
}

/// ´test:unit:windows-round-rollback-waits-for-helper-and-channel´
#[test]
fn windows_round_rollback_waits_for_helper_and_channel() {
    let run = Run::new("round-channel");
    let (before, nonce) = run.attempt();
    let attempt = run.bytes();

    let helper = Holder(
        Command::new(system_program("ping.exe"))
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .expect("helper"),
    );
    let receipt = HelperReceipt::default();
    let pid = helper.0.id();
    receipt.started(pid, launch_process_start(pid).expect("stamp"));
    let line = run.undo(&nonce, &receipt);
    assert!(
        line.ends_with("retained: round-rollback: process-absence"),
        "{line}"
    );
    drop(helper);
    // The helper is gone, but a worker that it started could remain in its unit.
    let line = run.undo(&nonce, &receipt);
    assert!(
        line.ends_with("retained: round-rollback: the unit of the helper was not seen to be empty"),
        "{line}"
    );
    assert_eq!(run.bytes(), attempt);
    receipt.emptied();

    let profile = run_profile("alpha", run.name).expect("profile");
    let name = crate::engine_gate::proxy_channel(&profile);
    let served = channel::listen(&name, &[]).expect("served channel");
    let line = run.undo(&nonce, &receipt);
    assert!(line.contains("is still served"), "{line}");
    assert_eq!(run.bytes(), attempt);
    drop(served);
    let line = run.undo(&nonce, &receipt);
    assert!(line.ends_with("rollback: restored"), "{line}");
    assert_eq!(run.bytes(), before);
}

/// ´test:unit:windows-round-settles-from-its-own-report-and-thread´
#[test]
fn windows_round_settles_from_its_own_report_and_thread() {
    let run = Run::new("round-settle");
    let next = folder(
        &run.plan.driver_dir,
        "2-2-2-review",
        &private().for_subtree(),
    );
    let mut saved = run.own(failed_record());
    let round = continuation_round(
        &saved,
        &run.request(&["--fresh-thread"]),
        &next,
        &saved["mail"][0],
    )
    .expect("fresh round");
    begin_round(&mut saved, &run.plan, "alpha", STEP, round).expect("record");
    saved["phase"] = json!("started");
    run.store(&saved);
    let line = format!("RUN-REPORT lane=review exit=0 dir={}\n", next.display());
    let stored = || {
        read_reservation(&run.record_path())
            .expect("read")
            .expect("record")
    };

    let other = line.replace("2-2-2", "3-3-3");
    assert_eq!(
        record_step_directory(&run.plan, run.name, STEP, &other)
            .expect_err("another directory")
            .kind,
        "round-record"
    );
    let report = file(&next, "run-report.txt", &private(), line.as_bytes());
    file(&next, ".event-start", &private(), b"0\n");
    let events = file(&next, "events.jsonl", &private(), b"");
    recover_step_directory(&run.plan, run.name).expect("reported directory");
    let waiting = stored();
    assert_eq!(waiting["rounds"][1]["phase"], "awaiting-settlement");

    let reply = json!({"bytes":1,"sha256":"a"});
    let error = record_settlement(&run.plan, "alpha", run.name, &reply).expect_err("no thread");
    assert_eq!(error.kind, "round-thread");
    assert_eq!(stored()["rounds"][1]["phase"], "failed");
    assert_eq!(stored()["thread_id"], "old-thread");

    run.store(&waiting);
    fs::write(
        &events,
        b"{\"type\":\"thread.started\",\"thread_id\":\"new-thread\"}\n",
    )
    .expect("own thread");
    open_to_stranger(&report);
    assert_eq!(
        record_settlement(&run.plan, "alpha", run.name, &reply)
            .expect_err("foreign report")
            .kind,
        "round-directory"
    );
    fs::remove_file(&report).expect("remove report");
    file(&next, "run-report.txt", &private(), line.as_bytes());
    run.store(&waiting);
    record_settlement(&run.plan, "alpha", run.name, &reply).expect("settlement");
    let settled = stored();
    assert_eq!(settled["thread_id"], "new-thread");
    assert_eq!(settled_round_end(&settled).expect("end"), "by-report");
}

/// Execute a checked round, whose helper program is absent.
///
/// ´test:unit:windows-round-that-cannot-start-its-helper-is-restored´
#[test]
fn windows_round_that_cannot_start_its_helper_is_restored() {
    let run = Run::new("round-helper");
    let before = run.store(&run.settled());
    let record: Value = serde_json::from_slice(&before).expect("record");
    let home = Dir::open_root(&run.owner.home).expect("held home");
    let runs = Dir::open_root(&run.owner.runs).expect("held runs");
    let environment = std::collections::BTreeMap::new();
    let request = run.request(&[]);
    let execute = |record: &Value| {
        Continuation {
            owner_home: &run.owner.home,
            request: &request,
            plan: &run.plan,
            record,
            binding: &record["mail"][0],
            letter: "alpha.2026-01-01T00:00:00.000Z.letter",
            step: STEP,
            directory: &run.first,
            argv: Vec::new(),
            entry_program: Path::new(ENTRY),
            environment: &environment,
            home: &home,
            root: &run.owner.runs,
            runs: &runs,
            lane_bin: Path::new(r"C:\fixture\lane.exe"),
            began: Instant::now(),
        }
        .run(&mut |_| panic!("a restored round has no report"))
        .expect_err("no round")
    };
    let mut previewed = record.clone();
    previewed["thread_id"] = json!("other-thread");
    let error = execute(&previewed);
    assert_eq!(
        error.line(),
        "round-record: reservation changed during preview"
    );
    assert_eq!(run.bytes(), before);
    let refusals = || {
        names(&run.owner.runs)
            .into_iter()
            .filter(|name| name.starts_with(".round-refusal-"))
            .count()
    };
    assert_eq!(refusals(), 0);

    let error = execute(&record);
    assert_eq!((error.status, error.kind), (2, "owner-program"));
    assert!(error.detail.ends_with("; rollback: restored"), "{error}");
    assert_eq!(run.bytes(), before);
    assert_eq!(names(&run.plan.driver_dir), ["1-1-1-dispatch"]);
    assert_eq!(refusals(), 1);
}

/// ´test:unit:windows-resumed-worker-names-the-thread´
#[test]
fn windows_resumed_worker_names_the_thread() {
    for (text, tail) in [
        (CODEX, &["resume", "thread-1", "-"][..]),
        (CLAUDE, &["--resume", "thread-1"]),
    ] {
        let mut plan = Plan {
            home: PathBuf::new(),
            driver_dir: PathBuf::new(),
            letter: PathBuf::new(),
            document: document(text),
        };
        let first = worker_command(&plan, None).expect("first command");
        let next = worker_command(&plan, Some("thread-1")).expect("resumed command");
        assert!(next.ends_with(&tail.iter().map(ToString::to_string).collect::<Vec<_>>()));
        assert!(!first.contains(&"thread-1".to_owned()));
        assert_eq!(next.len(), first.len() + 2);
        for thread in ["", "-c", "two words", "a/b"] {
            let error = worker_command(&plan, Some(thread)).expect_err("malformed thread");
            assert_eq!(error.line(), "round-thread: request thread is malformed");
        }
        let saved = plan.document.clone();
        let selection = json!({"model":"fixture-model","effort":"high"});
        select_launch_model(&mut plan, &selection).expect("bound model");
        let next = worker_command(&plan, Some("thread-1")).expect("resumed command");
        assert!(next.contains(&"fixture-model".to_owned()));
        assert!(next.ends_with(&tail.iter().map(ToString::to_string).collect::<Vec<_>>()));
        plan.document = saved.clone();
        let arguments = saved["confinement"]["arguments"]
            .as_array()
            .expect("arguments");
        // Another first word, and for each vendor a boundary that its resumption needs.
        let mut shifted = arguments.clone();
        shifted.insert(0, json!("--other"));
        let mut bounded = arguments.clone();
        bounded.push(json!("--resume"));
        for changed in [shifted, bounded] {
            plan.document["confinement"]["arguments"] = json!(changed);
            let error = worker_command(&plan, Some("thread-1")).expect_err("boundary");
            assert_eq!((error.status, error.kind), (2, "round-thread"));
            worker_command(&plan, None).expect("a fresh thread needs no boundary");
        }
        plan.document = saved;
        plan.document = json!({"engine":"container-box","runtime_argv":["podman"],
            "backend":plan.document["backend"]});
        let error = worker_command(&plan, None).expect_err("container");
        assert_eq!(error.kind, "host-unsupported");
    }
}

/// Give the loop a complete configuration and its settled run the current plan.
fn configured(run: &mut Run) -> Value {
    let home = &run.owner.home;
    let tools = folder(home, "tools", &private());
    let bin = folder(&tools, "bin", &private());
    file(&bin, "codex.exe", &private(), &image(0x8664, 0x0002));
    let loops = home.join(r".config\loops");
    file(
        &loops,
        "allocations.toml",
        &private(),
        b"[alpha]\nworkers = ['a']\n",
    );
    let settings = format!(
        "runs_root = '{}'\n\
         backend_argv = {{ codex = ['C:\\fixture\\codex.exe'] }}\n\
         driver_argv = ['C:\\fixture\\driver.exe']\n\
         entry_bin = 'C:\\fixture\\entry.exe'\n\
         image_digest = 'sha256:{}'\n\
         template_dir = '{}'\n\
         resources = {{ memory_bytes = 2147483648, pids_max = 128, cpu_shares = 512 }}\n",
        run.owner.runs.display(),
        "a".repeat(64),
        tools.display()
    );
    let configuration = loops.join("alpha");
    fs::remove_file(configuration.join("workers.toml")).expect("replace settings");
    file(
        &configuration,
        "workers.toml",
        &private(),
        settings.as_bytes(),
    );
    let (mut plan, _) =
        crate::load_launch_preview_plan(home, "alpha", run.name, Some(BoxBackend::Codex))
            .expect("plan");
    let selection = json!({"model":"fixture-model","effort":"high",
        "model_source":"launch-flag","effort_source":"launch-flag"});
    select_launch_model(&mut plan, &selection).expect("bound model");
    run.plan = plan;
    let mut record = run.settled();
    record["plan"] = run.plan.document.clone();
    record["model_selection"] = selection;
    record
}

/// ´test:unit:windows-resume-judges-the-reservation-before-any-write´
#[test]
fn windows_resume_judges_the_reservation_before_any_write() {
    let mut run = Run::new("round-judge");
    let record = configured(&mut run);
    accept_program(ENTRY.into());
    let asked = Cell::new(false);
    let refused = |record: &Value, words: &[&str]| {
        let before = run.store(record);
        let error = resume_with(
            &run.owner.home,
            &run.request(words),
            &mut |_| panic!("a refused round has no report"),
            Path::new(r"C:\fixture\lane.exe"),
            |_, _, _| Ok(String::new()),
            |_, _, _| {
                asked.set(true);
                Ok(json!({"step":STEP,"inbox_name":"another"}))
            },
            |_, _| panic!("no refused round reaches the home"),
        )
        .expect_err("no round");
        assert_eq!(run.bytes(), before, "{error}");
        assert_eq!(names(&run.plan.driver_dir), ["1-1-1-dispatch"]);
        assert_eq!(error.status, 2, "{error}");
        error
    };
    // The control passes every check of the reservation and fails at its delivery.
    for words in [&[][..], &["--dry-run"]] {
        assert_eq!(refused(&record, words).kind, "mail-delivery");
        assert!(asked.replace(false));
    }

    let mut changed = record.clone();
    changed["plan"]["image_digest"] = json!(format!("sha256:{}", "b".repeat(64)));
    assert_eq!(refused(&changed, &[]).kind, "plan-read");
    let mut rotated = record.clone();
    rotated["rotation"] = json!({});
    assert_eq!(refused(&rotated, &[]).kind, "rotate-record");
    let mut selected = record.clone();
    selected["model_selection"]["model"] = json!("another-model");
    assert_eq!(refused(&selected, &[]).kind, "plan-read");
    let mut started = record.clone();
    started["phase"] = json!("started");
    assert_eq!(refused(&started, &[]).kind, "round-state");
    let mut used = record.clone();
    used["rounds"][0]["step"] = json!(STEP);
    assert_eq!(refused(&used, &[]).kind, "round-step");
    let mut unbound = record.clone();
    unbound["mail"] = json!([]);
    assert_eq!(refused(&unbound, &[]).kind, "mail-delivery");
    for (key, line) in [
        ("delivery", "mail-delivery: delivery instant absent"),
        ("inbox_name", "mail-delivery: inbox name absent"),
    ] {
        let mut unnamed = record.clone();
        unnamed["mail"][0][key] = Value::Null;
        assert_eq!(refused(&unnamed, &[]).line(), line);
    }
    let mut failed = record.clone();
    failed["rounds"][0]["phase"] = json!("failed");
    failed["rounds"][0]["reply"] = Value::Null;
    assert_eq!(refused(&failed, &[]).kind, "round-choice");
    assert_eq!(refused(&record, &["--fresh-thread"]).kind, "round-choice");
    assert!(!asked.get(), "each refusal precedes the delivery");
}

/// ´test:unit:windows-resume-keeps-the-attempt-wall-of-the-run´
#[test]
fn windows_resume_keeps_the_attempt_wall_of_the_run() {
    let mut run = Run::new("round-wall");
    let mut record = configured(&mut run);
    accept_program(ENTRY.into());
    let resumed = |record: &Value| {
        let before = run.store(record);
        let error = resume_with(
            &run.owner.home,
            &run.request(&[]),
            &mut |_| panic!("a refused round has no report"),
            Path::new(r"C:\fixture\lane.exe"),
            |_, _, _| Ok(String::new()),
            verify_delivery,
            |_, _| panic!("no refused round reaches the home"),
        )
        .expect_err("no round");
        assert_eq!(run.bytes(), before);
        error.line()
    };
    let delivery = "host-unsupported: launch --round requires a mail store";
    // The run was started with a wall that the settings do not name.
    record["plan"]["attempt_wall_seconds"] = json!(600);
    assert_eq!(resumed(&record), delivery);
    record["plan"]["attempt_wall_seconds"] = json!(0);
    assert!(resumed(&record).starts_with("attempt-wall: "));

    // The settings name another wall than the run, or one that the run lacks.
    let settings = run.owner.home.join(r".config\loops\alpha\workers.toml");
    let mut text = fs::read_to_string(&settings).expect("settings");
    text.push_str("attempt_wall_seconds = 900\n");
    fs::write(&settings, text).expect("changed settings");
    record["plan"]["attempt_wall_seconds"] = json!(600);
    assert_eq!(resumed(&record), delivery);
    record["plan"]
        .as_object_mut()
        .expect("plan")
        .remove("attempt_wall_seconds");
    assert_eq!(resumed(&record), delivery);
}

/// The preview judges the round and names what refuses its settlement; nothing is written.
///
/// ´test:unit:windows-interrupted-round-refuses-before-any-write´
#[test]
fn windows_interrupted_round_refuses_before_any_write() {
    let mut run = Run::new("round-interrupted");
    let mut record = configured(&mut run);
    record["phase"] = json!("started");
    record["active_round"] = json!(STEP);
    record["driver_end"] = json!({"state":"completed","successful":true});
    let mut round = record["rounds"][0].clone();
    round["step"] = json!(STEP);
    round["phase"] = json!("awaiting-settlement");
    record["rounds"].as_array_mut().expect("rounds").push(round);
    assert!(interrupted_round(&record, STEP));
    record["letter_source"] = json!(run.owner.home.join("letter.md"));
    for role in ["launcher", "driver_entry", "helper", "helper_parent"] {
        record[format!("{role}_pid")] = json!(DEAD_LOCK_PID);
        record[format!("{role}_start")] = json!(1);
    }
    let custody = folder(
        &run.owner.runs,
        &format!(".launch-{}", run.name),
        &private(),
    );
    super::super::start_host::tests::store_attempt(&custody, 0, "removed");
    let before = run.store(&record);
    let listing = names(&run.owner.runs);
    let judged = |words: &[&str]| {
        let result = resume(
            &run.owner.home,
            &run.request(words),
            &mut |_| panic!("a refused settlement has no report"),
            Path::new(r"C:\fixture\lane.exe"),
        );
        assert_eq!(run.bytes(), before, "{words:?}");
        assert_eq!(names(&run.plan.driver_dir), ["1-1-1-dispatch"]);
        assert_eq!(names(&run.owner.runs), listing);
        result
    };
    let refusal = judged(&[]).expect_err("no settlement");
    // Without a recorded unit nothing can show that the processes of the round are gone.
    assert_eq!((refusal.status, refusal.kind), (2, "run-scope-record"));
    let report = judged(&["--dry-run"]).expect("preview");
    assert_eq!(
        report["interrupted_settlement"]["state"],
        "would-complete-interrupted-settlement"
    );
    assert_eq!(report["start_refusals"], json!([refusal.line()]));
    for (words, kind) in [
        (["--fresh-thread"].as_slice(), "round-choice"),
        (&["--expect-digest", &"a".repeat(64)], "settlement-digest"),
    ] {
        let error = judged(words).expect_err("no settlement");
        assert_eq!((error.status, error.kind), (2, kind));
    }
}

/// ´test:unit:windows-resume-asks-the-entry-before-the-mail-binding´
#[test]
fn windows_resume_asks_the_entry_before_the_mail_binding() {
    let mut run = Run::new("round-entry");
    let mut record = configured(&mut run);
    // Without a binding, each refusal below would be another one in the other order.
    record["mail"] = json!([]);
    let before = run.store(&record);
    let error = resume(
        &run.owner.home,
        &run.request(&[]),
        &mut |_| panic!("a refused round has no report"),
        Path::new(r"C:\fixture\lane.exe"),
    )
    .expect_err("absent entry");
    assert_eq!((error.status, error.kind), (2, "owner-program"));

    accept_program(ENTRY.into());
    let error = resume_with(
        &run.owner.home,
        &run.request(&[]),
        &mut |_| panic!("a refused round has no report"),
        Path::new(r"C:\fixture\lane.exe"),
        |entry, _, _| {
            assert_eq!(entry, Path::new(ENTRY));
            Err(LaneError::input("entry-version", "another deployment"))
        },
        |_, _, _| panic!("a mismatched pair reaches no delivery"),
        |_, _| panic!("a mismatched pair reaches no home"),
    )
    .expect_err("another version");
    assert_eq!((error.status, error.kind), (2, "entry-version"));
    assert_eq!(run.bytes(), before);
}

/// ´test:unit:windows-resume-is-refused-without-a-mail-store´
#[test]
fn windows_resume_is_refused_without_a_mail_store() {
    let mut run = Run::new("round-mail");
    let record = configured(&mut run);
    accept_program(ENTRY.into());
    let before = run.store(&record);
    for words in [&[][..], &["--dry-run"]] {
        let error = resume_with(
            &run.owner.home,
            &run.request(words),
            &mut |_| panic!("a refused round has no report"),
            Path::new(r"C:\fixture\lane.exe"),
            |_, _, _| Ok(String::new()),
            verify_delivery,
            |_, _| panic!("no refused round reaches the home"),
        )
        .expect_err("no round");
        assert_eq!(
            (error.status, error.line().as_str()),
            (2, "host-unsupported: launch --round requires a mail store")
        );
    }
    assert_eq!(run.bytes(), before);

    fs::remove_file(run.record_path()).expect("remove record");
    let error = resume(
        &run.owner.home,
        &run.request(&[]),
        &mut |_| panic!("no report"),
        Path::new(r"C:\fixture\lane.exe"),
    )
    .expect_err("no run");
    assert_eq!((error.status, error.kind), (2, "round-record"));
}
