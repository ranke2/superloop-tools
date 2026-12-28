//! The tests take the host's own git; the check of the program has its test in
//! `checkout.rs`.

use std::fs;
use std::os::windows::fs::OpenOptionsExt as _;

use super::*;
use crate::engine_gate::fixtures::{CLAUDE, CODEX};
use crate::home::make_home;
use crate::launch::checkout::use_host_git;
use crate::launch::checkpoint::CheckpointRequest;
use crate::launch::harvest::harvest_fields;
use crate::launch::reaping::tests::Owner;
use crate::launch::seed::fixtures::{commit, git};
use crate::launch::{RECORD_HOST, read_reservation};
use crate::pinned::fixtures::{folder, junction, open_to_stranger, private};

/// A settled run with one reply and one repository, kept by one checkpoint.
struct Run {
    owner: Owner,
    plan: Plan,
    object: String,
}

impl Run {
    fn new() -> Self {
        use_host_git();
        let owner = Owner::new();
        folder(
            &folder(&owner.home, ".cache", &private()),
            "tmp",
            &private(),
        );
        let (mut plan, settings) =
            crate::load_plan_for_record(&owner.home, "alpha", "r").expect("paths of the run");
        plan.document = document(&plan, CODEX, "codex");
        make_home(&owner.home, &plan, &settings, b"Do the work.\n").expect("home");
        fs::write(plan.home.join(".local/outbox/reply.md"), b"reply").expect("reply");
        let bare = plan.home.join(".local/sources/tool.git");
        fs::create_dir(&bare).expect("bare");
        git(&bare, &["init", "-q", "--bare", "--template="]);
        let object = commit(&bare, None, "lane");
        git(&bare, &["update-ref", "refs/heads/lane/r", &object]);
        owner.store(&json!({
            "schema": 1,
            "host": RECORD_HOST,
            "phase": "settled",
            "loop": "alpha",
            "run": "r",
            "worker_profile": run_profile("alpha", "r").expect("profile"),
            "plan": plan.document,
            "active_round": "dispatch",
            "rounds": [{
                "step": "dispatch",
                "phase": "settled",
                "ended_by": "by-report",
                "reply_designation": {"state": "unmeasured"},
            }],
            "declared_sources": [],
            "harvest_agreement": null,
            "collection": null,
        }));
        let run = Self {
            owner,
            plan,
            object,
        };
        run.checkpoint(false).expect("checkpoint");
        run
    }

    fn checkpoint(&self, dry_run: bool) -> Result<Value, LaneError> {
        let request = CheckpointRequest {
            loop_name: "alpha".into(),
            run: "r".into(),
            dry_run,
            invocation_token: None,
        };
        checkpoint::run(&self.owner.home, &request)
    }

    fn request(&self, dry_run: bool) -> HarvestRequest {
        HarvestRequest {
            loop_name: "alpha".into(),
            run: "r".into(),
            gate_object: self.object.clone(),
            dry_run,
        }
    }

    fn harvest(&self, dry_run: bool) -> Result<Value, LaneError> {
        run(&self.owner.home, &self.request(dry_run))
    }

    fn record(&self) -> Value {
        read_reservation(&self.owner.record_path())
            .expect("record")
            .expect("present record")
    }

    fn inside(&self, relative: &str) -> PathBuf {
        self.plan.home.join(relative)
    }

    /// A folder beside the home with one file that no harvest may touch.
    fn outside(&self) -> PathBuf {
        let outside = folder(&self.owner.home, "outside", &private());
        fs::write(outside.join("keep"), b"outside").expect("outside file");
        outside
    }

    /// Require a refusal before the first removal, which records neither an agreement nor
    /// a collection.
    ///
    /// The bytes are read without the record's reader, which refuses a changed record too.
    fn refused(&self, kind: &str) -> LaneError {
        let before = self.owner.bytes();
        let error = self.harvest(false).expect_err("refused harvest");
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        assert_eq!(self.owner.bytes(), before);
        let record: Value = serde_json::from_slice(&before).expect("JSON");
        assert!(record["harvest_agreement"].is_null());
        assert!(record["collection"].is_null());
        assert!(self.inside("brief.txt").exists());
        error
    }
}

/// The plan fixture of a provider, moved to the paths of this run.
fn document(plan: &Plan, text: &str, backend: &str) -> Value {
    let place = json!(plan.home).to_string();
    let moved = text.replace(
        r"C:\\profiles\\owner\\.cache\\tmp\\lane-alpha-r1",
        place.trim_matches('"'),
    );
    let mut document: Value = serde_json::from_str(&moved).expect("plan fixture");
    document["backend"] = json!(backend);
    document["run"] = json!("r");
    document["confinement"]["role"]["run"]["run"] = json!("r");
    document["home"] = json!(plan.home);
    document["driver_dir"] = json!(plan.driver_dir);
    document["letter"] = json!(plan.letter);
    document
}

fn kept(outside: &Path) {
    assert_eq!(
        fs::read(outside.join("keep")).expect("outside file"),
        b"outside"
    );
}

/// ´test:unit:windows-harvest-previews-then-collects-without-following-links´
#[test]
fn windows_harvest_previews_then_collects_without_following_links() {
    let run = Run::new();
    let outside = run.outside();
    junction(&run.inside(".codex").join("link"), &outside);
    junction(&run.inside(".cache").join("work").join("link"), &outside);
    let fixed = run.inside(".codex").join("fixed");
    fs::write(&fixed, b"state").expect("state file");
    let mut permissions = fs::metadata(&fixed).expect("metadata").permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&fixed, permissions).expect("read-only file");

    let before = run.owner.bytes();
    let preview = run.harvest(true).expect("preview");
    assert_eq!(preview["changed"], false);
    assert_eq!(preview["agreement"], "would-record");
    assert_eq!(preview["not_preserved"], "alternate data streams");
    let planned = preview["would_remove"].as_array().expect("planned paths");
    assert_eq!(planned.last(), Some(&json!(".")));
    assert!(planned.contains(&json!(r".codex\link")), "{planned:?}");
    assert!(!planned.contains(&json!(r".codex\link\keep")));
    assert_eq!(run.owner.bytes(), before);
    assert!(fixed.exists());

    let report = run.harvest(false).expect("collection");
    assert_eq!(report["collection"]["state"], "collected");
    assert_eq!(report["collection"]["planned"], preview["would_remove"]);
    assert!(!run.plan.home.exists());
    kept(&outside);
    let copy = run.plan.driver_dir.join("preserved").join("1");
    assert_eq!(
        fs::read(copy.join("outbox").join("reply.md")).expect("preserved reply"),
        b"reply"
    );
    assert_eq!(run.record()["harvest_agreement"]["gate_object"], run.object);
    assert_eq!(run.harvest(false).expect("repetition")["changed"], false);
}

/// ´test:unit:windows-harvest-refuses-links-in-protected-and-preserved-folders´
#[test]
fn windows_harvest_refuses_links_in_protected_and_preserved_folders() {
    let run = Run::new();
    let outside = run.outside();
    for (folder, kind) in [
        (".ssh", "harvest-collection"),
        (r".local\inbox", "harvest-collection"),
        (r".local\outbox", "harvest-unpreserved"),
        (r".local\sources", "harvest-unpreserved"),
    ] {
        let link = run.inside(folder).join("link");
        junction(&link, &outside);
        run.refused(kind);
        fs::remove_dir(&link).expect("removed link");
    }
    kept(&outside);
    run.harvest(true).expect("clean home");
}

/// ´test:unit:windows-harvest-stops-at-an-open-file-and-the-next-one-continues´
#[test]
fn windows_harvest_stops_at_an_open_file_and_the_next_one_continues() {
    let run = Run::new();
    let log = run.inside(".codex").join("log");
    fs::write(&log, b"state").expect("log");
    // Reading and writing are shared, deletion is not, as for an ordinary open program.
    let open = fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&log)
        .expect("open file");
    let error = run.harvest(false).expect_err("open file");
    assert_eq!(error.kind, "harvest-collection");
    assert!(error.detail.contains("log"), "{error}");
    let stopped = run.record()["collection"].clone();
    assert_eq!(stopped["state"], "refused");
    assert_eq!(stopped["component"], r".codex\log");
    let remaining = stopped["remaining"].as_array().expect("remaining paths");
    assert_eq!(remaining.first(), Some(&json!(r".codex\log")));
    assert_eq!(remaining.last(), Some(&json!(".")));
    assert!(log.exists());

    // A newer checkpoint would bar the continuation.
    let before = run.owner.bytes();
    for dry_run in [true, false] {
        let error = run.checkpoint(dry_run).expect_err("started collection");
        assert_eq!((error.status, error.kind), (2, "checkpoint-collection"));
    }
    assert_eq!(run.owner.bytes(), before);
    assert!(!run.plan.driver_dir.join("preserved").join("2").exists());

    // Nothing that the first removal did not plan goes with the rest.
    let late = run.inside(".codex").join("late");
    fs::write(&late, b"late").expect("late file");
    let error = run.harvest(false).expect_err("unplanned entry");
    assert_eq!((error.status, error.kind), (2, "harvest-collection"));
    assert!(error.detail.contains("did not plan"), "{error}");
    fs::remove_file(&late).expect("removed entry");

    // Equal size, other bytes: only the digest tells.
    let reply = run.inside(".local/outbox/reply.md");
    fs::write(&reply, b"REPLY").expect("changed reply");
    let error = run.harvest(false).expect_err("changed reply");
    assert_eq!((error.status, error.kind), (2, "harvest-unpreserved"));
    fs::write(&reply, b"reply").expect("restored reply");
    assert_eq!(run.record()["collection"], stopped);

    drop(open);
    let preview = run.harvest(true).expect("preview");
    assert_eq!(preview["would_remove"], stopped["remaining"]);
    assert_eq!(run.record()["collection"], stopped);
    let report = run.harvest(false).expect("continuation");
    assert_eq!(report["continued"], true);
    assert_eq!(report["collection"]["state"], "collected");
    assert_eq!(report["collection"]["planned"], stopped["planned"]);
    assert!(!run.plan.home.exists());
}

/// ´test:unit:windows-harvest-refuses-changed-added-and-missing-evidence´
#[test]
fn windows_harvest_refuses_changed_added_and_missing_evidence() {
    let run = Run::new();
    let reply = run.inside(".local/outbox/reply.md");
    fs::write(&reply, b"REPLY").expect("changed reply");
    let error = run.refused("harvest-unpreserved");
    assert!(error.detail.contains("changed file"), "{error}");

    fs::remove_file(&reply).expect("missing reply");
    run.refused("harvest-unpreserved");

    fs::write(&reply, b"reply").expect("restored reply");
    let added = run.inside(".local/outbox/added");
    fs::write(&added, b"").expect("added file");
    let error = run.refused("harvest-unpreserved");
    assert!(error.detail.contains("added file"), "{error}");
    fs::remove_file(&added).expect("removed file");
    run.harvest(true).expect("preserved home");
}

/// ´test:unit:windows-harvest-judges-an-entry-again-before-its-removal´
#[test]
fn windows_harvest_judges_an_entry_again_before_its_removal() {
    let run = Run::new();
    let outside = run.outside();
    let record = run.record();
    let worker = Party::Worker {
        loop_name: "alpha",
        run: "r",
    };
    let owners = owner_map(&record, &run.plan.home, Party::Owner, worker).expect("parties");
    let recorded = recorded_files(&record["checkpoints"][0]).expect("checkpoint");
    let home = HeldDir::open_root(&run.plan.home).expect("held home");
    let remove = |relative: &str| remove_entry(&home, relative, &owners, &recorded);

    let reply = run.inside(".local/outbox/reply.md");
    fs::write(&reply, b"REPLY").expect("changed reply");
    let error = remove(r".local\outbox\reply.md").expect_err("changed reply");
    assert_eq!(error.kind, "harvest-unpreserved");
    fs::write(&reply, b"reply").expect("restored reply");
    remove(r".local\outbox\reply.md").expect("preserved reply");
    assert!(!reply.exists());
    let error = remove(r".local\outbox\reply.md").expect_err("absent reply");
    assert_eq!(error.kind, "harvest-path");
    junction(&reply, &outside);
    let error = remove(r".local\outbox\reply.md").expect_err("link in place of the reply");
    assert_eq!((error.status, error.kind), (2, "harvest-unpreserved"));
    assert!(fs::symlink_metadata(&reply).is_ok());

    let config = run.inside(".ssh/config");
    fs::remove_file(&config).expect("removed input");
    junction(&config, &outside);
    let error = remove(r".ssh\config").expect_err("link in a protected place");
    assert_eq!(error.kind, "harvest-collection");
    assert!(fs::symlink_metadata(&config).is_ok());

    // A folder of the way that became a link is refused and not entered.
    let work = run.inside(".cache").join("work");
    fs::remove_dir_all(&work).expect("removed folder");
    junction(&work, &outside);
    let error = remove(r".cache\work\keep").expect_err("link on the way");
    assert_eq!(error.kind, "harvest-path");
    kept(&outside);
}

/// ´test:unit:windows-harvest-judges-foreign-writers-by-their-place´
#[test]
fn windows_harvest_judges_foreign_writers_by_their_place() {
    let run = Run::new();
    open_to_stranger(&run.inside(".codex").join("config.toml"));
    let preview = run.harvest(true).expect("replaceable state");
    assert_eq!(preview["writable_collected_first"], r".codex\config.toml");

    open_to_stranger(&run.inside(".local/outbox/reply.md"));
    let error = run.refused("harvest-path");
    assert!(error.detail.contains("untrusted-replacer"), "{error}");
}

/// ´test:unit:windows-harvest-refuses-what-its-plan-does-not-name´
#[test]
fn windows_harvest_refuses_what_its_plan_does_not_name() {
    let run = Run::new();
    let foreign = run.inside(".claude");
    fs::create_dir(&foreign).expect("other state folder");
    let error = run.refused("harvest-collection");
    assert!(error.detail.contains("unexpected fixed input"), "{error}");
    fs::remove_dir(&foreign).expect("removed folder");

    let record = run.record();
    let changed = |edit: &dyn Fn(&mut Value), kind: &str| {
        let mut other = record.clone();
        edit(&mut other);
        run.owner.store(&other);
        run.refused(kind);
        run.owner.store(&record);
    };
    changed(
        &|record| record["plan"]["confinement"]["grants"][0]["rights"] = json!("modify"),
        "harvest-plan",
    );
    changed(
        &|record| {
            record["worker_profile"] = json!(run_profile("alpha", "other").expect("profile"));
        },
        "harvest-record",
    );
    changed(
        &|record| record["rounds"][0]["ended_by"] = Value::Null,
        "harvest-record",
    );
    changed(
        &|record| record["plan"] = document(&run.plan, CLAUDE, "claude"),
        "backend-unavailable",
    );

    let request = HarvestRequest {
        gate_object: "b".repeat(40),
        ..run.request(false)
    };
    let error = super::run(&run.owner.home, &request).expect_err("another object");
    assert_eq!((error.status, error.kind), (2, "harvest-mismatch"));
    run.harvest(true).expect("unchanged run");
}

/// ´test:unit:windows-harvest-explains-an-interrupted-removal-before-it-continues´
#[test]
fn windows_harvest_explains_an_interrupted_removal_before_it_continues() {
    let run = Run::new();
    let preview = run.harvest(true).expect("preview");
    let place = |path: &Path| {
        descriptor_identity(&HeldDir::open_root(path).expect("held folder")).expect("identity")
    };
    let mut record = run.record();
    record["harvest_agreement"] = json!({"checkpoint_index": 1,
        "preserved_object": run.object, "gate_object": run.object, "instant_unix_ns": 1});
    // An agreement of an earlier harvest stays the one that the record names.
    run.owner.store(&record);
    let kept = run.harvest(true).expect("preview with an agreement");
    assert_eq!(kept["agreement"], "would-keep");
    record["collection"] = json!({"checkpoint_index": 1, "state": "removing",
        "instant_unix_ns": 2, "planned": preview["would_remove"],
        "writable_collected_first": null, "remaining": null, "refusal": null,
        "component": null, "token": "a".repeat(32),
        "parent_identity": place(run.plan.home.parent().expect("parent")),
        "home_identity": place(&run.plan.home)});

    // Another folder under the name of the home is never emptied.
    let mut replaced = record.clone();
    replaced["collection"]["home_identity"] = place(&run.plan.driver_dir);
    run.owner.store(&replaced);
    run.harvest(false).expect_err("replaced home");
    let collection = run.record()["collection"].clone();
    assert_eq!(collection["remaining"], Value::Null);
    assert_eq!(collection["refusal"], "harvest-home");
    let error = run
        .harvest(false)
        .expect_err("home that cannot be compared");
    assert_eq!((error.status, error.kind), (2, "harvest-collection"));
    assert!(run.inside("brief.txt").exists());

    let before = run.owner.store(&record);
    fs::remove_file(run.inside(".gitconfig")).expect("removed before the interruption");
    let report = run.harvest(true).expect("preview");
    assert_eq!(report["disposition"], "would-recover-interrupted-removal");
    assert_eq!(run.owner.bytes(), before);
    let error = run.harvest(false).expect_err("interrupted removal");
    assert!(error.detail.contains("reconciled as"), "{error}");
    let collection = run.record()["collection"].clone();
    assert_eq!(collection["state"], "refused");
    let remaining = collection["remaining"].as_array().expect("remaining paths");
    assert!(!remaining.contains(&json!(".gitconfig")));
    assert!(remaining.contains(&json!("brief.txt")));
    let report = run.harvest(false).expect("continuation");
    assert_eq!(report["collection"]["state"], "collected");
    assert!(!run.plan.home.exists());

    // The identities of a Linux receipt say nothing about folders of this host.
    let mut foreign = run.record();
    harvest_fields(&foreign).expect("own receipt");
    foreign["collection"]["home_identity"] = json!({"device": 1, "inode": 2});
    let error = harvest_fields(&foreign).expect_err("foreign receipt");
    assert_eq!(error.kind, "harvest-record");
}
