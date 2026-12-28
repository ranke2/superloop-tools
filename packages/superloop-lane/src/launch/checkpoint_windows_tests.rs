//! The tests take the host's own git; the check of the program has its test in
//! `checkout.rs`.

use std::fs;

use superloop_cli_common::platform::access::{AccessEntry, AccessPolicy, Reach, Rights, grant};

use super::*;
use crate::engine::run_profile;
use crate::launch::checkout::{preserved_copy, use_host_git};
use crate::launch::checkpoint::checkpoint_fields;
use crate::launch::seed::fixtures::{commit, git};
use crate::pinned::fixtures::{file, folder, junction, open_to_stranger, private};

/// A settled run with the folders and rules that `make-home` gives it.
struct Run {
    root: tempfile::TempDir,
}

impl Run {
    fn new() -> Self {
        let run = Self {
            root: tempfile::tempdir().expect("fixture"),
        };
        let me = Principal::current().expect("own identity");
        let worker = Principal::for_role("alpha", Role::Run("r")).expect("worker identity");
        let readable = AccessPolicy::owner_and_readers(me, worker.clone());
        let root = run.root.path();
        let runs = folder(root, "runs", &private());
        folder(&runs, "r", &private());
        let home = folder(root, "home", &readable);
        let local = folder(&home, ".local", &readable);
        let inbox = folder(&local, "inbox", &readable);
        file(&inbox, "dispatch.md", &readable, b"letter");
        for name in ["outbox", "sources"] {
            folder(&local, name, &private().for_subtree());
            let held = HeldDir::open_root(&local)
                .and_then(|local| local.open_dir(Path::new(name), Access::Manage))
                .expect("worker folder");
            let entry = AccessEntry {
                principal: worker.clone(),
                rights: Rights::Modify,
                reach: Reach::Subtree,
            };
            let _mark = grant(held.as_handle(), entry).expect("worker entry");
        }
        let record = json!({
            "schema": 1,
            "host": "windows",
            "phase": "settled",
            "loop": "alpha",
            "run": "r",
            "worker_profile": run_profile("alpha", "r").expect("profile"),
            "plan": {"home": run.plan().home, "driver_dir": run.plan().driver_dir},
            "rounds": [{
                "step": "dispatch",
                "phase": "settled",
                "reply_designation": {"state": "unmeasured"},
            }],
            "declared_sources": [],
        });
        run.store(&record);
        run
    }

    fn plan(&self) -> Plan {
        let root = self.root.path();
        Plan {
            home: root.join("home"),
            driver_dir: root.join("runs").join("r"),
            letter: root.join("home").join("brief.txt"),
            document: json!({"loop": "alpha", "run": "r"}),
        }
    }

    fn runs(&self) -> PathBuf {
        self.root.path().join("runs")
    }

    fn local(&self, name: &str) -> PathBuf {
        self.root.path().join("home").join(".local").join(name)
    }

    fn store(&self, record: &Value) {
        let path = self.runs().join(".reservation-r.json");
        let _absent = fs::remove_file(&path);
        file(
            &self.runs(),
            ".reservation-r.json",
            &private(),
            record.to_string().as_bytes(),
        );
    }

    fn record(&self) -> Value {
        read_reservation(&reservation_path(&self.runs(), "r"))
            .expect("record")
            .expect("present record")
    }

    fn checkpoint(&self, dry_run: bool) -> Result<Value, LaneError> {
        let request = CheckpointRequest {
            loop_name: "alpha".into(),
            run: "r".into(),
            dry_run,
            invocation_token: None,
        };
        run_with_plan(self.plan(), &self.runs(), &request)
    }

    /// Give the run one repository with a commit on the lane branch.
    fn bare(&self) -> (PathBuf, String) {
        let bare = self.local("sources").join("tool.git");
        fs::create_dir(&bare).expect("bare");
        git(&bare, &["init", "-q", "--bare", "--template="]);
        let object = commit(&bare, None, "lane");
        git(&bare, &["update-ref", "refs/heads/lane/r", &object]);
        (bare, object)
    }

    /// Require a refusal of this kind that the record explains and that leaves no open
    /// attempt.
    fn refused(&self, kind: &str) -> LaneError {
        let before = checkpoint_fields(&self.record()).expect("journal");
        let error = self.checkpoint(false).expect_err("refused checkpoint");
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        let record = self.record();
        assert!(record.get("checkpoint_pending").is_none());
        let after = checkpoint_fields(&record).expect("journal");
        assert_eq!(after.0.len(), before.0.len() + 1);
        assert_eq!(after.1, before.1);
        let attempt = after.0.last().expect("attempt");
        assert_eq!(attempt["refusal"], kind);
        assert_eq!(attempt["residue"], true);
        error
    }
}

/// ´test:unit:windows-checkpoint-keeps-a-settled-run-for-its-owner-alone´
#[test]
fn windows_checkpoint_keeps_a_settled_run_for_its_owner_alone() {
    use_host_git();
    let run = Run::new();
    let (bare, object) = run.bare();
    let outbox = run.local("outbox");
    let deep = [
        "a".repeat(100),
        "b".repeat(100),
        "c".repeat(100),
        "reply".into(),
    ]
    .iter()
    .collect::<PathBuf>();
    fs::create_dir_all(outbox.join(&deep).parent().expect("folder")).expect("deep folder");
    fs::write(outbox.join(&deep), b"deep reply").expect("deep file");
    fs::write(outbox.join("reply.md"), b"reply").expect("reply");
    fs::write(outbox.join("reply.md:note"), b"hidden").expect("second stream");
    // A local clone gives objects of its source a second name.
    let loose = bare.join("objects").join(&object[..2]).join(&object[2..]);
    fs::hard_link(&loose, outbox.parent().expect("local").join("clone")).expect("second name");

    let report = run.checkpoint(false).expect("checkpoint");
    assert_eq!(report["index"], 1);
    assert_eq!(report["not_preserved"], "alternate data streams");
    assert_eq!(report["bares"][0]["object"], object.as_str());
    let copy = run.plan().driver_dir.join("preserved").join("1");
    assert!(copy.join("outbox").join(&deep).as_os_str().len() > 260);
    assert_eq!(
        fs::read(copy.join("outbox").join(&deep)).expect("deep copy"),
        b"deep reply"
    );
    fs::read(copy.join("outbox").join("reply.md:note")).expect_err("the stream stays behind");
    let held = HeldDir::open_root(&copy.join("outbox")).expect("copied folder");
    let me = current_owner().expect("own identity");
    verify_private(held.as_handle(), &me).expect("the owner's folder");
    let reply = held
        .open_file(Path::new("reply.md"), Access::Read)
        .expect("copied reply");
    verify_private(reply.as_handle(), &me).expect("the owner's file");
    drop((held, reply));

    let record = run.record();
    let (attempts, checkpoints, _) = checkpoint_fields(&record).expect("journal");
    assert_eq!((attempts.len(), checkpoints.len()), (0, 1));
    assert!(record.get("checkpoint_pending").is_none());
    let read = || {
        let driver_dir = run.plan().driver_dir;
        let held = HeldDir::open_root(&driver_dir).expect("driver folder");
        let files = checkpoints[0]["files"].as_array().expect("files");
        preserved_copy(
            &held,
            &driver_dir,
            1,
            files,
            "tool",
            "r",
            &object,
            Account::Owner,
        )
        .map(|(path, _)| path)
    };
    assert_eq!(
        read().expect("preserved bare"),
        copy.join("sources").join("tool.git")
    );
    assert_eq!(run.checkpoint(false).expect("second")["index"], 2);

    // Equal size, other bytes: only the digest tells.
    fs::write(copy.join("outbox").join("reply.md"), b"REPLY").expect("changed copy");
    let error = read().expect_err("changed copy");
    assert_eq!((error.status, error.kind), (2, "checkout-checkpoint"));
    assert!(error.detail.contains("digest differs"), "{error}");
}

/// ´test:unit:windows-checkpoint-refuses-links-second-names-and-foreign-writers´
#[test]
fn windows_checkpoint_refuses_links_second_names_and_foreign_writers() {
    let run = Run::new();
    let outside = folder(run.root.path(), "outside", &private());
    fs::write(outside.join("secret"), b"secret").expect("outside file");
    let outbox = run.local("outbox");

    let link = outbox.join("link");
    junction(&link, &outside);
    run.refused("checkpoint-path");
    fs::remove_dir(&link).expect("removed link");

    let reply = outbox.join("reply");
    fs::write(&reply, b"reply").expect("reply");
    fs::hard_link(&reply, outbox.join("second")).expect("second name");
    let error = run.refused("checkpoint-path");
    assert!(error.detail.contains("more than one name"), "{error}");
    fs::remove_file(outbox.join("second")).expect("removed name");

    open_to_stranger(&reply);
    let error = run.refused("checkpoint-path");
    assert!(error.detail.contains("untrusted-replacer"), "{error}");
    fs::remove_file(&reply).expect("removed reply");

    let preserved = run.plan().driver_dir.join("preserved");
    for index in ["1", "2", "3"] {
        let copy = preserved.join(index).join("outbox");
        assert!(!copy.join("link").exists(), "{index}");
    }
    assert_eq!(run.checkpoint(false).expect("clean run")["index"], 4);
}

/// ´test:unit:windows-checkpoint-refuses-loans-and-foreign-settings-of-a-bare´
#[test]
fn windows_checkpoint_refuses_loans_and_foreign_settings_of_a_bare() {
    use_host_git();
    let run = Run::new();
    let (bare, _object) = run.bare();
    let info = bare.join("objects").join("info");
    fs::create_dir_all(&info).expect("info");
    // The host finds the file under any letter case, and so does Git.
    let loan = info.join("ALTERNATES");
    fs::write(&loan, b"").expect("loan");
    let error = run.refused("checkpoint-bare");
    assert!(error.detail.contains("external object path"), "{error}");
    fs::remove_file(loan).expect("removed loan");

    let config = bare.join("config");
    let kept = fs::read_to_string(&config).expect("config");
    fs::write(&config, format!("{kept}[remote \"x\"]\n")).expect("changed config");
    run.refused("checkpoint-bare");
    fs::write(&config, kept).expect("restored config");

    git(&bare, &["update-ref", "-d", "refs/heads/lane/r"]);
    let report = run.checkpoint(false).expect("a bare without a lane branch");
    assert_eq!(report["bares"][0]["lane_ref"], "absent");
}

/// Without a seed the settings of the copy are the first that Git would read, with one
/// those of the worker's own repository.
///
/// ´test:unit:windows-checkpoint-starts-no-git-under-settings-that-lead-elsewhere´
#[test]
fn windows_checkpoint_starts_no_git_under_settings_that_lead_elsewhere() {
    use_host_git();
    for seeded in [false, true] {
        let run = Run::new();
        let (bare, object) = run.bare();
        if seeded {
            git(&bare, &["update-ref", "refs/seeds/tool", &object]);
            git(&bare, &["symbolic-ref", "HEAD", "refs/heads/lane/r"]);
            let mut record = run.record();
            record["declared_sources"] = json!([{
                "name": "tool",
                "seed": object,
                "source_identity": {"file": format!("{}-{}", "0".repeat(16), "a".repeat(32))},
                "seeded_at_unix_ns": 1,
            }]);
            run.store(&record);
        }
        let config = bare.join("config");
        let kept = fs::read_to_string(&config).expect("config");
        let include = "[include]\n\tpath = ../other\n";
        for changed in [
            format!("{kept}{include}"),
            format!("\u{feff}{include}{kept}"),
            format!("{kept}[core]{include}"),
            format!("{kept}[includeIf \"gitdir:**\"]\n\tpath = ../other\n"),
            format!("{kept}[extensions]\n\tworktreeConfig = true\n"),
            format!("{kept}[core]\n\tworktree = ../other\n"),
            format!("{kept}[user]\n\tname = a\\\n{include}"),
        ] {
            fs::write(&config, &changed).expect("changed config");
            let error = run.refused(if seeded {
                "checkpoint-seed"
            } else {
                "checkpoint-bare"
            });
            assert!(error.detail.contains("bare-settings"), "{changed}: {error}");
        }
        fs::write(&config, &kept).expect("restored config");
        let second = bare.join("config.worktree");
        fs::write(&second, include).expect("second config");
        let error = run.refused(if seeded {
            "checkpoint-seed"
        } else {
            "checkpoint-bare"
        });
        assert!(error.detail.contains("config.worktree"), "{error}");
        fs::remove_file(second).expect("removed config");

        fs::write(&config, format!("{kept}# note\n[user]\n\tname = A B\n")).expect("config");
        let report = run.checkpoint(false).expect("plain settings");
        assert_eq!(report["bares"][0]["object"], object.as_str());
    }
}

/// ´test:unit:windows-copy-refuses-other-bytes-of-one-size´
#[test]
fn windows_copy_refuses_other_bytes_of_one_size() {
    let fixture = tempfile::tempdir().expect("fixture");
    let open = |name: &str, bytes: &[u8]| {
        File::open(file(fixture.path(), name, &private(), bytes)).expect("file")
    };
    let source = open("source", b"one");
    let path = Path::new("copy");
    let (size, digest) =
        same_content(&source, &open("equal", b"one"), 3, path).expect("equal copy");
    assert_eq!((size, digest), (3, crate::build::hex_digest(b"one")));
    for (name, bytes, reason) in [
        ("other", &b"two"[..], "digest differs"),
        ("short", b"on", "size changed"),
    ] {
        let error = same_content(&source, &open(name, bytes), 3, path).expect_err(name);
        assert_eq!((error.status, error.kind), (2, "checkpoint-copy"));
        assert!(error.detail.contains(reason), "{error}");
    }
}

/// ´test:unit:windows-checkpoint-excludes-a-second-one-of-the-same-run´
#[test]
fn windows_checkpoint_excludes_a_second_one_of_the_same_run() {
    let run = Run::new();
    let before = run.record();
    let first = checkpoint_locks(&run.runs(), "r", Party::Owner, false).expect("first");
    let error = run.checkpoint(false).expect_err("second checkpoint");
    assert_eq!((error.status, error.kind), (2, "launch-busy"));
    assert_eq!(run.record(), before);
    assert!(!run.plan().driver_dir.join("preserved").exists());
    drop(first);
    run.checkpoint(false).expect("released locks");
}

/// ´test:unit:windows-checkpoint-refuses-a-run-without-a-settled-last-round´
#[test]
fn windows_checkpoint_refuses_a_run_without_a_settled_last_round() {
    let run = Run::new();
    let settled = run.record();
    for (place, value) in [
        ("/phase", "started"),
        ("/rounds/0/phase", "running"),
        ("/rounds/0/phase", "failed"),
    ] {
        let mut record = settled.clone();
        *record.pointer_mut(place).expect("place") = json!(value);
        run.store(&record);
        let error = run.checkpoint(false).expect_err("unsettled run");
        assert_eq!((error.status, error.kind), (2, "checkpoint-round"));
        assert_eq!(run.record(), record);
    }
    run.store(&settled);
    run.checkpoint(false).expect("settled run");
}

/// ´test:unit:windows-checkpoint-dry-run-changes-nothing´
#[test]
fn windows_checkpoint_dry_run_changes_nothing() {
    let run = Run::new();
    let names = || {
        fs::read_dir(run.runs())
            .expect("runs")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = (names(), run.record());
    let error = run.checkpoint(true).expect_err("no earlier writer");
    assert_eq!((error.status, error.kind), (2, "checkpoint-record"));
    assert_eq!((names(), run.record()), before);

    drop(checkpoint_locks(&run.runs(), "r", Party::Owner, false).expect("lock files"));
    let report = run.checkpoint(true).expect("dry run");
    assert_eq!(report["files"][0]["sha256"], Value::Null);
    assert_eq!(run.record(), before.1);
    assert!(!run.plan().driver_dir.join("preserved").exists());
}

/// ´test:unit:windows-checkpoint-explains-an-interrupted-one-first´
#[test]
fn windows_checkpoint_explains_an_interrupted_one_first() {
    let run = Run::new();
    let mut record = run.record();
    let token = "0123456789abcdef0123456789abcdef";
    record["checkpoint_pending"] = json!({"index": 1, "token": token});
    run.store(&record);
    let preserved = folder(&run.plan().driver_dir, "preserved", &private());
    folder(&preserved, "1", &private());

    assert_eq!(run.checkpoint(false).expect("next checkpoint")["index"], 2);
    let record = run.record();
    let (attempts, checkpoints, _) = checkpoint_fields(&record).expect("journal");
    assert!(record.get("checkpoint_pending").is_none());
    assert_eq!((attempts.len(), checkpoints.len()), (1, 1));
    assert_eq!(attempts[0]["token"], token);
    assert_eq!(attempts[0]["refusal"], "checkpoint-private");
    assert_eq!(
        (&attempts[0]["residue"], &attempts[0]["path_valid"]),
        (&json!(true), &json!(true))
    );
}

/// ´test:unit:windows-recorded-source-identity-names-a-file-and-no-account´
#[test]
fn windows_recorded_source_identity_names_a_file_and_no_account() {
    let text = format!("{}-{}", "0".repeat(16), "a".repeat(32));
    assert!(recorded_identity(&json!({"file": text})));
    for other in [
        json!(null),
        json!({"file": "0-a"}),
        json!({"file": text, "uid": 1}),
        json!({"device": 1, "inode": 2, "uid": 3, "gid": 4, "mode": 448}),
    ] {
        assert!(!recorded_identity(&other), "{other}");
    }
    let error = party(Account::Loop).expect_err("a role without a loop name");
    assert_eq!((error.status, error.kind), (2, "host-unsupported"));
}
