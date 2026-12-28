//! Conversion of the request custody on Windows, without a private helper.

use std::path::PathBuf;
use std::sync::Arc;

use superloop_cli_common::platform::dir::Dir;

use super::*;
use crate::pinned::fixtures::{file, folder, junction, private, shared};
use crate::requests::{Mode, judgement, tests::waiting};

/// A store over its own private roots. The store drops first, because a held folder
/// cannot be removed.
pub(in super::super) struct Fixture {
    pub store: Store,
    pub runs: PathBuf,
    pub state: PathBuf,
    root: tempfile::TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture");
        let runs = folder(root.path(), "runs", &private());
        let state = folder(root.path(), "state", &private());
        let hold = |path: &Path| Arc::new(Dir::open_root(path).expect("held root"));
        let store = Store {
            runs: hold(&runs),
            state: hold(&state),
            owner: current_owner().expect("owner"),
            boundary: loop_home::registry::Boundary::EntryService,
            service: crate::credential::answers::no,
            loop_name: "alpha".into(),
            floor: Mode::Allow,
            state_path: state.join(SHAPES_FILE),
            loop_root: root.path().join("home"),
            registry_digest: String::new(),
            reader_deadline: None,
            reader_budget: None,
            writer_deadline: None,
            strict_writer_deadline: false,
            request_id: None,
            wait_credit: None,
            stop_observer: None,
        };
        Self {
            store,
            runs,
            state,
            root,
        }
    }

    /// Write a run whose one request has the shape of schema three.
    fn old_run(&self, custody: &str, run: &str) -> PathBuf {
        let bytes = encode_run(run, 1, &[waiting(run, "1a", 3000, Mode::Audit)]).expect("run");
        let mut value: Value = serde_json::from_slice(&bytes).expect("JSON");
        let row = &mut value["requests"][0];
        for key in judgement::KEYS {
            row.as_object_mut().expect("record").remove(key);
        }
        row["schema"] = json!(3);
        file(
            &self.runs.join(custody),
            RUN_FILE,
            &private(),
            &serde_json::to_vec(&value).expect("bytes"),
        )
    }
}

/// The entries beside the two runs hold no requests: a file, a junction, and a driver
/// folder that others may read. They have names of retired custody, because the name of a
/// live run belongs to a folder and a link under it is refused.
///
/// ´test:unit:windows-rewrite-converts-live-and-retired-custody-alone´
#[test]
fn windows_rewrite_converts_live_and_retired_custody_alone() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    folder(&fixture.runs, ".launch-R", &private());
    folder(&fixture.runs, ".retired-Q", &private());
    let live = fixture.old_run(".launch-R", "R");
    let retired = fixture.old_run(".retired-Q", "Q");
    file(&fixture.runs, ".retired-report", &private(), b"{}");
    junction(
        &fixture.runs.join(".retired-linked"),
        &fixture.runs.join(".launch-R"),
    );
    folder(&fixture.runs, ".retired-driver", &shared());

    let before = std::fs::read(&live).expect("old record");
    let preview = store.rewrite(None).expect("preview");
    assert_eq!(preview["changed"], 2);
    let names: Vec<_> = preview["plan"]["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|file| file["custody"].clone())
        .collect();
    assert_eq!(names, [".launch-R", ".retired-Q"]);
    let error = store.rewrite(Some("other")).expect_err("unapproved plan");
    assert_eq!(error.kind, "requests-rewrite-digest");
    assert_eq!(std::fs::read(&live).expect("unchanged record"), before);

    let digest = preview["preview_sha256"].as_str().expect("digest");
    let applied = store.rewrite(Some(digest)).expect("conversion");
    assert_eq!(applied["complete"], true);
    for path in [live, retired] {
        let value: Value =
            serde_json::from_slice(&std::fs::read(path).expect("record")).expect("JSON");
        assert_eq!(value["requests"][0]["schema"], 6);
    }
    assert_eq!(store.rewrite(None).expect("repeat")["changed"], 0);
    store
        .rebuild_learned_from_custody()
        .expect("index over the same custody");

    junction(
        &fixture.runs.join(".launch-linked"),
        &fixture.runs.join(".launch-R"),
    );
    let error = store
        .all_runs(None)
        .expect_err("a link in place of a live run");
    assert_eq!((error.status, error.kind), (2, "requests-record-refusal"));
}

/// ´test:unit:windows-rewrite-refuses-request-custody-that-others-read´
#[test]
fn windows_rewrite_refuses_request_custody_that_others_read() {
    let fixture = Fixture::new();
    folder(&fixture.runs, ".launch-R", &shared());
    let path = fixture.old_run(".launch-R", "R");
    let before = std::fs::read(&path).expect("record");
    let error = fixture.store.rewrite(None).expect_err("readable custody");
    assert_eq!((error.status, error.kind), (2, "requests-record-refusal"));
    assert_eq!(std::fs::read(&path).expect("unchanged record"), before);
    assert!(!fixture.state.join(JOURNAL).exists());
}

/// ´test:unit:windows-index-rebuild-refuses-while-the-door-runs´
#[test]
fn windows_index_rebuild_refuses_while_the_door_runs() {
    let fixture = Fixture::new();
    let socket = folder(fixture.root.path(), "socket", &private());
    let door = folder(&socket, "door", &private());
    let settings = format!("socket_dir = '{}'\n", socket.display());
    file(
        &fixture.state,
        "workers.toml",
        &private(),
        settings.as_bytes(),
    );
    let service = crate::held::hold_idle_door(Dir::open_root(&door).expect("door folder"))
        .expect("running service");
    let error = fixture.store.rebuild_index().expect_err("door in use");
    assert_eq!((error.status, error.kind), (2, "requests-rebuild-idle"));
    assert!(error.detail.contains("stop the door service"), "{error}");
    assert!(!fixture.state.join(LEARNED_FILE).exists());
    drop(service);
    let status = fixture.store.rebuild_index().expect("stopped service");
    assert_eq!(status["state"], "current");
}

/// The command asks for the door before it opens the store.
///
/// ´test:unit:windows-rewrite-command-refuses-while-the-door-runs´
#[test]
fn windows_rewrite_command_refuses_while_the_door_runs() {
    let root = tempfile::tempdir().expect("fixture");
    let mut config = root.path().to_path_buf();
    for name in [".config", "loops", "alpha"] {
        config = folder(&config, name, &private());
    }
    let socket = folder(root.path(), "socket", &private());
    let door = folder(&socket, "door", &private());
    let settings = format!("socket_dir = '{}'\n", socket.display());
    file(&config, "workers.toml", &private(), settings.as_bytes());
    let _service = crate::held::hold_idle_door(Dir::open_root(&door).expect("door folder"))
        .expect("running service");
    let arguments = ["rewrite", "alpha", "--expect-digest", "0"].map(str::to_owned);
    let error = crate::requests::commands::run(
        root.path(),
        &arguments,
        &mut std::io::empty(),
        &mut Vec::new(),
    )
    .expect_err("door in use");
    assert_eq!((error.status, error.kind), (2, "requests-rewrite-idle"));
    assert!(error.detail.contains("stop the door service"), "{error}");
}
