//! The request store of a profile, used by several processes, and the built command.
//!
//! The built `requests` command reads the store that another process wrote, with the built
//! request helper beside it. The forms that this host cannot carry out leave the profile as
//! it was. The library files and labels requests here, because the door that files them and
//! the commit that labels them are refused.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    AccessEntry, AccessPolicy, Reach, Rights, create_dir_with, create_new_with, grant,
};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_lane::held::{LockFile, LockMode, current_owner, hold_idle_door};
use superloop_lane::requests::{DoorRecord, Mode, ModeSetting, judgement, store::Store};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const STATE: &str = r".config\loops\alpha";
const LOCK: &str = "door-requests.lock";
/// The private registry of the request helper.
const REGISTRY: &str = "requests-registry";

fn private() -> AccessPolicy {
    AccessPolicy::owner_only(Principal::current().expect("own identity"))
}

/// The owner's rule and a reader, whose container identity the test never creates.
fn shared() -> AccessPolicy {
    AccessPolicy::owner_and_readers(
        Principal::current().expect("own identity"),
        Principal::for_role("alpha", Role::Workers).expect("derived identity"),
    )
}

fn folder(parent: &Path, name: &str, rule: &AccessPolicy) -> PathBuf {
    let held = Dir::open_root(parent).expect("held parent");
    create_dir_with(&held, OsStr::new(name), rule).expect("folder");
    parent.join(name)
}

fn junction(link: &Path, target: &Path) {
    let output = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("junction command");
    assert!(output.status.success(), "{output:?}");
}

/// Give a stranger, whose container identity the test never creates, a place to write.
fn open_to_a_writer(path: &Path) {
    let held = Dir::open_root_with(path, Access::Manage).expect("managed folder");
    let entry = AccessEntry {
        principal: Principal::for_role("alpha", Role::Workers).expect("derived identity"),
        rights: Rights::Modify,
        reach: Reach::Object,
    };
    // The folder goes with the test, so nobody withdraws the entry.
    let _entry = grant(held.as_handle(), entry).expect("another writer");
}

/// A process that does not outlive the test.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// A profile with the loop `alpha` and the custody of its run `one`.
struct Fixture {
    root: tempfile::TempDir,
    home: PathBuf,
    runs: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture");
        let home = Dir::open_root(root.path())
            .and_then(|root| root.current_path())
            .expect("the host's spelling");
        let loops = folder(&folder(&home, ".config", &private()), "loops", &private());
        folder(&loops, "alpha", &private());
        let runs = folder(&home, "runs", &private());
        folder(&runs, ".launch-one", &private());
        let fixture = Self { root, home, runs };
        fixture.register(&fixture.runs);
        fixture
    }

    /// Name the loop to the request helper.
    fn provision(&self) -> Value {
        self.call(&["provision-registry", "alpha"])
            .expect("registered loop")
    }

    /// Give the loop the folder of a door whose service does not run.
    fn stopped_door(&self) {
        let socket = folder(&self.home, "socket", &private());
        folder(&socket, "door", &private());
        create_new_with(
            &Dir::open_root(&self.home.join(STATE)).expect("state folder"),
            OsStr::new("workers.toml"),
            &private(),
        )
        .expect("settings")
        .write_all(format!("socket_dir = '{}'\n", socket.display()).as_bytes())
        .expect("settings");
    }

    /// Name this folder as the loop's runs root.
    fn register(&self, runs: &Path) {
        let folder = self.home.join(r".config\loops");
        let path = folder.join("registry.toml");
        if path.exists() {
            fs::remove_file(&path).expect("former registry");
        }
        let source = format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', session = 'fixture', runs_root = '{}' }}]\n",
            runs.display()
        );
        create_new_with(
            &Dir::open_root(&folder).expect("held folder"),
            OsStr::new("registry.toml"),
            &private(),
        )
        .expect("registry")
        .write_all(source.as_bytes())
        .expect("registry");
    }

    /// Run the built command with an open input, which no form called here may read.
    fn run(&self, words: &[&str]) -> Output {
        let helper = std::env::var_os("SUPERLOOP_TEST_REQUESTS_HELPER")
            .expect("SUPERLOOP_TEST_REQUESTS_HELPER names the built requests-helper");
        let mut child = Process(
            Command::new(LANE)
                .arg("requests")
                .args(words)
                .env("USERPROFILE", &self.home)
                .env("SUPERLOOP_LANE_REQUESTS_HELPER", helper)
                .env("PERMISSION_TRIAGE_LOOP_REGISTRY", self.home.join(REGISTRY))
                .env_remove("PERMISSION_TRIAGE_REQUEST_CONTEXT")
                .env_remove("ENTER_LOOP_REGISTRY")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("lane entry"),
        );
        let _input = child.0.stdin.take();
        let output = collect(child.0.stdout.take().expect("piped stream"));
        let diagnostics = collect(child.0.stderr.take().expect("piped stream"));
        let begun = Instant::now();
        let status = loop {
            if let Some(status) = child.0.try_wait().expect("command status") {
                break status;
            }
            assert!(begun.elapsed() < PATIENCE, "{words:?} does not end");
            thread::sleep(POLL);
        };
        Output {
            status,
            stdout: output.join().expect("output"),
            stderr: diagnostics.join().expect("diagnostics"),
        }
    }

    /// The report of the built command, or its status and refusal line. Lines about the
    /// request lock and the policy publication may precede the refusal.
    fn call(&self, words: &[&str]) -> Result<Value, (Option<i32>, String)> {
        let output = self.run(words);
        if output.status.success() {
            return Ok(serde_json::from_slice(&output.stdout).expect("one report"));
        }
        assert!(output.stdout.is_empty(), "{words:?}: {output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        let line = text.lines().last().expect("refusal line");
        Err((output.status.code(), line.to_owned()))
    }

    /// Start a stand-in in the profile.
    fn process(&self, test: &str) -> Process {
        Process(
            Command::new(std::env::current_exe().expect("own program"))
                .args(["--exact", test, "--ignored"])
                .current_dir(&self.home)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .expect("stand-in"),
        )
    }

    fn file_in_another_process(&self) {
        let mut writer = self.process("windows_requests_stand_in_writer");
        assert!(writer.0.wait().expect("writer").success());
    }

    /// Every path of the profile, and the content of its files.
    fn content(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut found = BTreeMap::new();
        let mut pending = vec![self.root.path().to_owned()];
        while let Some(folder) = pending.pop() {
            for entry in fs::read_dir(folder).expect("listing") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    found.insert(path.clone(), None);
                    pending.push(path);
                } else {
                    let bytes = fs::read(&path).expect("file");
                    found.insert(path, Some(bytes));
                }
            }
        }
        found
    }
}

/// Read a stream to its end beside the process that writes it.
fn collect(mut stream: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).expect("stream");
        bytes
    })
}

/// The request that a door files for the run `one`.
fn request() -> DoorRecord {
    let first =
        ModeSetting::first(Mode::Audit, Mode::Audit, "owner", "fixture", "1").expect("mode");
    let mut record = json!({
        "schema": 3, "id": "one:1a", "loop": "alpha", "run": "one", "worker_uid": 3000,
        "class": "git", "shape_key": "git:upload", "operation": "git-upload",
        "mirror_ref": "refs/heads/lane/alpha", "mode": "audit", "floor": "audit",
        "class_setting": first.value(), "loop_setting": first.value(),
        "would_do": {"decision": "allow", "reason": "read-only fetch"},
        "effect": {
            "state": "pending", "reason": null, "exit_status": null, "ref_check": null,
            "stdin_bytes": 0, "bound": 16_777_216, "output_bytes": 0, "stdout_bytes": 0,
            "stderr_bytes": 0, "queue_wall_seconds": null, "mediation_wall_seconds": 0.0,
            "compute_wall_seconds": 0.0,
        },
        "state": "waiting", "mark_reason": null, "review": null, "label": null,
        "filed_at": "1",
    });
    judgement::initialize(&mut record);
    DoorRecord::decode(record).expect("request")
}

/// ´test:integration:windows-requests-stand-in-writer´
#[test]
#[ignore = "the process that files a request for the store tests"]
fn windows_requests_stand_in_writer() {
    let home = std::env::current_dir().expect("profile");
    let store = Store::open(&home, "alpha", true).expect("store");
    store.file(request()).expect("filed request");
}

/// ´test:integration:windows-requests-stand-in-lock-holder´
#[test]
#[ignore = "the process that holds the request lock for the store tests"]
fn windows_requests_stand_in_lock_holder() {
    let state = Dir::open_root(&std::env::current_dir().expect("profile").join(STATE))
        .expect("state folder");
    let owner = current_owner().expect("owner");
    let _held = LockFile::open(&state, LOCK, &owner)
        .expect("request lock file")
        .try_lock(LockMode::Exclusive)
        .expect("request lock");
    fs::write("held", "").expect("report");
    thread::sleep(PATIENCE * 2);
}

/// The settings change only after the request, because a filing cites the settings that
/// were in force when it was made.
///
/// ´test:integration:windows-requests-filed-by-one-process-are-found-by-another´
#[test]
fn windows_requests_filed_by_one_process_are_found_by_another() {
    let fixture = Fixture::new();
    let wait = ["wait", "alpha", "--run", "one", "--timeout", "1"];
    let absent = fixture.call(&wait).expect_err("no request");
    assert_eq!(absent.0, Some(1), "{absent:?}");
    assert!(
        absent.1.starts_with("requests-wait-timeout: "),
        "{absent:?}"
    );

    fixture.file_in_another_process();
    let found = fixture.call(&wait).expect("filed request");
    let rows = found["requests"].as_array().expect("requests");
    assert_eq!(rows.len(), 1, "{found}");
    assert_eq!(rows[0]["id"], "one:1a");
    assert_eq!(rows[0]["state"], "waiting");
    assert_eq!(found["shape_record"], "current");

    let again = Store::open(&fixture.home, "alpha", true)
        .expect("store")
        .file(request())
        .expect_err("a second request of one name");
    assert_eq!(again.kind, "requests-record-refusal");

    let set = ["set-mode", "alpha", "loop", "audit", "owner", "reviewed"];
    fixture.call(&set).expect("mode setting");
    let modes = fixture.call(&["modes", "alpha"]).expect("mode history");
    assert!(modes.to_string().contains("reviewed"), "{modes}");
}

/// A reader names the lock that another process holds. The hard end of that process
/// frees the lock, and the store is as it was.
///
/// ´test:integration:windows-requests-lock-of-a-killed-process-is-free´
#[test]
fn windows_requests_lock_of_a_killed_process_is_free() {
    let fixture = Fixture::new();
    fixture.file_in_another_process();
    let mut holder = fixture.process("windows_requests_stand_in_lock_holder");
    let begun = Instant::now();
    while !fixture.home.join("held").exists() {
        assert!(begun.elapsed() < PATIENCE, "the lock is not held");
        thread::sleep(POLL);
    }
    let busy = fixture
        .call(&["wait", "alpha", "--timeout", "1"])
        .expect_err("held lock");
    assert_eq!(busy.0, Some(1), "{busy:?}");
    assert!(busy.1.starts_with("requests-wait-timeout: "), "{busy:?}");
    assert!(busy.1.contains("request lock"), "{busy:?}");

    holder.0.kill().expect("hard end");
    holder.0.wait().expect("ended holder");
    let found = fixture.call(&["wait", "alpha"]).expect("free lock");
    assert_eq!(found["requests"][0]["id"], "one:1a");
}

/// Every place differs from the accepted one by a link, a rule or a network path.
///
/// ´test:integration:windows-requests-refuse-links-foreign-rules-and-network-paths´
#[test]
fn windows_requests_refuse_links_foreign_rules_and_network_paths() {
    let read = |fixture: &Fixture| fixture.call(&["wait", "alpha", "--timeout", "10"]);
    let custody: [&dyn Fn(&Fixture); 2] = [
        &|fixture| junction(&fixture.runs.join(".launch-two"), &fixture.home),
        &|fixture| {
            folder(&fixture.runs, ".launch-two", &shared());
        },
    ];
    for place in custody {
        let fixture = Fixture::new();
        fixture.file_in_another_process();
        read(&fixture).expect("only private custody");
        place(&fixture);
        let refused = read(&fixture).expect_err("unprotected custody");
        assert_eq!(refused.0, Some(2), "{refused:?}");
        assert!(
            refused.1.starts_with("requests-record-refusal: "),
            "{refused:?}"
        );
        assert!(refused.1.contains(".launch-two"), "{refused:?}");
    }

    let fixture = Fixture::new();
    fixture.file_in_another_process();
    let linked = fixture.home.join("linked");
    junction(&linked, &fixture.runs);
    let share = fixture
        .runs
        .to_str()
        .expect("Unicode path")
        .replacen(':', "$", 1);
    for runs in [linked, PathBuf::from(format!(r"\\localhost\{share}"))] {
        fixture.register(&runs);
        let refused = read(&fixture).expect_err("unsafe runs root");
        assert_eq!(refused.0, Some(2), "{}: {refused:?}", runs.display());
    }
    fixture.register(&fixture.runs);
    read(&fixture).expect("the folder itself");
}

/// The registration of the loop is a preview first. A repeated one changes nothing, and
/// both report that no policy was published.
///
/// ´test:integration:windows-requests-registration-lets-the-owner-read´
#[test]
fn windows_requests_registration_lets_the_owner_read() {
    let fixture = Fixture::new();
    fixture.file_in_another_process();
    let before = fixture.content();
    let preview = fixture
        .call(&["provision-registry", "alpha", "--dry-run"])
        .expect("preview");
    assert_eq!(preview["changed"], true);
    assert_eq!(fixture.content(), before, "a preview changed the profile");
    let refused = fixture.call(&["status", "alpha"]).expect_err("no registry");
    assert_eq!(refused.0, Some(2), "{refused:?}");
    assert!(
        refused.1.starts_with("requests-helper-refusal: "),
        "{refused:?}"
    );

    for changed in [true, false] {
        let report = fixture.provision();
        assert_eq!(report["entry_changed"], changed);
        assert_eq!(report["direct_policy"]["published"], false);
    }
    let entry = fs::read_to_string(fixture.home.join(REGISTRY).join("alpha.env")).expect("entry");
    assert!(entry.contains("\nLOOP_BOUNDARY=owner\n"), "{entry}");

    let status = fixture.call(&["status", "alpha"]).expect("status");
    assert_eq!(status["loop"], "alpha");
    assert_eq!(status["door_floor"], "audit");
    for words in [
        &["list", "alpha"][..],
        &["list", "alpha", "--pending"],
        &["list", "alpha", "--state", "waiting"],
    ] {
        let listed = fixture.call(words).expect("listing");
        assert_eq!(listed["decisions"][0]["id"], "one:1a", "{words:?}");
        assert_eq!(listed["shape_record"], "current", "{words:?}");
    }
    let marked = fixture.call(&["list", "alpha", "--state", "marked"]);
    assert_eq!(marked.expect("listing")["requests"], json!([]));
}

/// The settings answer to an owner who judged a request wrong. The conversion is a preview
/// alone, and the index is rebuilt while the door service rests.
///
/// ´test:integration:windows-requests-maintenance-works-without-a-door´
#[test]
fn windows_requests_maintenance_works_without_a_door() {
    let fixture = Fixture::new();
    fixture.file_in_another_process();
    fixture.stopped_door();
    let label = json!({"id":"one:1a","action":"adjudicate","treatment":"refuse","reason":"wrong"});
    Store::open(&fixture.home, "alpha", true)
        .expect("store")
        .triage("one", &[label], "owner", "2")
        .expect("label");
    let correction = fixture
        .call(&["correct-mode", "alpha", "git", "one:1a", "owner"])
        .expect("correction");
    assert_eq!(correction["correction_request"], "one:1a");
    assert_eq!(correction["changed"], false);
    assert_eq!(correction["reason"], "wrong");

    let preview = fixture
        .call(&["rewrite", "alpha", "--dry-run"])
        .expect("conversion preview");
    assert_eq!(preview["changed"], 0);
    let index = fixture
        .call(&["rebuild-index", "alpha"])
        .expect("rebuilt index");
    assert_eq!(index["state"], "current");

    let door = Dir::open_root(&fixture.home.join(r"socket\door")).expect("door folder");
    let _service = hold_idle_door(door).expect("running service");
    let busy = fixture
        .call(&["rebuild-index", "alpha"])
        .expect_err("running service");
    assert_eq!(busy.0, Some(2), "{busy:?}");
    assert!(busy.1.starts_with("requests-rebuild-idle: "), "{busy:?}");
}

/// A request that was judged wrong under enforcement returns its class to audit. The label
/// comes before the first settings, because labelling corrects a recorded setting itself.
///
/// ´test:integration:windows-requests-correction-returns-an-enforced-class-to-audit´
#[test]
fn windows_requests_correction_returns_an_enforced_class_to_audit() {
    let fixture = Fixture::new();
    let registry = fixture.home.join(r".config\loops\registry.toml");
    let source = fs::read_to_string(&registry).expect("registry");
    let floored = source.replace("runs_root", "door_floor = 'enforce', runs_root");
    fs::write(&registry, floored).expect("registry with a floor");

    let mut record = request().value().clone();
    for path in [
        "/mode",
        "/floor",
        "/class_setting/mode",
        "/class_setting/floor",
        "/loop_setting/mode",
        "/loop_setting/floor",
    ] {
        *record.pointer_mut(path).expect("request field") = json!("enforce");
    }
    let store = Store::open(&fixture.home, "alpha", true).expect("store");
    store
        .file(DoorRecord::decode(record).expect("request"))
        .expect("filed request");
    let label = json!({"id":"one:1a","action":"adjudicate","treatment":"refuse","reason":"wrong"});
    store.triage("one", &[label], "owner", "2").expect("label");
    for scope in [&["loop"][..], &["class", "git"]] {
        let mut words = vec!["set-mode", "alpha"];
        words.extend(scope);
        words.extend(["enforce", "owner", "first"]);
        fixture.call(&words).expect("first setting");
    }

    let words = ["correct-mode", "alpha", "git", "one:1a", "owner"];
    let correction = fixture.call(&words).expect("correction");
    assert_eq!(correction["changed"], true, "{correction}");
    assert_eq!(correction["mode"], "audit");
    assert_eq!(correction["direction"], "stricter");
    assert_eq!(correction["correction_request"], "one:1a");
    assert_eq!(correction["reason"], "wrong");
    let modes = fixture.call(&["modes", "alpha"]).expect("mode history");
    let settings = modes["classes"][0]["settings"].as_array().expect("history");
    let history: Vec<_> = settings.iter().map(|setting| &setting["mode"]).collect();
    assert_eq!(history, ["enforce", "audit"], "{modes}");
    assert_eq!(settings[1]["setter"], "owner");
    let loops = modes["loop_settings"].as_array().expect("loop history");
    assert_eq!(loops.len(), 1, "{modes}");
    assert_eq!(loops[0]["mode"], "enforce");

    let again = fixture.call(&words).expect("repeated correction");
    assert_eq!(again["changed"], false);
    let unchanged = fixture.call(&["modes", "alpha"]).expect("mode history");
    assert_eq!(unchanged, modes);
}

/// Each form works beside its private folder and refuses once a stranger can write there.
///
/// ´test:integration:windows-requests-refuse-a-foreign-writer-in-every-form´
#[test]
fn windows_requests_refuse_a_foreign_writer_in_every_form() {
    let fixture = Fixture::new();
    fixture.file_in_another_process();
    fixture.stopped_door();
    fixture.provision();
    let registration = &["provision-registry", "alpha"][..];
    let forms = [
        &["status", "alpha"][..],
        &["list", "alpha"],
        &["wait", "alpha", "--timeout", "1"],
        &["modes", "alpha"],
        &["set-mode", "alpha", "loop", "audit", "owner", "reviewed"],
        &["rewrite", "alpha", "--dry-run"],
        &["rebuild-index", "alpha"],
    ];
    for words in forms {
        fixture.call(words).expect("private folders");
    }
    fixture.call(registration).expect("private registry");

    let refuses = |words: &[&str], expected: &str, exempt: Option<&Path>| {
        let records = || {
            let mut content = fixture.content();
            if let Some(path) = exempt {
                content.remove(path);
            }
            content
        };
        let before = records();
        let refused = fixture.call(words).expect_err("foreign writer");
        assert_eq!(refused.0, Some(2), "{words:?}: {refused:?}");
        assert!(refused.1.starts_with(expected), "{words:?}: {refused:?}");
        assert!(records() == before, "{words:?} changed the profile");
    };
    open_to_a_writer(&fixture.home.join(REGISTRY));
    refuses(registration, "requests-registry-refusal: ", None);
    // The settings folder is still private here, and a reader of the store counts its turn
    // in this file before the helper refuses the registry.
    let turns = fixture.home.join(STATE).join("door-requests-turn.json");
    for words in [&["status", "alpha"][..], &["list", "alpha"]] {
        refuses(words, "requests-helper-refusal: ", Some(&turns));
    }
    open_to_a_writer(&fixture.home.join(STATE));
    let correction = &["correct-mode", "alpha", "git", "one:1a", "owner"][..];
    for words in forms.into_iter().chain([correction]) {
        // The conversion names the lock of the settings folder that it takes first.
        let kind = if words[0] == "rewrite" {
            "install-lock: "
        } else {
            "unsafe-path: "
        };
        refuses(words, kind, None);
    }
}

/// These forms refuse before they read their input or the store.
///
/// ´test:integration:windows-requests-program-refuses-beside-a-store´
#[test]
fn windows_requests_program_refuses_beside_a_store() {
    let fixture = Fixture::new();
    fixture.file_in_another_process();
    let before = fixture.content();
    for (words, kind) in [
        (&["triage", "alpha"][..], "durability-undeclared"),
        (&["triage", "alpha", "one"], "durability-undeclared"),
        (&["review", "alpha", "one:1a"], "durability-undeclared"),
        (&["adjudicate", "alpha"], "durability-undeclared"),
        (
            &["rewrite", "alpha", "--expect-digest", "0"],
            "host-unsupported",
        ),
        (&["publish-snapshot", "alpha"], "host-unsupported"),
    ] {
        let refused = fixture.call(words).expect_err("refused form");
        assert_eq!(refused.0, Some(2), "{words:?}: {refused:?}");
        assert!(
            refused
                .1
                .starts_with(&format!("{kind}: requests {}", words[0])),
            "{words:?}: {refused:?}"
        );
        assert_eq!(fixture.content(), before, "{words:?} changed the profile");
    }
}
