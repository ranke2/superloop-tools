//! A child process of these tests is this test program again, limited to one test.

use std::fs;
use std::io::Read as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use serde_json::json;

use super::*;
use crate::container_helper::process_alive;
use crate::held::{holds, within_hold_limit};
use crate::launch::{publish_reservation, read_reservation, read_reservation_raw};
use crate::pinned::fixtures::{file, folder, private, shared};

fn record(run: &str) -> Value {
    json!({
        "schema": 1,
        "host": RECORD_HOST,
        "phase": "started",
        "loop": "alpha",
        "run": run,
        "worker_profile": run_profile("alpha", run).expect("profile"),
        "plan": {"loop": "alpha", "run": run, "backend": "codex"},
    })
}

fn store(root: &Path, run: &str, record: &Value) -> PathBuf {
    file(
        root,
        &format!(".reservation-{run}.json"),
        &private(),
        record.to_string().as_bytes(),
    )
}

fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(root)
        .expect("listing")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    names.sort();
    names
}

/// A process that ends with its test, also when the test fails.
struct Holder(Child);

impl Holder {
    fn end(&mut self) {
        self.0.kill().expect("end of the holder");
        self.0.wait().expect("ended holder");
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ended = self.0.kill();
        let _status = self.0.wait();
    }
}

/// The holder takes the three locks in their order and never releases them itself.
///
/// ´test:unit:windows-reservation-locks-exclude-a-process-until-it-ends´
#[test]
fn windows_reservation_locks_exclude_a_process_until_it_ends() {
    const ROOT: &str = "SUPERLOOP_LANE_LOCK_HOLDER";
    const READY: &str = "ready";
    let owner = caller();

    if let Some(root) = std::env::var_os(ROOT) {
        let root = Path::new(&root);
        let _runs = lock_runs_root(root, true, owner).expect("runs lock");
        let _preparation = lock_run_preparation(root, "r", owner).expect("preparation lock");
        let _mailbox = lock_mailbox(root, "r", owner).expect("mailbox lock");
        fs::write(root.join(READY), b"").expect("signal");
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let child = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "launch::reservation_host::tests::windows_reservation_locks_exclude_a_process_until_it_ends",
        ])
        .env(ROOT, root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("holder");
    let mut holder = Holder(child);
    let limit = Instant::now() + Duration::from_secs(60);
    while !root.join(READY).exists() {
        assert!(Instant::now() < limit, "the holder took no lock");
        std::thread::sleep(LOCK_POLL);
    }
    let held = pin_parent(root, owner).expect("runs root");
    for (name, mode) in [
        (RUNS_LOCK, LockMode::Shared),
        (RUNS_LOCK, LockMode::Exclusive),
        (".letter-r.lock", LockMode::Exclusive),
    ] {
        assert!(
            matches!(
                take_lock(&held, name, mode, Some(Duration::ZERO)),
                Err(LockError::Busy)
            ),
            "{name}"
        );
    }
    let busy = lock_run_preparation(root, "r", owner).expect_err("held preparation");
    assert_eq!((busy.status, busy.kind), (2, "launch-busy"));
    let _other = lock_run_preparation(root, "other", owner).expect("another run is free");

    holder.end();
    let _runs = lock_runs_root(root, true, owner).expect("released runs lock");
    let _preparation = lock_run_preparation(root, "r", owner).expect("released preparation");
    let _mailbox = lock_mailbox(root, "r", owner).expect("released mailbox");
}

/// ´test:unit:windows-runs-lock-is-shared-by-readers-only´
#[test]
fn windows_runs_lock_is_shared_by_readers_only() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let first = lock_runs_root(root, false, caller()).expect("reader");
    let second = lock_runs_root(root, false, caller()).expect("second reader");
    let held = pin_parent(root, caller()).expect("runs root");
    let writer = || take_lock(&held, RUNS_LOCK, LockMode::Exclusive, Some(Duration::ZERO));
    assert!(matches!(writer(), Err(LockError::Busy)));
    drop(first);
    assert!(matches!(writer(), Err(LockError::Busy)));
    drop(second);
    assert!(writer().is_ok());
}

/// A lock on a file that others can open would let them stop every launch.
///
/// ´test:unit:windows-reservation-locks-refuse-a-foreign-lock-file´
#[test]
fn windows_reservation_locks_refuse_a_foreign_lock_file() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    for name in [RUNS_LOCK, ".prepare-r.lock", ".letter-r.lock"] {
        file(root, name, &shared(), b"");
    }
    let owner = caller();
    let kinds = [
        lock_runs_root(root, true, owner).expect_err("runs").kind,
        lock_run_preparation(root, "r", owner)
            .expect_err("preparation")
            .kind,
        lock_mailbox(root, "r", owner).expect_err("mailbox").kind,
    ];
    assert_eq!(kinds, ["uid-lock", "launch-lease", "letter-lock"]);
}

/// ´test:unit:windows-reservation-is-replaced-under-an-open-reader´
#[test]
fn windows_reservation_is_replaced_under_an_open_reader() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let path = reservation_path(root, "r");
    assert_eq!(read_reservation(&path).expect("absent record"), None);

    let mut next = record("r");
    publish_reservation(&path, &next).expect("first record");
    let first = next.clone();
    assert_eq!(read_reservation(&path).expect("first"), Some(next.clone()));

    let held = pin_parent(root, caller()).expect("runs root");
    let mut reader = held
        .open_file(Path::new(".reservation-r.json"), Access::Read)
        .expect("open reader");
    next["phase"] = json!("settled");
    publish_reservation(&path, &next).expect("replacement");

    let mut old = String::new();
    reader.read_to_string(&mut old).expect("old record");
    assert_eq!(serde_json::from_str::<Value>(&old).expect("JSON"), first);
    assert_eq!(read_reservation(&path).expect("second"), Some(next));
    assert_eq!(names(root), [".reservation-r.json"]);
}

/// ´test:unit:windows-reservation-publication-outlasts-a-hold´
#[test]
fn windows_reservation_publication_outlasts_a_hold() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let path = reservation_path(root, "r");
    let mut next = record("r");
    publish_reservation(&path, &next).expect("first record");
    let first = next.clone();
    next["phase"] = json!("settled");

    holds::hold(&path, holds::Until::GivenUp(1));
    let error = within_hold_limit(Duration::ZERO, || publish_reservation(&path, &next))
        .expect_err("no wait");
    assert_eq!(error.kind, "uid-table");
    assert_eq!(read_reservation(&path).expect("old record"), Some(first));
    assert_eq!(names(root), [".reservation-r.json"]);

    holds::hold(&path, holds::Until::Refused(2));
    publish_reservation(&path, &next).expect("publication after the hold");
    assert!(!holds::holding());
    assert_eq!(read_reservation(&path).expect("new record"), Some(next));
}

/// The holder of a lock can itself wait for a held file, so a limit covers the lock too.
///
/// ´test:unit:windows-hold-limit-ends-the-wait-for-a-lock´
#[test]
fn windows_hold_limit_ends_the_wait_for_a_lock() {
    let fixture = tempfile::tempdir().expect("fixture");
    let lock = || lock_mailbox(fixture.path(), "r", caller());
    let held = lock().expect("first writer");
    let error = within_hold_limit(Duration::from_millis(100), lock).expect_err("held lock");
    assert_eq!(error.kind, "letter-lock");
    drop(held);
    within_hold_limit(Duration::ZERO, lock).expect("free lock");
}

/// ´test:unit:windows-failed-reservation-publication-leaves-nothing´
#[test]
fn windows_failed_reservation_publication_leaves_nothing() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    folder(root, ".reservation-r.json", &private());
    let path = reservation_path(root, "r");
    let error = publish_reservation(&path, &record("r")).expect_err("a folder has the name");
    assert_eq!(error.kind, "uid-table");

    let limit = usize::try_from(MAX_RESERVATION_BYTES).expect("limit");
    let other = reservation_path(root, "s");
    let error = publish_reservation_bytes_at(&other, &vec![b' '; limit + 1], None, None)
        .expect_err("over the reader's limit");
    assert_eq!((error.status, error.kind), (2, "reservation-size"));
    assert_eq!(names(root), [".reservation-r.json"]);
}

/// ´test:unit:windows-reservation-reader-refuses-damaged-and-open-files´
#[test]
fn windows_reservation_reader_refuses_damaged_and_open_files() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let valid = record("r").to_string();
    let mut long = valid.clone().into_bytes();
    long.resize(
        usize::try_from(MAX_RESERVATION_BYTES).expect("limit") + 1,
        b' ',
    );
    for (case, bytes, policy) in [
        ("cut", &valid.as_bytes()[..valid.len() - 1], private()),
        ("empty", b"".as_slice(), private()),
        ("long", long.as_slice(), private()),
        ("readable by others", valid.as_bytes(), shared()),
    ] {
        let path = file(root, ".reservation-r.json", &policy, bytes);
        let error = read_reservation(&path).expect_err(case);
        assert_eq!((error.status, error.kind), (2, "uid-table"), "{case}");
        fs::remove_file(&path).expect("next case");
    }
    // The longest admitted record and a second name separate the limits from the content.
    long.pop();
    let path = file(root, ".reservation-r.json", &private(), &long);
    assert!(read_reservation(&path).expect("at the limit").is_some());
    fs::hard_link(&path, root.join("second")).expect("second name");
    let error = read_reservation(&path).expect_err("second name");
    assert_eq!(error.kind, "uid-table");

    let absent = root.join("absent").join(".reservation-r.json");
    let error = read_reservation(&absent).expect_err("absent runs root");
    assert_eq!(error.kind, "uid-table");
}

/// A Linux record carries a process number that can name a live process of this host.
///
/// ´test:unit:windows-reservation-of-another-host-is-refused´
#[test]
fn windows_reservation_of_another_host_is_refused() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let mut linux = record("r");
    let members = linux.as_object_mut().expect("record");
    members.remove("host");
    members.remove("worker_profile");
    members.insert("worker_uid".into(), json!(2001));
    members.insert("launcher_pid".into(), json!(std::process::id()));
    let mut mixed = record("r");
    mixed["worker_uid"] = json!(2001);
    let mut unmarked = record("r");
    unmarked.as_object_mut().expect("record").remove("host");
    for (case, value) in [("linux", linux), ("mixed", mixed), ("unmarked", unmarked)] {
        let path = store(root, "r", &value);
        let error = read_reservation(&path).expect_err(case);
        assert_eq!((error.status, error.kind), (2, "uid-table"), "{case}");
        assert!(error.detail.contains("no Windows host"), "{case}: {error}");
        fs::remove_file(&path).expect("next case");
    }
}

/// ´test:unit:windows-reservation-reader-checks-the-run-and-its-profile´
#[test]
fn windows_reservation_reader_checks_the_run_and_its_profile() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let path = store(root, "r", &record("r"));
    assert!(read_reservation(&path).expect("own record").is_some());
    // The host opens the same file under the other letter case.
    let error = read_reservation(&reservation_path(root, "R")).expect_err("other letter case");
    assert_eq!(error.kind, "uid-table");
    fs::remove_file(&path).expect("next case");

    for (field, value) in [
        ("schema", json!(2)),
        ("phase", json!("unknown")),
        ("loop", json!("beta")),
        ("run", json!("s")),
        (
            "worker_profile",
            json!(run_profile("alpha", "s").expect("profile")),
        ),
    ] {
        let mut changed = record("r");
        changed[field] = value;
        let path = store(root, "r", &changed);
        let error = read_reservation(&path).expect_err(field);
        assert_eq!((error.status, error.kind), (2, "uid-table"), "{field}");
        fs::remove_file(&path).expect("next case");
    }
}

/// ´test:unit:windows-reservation-reader-names-unchecked-parts´
#[test]
fn windows_reservation_reader_names_unchecked_parts() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    for (field, value) in [
        ("node_retirement_rewrite", json!({})),
        ("current_retirement", json!({"accepted_absences": []})),
        ("retirement_rewrite", json!({})),
        ("door_pin_history", json!([])),
    ] {
        let mut changed = record("r");
        changed[field] = value;
        let path = store(root, "r", &changed);
        let error = read_reservation(&path).expect_err(field);
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));
        assert!(read_reservation_raw(&path, false).is_err(), "{field}");
        fs::remove_file(&path).expect("next case");
    }
}

/// ´test:unit:windows-reservation-reader-checks-the-node-part´
#[test]
fn windows_reservation_reader_checks_the_node_part() {
    let fixture = tempfile::tempdir().expect("fixture");
    let mut changed = record("r");
    changed["node_retirement"] = json!({});
    let path = store(fixture.path(), "r", &changed);
    let error = read_reservation(&path).expect_err("malformed node part");
    assert_eq!((error.status, error.kind), (2, "retire-node-record"));
    assert!(read_reservation_raw(&path, false).is_ok());
}

/// ´test:unit:windows-worker-profile-refuses-a-collision´
#[test]
fn windows_worker_profile_refuses_a_collision() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let select = |run: &str| select_worker_profile(root, "alpha", run);
    folder(root, "old", &private());
    let _lock = lock_runs_root(root, true, caller()).expect("runs lock");
    let (profile, skipped) = select("r").expect("free run");
    assert_eq!(profile, run_profile("alpha", "r").expect("profile"));
    assert_eq!(skipped, ["old"]);

    assert_eq!(
        select("old").expect_err("run folder").kind,
        "already-exists"
    );
    folder(root, ".launch-left", &private());
    assert_eq!(select("left").expect_err("residue").kind, "already-exists");
    for attempt in 1..=4 {
        let run = format!("id{attempt}");
        let name = format!(".container-{run}-attempt-{attempt}.id");
        file(root, &name, &private(), b"");
        assert_eq!(select(&run).expect_err(&name).kind, "already-exists");
    }
    assert_eq!(
        select("R").expect_err("no profile").kind,
        "name-not-representable"
    );

    let mut own = record("r");
    let path = store(root, "r", &own);
    assert_eq!(select("r").expect_err("started").kind, "already-exists");
    own["phase"] = json!("preparing");
    publish_reservation(&path, &own).expect("preparing");
    assert_eq!(select("r").expect("own preparation").0, profile);

    // Another loop with the same run name would share the record and the folder.
    let error = select_worker_profile(root, "beta", "r").expect_err("other loop");
    assert_eq!(error.kind, "already-exists");
    file(root, ".reservation-damaged.json", &private(), b"{");
    assert_eq!(select("s").expect_err("damaged record").kind, "uid-table");
}

/// ´test:unit:windows-process-stamp-separates-reused-numbers´
#[test]
fn windows_process_stamp_separates_reused_numbers() {
    let pid = std::process::id();
    let start = launch_process_start(pid).expect("own stamp");
    assert_eq!(process_presence(pid, start), ProcessPresence::Present);
    assert_eq!(process_presence(pid, start + 1), ProcessPresence::Absent);
    assert!(!process_alive(pid, start + 1));

    let mut child = Holder(
        Command::new(crate::pinned::fixtures::system_program("ping.exe"))
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .expect("child"),
    );
    let pid = child.0.id();
    let start = launch_process_start(pid).expect("child stamp");
    assert!(process_alive(pid, start));
    child.end();
    assert_eq!(process_presence(pid, start), ProcessPresence::Absent);
    let error = launch_process_start(pid).expect_err("ended child");
    assert_eq!((error.status, error.kind), (2, "helper-session"));
}

/// ´test:unit:windows-unobserved-process-counts-as-alive´
#[test]
fn windows_unobserved_process_counts_as_alive() {
    let denied = ProcessObservation::Unknown("access denied".into());
    assert_eq!(
        process_presence_from_observation(1, &denied),
        ProcessPresence::Unknown
    );
    assert_eq!(process_presence(0, 1), ProcessPresence::Unknown);
    assert!(process_alive(0, 1));
}

/// ´test:unit:windows-launch-environment-is-complete-and-checked´
#[test]
fn windows_launch_environment_is_complete_and_checked() {
    let home = Path::new(r"C:\profiles\owner");
    let build = |system, registry: Option<&str>| {
        environment_from(
            home,
            system,
            Some("1:alpha:10".into()),
            registry.map(OsString::from),
        )
    };
    let environment = build(r"C:\Windows", Some(r"C:\loops\registry.toml")).expect("environment");
    assert_eq!(
        environment.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "ENTER_LOOP_REGISTRY",
            superloop_cli_common::host_priority::MARKER_ENV,
            "PATH",
            "SystemRoot",
            "TEMP",
            "TMP",
            "USERPROFILE"
        ]
    );
    assert_eq!(environment["PATH"], r"C:\Windows\System32");
    assert_eq!(environment["USERPROFILE"], r"C:\profiles\owner");
    for system in ["", "Windows", r"C:\a\..\b"] {
        let error = build(system, None).expect_err("system folder");
        assert_eq!((error.status, error.kind), (2, "launch-environment"));
    }
    for registry in ["registry.toml", r"C:\loops\..\r.toml", r"\\host\share\r"] {
        let error = build(r"C:\Windows", Some(registry)).expect_err(registry);
        assert_eq!((error.status, error.kind), (2, "registry-path"));
    }
}

/// ´test:unit:windows-rotation-source-is-private-bounded-and-digested´
#[test]
fn windows_rotation_source_is_private_bounded_and_digested() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let held = pin_parent(root, caller()).expect("folder");
    let digest = crate::build::sha256_bytes(b"letter", root).expect("digest");
    let pin =
        |name: &str, digest: &str| pin_rotation_source_at(&held, name, digest, root, caller());
    file(root, "letter", &private(), b"letter");
    let mut source = pin("letter", &digest).expect("source");
    assert_eq!(source.digest, digest);
    // A moved file position does not shorten the bytes.
    source.file.read_to_end(&mut Vec::new()).expect("moved");
    let bytes = rotation_source_bytes(&source.file, &digest, root, caller()).expect("again");
    assert_eq!(bytes, b"letter");
    drop(source);

    file(root, "shared", &shared(), b"letter");
    let long = vec![b' '; usize::try_from(MAX_LETTER).expect("limit") + 1];
    let long_digest = crate::build::sha256_bytes(&long, root).expect("digest");
    file(root, "long", &private(), &long);
    for (name, digest) in [
        ("letter", &long_digest),
        ("shared", &digest),
        ("long", &long_digest),
        ("absent", &digest),
    ] {
        let error = pin(name, digest).expect_err(name);
        assert_eq!((error.status, error.kind), (2, "rotate-source"), "{name}");
    }
    fs::hard_link(root.join("letter"), root.join("second")).expect("second name");
    assert_eq!(
        pin("letter", &digest).expect_err("second name").kind,
        "rotate-source"
    );
}

/// ´test:unit:windows-prior-attempt-is-found-by-its-evidence´
#[test]
fn windows_prior_attempt_is_found_by_its_evidence() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let started = |run: &str| prior_attempt_started(&root.join(run));
    assert!(!started("none").expect("no evidence"));

    file(root, ".container-id-attempt-4.id", &private(), b"");
    assert!(started("id").expect("identifier"));

    let custody = folder(root, ".launch-r", &private());
    assert!(!started("r").expect("empty custody"));
    file(&custody, "container-attempt-2.status.json", &private(), b"");
    assert!(started("r").expect("status"));

    folder(root, ".launch-open", &shared());
    let error = started("open").expect_err("custody that others read");
    assert_eq!((error.status, error.kind), (2, "launch-reservation"));
}

/// A home with one loop, one started run and what its proxy observed.
struct Observed {
    home: tempfile::TempDir,
    runs: PathBuf,
}

impl Observed {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("home");
        let runs = folder(home.path(), "runs", &private());
        let loops = home.path().join(r".config\loops");
        fs::create_dir_all(&loops).expect("configuration");
        file(
            &loops,
            "registry.toml",
            &private(),
            format!(
                "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", launch = \"work\", boundary = \"owner\", runs_root = '{}' }}]\n",
                runs.display()
            )
            .as_bytes(),
        );
        let configuration = folder(&loops, "alpha", &private());
        file(
            &configuration,
            "workers.toml",
            &private(),
            b"backend_argv = { codex = ['C:\\tools\\codex.exe'] }\nretention = \"keep\"\n",
        );
        store(&runs, "r", &record("r"));
        let observed = Self { home, runs };
        observed.observe(&private());
        observed
    }

    fn observe(&self, policy: &superloop_cli_common::platform::access::AccessPolicy) {
        file(
            &self.runs,
            ".observed-r.txt",
            policy,
            b"mode=observing run=r enforcing=false\napi.example.com:443 connected=1\nlog.example.com:443 connected=0\n",
        );
    }

    fn settings(&self) -> String {
        fs::read_to_string(self.home.path().join(r".config\loops\alpha\workers.toml"))
            .expect("settings")
    }

    fn record(&self, words: &[&str]) -> Result<Value, LaneError> {
        let mut arguments = vec!["alpha".to_owned(), "r".to_owned()];
        arguments.extend(words.iter().map(|word| (*word).to_owned()));
        let request = RecordHostsRequest::parse(&arguments).expect("request");
        record_hosts(self.home.path(), &request)
    }
}

/// ´test:unit:windows-record-hosts-writes-reviewed-observations-only´
#[test]
fn windows_record_hosts_writes_reviewed_observations_only() {
    let fixture = Observed::new();
    let before = fixture.settings();
    let listed = fixture.record(&["--list"]).expect("list");
    assert_eq!(
        listed["observation"]["connected_hosts"],
        json!(["api.example.com"])
    );
    let dry = fixture
        .record(&["--host", "api.example.com", "--dry-run"])
        .expect("dry run");
    assert_eq!(dry["changed"], false);
    for host in ["log.example.com", "other.example.com"] {
        let error = fixture.record(&["--host", host]).expect_err(host);
        assert_eq!((error.status, error.kind), (2, "host-list"), "{host}");
    }
    assert_eq!(fixture.settings(), before);

    let written = fixture
        .record(&["--host", "api.example.com"])
        .expect("reviewed host");
    assert_eq!(written["changed"], true);
    assert!(fixture.settings().contains("api.example.com"));
    let again = fixture
        .record(&["--host", "api.example.com"])
        .expect("same host");
    assert_eq!(again["changed"], false);
}

/// ´test:unit:windows-record-hosts-refuses-foreign-evidence´
#[test]
fn windows_record_hosts_refuses_foreign_evidence() {
    let fixture = Observed::new();
    let before = fixture.settings();
    let refused = |case: &str| {
        let error = fixture
            .record(&["--host", "api.example.com"])
            .expect_err(case);
        assert_eq!(error.status, 2, "{case}: {error}");
        assert_eq!(fixture.settings(), before, "{case}");
    };
    let observation = fixture.runs.join(".observed-r.txt");
    fs::remove_file(&observation).expect("next case");
    refused("absent observation");
    fixture.observe(&shared());
    refused("observation that others read");
    fs::remove_file(&observation).expect("next case");
    fixture.observe(&private());
    fs::remove_file(fixture.runs.join(".reservation-r.json")).expect("next case");
    refused("absent record");
}

/// ´test:unit:windows-report-rewrite-holds-the-runs-root-and-converts-once´
#[test]
fn windows_report_rewrite_holds_the_runs_root_and_converts_once() {
    let fixture = Observed::new();
    // This command takes the runs root from the settings, not from the registry.
    let settings = format!(
        "runs_root = '{}'\n{}",
        fixture.runs.display(),
        fixture.settings()
    );
    let path = fixture
        .home
        .path()
        .join(r".config\loops\alpha\workers.toml");
    fs::write(path, settings).expect("settings with a runs root");
    let report = json!({"schema":1,"command":"launch","dry_run":false,"observe":false,
        "enforcing":true,"observed":null,"home":"C:/home","driver_dir":"C:/runs/r",
        "round_dir":"C:/runs/r/first-dispatch","preparation":"ready",
        "driver_report":"RUN-REPORT lane=dispatch","settlement":{},
        "evidence":"driver directory outside home","wall_seconds":1.5});
    let bytes = report.to_string();
    let path = file(
        &fixture.runs,
        ".report=r.json",
        &private(),
        bytes.as_bytes(),
    );
    let rewrite = |dry_run| {
        super::super::report::rewrite(fixture.home.path(), "alpha", dry_run).expect("rewrite")
    };
    let preview = rewrite(true);
    assert_eq!(
        (&preview["changed"], &preview["would_change"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(fs::read(&path).expect("kept report"), bytes.as_bytes());
    assert_eq!(rewrite(false)["changed"], 1);
    let saved: Value = serde_json::from_slice(&fs::read(&path).expect("report")).expect("JSON");
    assert_eq!(saved["credential_publication"]["state"], "unmeasured");
    assert_eq!(rewrite(false)["would_change"], 0);
    // The lock is free again, and only its file stays.
    let held = lock_runs_root(&fixture.runs, true, caller()).expect("free runs root");
    drop(held);
    assert!(names(&fixture.runs).contains(&RUNS_LOCK.to_owned()));
}

/// ´test:unit:windows-reservation-remainder-refuses-by-name´
#[test]
fn windows_reservation_remainder_refuses_by_name() {
    let error = recorded_loop_uid(&record("r")).expect_err("loop identity");
    assert_eq!((error.status, error.kind), (2, "host-unsupported"));
    let home = tempfile::tempdir().expect("home");
    let loops = home.path().join(r".config\loops\alpha");
    fs::create_dir_all(&loops).expect("configuration");
    let error = installed_generation(home.path(), "alpha").expect_err("no installation");
    assert_eq!((error.status, error.kind), (2, "install-generation"));
}
