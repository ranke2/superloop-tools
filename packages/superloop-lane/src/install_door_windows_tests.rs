//! The marker of a loop needs the entry service, so these tests give an installation a
//! reader in its place. The programs are bare image headers and nothing starts them.

use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::OpenOptionsExt as _;
use std::time::Duration;

use superloop_cli_common::platform::identity::Role;

use super::*;
use crate::build::hex_digest;
use crate::door_node::lock_loop_config;
use crate::engine::run_profile;
use crate::held::{holds, within_hold_limit};
use crate::launch::{RECORD_HOST, launch_process_start};
use crate::pinned::fixtures::{file, folder, image, private, shared};
use crate::pinned::read_checked;
use crate::supervise::take_lock;

const SHARE_READ_ONLY: u32 = 1;
const RUNS: &str = "runs";
const RESERVATION: &str = ".reservation-r1.json";

fn program(text: &str) -> Vec<u8> {
    let machine = if cfg!(target_arch = "aarch64") {
        0xAA64
    } else {
        0x8664
    };
    [&image(machine, 0x0022), text.as_bytes()].concat()
}

fn reader() -> Principal {
    Principal::for_role("alpha", Role::Workers).expect("reader")
}

/// Create or replace a file.
fn put(parent: &Path, name: &str, policy: &AccessPolicy, bytes: &[u8]) {
    drop(fs::remove_file(parent.join(name)));
    file(parent, name, policy, bytes);
}

/// A profile whose loop has a finished vendor installation and a door configuration.
struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    configuration: PathBuf,
    template: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("fixture");
        // The host's own spelling: a short name is no configured path.
        let home = fs::canonicalize(root.path()).expect("resolved fixture");
        let home = PathBuf::from(
            home.to_str()
                .and_then(|text| text.strip_prefix(r"\\?\"))
                .expect("verbatim form"),
        );
        let loops = folder(&folder(&home, ".config", &private()), "loops", &private());
        let configuration = folder(&loops, "alpha", &private());
        let programs = folder(&home, "programs", &private());
        let runs = folder(&home, RUNS, &private());
        let mut template = home.clone();
        for name in [
            ".var",
            "loops",
            "alpha",
            "runner-templates",
            "codex",
            "installed",
        ] {
            template = folder(&template, name, &private());
        }
        file(&programs, "entry.exe", &private(), &program("entry"));
        file(
            &configuration,
            "workers.toml",
            &private(),
            format!(
                "vendor_hosts = {{ codex = [] }}\nretention = \"keep\"\ntemplate_dir = '{}'\nentry_bin = '{}'\n",
                template.display(),
                programs.join("entry.exe").display(),
            )
            .as_bytes(),
        );
        file(
            &configuration,
            "door.toml",
            &private(),
            b"rubric_root = 'D:\\rubric'\nexecutable = 'D:\\programs\\codex.exe'\nmodel = 'fixture'\n",
        );
        let fixture = Self {
            _root: root,
            home,
            configuration,
            template,
        };
        fixture.register("entry-service", &runs);
        fixture.vendor("complete");
        fixture.sources("first");
        fixture
    }

    fn register(&self, boundary: &str, runs: &Path) {
        put(
            &self.home.join(r".config\loops"),
            "registry.toml",
            &private(),
            format!(
                "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = '{boundary}', runs_root = '{}' }}]\n",
                runs.display()
            )
            .as_bytes(),
        );
    }

    /// Leave the record that `install` writes in this phase.
    fn vendor(&self, phase: &str) {
        let record = json!({
            "schema": 2, "platform": "windows", "loop": "alpha", "phase": phase,
            "image_digest": "sha256:0", "tools_commit": "0", "source_fingerprint": "0",
            "template_dir": self.template, "proxy_bin": r"C:\proxy.exe", "proxy_sha256": "0",
        });
        self.record("install-generation.json", &record);
    }

    fn sources(&self, text: &str) {
        let programs = self.home.join("programs");
        for name in [CLIENT_SOURCE, SERVICE_FILE] {
            put(
                &programs,
                name,
                &private(),
                &program(&format!("{text} {name}")),
            );
        }
    }

    fn digest(text: &str, name: &str) -> String {
        hex_digest(&program(&format!("{text} {name}")))
    }

    fn record(&self, name: &str, record: &Value) {
        put(
            &self.configuration,
            name,
            &private(),
            record.to_string().as_bytes(),
        );
    }

    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.configuration.join(name)).expect("record"))
            .expect("JSON record")
    }

    fn client(&self) -> PathBuf {
        self.template.join(r"libexec\ssh.exe")
    }

    /// Leave a run whose record names a launcher.
    fn run(&self, launcher: Option<(u32, u64)>) {
        let mut record = json!({
            "schema": 1, "host": RECORD_HOST, "phase": "started", "loop": "alpha", "run": "r1",
            "worker_profile": run_profile("alpha", "r1").expect("profile"),
            "plan": {"loop": "alpha", "run": "r1", "backend": "codex"},
        });
        if let Some((pid, start)) = launcher {
            record["launcher_pid"] = json!(pid);
            record["launcher_start"] = json!(start);
        }
        put(
            &self.home.join(RUNS),
            RESERVATION,
            &private(),
            record.to_string().as_bytes(),
        );
    }

    fn call(&self, dry_run: bool) -> Result<Value, LaneError> {
        let programs = self.home.join("programs");
        run_with(
            &self.home,
            &request(dry_run),
            &Parts {
                client: &programs.join(CLIENT_SOURCE),
                service: &programs.join(SERVICE_FILE),
                reader: reader(),
                rubric: |_, _, _, _| Ok(()),
            },
        )
    }

    fn install(&self) -> Value {
        self.call(false).expect("installation")
    }

    /// Require a refusal of this kind that leaves every object as it was.
    fn assert_refused(&self, kind: &str, part: &str) {
        let before = self.objects();
        let error = self.call(false).expect_err("refused installation");
        assert_eq!(error.kind, kind, "{error}");
        assert!(error.detail.contains(part), "{error}");
        assert_eq!(self.objects(), before, "{error}");
    }

    /// Every file with its content and every folder, without the empty lock files.
    fn objects(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        self.all_objects()
            .into_iter()
            .filter(|(path, _)| path.extension().is_none_or(|extension| extension != "lock"))
            .collect()
    }

    /// Every object, the lock files included.
    fn all_objects(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut found = BTreeMap::new();
        let mut folders = vec![self.home.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).expect("listing") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    found.insert(path.clone(), None);
                    folders.push(path);
                } else {
                    // A held lock keeps its file from being read.
                    let lock = path
                        .extension()
                        .is_some_and(|extension| extension == "lock");
                    let bytes = (!lock).then(|| fs::read(&path).expect("content"));
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    /// Check the complete installation of these sources.
    fn assert_installed(&self, text: &str) {
        let (client, service) = (
            Self::digest(text, CLIENT_SOURCE),
            Self::digest(text, SERVICE_FILE),
        );
        assert_eq!(
            hex_digest(&fs::read(self.client()).expect("client")),
            client
        );
        let generation = self.read(RECORD_FILE);
        assert_eq!(generation["phase"], "complete");
        assert_eq!(generation["stub_sha256"], client);
        assert_eq!(generation["service"]["sha256"], service);
        let (record, _) = read_record(&self.home, "alpha").expect("supervision record");
        let door = record
            .services
            .iter()
            .find(|entry| entry.name == "door")
            .expect("door entry");
        assert_eq!(json!(door), generation["service"]);
        assert_eq!(
            hex_digest(&fs::read(&door.program).expect("service")),
            service
        );
        assert_eq!(self.read(ATTEMPT_FILE)["phase"], "complete");
    }
}

fn request(dry_run: bool) -> DoorRequest {
    DoorRequest {
        loop_name: "alpha".into(),
        dry_run,
        podman_bin: PathBuf::new(),
    }
}

/// ´test:unit:windows-door-install-requires-the-entry-service´
#[test]
fn windows_door_install_requires_the_entry_service() {
    let fixture = Fixture::new();
    for boundary in ["owner", "lock", "entry-service"] {
        fixture.register(boundary, &fixture.home.join(RUNS));
        let before = fixture.all_objects();
        for dry_run in [true, false] {
            let error = run_asking(
                &fixture.home,
                &request(dry_run),
                crate::credential::answers::no,
            )
            .expect_err("loop without a marker");
            assert_eq!(
                (error.status, error.kind),
                (2, "identity-strength-insufficient"),
                "{error}"
            );
            assert!(
                error.detail.starts_with(&format!(
                    "install-door requires the entry service; loop alpha declares {boundary}"
                )),
                "{error}"
            );
        }
        assert_eq!(fixture.all_objects(), before, "{boundary}");
    }
    let mut named = request(true);
    named.podman_bin = r"C:\podman.exe".into();
    assert_eq!(
        run(&fixture.home, &named)
            .expect_err("container runtime")
            .line(),
        "host-unsupported: install-door --podman-bin requires a container runtime"
    );
}

/// ´test:unit:windows-door-install-requires-a-readable-rubric´
#[test]
fn windows_door_install_requires_a_readable_rubric() {
    let fixture = Fixture::new();
    let before = fixture.objects();
    let programs = fixture.home.join("programs");
    let error = run_with(
        &fixture.home,
        &request(false),
        &Parts {
            client: &programs.join(CLIENT_SOURCE),
            service: &programs.join(SERVICE_FILE),
            reader: reader(),
            rubric: check_rubric,
        },
    )
    .expect_err("rubric without a reader");
    assert_eq!(
        error.line(),
        "host-unsupported: door-agent requires a rubric reader that runs in the entered loop"
    );
    assert_eq!(fixture.objects(), before);
}

/// ´test:unit:windows-door-install-previews-installs-and-repeats-without-a-change´
#[test]
fn windows_door_install_previews_installs_and_repeats_without_a_change() {
    let fixture = Fixture::new();
    let before = fixture.all_objects();
    let preview = fixture.call(true).expect("preview");
    assert_eq!(fixture.all_objects(), before);

    let installed = fixture.install();
    fixture.assert_installed("first");
    // The client, the service, the supervision record, the generation and the attempt.
    assert_eq!(installed["changed"], 5);
    for key in ["changed", "actions", "stub_sha256", "service_sha256"] {
        assert_eq!(installed[key], preview[key], "{key}");
    }
    assert_eq!(installed["unit_activation_performed"], false);
    assert_eq!(installed["durability"], "requested");
    assert_eq!(installed["agent_program_admission"]["status"], "unmeasured");

    let before = fixture.objects();
    assert_eq!(fixture.install()["changed"], 0);
    assert_eq!(fixture.call(true).expect("preview")["changed"], 0);
    assert_eq!(fixture.objects(), before);
}

/// ´test:unit:windows-door-client-is-readable-by-its-loop-alone´
#[test]
fn windows_door_client_is_readable_by_its_loop_alone() {
    let fixture = Fixture::new();
    fixture.install();
    let policy =
        AccessPolicy::owner_and_readers(Principal::current().expect("own identity"), reader());
    let read = |path: &Path, policy: &AccessPolicy| {
        read_checked(
            &fixture.home,
            path,
            Account::Owner,
            policy,
            PROGRAM_BYTES_MAX,
        )
        .map_err(|error| error.kind)
    };
    let expected = program(&format!("first {CLIENT_SOURCE}"));
    assert_eq!(read(&fixture.client(), &policy), Ok(expected));
    let libexec = fixture.client().parent().expect("folder").to_owned();
    let held = Dir::open_root(&libexec).expect("held folder");
    verify_exact(held.as_handle(), &policy).expect("rule of the folder");
    drop(held);
    // The service and the records stay with the owner.
    let service = fixture.read(RECORD_FILE)["service"]["program"]
        .as_str()
        .map(PathBuf::from)
        .expect("service program");
    assert!(read(&service, &private()).is_ok());
    assert_eq!(read(&service, &policy), Err("protected-file"));

    // The bytes are the right ones, and the loop could not start them.
    put(
        &libexec,
        CLIENT_FILE,
        &private(),
        &program(&format!("first {CLIENT_SOURCE}")),
    );
    fixture.assert_refused("protected-file", "access-policy-mismatch");
    fixture.assert_refused("protected-file", "remove this file and repeat");
    fs::remove_file(fixture.client()).expect("removed client");
    fixture.install();
    fixture.assert_installed("first");
}

/// ´test:unit:windows-door-install-refuses-beside-a-running-door´
#[test]
fn windows_door_install_refuses_beside_a_running_door() {
    let fixture = Fixture::new();
    fixture.install();
    fixture.sources("second");
    let held = take_lock(&fixture.home, "alpha").expect("free lock");
    fixture.assert_refused("install-busy", "supervise stop alpha");
    let preview = fixture.call(true).expect("blocked preview");
    assert_eq!(preview["blocked"], true);
    assert_eq!(preview["changed"], 0);
    assert!(
        preview["busy"][0]
            .as_str()
            .is_some_and(|holder| holder.contains("supervise stop alpha")),
        "{preview}"
    );
    fixture.assert_installed("first");
    drop(held);

    let held = lock_loop_config(&fixture.configuration, false).expect("free configuration");
    fixture.assert_refused("install-busy", "holds the configuration");
    assert_eq!(fixture.call(true).expect("preview")["blocked"], true);
    drop(held);
    fixture.install();
    fixture.assert_installed("second");
}

/// ´test:unit:windows-door-install-refuses-beside-a-run-that-can-be-alive´
#[test]
fn windows_door_install_refuses_beside_a_run_that_can_be_alive() {
    let fixture = Fixture::new();
    let own = std::process::id();
    let start = launch_process_start(own).expect("own stamp");
    for (launcher, state) in [
        (Some((own, start)), "run r1 (started; launcher alive)"),
        (None, "run r1 (started; launcher unknown)"),
        (Some((0, start)), "run r1 (started; launcher unknown)"),
    ] {
        fixture.run(launcher);
        fixture.assert_refused("install-busy", state);
        let preview = fixture.call(true).expect("blocked preview");
        assert_eq!(preview["busy"], json!([state]));
    }
    // Another process has the number of the ended launcher.
    fixture.run(Some((own, start + 1)));
    let runs = fixture.home.join(RUNS);
    let ended = fs::read(runs.join(RESERVATION)).expect("reservation");
    for name in ["driver_entry", "helper", "observer"] {
        for (stamp, state) in [(json!(start), "alive"), (Value::Null, "unknown")] {
            let mut record: Value = serde_json::from_slice(&ended).expect("JSON reservation");
            record[format!("{name}_pid")] = json!(own);
            record[format!("{name}_start")] = stamp;
            put(
                &runs,
                RESERVATION,
                &private(),
                record.to_string().as_bytes(),
            );
            fixture.assert_refused("install-busy", &format!("run r1 (started; {name} {state})"));
        }
    }
    put(&runs, RESERVATION, &private(), &ended);
    fixture.install();
    fixture.assert_installed("first");
}

/// ´test:unit:windows-door-install-refuses-an-absent-runs-root´
#[test]
fn windows_door_install_refuses_an_absent_runs_root() {
    let fixture = Fixture::new();
    fixture.register("entry-service", &fixture.home.join("gone"));
    fixture.assert_refused("install-door-presence", "is absent");
    fixture.register("entry-service", &fixture.home.join(RUNS));
    fixture.install();
    fixture.assert_installed("first");
}

/// ´test:unit:windows-door-install-refuses-a-program-over-the-limit´
#[test]
fn windows_door_install_refuses_a_program_over_the_limit() {
    let fixture = Fixture::new();
    for (name, label) in [(CLIENT_SOURCE, "door stub"), (SERVICE_FILE, "door service")] {
        fixture.sources("first");
        fs::OpenOptions::new()
            .write(true)
            .open(fixture.home.join("programs").join(name))
            .and_then(|file| file.set_len(PROGRAM_BYTES_MAX as u64 + 1))
            .expect("oversized program");
        let path = fixture.home.join("programs").join(name);
        fixture.assert_refused(
            "build-input",
            &format!(
                "{label} {}: file exceeds {PROGRAM_BYTES_MAX} bytes",
                path.display()
            ),
        );
        assert_eq!(
            fixture.call(true).expect_err("refused preview").kind,
            "build-input"
        );
    }
}

/// The held generation cannot be replaced, so the installation ends after its attempt
/// record, its programs and the supervision record.
///
/// ´test:unit:windows-door-install-continues-an-interrupted-attempt´
#[test]
fn windows_door_install_continues_an_interrupted_attempt() {
    let fixture = Fixture::new();
    fixture.install();
    fixture.sources("second");
    let generation = fixture.configuration.join(RECORD_FILE);
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_ONLY)
        .open(&generation)
        .expect("held generation");
    fixture.call(false).expect_err("held generation");
    let earlier = Fixture::digest("first", CLIENT_SOURCE);
    assert_eq!(fixture.read(RECORD_FILE)["stub_sha256"], earlier);
    assert_eq!(fixture.read(ATTEMPT_FILE)["phase"], "attempted");
    assert_eq!(
        hex_digest(&fs::read(fixture.client()).expect("client")),
        Fixture::digest("second", CLIENT_SOURCE)
    );
    drop(held);

    fixture.install();
    fixture.assert_installed("second");

    // Only the end of the attempt is missing.
    let mut attempt = fixture.read(ATTEMPT_FILE);
    attempt["phase"] = json!("attempted");
    fixture.record(ATTEMPT_FILE, &attempt);
    let report = fixture.install();
    assert_eq!(report["changed"], 1);
    assert_eq!(report["actions"][4]["action"], "complete");
    fixture.assert_installed("second");
}

/// The second attempt ends after the supervision record and the third before its client, so
/// the client and the door entry in place are named by an attempt alone.
///
/// ´test:unit:windows-door-install-replaces-the-programs-of-unfinished-attempts´
#[test]
fn windows_door_install_replaces_the_programs_of_unfinished_attempts() {
    let fixture = Fixture::new();
    fixture.install();
    for (text, path) in [
        ("second", fixture.configuration.join(RECORD_FILE)),
        ("third", fixture.client()),
    ] {
        fixture.sources(text);
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ_ONLY)
            .open(path)
            .expect("held file");
        within_hold_limit(Duration::ZERO, || fixture.call(false)).expect_err("held file");
        drop(held);
        assert_eq!(
            hex_digest(&fs::read(fixture.client()).expect("client")),
            Fixture::digest("second", CLIENT_SOURCE)
        );
        assert_eq!(
            fixture.read("lane-services.json")["services"][0]["sha256"],
            Fixture::digest("second", SERVICE_FILE)
        );
    }
    let attempt = fixture.read(ATTEMPT_FILE);
    assert_eq!(attempt["phase"], "attempted");
    assert_eq!(attempt["programs"].as_array().map(Vec::len), Some(2));

    fixture.sources("fourth");
    fixture.install();
    fixture.assert_installed("fourth");
    let attempt = fixture.read(ATTEMPT_FILE);
    assert_eq!(attempt["programs"].as_array().map(Vec::len), Some(1));

    // A finished attempt permits no replacement beyond the generation.
    let policy =
        AccessPolicy::owner_and_readers(Principal::current().expect("own identity"), reader());
    put(
        fixture.client().parent().expect("folder"),
        CLIENT_FILE,
        &policy,
        &program(&format!("second {CLIENT_SOURCE}")),
    );
    fixture.assert_refused(
        "install-door-conflict",
        "no installation of this loop recorded",
    );
}

/// ´test:unit:windows-door-install-replaces-only-recorded-programs´
#[test]
fn windows_door_install_replaces_only_recorded_programs() {
    let fixture = Fixture::new();
    fixture.install();
    let policy =
        AccessPolicy::owner_and_readers(Principal::current().expect("own identity"), reader());
    let libexec = fixture.client().parent().expect("folder").to_owned();
    put(&libexec, CLIENT_FILE, &policy, &program("foreign"));
    fixture.assert_refused(
        "install-door-conflict",
        "no installation of this loop recorded",
    );
    fixture.sources("second");
    fixture.assert_refused(
        "install-door-conflict",
        "no installation of this loop recorded",
    );
    put(
        &libexec,
        CLIENT_FILE,
        &policy,
        &program(&format!("first {CLIENT_SOURCE}")),
    );

    let original = fixture.read("lane-services.json");
    let mut foreign = original.clone();
    foreign["services"][0]["arguments"] = json!(["beta"]);
    fixture.record("lane-services.json", &foreign);
    fixture.assert_refused("install-door-conflict", "the service door");

    // Another service keeps its entry and its place.
    let mut other = original;
    let mut proxy = other["services"][0].clone();
    proxy["name"] = json!("proxy");
    other["services"]
        .as_array_mut()
        .expect("services")
        .insert(0, proxy.clone());
    fixture.record("lane-services.json", &other);
    fixture.install();
    fixture.assert_installed("second");
    let written = fixture.read("lane-services.json");
    assert_eq!(written["services"][0], proxy);
    assert_eq!(written["services"].as_array().map(Vec::len), Some(2));
}

/// ´test:unit:windows-door-install-keeps-a-client-that-a-process-holds´
#[test]
fn windows_door_install_keeps_a_client_that_a_process_holds() {
    let fixture = Fixture::new();
    fixture.install();
    fixture.sources("second");
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_ONLY)
        .open(fixture.client())
        .expect("held client");
    let error =
        within_hold_limit(Duration::from_secs(1), || fixture.call(false)).expect_err("held client");
    assert_eq!((error.status, error.kind), (2, "install-busy"), "{error}");
    assert_eq!(
        fs::read(fixture.client()).expect("client"),
        program(&format!("first {CLIENT_SOURCE}"))
    );
    assert!(
        !fixture
            .template
            .join("libexec")
            .join(CLIENT_STAGED)
            .exists()
    );
    drop(held);
    fixture.install();
    fixture.assert_installed("second");
}

/// ´test:unit:windows-door-install-waits-for-the-end-of-a-hold´
#[test]
fn windows_door_install_waits_for_the_end_of_a_hold() {
    let fixture = Fixture::new();
    fixture.install();
    fixture.sources("second");
    holds::hold(&fixture.client(), holds::Until::Refused(2));
    fixture.install();
    assert!(!holds::holding());
    fixture.assert_installed("second");
}

/// ´test:unit:windows-door-install-refuses-records-of-another-form´
#[test]
fn windows_door_install_refuses_records_of_another_form() {
    let fixture = Fixture::new();
    fixture.install();
    for (name, kind, key, value) in [
        (RECORD_FILE, "install-door-generation", "schema", json!(2)),
        (
            RECORD_FILE,
            "install-door-generation",
            "platform",
            json!("linux"),
        ),
        (
            RECORD_FILE,
            "install-door-generation",
            "loop",
            json!("beta"),
        ),
        (
            RECORD_FILE,
            "install-door-generation",
            "registered",
            json!([]),
        ),
        (
            RECORD_FILE,
            "install-door-generation",
            "host_door_gid",
            json!(1),
        ),
        (
            ATTEMPT_FILE,
            "install-door-attempt",
            "phase",
            json!("other"),
        ),
        (ATTEMPT_FILE, "install-door-attempt", "schema", json!(1)),
        (
            ATTEMPT_FILE,
            "install-door-attempt",
            "platform",
            json!("linux"),
        ),
        (ATTEMPT_FILE, "install-door-attempt", "loop", json!("beta")),
        (ATTEMPT_FILE, "install-door-attempt", "extra", json!(1)),
    ] {
        let original = fixture.read(name);
        let mut changed = original.clone();
        changed[key] = value;
        fixture.record(name, &changed);
        fixture.assert_refused(kind, "");
        fixture.record(name, &original);
    }
    assert_eq!(fixture.install()["changed"], 0);
}

/// ´test:unit:windows-door-install-requires-a-finished-vendor-installation´
#[test]
fn windows_door_install_requires_a_finished_vendor_installation() {
    let fixture = Fixture::new();
    fixture.vendor("preparing");
    fixture.assert_refused("install-generation", "is unfinished");
    fs::remove_file(fixture.configuration.join("install-generation.json")).expect("removed");
    fixture.assert_refused("install-door-generation", "not complete for this template");
    fixture.vendor("complete");
    // A door on a node needs a registration, which is absent.
    fixture.record("door-compute-registration.json", &json!({}));
    fixture.assert_refused("door-node-missing", "register-door-node");
}

/// ´test:unit:windows-door-install-names-runs-with-another-client´
#[test]
fn windows_door_install_names_runs_with_another_client() {
    let fixture = Fixture::new();
    fixture.install();
    let earlier = read_door_generation(&fixture.home, "alpha").expect("generation");
    let run = |name: &str, plan: Value| (name.to_owned(), json!({"plan": plan}));
    let runs = [
        run("old", json!({"door": {"stub_sha256": "old"}})),
        run("new", json!({"door": {"stub_sha256": "new"}})),
        run("none", json!({})),
    ];
    assert_eq!(
        other_pins(&runs, earlier.as_ref(), "new"),
        [json!({"run": "old", "kind": "repin-door-uncertain"})]
    );
    let installed = Fixture::digest("first", CLIENT_SOURCE);
    assert_eq!(
        other_pins(&runs, earlier.as_ref(), &installed),
        Vec::<Value>::new()
    );
    assert_eq!(other_pins(&runs, None, "new"), Vec::<Value>::new());
}

/// ´test:unit:windows-door-install-refuses-a-folder-with-another-rule´
#[test]
fn windows_door_install_refuses_a_folder_with_another_rule() {
    let fixture = Fixture::new();
    let libexec = folder(&fixture.template, CLIENT_FOLDER, &private());
    fixture.assert_refused("tool-folder", "access-policy-mismatch");
    fixture.assert_refused("tool-folder", "remove this folder and repeat");
    fs::remove_dir(libexec).expect("removed folder");
    folder(&fixture.template, CLIENT_FOLDER, &shared());
    fixture.install();
    fixture.assert_installed("first");
}
