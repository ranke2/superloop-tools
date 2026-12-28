//! Tests of the Windows start. A stand-in answers for the entry, the driver's contract and
//! the sign-in; every file, rule, lock and process below it is real.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;

use superloop_cli_common::platform::identity::Role;
use superloop_cli_common::platform::unit::UnitError;

use super::*;
use crate::dead_pid::DEAD_LOCK_PID;
use crate::held::holds;
use crate::launch::RecordHostsRequest;
use crate::pinned::fixtures::{
    accept_program, file, folder, image, junction, private, shared, system_program,
};

const RUN: &str = "r1";
const LETTER: &[u8] = b"Model: fixture-model\nEffort: high\n\nCarry out the work.\n";

fn refusal<T>(result: Result<T, LaneError>) -> LaneError {
    result.err().expect("the start accepted its input")
}

fn request(options: &[&str]) -> LaunchRequest {
    let words = ["alpha", RUN].iter().chain(options);
    LaunchRequest::parse(&words.map(|word| String::from(*word)).collect::<Vec<_>>())
        .expect("launch request")
}

/// The fixture folder by its long name; the gate refuses a short one.
fn long_name(folder: &Path) -> PathBuf {
    let long = fs::canonicalize(folder).expect("long name");
    let long = long.to_str().expect("fixture path");
    PathBuf::from(long.strip_prefix(r"\\?\").unwrap_or(long))
}

/// Every path below a folder except the empty lock files, which a refused start may leave.
fn listing(root: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(root).expect("listing") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            found.extend(listing(&path));
        } else if path
            .extension()
            .is_some_and(|extension| extension == "lock")
        {
            continue;
        }
        found.insert(path);
    }
    found
}

/// A loop `alpha` with a finished installation and a letter.
struct Stage {
    _fixture: tempfile::TempDir,
    home: PathBuf,
    runs: PathBuf,
    tools: PathBuf,
    configuration: PathBuf,
}

impl Stage {
    fn new() -> Self {
        Self::with_settings("")
    }

    fn with_settings(more: &str) -> Self {
        let fixture = tempfile::tempdir().expect("owner home");
        let home = long_name(fixture.path());
        let runs = folder(&home, "runs", &private());
        folder(&folder(&home, ".cache", &private()), "tmp", &private());
        let program = image(0x8664, 0x0002);
        let digest = hex_digest(&program);
        let programs = folder(&home, "programs", &private());
        for name in ["entry.exe", "driver.exe", "proxy.exe", "lane.exe"] {
            file(&programs, name, &private(), &program);
        }
        let tools = folder(&home, "tools", &private());
        file(
            &folder(&tools, "bin", &private()),
            "codex.exe",
            &private(),
            &program,
        );
        file(&tools, "config.toml", &private(), b"# fixture\n");
        file(&tools, "AGENTS.md", &private(), b"fixture charter\n");
        let image_digest = format!("sha256:{}", "a".repeat(64));
        let manifest = json!({
            "schema":1, "image_digest":image_digest, "tools_commit":"fixture",
            "config_sha256":hex_digest(b"# fixture\n"),
            "charter_sha256":hex_digest(b"fixture charter\n"),
            "programs":[{"name":"codex.exe","sha256":digest}],
        });
        file(
            &tools,
            "manifest",
            &private(),
            manifest.to_string().as_bytes(),
        );
        let loops = folder(&folder(&home, ".config", &private()), "loops", &private());
        let registry = format!(
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\n\
             loops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{}' }}]\n",
            runs.display()
        );
        file(&loops, "registry.toml", &private(), registry.as_bytes());
        file(
            &loops,
            "allocations.toml",
            &private(),
            b"[alpha]\nworkers = ['a']\n",
        );
        let configuration = folder(&loops, "alpha", &private());
        let settings = format!(
            "runs_root = '{runs}'\n\
             backend_argv = {{ codex = ['C:\\fixture\\codex.exe'] }}\n\
             driver_argv = ['{programs}\\driver.exe']\n\
             entry_bin = '{programs}\\entry.exe'\n\
             image_digest = '{image_digest}'\n\
             template_dir = '{}'\n\
             resources = {{ memory_bytes = 2147483648, pids_max = 128, cpu_shares = 512 }}\n\
             {more}",
            tools.display(),
            programs = programs.display(),
            runs = runs.display(),
        );
        file(
            &configuration,
            "workers.toml",
            &private(),
            settings.as_bytes(),
        );
        let generation = json!({
            "schema":2, "platform":"windows", "loop":"alpha", "phase":"complete",
            "image_digest":image_digest, "tools_commit":"fixture",
            "source_fingerprint":"b".repeat(64), "template_dir":tools, "codex_sha256":digest,
            "proxy_bin":programs.join("proxy.exe"), "proxy_sha256":digest,
        });
        let help = "  -c, --config\n  -m, --model\n  --effort\n  --json\n  --sandbox\n  --skip-git-repo-check\n  -C, --cd\n  -o, --output-last-message\n";
        let build = json!({
            "image_kind":"tool-folder", "image_digest":image_digest, "codex_sha256":digest,
            "codex_exec_probe":{"argv":["exec","--help"],"stdout":help,
                "required_options":CODEX_EXEC_OPTIONS,"codex_sha256":digest},
        });
        for (name, record) in [
            ("install-generation.json", generation),
            ("image-build.json", build),
        ] {
            file(
                &configuration,
                name,
                &private(),
                record.to_string().as_bytes(),
            );
        }
        file(&home, "letter.md", &private(), LETTER);
        Self {
            _fixture: fixture,
            home,
            runs,
            tools,
            configuration,
        }
    }

    fn request(&self, options: &[&str]) -> LaunchRequest {
        let letter = self.home.join("letter.md");
        let mut words = vec!["--letter", letter.to_str().expect("letter path")];
        words.extend(options);
        request(&words)
    }

    fn lane_bin(&self) -> PathBuf {
        self.home.join(r"programs\lane.exe")
    }

    fn launch(&self, options: &[&str], outside: &dyn Outside) -> Result<Value, LaneError> {
        launch(
            &self.home,
            &self.request(options),
            &mut |_| {},
            &self.lane_bin(),
            outside,
        )
    }

    fn record(&self) -> Value {
        read_reservation(&reservation_path(&self.runs, RUN))
            .expect("read")
            .expect("record")
    }

    /// The plan and settings as a start binds them to its letter.
    fn plan(&self) -> (Plan, Settings) {
        let (_, mut plan, settings) =
            held_plan(&self.home, &self.request(&[])).expect("plan of the loop");
        let selection = LaunchModel::select(LETTER, None, None)
            .expect("letter model")
            .record();
        select_launch_model(&mut plan, &selection).expect("bound model");
        (plan, settings)
    }

    fn plan_home(&self) -> PathBuf {
        self.home.join(r".cache\tmp\lane-alpha-r1")
    }

    /// Replace the content of a file and keep its access rule.
    fn change(&self, path: &str, bytes: &[u8]) {
        let path = self.home.join(path);
        assert!(path.is_file(), "{}", path.display());
        fs::write(path, bytes).expect("changed file");
    }
}

/// The answers of the entry, the driver and the sign-in.
struct Answers<'a> {
    signed_in: bool,
    renew: &'a dyn Fn() -> Result<(), LaneError>,
    project: &'a dyn Fn() -> Result<(), LaneError>,
}

const READY: Answers<'static> = Answers {
    signed_in: true,
    renew: &|| Ok(()),
    project: &|| Ok(()),
};

impl Outside for Answers<'_> {
    fn entry_version(
        &self,
        _entry: &Path,
        _owner_home: &Path,
        _environment: &BTreeMap<String, String>,
    ) -> Result<String, LaneError> {
        Ok("fixture".into())
    }

    fn driver_contract(
        &self,
        _driver: &Path,
        _owner_home: &Path,
        _environment: &BTreeMap<String, String>,
        _backend: BoxBackend,
        _preview: bool,
    ) -> Result<&'static str, LaneError> {
        Ok("boxed-runtime 1")
    }

    fn hold_home(&self, owner_home: &Path) -> Result<Dir, LaneError> {
        // The ancestors of a temporary folder do not belong to the host.
        home::pin_parent(owner_home, caller())
    }

    fn admit_sign_in(&self, backend: BoxBackend) -> Result<(), LaneError> {
        if self.signed_in {
            Ok(())
        } else {
            Host.admit_sign_in(backend)
        }
    }

    fn renew_sign_in(&self, _: &Path, _: &str, _: BoxBackend) -> Result<(), LaneError> {
        (self.renew)()
    }

    fn project_sign_in(&self, _: &Path, _: &str, _: &Path, _: BoxBackend) -> Result<(), LaneError> {
        (self.project)()
    }
}

fn interruption() -> LaneError {
    LaneError::operation("fixture", "the start breaks off here")
}

/// An option that the host cannot honour is named even where the loop has no settings, so
/// no launch drops it.
///
/// ´test:unit:windows-launch-refuses-each-option-without-a-windows-form´
#[test]
fn windows_launch_refuses_each_option_without_a_windows_form() {
    let fixture = tempfile::tempdir().expect("owner home");
    for (words, command) in [
        (&["--letter", "x", "--observe"][..], "launch --observe"),
        (
            &["--letter", "x", "--compute-workspace", "{}"],
            "launch --compute-workspace",
        ),
        (
            &["--letter", "x", "--door-scope", "work"],
            "launch --door-scope work",
        ),
    ] {
        let error = refusal(run(fixture.path(), &request(words)));
        assert_eq!(error.status, 2);
        assert!(
            error
                .line()
                .starts_with(&format!("host-unsupported: {command} requires ")),
            "{error}"
        );
    }
}

/// ´test:unit:windows-container-program-option-is-refused-by-both-parsers´
#[test]
fn windows_container_program_option_is_refused_by_both_parsers() {
    let words = ["alpha", "R", "--podman-bin", "x"].map(str::to_owned);
    for (error, command) in [
        (refusal(LaunchRequest::parse(&words)), "launch"),
        (refusal(RecordHostsRequest::parse(&words)), "record-hosts"),
    ] {
        assert_eq!(error.status, 2);
        assert_eq!(
            error.line(),
            format!("host-unsupported: {command} --podman-bin requires a container runtime")
        );
    }
}

/// ´test:unit:windows-launch-checks-names-and-settings-first´
#[test]
fn windows_launch_checks_names_and_settings_first() {
    let fixture = tempfile::tempdir().expect("owner home");
    let home = fixture.path();
    let mut request = request(&["--letter", "x"]);
    request.loop_name = "../alpha".into();
    assert_eq!(refusal(run(home, &request)).kind, "loop-name");
    request.loop_name = "alpha".into();
    request.run = "../R".into();
    assert_eq!(refusal(run(home, &request)).kind, "run-name");
    request.run = "R".into();
    let loops = home.join(".config/loops");
    fs::create_dir_all(&loops).expect("configuration");
    let configuration = folder(&loops, "alpha", &private());
    for dry_run in [false, true] {
        request.dry_run = dry_run;
        assert_eq!(refusal(run(home, &request)).kind, "settings-read");
    }
    file(&configuration, "workers.toml", &private(), b"");
    let error = refusal(run(home, &request));
    assert_eq!(error.status, 2);
    assert_eq!(
        error.line(),
        "missing-setting: backend_argv has no configured program"
    );
}

/// A writer keeps every launch out, and a loaded plan keeps every writer out until its
/// holder lets go. Launches do not exclude each other, and a paused loop admits none.
///
/// ´test:unit:windows-launch-holds-the-configuration-with-its-plan´
#[test]
fn windows_launch_holds_the_configuration_with_its_plan() {
    let stage = Stage::new();
    let write = || crate::door_node::lock_loop_config(&stage.configuration, false);
    let mut request = stage.request(&[]);
    for dry_run in [false, true] {
        request.dry_run = dry_run;
        let writer = write().expect("writer");
        let error = refusal(run(&stage.home, &request));
        assert_eq!((error.status, error.kind), (2, "install-busy"), "{error}");
        drop(writer);

        let launch = held_plan(&stage.home, &request).expect("held plan");
        let second = held_plan(&stage.home, &request).expect("second launch");
        drop(second);
        assert_eq!(refusal(write()).kind, "install-busy");
        drop(launch);
        drop(write().expect("free configuration"));
    }
    file(
        &stage.configuration,
        "launch-admission.json",
        &private(),
        br#"{"schema":1,"state":"paused","paused_wall_unix_seconds":1,"resumed_wall_unix_seconds":null}"#,
    );
    for dry_run in [false, true] {
        request.dry_run = dry_run;
        let error = refusal(run(&stage.home, &request));
        assert_eq!((error.status, error.kind), (2, "launch-paused"), "{error}");
    }
}

/// The report names the whole start and what would refuse it, and no file changes.
///
/// ´test:unit:windows-launch-dry-run-reports-the-start-and-changes-nothing´
#[test]
fn windows_launch_dry_run_reports_the_start_and_changes_nothing() {
    let stage = Stage::new();
    let before = listing(&stage.home);
    let unsigned = Answers {
        signed_in: false,
        ..READY
    };
    let report = stage.launch(&["--dry-run"], &unsigned).expect("dry run");
    assert_eq!(listing(&stage.home), before);
    assert_eq!(fs::read_dir(&stage.runs).expect("runs").count(), 0);
    assert_eq!(report["changed"], false);
    assert_eq!(report["network"], "none");
    assert_eq!(report["dead_preparation"]["state"], "none");
    let refusals = report["start_refusals"].as_array().expect("refusals");
    assert_eq!(refusals.len(), 1);
    assert!(
        refusals[0]
            .as_str()
            .is_some_and(|line| line.starts_with("unmeasured-combination: Codex on Windows")),
        "{refusals:?}"
    );
    let argv = report["invocation"]["argv"].as_array().expect("words");
    assert_eq!(
        argv[..3],
        [json!("driver-launch"), json!("alpha"), json!(RUN)]
    );
    assert_eq!(
        argv[argv.len() - 5..argv.len() - 1],
        [
            json!("-m"),
            json!("fixture-model"),
            json!("-e"),
            json!("high")
        ]
    );
    let brief = stage.plan().0.letter;
    let prompt = argv.last().and_then(Value::as_str).expect("prompt");
    assert!(
        prompt.starts_with(&format!("Read {} ", brief.display())),
        "{prompt}"
    );
    let words = report["plan"]["confinement"]["arguments"].to_string();
    assert!(words.starts_with(r#"["exec","-m","fixture-model","--effort","high","--json","#));

    let ready = stage.launch(&["--dry-run"], &READY).expect("dry run");
    assert_eq!(ready["start_refusals"], json!([]));
    assert_eq!(listing(&stage.home), before);
}

/// A managed series names its literal model in the dry run and in the record. The record
/// keeps that model, whatever the catalogue says later.
///
/// ´test:unit:windows-launch-keeps-the-resolved-model-of-a-series´
#[test]
fn windows_launch_keeps_the_resolved_model_of_a_series() {
    let stage = Stage::new();
    stage.change(
        "letter.md",
        b"Model: series:sol\nEffort: high\n\nCarry out the work.\n",
    );
    let error = refusal(stage.launch(&["--dry-run"], &READY));
    assert_eq!(
        (error.status, error.kind),
        (2, "model-catalogue"),
        "{error}"
    );

    let lanes = folder(&stage.configuration, "lanes", &private());
    let codex = folder(&lanes, "codex", &private());
    let catalogue = |version: &str| {
        json!({"fetched_at":"2024-01-01T00:00:00Z","client_version":"1","models":[
            {"slug":format!("gpt-{version}-sol"),"visibility":"list"}]})
        .to_string()
    };
    let cache = file(
        &codex,
        "models_cache.json",
        &private(),
        catalogue("6.9").as_bytes(),
    );
    let preview = stage.launch(&["--dry-run"], &READY).expect("dry run");
    let selection = &preview["selection"];
    assert_eq!(selection["model"]["model"], "gpt-6.9-sol");
    assert_eq!(selection["model_request"]["requested"], "series:sol");
    assert_eq!(
        selection["resolution"],
        "Preview only. Dispatch reads the catalogue again."
    );
    let argv = preview["invocation"]["argv"].as_array().expect("words");
    assert_eq!(
        argv[argv.len() - 5..argv.len() - 3],
        [json!("-m"), json!("gpt-6.9-sol")]
    );

    let broken = Answers {
        project: &|| Err(interruption()),
        ..READY
    };
    assert_eq!(refusal(stage.launch(&[], &broken)).kind, "fixture");
    let record = stage.record();
    assert_eq!(record["model_selection"], selection["model"]);
    assert_eq!(record["model_request"], selection["model_request"]);

    let request = stage.request(&[]);
    let select = |recovering: Option<&Value>| {
        let (_configuration, mut plan, settings) =
            held_plan(&stage.home, &request).expect("plan of the loop");
        check(
            &stage.home,
            &request,
            &stage.lane_bin(),
            &READY,
            &mut plan,
            &settings,
            recovering,
        )
        .map(|checked| (checked.selection.record(), checked.selection.request))
    };
    let kept = || {
        let (model, request) = select(Some(&record)).expect("checked recovery");
        assert_eq!(model, record["model_selection"]);
        assert_eq!(request.as_ref(), record.get("model_request"));
        pinned_plan_from_record(&stage.home, "alpha", RUN, &record).expect("recorded plan");
    };
    fs::write(&cache, catalogue("6.10")).expect("newer catalogue");
    let (model, _) = select(None).expect("checked start");
    assert_eq!(model["model"], "gpt-6.10-sol");
    kept();
    fs::remove_file(&cache).expect("removed catalogue");
    assert_eq!(refusal(select(None)).kind, "model-catalogue");
    kept();
}

/// Every refusal here comes before the first write, so the run can still be started.
///
/// ´test:unit:windows-launch-refusal-before-the-first-write-leaves-nothing´
#[test]
fn windows_launch_refusal_before_the_first_write_leaves_nothing() {
    type Prepare = fn(&Stage);
    let digest = "c".repeat(64);
    let cases: [(&str, Prepare, &[&str]); 8] = [
        ("unmeasured-combination", |_| {}, &[]),
        ("settlement-digest", |_| {}, &["--expect-digest", &digest]),
        (
            "install-generation",
            |stage| {
                fs::remove_file(stage.configuration.join("install-generation.json"))
                    .expect("removed generation");
            },
            &[],
        ),
        (
            "build-report",
            |stage| {
                fs::remove_file(stage.configuration.join("image-build.json"))
                    .expect("removed report");
            },
            &[],
        ),
        (
            "template-pin",
            |stage| stage.change(r"tools\AGENTS.md", b"other charter\n"),
            &[],
        ),
        (
            "template-pin",
            |stage| {
                file(
                    &stage.tools.join("bin"),
                    "other.exe",
                    &private(),
                    &image(0x8664, 0x0002),
                );
            },
            &[],
        ),
        (
            "proxy-program",
            |stage| {
                let mut other = image(0x8664, 0x0002);
                other.push(1);
                stage.change(r"programs\proxy.exe", &other);
            },
            &[],
        ),
        (
            "already-exists",
            |stage| {
                folder(&stage.home.join(r".cache\tmp"), "lane-alpha-r1", &private());
            },
            &[],
        ),
    ];
    for (number, (kind, prepare, options)) in cases.into_iter().enumerate() {
        let stage = Stage::new();
        prepare(&stage);
        let before = listing(&stage.home);
        let answers = Answers {
            signed_in: number != 0,
            ..READY
        };
        let error = refusal(stage.launch(options, &answers));
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        assert_eq!(listing(&stage.home), before, "{kind}");
    }
}

/// A provider that needs its proxy has no measured network form. The dry run shows that,
/// and the start ends with it.
///
/// ´test:unit:windows-launch-names-the-unmeasured-network-form´
#[test]
fn windows_launch_names_the_unmeasured_network_form() {
    let stage = Stage::with_settings("vendor_hosts = { codex = ['vendor.example'] }\n");
    let report = stage.launch(&["--dry-run"], &READY).expect("dry run");
    assert_eq!(report["confined_gate"]["verdict"], "refused");
    assert_eq!(report["network"], Value::Null);
    let before = listing(&stage.home);
    let error = refusal(stage.launch(&[], &READY));
    assert_eq!((error.status, error.kind), (2, "unmeasured-combination"));
    assert_eq!(report["start_refusals"], json!([error.line()]));
    assert_eq!(listing(&stage.home), before);
}

/// A failed preparation keeps its record. A second start of the run neither changes the
/// record nor takes the run over while its launcher, which is this process, lives.
fn assert_failed_and_kept(stage: &Stage, error: &LaneError) {
    let record = stage.record();
    assert_eq!(record["phase"], "failed", "{record}");
    assert_eq!(record["pre_driver_failure"], error.line());
    assert_eq!(record["driver_end"], json!({"state":"not-started"}));
    let before = listing(&stage.home);
    for options in [&[][..], &["--dry-run"]] {
        let second = refusal(stage.launch(options, &READY));
        assert_eq!((second.status, second.kind), (2, "retire-busy"), "{second}");
        assert!(second.detail.contains("launcher"), "{second}");
    }
    assert_eq!(stage.record(), record);
    assert_eq!(listing(&stage.home), before);
}

/// A run name that no real run carries, because a takeover removes its profile.
const ASIDE: &str = "aside-81f0c4d2b7e6";

/// A start moves a dead preparation of its run aside, withdraws what named it, and reserves
/// the run anew. An interrupted takeover is left to `retire`, and so is a run that reached
/// its driver.
///
/// ´test:unit:windows-launch-replaces-a-dead-preparation´
#[test]
fn windows_launch_replaces_a_dead_preparation() {
    let stage = Stage::new();
    let launch = |options: &[&str], outside: &Answers<'_>| {
        let mut request = stage.request(options);
        request.run = ASIDE.into();
        let lane_bin = stage.lane_bin();
        launch(&stage.home, &request, &mut |_| {}, &lane_bin, outside)
    };
    let broken = Answers {
        project: &|| Err(interruption()),
        ..READY
    };
    let path = reservation_path(&stage.runs, ASIDE);
    let saved = |path: &Path| read_reservation(path).expect("read").expect("record");
    let ended = || {
        let mut record = saved(&path);
        record["launcher_pid"] = json!(DEAD_LOCK_PID);
        record["launcher_start"] = json!(1);
        publish_reservation(&path, &record).expect("ended launcher");
        record
    };
    assert_eq!(refusal(launch(&[], &broken)).kind, "fixture");
    let first = ended();
    let home = stage
        .home
        .join(r".cache\tmp")
        .join(format!("lane-alpha-{ASIDE}"));
    let planned = first["plan"]["home"].as_str().map(Path::new);
    assert_eq!(planned, Some(home.as_path()));

    let before = listing(&stage.home);
    let preview = launch(&["--dry-run"], &READY).expect("dry run");
    let dead = &preview["dead_preparation"];
    assert_eq!(dead["state"], "would-retire-dead-preparation");
    assert_eq!(
        dead["node_retirement"]["plan"]["reason"],
        "node-retirement-no-registration"
    );
    assert_eq!(listing(&stage.home), before);

    // The worker cannot have made this link, but it keeps the withdrawal from its end.
    let link = home.join(r".cache\work\link");
    junction(&link, &stage.tools);
    let error = refusal(launch(&[], &broken));
    assert_eq!((error.status, error.kind), (1, "access-entries"), "{error}");
    let halted = saved(&path);
    assert_eq!(halted["phase"], "retiring");
    let paths = halted["current_retirement"]["planned_paths"].as_array();
    let aside = paths.expect("paths").iter().find_map(|pair| {
        (pair["source"].as_str().map(Path::new) == Some(home.as_path()))
            .then(|| pair["target"].as_str().expect("target"))
    });
    let aside = PathBuf::from(aside.expect("retired home"));
    let error = refusal(launch(&[], &broken));
    assert_eq!((error.status, error.kind), (2, "launch-reservation"));
    fs::remove_dir(aside.join(r".cache\work\link")).expect("removed link");
    let words = ["alpha", ASIDE].map(str::to_owned);
    let request = retire::RetireRequest::parse(&words).expect("retire request");
    retire::run(&stage.home, &request).expect("completed retirement");

    assert_eq!(refusal(launch(&[], &broken)).kind, "fixture");
    ended();
    assert_eq!(refusal(launch(&[], &broken)).kind, "fixture");
    let second = saved(&path);
    assert_eq!(second["phase"], "failed");
    assert_eq!(second["launcher_pid"], json!(std::process::id()));
    assert!(home.join("brief.txt").exists() && aside.join("brief.txt").exists());
    let worker = Principal::for_role("alpha", Role::Run(ASIDE)).expect("identity");
    let taken = |home: &Path| {
        let folder = Dir::open_root(home).expect("home");
        let letter = folder.open_file(Path::new("brief.txt"), Access::Manage);
        revoke_principal(letter.expect("letter").as_handle(), &worker).expect("entries")
    };
    assert_eq!((taken(&aside), taken(&home)), (0, 1));
    let target = &halted["current_retirement"]["reservation_path"]["target"];
    let archive = saved(Path::new(target.as_str().expect("archive")));
    assert_eq!(archive["phase"], "retired");
    let released = &archive["current_retirement"]["worker_profile_disposition"];
    assert_eq!(released["access_entries"], "withdrawn");

    let mut driven = ended();
    driven["driver_entry_pid"] = json!(DEAD_LOCK_PID);
    driven["driver_entry_start"] = json!(1);
    publish_reservation(&path, &driven).expect("run with a driver");
    let error = refusal(launch(&["--dry-run"], &READY));
    assert_eq!((error.status, error.kind), (2, "launch-reservation"));
    assert_eq!(saved(&path), driven);
}

/// The retirement of a run removes its paths on a registered node. A launch neither calls
/// that node nor moves the dead preparation aside; it names `retire`. The host derives no
/// client configuration for a node, so its registration is present and does not load.
///
/// ´test:unit:windows-launch-leaves-a-run-with-a-node-to-its-retirement´
#[test]
fn windows_launch_leaves_a_run_with_a_node_to_its_retirement() {
    let stage = Stage::new();
    let broken = Answers {
        project: &|| Err(interruption()),
        ..READY
    };
    assert_eq!(refusal(stage.launch(&[], &broken)).kind, "fixture");
    let mut record = stage.record();
    record["launcher_pid"] = json!(DEAD_LOCK_PID);
    record["launcher_start"] = json!(1);
    publish_reservation(&reservation_path(&stage.runs, RUN), &record).expect("ended launcher");
    let config = &stage.configuration;
    let route = json!({"schema":1,"loop":"alpha","alias":"fixture","mirror_root":"~/mirrors",
        "node_root":"/srv/loops/loop-a","key_path":config.join("door-key")});
    file(
        config,
        "door-compute-registration.json",
        &private(),
        route.to_string().as_bytes(),
    );
    let before = listing(&stage.home);
    for options in [&["--dry-run"][..], &[]] {
        let error = refusal(stage.launch(options, &READY));
        assert_eq!((error.status, error.kind), (2, "launch-reservation"));
        for part in ["node-retirement-registration-refusal", "retire alpha r1"] {
            assert!(error.detail.contains(part), "{error}");
        }
    }
    assert_eq!(stage.record(), record);
    assert_eq!(listing(&stage.home), before);
}

/// ´test:unit:windows-launch-that-fails-after-the-reservation-keeps-its-record´
#[test]
fn windows_launch_that_fails_after_the_reservation_keeps_its_record() {
    let stage = Stage::new();
    // The home refuses a run whose identity folder appeared after the checks.
    let occupy = || {
        folder(&stage.runs, ".launch-r1", &private());
        Ok(())
    };
    let answers = Answers {
        renew: &occupy,
        ..READY
    };
    let error = refusal(stage.launch(&[], &answers));
    assert_eq!(error.status, 2, "{error}");
    assert!(!stage.plan_home().exists());
    assert_failed_and_kept(&stage, &error);
    assert_eq!(stage.record()["helper_end"], json!({"state":"not-started"}));
}

/// ´test:unit:windows-launch-that-fails-after-the-home-keeps-both´
#[test]
fn windows_launch_that_fails_after_the_home_keeps_both() {
    let stage = Stage::new();
    let broken = Answers {
        project: &|| Err(interruption()),
        ..READY
    };
    let error = refusal(stage.launch(&[], &broken));
    assert_eq!((error.status, error.kind), (1, "fixture"), "{error}");
    assert_failed_and_kept(&stage, &error);
    let home = stage.plan_home();
    assert_eq!(fs::read(home.join("brief.txt")).expect("letter"), LETTER);
    assert_eq!(
        fs::read(home.join(r".codex\config.toml")).expect("configuration"),
        b"# fixture\n"
    );
    let record = stage.record();
    assert_eq!(record["host"], RECORD_HOST);
    assert_eq!(record.get("worker_uid"), None);
    assert_eq!(record["rounds"][0]["ended_by"], "failed-at-start");
}

const HELD: [&str; 7] = [
    r"programs\entry.exe",
    r"programs\lane.exe",
    r"programs\driver.exe",
    r"tools\bin\codex.exe",
    r"tools\config.toml",
    r"tools\AGENTS.md",
    r"tools\manifest",
];

/// Between the checks and the helper nobody can write, rename or delete what they read.
///
/// ´test:unit:windows-launch-holds-its-programs-and-template´
#[test]
fn windows_launch_holds_its_programs_and_template() {
    let stage = Stage::new();
    let tried = Cell::new(0);
    let replace = || {
        for name in HELD {
            let path = stage.home.join(name);
            let write = fs::OpenOptions::new().write(true).open(&path);
            assert!(write.is_err(), "{name} was opened for writing");
            assert!(
                fs::rename(&path, stage.home.join("moved")).is_err(),
                "{name}"
            );
            assert!(fs::remove_file(&path).is_err(), "{name}");
            tried.set(tried.get() + 1);
        }
        Ok(())
    };
    let answers = Answers {
        renew: &replace,
        project: &|| {
            replace()?;
            Err(interruption())
        },
        ..READY
    };
    let error = refusal(stage.launch(&[], &answers));
    assert_eq!((error.status, error.kind), (1, "fixture"), "{error}");
    assert_eq!(tried.get(), 2 * HELD.len());
    for name in HELD {
        let path = stage.home.join(name);
        let write = fs::OpenOptions::new().write(true).open(path);
        write.expect("a finished launch holds nothing");
    }
}

/// ´test:unit:windows-launch-refuses-a-program-with-a-second-name´
#[test]
fn windows_launch_refuses_a_program_with_a_second_name() {
    for (name, kind) in HELD[..3]
        .iter()
        .map(|name| (*name, "owner-program"))
        .chain(HELD[4..].iter().map(|name| (*name, "template-pin")))
    {
        let stage = Stage::new();
        fs::hard_link(stage.home.join(name), stage.home.join("second")).expect("second name");
        let error = refusal(stage.launch(&[], &READY));
        assert_eq!((error.status, error.kind), (2, kind), "{name}: {error}");
        assert!(error.detail.contains("more than one name"), "{error}");
    }
}

/// The run receives the letter that the checks read, whatever its file says later.
///
/// ´test:unit:windows-launch-keeps-the-letter-of-its-checks´
#[test]
fn windows_launch_keeps_the_letter_of_its_checks() {
    let stage = Stage::new();
    let replace = || {
        stage.change(
            "letter.md",
            b"Model: other-model\nEffort: low\n\nOther work.\n",
        );
        Ok(())
    };
    let answers = Answers {
        renew: &replace,
        project: &|| Err(interruption()),
        ..READY
    };
    let error = refusal(stage.launch(&[], &answers));
    assert_eq!(error.kind, "fixture", "{error}");
    let brief = stage.plan_home().join("brief.txt");
    assert_eq!(fs::read(brief).expect("letter of the run"), LETTER);
    let record = stage.record();
    assert_eq!(record["model_selection"]["model"], "fixture-model");
    assert_eq!(record["initial_brief"]["sha256"], hex_digest(LETTER));
}

/// This test program stands for a helper that ends before its first line.
///
/// ´test:unit:windows-launch-records-a-helper-that-ends-early´
#[test]
fn windows_launch_records_a_helper_that_ends_early() {
    let stage = Stage::new();
    let program = std::env::current_exe().expect("test executable");
    accept_program(program.clone());
    let error = refusal(launch(
        &stage.home,
        &stage.request(&[]),
        &mut |_| {},
        &program,
        &READY,
    ));
    assert_eq!((error.status, error.kind), (1, "helper-start"), "{error}");
    let record = stage.record();
    assert_eq!(record["phase"], "failed");
    assert_eq!(record["helper_spawn_state"], "running");
    assert_eq!(record["helper_end"]["state"], "completed");
    assert_eq!(record["helper_end"]["successful"], false);
    assert_eq!(record["launcher_pid"], std::process::id());
    let evidence = fs::read(stage.runs.join(r".launch-r1\launch-evidence.json"));
    let evidence: Value =
        serde_json::from_slice(&evidence.expect("evidence")).expect("evidence document");
    assert_eq!(evidence["driver_sha256"], record["driver_sha256"]);
    assert_eq!(evidence["driver_contract"], "boxed-runtime 1");
    assert_eq!(evidence["confined_gate"]["verdict"], "passed");
    assert_eq!(evidence["bound_source_matrix"]["state"], "unmeasured");
    assert_eq!(evidence["round"], "dispatch");
    assert_eq!(
        evidence["runtime_argv"],
        record["plan"]["confinement"]["arguments"]
    );
    let (pid, start) = helper_parent_identity(&record)
        .expect("identity")
        .expect("recorded helper");
    assert_eq!(process_presence(pid, start), ProcessPresence::Absent);
}

/// The files are finished before the helper starts. They name the configured driver, not
/// the launcher, because the driver starts no program but itself.
///
/// ´test:unit:windows-launch-names-the-client-of-its-driver´
#[test]
fn windows_launch_names_the_client_of_its_driver() {
    let stage = Stage::new();
    let program = std::env::current_exe().expect("test executable");
    accept_program(program.clone());
    let started = launch(
        &stage.home,
        &stage.request(&[]),
        &mut |_| {},
        &program,
        &READY,
    );
    assert_eq!(refusal(started).kind, "helper-start");
    let run_dir = stage.runs.join(RUN);
    let read = |name: &str| {
        let path = run_dir.join("launch").join(name);
        let bytes = read_private(&run_dir, &path, caller(), 0o600, EVIDENCE_BYTES_MAX);
        String::from_utf8(bytes.expect("private file")).expect("text")
    };
    let driver = stage.home.join(r"programs\driver.exe");
    let (driver, run_dir) = (driver.display(), run_dir.display());
    assert_eq!(
        read("runtime.argv"),
        format!("{driver}\0_container-client\0--run-dir\0{run_dir}\0")
    );
    assert_eq!(read("runtime.env"), format!("HOME={run_dir}\0"));
}

/// ´test:unit:windows-launch-replaces-no-client-file´
#[test]
fn windows_launch_replaces_no_client_file() {
    let stage = Stage::new();
    let launch = stage.runs.join(RUN).join("launch");
    let occupy = || {
        file(&launch, "runtime.argv", &private(), b"foreign words");
        Ok(())
    };
    let answers = Answers {
        project: &occupy,
        ..READY
    };
    let error = refusal(stage.launch(&[], &answers));
    assert_eq!((error.status, error.kind), (1, "runtime-client"), "{error}");
    assert_failed_and_kept(&stage, &error);
    assert_eq!(
        fs::read(launch.join("runtime.argv")).expect("kept file"),
        b"foreign words"
    );
}

/// ´test:unit:windows-client-words-are-bounded´
#[test]
fn windows_client_words_are_bounded() {
    let word = "w".repeat(EVIDENCE_BYTES_MAX - 1);
    let framed = nul_framed(&[&word]).expect("words at the bound");
    assert_eq!(framed.len(), EVIDENCE_BYTES_MAX);
    let error = refusal(nul_framed(&[&word, ""]));
    assert_eq!((error.status, error.kind), (2, "runtime-client"), "{error}");
}

/// Start `cmd` as the helper of a stored record.
fn command_helper(stage: &Stage, script: &str, bound: Duration) -> Result<Helper, LaneError> {
    let (plan, _) = stage.plan();
    let reservation = reservation_path(&stage.runs, RUN);
    let record = json!({
        "schema":1, "host":RECORD_HOST, "phase":"preparing", "loop":"alpha", "run":RUN,
        "worker_profile":run_profile("alpha", RUN).expect("profile"),
        "plan":plan.document, "helper_spawn_state":"starting",
    });
    publish_reservation(&reservation, &record).expect("reservation");
    let system = std::env::var("SystemRoot").expect("system folder");
    start_helper_unit(
        &reservation,
        &system_program("cmd.exe"),
        &["/D".into(), "/C".into(), script.into()],
        &[("SystemRoot".to_owned(), system)].into(),
        &stage.home,
        bound,
        |pid, start| {
            assert!(pid != 0 && start != 0);
            Ok(())
        },
    )
}

fn waiting() -> String {
    format!(
        "{} -n 120 127.0.0.1 >nul",
        system_program("ping.exe").display()
    )
}

/// ´test:unit:windows-helper-start-requires-the-readiness-line´
#[test]
fn windows_helper_start_requires_the_readiness_line() {
    for (script, bound, part) in [
        (
            format!("echo something else& {}", waiting()),
            HELPER_READY_BOUND,
            "in place of its readiness",
        ),
        (
            waiting(),
            Duration::from_secs(1),
            "did not become ready within 1 seconds",
        ),
        ("exit 7".into(), HELPER_READY_BOUND, "helper exited"),
    ] {
        let stage = Stage::new();
        let error = refusal(command_helper(&stage, &script, bound));
        assert_eq!((error.status, error.kind), (1, "helper-start"));
        assert!(error.detail.contains(part), "{error}");
        let record = stage.record();
        assert_eq!(record["helper_end"]["state"], "completed", "{record}");
        let (pid, start) = helper_parent_identity(&record)
            .expect("identity")
            .expect("recorded helper");
        assert_eq!(process_presence(pid, start), ProcessPresence::Absent);
    }
}

/// ´test:unit:windows-helper-stop-ends-a-helper-that-stays-and-names-it´
#[test]
fn windows_helper_stop_ends_a_helper_that_stays_and_names_it() -> Result<(), UnitError> {
    let stage = Stage::new();
    let (plan, _) = stage.plan();
    let runs = home::pin_parent(&stage.runs, caller()).expect("runs root");
    let staying = format!("echo {HELPER_READY}& {}", waiting());
    let (helper, _, errors) =
        command_helper(&stage, &staying, HELPER_READY_BOUND).expect("ready helper");
    let error = refusal(stop_helper_with_bound(
        &helper,
        &plan,
        &runs,
        Duration::from_secs(1),
    ));
    assert_eq!((error.status, error.kind), (1, "helper-stop"));
    assert!(error.detail.contains("ended by force"), "{error}");
    assert!(helper.is_empty()?);
    errors.join().expect("error reader");

    for (code, passes) in [(0, true), (7, false)] {
        let script = format!("echo {HELPER_READY}& exit {code}");
        let (helper, _, _) =
            command_helper(&stage, &script, HELPER_READY_BOUND).expect("ready helper");
        assert!(matches!(
            helper.wait(Some(Duration::from_secs(30)))?,
            Wait::Exited(_)
        ));
        let stopped = stop_helper_with_bound(&helper, &plan, &runs, Duration::from_secs(1));
        assert_eq!(stopped.is_ok(), passes, "{code}");
    }
    Ok(())
}

/// Run a prepared start to its end with `cmd` as its entry and as its helper. The entry
/// lives for a second, because its creation stamp is read from the live process.
fn driven(stage: &Stage, entry: &str, helper: &str) -> (LaneError, Value) {
    driven_after(stage, entry, helper, || ())
}

/// [`driven`] with a step directly before the start of the entry.
fn driven_after(
    stage: &Stage,
    entry: &str,
    helper: &str,
    before: impl FnOnce(),
) -> (LaneError, Value) {
    let broken = Answers {
        project: &|| Err(interruption()),
        ..READY
    };
    refusal(stage.launch(&[], &broken));
    let reservation = reservation_path(&stage.runs, RUN);
    let mut record = stage.record();
    record["phase"] = json!("preparing");
    record["rounds"][0]["phase"] = json!("running");
    record["rounds"][0]["settlement_error"] = Value::Null;
    for key in ["pre_driver_failure", "driver_end", "helper_end"] {
        record.as_object_mut().expect("record").remove(key);
    }
    publish_reservation(&reservation, &record).expect("prepared record");

    let request = stage.request(&[]);
    let lane_bin = stage.lane_bin();
    let (configuration, mut plan, settings) =
        held_plan(&stage.home, &request).expect("plan of the loop");
    let mut checked = check(
        &stage.home,
        &request,
        &lane_bin,
        &READY,
        &mut plan,
        &settings,
        None,
    )
    .expect("checked start");
    checked.entry = system_program("cmd.exe");
    let guards = (configuration, std::mem::take(&mut checked.template));
    let words = |script: &str| vec!["/D".to_owned(), "/C".to_owned(), script.to_owned()];
    let helper = start_helper_unit(
        &reservation,
        &checked.entry,
        &words(&format!("echo {HELPER_READY}& {helper}")),
        &checked.environment,
        &stage.home,
        HELPER_READY_BOUND,
        |_, _| Ok(()),
    )
    .expect("ready helper");
    let held_home = home::pin_parent(&stage.home, caller()).expect("held home");
    let held_runs = home::pin_parent(&stage.runs, caller()).expect("held runs root");
    let start = Start {
        owner_home: &stage.home,
        request: &request,
        lane_bin: &lane_bin,
        outside: &READY,
        checked: &checked,
        reservation: &reservation,
        held_home: &held_home,
        held_runs: &held_runs,
    };
    before();
    let error = refusal(start.drive(
        &plan,
        words(&format!(
            "{} -n 2 127.0.0.1 >nul& {entry}",
            system_program("ping.exe").display()
        )),
        guards,
        &json!({"created":[]}),
        &record,
        helper,
        &mut |_| panic!("the report was not saved"),
        Instant::now(),
    ));
    // The entry has started, so the lock of the configuration is free.
    drop(crate::door_node::lock_loop_config(&stage.configuration, false).expect("free lock"));
    (error, stage.record())
}

/// The refusal of a driven round comes first; the place of its saved report, the advice
/// and the command that reads the report follow. The round recorded no directory, without
/// which `settle` refuses, so the report names no command.
///
/// # Panics
/// Panics if any part differs or the report names a command that would refuse.
fn assert_reported(stage: &Stage, error: &LaneError, refusal: &str) {
    let report = stage.runs.join(format!(".report={RUN}.json"));
    let advice = "This host binds no reply; any delivered reply remains unverified. The saved state admits no settlement preview. Inspect recorded_cause in the launch report; no recovery command is prescribed.";
    assert_eq!(error.status, 2, "{error}");
    assert_eq!(
        error.line(),
        format!(
            "{refusal}; launch report: {}; {advice}; next command: \"superloop-lane read-launch-report alpha {RUN}\"",
            report.display()
        )
    );
    let settlement = &saved_report(stage)["settlement"];
    assert_eq!(settlement["guidance"], advice);
    assert_eq!(settlement["next_command"], Value::Null);
    // The settlement refuses for its own cause: the round has no directory.
    assert!(
        settlement["recorded_cause"]
            .as_str()
            .is_some_and(|cause| cause.starts_with("round-directory: ")
                && cause.ends_with(": no object has this name")),
        "{settlement}"
    );
    assert_eq!(settlement["detail"], settlement["recorded_cause"]);
}

fn saved_report(stage: &Stage) -> Value {
    let runs = home::pin_parent(&stage.runs, caller()).expect("runs root");
    report::read_bound(&runs, RUN, None, caller()).expect("report in the form of its reader")
}

/// The ends are recorded and the units seen empty, but the driver's line names no directory,
/// so the round fails by name and its report stays readable.
///
/// ´test:unit:windows-driven-round-ends-with-a-named-refusal-and-a-readable-report´
#[test]
fn windows_driven_round_ends_with_a_named_refusal_and_a_readable_report() {
    let stage = Stage::new();
    let line = "RUN-REPORT lane=dispatch exit=0";
    let (error, record) = driven(&stage, &format!("echo {line}"), "exit 0");
    assert_reported(
        &stage,
        &error,
        "round-directory: driver terminal report has no directory",
    );
    assert_eq!(record["driver_end"]["state"], "completed");
    assert_eq!(record["driver_end"]["successful"], true);
    assert_eq!(record["helper_end"]["state"], "completed");
    assert_eq!(record["helper_end"]["successful"], true);
    assert_eq!(record["reaping"]["state"], "verified-empty");
    assert_eq!(record["phase"], "failed");
    assert_eq!(record["rounds"][0]["phase"], "failed");
    let report = saved_report(&stage);
    assert_eq!(report["driver_report"], line);
    assert_eq!(report["settlement"]["state"], "refused");
    assert_eq!(report["credential_publication"]["state"], "unmeasured");
}

/// ´test:unit:windows-driven-round-refuses-the-report-of-another-step´
#[test]
fn windows_driven_round_refuses_the_report_of_another_step() {
    let stage = Stage::new();
    let (error, record) = driven(&stage, "echo RUN-REPORT lane=next exit=0", "exit 0");
    assert_reported(
        &stage,
        &error,
        "round-directory: driver terminal report names a different step",
    );
    assert_eq!(record["phase"], "failed");
    assert_eq!(saved_report(&stage)["settlement"]["state"], "refused");
}

/// The failure of the driver does not hide that its unit was seen to be empty.
///
/// ´test:unit:windows-failed-driver-is-recorded-with-its-empty-unit´
#[test]
fn windows_failed_driver_is_recorded_with_its_empty_unit() {
    let stage = Stage::new();
    let (error, record) = driven(&stage, "exit 3", "exit 0");
    assert_eq!((error.status, error.kind), (1, "driver-launch"), "{error}");
    assert_eq!(record["driver_end"]["state"], "completed");
    assert_eq!(record["driver_end"]["successful"], false);
    assert_eq!(record["helper_end"]["successful"], true);
    assert_eq!(record["reaping"]["state"], "verified-empty");
    assert_eq!(record["phase"], "failed");
    let report = saved_report(&stage);
    assert!(
        report["driver_report"]
            .as_str()
            .is_some_and(|line| line.starts_with("driver-launch: ")),
        "{report}"
    );
}

/// The hold ends only when the launcher gives up, so the wait beside a running driver is
/// bounded, and the refusal names the record instead of a time limit of the driver.
///
/// ´test:unit:windows-held-record-ends-a-started-driver-by-name´
#[test]
fn windows_held_record_ends_a_started_driver_by_name() {
    let stage = Stage::new();
    let path = reservation_path(&stage.runs, RUN);
    let waiting = waiting();
    let (error, record) = driven_after(&stage, &waiting, "exit 0", || {
        holds::hold(&path, holds::Until::GivenUp(1));
    });
    assert!(!holds::holding());
    assert_eq!((error.status, error.kind), (1, "uid-table"), "{error}");
    assert!(!error.detail.contains("time limit"), "{error}");
    assert_eq!(record["driver_entry_pid"], Value::Null);
    assert_eq!(record["driver_end"]["state"], "not-started", "{record}");
    assert_eq!(record["reaping"]["state"], "verified-empty");
    assert_eq!(record["phase"], "failed");
}

/// A failed helper ends the launch before the settlement, as on Linux: both ends are
/// recorded, the record stays unfinished and there is no report.
///
/// ´test:unit:windows-failed-helper-ends-the-launch-before-its-settlement´
#[test]
fn windows_failed_helper_ends_the_launch_before_its_settlement() {
    let stage = Stage::new();
    let entry = "echo RUN-REPORT lane=dispatch exit=0";
    let (error, record) = driven(&stage, entry, "exit 7");
    assert_eq!((error.status, error.kind), (1, "helper-stop"), "{error}");
    assert_eq!(record["driver_end"]["successful"], true);
    assert_eq!(record["helper_end"]["state"], "completed");
    assert_eq!(record["helper_end"]["successful"], false);
    assert_eq!(record["reaping"], Value::Null);
    assert_eq!(record["phase"], "preparing");
    let runs = home::pin_parent(&stage.runs, caller()).expect("runs root");
    assert!(!report::present(&runs, RUN, None, caller()).expect("reports"));
}

/// ´test:unit:windows-publication-is-unmeasured-only-when-absent´
#[test]
fn windows_publication_is_unmeasured_only_when_absent() {
    let read = |value: Value| {
        report::recorded_publication(&json!({"rounds":[{"credential_publication":value}]}))
    };
    let absent = read(Value::Null).expect("absent publication");
    assert_eq!(absent["state"], "unmeasured");
    let measured = json!({"source_inode":42,"published_unix_ns":100});
    assert_eq!(read(measured.clone()).expect("measured"), measured);
    for malformed in [
        json!({}),
        json!({"source_inode":42}),
        json!({"source_inode":0,"published_unix_ns":100}),
        json!("unmeasured"),
    ] {
        let error = refusal(read(malformed));
        assert_eq!((error.status, error.kind), (2, "launch-report"));
    }
    assert!(report::recorded_publication(&json!({"rounds":[]})).is_err());
}

/// ´test:unit:windows-mount-roots-refuse-a-grant-outside-the-tools´
#[test]
fn windows_mount_roots_refuse_a_grant_outside_the_tools() {
    let stage = Stage::new();
    let (mut plan, settings) = stage.plan();
    check_mount_roots(&plan, &settings, &stage.home).expect("planned grants");
    let program = stage.tools.join(r"bin\codex.exe");
    let second = stage.home.join("second.exe");
    fs::hard_link(&program, &second).expect("second name");
    let error = refusal(check_mount_roots(&plan, &settings, &stage.home));
    assert!(error.detail.contains("more than one name"), "{error}");
    fs::remove_file(second).expect("removed name");

    let grants = plan.document["confinement"]["grants"]
        .as_array_mut()
        .expect("grants");
    let mut foreign = grants[0].clone();
    foreign["path"] = json!(stage.configuration);
    grants.push(foreign);
    let error = refusal(check_mount_roots(&plan, &settings, &stage.home));
    assert_eq!((error.status, error.kind), (2, "mount-source"));
    assert!(error.detail.contains("outside the run"), "{error}");
}

/// ´test:unit:windows-planned-option-must-stand-in-the-measured-help´
#[test]
fn windows_planned_option_must_stand_in_the_measured_help() {
    let words = ["exec", "-m", "x", "--json", "-"].map(str::to_owned);
    let probe = |help: &str| json!({"argv":["exec","--help"],"required_options":CODEX_EXEC_OPTIONS,"stdout":help});
    let check = |probe: &Value| check_probed_options(BoxBackend::Codex, &words, probe);
    let help = "  -m, --model MODEL\n  --json  Print events";
    check(&probe(help)).expect("named options");
    let mut other_command = probe(help);
    other_command["argv"] = json!(["--help"]);
    let mut other_options = probe(help);
    other_options["required_options"] = json!(["--json"]);
    for probe in [
        probe(""),
        probe("  --json  Print events"),
        probe("  -m, --model MODEL\n  --json-schema FILE"),
        other_command,
        other_options,
    ] {
        let error = refusal(check(&probe));
        assert_eq!((error.status, error.kind), (2, "backend-exec-help"));
    }

    let words = ["--model", "x"].map(str::to_owned);
    let probe = json!({"argv":["--help"],"required_options":payload::CLAUDE_EXEC_OPTIONS,"stdout":"  --model MODEL"});
    check_probed_options(BoxBackend::Claude, &words, &probe).expect("named option");
}

/// A run directory, its identity folder and the record of one round.
fn attempts(stage: &Stage) -> (PathBuf, PathBuf, Value) {
    let run = folder(&stage.runs, RUN, &private());
    let identity = folder(&stage.runs, ".launch-r1", &private());
    let record = json!({"launcher_pid":DEAD_LOCK_PID,"launcher_start":1,"rounds":[{}]});
    (run, identity, record)
}

pub fn store_attempt(identity: &Path, status: i32, removal: &str) {
    let start = json!({"schema":1,"attempt":1,"state":"started","container_name":"fixture","launcher_pid":DEAD_LOCK_PID,"launcher_start":1});
    let end = json!({"schema":1,"attempt":1,"bounded":true,"status":status,"stream_errors":[],"stream_error":null,"wait_error":null,"stop_error":null,"thread_error":null,"post_start_error":null,"capacity_evidence":false,"removal":{"state":removal},"launcher_pid":DEAD_LOCK_PID,"launcher_start":1});
    for (name, record) in [
        ("container-attempt-1.start.json", start),
        ("container-attempt-1.status.json", end),
    ] {
        file(identity, name, &private(), record.to_string().as_bytes());
    }
}

/// ´test:unit:windows-missing-attempt-evidence-needs-the-absent-unit´
#[test]
fn windows_missing_attempt_evidence_needs_the_absent_unit() {
    let stage = Stage::new();
    let (run, identity, record) = attempts(&stage);
    let error = refusal(attempt_evidence_complete(&run, &record, || Ok(false)));
    assert_eq!((error.status, error.kind), (2, "settlement-uncertain"));
    let missing = attempt_evidence_complete(&run, &record, || Ok(true)).expect("absent unit");
    assert_eq!(missing["state"], "absence-confirmed-with-missing-evidence");

    store_attempt(&identity, 0, "removed");
    let complete = attempt_evidence_complete(&run, &record, || {
        panic!("complete evidence asks for no unit")
    })
    .expect("complete evidence");
    assert_eq!(complete["state"], "complete");
    assert_eq!(complete["attempts"][0]["error_free"], true);

    let status = identity.join("container-attempt-1.status.json");
    fs::write(&status, b"{\"schema\":1}").expect("damaged evidence");
    // Evidence without a launcher belongs to the only round and is then judged.
    let error = refusal(attempt_evidence_complete(&run, &record, || Ok(true)));
    assert_eq!((error.status, error.kind), (2, "settlement-attempt"));
    fs::remove_file(&status).expect("removed evidence");
    file(
        &identity,
        "container-attempt-1.status.json",
        &shared(),
        b"{}",
    );
    let error = refusal(attempt_evidence_complete(&run, &record, || Ok(true)));
    assert_eq!((error.status, error.kind), (2, "settlement-attempt"));
}

/// ´test:unit:windows-settlement-directory-requires-the-owners-rule´
#[test]
fn windows_settlement_directory_requires_the_owners_rule() {
    let fixture = tempfile::tempdir().expect("fixture");
    let good = folder(fixture.path(), "good", &private());
    let open = folder(fixture.path(), "open", &shared());
    verify_settlement_driver_dir(&good, Account::Owner).expect("private directory");
    let error = refusal(verify_settlement_driver_dir(&open, Account::Owner));
    assert_eq!((error.status, error.kind), (2, "driver-dir"));
    let error = refusal(verify_settlement_driver_dir(&good, Account::Loop));
    assert_eq!((error.status, error.kind), (2, "host-unsupported"));
}

/// ´test:unit:windows-readback-is-bounded-and-has-one-name´
#[test]
fn windows_readback_is_bounded_and_has_one_name() {
    let fixture = tempfile::tempdir().expect("fixture");
    let root = fixture.path();
    let reply = file(root, "reply-dispatch.txt", &private(), b"done");
    let read = inspect_readback(&reply, Account::Owner).expect("reply");
    assert_eq!(read["bytes"], 4);
    assert_eq!(read["sha256"], hex_digest(b"done"));
    let long = vec![0; usize::try_from(REPLY_BYTES_MAX).expect("bound") + 1];
    let long = file(root, "long.txt", &private(), &long);
    let error = refusal(inspect_readback(&long, Account::Owner));
    assert!(error.detail.contains("exceeds"), "{error}");
    fs::hard_link(&reply, root.join("second.txt")).expect("second name");
    let error = refusal(inspect_readback(&reply, Account::Owner));
    assert_eq!((error.status, error.kind), (2, "readback"));
    assert!(error.detail.contains("more than one name"), "{error}");
}

/// The delivery decides which bytes a worker's reply may have, and its result is kept once.
///
/// ´test:unit:windows-readback-requires-the-delivered-bytes´
#[test]
fn windows_readback_requires_the_delivered_bytes() {
    let stage = Stage::new();
    let (plan, _) = stage.plan();
    let (run, _, _) = attempts(&stage);
    file(&run, "reply-dispatch.txt", &private(), b"done");
    let profile = run_profile("alpha", RUN).expect("profile");
    let store = |digest: &str| {
        let record = json!({
            "schema":1, "host":RECORD_HOST, "phase":"started", "loop":"alpha", "run":RUN,
            "worker_profile":profile, "plan":plan.document, "active_round":"dispatch",
            "mail_replies":[{"step":"dispatch","worker_profile":profile,"bytes":4,"evidence_digest":digest}],
        });
        publish_reservation(&reservation_path(&stage.runs, RUN), &record).expect("record");
    };
    let read = |persist| record_readback_with_owner(&plan, "alpha", RUN, persist, Account::Owner);
    let evidence = run.join("readback-evidence-dispatch.json");
    store(&hex_digest(b"other"));
    let error = refusal(read(true));
    assert_eq!((error.status, error.kind), (2, "readback"));
    assert!(!evidence.exists());

    store(&hex_digest(b"done"));
    read(false).expect("preview");
    assert!(!evidence.exists());
    let kept = read(true).expect("readback");
    assert_eq!(kept["git_worktree_canary"]["state"], "unmeasured");
    assert_eq!(read(true).expect("repeated readback"), kept);
    fs::write(&evidence, b"{}").expect("damaged evidence");
    assert_eq!(refusal(read(true)).kind, "readback-evidence");
}

/// Turn a failed preparation into the record of a run whose launcher ended while its
/// driver ran.
fn interrupted(stage: &Stage) -> Value {
    let broken = Answers {
        project: &|| Err(interruption()),
        ..READY
    };
    refusal(stage.launch(&[], &broken));
    let mut record = stage.record();
    record["phase"] = json!("started");
    record["rounds"][0]["phase"] = json!("running");
    for key in [
        "pre_driver_failure",
        "driver_end",
        "helper_end",
        "observer_end",
    ] {
        record.as_object_mut().expect("record").remove(key);
    }
    for role in ["launcher", "driver_entry", "helper", "helper_parent"] {
        record[format!("{role}_pid")] = json!(DEAD_LOCK_PID);
        record[format!("{role}_start")] = json!(1);
    }
    publish_reservation(&reservation_path(&stage.runs, RUN), &record).expect("record");
    store_attempt(&stage.runs.join(".launch-r1"), 0, "removed");
    record
}

/// ´test:unit:windows-interrupted-run-settles-as-failed-without-a-driver-end´
#[test]
fn windows_interrupted_run_settles_as_failed_without_a_driver_end() {
    let stage = Stage::new();
    let saved = interrupted(&stage);
    let request = stage.request(&[]);
    let (plan, _) = stage.plan();
    let complete = |presence: ProcessPresence| {
        complete_interrupted_launch(
            &stage.home,
            &request,
            &plan,
            &saved,
            &stage.lane_bin(),
            Instant::now(),
            &mut |_| {},
            |_, _| presence,
            |_| Ok(json!({"state":"verified-empty","container_payload":{"state":"absent"}})),
        )
    };
    for (presence, kind) in [
        (ProcessPresence::Present, "launch-busy"),
        (ProcessPresence::Unknown, "settlement-uncertain"),
    ] {
        let error = refusal(complete(presence));
        assert_eq!((error.status, error.kind), (2, kind), "{error}");
        assert_eq!(stage.record(), saved);
    }
    let report = complete(ProcessPresence::Absent).expect("settled run");
    assert_eq!(report["interrupted_settlement"]["phase"], "failed");
    let record = stage.record();
    assert_eq!(record["phase"], "failed");
    assert_eq!(record["driver_end"]["state"], "absent-on-recovery");
    assert_eq!(record["rounds"][0]["phase"], "failed");
}

/// The dry run judges an interrupted run and names what keeps its completion from the first
/// write. Neither it nor a refused start changes the record.
///
/// ´test:unit:windows-interrupted-dry-run-changes-nothing´
#[test]
fn windows_interrupted_dry_run_changes_nothing() {
    let stage = Stage::new();
    let saved = interrupted(&stage);
    let path = reservation_path(&stage.runs, RUN);
    let bytes = fs::read(&path).expect("record");
    let before = listing(&stage.home);
    let report = stage.launch(&["--dry-run"], &READY).expect("dry run");
    assert_eq!(
        report["interrupted_settlement"]["state"],
        "would-complete-interrupted-settlement"
    );
    assert_eq!(stage.record(), saved);
    // Without a recorded unit nothing can show that the processes of the run are gone.
    let error = refusal(stage.launch(&[], &READY));
    assert_eq!((error.status, error.kind), (2, "run-scope-record"));
    assert_eq!(report["start_refusals"], json!([error.line()]));
    assert_eq!(fs::read(&path).expect("record"), bytes);
    assert_eq!(listing(&stage.home), before);
}

/// ´test:unit:windows-interrupted-run-completes-once-its-unit-is-gone´
#[test]
fn windows_interrupted_run_completes_once_its_unit_is_gone() {
    let stage = Stage::new();
    let mut saved = interrupted(&stage);
    let (holder, unit) = reaping::tests::held_unit("interrupted");
    saved["run_scope"] = json!({"unit":unit});
    let path = reservation_path(&stage.runs, RUN);
    publish_reservation(&path, &saved).expect("record");
    let bytes = fs::read(&path).expect("record");
    let error = refusal(stage.launch(&[], &READY));
    assert_eq!((error.status, error.kind), (2, "launch-busy"));
    let report = stage.launch(&["--dry-run"], &READY).expect("dry run");
    assert_eq!(report["start_refusals"], json!([error.line()]));
    assert_eq!(fs::read(&path).expect("record"), bytes);
    drop(holder);

    let report = stage.launch(&["--dry-run"], &READY).expect("dry run");
    assert_eq!(report["start_refusals"], json!([]));
    assert_eq!(fs::read(&path).expect("record"), bytes);
    let report = stage.launch(&[], &READY).expect("completed run");
    assert_eq!(report["interrupted_settlement"]["phase"], "failed");
    let record = stage.record();
    assert_eq!(record["phase"], "failed");
    let proof = &record["reaping_recovery"];
    assert_eq!(proof["state"], "collected");
    assert_eq!(proof["unit"], unit);
    // What the run's profile was granted is named as unmeasured, not as withdrawn.
    assert_eq!(proof["access_entries"]["state"], "unmeasured");
}

/// ´test:unit:windows-start-remainder-refuses-by-name´
#[test]
fn windows_start_remainder_refuses_by_name() {
    let stage = Stage::new();
    let (plan, settings) = stage.plan();
    let root = &stage.runs;
    let mail = json!({});
    for error in [
        refusal(entry_argv_round(
            root,
            &plan,
            "alpha",
            RUN,
            "next",
            1,
            None,
            None,
            Some(&mail),
        )),
        refusal(check_pins(&plan, &settings, &stage.home, true, false)),
    ] {
        assert_eq!(
            (error.status, error.kind),
            (2, "host-unsupported"),
            "{error}"
        );
    }
    assert_eq!(fs::read_dir(root).expect("listing").count(), 0);
}

/// The whole start with its own programs: the entry, the driver, the helper and a worker in
/// a real container. Only the sign-in and the check of the home's ancestors are answered in
/// place of the host, and the vendor program is this test program, which reaches no network.
///
/// Every file, the copies of the programs included, lies in one temporary folder. The
/// launcher is a child in a named run unit, as `launch` starts it, because the commands
/// after a round require that the launcher of the record has ended.
mod whole_start {
    use std::fmt::Debug;
    use std::io;
    use std::process::{Command, Stdio};

    use superloop_cli_common::platform::confine::remove_profile;
    use superloop_cli_common::platform::unit::Priority;
    use superloop_test_support::stand_in::{Case, StandIn};

    use super::*;
    use crate::launch::checkout::use_host_git;
    use crate::launch::seed::fixtures::{commit, git};
    use crate::launch::{checkpoint, harvest, retire, settle};

    /// The built entry program.
    const ENTRY: &str = "SUPERLOOP_TEST_BINARY";
    /// The built lane program, which is the helper and the driver.
    const LANE: &str = "SUPERLOOP_TEST_CONTAINER_LANE";
    /// The built program that answers from a table.
    const STAND_IN: &str = "SUPERLOOP_TEST_STAND_IN";
    /// The owner home and the run of the launcher child.
    const HOME: &str = "SUPERLOOP_LANE_WHOLE_START_HOME";
    const NAME: &str = "SUPERLOOP_LANE_WHOLE_START_RUN";
    /// What the launcher child leaves in the owner home.
    const ANSWER: &str = "answer.json";
    /// The last line of a letter whose worker waits, and the file by which it shows that.
    const WAIT: &str = "Wait.";
    const WAITING: &str = r".cache\work\waiting";
    const REPLY: &str = r".local\outbox\reply.md";
    /// Where a stand-in notes its calls.
    const CALLS: &str = "calls";
    const PATIENCE: Duration = Duration::from_secs(300);

    /// The host's own answers, except for the sign-in and the ancestors of the home.
    struct SignedIn;

    impl Outside for SignedIn {
        fn entry_version(
            &self,
            entry: &Path,
            owner_home: &Path,
            environment: &BTreeMap<String, String>,
        ) -> Result<String, LaneError> {
            Host.entry_version(entry, owner_home, environment)
        }

        fn driver_contract(
            &self,
            driver: &Path,
            owner_home: &Path,
            environment: &BTreeMap<String, String>,
            backend: BoxBackend,
            preview: bool,
        ) -> Result<&'static str, LaneError> {
            Host.driver_contract(driver, owner_home, environment, backend, preview)
        }

        fn hold_home(&self, owner_home: &Path) -> Result<Dir, LaneError> {
            READY.hold_home(owner_home)
        }

        fn admit_sign_in(&self, _: BoxBackend) -> Result<(), LaneError> {
            Ok(())
        }

        fn renew_sign_in(&self, _: &Path, _: &str, _: BoxBackend) -> Result<(), LaneError> {
            Ok(())
        }

        fn project_sign_in(
            &self,
            _: &Path,
            _: &str,
            _: &Path,
            _: BoxBackend,
        ) -> Result<(), LaneError> {
            Ok(())
        }
    }

    /// The bytes of a built program. Without one nothing is measured, so its test fails.
    fn built(variable: &str) -> Vec<u8> {
        let path = std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} is absent, so nothing is measured"));
        fs::read(path).expect("built program")
    }

    fn own_program() -> Vec<u8> {
        fs::read(std::env::current_exe().expect("test program")).expect("test program")
    }

    /// The words by which this test program carries out one of its ignored tests only.
    fn role(name: &str) -> [String; 4] {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        [
            format!("{module}::{name}"),
            "--exact".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ]
    }

    fn launched(
        home: &Path,
        run: &str,
        options: &[&str],
        outside: &dyn Outside,
    ) -> Result<Value, LaneError> {
        let letter = home.join("letter.md");
        let letter = letter.to_str().expect("letter path");
        let words = ["alpha", run, "--letter", letter, "--budget", "240"];
        let words = words.iter().chain(options).map(|word| (*word).to_owned());
        let request = LaunchRequest::parse(&words.collect::<Vec<_>>()).expect("launch request");
        let lane_bin = home.join(r"programs\lane.exe");
        launch(home, &request, &mut |_| {}, &lane_bin, outside)
    }

    /// Wait for what another process does.
    ///
    /// # Panics
    /// Panics when it does not happen in time.
    fn until(what: &str, mut happened: impl FnMut() -> bool) {
        let begun = Instant::now();
        while !happened() {
            assert!(begun.elapsed() < PATIENCE, "{what}");
            std::thread::sleep(POLL);
        }
    }

    fn json_file(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).expect("JSON file")).expect("JSON")
    }

    /// Show a measured value in the output of a test that is started by hand.
    fn show(what: &str, value: &dyn Debug) {
        writeln!(io::stdout(), "{what}: {value:?}").expect("output");
    }

    /// Removes the profile of a run whose test failed.
    struct Leftover(String);

    impl Drop for Leftover {
        fn drop(&mut self) {
            drop(remove_profile(&self.0));
        }
    }

    /// A finished installation whose records name the bytes of the given programs, and a run
    /// whose name no other process uses, because channels, units and profiles are named by it.
    struct Probe {
        stage: Stage,
        run: String,
    }

    impl Probe {
        /// `programs` are the entry, the driver, the helper and the vendor program.
        fn new(case: &str, task: &str, programs: [&[u8]; 4]) -> Self {
            let stage = Stage::new();
            let paths = [
                r"programs\entry.exe",
                r"programs\driver.exe",
                r"programs\lane.exe",
                r"tools\bin\codex.exe",
            ];
            for (path, bytes) in paths.into_iter().zip(programs) {
                stage.change(path, bytes);
            }
            let vendor = json!(hex_digest(programs[3]));
            for (path, places) in [
                (r"tools\manifest", &["/programs/0/sha256"][..]),
                (
                    r".config\loops\alpha\install-generation.json",
                    &["/codex_sha256"],
                ),
                (
                    r".config\loops\alpha\image-build.json",
                    &["/codex_sha256", "/codex_exec_probe/codex_sha256"],
                ),
            ] {
                let mut record = json_file(&stage.home.join(path));
                for place in places {
                    *record.pointer_mut(place).expect("recorded program") = vendor.clone();
                }
                stage.change(path, record.to_string().as_bytes());
            }
            let settings = fs::read_to_string(stage.configuration.join("workers.toml"));
            let words = role("windows_whole_start_vendor").join("', '");
            let settings = settings
                .expect("settings")
                .replace("codex.exe']", &format!("codex.exe', '{words}', '--']"))
                .replace(
                    "driver.exe']",
                    "driver.exe', 'driver', 'start', '--backend', 'codex']",
                );
            stage.change(r".config\loops\alpha\workers.toml", settings.as_bytes());
            let letter = format!("Model: fixture-model\nEffort: high\n\n{task}\n");
            stage.change("letter.md", letter.as_bytes());
            // The entry creates its own folders below this one, but not the folder itself.
            folder(&stage.home, ".var", &private());
            Self {
                stage,
                run: format!("probe-{}-{case}", std::process::id()),
            }
        }

        fn contained(case: &str, task: &str) -> Self {
            let lane = built(LANE);
            Self::new(case, task, [&built(ENTRY), &lane, &lane, &own_program()])
        }

        fn profile(&self) -> String {
            run_profile("alpha", &self.run).expect("profile")
        }

        /// Whether the host keeps a profile of this run.
        fn has_profile(&self) -> bool {
            let local = std::env::var_os("LOCALAPPDATA").expect("local folder");
            Path::new(&local)
                .join("Packages")
                .join(self.profile())
                .exists()
        }

        fn home(&self) -> PathBuf {
            let homes = self.stage.home.join(r".cache\tmp");
            homes.join(format!("lane-alpha-{}", self.run))
        }

        fn custody(&self) -> PathBuf {
            self.stage.runs.join(format!(".launch-{}", self.run))
        }

        fn record(&self) -> Value {
            read_reservation(&reservation_path(&self.stage.runs, &self.run))
                .expect("read")
                .expect("record")
        }

        fn launch(&self, options: &[&str]) -> Result<Value, LaneError> {
            launched(&self.stage.home, &self.run, options, &SignedIn)
        }

        /// Start the launcher in the named unit of its run.
        fn start(&self) -> Unit {
            let unit = format!("superloop-lane-run-{}", self.run);
            let kept = ["PATH", "SystemRoot", "TEMP"];
            let kept = kept.map(|name| (name.into(), std::env::var_os(name).expect("variable")));
            spawn(StartRecord {
                program: std::env::current_exe().expect("test program"),
                arguments: role("windows_whole_start_launcher").map(Into::into).into(),
                environment: kept
                    .into_iter()
                    .chain([
                        ("SUPERLOOP_RUN_SCOPE_UNIT".into(), unit.clone().into()),
                        (HOME.into(), self.stage.home.clone().into()),
                        (NAME.into(), self.run.clone().into()),
                    ])
                    .collect(),
                directory: self.stage.home.clone(),
                inherited: Vec::new(),
                stdin: Stream::Null,
                stdout: Stream::Null,
                stderr: Stream::Null,
                priority: Priority::Normal,
                limits: Limits::default(),
                stop_event: false,
                name: Some(format!("{}{unit}", reaping::OBJECT_PREFIX)),
            })
            .expect("launcher")
        }

        /// Wait for the end of the launcher and of everything that it started, without
        /// ending any of it.
        fn wait(&self, unit: &Unit) {
            let end = unit.wait(Some(PATIENCE)).expect("end of the launcher");
            assert!(matches!(end, Wait::Exited(_)), "the launcher still runs");
            until("a process of the run outlives its launcher", || {
                unit.is_empty().expect("processes of the run")
            });
            let record = self.record();
            for (name, identity) in [
                ("launcher", launcher_identity(&record)),
                ("driver", driver_identity(&record)),
                ("helper", helper_identity(&record)),
                ("helper parent", helper_parent_identity(&record)),
            ] {
                if let Some((pid, start)) = identity.expect("identity") {
                    let presence = process_presence(pid, start);
                    assert_eq!(presence, ProcessPresence::Absent, "{name}");
                }
            }
        }

        /// Run the launcher to its end and return its refusal.
        fn refused(&self) -> String {
            let unit = self.start();
            self.wait(&unit);
            let answer = json_file(&self.stage.home.join(ANSWER));
            let refusal = answer["refusal"].as_str();
            refusal.unwrap_or_else(|| panic!("{answer}")).to_owned()
        }

        fn settle(&self, words: &[&str]) -> Result<Value, LaneError> {
            let words = ["alpha", &self.run, "--round", "dispatch"]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>();
            settle::run(
                &self.stage.home,
                &settle::SettleRequest::parse(&words).expect("settle request"),
            )
        }

        fn retire(&self, words: &[&str]) -> Result<Value, LaneError> {
            let words = ["alpha", &self.run]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>();
            retire::run(
                &self.stage.home,
                &retire::RetireRequest::parse(&words).expect("retire request"),
            )
        }

        /// Require that no retired part of the run and no granted program names the run.
        fn require_withdrawn(&self, saved: &Value) {
            let worker = Principal::for_role("alpha", Role::Run(&self.run)).expect("identity");
            let retired = saved["current_retirement"]["retired_paths"].as_array();
            let mut open: Vec<PathBuf> = retired
                .expect("retired paths")
                .iter()
                .chain([&json!(self.stage.home.join(r"tools\bin\codex.exe"))])
                .map(|path| path.as_str().expect("path").into())
                .collect();
            while let Some(path) = open.pop() {
                let folder = Dir::open_root(path.parent().expect("parent")).expect("folder");
                let name = Path::new(path.file_name().expect("name"));
                let entries = if path.is_dir() {
                    let below = fs::read_dir(&path).expect("listing");
                    open.extend(below.map(|entry| entry.expect("entry").path()));
                    let object = folder.open_dir(name, Access::Manage).expect("object");
                    revoke_principal(object.as_handle(), &worker)
                } else {
                    let object = folder.open_file(name, Access::Manage).expect("object");
                    revoke_principal(object.as_handle(), &worker)
                };
                assert_eq!(entries.expect("entries"), 0, "{}", path.display());
            }
        }

        /// Retire the run as previewed and require that its profile is gone.
        fn retired(&self) -> Value {
            let preview = self.retire(&["--dry-run"]).expect("preview");
            let digest = preview["preview_sha256"].as_str().expect("digest");
            let done = self
                .retire(&["--expect-digest", digest])
                .expect("retirement");
            let archive = Path::new(done["retirement"]["record"].as_str().expect("archive"));
            let saved = read_reservation(archive).expect("read").expect("archive");
            assert_eq!(saved["phase"], "retired");
            let released = &saved["current_retirement"]["worker_profile_disposition"];
            assert_eq!(released["state"], "removed");
            assert_eq!(released["access_entries"], "withdrawn");
            self.require_withdrawn(&saved);
            assert!(!self.has_profile(), "the host keeps the profile");
            saved
        }
    }

    impl Probe {
        /// Settle a failed round, preserve what the worker left, collect its home and retire
        /// the run. `reply` is what the worker left in its outbox.
        ///
        /// No worker of these tests ships a repository, without which a harvest refuses, so
        /// this process adds one.
        fn brought_to_its_end(&self, reply: Option<&[u8]>) {
            let preview = self.settle(&["--dry-run"]).expect("settle preview");
            let digest = preview["preview_sha256"].as_str().expect("digest");
            self.settle(&["--expect-digest", digest])
                .expect("settlement");
            let record = self.record();
            assert_eq!(record["phase"], "settled");
            assert_eq!(record["rounds"][0]["phase"], "failed");

            use_host_git();
            let bare = self.home().join(r".local\sources\tool.git");
            fs::create_dir(&bare).expect("bare");
            git(&bare, &["init", "-q", "--bare", "--template="]);
            let object = commit(&bare, None, "lane");
            let reference = format!("refs/heads/lane/{}", self.run);
            git(&bare, &["update-ref", &reference, &object]);
            let request = checkpoint::CheckpointRequest {
                loop_name: "alpha".into(),
                run: self.run.clone(),
                dry_run: false,
                invocation_token: None,
            };
            checkpoint::run(&self.stage.home, &request).expect("checkpoint");
            let kept = self.stage.runs.join(&self.run);
            let kept = kept.join(r"preserved\1\outbox\reply.md");
            assert_eq!(fs::read(kept).ok().as_deref(), reply);

            for dry_run in [true, false] {
                let request = harvest::HarvestRequest {
                    loop_name: "alpha".into(),
                    run: self.run.clone(),
                    gate_object: object.clone(),
                    dry_run,
                };
                harvest::run(&self.stage.home, &request).expect("harvest");
                assert_eq!(self.home().exists(), dry_run);
            }
            let saved = self.retired();
            assert_eq!(saved["collection"]["state"], "collected");
            show("retirement", &saved["current_retirement"]);
        }

        /// Wait until the worker or its stand-in shows its sign, break the run off and wait
        /// until nothing of it runs. Return the record that the break left.
        fn broken_off(&self, sign: impl Fn() -> bool, end: impl FnOnce(&Unit, &Value)) -> Value {
            let unit = self.start();
            until("the run does not reach its break", || {
                let ended = matches!(unit.wait(Some(Duration::ZERO)), Ok(Wait::Exited(_)));
                let answer = self.stage.home.join(ANSWER);
                assert!(!ended, "{:?}", fs::read_to_string(answer));
                sign()
            });
            end(&unit, &self.record());
            self.wait(&unit);
            let left = self.record();
            for key in ["phase", "driver_end", "helper_end", "readback_end"] {
                show(&format!("{} {key}", self.run), &left[key]);
            }
            left
        }
    }

    /// The launcher of a run: it starts the run and leaves the answer in the owner home.
    ///
    /// ´test:unit:windows-whole-start-launcher´
    #[test]
    #[ignore = "the other tests of this module start it as their launcher"]
    fn windows_whole_start_launcher() {
        let (Some(home), Ok(run)) = (std::env::var_os(HOME), std::env::var(NAME)) else {
            return;
        };
        let home = Path::new(&home);
        let answer = match launched(home, &run, &[], &SignedIn) {
            Ok(report) => json!({ "report": report }),
            Err(error) => json!({ "refusal": error.line() }),
        };
        fs::write(home.join(ANSWER), answer.to_string()).expect("answer");
    }

    /// Takes the place of Codex in the container: it reads its letter, leaves it as a reply
    /// and reports as Codex does, or waits when the letter asks for that.
    ///
    /// ´test:unit:windows-whole-start-vendor´
    #[test]
    #[ignore = "the container test of this module starts it"]
    fn windows_whole_start_vendor() {
        if !std::env::args().any(|word| word == "exec") {
            return;
        }
        let mut prompt = String::new();
        io::stdin().read_to_string(&mut prompt).expect("prompt");
        let home = PathBuf::from(std::env::var_os("HOME").expect("home of the run"));
        let brief = home.join("brief.txt");
        let asked = format!("{FIRST_PROMPT_START}{}", brief.display());
        assert!(prompt.contains(&asked), "{prompt}");
        let letter = fs::read_to_string(brief).expect("letter");
        let event = |event: Value| writeln!(io::stdout(), "\n{event}").expect("event");
        event(json!({"type":"thread.started","thread_id":"probe-thread"}));
        if letter.trim_end().ends_with(WAIT) {
            fs::write(home.join(WAITING), b"").expect("sign of the wait");
            std::thread::sleep(PATIENCE);
        }
        fs::write(home.join(REPLY), &letter).expect("reply");
        event(json!({"type":"item.completed","item":{"type":"agent_message","text":"done"}}));
        event(json!({"type":"turn.completed","usage":{}}));
    }

    /// The stand-in for the vendor does its part as an ordinary process as well, so a failure
    /// of the container tests is not one of their stand-in.
    ///
    /// ´test:unit:windows-whole-start-vendor-replies-to-its-letter´
    #[test]
    fn windows_whole_start_vendor_replies_to_its_letter() {
        let fixture = tempfile::tempdir().expect("home of the run");
        let home = fixture.path();
        fs::create_dir_all(home.join(r".local\outbox")).expect("outbox");
        fs::write(home.join("brief.txt"), LETTER).expect("letter");
        let mut vendor = Command::new(std::env::current_exe().expect("test program"))
            .args(role("windows_whole_start_vendor"))
            .args(["--", "exec", "-"])
            .env("HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("vendor");
        let prompt = format!("{FIRST_PROMPT_START}{}", home.join("brief.txt").display());
        let mut input = vendor.stdin.take().expect("prompt pipe");
        input.write_all(prompt.as_bytes()).expect("prompt");
        drop(input);
        let output = vendor.wait_with_output().expect("end of the vendor");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(fs::read(home.join(REPLY)).expect("reply"), LETTER);
        let events = String::from_utf8(output.stdout).expect("events");
        for event in ["thread.started", "agent_message", "turn.completed"] {
            assert!(events.contains(event), "{events}");
        }
    }

    /// The records of the installation agree with the programs, so the checks of a launch
    /// pass and the runs of the other tests get as far as their programs.
    ///
    /// ´test:unit:windows-whole-start-fixture-passes-the-checks-of-a-launch´
    #[test]
    fn windows_whole_start_fixture_passes_the_checks_of_a_launch() {
        let mut vendor = image(0x8664, 0x0002);
        vendor.push(1);
        let other = image(0x8664, 0x0002);
        let probe = Probe::new("checks", WAIT, [&other, &other, &other, &vendor]);
        let report = launched(&probe.stage.home, &probe.run, &["--dry-run"], &READY);
        let report = report.expect("dry run");
        assert_eq!(report["start_refusals"], json!([]));
        let words = report["plan"]["confinement"]["arguments"].to_string();
        assert!(words.contains("windows_whole_start_vendor"), "{words}");
        assert!(
            words.contains(r#""--","exec","-m","fixture-model""#),
            "{words}"
        );
        assert!(!probe.has_profile());
    }

    /// Put the answers of a stand-in beside its copy; it notes its calls in the owner home.
    fn answers(probe: &Probe, name: &str, cases: Vec<Case>) {
        let table = StandIn {
            record: Some(probe.stage.home.join(CALLS)),
            cases,
        };
        let program = probe.stage.home.join("programs").join(name);
        table.replace_table(&program).expect("table");
    }

    /// A run whose entry and helper are real, and whose driver asks for no worker and ends
    /// with the status 3 after the given time.
    fn without_client(case: &str, delay_ms: u64) -> Probe {
        let programs = [built(ENTRY), built(STAND_IN), built(LANE)];
        let [entry, driver, helper] = &programs;
        let vendor = image(0x8664, 0x0002);
        let probe = Probe::new(case, WAIT, [entry, driver, helper, &vendor]);
        let step = ["driver", "start", "--backend", "codex"].map(str::to_owned);
        let contract = [&step[..], &["--runtime-contract".to_owned()]].concat();
        let contract = Case {
            arguments: contract,
            stdout: b"boxed-runtime 1\n".to_vec(),
            ..Case::default()
        };
        let step = Case {
            arguments: step.to_vec(),
            more_arguments: true,
            delay_ms,
            status: 3,
            ..Case::default()
        };
        answers(&probe, "driver.exe", vec![contract, step]);
        probe
    }

    /// The entry and the driver reach the client, which finds no helper, because a stand-in
    /// takes its place. The failed round goes through every command that follows it.
    ///
    /// ´test:unit:windows-whole-start-reaches-its-client´
    #[test]
    #[ignore = "needs the built lane program in SUPERLOOP_TEST_CONTAINER_LANE"]
    fn windows_whole_start_reaches_its_client() {
        let (entry, lane, helper) = (built(ENTRY), built(LANE), built(STAND_IN));
        let vendor = image(0x8664, 0x0002);
        let probe = Probe::new("client", WAIT, [&entry, &lane, &helper, &vendor]);
        let report = probe.launch(&["--dry-run"]).expect("dry run");
        assert_eq!(report["start_refusals"], json!([]));
        let ready = Case {
            arguments: vec!["_container-helper".into()],
            more_arguments: true,
            stdout: format!("{HELPER_READY}\n").into_bytes(),
            ..Case::default()
        };
        answers(&probe, "lane.exe", vec![ready]);
        let refusal = probe.refused();
        assert!(refusal.contains("reservation names no helper"), "{refusal}");
        let record = probe.record();
        assert_eq!(record["phase"], "failed", "{record}");
        assert_eq!(record["driver_end"]["state"], "completed");
        assert_eq!(record["driver_end"]["successful"], false);
        assert_eq!(record["reaping"]["state"], "verified-empty");
        assert!(!probe.has_profile());
        probe.brought_to_its_end(None);
    }

    /// The real helper serves, ends when it is asked and leaves no profile, although its
    /// driver never sent a client.
    ///
    /// ´test:unit:windows-whole-start-stops-its-unused-helper´
    #[test]
    #[ignore = "needs the built lane program in SUPERLOOP_TEST_CONTAINER_LANE"]
    fn windows_whole_start_stops_its_unused_helper() {
        let probe = without_client("helper", 1000);
        let refusal = probe.refused();
        assert!(refusal.contains("exited exit code: 3"), "{refusal}");
        let record = probe.record();
        assert_eq!(record["phase"], "failed", "{record}");
        assert_eq!(record["driver_end"]["successful"], false);
        assert_eq!(record["helper_end"]["successful"], true, "{record}");
        assert_eq!(record["reaping"]["state"], "verified-empty");
        assert!(!probe.has_profile());
        probe.retired();
    }

    /// The launcher and the driver end while the real helper waits for its client. Nothing
    /// of the run outlives them, and the run can be retired.
    ///
    /// ´test:unit:windows-whole-start-breaks-off-before-its-worker´
    #[test]
    #[ignore = "needs the built lane program in SUPERLOOP_TEST_CONTAINER_LANE"]
    fn windows_whole_start_breaks_off_before_its_worker() {
        for launcher in [true, false] {
            let case = if launcher { "launcher" } else { "driver" };
            let probe = without_client(case, 240_000);
            let calls = probe.stage.home.join(CALLS);
            let left = probe.broken_off(
                || {
                    let calls = fs::read_to_string(&calls).unwrap_or_default();
                    calls.contains("\t--step-letter\t")
                        && driver_identity(&probe.record()).is_ok_and(|driver| driver.is_some())
                },
                |unit, record| {
                    if launcher {
                        unit.kill_first(STOPPED).expect("ended launcher");
                    } else {
                        end_recorded(driver_identity(record));
                    }
                },
            );
            assert_eq!(left["driver_end"].is_null(), launcher, "{left}");
            assert_eq!(left["phase"] == "failed", !launcher, "{left}");
            assert!(!probe.has_profile());
            probe.retired();
        }
    }

    /// A worker in a container carries out its letter. Its round fails, because no mail binds
    /// the reply, and the run is then settled, preserved, collected and retired.
    ///
    /// ´test:unit:windows-whole-start-carries-a-run-to-its-retirement´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn windows_whole_start_carries_a_run_to_its_retirement() {
        let probe = Probe::contained("done", "Carry out the work.");
        let _leftover = Leftover(probe.profile());
        let refusal = probe.refused();
        show("round without mail", &refusal);
        let record = probe.record();
        assert_eq!(record["driver_end"]["successful"], true, "{record}");
        assert_eq!(record["helper_end"]["successful"], true, "{record}");
        assert_eq!(record["reaping"]["state"], "verified-empty");
        assert_eq!(record["phase"], "failed");
        assert_eq!(record["rounds"][0]["phase"], "failed");
        let binding = steering::MISSING_REPLY_BINDING;
        assert!(refusal.contains(binding), "{refusal}");
        let cause = record["rounds"][0]["settlement_error"].as_str();
        assert!(cause.is_some_and(|cause| cause.contains(binding)));
        let attempt = json_file(&probe.custody().join("container-attempt-1.status.json"));
        assert_eq!(attempt["status"], 0, "{attempt}");
        assert_eq!(attempt["removal"]["state"], "removed");
        assert!(!probe.has_profile(), "the helper keeps the profile");
        let letter = fs::read(probe.stage.home.join("letter.md")).expect("letter");
        assert_eq!(fs::read(probe.home().join(REPLY)).expect("reply"), letter);

        probe.brought_to_its_end(Some(&letter));
    }

    /// End the recorded process of a role by its number.
    ///
    /// shortcut: the number is compared with its creation stamp before the call, not during
    /// it; end the process through a held handle once the platform layer offers that.
    fn end_recorded(identity: Result<Option<(u32, u64)>, LaneError>) {
        let (pid, start) = identity.expect("identity").expect("recorded process");
        assert_eq!(process_presence(pid, start), ProcessPresence::Present);
        let ended = Command::new(system_program("taskkill.exe"))
            .args(["/F", "/PID", &pid.to_string()])
            .output()
            .expect("taskkill");
        assert!(ended.status.success(), "{ended:?}");
    }

    /// Break a run off while its worker waits, then bring it to its end as an owner would.
    /// Return the record that the break left.
    fn worker_broken_off(case: &str, end: impl FnOnce(&Unit, &Value)) -> Value {
        let probe = Probe::contained(case, WAIT);
        let _leftover = Leftover(probe.profile());
        let left = probe.broken_off(
            || probe.home().join(WAITING).exists(),
            |unit, record| {
                assert_eq!(record["phase"], "started", "{record}");
                // Shows that the later checks for an absent profile look at the right place.
                assert!(probe.has_profile(), "the host made the profile");
                end(unit, record);
            },
        );
        let status = fs::read_to_string(probe.custody().join("container-attempt-1.status.json"));
        show(&format!("{case} attempt"), &status);
        show(&format!("{case} profile kept"), &probe.has_profile());
        if left["phase"] == "started" {
            if left["driver_end"]["state"] == "completed" {
                let error = refusal(probe.retire(&["--dry-run"]));
                assert_eq!(error.kind, "interrupted-settlement", "{error}");
            }
            let report = probe.launch(&[]).expect("completed run");
            assert_eq!(report["interrupted_settlement"]["phase"], "failed");
        }
        assert_eq!(probe.record()["phase"], "failed");
        probe.retired();
        left
    }

    /// ´test:unit:windows-whole-start-survives-the-end-of-its-launcher´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn windows_whole_start_survives_the_end_of_its_launcher() {
        let left = worker_broken_off("launcher", |unit, _| {
            unit.kill_first(STOPPED).expect("ended launcher");
        });
        assert_eq!(left["phase"], "started");
        assert_eq!(left["driver_end"], Value::Null);
    }

    /// The helper may end the run with either status after it has lost its driver, so the
    /// phase of the record is shown and not required.
    ///
    /// ´test:unit:windows-whole-start-survives-the-end-of-its-driver´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn windows_whole_start_survives_the_end_of_its_driver() {
        let left = worker_broken_off("driver", |_, record| end_recorded(driver_identity(record)));
        assert_eq!(left["driver_end"]["state"], "completed");
        assert_eq!(left["driver_end"]["successful"], false);
    }

    /// ´test:unit:windows-whole-start-survives-the-end-of-its-helper´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn windows_whole_start_survives_the_end_of_its_helper() {
        let left = worker_broken_off("helper", |_, record| end_recorded(helper_identity(record)));
        assert_eq!(left["phase"], "started");
        assert_eq!(left["helper_end"]["state"], "completed");
        assert_eq!(left["helper_end"]["successful"], false);
    }
}
