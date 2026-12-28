//! The public step operations refuse by name on Windows and change nothing, and run and
//! resume a complete step where the host provides every property.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use lane_lifecycle::{
    Backend, Config, ModelSource, RateLimitRejection, RateLimitState, TerminalResult, execute,
    parse_args, validate_resume,
};

const ROOT_ENV: &str = "SUPERLOOP_STEP_PUBLIC_ROOT";

/// A backend whose child lists the tests of this program. No refused step may reach it.
struct ListingBackend {
    isolated: bool,
    refused: bool,
}

impl ListingBackend {
    fn reached(&self) {
        assert!(!self.refused, "a refused step reached its backend");
    }
}

impl Backend for ListingBackend {
    fn model_source(&self) -> ModelSource {
        self.reached();
        ModelSource::Boxed
    }
    fn isolate_process_group(&self) -> bool {
        self.isolated
    }
    fn name(&self) -> &'static str {
        "test-lane"
    }
    fn program(&self) -> Option<OsString> {
        self.reached();
        None
    }
    fn command(&self, _config: &Config, _run_dir: &Path) -> Result<Command, String> {
        self.reached();
        let mut command = test_program();
        command.arg("--list");
        Ok(command)
    }
    fn thread_id(&self, events: &[u8]) -> Option<String> {
        self.reached();
        (!events.is_empty()).then(|| "session".to_owned())
    }
    fn last_message(&self, _events: &[u8]) -> Option<Vec<u8>> {
        self.reached();
        None
    }
    fn terminal_result(&self, _events: &[u8]) -> Option<TerminalResult> {
        self.reached();
        None
    }
    fn rate_limit_rejection(&self, _events: &[u8]) -> Option<RateLimitRejection> {
        self.reached();
        None
    }
    fn rate_limit_state(&self, _events: &[u8]) -> Option<RateLimitState> {
        self.reached();
        None
    }
    fn config_dir(&self) -> Option<PathBuf> {
        self.reached();
        None
    }
    fn lock_file(&self) -> &'static str {
        self.reached();
        ".test-lane.lock"
    }
    fn configure_pure(&self, _config: &mut Config, _run_dir: &Path) -> Result<(), Option<String>> {
        self.reached();
        Ok(())
    }
}

fn test_program() -> Command {
    Command::new(std::env::current_exe().expect("test executable"))
}

fn config(name: &str, options: &[&OsStr]) -> Config {
    let name = format!("-n{name}");
    let mut arguments = vec![OsStr::new("-t60"), OsStr::new(&name)];
    arguments.extend(options);
    arguments.push(OsStr::new("prompt"));
    parse_args(arguments).expect("valid step arguments")
}

fn assert_refused(backend: &ListingBackend, config: &Config, property: &str, directory: &str) {
    let refusal = format!("test-lane: host-unsupported: test-lane requires {property}\n");
    let result = execute(backend, config, b"prompt\n");
    assert_eq!(result.status(), 2);
    let diagnostic = result.stderr_diagnostic().expect("named refusal");
    assert_eq!(String::from_utf8_lossy(diagnostic), refusal);
    assert_eq!(
        String::from_utf8_lossy(result.report()),
        format!(
            "RUN-REPORT lane=second exit=2 wall=0s budget=60s verdict=FAILED dir={directory}\n"
        )
    );
    if config.is_resume() {
        let error = validate_resume(backend, &mut config.clone()).expect_err("refused resume");
        let diagnostic = error
            .refusal_diagnostic("test-lane")
            .expect("named refusal");
        assert_eq!(String::from_utf8_lossy(&diagnostic), refusal);
    }
}

/// Runs in the child process, whose environment names the fixture as runs root.
fn refuse_every_step(root: &Path) {
    let option = OsStr::new;
    let drive = root.ancestors().last().expect("drive root");
    for isolated in [true, false] {
        let backend = ListingBackend {
            isolated,
            refused: true,
        };
        let options = [option("-rsession"), option("-d"), drive.as_os_str()];
        assert_refused(
            &backend,
            &config("second", &options),
            "a run directory below the root of a local drive",
            drive.to_str().expect("drive root"),
        );
        let property = "a Unicode run directory path without ASCII white space";
        let spaced = root.join("two words");
        // An occupied directory is refused for the host before it is examined.
        for directory in [&spaced, &root.join("other words")] {
            let options = [option("-d"), directory.as_os_str()];
            assert_refused(&backend, &config("second", &options), property, "unknown");
        }
        // A resume names its directory in the arguments, which refuse it first.
        let error = parse_args([
            option("-t60"),
            option("-rsession"),
            option("-d"),
            spaced.as_os_str(),
            option("prompt"),
        ])
        .expect_err("refused resume directory");
        let diagnostic = error
            .refusal_diagnostic("test-lane")
            .expect("named refusal");
        assert_eq!(
            String::from_utf8_lossy(&diagnostic),
            format!("test-lane: host-unsupported: lane-lifecycle requires {property}\n")
        );
    }
}

fn contents(directory: &Path) -> BTreeMap<OsString, Vec<u8>> {
    fs::read_dir(directory)
        .expect("fixture listing")
        .map(|entry| {
            let entry = entry.expect("fixture entry");
            let bytes = fs::read(entry.path()).expect("fixture file");
            (entry.file_name(), bytes)
        })
        .collect()
}

/// Run one test again in a child process whose environment names `root` as runs root.
/// It is never set in the test process.
fn run_below(root: &Path, test: &str) {
    let output = test_program()
        .args(["--exact", test, "--nocapture"])
        .env(ROOT_ENV, root)
        .env("LANE_RUNS_ROOT", root)
        .env_remove("LANE_RUN_DIR")
        .output()
        .expect("child test");
    assert!(output.status.success(), "{output:?}");
}

/// ´claim:lifecycle:a-refused-windows-step-changes-no-run-directory´
/// ´test:integration:windows-steps-refuse-by-name-and-change-nothing´
#[test]
fn windows_steps_refuse_by_name_and_change_nothing() {
    if let Some(root) = std::env::var_os(ROOT_ENV) {
        return refuse_every_step(Path::new(&root));
    }
    let root = std::env::temp_dir().join(format!("lane-lifecycle-refusal-{}", std::process::id()));
    let prior = root.join("two words");
    fs::create_dir_all(&prior).expect("prior run directory");
    // A recovery would replace this lock by a report.
    for (name, bytes) in [
        (".test-lane.lock", "2147483640\n"),
        (".step-name", "first\n"),
        (".event-start", "0\n"),
        ("events.jsonl", "{\"type\":\"result\"}\n"),
    ] {
        fs::write(prior.join(name), bytes).expect("prior run file");
    }
    let before = contents(&prior);
    run_below(&root, "windows_steps_refuse_by_name_and_change_nothing");
    assert_eq!(contents(&prior), before);
    let names = fs::read_dir(&root).expect("runs root").count();
    fs::remove_dir_all(&root).expect("remove fixture");
    assert_eq!(names, 1, "no run directory was allocated");
}

/// ´claim:lifecycle:a-windows-step-runs-and-resumes-through-the-public-operations´
/// ´test:integration:windows-steps-run-and-resume-through-the-public-operations´
#[test]
fn windows_steps_run_and_resume_through_the_public_operations() {
    let Some(root) = std::env::var_os(ROOT_ENV) else {
        let root =
            std::env::temp_dir().join(format!("lane-lifecycle-public-{}", std::process::id()));
        fs::create_dir(&root).expect("runs root");
        run_below(
            &root,
            "windows_steps_run_and_resume_through_the_public_operations",
        );
        return fs::remove_dir_all(&root).expect("remove fixture");
    };
    for isolated in [true, false] {
        let backend = ListingBackend {
            isolated,
            refused: false,
        };
        let run = Path::new(&root).join(format!("run-{isolated}"));
        let directory = [OsStr::new("-d"), run.as_os_str()];
        let resume = [&[OsStr::new("-rsession")], &directory[..]].concat();
        for (name, options) in [("first", &directory[..]), ("second", &resume)] {
            let mut config = config(name, options);
            validate_resume(&backend, &mut config).expect("resumable run");
            let result = execute(&backend, &config, b"prompt\n");
            let report = String::from_utf8_lossy(result.report()).into_owned();
            assert_eq!(result.status(), 0, "{report}");
            assert!(report.contains(" verdict=ok "), "{report}");
            assert!(!report.contains(" cause="), "{report}");
            assert_eq!(
                fs::read_to_string(run.join("run-report.txt")).expect("published report"),
                report
            );
            assert!(!run.join(".test-lane.lock").exists());
        }
        assert!(
            run.join("steps")
                .join("first")
                .join("run-report.txt")
                .is_file()
        );
    }
}
