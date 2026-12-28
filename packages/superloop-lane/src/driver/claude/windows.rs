//! Windows siblings of the Claude driver's host checks and its pure home.
//!
//! The pure home holds a projection of the sign-in without its renewing secret, where
//! Linux links the complete sign-in. Every directory carries the owner's rule from its
//! first moment, and no link is followed or written.

use std::ffi::OsStr;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use lane_lifecycle::Config;

use super::SESSION_SETTINGS;
use crate::credential::project_host_sign_in;
use crate::held::exists_no_follow;
use crate::host_refusal::detail;
use crate::signin_home::claude_fs::{hold, read, replace, verify_private};

pub(super) const BOXED_RUNTIME: &str = "a container runtime";
/// The one mode whose name claims no confinement.
const UNCONFINED: &str = "danger-full-access";
const SIGN_IN_FILE: &str = ".credentials.json";

/// The refusals of this host that a run report names, beside those of both platforms.
pub(super) const REFUSAL_TOKENS: [&str; 10] = [
    "claude-charter-copy",
    "claude-charter-outdated",
    "claude-pure-home",
    "host-unsupported",
    "identity-strength-insufficient",
    "sign-in-home-access",
    "sign-in-home-file",
    "sign-in-home-owner",
    "sign-in-home-path",
    "unmeasured-combination",
];

/// The refusal of the boxed form, which any value of its run selection chooses.
pub(super) fn boxed_refusal() -> Option<String> {
    std::env::var_os("LANE_RUN_DIR")
        .map(|_selected| format!("host-unsupported: claude-lane requires {BOXED_RUNTIME}"))
}

/// Why this host cannot run the parsed step, before anything is read or allocated.
/// Absent settings are left to the lifecycle, which names them. A step without
/// confinement passes here and meets [`unconfined_refusal`].
pub(super) fn host_refusal(config: &Config) -> Option<String> {
    if let Some(refusal) = boxed_refusal() {
        return Some(refusal);
    }
    if std::env::var_os("LANE_CLAUDE_CUSTODY").as_deref() == Some(OsStr::new("private")) {
        let loop_name = std::env::var("LANE_CLAUDE_LOOP").ok();
        return Some(entered_refusal(loop_name.as_deref()));
    }
    mode_refusal(config).or_else(|| {
        let command = lane_lifecycle::execution_settings::command("claude").ok()?;
        program_refusal(Path::new(command.get_program()))
    })
}

/// The refusal of a step that would run inside the loop's private area.
pub(super) fn entered_refusal(loop_name: Option<&str>) -> String {
    format!(
        "identity-strength-insufficient: claude-lane requires the entry into loop {} with a program that is held and compared with its pin",
        loop_name.unwrap_or("(unnamed)")
    )
}

/// The refusal of a step without confinement. The session settings require the sandbox
/// of Claude in this mode too, and whether Claude on Windows ends or runs on without one
/// is not measured. Only `parse_args` gives a backend its home, so no step passes by.
pub(super) fn unconfined_refusal(config: &Config) -> Option<String> {
    (config.sandbox() == UNCONFINED).then(|| {
        format!(
            "unmeasured-combination: the effect of the Claude sandbox mode {UNCONFINED} on Windows is not measured; its session settings require a sandbox, and whether Claude ends without one is unknown"
        )
    })
}

/// The refusal of the pure mode and of the modes whose names claim a confinement.
fn mode_refusal(config: &Config) -> Option<String> {
    if config.pure() {
        return Some(
            "unmeasured-combination: whether Claude on Windows runs with a sign-in that lacks its renewing secret is not measured, and the pure mode gives it no other"
                .into(),
        );
    }
    (config.sandbox() != UNCONFINED).then(|| {
        format!(
            "unmeasured-combination: the effect of the Claude sandbox mode {} on Windows is not measured",
            config.sandbox().display()
        )
    })
}

/// Only a native program receives its arguments as they were given; a batch file
/// reads them again as commands.
fn program_refusal(program: &Path) -> Option<String> {
    let native = program
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    (!native).then(|| {
        format!(
            "host-unsupported: claude-lane requires a native Claude program, and {} is no .exe file; name claude.exe in backend_argv.claude, not the npm wrapper claude.cmd",
            program.display()
        )
    })
}

/// Prepare the pure home of the owner and return the empty working directory of the
/// step.
///
/// The projection comes last and is written anew for each step, because an earlier one
/// may have expired or belong to another loop. A present sign-in with a renewing secret
/// is the owner's own and stays; its replacement would sign the owner out.
pub(super) fn prepare_pure(
    owner: &Path,
    source: &Path,
    run_dir: &Path,
    budget: u64,
) -> Result<PathBuf, String> {
    let home = owner.join(".claude-pure");
    let held = hold(owner, &home, true)?;
    verify_private(held.as_handle())?;
    if exists_no_follow(&held, "CLAUDE.md").map_err(|error| format!("CLAUDE.md: {error}"))? {
        return Err("CLAUDE.md is present in the pure home".into());
    }
    if read(&held, SIGN_IN_FILE)?
        .is_some_and(|bytes| String::from_utf8_lossy(&bytes).contains("refreshToken"))
    {
        return Err(format!(
            "{} holds a renewing secret; move it away and retry",
            home.join(SIGN_IN_FILE).display()
        ));
    }
    if read(&held, "settings.json")?.is_none() {
        replace(&held, "settings.json", SESSION_SETTINGS.as_bytes())?;
    }
    let cwd = run_dir.join("cwd");
    let empty = hold(run_dir, &cwd, true)?
        .read_dir()
        .map_err(|error| format!("cwd: {}", detail(&error)))?
        .is_empty();
    if !empty {
        return Err("pure cwd is not empty".into());
    }
    project_host_sign_in(source, &home, budget).map_err(|error| error.line())?;
    Ok(cwd)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    use superloop_cli_common::platform::dir::{Access, Dir};

    use super::{
        REFUSAL_TOKENS, SIGN_IN_FILE, entered_refusal, mode_refusal, prepare_pure,
        unconfined_refusal,
    };
    use crate::credential::claude_document;
    use crate::driver::claude::{Backend as _, ClaudeBackend, SESSION_SETTINGS, harness_marker};
    use crate::pinned::fixtures::{file, folder, junction, private, shared};
    use crate::signin_home::claude_fs::verify_private;

    const BUDGET: u64 = 60;
    const FIXTURE_ENV: &str = "SUPERLOOP_CLAUDE_COMMAND_FIXTURE";
    const CLAUDE_HOME: &str = ".config/loops/alpha/claude";

    /// A loop's Claude home whose sign-in lasts this many seconds, and a run directory.
    fn signed_in(owner: &Path, seconds: u64) -> (PathBuf, PathBuf) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let source = folder(owner, "claude", &private());
        let document = claude_document((now + seconds) * 1000).to_string();
        file(&source, SIGN_IN_FILE, &private(), document.as_bytes());
        (source, folder(owner, "Lauf eins", &private()))
    }

    /// ´test:unit:windows-claude-pure-home-lacks-the-renewing-secret´
    #[test]
    fn windows_claude_pure_home_lacks_the_renewing_secret() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let (source, run) = signed_in(owner, 7200);
        let original = fs::read(source.join(SIGN_IN_FILE)).expect("source");
        let pure = owner.join(".claude-pure");
        // The second step replaces the projection of the first and keeps the settings.
        for settings in [SESSION_SETTINGS, "{}\n"] {
            let cwd = prepare_pure(owner, &source, &run, BUDGET).expect("pure home");
            assert_eq!(cwd, run.join("cwd"));
            let published = fs::read_to_string(pure.join(SIGN_IN_FILE)).expect("projection");
            assert!(published.contains(&"A".repeat(108)));
            assert!(!published.contains("refreshToken"));
            assert!(!published.contains(&"R".repeat(108)));
            assert_eq!(
                fs::read_to_string(pure.join("settings.json")).expect("settings"),
                settings
            );
            fs::write(pure.join("settings.json"), "{}\n").expect("own settings");
        }
        let held = Dir::open_root(&pure).expect("pure home");
        verify_private(held.as_handle()).expect("private home");
        let sign_in = held
            .open_file(Path::new(SIGN_IN_FILE), Access::Traverse)
            .expect("projection");
        verify_private(sign_in.as_handle()).expect("private projection");
        assert_eq!(
            fs::read(source.join(SIGN_IN_FILE)).expect("source"),
            original
        );
    }

    /// ´test:unit:windows-claude-pure-home-refuses-foreign-content´
    #[test]
    fn windows_claude_pure_home_refuses_foreign_content() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let (source, run) = signed_in(owner, 7200);
        let refusal = || prepare_pure(owner, &source, &run, BUDGET).expect_err("refused home");
        let pure = folder(owner, ".claude-pure", &private());
        let sign_in = pure.join(SIGN_IN_FILE);

        let charter = file(&pure, "CLAUDE.md", &private(), b"instructions");
        assert!(refusal().starts_with("CLAUDE.md is present"));
        fs::remove_file(charter).expect("removed charter");

        let own = fs::read(source.join(SIGN_IN_FILE)).expect("complete sign-in");
        file(&pure, SIGN_IN_FILE, &private(), &own);
        assert!(refusal().contains("holds a renewing secret"));
        assert_eq!(fs::read(&sign_in).expect("kept sign-in"), own);
        fs::remove_file(&sign_in).expect("removed sign-in");

        let left = run.join("cwd").join("left");
        fs::create_dir(run.join("cwd")).expect("working directory");
        fs::write(&left, "foreign").expect("foreign file");
        assert_eq!(refusal(), "pure cwd is not empty");
        assert!(!sign_in.exists(), "a refusal writes no sign-in");
        fs::remove_file(left).expect("removed file");
        prepare_pure(owner, &source, &run, BUDGET).expect("clean home");
    }

    /// ´test:unit:windows-claude-pure-home-follows-no-link-and-no-shared-rule´
    #[test]
    fn windows_claude_pure_home_follows_no_link_and_no_shared_rule() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let (source, run) = signed_in(owner, 7200);
        let refusal = || prepare_pure(owner, &source, &run, BUDGET).expect_err("refused home");
        let outside = folder(owner, "outside", &private());
        let pure = owner.join(".claude-pure");
        junction(&pure, &outside);
        assert!(refusal().starts_with("sign-in-home-path: "));
        fs::remove_dir(&pure).expect("removed link");

        folder(owner, ".claude-pure", &shared());
        assert!(refusal().contains("access-policy-mismatch"));
        assert_eq!(fs::read_dir(&pure).expect("shared home").count(), 0);
        fs::remove_dir(&pure).expect("removed home");

        junction(&run.join("cwd"), &outside);
        assert!(refusal().starts_with("sign-in-home-path: "));
        assert!(!pure.join(SIGN_IN_FILE).exists());
        assert_eq!(fs::read_dir(&outside).expect("target").count(), 0);
    }

    /// ´test:unit:windows-claude-pure-sign-in-outlasts-its-budget´
    #[test]
    fn windows_claude_pure_sign_in_outlasts_its_budget() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let (source, run) = signed_in(owner, 7200);
        let refusal = prepare_pure(owner, &source, &run, 7200).expect_err("short sign-in");
        assert!(refusal.starts_with("credential-lifetime: "), "{refusal}");
        let projection = owner.join(".claude-pure").join(SIGN_IN_FILE);
        assert!(!projection.exists());
        fs::remove_file(source.join(SIGN_IN_FILE)).expect("signed out");
        let refusal = prepare_pure(owner, &source, &run, BUDGET).expect_err("no sign-in");
        assert!(refusal.starts_with("credential-sign-in: "), "{refusal}");
        assert!(!projection.exists());
    }

    /// ´test:unit:windows-claude-refusals-reach-the-report-by-name´
    #[test]
    fn windows_claude_refusals_reach_the_report_by_name() {
        // A resumed step needs no runs root in the environment of the test process.
        let run = tempfile::tempdir().expect("resumed run");
        let resumed = [
            "-t60",
            "-r",
            "session",
            "-d",
            run.path().to_str().expect("UTF-8 path"),
        ];
        let step = |words: &[&str]| {
            lane_lifecycle::parse_args([&resumed[..], words, &["prompt"]].concat()).expect("step")
        };
        let unconfined = step(&["-s", "danger-full-access"]);
        assert_eq!(mode_refusal(&unconfined), None);
        let [default, read_only, pure] = [&[][..], &["-sread-only"], &["-P"]].map(|words| {
            let config = step(words);
            assert_eq!(unconfined_refusal(&config), None);
            mode_refusal(&config).expect("unmeasured mode")
        });
        let unconfined = unconfined_refusal(&unconfined).expect("unmeasured sandbox");
        let refused = [default, read_only, pure, unconfined];
        for (refusal, token) in refused
            .iter()
            .map(|refusal| (refusal.as_str(), "unmeasured-combination"))
            .chain([
                (
                    entered_refusal(Some("alpha")).as_str(),
                    "identity-strength-insufficient",
                ),
                ("claude-charter-source: absent", "claude-charter-source"),
            ])
        {
            assert_eq!(
                ClaudeBackend::default().refusal_token(refusal).as_deref(),
                Some(token)
            );
        }
        for other in ["unknown: reason", "unmeasured-combination"] {
            assert_eq!(ClaudeBackend::default().refusal_token(other), None);
        }
        assert!(REFUSAL_TOKENS.is_sorted());
    }

    /// ´test:unit:windows-claude-harness-markers-match-in-any-case´
    #[test]
    fn windows_claude_harness_markers_match_in_any_case() {
        for marker in ["CLAUDECODE", "ClaudeCode", "claude_code_entrypoint"] {
            assert!(harness_marker(marker.as_ref()), "{marker}");
        }
        for other in ["CLAUDE_CONFIG_DIR", "CLAUDECODE_X", "XCLAUDE_CODE_"] {
            assert!(!harness_marker(other.as_ref()), "{other}");
        }
    }

    /// Runs in the child process, whose environment carries the fixture settings.
    fn compose_command(fixture: &Path) {
        let run = fixture.join("runs").join("one");
        fs::create_dir(&run).expect("run directory");
        let operands = [
            "-t60",
            "-m",
            "ein Modell",
            "-e",
            "high",
            "-s",
            "danger-full-access",
            "-",
        ];
        let config = lane_lifecycle::parse_args(operands).expect("step operands");
        let home = fixture.join(CLAUDE_HOME);
        // The step starts only with the exclusions that the preparation writes.
        let absent = ClaudeBackend {
            home: Some(home.clone()),
            loop_name: Some("alpha".into()),
            ..ClaudeBackend::default()
        }
        .command(&config, &run)
        .expect_err("absent exclusions");
        assert!(absent.starts_with("claude-home-settings: "), "{absent}");
        let owner = crate::caller_home().expect("fixture profile");
        let rendered = crate::routes::render(&[], &owner, "alpha");
        let exclusions = rendered["claude.owner-settings.json"].as_bytes();
        file(&home, "settings.json", &private(), exclusions);
        let backend = ClaudeBackend {
            home: Some(home.clone()),
            loop_name: Some("alpha".into()),
            ..ClaudeBackend::default()
        };
        assert!(backend.isolate_process_group());
        let command = backend.command(&config, &run).expect("command");
        assert_eq!(
            command.get_program(),
            fixture.join("claude.exe").as_os_str()
        );
        let settings = run.join("claude-session-settings.json");
        let expected = [
            "--feste",
            "zwei Worte",
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--strict-mcp-config",
            "--settings",
            settings.to_str().expect("UTF-8 path"),
            "--permission-mode",
            "bypassPermissions",
            "--dangerously-skip-permissions",
            "--model",
            "ein Modell",
            "--effort",
            "high",
        ];
        assert_eq!(command.get_args().collect::<Vec<_>>(), expected);
        let written: serde_json::Value =
            serde_json::from_slice(&fs::read(&settings).expect("session settings")).expect("JSON");
        assert_eq!(
            written["sandbox"],
            serde_json::json!({"enabled": true, "failIfUnavailable": true})
        );
        let value = |wanted: &str| {
            command
                .get_envs()
                .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                .map(|(_, value)| value.map(PathBuf::from))
        };
        assert_eq!(value("CLAUDE_CONFIG_DIR"), Some(Some(home.clone())));
        for marker in ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"] {
            assert_eq!(value(marker), Some(None), "{marker} reaches the step");
        }

        // The charter copy is compared again before each step.
        fs::write(home.join("CLAUDE.md"), "other charter").expect("changed copy");
        let refusal = backend.command(&config, &run).expect_err("changed charter");
        assert!(
            refusal.starts_with("claude-charter-outdated: "),
            "{refusal}"
        );
        fs::remove_file(home.join("CLAUDE.md")).expect("removed copy");
        let refusal = backend.command(&config, &run).expect_err("absent charter");
        assert!(refusal.starts_with("claude-charter-copy: "), "{refusal}");
    }

    /// The settings are set in a child process only, never in the test process.
    ///
    /// # Panics
    /// Panics if an operand, the home or the removal of a harness marker is lost.
    /// ´test:unit:windows-claude-command-carries-its-operands-and-home´
    #[test]
    fn windows_claude_command_carries_its_operands_and_home() {
        if let Some(fixture) = std::env::var_os(FIXTURE_ENV) {
            return compose_command(Path::new(&fixture));
        }
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let publication = root.join(".local/share/orchestration-instance/docs/tools");
        let loop_folder = root.join(".config/loops/alpha");
        for directory in [&root.join("runs"), &publication, &loop_folder] {
            fs::create_dir_all(directory).expect("fixture directory");
        }
        fs::write(publication.join("worker-charter.md"), "charter").expect("charter");
        let home = folder(&loop_folder, "claude", &private());
        file(&home, "CLAUDE.md", &private(), b"charter");
        let argv =
            serde_json::json!({"claude": [root.join("claude.exe"), "--feste", "zwei Worte"]});
        let mut child = Command::new(std::env::current_exe().expect("test program"));
        for name in ["CLAUDE_CONFIG_DIR", "LANE_RUN_DIR", "LANE_CLAUDE_CUSTODY"] {
            child.env_remove(name);
        }
        let output = child
            .args([
                "--exact",
                "driver::claude::windows::tests::windows_claude_command_carries_its_operands_and_home",
                "--nocapture",
            ])
            .env(FIXTURE_ENV, root)
            .env("LANE_BACKEND_ARGV", argv.to_string())
            .env("LANE_RUNS_ROOT", root.join("runs"))
            .env("USERPROFILE", root)
            .env("HOME", root.join("foreign"))
            .env("CLAUDECODE", "1")
            .env("claude_code_entrypoint", "cli")
            .stdin(Stdio::null())
            .output()
            .expect("composing child");
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
    }
}
