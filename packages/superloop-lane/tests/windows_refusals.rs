//! Every Windows command and program without a Windows implementation refuses by name
//! with status two and creates nothing.
#![cfg(windows)]

#[path = "support/windows_refusal.rs"]
mod windows_refusal;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::process::{
    CommandLine, all_processes, program_files_directory,
};
use windows_refusal::{assert_refusal, assert_refused};

const LANE: &str = env!("CARGO_BIN_EXE_superloop-lane");

fn command(words: &[&str]) -> Command {
    let mut command = Command::new(LANE);
    command.args(words);
    command
}

fn lane(words: &[&str]) -> Output {
    command(words).output().expect("lane entry")
}

/// Whether this machine has the installed entry program. The host names the program folder,
/// and no environment hides it, so a case that rests on its absence is left out here.
fn installed() -> bool {
    let programs = program_files_directory().expect("program folder");
    programs
        .join(r"superloop-entry\superloop-entry.exe")
        .exists()
}

/// Every path below a folder.
fn listing(root: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(root).expect("listing") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("type").is_dir() {
            found.extend(listing(&entry.path()));
        }
        found.insert(entry.path());
    }
    found
}

/// ´test:integration:windows-lane-helper-words-refuse-unfit-operands´
#[test]
fn windows_lane_helper_words_refuse_unfit_operands() {
    for words in [
        ["_container-helper", "--run-dir", "relative"].as_slice(),
        &["_container-helper"],
        &["_container-client"],
        &["_container-client", "--run-dir", "relative"],
    ] {
        let output = lane(words);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(
            line.contains(&format!("helper-usage: {}", words[0])),
            "{line}"
        );
    }
}

/// Call `make-home` with this profile, require a refusal that creates nothing, and
/// return its line.
fn make_home_refusal(profile: &Path, words: &[&str]) -> String {
    let before = listing(profile);
    let output = command(&["make-home"])
        .args(words)
        .env("USERPROFILE", profile)
        .env_remove("ENTER_LOOP_REGISTRY")
        .output()
        .expect("lane entry");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(listing(profile), before, "{words:?} changed the profile");
    String::from_utf8(output.stderr).expect("UTF-8 refusal")
}

/// # Panics
/// Panics if a command does anything but name itself and the missing property.
/// ´test:integration:windows-lane-refuses-every-command-by-name´
#[test]
fn windows_lane_refuses_every_command_by_name() {
    for (property, commands) in [
        ("file handles of a Linux file system", &["placement"][..]),
        ("a confined worker runtime", &["exercise"][..]),
        ("a mail store", &["bind-mail", "bind-reply"][..]),
        (
            "a Linux user namespace",
            &[
                "_bind-mail",
                "_bind-reply",
                "_checkout",
                "_checkpoint",
                "_choose-uid",
                "_driver-report",
                "_exercise-context-private",
                "_exercise-door-attribution",
                "_exercise-door-shape",
                "_exercise-harvest",
                "_exercise-home-layout",
                "_exercise-layout-canary",
                "_exercise-measure",
                "_exercise-mounts",
                "_exercise-network",
                "_follow-private",
                "_harvest",
                "_harvest-recover",
                "_inspect-round",
                "_install-door-private",
                "_install-private",
                "_mail-worker-birth",
                "_mail-worker-pins",
                "_mail-worker-state",
                "_make-home",
                "_mark-imported",
                "_observed-hosts",
                "_prepare-runtime",
                "_proxy",
                "_rotation-handover",
                "_settle-evidence",
            ][..],
        ),
    ] {
        for command in commands {
            assert_refused(LANE, &[command], command, property, true);
            let operands = [command, "alpha", "R", "--dry-run"];
            assert_refused(LANE, &operands, command, property, true);
        }
    }
}

/// # Panics
/// Panics if a form of `requests` that this host lacks reads the profile first, is refused
/// in other words, or loses its usage answer without operands.
/// ´test:integration:windows-requests-refuse-their-unported-forms-first´
#[test]
fn windows_requests_refuse_their_unported_forms_first() {
    for (words, form, property) in [
        (
            &["publish-snapshot", "alpha"][..],
            "requests publish-snapshot",
            "a policy snapshot that binds the loop without a user number",
        ),
        (
            &["rewrite", "alpha", "--expect-digest", "0"],
            "requests rewrite --expect-digest",
            "a verified door installation",
        ),
    ] {
        let words = [&["requests"], words].concat();
        assert_refused(LANE, &words, form, property, true);
    }
    for words in [
        &["requests", "triage", "alpha"][..],
        &["requests", "triage", "alpha", "one"],
        &["requests", "review", "alpha", "one:1a"],
        &["requests", "adjudicate", "alpha"],
        &[
            "requests",
            "adjudicate",
            "alpha",
            "one:1a",
            "1",
            "allow",
            "read",
        ],
    ] {
        assert_refusal(LANE, words, true, |_| {
            format!(
                "durability-undeclared: requests {} requires a declared durability for the request store",
                words[1]
            )
        });
    }
    for words in [&["requests"][..], &["requests", "triage"]] {
        let output = lane(words);
        let line = String::from_utf8(output.stderr).expect("UTF-8 usage");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {line}");
        assert!(line.starts_with("requests-usage: "), "{words:?}: {line}");
    }
}

/// # Panics
/// Panics if a form of the retirement that this host lacks reads the profile first, or is
/// refused in other words.
/// ´test:integration:windows-retire-refuses-its-unported-forms-first´
#[test]
fn windows_retire_refuses_its_unported_forms_first() {
    let earlier = "a run record in the form of an earlier version";
    let words = ["retire", "rewrite-node", "alpha", "--dry-run"];
    assert_refused(LANE, &words, "retire rewrite-node", earlier, true);
    let profile = tempfile::tempdir().expect("empty profile");
    // A host that shows every line, as to an elevated caller, does not refuse this form.
    let hidden = all_processes()
        .expect("process list")
        .iter()
        .any(|process| matches!(process.command_line, CommandLine::Unknown(_)));
    for (words, form, property) in [
        (
            &["alpha", "r", "--confirm-missing-lease"][..],
            "retire --confirm-missing-lease",
            "the command line of every process of the host",
        ),
        (
            &["alpha", "r", "--confirm-missing-harvest-fields"],
            "retire --confirm-missing-harvest-fields",
            earlier,
        ),
        (
            &["rewrite", "alpha", "r", "--dry-run"],
            "retire rewrite",
            earlier,
        ),
    ] {
        if words.contains(&"--confirm-missing-lease") && !hidden {
            continue;
        }
        let output = command(&["retire"])
            .args(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {line}");
        assert!(output.stdout.is_empty(), "{words:?}");
        // The library and the entry both add their time.
        assert!(
            line.starts_with(&format!(
                "host-unsupported: {form} requires {property}; wall_seconds="
            )),
            "{words:?}: {line}"
        );
        assert!(listing(profile.path()).is_empty(), "{words:?}");
    }
}

/// # Panics
/// Panics if a form of the census that this host lacks reads the profile first or is refused
/// in other words, or the plain form loses its usage answer or creates anything.
/// ´test:integration:windows-census-refuses-its-unported-forms-first´
#[test]
fn windows_census_refuses_its_unported_forms_first() {
    let earlier = "a run record in the form of an earlier version";
    for (words, form, property) in [
        (&["rewrite"][..], "census rewrite", earlier),
        (
            &["rewrite", "alpha", "r", "--dry-run"],
            "census rewrite",
            earlier,
        ),
        (
            &["rewrite-replies", "alpha", "--expect-digest", "0"],
            "census rewrite-replies",
            earlier,
        ),
        (
            &["alpha", "--mail-migration"],
            "census --mail-migration",
            "a mail store",
        ),
    ] {
        let words = [&["census"], words].concat();
        assert_refused(LANE, &words, form, property, true);
    }
    let profile = tempfile::tempdir().expect("empty profile");
    for (words, kind) in [
        (&["census"][..], "census-usage: "),
        (&["census", "alpha", "--dry-run"], "census-usage: "),
        (&["census", "alpha", "r"], "census-usage: "),
        (&["census", "../alpha"], "loop-name: "),
        (&["census", "alpha"], "protected-path: "),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {line}");
        assert!(output.stdout.is_empty(), "{words:?}");
        assert!(line.starts_with(kind), "{words:?}: {line}");
        assert!(listing(profile.path()).is_empty(), "{words:?}");
    }
}

/// # Panics
/// Panics if a word that belongs into an entered loop does anything without the entry.
/// ´test:integration:windows-loop-words-require-the-entry´
#[test]
fn windows_loop_words_require_the_entry() {
    let profile = tempfile::tempdir().expect("empty profile");
    let home = profile.path().join("private");
    let home = home.to_str().expect("UTF-8 path");
    for (words, start) in [
        (
            &["_claude-provider", "prepare", "alpha"][..],
            "identity-strength-insufficient: _claude-provider requires the entry into loop alpha: ",
        ),
        (
            &["_claude-provider", "publish", "alpha", "r", "pure", "60"],
            "identity-strength-insufficient: _claude-provider requires the entry into loop alpha: ",
        ),
        (
            &["_door-sign-in", "alpha", home, "1000"],
            "identity-strength-insufficient: _door-sign-in requires the entry into loop alpha: ",
        ),
        (&["_claude-provider"], "usage: "),
        (&["_door-sign-in", "alpha"], "usage: "),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(line.starts_with(start), "{words:?}: {line}");
        assert_eq!(output.status.code(), Some(2), "{words:?}");
        assert!(output.stdout.is_empty(), "{words:?}");
        assert!(listing(profile.path()).is_empty(), "{words:?}");
    }
}

/// # Panics
/// Panics if a door installation reads the profile before its operands, or creates
/// anything for a loop that the entry service does not separate.
/// ´test:integration:windows-door-installation-checks-operands-then-the-loop´
#[test]
fn windows_door_installation_checks_operands_then_the_loop() {
    let named = ["install-door", "alpha", "--podman-bin", r"C:\podman.exe"];
    assert_refused(
        LANE,
        &named,
        "install-door --podman-bin",
        "a container runtime",
        true,
    );
    let profile = tempfile::tempdir().expect("profile");
    let refusal = |words: &[&str]| {
        let before = listing(profile.path());
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .env("ProgramFiles", profile.path())
            // The host copies this value over the other one at every start.
            .env("ProgramW6432", profile.path())
            .env_remove("ENTER_LOOP_REGISTRY")
            .output()
            .expect("lane entry");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{words:?}");
        assert_eq!(listing(profile.path()), before, "{words:?}");
        String::from_utf8(output.stderr).expect("UTF-8 refusal")
    };
    for (words, start) in [
        (&["install-door"][..], "install-door-usage: "),
        (
            &["install-door", "alpha", "--other"],
            "install-door-usage: ",
        ),
        (&["install-door", "alpha"], "registry-row: "),
    ] {
        let line = refusal(words);
        assert!(line.starts_with(start), "{words:?}: {line}");
    }

    let loops = profile.path().join(r".config\loops");
    std::fs::create_dir_all(&loops).expect("configuration");
    let policy = AccessPolicy::owner_only(Principal::current().expect("own identity"));
    let held = Dir::open_root(&loops).expect("held folder");
    create_new_with(&held, OsStr::new("registry.toml"), &policy)
        .expect("registry")
        .write_all(b"namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = 'alpha', launch = 'work', boundary = 'entry-service' }, { name = 'beta', launch = 'work', boundary = 'owner' }]\n")
        .expect("content");
    drop(held);
    for (loop_name, boundary) in [("alpha", "entry-service"), ("beta", "owner")] {
        if boundary == "entry-service" && installed() {
            continue;
        }
        for words in [
            &["install-door", loop_name][..],
            &["install-door", loop_name, "--dry-run"],
        ] {
            let line = refusal(words);
            assert!(
                line.starts_with(&format!(
                    "identity-strength-insufficient: install-door requires the entry service; loop {loop_name} declares {boundary}"
                )),
                "{words:?}: {line}"
            );
        }
    }
}

/// # Panics
/// Panics if a malformed scope change or observation is answered with a host refusal, a
/// well-formed scope change is taken, or an observation without a loop is.
/// ´test:integration:windows-scope-and-evidence-check-their-operands-first´
#[test]
fn windows_scope_and_evidence_check_their_operands_first() {
    let door = "a verified door installation";
    for target in ["work", "review"] {
        let words = ["set-door-scope", "alpha", "R", "--to", target, "--dry-run"];
        assert_refused(LANE, &words, "set-door-scope", door, true);
    }
    let profile = tempfile::tempdir().expect("empty profile");
    for (words, kind) in [
        (&["set-door-scope", "alpha", "R"][..], "door-scope-usage: "),
        (&["network-evidence", "alpha"], "network-evidence-usage: "),
        (&["network-evidence", "alpha", "r1"], "protected-path: "),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{words:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(text.starts_with(kind), "{words:?}: {text}");
    }
    assert!(listing(profile.path()).is_empty());
}

/// # Panics
/// Panics if a launch loses its usage answer, drops an option that the host cannot
/// honour, or starts without settings.
/// ´test:integration:windows-launch-checks-its-request-and-refuses´
#[test]
fn windows_launch_checks_its_request_and_refuses() {
    for (words, command, property) in [
        (
            &["alpha", "R", "--repin-door", "--dry-run"][..],
            "launch --repin-door",
            "a verified door installation",
        ),
        (
            &["alpha", "R", "--letter", "x", "--podman-bin", "x"],
            "launch --podman-bin",
            "a container runtime",
        ),
        (
            &["alpha", "R", "--letter", "x", "--door-scope", "work"],
            "launch --door-scope work",
            "a verified door installation",
        ),
    ] {
        let words = [&["launch"], words].concat();
        assert_refused(LANE, &words, command, property, true);
    }
    let profile = tempfile::tempdir().expect("empty profile");
    for (words, kind) in [
        (&["launch"][..], "usage"),
        (&["launch", "alpha", "R", "--dry-run"], "usage"),
        (
            &["launch", "alpha", "R", "--letter", "x", "--unknown"],
            "usage",
        ),
        (&["launch", "../alpha", "R", "--letter", "x"], "loop-name"),
        (&["launch", "alpha", "R", "--letter", "x"], "protected-path"),
        (&["launch", "../alpha", "R", "--round", "next"], "loop-name"),
        (
            &["launch", "alpha", "R", "--round", "next"],
            "protected-path",
        ),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(text.starts_with(&format!("{kind}: ")), "{words:?}: {text}");
    }
    assert_eq!(
        std::fs::read_dir(profile.path()).expect("profile").count(),
        0
    );
}

/// # Panics
/// Panics if a rotation loses the answer to its operands, or a call in an empty profile
/// does anything but name the missing configuration.
/// ´test:integration:windows-rotate-checks-operands-and-configuration-first´
#[test]
fn windows_rotate_checks_operands_and_configuration_first() {
    let profile = tempfile::tempdir().expect("empty profile");
    for (words, kind) in [
        (&["rotate"][..], "rotate-usage"),
        (&["rotate", "alpha", "r", "--unknown"], "rotate-usage"),
        (&["rotate", "alpha", "../r"], "rotate-run"),
        (&["rotate", "alpha", "r", "--force", ""], "rotate-force"),
        (&["rotate", "../alpha", "r", "--dry-run"], "loop-name"),
        (&["rotate", "../alpha", "r"], "loop-name"),
        (&["rotate", "alpha", "r", "--dry-run"], "protected-path"),
        (&["rotate", "alpha", "r"], "protected-path"),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{words:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(text.starts_with(&format!("{kind}: ")), "{words:?}: {text}");
    }
    assert!(listing(profile.path()).is_empty());
}

/// # Panics
/// Panics if malformed operands lose their usage answer, or a call in an empty profile
/// does anything but name the missing configuration.
/// ´test:integration:windows-make-home-checks-operands-and-configuration-first´
#[test]
fn windows_make_home_checks_operands_and_configuration_first() {
    let profile = tempfile::tempdir().expect("empty profile");
    let call = |words: &[&str]| make_home_refusal(profile.path(), words);
    for words in [
        &[][..],
        &["alpha", "one"],
        &["alpha", "one", "--letter"],
        &["alpha", "one", "--round", "brief.txt"],
        &["alpha", "one", "--letter", "brief.txt", "--dry-run"],
    ] {
        let line = call(words);
        assert!(line.starts_with("usage: usage: superloop-lane "), "{line}");
    }
    for (words, kind) in [
        (["..", "one", "--letter", "brief.txt"], "loop-name: "),
        (["alpha", "..", "--letter", "brief.txt"], "run-name: "),
        (
            ["alpha", "one", "--letter", "brief.txt"],
            "protected-path: ",
        ),
    ] {
        let line = call(&words);
        assert!(line.starts_with(kind), "{line}");
    }
}

/// # Panics
/// Panics if a call with private settings that name no program does anything but say so.
/// ´test:integration:windows-make-home-names-the-missing-program´
#[test]
fn windows_make_home_names_the_missing_program() {
    let profile = tempfile::tempdir().expect("profile");
    let loops = profile.path().join(".config").join("loops");
    std::fs::create_dir_all(&loops).expect("configuration");
    let private = AccessPolicy::owner_only(Principal::current().expect("own identity"));
    let held = Dir::open_root(&loops).expect("held configuration");
    let alpha = create_dir_with(&held, OsStr::new("alpha"), &private).expect("loop folder");
    create_new_with(&alpha, OsStr::new("workers.toml"), &private)
        .expect("settings")
        .write_all(b"retention = \"keep\"\n")
        .expect("settings content");
    drop((alpha, held));
    let letter = profile.path().join("brief.txt");
    std::fs::write(&letter, b"Do the work.\n").expect("letter");
    let letter = letter.to_str().expect("UTF-8 path");
    let line = make_home_refusal(profile.path(), &["alpha", "one", "--letter", letter]);
    let (refusal, seconds) = line
        .trim_end()
        .split_once(" wall_seconds=")
        .expect("timed refusal");
    assert_eq!(
        refusal,
        "missing-setting: backend_argv has no configured program"
    );
    assert!(seconds.parse::<f64>().is_ok(), "{line}");
}

/// # Panics
/// Panics if the first program of a container starts anything outside one, or loses its
/// usage answer.
/// ´test:integration:windows-box-init-refuses-outside-a-container´
#[test]
fn windows_box_init_refuses_outside_a_container() {
    let profile = tempfile::tempdir().expect("empty profile");
    let folder = profile.path().to_str().expect("UTF-8 path");
    for (words, expected) in [
        (
            &["_box-init", "alpha", "r1", folder][..],
            "usage: usage: _box-init LOOP RUN RUNTIME_DIR PROGRAM [ARG...] wall_seconds=",
        ),
        (
            &["_box-init", "alpha", "r1", folder, LANE, "--version"],
            "identity-strength-insufficient: _box-init requires the container of its run wall_seconds=",
        ),
    ] {
        let output = lane(words);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(text.starts_with(expected), "{text}");
    }
    assert!(listing(profile.path()).is_empty());
}

/// # Panics
/// Panics if an option of the image build is passed over, or a build without its
/// operands reaches the profile.
/// ´test:integration:windows-build-refuses-image-options-by-name´
#[test]
fn windows_build_refuses_image_options_by_name() {
    for (option, value) in [
        ("--base-image", "registry.example/base"),
        ("--podman-bin", r"C:\fixture\podman.exe"),
        ("--template-dir", r"C:\fixture\data"),
    ] {
        assert_refused(
            LANE,
            &["build", "alpha", option, value, "--dry-run"],
            &format!("build {option}"),
            "a container image builder",
            true,
        );
    }
    let output = lane(&["build"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let text = String::from_utf8(output.stderr).expect("UTF-8 usage");
    assert!(text.starts_with("usage: build LOOP [--codex-bin"), "{text}");
}

/// # Panics
/// Panics if `plan` accepts other operands than a loop and a run, or plans a loop without
/// settings, or creates anything.
/// ´test:integration:windows-plan-refuses-a-loop-without-settings´
#[test]
fn windows_plan_refuses_a_loop_without_settings() {
    let profile = tempfile::tempdir().expect("empty profile");
    for (words, kind) in [
        (&["plan"][..], "usage: "),
        (&["plan", "alpha"], "usage: "),
        (&["plan", "alpha", "r1", "--dry-run"], "usage: "),
        (&["plan", "../alpha", "r1"], "loop-name: "),
        (&["plan", "alpha", "../r1"], "run-name: "),
        (&["plan", "alpha", "r1"], "protected-path: "),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {text}");
        assert!(text.starts_with(kind), "{words:?}: {text}");
        assert!(output.stdout.is_empty(), "{words:?}");
        assert_eq!(
            std::fs::read_dir(profile.path()).expect("profile").count(),
            0,
            "{words:?} created an entry"
        );
    }
}

/// # Panics
/// Panics if a command over run records loses its usage answer, answers without the
/// loop's settings, or creates anything.
/// ´test:integration:windows-record-commands-need-operands-and-settings´
#[test]
fn windows_record_commands_need_operands_and_settings() {
    const OBJECT: &str = "0123456789abcdef0123456789abcdef01234567";
    const OUT: &str = r"C:\fixture\out";
    let profile = tempfile::tempdir().expect("empty profile");
    for (words, kind) in [
        (
            &["read-launch-report", "alpha"][..],
            "read-launch-report-usage",
        ),
        (
            &["read-launch-report", "alpha", "r", "--step", "review"],
            "read-launch-report-usage",
        ),
        (&["read-launch-report", "alpha", "r"], "protected-path"),
        (&["rewrite-launch-reports"], "rewrite-launch-reports-usage"),
        (
            &["rewrite-launch-reports", "alpha", "--dry-run"],
            "protected-path",
        ),
        (&["checkout", "alpha", "r"], "checkout-usage"),
        (
            &["checkout", "alpha", "r", "--repo", "tool", "--into", "out"],
            "checkout-usage",
        ),
        (
            &["checkout", "alpha", "r", "--repo", "tool", "--into", OUT],
            "protected-path",
        ),
        (&["checkpoint", "alpha"], "checkpoint-usage"),
        (&["checkpoint", "alpha", "r", "--force"], "checkpoint-usage"),
        (&["checkpoint", "alpha", "r"], "protected-path"),
        (&["checkpoint", "alpha", "r", "--dry-run"], "protected-path"),
        (&["mark-imported", "alpha", "r"], "mark-imported-usage"),
        (
            &["mark-imported", "alpha", "r", "--object", OBJECT],
            "protected-path",
        ),
        (&["settle"], "settle-usage"),
        (&["settle", "alpha", "r", "--round", "work"], "settle-usage"),
        (
            &["settle", "alpha", "r", "--round", "work", "--dry-run"],
            "protected-path",
        ),
        (&["record-hosts", "alpha"], "usage"),
        (&["record-hosts", "alpha", "r"], "host-list"),
        (
            &["record-hosts", "alpha", "r", "--list", "--dry-run"],
            "usage",
        ),
        (&["record-hosts", "../alpha", "r", "--list"], "loop-name"),
        (&["record-hosts", "alpha", "../r", "--list"], "run-name"),
        (&["record-hosts", "alpha", "r", "--list"], "protected-path"),
        (
            &["record-hosts", "alpha", "r", "--host", "api.example.com"],
            "protected-path",
        ),
        (&["follow", "alpha"], "follow-usage"),
        (&["follow", "alpha", "r", "--rounds"], "follow-usage"),
        (&["follow", "alpha", "r", "--round-only"], "protected-path"),
        (&["pause"], "admission-usage"),
        (&["resume", "alpha", "beta"], "admission-usage"),
        (&["pause", "../alpha"], "loop-name"),
        (&["pause", "alpha"], "protected-path"),
        (&["resume", "alpha"], "protected-path"),
        (&["retire", "alpha"], "retire-usage"),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert_eq!(output.status.code(), Some(2), "{words:?}: {text}");
        assert!(text.starts_with(&format!("{kind}: ")), "{words:?}: {text}");
        assert!(output.stdout.is_empty(), "{words:?}");
        assert!(listing(profile.path()).is_empty(), "{words:?}");
    }
}

/// # Panics
/// Panics if a changing command reads a run whose record names no unit of this host
/// before it reconciles the run, or a preview does.
/// ´test:integration:windows-record-commands-reconcile-an-abandoned-run-first´
#[test]
fn windows_record_commands_reconcile_an_abandoned_run_first() {
    let profile = tempfile::tempdir().expect("profile");
    // The temporary folder may be named by a short name, which the settings refuse.
    let long = std::fs::canonicalize(profile.path()).expect("long name");
    let long = long.to_str().expect("fixture path");
    let home = Path::new(long.strip_prefix(r"\\?\").unwrap_or(long));
    let policy = AccessPolicy::owner_only(Principal::current().expect("own identity"));
    let folder = |parent: &Path, name: &str| {
        let held = Dir::open_root(parent).expect("held folder");
        create_dir_with(&held, OsStr::new(name), &policy).expect("folder");
        parent.join(name)
    };
    let file = |parent: &Path, name: &str, text: &str| {
        let held = Dir::open_root(parent).expect("held folder");
        create_new_with(&held, OsStr::new(name), &policy)
            .expect("file")
            .write_all(text.as_bytes())
            .expect("content");
    };
    let loops = home.join(r".config\loops");
    std::fs::create_dir_all(&loops).expect("configuration");
    let runs = folder(home, "runs");
    let root = runs.display();
    file(
        &loops,
        "registry.toml",
        &format!(
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = '{root}' }}]\n"
        ),
    );
    file(
        &folder(&loops, "alpha"),
        "workers.toml",
        &format!(
            "runs_root = '{root}'\nbackend_argv = {{ codex = ['C:\\tools\\codex.exe'] }}\nretention = 'keep'\n"
        ),
    );
    let record = serde_json::json!({
        "schema": 1,
        "host": "windows",
        "phase": "started",
        "loop": "alpha",
        "run": "r",
        "worker_profile": "superloop.alpha.run.r",
        "plan": {"loop":"alpha","run":"r","backend":"codex","vendor_mode":"observing"},
        "rounds": [{"reply_designation":{"state":"unmeasured"},"step":"dispatch","phase":"running"}],
        "run_scope": {"unit":"superloop-lane-run-fixture","cgroup":"/fixture"},
    });
    file(&runs, ".reservation-r.json", &record.to_string());

    let refusal = |words: &[&str]| {
        let output = command(words)
            .env("USERPROFILE", home)
            .env_remove("ENTER_LOOP_REGISTRY")
            .output()
            .expect("lane entry");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        (output.status.code(), text)
    };
    let out = home.join("out");
    let checkout = [
        "checkout",
        "alpha",
        "r",
        "--repo",
        "tool",
        "--into",
        out.to_str().expect("path"),
    ];
    let hosts = ["record-hosts", "alpha", "r", "--host", "api.example.com"];
    for words in [
        &["checkpoint", "alpha", "r"][..],
        &checkout,
        &["mark-imported", "alpha", "r", "--object", &"1".repeat(40)],
        &hosts,
        &["rotate", "alpha", "r"],
    ] {
        let (status, line) = refusal(words);
        assert_eq!(status, Some(2), "{words:?}: {line}");
        assert!(line.starts_with("run-scope-record: "), "{words:?}: {line}");
    }
    for words in [
        &["checkpoint", "alpha", "r", "--dry-run"][..],
        &[&checkout[..], &["--dry-run"]].concat(),
        &[&hosts[..], &["--dry-run"]].concat(),
        &["record-hosts", "alpha", "r", "--list"],
        &["rotate", "alpha", "r", "--dry-run"],
    ] {
        let (status, line) = refusal(words);
        assert_ne!(status, Some(0), "{words:?}");
        assert!(!line.starts_with("run-scope-record: "), "{words:?}: {line}");
    }

    // A retirement judges an abandoned preparation itself, and asks for its lease first.
    let mut preparation = record;
    preparation["run"] = "s".into();
    preparation["plan"]["run"] = "s".into();
    preparation["worker_profile"] = "superloop.alpha.run.s".into();
    preparation["phase"] = "preparing".into();
    preparation["launcher_pid"] = 1.into();
    preparation["run_scope"] = serde_json::Value::Null;
    file(&runs, ".reservation-s.json", &preparation.to_string());
    let (status, line) = refusal(&["retire", "alpha", "s"]);
    assert_eq!(status, Some(2), "{line}");
    assert!(line.starts_with("retire-lease: "), "{line}");
}

/// # Panics
/// Panics if a node command answers for its operands with a host refusal, or a valid
/// registration does not name the unmeasured value of the SSH client.
/// ´test:integration:windows-node-commands-check-their-operands-first´
#[test]
fn windows_node_commands_check_their_operands_first() {
    let render = lane(&["render-routes", "--registry", "absent"]);
    assert_eq!(render.status.code(), Some(2), "{render:?}");
    assert_eq!(render.stdout, b"");
    let refusal: serde_json::Value = serde_json::from_slice(&render.stderr).expect("JSON refusal");
    assert_eq!(refusal["class"], "usage");
    assert_eq!(refusal["reason"], "arguments: missing --loop");

    let facts = "register-door-node alpha --alias fixture --node fixture-node --address 192.0.2.1 --port 22 --user fixture --dry-run --host-key";
    let mut words = facts.split(' ').collect::<Vec<_>>();
    let missing = lane(&words);
    words.push("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    for (output, expected) in [
        (
            missing,
            "door-node-registration: --host-key requires a value wall_seconds=",
        ),
        (
            lane(&words),
            "unmeasured-combination: register-door-node requires ",
        ),
    ] {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(output.stdout, b"");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(text.starts_with(expected), "{text}");
    }
}

/// # Panics
/// Panics if a malformed or unknown action loses its usage answer, or an absent run
/// its own. The backend drivers answer in `driver_claude_windows`,
/// `driver_codex_windows` and `driver_agy_windows`.
/// ´test:integration:windows-driver-keeps-usage-answers´
#[test]
fn windows_driver_keeps_usage_answers() {
    let file = env!("CARGO_MANIFEST_PATH");
    for words in [&["driver", "status"][..], &["driver", "status", file]] {
        let output = lane(words);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(
            output.stderr,
            b"superloop-lane: usage_error: invalid command-line arguments\n"
        );
    }
    // An absent run directory is a failure of the run and no malformed call.
    let output = lane(&["driver", "status", "absent"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8 failure");
    assert!(
        text.starts_with("superloop-lane: run_missing: run directory is absent\n"),
        "{text}"
    );
    for words in [
        &["driver"][..],
        &["driver", "unknown"],
        &["driver", "start"],
        &["driver", "start", "--backend"],
        &["driver", "start", "--backend", "unknown"],
        &["driver", "start", "codex", "--backend"],
        &["driver", "resume"],
        &["driver", "resume", "--backend", "codex"],
        &["driver", "resume", "--backend", "unknown", "-r", "T"],
    ] {
        let output = lane(words);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 usage");
        assert!(text.contains("driver {start|resume}"), "{text}");
        assert!(!text.contains("host-unsupported"), "{text}");
    }
}

/// # Panics
/// Panics if a helper program does anything but refuse by name.
/// ´test:integration:windows-helper-programs-refuse-by-name´
#[test]
fn windows_helper_programs_refuse_by_name() {
    for (program, name, property) in [
        (
            env!("CARGO_BIN_EXE_superloop-lane-door-ssh"),
            "door-ssh",
            "a socket whose peers prove their worker group",
        ),
        (
            env!("CARGO_BIN_EXE_superloop-lane-node-exec"),
            "superloop-lane-node-exec",
            "a registered Linux compute node",
        ),
    ] {
        assert_refused(program, &[], name, property, false);
        assert_refused(program, &["alpha"], name, property, false);
    }
}

/// # Panics
/// Panics if the digests of absent policy tables are printed or a folder is created.
/// ´test:integration:windows-workspace-digests-refuse-absent-tables´
#[test]
fn windows_workspace_digests_refuse_absent_tables() {
    let profile = tempfile::tempdir().expect("profile");
    for (words, expected) in [
        (&["workspace-digests"][..], "usage: workspace-digests LOOP"),
        (
            &["workspace-digests", "../alpha"],
            "door-workspace-context-differs: ",
        ),
        (&["workspace-digests", "alpha"], "protected-path: "),
    ] {
        let output = command(words)
            .env("USERPROFILE", profile.path())
            .output()
            .expect("lane entry");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(text.starts_with(expected), "{words:?}: {text}");
    }
    assert!(listing(profile.path()).is_empty());
}

/// # Panics
/// Panics if the door service starts without an installed loop, takes an entry of its Unix
/// form for a loop, or leaves anything behind.
/// ´test:integration:windows-door-service-refuses-without-an-installed-loop´
#[test]
fn windows_door_service_refuses_without_an_installed_loop() {
    let service = env!("CARGO_BIN_EXE_superloop-lane-door-service");
    assert_refused(
        service,
        &["_set-socket-group", "7"],
        "door-service _set-socket-group",
        "a Unix socket with a worker group",
        false,
    );
    let profile = tempfile::tempdir().expect("profile");
    for (words, expected) in [
        (&[][..], "door-service-usage: LOOP"),
        (&["alpha", "beta"], "door-service-usage: LOOP"),
        (&["../alpha"], "door-loop: "),
        (&["alpha"], "registry-row: "),
    ] {
        let output = Command::new(service)
            .args(words)
            .env("USERPROFILE", profile.path())
            .env_remove("ENTER_LOOP_REGISTRY")
            .output()
            .expect("door service");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(
            text.lines().any(|line| line.starts_with(expected)),
            "{words:?}: {text}"
        );
    }
    assert!(listing(profile.path()).is_empty());
}

/// # Panics
/// Panics if the door service of a loop without a marker refuses for another reason, or
/// creates anything first.
/// ´test:integration:windows-door-service-creates-nothing-without-the-marker´
#[test]
fn windows_door_service_creates_nothing_without_the_marker() {
    let private = AccessPolicy::owner_only(Principal::current().expect("own identity"));
    for boundary in ["owner", "entry-service"] {
        if boundary == "entry-service" && installed() {
            continue;
        }
        let profile = tempfile::tempdir().expect("profile");
        let loops = profile.path().join(".config").join("loops");
        std::fs::create_dir_all(&loops).expect("configuration");
        let sockets = profile.path().join("sockets");
        std::fs::create_dir(&sockets).expect("socket folder");
        let held = Dir::open_root(&loops).expect("held configuration");
        let alpha = create_dir_with(&held, OsStr::new("alpha"), &private).expect("loop folder");
        for (folder, name, text) in [
            (
                &held,
                "registry.toml",
                format!(
                    "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", launch = \"work\", boundary = \"{boundary}\" }}]\n"
                ),
            ),
            (
                &alpha,
                "workers.toml",
                format!(
                    "retention = \"keep\"\nsocket_dir = '{}'\n",
                    sockets.display()
                ),
            ),
        ] {
            create_new_with(folder, OsStr::new(name), &private)
                .expect("configuration file")
                .write_all(text.as_bytes())
                .expect("configuration text");
        }
        drop((alpha, held));
        let before = listing(profile.path());
        let output = Command::new(env!("CARGO_BIN_EXE_superloop-lane-door-service"))
            .arg("alpha")
            .env("USERPROFILE", profile.path())
            .env("ProgramFiles", profile.path())
            // The host copies this value over the other one at every start.
            .env("ProgramW6432", profile.path())
            .env_remove("ENTER_LOOP_REGISTRY")
            .output()
            .expect("door service");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 refusal");
        assert!(
            text.lines()
                .any(|line| line.starts_with("identity-strength-insufficient: door-service ")),
            "{boundary}: {text}"
        );
        assert_eq!(listing(profile.path()), before, "{boundary}");
    }
}

/// # Panics
/// Panics if the proxy takes an operand of its Unix form for something else, or
/// leaves anything behind.
/// ´test:integration:windows-vendor-proxy-refuses-its-unix-operands-by-name´
#[test]
fn windows_vendor_proxy_refuses_its_unix_operands_by_name() {
    for option in [
        "--socket",
        "--group",
        "--owner-home",
        "--verified-socket-dir-fd",
        "--verified-runs-root-fd",
    ] {
        assert_refused(
            env!("CARGO_BIN_EXE_superloop-lane-vendor-proxy"),
            &["--loop", "alpha", "--run", "one", option, "7"],
            &format!("vendor-proxy {option}"),
            "a Unix socket below an inherited directory descriptor",
            false,
        );
    }
}

/// # Panics
/// Panics if help, version or a usage error changes on Windows.
/// ´test:integration:windows-lane-help-version-and-usage-answer´
#[test]
fn windows_lane_help_version_and_usage_answer() {
    let help = lane(&["--help"]);
    assert!(help.status.success(), "{help:?}");
    let text = String::from_utf8(help.stdout).expect("UTF-8 help");
    assert!(text.starts_with("usage: superloop-lane {"), "{text}");
    assert!(text.contains("|requests {publish-snapshot LOOP|"), "{text}");
    assert!(lane(&["--version"]).status.success());
    for words in [&[][..], &["unknown"], &["_unknown"]] {
        let output = lane(words);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let text = String::from_utf8(output.stderr).expect("UTF-8 usage");
        assert!(text.starts_with("usage: usage: superloop-lane "), "{text}");
        assert!(text.contains(" wall_seconds="), "{text}");
    }
}
