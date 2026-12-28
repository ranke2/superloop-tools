use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use super::{
    is_subagent_transcript, modified_nanos, modified_seconds, project_key, replace_file,
    state_component, user_root,
};

fn fixture(name: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("session-host-{name}-{}", std::process::id()));
    fs::create_dir_all(&directory).expect("fixture directory");
    directory
}

/// ´test:unit:modification-time-keeps-its-sign-and-hundred-nanosecond-steps´
#[test]
fn modification_time_keeps_its_sign_and_hundred_nanosecond_steps() {
    let directory = fixture("clock");
    let path = directory.join("rulebook");
    let file = File::create(&path).expect("rulebook");
    for (stamp, nanos, seconds) in [
        (
            UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700),
            1_700_000_000_123_456_700,
            1_700_000_000,
        ),
        (UNIX_EPOCH - Duration::from_millis(500), -500_000_000, -1),
    ] {
        file.set_modified(stamp).expect("set time");
        let metadata = fs::metadata(&path).expect("metadata");
        assert_eq!(modified_nanos(&metadata), Some(nanos));
        assert_eq!(modified_seconds(&metadata), Some(seconds));
    }
    drop(file);
    fs::remove_dir_all(directory).expect("cleanup");
}

/// ´test:unit:subagent-transcripts-are-recognized-by-directory´
#[test]
fn subagent_transcripts_are_recognized_by_directory() {
    assert!(is_subagent_transcript("/p/session/subagents/agent-1.jsonl"));
    assert!(is_subagent_transcript("/subagents/agent-1.jsonl"));
    assert!(!is_subagent_transcript("subagents/agent-1.jsonl"));
    assert!(!is_subagent_transcript("/p/my-subagents/agent-1.jsonl"));
    assert!(!is_subagent_transcript("/p/subagents"));
    assert_eq!(
        is_subagent_transcript(r"C:\p\session\subagents\agent-1.jsonl"),
        cfg!(windows)
    );
}

/// ´test:unit:damaged-store-is-an-error-and-not-an-absent-flag´
#[test]
fn damaged_store_is_an_error_and_not_an_absent_flag() {
    let directory = fixture("damaged");
    let store = directory.join("store");
    assert!(!crate::heartbeat_toggle::enabled(&store, &directory, None).expect("absent store"));
    fs::write(&store, b"file").expect("file in the place of the store");
    assert!(crate::heartbeat_toggle::enabled(&store, &directory, None).is_err());
    fs::remove_dir_all(directory).expect("cleanup");
}

/// ´test:unit:replacement-overwrites-an-existing-target´
#[test]
fn replacement_overwrites_an_existing_target() {
    let directory = fixture("replace");
    let (from, to) = (directory.join("from"), directory.join("to"));
    fs::write(&from, b"new").expect("source");
    fs::write(&to, b"old").expect("target");
    replace_file(&from, &to).expect("replacement");
    assert_eq!(fs::read(&to).expect("target"), b"new");
    assert!(!from.exists());
    fs::remove_dir_all(directory).expect("cleanup");
}

/// ´test:unit:unix-keys-and-identities-stay-byte-identical´
#[cfg(unix)]
#[test]
fn unix_keys_and_identities_stay_byte_identical() {
    use std::os::unix::ffi::OsStrExt as _;

    let overlong = format!("/{}", "x".repeat(400));
    for (root, key) in [
        ("", ""),
        ("/", "-"),
        ("/srv/work/project", "-srv-work-project"),
        ("/srv/a b/c.d.", "-srv-a b-c.d."),
        (r"/srv/C:\odd*name?", r"-srv-C:\odd*name?"),
        ("relative/path", "relative-path"),
        (overlong.as_str(), &overlong.replace('/', "-")),
    ] {
        assert_eq!(project_key(Path::new(root)).as_deref(), Ok(key));
    }
    let bytes = Path::new(std::ffi::OsStr::from_bytes(b"/srv/\xff"));
    assert_eq!(project_key(bytes).as_deref(), Ok("-srv-\u{fffd}"));
    for identity in ["", "a/b", r"a\b", "a:b", "trailing.", "ordinary id"] {
        assert_eq!(state_component(identity), Ok(identity));
    }
}

/// ´test:unit:unix-roots-come-from-the-shell-variables´
#[cfg(unix)]
#[test]
fn unix_roots_come_from_the_shell_variables() {
    assert_eq!(
        user_root().ok().map(PathBuf::into_os_string),
        std::env::var_os("HOME")
    );
    assert_eq!(
        super::working_root().ok().map(PathBuf::into_os_string),
        std::env::var("PWD").ok().map(Into::into)
    );
}

/// ´test:unit:windows-roots-come-from-the-host-and-not-from-shell-variables´
#[cfg(windows)]
#[test]
fn windows_roots_come_from_the_host_and_not_from_shell_variables() {
    const MARKER: &str = "SUPERLOOP_TEST_WINDOWS_ROOTS";
    if std::env::var_os(MARKER).is_some() {
        assert!(user_root().expect("profile directory").is_absolute());
        assert_ne!(user_root(), Ok(PathBuf::from("/fictional/home")));
        assert_eq!(
            super::working_root().ok(),
            std::env::current_dir().ok(),
            "PWD must not be read"
        );
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "host::tests::windows_roots_come_from_the_host_and_not_from_shell_variables",
        ])
        .env(MARKER, "1")
        .env("HOME", "/fictional/home")
        .env("PWD", "/fictional/work")
        .output()
        .expect("child test");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
}

/// ´test:unit:windows-spellings-of-one-directory-share-one-key´
#[cfg(windows)]
#[test]
fn windows_spellings_of_one_directory_share_one_key() {
    let directory = fixture("Spelling");
    let project = directory.join("Project Folder");
    fs::create_dir_all(project.join(".git")).expect("repository");
    fs::write(project.join(".git/HEAD"), b"ref").expect("head");
    let nested = project.join("Nested");
    fs::create_dir_all(&nested).expect("nested directory");

    let stored = super::resolved(&nested).expect("stored spelling");
    let text = stored.to_str().expect("Unicode fixture").to_owned();
    assert!(!text.starts_with(r"\\?\"));
    let key = project_key(&super::resolved(&project).expect("project")).expect("key");
    assert!(key.ends_with("-Project Folder"));
    assert!(!key.contains(['\\', '/', ':']));

    let upper_boundary = PathBuf::from(directory.to_str().expect("Unicode").to_uppercase());
    for spelling in [
        text.to_lowercase(),
        text.to_uppercase(),
        text.replace('\\', "/"),
        format!(r"\\?\{text}"),
    ] {
        let root =
            crate::project_root::project_root(Path::new(&spelling), Some(upper_boundary.as_path()));
        assert_eq!(
            project_key(&root).as_deref(),
            Ok(key.as_str()),
            "{spelling}"
        );
    }
    assert_eq!(
        crate::project_root::project_root(&nested, Some(&PathBuf::from(text.to_uppercase()))),
        stored,
        "the boundary excludes the repository in every spelling"
    );
    fs::remove_dir_all(directory).expect("cleanup");
}

/// ´test:unit:windows-verbatim-prefixes-become-ordinary-paths´
#[cfg(windows)]
#[test]
fn windows_verbatim_prefixes_become_ordinary_paths() {
    for (verbatim, plain) in [
        (r"\\?\C:\", r"C:\"),
        (r"\\?\C:\work\project", r"C:\work\project"),
        (r"\\?\UNC\host\share\project", r"\\host\share\project"),
        (r"C:\work", r"C:\work"),
    ] {
        assert_eq!(
            super::without_verbatim_prefix(Path::new(verbatim)).as_os_str(),
            plain
        );
    }
}

/// ´test:unit:windows-refuses-unrepresentable-keys-and-identities´
#[cfg(windows)]
#[test]
fn windows_refuses_unrepresentable_keys_and_identities() {
    use super::{HostRefusal, MAX_IDENTITY_UNITS, MAX_KEY_UNITS};
    use std::os::windows::ffi::OsStringExt as _;

    assert_eq!(
        project_key(Path::new("relative/path:x")).as_deref(),
        Ok("relative-path-x")
    );
    assert!(super::folds(':') && super::folds('\\') && !super::folds('-'));
    let unpaired = PathBuf::from(std::ffi::OsString::from_wide(&[0x61, 0xd800]));
    for root in [
        PathBuf::from("x".repeat(MAX_KEY_UNITS + 1)),
        PathBuf::from("trailing."),
        PathBuf::from("/c/work/project"),
        PathBuf::from(r"\work\project"),
        PathBuf::from("C:work"),
        unpaired,
    ] {
        assert_eq!(
            project_key(&root),
            Err(HostRefusal::ProjectKeyUnrepresentable),
            "{}",
            root.display()
        );
    }
    let directory = fixture("unresolvable");
    let unresolvable = directory.join("a?b");
    let error = super::resolved(&unresolvable).expect_err("forbidden name");
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        project_key(&unresolvable),
        Err(HostRefusal::ProjectKeyUnrepresentable)
    );
    fs::remove_dir_all(directory).expect("cleanup");
    assert!(project_key(Path::new(&"x".repeat(MAX_KEY_UNITS))).is_ok());

    for identity in ["a/b", r"..\b", "a:b", "a*b", "a\0b", "..", "a ", "a."] {
        assert_eq!(
            state_component(identity),
            Err(HostRefusal::NameNotRepresentable),
            "{identity:?}"
        );
    }
    let longest = "x".repeat(MAX_IDENTITY_UNITS);
    assert_eq!(state_component(&longest), Ok(longest.as_str()));
    assert!(state_component(&format!("{longest}x")).is_err());
}

/// ´test:unit:windows-replacement-outlasts-a-brief-foreign-handle´
#[cfg(windows)]
#[test]
fn windows_replacement_outlasts_a_brief_foreign_handle() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let directory = fixture("held");
    let (from, to) = (directory.join("from"), directory.join("to"));
    fs::write(&from, b"new").expect("source");
    fs::write(&to, b"old").expect("target");
    let exclusive = || {
        File::options()
            .read(true)
            .share_mode(0)
            .open(&to)
            .expect("exclusive handle")
    };

    let held = exclusive();
    let began = std::time::Instant::now();
    assert!(replace_file(&from, &to).is_err());
    assert!(began.elapsed() >= Duration::from_millis(1275));
    drop(held);
    assert_eq!(fs::read(&to).expect("target"), b"old");
    assert_eq!(fs::read(&from).expect("source"), b"new");

    let held = exclusive();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(held);
    });
    replace_file(&from, &to).expect("replacement after release");
    release.join().expect("release thread");
    assert_eq!(fs::read(&to).expect("target"), b"new");
    fs::remove_dir_all(directory).expect("cleanup");
}

/// The hold ends at the last retry, without a clock in the test.
/// ´test:unit:windows-replacement-outlasts-a-hold-until-the-last-retry´
#[cfg(windows)]
#[test]
fn windows_replacement_outlasts_a_hold_until_the_last_retry() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let directory = fixture("held-long");
    let (from, to) = (directory.join("from"), directory.join("to"));
    fs::write(&from, b"new").expect("source");
    fs::write(&to, b"old").expect("target");
    let held = File::options()
        .read(true)
        .share_mode(0)
        .open(&to)
        .expect("exclusive handle");
    let held = std::cell::RefCell::new(Some(held));
    let tries = std::cell::Cell::new(0);
    super::outlasting_foreign_handles(|| {
        tries.set(tries.get() + 1);
        if tries.get() == 9 {
            held.take();
        }
        fs::rename(&from, &to)
    })
    .expect("replacement at the last retry");
    assert_eq!(tries.get(), 9);
    assert_eq!(fs::read(&to).expect("target"), b"new");
    fs::remove_dir_all(directory).expect("cleanup");
}

/// ´test:unit:windows-missing-directory-stays-below-its-boundary´
#[cfg(windows)]
#[test]
fn windows_missing_directory_stays_below_its_boundary() {
    let boundary = fixture("Missing");
    fs::create_dir_all(boundary.join(".git")).expect("repository");
    fs::write(boundary.join(".git/HEAD"), b"ref").expect("head");
    let stored = super::resolved(&boundary).expect("stored spelling");
    let upper = PathBuf::from(boundary.to_str().expect("Unicode").to_uppercase());
    let missing = |rest: &str| PathBuf::from(format!(r"{}\{rest}", upper.display()));
    assert_eq!(
        super::resolved(&missing("a:b"))
            .expect("missing stream")
            .as_os_str(),
        format!(r"{}\a:b", stored.display()).as_str(),
        "a colon in the missing rest does not replace the path"
    );
    for rest in ["gone", r"gone\nested"] {
        assert_eq!(
            crate::project_root::project_root(&missing(rest), None),
            stored,
            "without a boundary the repository is found"
        );
    }
    assert_eq!(
        crate::project_root::project_root(&missing(r"gone\nested"), Some(&boundary)),
        stored.join("gone").join("nested")
    );
    fs::remove_dir_all(boundary).expect("cleanup");
}

/// ´test:unit:windows-refused-project-key-is-named-by-both-toggles´
#[cfg(windows)]
#[test]
fn windows_refused_project_key_is_named_by_both_toggles() {
    use super::HostRefusal::ProjectKeyUnrepresentable;
    use crate::heartbeat_toggle::{self, ToggleCommand as Heartbeat};
    use crate::orchestrator_toggle::{self, ToggleCommand as Orchestrator};
    use crate::{Harness::Claude, ToggleError};

    let directory = fixture("refused-toggle");
    let store = directory.join("store");
    let cwd = Path::new("/c/work/project");
    let refused = Err(ToggleError::Host(ProjectKeyUnrepresentable));
    for command in [Heartbeat::On, Heartbeat::Off, Heartbeat::Status] {
        assert_eq!(
            heartbeat_toggle::execute_at(command, &store, Claude, cwd),
            refused
        );
    }
    for command in [Orchestrator::On, Orchestrator::Off] {
        assert_eq!(
            orchestrator_toggle::execute_at(command, false, Claude, &store, cwd),
            refused
        );
    }
    assert!(!store.exists(), "a refusal leaves no store behind");
    assert_eq!(
        ToggleError::from(ProjectKeyUnrepresentable).to_string(),
        "project-key-unrepresentable"
    );

    let global = store.join("orchestrator-disabled-GLOBAL");
    let status = || {
        let bytes =
            orchestrator_toggle::execute_at(Orchestrator::Status, false, Claude, &store, cwd)
                .expect("status");
        String::from_utf8(bytes).expect("Unicode status")
    };
    orchestrator_toggle::execute_at(Orchestrator::Off, true, Claude, &store, cwd)
        .expect("global off");
    assert!(global.exists());
    assert!(status().contains("global: off\nproject: project-key-unrepresentable\n"));
    orchestrator_toggle::execute_at(Orchestrator::On, true, Claude, &store, cwd)
        .expect("global on");
    assert!(!global.exists());
    let text = status();
    assert!(text.starts_with("OFF [claude]"));
    assert!(text.contains("global: on\nproject: project-key-unrepresentable\n"));
    fs::remove_dir_all(directory).expect("cleanup");
}

/// ´test:unit:windows-refused-project-key-is-logged-by-the-wakeup-check´
#[cfg(windows)]
#[test]
fn windows_refused_project_key_is_logged_by_the_wakeup_check() {
    let store = fixture("refused-wakeup");
    assert_eq!(
        crate::pre_tool::schedule_wakeup(&store, "session", "/c/work/project", None),
        crate::pre_tool::ScheduleDecision::Allow
    );
    let log = fs::read_to_string(store.join("orchestrator.log")).expect("log");
    assert_eq!(log.matches("project-key-unrepresentable").count(), 1);
    fs::remove_dir_all(store).expect("cleanup");
}

/// ´test:unit:windows-stale-marker-is-consumed-despite-a-brief-foreign-handle´
#[cfg(windows)]
#[test]
fn windows_stale_marker_is_consumed_despite_a_brief_foreign_handle() {
    use std::os::windows::fs::OpenOptionsExt as _;

    const FILE_SHARE_READ: u32 = 1;
    let store = fixture("held-marker");
    let home = user_root().ok();
    let root = crate::project_root::project_root(&store, home.as_deref());
    let flag = crate::heartbeat_toggle::flag_path(&store, &root).expect("flag path");
    fs::write(flag, b"").expect("flag");
    let marker = store.join("guard-prompt-session");
    fs::write(&marker, b"2000-01-01T00:00:00Z").expect("stale marker");
    let held = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&marker)
        .expect("handle without delete sharing");
    assert!(fs::remove_file(&marker).is_err());
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(held);
    });
    assert_eq!(
        crate::pre_tool::schedule_wakeup(
            &store,
            "session",
            store.to_str().expect("Unicode store"),
            home.as_deref()
        ),
        crate::pre_tool::ScheduleDecision::Refuse
    );
    release.join().expect("release thread");
    assert!(!marker.exists());
    fs::remove_dir_all(store).expect("cleanup");
}
