use crate::cursor::{self, Guard};
use crate::{host, ssh};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};
use superloop_cli_common::platform::access::{AccessError, AccessPolicy, verify_exact};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, change_stamp, identity};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::process::system_directory;
use superloop_cli_common::platform::publish::PublishError;

fn shell(words: &[&str]) -> Command {
    let interpreter = system_directory().unwrap().join("cmd.exe");
    let mut command = Command::new(interpreter);
    command.args(["/d", "/c"]).args(words);
    command
}

/// ´test:unit:windows-bounded-child-keeps-status-and-both-streams´
#[test]
fn windows_bounded_child_keeps_status_and_both_streams() {
    let output = ssh::bounded(
        &shell(&["echo", "out&echo", "err", "1>&2&exit", "7"]),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "out");
    assert_eq!(String::from_utf8_lossy(&output.stderr).trim(), "err");
}

/// ´test:unit:windows-bounded-child-drains-more-than-one-pipe-buffer´
#[test]
fn windows_bounded_child_drains_more_than_one_pipe_buffer() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("reply");
    let bytes = vec![b'x'; 1_048_576];
    fs::write(&path, &bytes).unwrap();
    let output = ssh::bounded(
        &shell(&["type", path.to_str().unwrap()]),
        Duration::from_secs(60),
    )
    .unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(output.stdout, bytes);
}

/// The shell's own child keeps both streams open after the shell is ended.
///
/// ´test:unit:windows-bounded-child-expires-as-124-despite-an-open-descendant´
#[test]
fn windows_bounded_child_expires_as_124_despite_an_open_descendant() {
    let started = Instant::now();
    let output = ssh::bounded(
        &shell(&["ping", "-n", "30", "127.0.0.1"]),
        Duration::from_millis(200),
    )
    .unwrap();
    assert_eq!(output.status.code(), Some(124));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert!(started.elapsed() < Duration::from_secs(20));
}

/// The descendant alone holds the file, which the host keeps until it ends.
///
/// ´test:unit:windows-expiry-ends-the-descendants-of-the-child´
#[test]
fn windows_expiry_ends_the_descendants_of_the_child() {
    let root = tempfile::tempdir().unwrap();
    let held = root.path().join("held");
    let output = ssh::bounded(
        &shell(&["ping", "-n", "60", "127.0.0.1", ">", held.to_str().unwrap()]),
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(output.status.code(), Some(124));
    assert!(held.exists(), "the descendant never started");
    fs::remove_file(&held).expect("a descendant outlived the return");
}

/// The descendant would keep the file and the standard error open for a minute.
///
/// ´test:unit:windows-exit-of-the-child-ends-a-descendant-that-stays´
#[test]
fn windows_exit_of_the_child_ends_a_descendant_that_stays() {
    let root = tempfile::tempdir().unwrap();
    let held = root.path().join("held");
    let line = ["start", "/b", "ping", "-n", "60", "127.0.0.1", ">"];
    let mut command = shell(&line);
    command.arg(&held);
    let output = ssh::bounded(&command, Duration::from_secs(30)).unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    fs::remove_file(&held).expect("a descendant outlived the return");
}

/// ´test:unit:windows-bounded-start-takes-no-program-by-search´
#[test]
fn windows_bounded_start_takes_no_program_by_search() {
    let error = ssh::bounded(&Command::new("ssh"), Duration::from_secs(60)).unwrap_err();
    assert!(error.to_string().contains("is not absolute"), "{error}");
}

/// ´test:unit:windows-known-hosts-operand-keeps-drive-paths-whole´
#[test]
fn windows_known_hosts_operand_keeps_drive_paths_whole() {
    assert_eq!(
        ssh::known_hosts_operand(Path::new(r"C:\Example User\100%\keys")).unwrap(),
        "\"C:/Example User/100%%/keys\""
    );
    for path in [
        r"\\server\share\keys",
        r"\\?\C:\keys",
        r"\\.\pipe\keys",
        r"C:\${KEYS}\keys",
    ] {
        let error = ssh::known_hosts_operand(Path::new(path)).unwrap_err();
        assert!(crate::host::refused(&error), "{path}");
        assert!(error.to_string().starts_with("name-not-representable: "));
    }
}

/// ´test:unit:windows-client-is-the-system-one-or-refuses´
#[test]
fn windows_client_is_the_system_one_or_refuses() {
    let root = tempfile::tempdir().unwrap();
    for absent in [Path::new("System32"), root.path()] {
        let error = ssh::system_client(absent).unwrap_err();
        assert!(crate::host::refused(&error), "{error}");
        assert!(error.to_string().starts_with("host-unsupported: "));
    }
    let program = root.path().join(r"OpenSSH\ssh.exe");
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    fs::write(&program, "").unwrap();
    assert_eq!(ssh::system_client(root.path()).unwrap(), program);
}

/// ´test:unit:windows-transport-names-only-the-pinned-keys´
#[test]
fn windows_transport_names_only_the_pinned_keys() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let keys = root.path().join("client keys");
    fs::write(&config, "Host alpha-steward\n").unwrap();
    fs::write(&keys, "fixture host key\n").unwrap();
    let pinned = format!(
        "UserKnownHostsFile={}",
        ssh::known_hosts_operand(&keys).unwrap()
    );
    let transport =
        ssh::Transport::new(Some(config), &keys, &["alpha-steward".to_owned()]).unwrap();
    let command = transport.command("alpha-steward").unwrap();
    let program = Path::new(command.get_program());
    assert!(program.is_absolute(), "{}", program.display());
    assert!(program.starts_with(system_directory().unwrap()));
    assert!(program.ends_with(r"OpenSSH\ssh.exe"));
    for option in [
        pinned.as_str(),
        "GlobalKnownHostsFile=NUL",
        "StrictHostKeyChecking=yes",
        "KnownHostsCommand=none",
    ] {
        assert!(command.get_args().any(|word| word == option), "{option}");
    }
}

/// ´test:unit:windows-cursor-lock-and-new-directories-belong-to-the-owner-alone´
#[test]
fn windows_cursor_lock_and_new_directories_belong_to_the_owner_alone() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("new").join("state");
    let guard = Guard::acquire(&state, "alpha").unwrap();
    cursor::save(&guard, &state.join("cursor-alpha"), b"saved").unwrap();
    let policy = AccessPolicy::owner_only(Principal::current().unwrap());
    let above = Dir::open_root(root.path()).unwrap();
    for created in ["new", r"new\state"] {
        let created = above.open_dir(created.as_ref(), Access::Read).unwrap();
        verify_exact(created.as_handle(), &policy.clone().for_subtree()).unwrap();
    }
    for created in [r"new\state\cursor-alpha", r"new\state\.cursor-alpha.lock"] {
        let created = above.open_file(created.as_ref(), Access::Read).unwrap();
        verify_exact(created.as_handle(), &policy).unwrap();
    }
}

/// ´test:unit:windows-second-advancing-caller-fails-until-the-first-ends´
#[test]
fn windows_second_advancing_caller_fails_until_the_first_ends() {
    let root = tempfile::tempdir().unwrap();
    let first = Guard::acquire(root.path(), "alpha").unwrap();
    Guard::acquire(root.path(), "beta").unwrap();
    let error = Guard::acquire(root.path(), "alpha").err().unwrap();
    assert!(!host::refused(&error));
    assert!(error.to_string().starts_with("cursor lock "), "{error}");
    drop(first);
    assert!(root.path().join(".cursor-alpha.lock").exists());
    Guard::acquire(root.path(), "alpha").unwrap();
}

/// ´test:unit:windows-server-names-that-share-a-file-refuse´
#[test]
fn windows_server_names_that_share_a_file_refuse() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let refused = |error: std::io::Error, text: &str| {
        assert!(host::refused(&error), "{error}");
        let message = error.to_string();
        assert!(message.starts_with("name-not-representable: "), "{message}");
        assert!(message.contains(text), "{message}");
    };
    refused(
        Guard::acquire(&state, "alpha.").err().unwrap(),
        "cursor-alpha.",
    );
    assert!(!state.exists());
    refused(
        cursor::read(&state.join("cursor-alpha."), None).unwrap_err(),
        "cursor-alpha.",
    );

    let saved = state.join("cursor-alpha");
    let guard = Guard::acquire(&state, "alpha").unwrap();
    cursor::save(&guard, &saved, b"saved").unwrap();
    drop(guard);
    refused(
        Guard::acquire(&state, "Alpha").err().unwrap(),
        "only by case",
    );
    refused(
        cursor::read(&state.join("cursor-Alpha"), None).unwrap_err(),
        "only by case",
    );
    assert_eq!(fs::read(&saved).unwrap(), b"saved");
    Guard::acquire(&state, "alpha").unwrap();
}

/// ´test:unit:windows-state-directory-without-the-required-place-refuses´
#[test]
fn windows_state_directory_without_the_required_place_refuses() {
    for state in [r"\\server.invalid\share\state", r"\\.\pipe\state"] {
        let error = Guard::acquire(Path::new(state), "alpha").err().unwrap();
        assert!(host::refused(&error), "{error}");
        assert!(error.to_string().contains("on a local drive"), "{error}");
    }

    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let link = root.path().join("link");
    fs::create_dir(&target).unwrap();
    let made = shell(&["mklink", "/J"])
        .args([&link, &target])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    for state in [link.clone(), link.join("state")] {
        let error = Guard::acquire(&state, "alpha").err().unwrap();
        assert!(host::refused(&error), "{error}");
        assert!(error.to_string().contains("without links"), "{error}");
    }
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);

    // A bare inspection needs the place only for a cursor that it reads.
    let cursor = link.join("cursor-alpha");
    assert_eq!(cursor::read(&cursor, None).unwrap(), None);
    fs::write(target.join("cursor-alpha"), "saved").unwrap();
    let error = cursor::read(&cursor, None).unwrap_err();
    assert!(host::refused(&error), "{error}");
    let text = "host-unsupported: transcript requires a state directory without links";
    assert!(error.to_string().starts_with(text), "{error}");
}

/// ´test:unit:windows-every-read-takes-only-a-filled-regular-cursor´
#[test]
fn windows_every_read_takes_only_a_filled_regular_cursor() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cursor-alpha");
    let guard = Guard::acquire(root.path(), "alpha").unwrap();
    for guard in [None, Some(&guard)] {
        assert_eq!(cursor::read(&path, guard).unwrap(), None);
        fs::write(&path, "").unwrap();
        let error = cursor::read(&path, guard).unwrap_err();
        assert!(error.to_string().starts_with("empty cursor: "), "{error}");
        fs::write(&path, "saved").unwrap();
        let bytes = cursor::read(&path, guard).unwrap();
        assert_eq!(bytes.as_deref(), Some(b"saved".as_slice()));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let error = cursor::read(&path, guard).unwrap_err();
        assert!(!host::refused(&error), "{error}");
        fs::remove_dir(&path).unwrap();
    }
    fs::create_dir(&path).unwrap();
    cursor::save(&guard, &path, b"saved").unwrap_err();
    assert!(path.is_dir());
}

/// An aged access time shows an update that the host's resolution would hide.
///
/// ´test:unit:windows-every-read-leaves-the-cursor-as-it-was´
#[test]
fn windows_every_read_leaves_the_cursor_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cursor-alpha");
    let guard = Guard::acquire(root.path(), "alpha").unwrap();
    cursor::save(&guard, &path, b"saved").unwrap();
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_accessed(past))
        .unwrap();
    let metadata = || {
        let held = Dir::open_root_with(root.path(), Access::Traverse).unwrap();
        let file = held
            .open_file("cursor-alpha".as_ref(), Access::Traverse)
            .unwrap();
        let accessed = file.metadata().unwrap().accessed().unwrap();
        (accessed, change_stamp(file.as_handle()).unwrap())
    };
    let before = metadata();
    assert_eq!(before.0, past);
    for guard in [None, Some(&guard)] {
        let bytes = cursor::read(&path, guard).unwrap();
        assert_eq!(bytes.as_deref(), Some(b"saved".as_slice()));
        assert_eq!(metadata(), before);
    }
}

/// The rule lets the owner read the file and not write its attributes.
///
/// ´test:unit:windows-read-without-the-preserving-right-refuses´
#[test]
fn windows_read_without_the_preserving_right_refuses() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cursor-alpha");
    fs::write(&path, "saved").unwrap();
    let limited = shell(&["icacls"])
        .arg(&path)
        .args(["/inheritance:r", "/grant", "*S-1-3-4:(R)"])
        .output()
        .unwrap();
    assert!(limited.status.success(), "{limited:?}");
    assert_eq!(fs::read(&path).unwrap(), b"saved");
    let guard = Guard::acquire(root.path(), "alpha").unwrap();
    for guard in [None, Some(&guard)] {
        let error = cursor::read(&path, guard).unwrap_err();
        assert!(host::refused(&error), "{error}");
        let text = "host-unsupported: transcript requires cursor reads that preserve access time: ";
        assert!(error.to_string().starts_with(text), "{error}");
    }
}

/// A directory that is not empty supplies a host error without a denied right.
///
/// ´test:unit:windows-read-failure-without-a-denied-right-is-no-refusal´
#[test]
fn windows_read_failure_without_a_denied_right_is_no_refusal() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("full").join("entry")).unwrap();
    let held = Dir::open_root(root.path()).unwrap();
    let cause = held.remove("full".as_ref(), Kind::Directory).unwrap_err();
    assert!(matches!(cause, DirError::System(_)), "{cause}");
    let error = cursor::read_failure(Path::new("cursor-alpha"), &cause);
    assert!(!host::refused(&error), "{error}");
    let text = error.to_string();
    assert!(text.starts_with("cursor cursor-alpha: "), "{text}");
}

/// ´test:unit:windows-save-replaces-a-changed-cursor-and-keeps-an-equal-one´
#[test]
fn windows_save_replaces_a_changed_cursor_and_keeps_an_equal_one() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cursor-alpha");
    let staged = root.path().join(".cursor-alpha.next");
    let guard = Guard::acquire(root.path(), "alpha").unwrap();
    // An ended predecessor can leave its staged file.
    fs::write(&staged, "interrupted").unwrap();
    cursor::save(&guard, &path, b"first").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"first");
    assert!(!staged.exists());

    // The open file keeps its number from being used again.
    let first = fs::File::open(&path).unwrap();
    let same_file = || {
        let present = fs::File::open(&path).unwrap();
        identity(present.as_handle()).unwrap() == identity(first.as_handle()).unwrap()
    };
    cursor::save(&guard, &path, b"first").unwrap();
    assert!(same_file());
    cursor::save(&guard, &path, b"second").unwrap();
    assert!(!same_file());
    assert_eq!(fs::read(&path).unwrap(), b"second");
}

/// ´test:unit:windows-failed-save-keeps-the-old-cursor-and-no-staged-file´
#[test]
fn windows_failed_save_keeps_the_old_cursor_and_no_staged_file() {
    /// Reading and writing are shared, deletion is not.
    const SHARE_READ_AND_WRITE: u32 = 3;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cursor-alpha");
    let guard = Guard::acquire(root.path(), "alpha").unwrap();
    cursor::save(&guard, &path, b"first").unwrap();
    let holder = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_AND_WRITE)
        .open(&path)
        .unwrap();
    let error = cursor::save(&guard, &path, b"second").unwrap_err();
    assert!(error.to_string().starts_with("cursor "), "{error}");
    assert_eq!(fs::read(&path).unwrap(), b"first");
    let staged = fs::read_dir(root.path())
        .unwrap()
        .any(|entry| entry.unwrap().path().extension() == Some(OsStr::new("next")));
    assert!(!staged);
    drop(holder);
    cursor::save(&guard, &path, b"second").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"second");
}

fn mismatch() -> AccessError {
    AccessError::Mismatch {
        expected: "one rule".into(),
        found: "another".into(),
    }
}

/// ´test:unit:windows-unfit-storage-and-foreign-access-rules-refuse´
#[test]
fn windows_unfit_storage_and_foreign_access_rules_refuse() {
    let rule = "access-policy-mismatch: expected one rule, found another";
    for (error, text) in [
        (
            cursor::refusal(
                "transcript",
                &DirError::StorageUnsupported("exFAT".into()).into(),
            ),
            "host-unsupported: transcript requires \
             a state directory on local NTFS storage, found exFAT",
        ),
        (cursor::refusal("transcript", &mismatch()), rule),
        (
            cursor::save_failure("cursor".into(), &PublishError::Access(mismatch())),
            rule,
        ),
    ] {
        assert!(host::refused(&error), "{error}");
        assert_eq!(error.to_string(), text);
    }
    let busy = PublishError::Busy { attempts: 1 };
    let error = cursor::save_failure("cursor alpha".into(), &busy);
    assert!(!host::refused(&error));
    assert!(error.to_string().starts_with("cursor alpha: "), "{error}");
}

/// ´test:unit:windows-new-object-with-a-foreign-rule-is-withdrawn´
#[test]
fn windows_new_object_with_a_foreign_rule_is_withdrawn() {
    let root = tempfile::tempdir().unwrap();
    let parent = Dir::open_root(root.path()).unwrap();
    let lock = root.path().join("lock");
    let state = root.path().join("state");
    fs::write(&lock, "").unwrap();
    fs::create_dir(&state).unwrap();

    let taken = DirError::AlreadyExists.into();
    let error = cursor::withdraw(&parent, "lock".as_ref(), Kind::File, taken);
    assert!(matches!(error, AccessError::Dir(DirError::AlreadyExists)));
    assert!(lock.exists());
    let error = cursor::withdraw(&parent, "lock".as_ref(), Kind::File, mismatch());
    assert_eq!(error.to_string(), mismatch().to_string());
    assert!(!lock.exists());

    let filled = state.join("entry");
    fs::write(&filled, "").unwrap();
    let error = cursor::withdraw(&parent, "state".as_ref(), Kind::Directory, mismatch());
    assert!(error.to_string().contains("state remains: "), "{error}");
    assert!(host::refused(&cursor::refusal("transcript", &error)));
    fs::remove_file(&filled).unwrap();
    let error = cursor::withdraw(&parent, "state".as_ref(), Kind::Directory, mismatch());
    assert_eq!(error.to_string(), mismatch().to_string());
    assert!(!state.exists());
}
