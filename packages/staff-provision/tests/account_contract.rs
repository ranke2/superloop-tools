use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::process::Command;

/// ´test:integration:account-check-pins-first-contact-without-writing-trust´
#[cfg(unix)]
#[test]
fn account_check_pins_first_contact_without_writing_trust() {
    let fixture = tempfile::tempdir().expect("fixture");
    let home = fixture.path().join("home");
    fs::create_dir(&home).expect("home");
    let hosts = home.join("known_hosts");
    fs::write(&hosts, "fixture pinned-host-key\n").expect("pinned hosts");
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o400)).expect("read-only hosts");
    let before = fs::metadata(&hosts).expect("metadata");
    let bin = fixture.path().join("bin");
    fs::create_dir(&bin).expect("bin");
    let ssh = bin.join("ssh");
    fs::write(
        &ssh,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CALL\"\nexit 255\n",
    )
    .expect("ssh fixture");
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).expect("executable");
    let call = fixture.path().join("call");
    let output = Command::new(env!("CARGO_BIN_EXE_account"))
        .args(["check", "--server", "fixture", "alpha"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", &bin)
        .env("SUPERLOOP_ACCOUNT_KNOWN_HOSTS", &hosts)
        .env("CALL", &call)
        .output()
        .expect("account check");
    assert!(
        !output.status.success(),
        "failed first contact must remain a failure"
    );
    let argv = fs::read_to_string(call).expect("SSH invoked");
    for option in [
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "ControlMaster=no",
        "ControlPath=none",
        "GlobalKnownHostsFile=/dev/null",
        "PermitLocalCommand=no",
        "KnownHostsCommand=none",
    ] {
        assert!(
            argv.lines().any(|line| line == option),
            "missing {option}: {argv}"
        );
    }
    assert!(
        argv.lines()
            .any(|line| line == format!("UserKnownHostsFile={}", hosts.display()))
    );
    let after = fs::metadata(&hosts).expect("metadata");
    assert_eq!(
        (
            before.ino(),
            before.mode(),
            before.mtime(),
            before.mtime_nsec()
        ),
        (after.ino(), after.mode(), after.mtime(), after.mtime_nsec())
    );
    assert_eq!(
        fs::read(&hosts).expect("hosts"),
        b"fixture pinned-host-key\n"
    );
    assert!(!home.join(".ssh").exists());
}

/// The built binary with one operation and a fixture profile. The binary finds the
/// host's own OpenSSH programs, so each test here ends before one is started.
#[cfg(windows)]
fn account(arguments: &[&str], profile: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_account"));
    command.args(arguments).env("USERPROFILE", profile);
    command
}

/// ´test:integration:windows-check-without-usable-host-keys-starts-no-client´
#[cfg(windows)]
#[test]
fn windows_check_without_usable_host_keys_starts_no_client() {
    let fixture = tempfile::tempdir().expect("fixture");
    let variable = fixture.path().join("${NAME}");
    fs::write(&variable, "fixture pinned-host-key\n").expect("pinned hosts");
    for (hosts, status, detail) in [
        (
            fixture.path().join("missing"),
            1,
            "SUPERLOOP_ACCOUNT_KNOWN_HOSTS must name an existing absolute pinned host-key file",
        ),
        (
            variable,
            2,
            "host-unsupported: account requires OpenSSH option paths without `${`",
        ),
    ] {
        let output = account(&["check", "--server", "fixture", "alpha"], fixture.path())
            .env("SUPERLOOP_ACCOUNT_KNOWN_HOSTS", &hosts)
            .output()
            .expect("account check");
        assert_eq!(output.status.code(), Some(status));
        let diagnostic = String::from_utf8(output.stderr).expect("UTF-8 diagnostic");
        assert!(diagnostic.contains(detail), "{diagnostic}");
    }
    assert!(!fixture.path().join(".ssh").exists());
}

/// Key generation against a fixture profile, with `HOME` naming another directory.
#[cfg(windows)]
fn keygen(profile: &std::path::Path, home: &std::path::Path) -> Command {
    let mut command = account(&["keygen", "--loop", "example-loop"], profile);
    command
        .env("HOME", home)
        .env("LOOP_KEYGEN_COORDINATOR", "Example Coordinator")
        .env("LOOP_KEYGEN_CLIENT_CONFIG", profile.join("ssh_config"))
        .env("LOOP_KEYGEN_SSH_RECORDS", "")
        .env("LOOP_KEYGEN_ROUTES", "");
    command
}

/// The next check after the generator, the directory of the routes file, refuses, so
/// the diagnostic shows whether the generator was found. The fixture that `SystemRoot`
/// names holds no program.
/// ´test:integration:windows-keygen-finds-the-generator-without-the-environment´
#[cfg(windows)]
#[test]
fn windows_keygen_finds_the_generator_without_the_environment() {
    let generator = superloop_cli_common::platform::process::system_directory()
        .expect("system directory")
        .join(r"OpenSSH\ssh-keygen.exe");
    let (status, class) = if generator.is_file() {
        (1, "command_failure")
    } else {
        (2, "host-unsupported")
    };
    let fixture = tempfile::tempdir().expect("fixture");
    let output = keygen(fixture.path(), fixture.path())
        .env("SystemRoot", fixture.path())
        .env(
            "LOOP_KEYGEN_CLIENT_CONFIG",
            fixture.path().join("missing").join("ssh_config"),
        )
        .env(
            "LOOP_KEYGEN_SSH_RECORDS",
            "node-worker\texample-loop\tC:/keys/example-loop-codex_ed25519",
        )
        .env(
            "LOOP_KEYGEN_ROUTES",
            "node-worker\t192.0.2.1\t22\tssh-ed25519 AAAA node",
        )
        .output()
        .expect("account keygen");
    let diagnostic = String::from_utf8(output.stderr).expect("UTF-8 diagnostic");
    assert_eq!(output.status.code(), Some(status), "{diagnostic}");
    assert!(
        diagnostic.starts_with(&format!("account keygen: {class}: ")),
        "{diagnostic}"
    );
    let entries = fs::read_dir(fixture.path()).expect("fixture profile");
    assert_eq!(entries.count(), 0);
}

/// ´test:integration:windows-keygen-default-directory-is-the-profile-not-home´
#[cfg(windows)]
#[test]
fn windows_keygen_default_directory_is_the_profile_not_home() {
    let fixture = tempfile::tempdir().expect("fixture");
    let profile = fixture.path().join("profile");
    let home = fixture.path().join("home");
    fs::create_dir_all(profile.join(".ssh")).expect("profile");
    fs::create_dir(&home).expect("home");
    fs::write(profile.join(".ssh").join("example-loop_ed25519"), "kept\n").expect("existing key");
    let output = keygen(&profile, &home).output().expect("account keygen");
    assert_eq!(output.status.code(), Some(3));
    let diagnostic = String::from_utf8(output.stderr).expect("UTF-8 diagnostic");
    assert!(diagnostic.contains("path_exists"), "{diagnostic}");
    assert!(
        diagnostic.contains(profile.to_str().expect("UTF-8 fixture path")),
        "{diagnostic}"
    );
}
