use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

///
/// # Panics
/// Panics only if fixture setup fails or the client omits the expected diagnostic.
/// ´test:integration:configuration-failures-name-the-resolved-input´
#[test]
fn configuration_failures_name_the_resolved_input() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let keys = root.path().join("keys");
    fs::write(&config, "Host alpha-loop\n").unwrap();
    fs::write(&keys, "fixture\n").unwrap();
    for (nodes, path, expected) in [
        ("alpha-loop", keys, "alias=alpha-loop-loop"),
        ("alpha", root.path().join("missing-keys"), "known-hosts="),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_superloop-node-status"))
            .args(["loop", "--ssh-config"])
            .arg(&config)
            .arg("--known-hosts")
            .arg(&path)
            .env("NODES", nodes)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("NODE-STATUS-FAILED configuration"));
        assert!(error.contains(expected));
        let named = if nodes == "alpha" { &path } else { &config };
        assert!(error.contains(&named.to_str().unwrap().escape_debug().to_string()));
        assert!(String::from_utf8_lossy(&output.stdout).contains("NODE-STATUS-DURATION-MS"));
    }
}

/// # Panics
/// Panics only if fixture setup fails or the client misreports signal termination.
/// ´test:integration:transport-signal-is-reported-without-an-exit-code´
#[cfg(unix)]
#[test]
fn transport_signal_is_reported_without_an_exit_code() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let keys = root.path().join("keys");
    fs::write(&config, "Host alpha-loop\n").unwrap();
    fs::write(&keys, "fixture\n").unwrap();
    let wrapper = root.path().join("timeout");
    fs::write(&wrapper, "#!/bin/sh\nkill -TERM $$\n").unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_superloop-node-status"))
        .args(["loop", "--ssh-config"])
        .arg(&config)
        .arg("--known-hosts")
        .arg(&keys)
        .env("NODES", "alpha")
        .env("PATH", format!("{}:/usr/bin:/bin", root.path().display()))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("transport alias=alpha-loop ssh_signal=15"));
    assert!(!error.contains("ssh_exit="));
}

/// ´test:integration:load-comparison-first-contact-and-duration´
#[cfg(unix)]
#[test]
fn load_comparison_first_contact_and_duration() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let keys = root.path().join("keys");
    fs::write(&config, "Host alpha-* beta-*\n HostName fixture.invalid\n").unwrap();
    fs::write(&keys, "fixture key\n").unwrap();
    let script = root.path().join("ssh");
    fs::write(&script, r"#!/usr/bin/env python3
import os, sys, time
a=sys.argv
for option in ['StrictHostKeyChecking=yes','UpdateHostKeys=no','GlobalKnownHostsFile=/dev/null','KnownHostsCommand=none','ControlPath=none']:
    assert option in a
assert any(v.startswith('UserKnownHostsFile=') for v in a)
mode=os.environ.get('MODE','normal')
if mode=='deadline': time.sleep(5)
if mode.startswith('wrapper'): sys.exit(int(mode[7:]))
if mode=='failed' or (mode=='partial' and a[-2].startswith('alpha-')):
    print('earlier detail\nfixture transport failed', file=sys.stderr)
    sys.exit(255)
if mode=='invalid': print('0 nan 1 2')
elif mode=='tie': print('8 4 3 2')
elif a[-2].startswith('alpha-'): print('8 4 3 2')
else: print('16 2 3 4')
").unwrap();
    fs::set_permissions(script, fs::Permissions::from_mode(0o755)).unwrap();
    for loop_name in ["first", "second", "third"] {
        for (mode, expected) in [
            ("normal", Some("beta")),
            ("single", Some("alpha")),
            ("tie", Some("alpha")),
            ("partial", Some("beta")),
            ("failed", None),
            ("invalid", None),
            ("deadline", None),
            ("wrapper125", None),
            ("wrapper126", None),
            ("wrapper127", None),
            ("wrapper137", None),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_superloop-node-status"))
                .arg(loop_name)
                .arg("--ssh-config")
                .arg(&config)
                .arg("--known-hosts")
                .arg(&keys)
                .env(
                    "NODES",
                    if mode == "single" {
                        "alpha"
                    } else {
                        "alpha beta"
                    },
                )
                .env("MODE", mode)
                .env(
                    "NODE_STATUS_TIMEOUT_MS",
                    if mode == "deadline" { "100" } else { "8000" },
                )
                .env("HOME", root.path())
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        root.path().display(),
                        std::env::var("PATH").unwrap()
                    ),
                )
                .output()
                .unwrap();
            assert_eq!(output.status.success(), expected.is_some());
            let error = String::from_utf8_lossy(&output.stderr);
            assert_failure(mode, loop_name, &error);
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("NODE-STATUS-DURATION-MS "));
            if let Some(node) = expected {
                assert!(text.contains(&format!("LIGHTER={node}\n")));
            }
            if mode == "normal" {
                assert!(text.contains("alpha cores=8 load=4 3 2 ratio=0.500"));
                assert!(text.contains("beta cores=16 load=2 3 4 ratio=0.125"));
            }
            assert_eq!(fs::read(&keys).unwrap(), b"fixture key\n");
            assert!(!root.path().join(".ssh/known_hosts").exists());
        }
    }
}

#[cfg(unix)]
fn assert_failure(mode: &str, loop_name: &str, error: &str) {
    if mode == "failed" {
        assert!(error.contains(&format!("transport alias=alpha-{loop_name}")));
        assert!(error.contains("ssh_exit=255"));
        assert!(!error.contains("exit status:"));
        assert!(error.contains("stderr_last=\"fixture transport failed\""));
        assert!(!error.contains("earlier detail"));
    }
    if mode == "deadline" || mode == "wrapper137" {
        assert!(error.contains("deadline_ms="));
        assert!(error.contains(" expired"));
        assert!(!error.contains("ssh_exit="));
    } else if let Some(code) = mode.strip_prefix("wrapper") {
        assert!(error.contains(&format!("wrapper_exit={code}")));
        assert!(!error.contains("ssh_exit="));
    }
    if mode == "invalid" {
        assert!(error.contains(&format!("load alias=alpha-{loop_name}")));
        assert!(error.contains("0 nan 1 2"));
    }
}

/// # Panics
/// Panics if a storage command does anything on Windows but refuse by name.
/// ´test:integration:windows-storage-commands-refuse-by-name´
#[cfg(windows)]
#[test]
fn windows_storage_commands_refuse_by_name() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    for (command, expected) in [
        (
            "sample",
            "STORAGE-FAILED host-unsupported: storage sample requires Linux mount identity and project attributes\n",
        ),
        (
            "export",
            "STORAGE-FAILED host-unsupported: storage export requires a sample archive kept by the Linux sampler\n",
        ),
    ] {
        let mut client = Command::new(env!("CARGO_BIN_EXE_superloop-node-status"));
        client.args(["storage", command, "--state-dir"]).arg(&state);
        if command == "sample" {
            client.arg("--config").arg(root.path().join("config"));
        }
        let output = client.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
        assert_eq!(String::from_utf8_lossy(&output.stdout), "");
        assert!(!state.exists());
    }
}

/// The system's SSH refuses the configuration with status 255. The client's own
/// image lies as `ssh.exe` below the `SystemRoot` of the environment and in
/// `PATH`; it would report status 2, so its absence witnesses that neither
/// selects the program.
///
/// # Panics
/// Panics if fixture setup fails, SSH is absent, the environment selects the
/// program or the client misreports the SSH exit.
/// ´test:integration:windows-transport-exit-comes-from-the-host-installed-ssh´
#[cfg(windows)]
#[test]
fn windows_transport_exit_comes_from_the_host_installed_ssh() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let keys = root.path().join("keys");
    fs::write(&config, "Host alpha-loop\n NoSuchOption yes\n").unwrap();
    fs::write(&keys, "fixture\n").unwrap();
    let programs = root.path().join(r"System32\OpenSSH");
    fs::create_dir_all(&programs).unwrap();
    let client = env!("CARGO_BIN_EXE_superloop-node-status");
    fs::copy(client, programs.join("ssh.exe")).unwrap();
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let search =
        std::env::join_paths(std::iter::once(programs).chain(std::env::split_paths(&inherited)))
            .unwrap();
    for (known_hosts, status, start, detail) in [
        (
            keys.clone(),
            1,
            "NODE-STATUS-FAILED transport alias=alpha-loop ssh_exit=255 stderr_last=",
            "1 bad configuration options",
        ),
        (
            fs::canonicalize(&keys).unwrap(),
            2,
            "NODE-STATUS-FAILED name-not-representable: ",
            "configuration known-hosts=",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_superloop-node-status"))
            .args(["loop", "--ssh-config"])
            .arg(&config)
            .arg("--known-hosts")
            .arg(known_hosts)
            .env("NODES", "alpha")
            .env("NODE_STATUS_TIMEOUT_MS", "60000")
            .env("PATH", &search)
            .env("SystemRoot", root.path())
            // A supervised client carries these entries, which no start may pass on.
            .env("SUPERLOOP_STOP_EVENT", "4")
            .env("SUPERLOOP_INHERITED_HANDLES", "4")
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{error}");
        assert!(error.starts_with(start), "{error}");
        assert!(error.contains(detail), "{error}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("NODE-STATUS-DURATION-MS"));
    }
}

/// The system's SSH connects to a loopback listener that never answers, so only
/// the limit of the client can end the reading before SSH's own five seconds.
/// Two nodes witness that the whole of `NODES` is read, in order.
///
/// # Panics
/// Panics if fixture setup fails, SSH is absent or the deadline is misreported.
/// ´test:integration:windows-silent-peer-is-reported-as-a-missed-deadline´
#[cfg(windows)]
#[test]
fn windows_silent_peer_is_reported_as_a_missed_deadline() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let keys = root.path().join("keys");
    let silent = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = silent.local_addr().unwrap().port();
    fs::write(
        &config,
        format!("Host alpha-loop beta-loop\n HostName 127.0.0.1\n Port {port}\n User fixture\n"),
    )
    .unwrap();
    fs::write(&keys, "fixture key\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_superloop-node-status"))
        .args(["loop", "--ssh-config"])
        .arg(&config)
        .arg("--known-hosts")
        .arg(&keys)
        .env("NODES", "alpha beta")
        .env("NODE_STATUS_TIMEOUT_MS", "1000")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let [alpha, beta] = ["alpha", "beta"]
        .map(|node| format!("transport alias={node}-loop deadline_ms=1000 expired"));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("NODE-STATUS-FAILED {alpha}; {beta}\n")
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.starts_with(&format!(
        "alpha unreachable {alpha}\nbeta unreachable {beta}\nNODE-STATUS-DURATION-MS "
    )));
    assert_eq!(fs::read(&keys).unwrap(), b"fixture key\n");
}
