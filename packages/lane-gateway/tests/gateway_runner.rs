//! Process contract of the Rust gateway runner.
//!
//! On Windows the built stand-in answers as the OpenSSH client; no test reaches a network.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`rust_runner_refuses_a_unix_host_by_name`] |  | — |
//! | [`windows_runner_carries_streams_and_the_client_status`] |  | — |
//! | [`windows_runner_refuses_missing_settings_before_a_start`] |  | — |
//! | [`windows_runner_names_a_client_that_cannot_start`] |  | — |
//! | [`windows_runner_ends_the_client_on_a_stop_request`] |  | — |

/// The shell runner stays the transport of a Unix host.
///
/// ´test:integration:rust-runner-refuses-a-unix-host-by-name´
#[cfg(unix)]
#[test]
fn rust_runner_refuses_a_unix_host_by_name() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_gateway-runner"))
        .args(["/checkouts/lane-one", "true"])
        .env_clear()
        .output()
        .expect("runner starts");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(
        output.stderr,
        b"gateway-runner: host-unsupported: gateway-runner requires a Windows host\n"
    );
}

#[cfg(windows)]
mod windows {
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::unit::{
        self, Limits, Priority, StartRecord, StopRequest, Stream, Wait,
    };
    use superloop_test_support::stand_in::{Case, StandIn};

    const OPERANDS: [&str; 3] = ["/remote/checkouts/lane-one", "cargo", "two words"];
    const SCRIPT: &str = "set -euo pipefail\n\
        . /opt/fixture/rust-env.sh\n\
        export PATH=/opt/fixture/bin:/usr/bin\n\
        export CARGO_TARGET_DIR=/remote/target\n\
        cd /remote/checkouts/lane-one\n\
        git fetch -q /remote/lanes/lane-one.git \
        \"+refs/lanes/gateway/lane-one:refs/gateway/incoming\"\n\
        git checkout -qf deadbeef1234\n\
        git clean -qfd\n\
        timeout 37 cargo two\\ words\n";

    /// A private directory with a client that answers the expected call.
    struct Fixture {
        directory: PathBuf,
        client: PathBuf,
    }

    impl Fixture {
        fn new(name: &str, status: u8, delay_ms: u64) -> Self {
            let directory =
                std::env::temp_dir().join(format!("gateway-runner-{name}-{}", std::process::id()));
            fs::create_dir(&directory).expect("fixture directory");
            let program = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
                .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
            let client = StandIn {
                record: Some(directory.join("calls.log")),
                cases: vec![Case {
                    arguments: [
                        "-o",
                        "ServerAliveInterval=30",
                        "-o",
                        "ServerAliveCountMax=4",
                        "-o",
                        "ConnectTimeout=30",
                        "server-alpha",
                        "/opt/fixture/bin/report bash -s",
                    ]
                    .map(str::to_owned)
                    .into(),
                    read_stdin: true,
                    delay_ms,
                    stdout: b"node output\r\n\xff".to_vec(),
                    stderr: b"node error\n".to_vec(),
                    status,
                    ..Case::default()
                }],
            }
            .publish(Path::new(&program), &directory, "ssh")
            .expect("publish the client");
            Self { directory, client }
        }

        /// The complete environment of the runner.
        fn environment(&self) -> Vec<(OsString, OsString)> {
            let mut environment: Vec<(OsString, OsString)> = [
                ("GATEWAY_RUNNER_SSH", "server-alpha"),
                ("GATEWAY_RUNNER_REMOTE_WRAPPER", "/opt/fixture/bin/report"),
                ("GATEWAY_RUNNER_RUST_ENV", "/opt/fixture/rust-env.sh"),
                ("GATEWAY_RUNNER_LANES", "/remote/lanes"),
                ("GATEWAY_RUNNER_REMOTE_PATH", "/opt/fixture/bin:/usr/bin"),
                ("LANE_GATEWAY_WALL_BUDGET_SECONDS", "37"),
                ("LANE_GATEWAY_MIRROR_COMMIT", "deadbeef1234"),
                ("CARGO_TARGET_DIR", "/remote/target"),
            ]
            .map(|(name, value)| (name.into(), value.into()))
            .into();
            environment.push(("GATEWAY_RUNNER_SSH_PROGRAM".into(), (&self.client).into()));
            environment.push((
                "SystemRoot".into(),
                std::env::var_os("SystemRoot").expect("system folder"),
            ));
            environment
        }

        /// Run with one setting replaced, or removed by `None`.
        fn run(&self, name: &str, value: Option<&OsStr>) -> Output {
            let mut command = Command::new(env!("CARGO_BIN_EXE_gateway-runner"));
            command
                .args(OPERANDS)
                .env_clear()
                .envs(self.environment())
                .env_remove(name);
            if let Some(value) = value {
                command.env(name, value);
            }
            command.output().expect("runner starts")
        }

        fn record(&self) -> String {
            fs::read_to_string(self.directory.join("calls.log")).unwrap_or_default()
        }

        /// Deletion fails while the client's image still runs.
        fn remove(self) {
            fs::remove_dir_all(self.directory).expect("fixture cleanup");
        }
    }

    /// The node's streams arrive byte for byte, and every status keeps its number. Only the
    /// transport status gets a line of its own.
    ///
    /// ´test:integration:windows-runner-carries-streams-and-the-client-status´
    #[test]
    fn windows_runner_carries_streams_and_the_client_status() {
        for (status, line) in [
            (0, ""),
            (124, ""),
            (
                255,
                "gateway-runner: ssh transport failed (exit 255) to server-alpha\n",
            ),
        ] {
            let fixture = Fixture::new(&format!("status-{status}"), status, 0);
            let output = fixture.run("UNUSED", None);
            assert_eq!(output.status.code(), Some(status.into()), "{output:?}");
            assert_eq!(output.stdout, b"node output\r\n\xff");
            assert_eq!(
                String::from_utf8_lossy(&output.stderr),
                format!("node error\n{line}")
            );
            assert!(
                fixture
                    .record()
                    .contains(&format!("STDIN\t{}\n", SCRIPT.as_bytes().escape_ascii())),
                "{}",
                fixture.record()
            );
            fixture.remove();
        }
    }

    /// A missing setting or a client that a search would have to find starts nothing.
    ///
    /// ´test:integration:windows-runner-refuses-missing-settings-before-a-start´
    #[test]
    fn windows_runner_refuses_missing_settings_before_a_start() {
        let fixture = Fixture::new("settings", 0, 0);
        for (name, value, message) in [
            (
                "GATEWAY_RUNNER_SSH",
                None,
                "gateway-runner: missing GATEWAY_RUNNER_SSH\n",
            ),
            (
                "GATEWAY_RUNNER_REMOTE_PATH",
                None,
                "gateway-runner: missing GATEWAY_RUNNER_REMOTE_PATH\n",
            ),
            (
                "GATEWAY_RUNNER_SSH_PROGRAM",
                None,
                "gateway-runner: missing GATEWAY_RUNNER_SSH_PROGRAM\n",
            ),
            (
                "GATEWAY_RUNNER_SSH_PROGRAM",
                Some("ssh.exe"),
                "gateway-runner: GATEWAY_RUNNER_SSH_PROGRAM must be an absolute path\n",
            ),
            (
                unit::STOP_EVENT_ENV,
                Some("no handle"),
                "gateway-runner: unusable stop event: ",
            ),
        ] {
            let output = fixture.run(name, value.map(OsStr::new));
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert_eq!(output.stdout, [] as [u8; 0]);
            assert!(
                String::from_utf8_lossy(&output.stderr).starts_with(message),
                "{output:?}"
            );
            assert_eq!(fixture.record(), "");
        }
        fixture.remove();
    }

    /// A client that cannot start is told apart from a lost transport.
    ///
    /// ´test:integration:windows-runner-names-a-client-that-cannot-start´
    #[test]
    fn windows_runner_names_a_client_that_cannot_start() {
        let fixture = Fixture::new("absent", 0, 0);
        let absent = fixture.directory.join("absent.exe");
        let output = fixture.run("GATEWAY_RUNNER_SSH_PROGRAM", Some(absent.as_os_str()));
        assert_eq!(output.status.code(), Some(127), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .starts_with("gateway-runner: ssh did not start: "),
            "{output:?}"
        );
        assert_eq!(fixture.record(), "");
        fixture.remove();
    }

    /// A stop reaches a waiting client long before its answer is due, and the client is gone
    /// when the runner has ended. The runner names no failed stop.
    ///
    /// ´test:integration:windows-runner-ends-the-client-on-a-stop-request´
    #[test]
    fn windows_runner_ends_the_client_on_a_stop_request() {
        let fixture = Fixture::new("stop", 0, 60_000);
        let mut runner = unit::spawn(StartRecord {
            program: env!("CARGO_BIN_EXE_gateway-runner").into(),
            arguments: OPERANDS.map(Into::into).into(),
            environment: fixture.environment(),
            directory: fixture.directory.clone(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Pipe,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: true,
            name: None,
        })
        .expect("runner starts");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !fixture.record().contains("STDIN\t") {
            assert!(Instant::now() < deadline, "the client was not called");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            runner.request_stop().expect("stop request"),
            StopRequest::EventSet
        );
        assert_eq!(
            runner
                .wait(Some(Duration::from_secs(20)))
                .expect("runner end"),
            Wait::Exited(143)
        );
        let stderr = runner.stderr.take().expect("runner messages");
        assert_eq!(std::io::read_to_string(stderr).expect("messages"), "");
        assert!(!fixture.record().contains("EXIT\t"), "{}", fixture.record());
        fixture.remove();
    }
}
