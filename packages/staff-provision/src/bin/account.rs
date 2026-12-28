use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use staff_provision::{
    CommandOutput, CommandSpec, ProcessRunner, RunError, Runner, ssh_option_path,
};

/// Null device that empties the global host-key list.
#[cfg(unix)]
const NULL_DEVICE: &str = "/dev/null";
/// Null device that empties the global host-key list, by its Windows name. How
/// the bundled client reads this name or `/dev/null` is unmeasured.
#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";

fn pinned_options(hosts: &Path) -> Result<[String; 8], &'static str> {
    Ok([
        "StrictHostKeyChecking=yes".to_owned(),
        format!("UserKnownHostsFile={}", ssh_option_path(hosts)?),
        format!("GlobalKnownHostsFile={NULL_DEVICE}"),
        "UpdateHostKeys=no".into(),
        "ControlMaster=no".into(),
        "ControlPath=none".into(),
        "PermitLocalCommand=no".into(),
        "KnownHostsCommand=none".into(),
    ])
}

/// The remote request with the pinned host-key options before the alias.
fn pinned_request(request: &CommandSpec, hosts: &Path) -> Result<CommandSpec, &'static str> {
    let mut request = request.clone();
    request.argv.splice(
        1..1,
        pinned_options(hosts)?
            .into_iter()
            .flat_map(|option| ["-o".into(), option]),
    );
    Ok(request)
}

struct PinnedRunner<R> {
    known_hosts: Option<PathBuf>,
    programs: R,
}

impl<R: Runner> Runner for PinnedRunner<R> {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        if request.remote {
            let hosts = self.known_hosts.as_ref().filter(|path| path.is_absolute() && path.is_file()).ok_or_else(|| RunError {
                detail: "SUPERLOOP_ACCOUNT_KNOWN_HOSTS must name an existing absolute pinned host-key file".into(),
                wall: Duration::ZERO,
                unsupported: None,
            })?;
            let request = pinned_request(request, hosts).map_err(|property| RunError {
                detail: "SUPERLOOP_ACCOUNT_KNOWN_HOSTS has no OpenSSH spelling".into(),
                wall: Duration::ZERO,
                unsupported: Some(property),
            })?;
            return self.programs.run(&request);
        }
        self.programs.run(request)
    }

    #[cfg(windows)]
    fn require_program(&self, name: &str) -> Result<(), &'static str> {
        self.programs.require_program(name)
    }
}

fn main() -> ExitCode {
    superloop_machine_output::version_or_exit("account", env!("CARGO_PKG_VERSION"), None);
    let mut arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let mut output = io::stdout().lock();
    let mut error = io::stderr().lock();
    let Some(action) = arguments.first().cloned() else {
        let _written = writeln!(error, "usage: account keygen|check|create|admit-key ARG…");
        return ExitCode::from(2);
    };
    arguments.remove(0);
    if action == "keygen" {
        return ExitCode::from(staff_provision::loop_keygen_entry(
            arguments,
            &mut ProcessRunner,
            &mut output,
            &mut error,
        ));
    }
    if !matches!(action.to_str(), Some("check" | "create" | "admit-key")) {
        let _written = writeln!(error, "usage: account keygen|check|create|admit-key ARG…");
        return ExitCode::from(2);
    }
    let position = arguments
        .chunks(2)
        .take_while(|pair| {
            pair.len() == 2 && matches!(pair[0].to_str(), Some("--server" | "--ssh-alias"))
        })
        .count()
        * 2;
    arguments.insert(position, action);
    let mut runner = PinnedRunner {
        known_hosts: std::env::var_os("SUPERLOOP_ACCOUNT_KNOWN_HOSTS").map(PathBuf::from),
        programs: ProcessRunner,
    };
    ExitCode::from(staff_provision::staff_provision_entry(
        arguments,
        &mut runner,
        &mut io::stdin().lock(),
        &mut output,
        &mut error,
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn remote_request() -> CommandSpec {
        CommandSpec {
            label: "probe".into(),
            argv: ["ssh", "example-owner", "'id' '-Gn'"]
                .map(String::from)
                .into(),
            input: b"payload".to_vec(),
            mutation: false,
            remote: true,
            privileged: false,
        }
    }

    /// Stands for the bundled programs: one answer for every call.
    struct Programs {
        answer: Result<CommandOutput, RunError>,
        calls: Vec<Vec<String>>,
    }

    impl Runner for Programs {
        fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
            self.calls.push(request.argv.clone());
            self.answer.clone()
        }

        fn require_program(&self, _name: &str) -> Result<(), &'static str> {
            Ok(())
        }
    }

    /// Check one account through the pinned runner; returns the status, the diagnostic
    /// and the calls that reached the programs.
    fn check(
        hosts: &Path,
        answer: Result<CommandOutput, RunError>,
    ) -> (u8, String, Vec<Vec<String>>) {
        let mut runner = PinnedRunner {
            known_hosts: Some(hosts.to_path_buf()),
            programs: Programs {
                answer,
                calls: Vec::new(),
            },
        };
        let mut error = Vec::new();
        let status = staff_provision::staff_provision_entry(
            ["--server", "fixture", "check", "alpha"],
            &mut runner,
            &mut io::empty(),
            &mut Vec::new(),
            &mut error,
        );
        let diagnostic = String::from_utf8(error).expect("UTF-8 diagnostic");
        (status, diagnostic, runner.programs.calls)
    }

    /// ´test:unit:windows-check-passes-pinned-options-to-the-client´
    #[test]
    fn windows_check_passes_pinned_options_to_the_client() {
        let fixture = tempfile::tempdir().expect("fixture");
        let hosts = fixture.path().join("known_hosts");
        std::fs::write(&hosts, "fixture pinned-host-key\n").expect("pinned hosts");
        let refused = CommandOutput {
            status: 255,
            stdout: Vec::new(),
            stderr: Vec::new(),
            wall: Duration::ZERO,
        };
        let (status, diagnostic, calls) = check(&hosts, Ok(refused));
        assert_eq!(status, 1);
        assert!(
            diagnostic.starts_with("account: ssh_failure: "),
            "{diagnostic}"
        );
        assert_eq!(calls.len(), 1, "a refused first contact is not retried");
        let options = pinned_options(&hosts)
            .expect("options")
            .into_iter()
            .flat_map(|option| ["-o".into(), option])
            .collect::<Vec<_>>();
        assert_eq!(calls[0][0], "ssh");
        assert_eq!(calls[0][1..=options.len()], options);
        assert_eq!(calls[0][options.len() + 1], "fixture-owner");
        assert_eq!(
            std::fs::read(&hosts).expect("hosts"),
            b"fixture pinned-host-key\n"
        );
    }

    /// ´test:unit:windows-check-names-the-property-of-a-missing-client´
    #[test]
    fn windows_check_names_the_property_of_a_missing_client() {
        let fixture = tempfile::tempdir().expect("fixture");
        let hosts = fixture.path().join("known_hosts");
        std::fs::write(&hosts, "fixture pinned-host-key\n").expect("pinned hosts");
        let missing = RunError {
            detail: "ssh is unavailable".into(),
            wall: Duration::ZERO,
            unsupported: Some("the bundled OpenSSH programs at their system directory path"),
        };
        let (status, diagnostic, _calls) = check(&hosts, Err(missing));
        assert_eq!(status, 2);
        assert_eq!(
            diagnostic,
            "account: host-unsupported: account requires the bundled OpenSSH programs at their system directory path\n"
        );
    }

    /// ´test:unit:windows-pinned-request-puts-every-option-before-the-alias´
    #[test]
    fn windows_pinned_request_puts_every_option_before_the_alias() {
        let request = remote_request();
        let mut expected = request.clone();
        expected.argv = [
            "ssh",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=C:/keys/known_hosts",
            "-o",
            "GlobalKnownHostsFile=NUL",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "KnownHostsCommand=none",
            "example-owner",
            "'id' '-Gn'",
        ]
        .map(String::from)
        .into();
        assert_eq!(
            pinned_request(&request, Path::new(r"C:\keys\known_hosts")),
            Ok(expected)
        );
    }

    /// ´test:unit:windows-pinned-runner-refuses-unusable-host-key-files´
    #[test]
    fn windows_pinned_runner_refuses_unusable_host_key_files() {
        let fixture = tempfile::tempdir().expect("fixture");
        let relative = PathBuf::from("Cargo.toml");
        assert!(relative.is_file(), "the relative path names a real file");
        for known_hosts in [
            None,
            Some(relative),
            Some(fixture.path().join("missing")),
            Some(fixture.path().to_path_buf()),
        ] {
            let mut runner = PinnedRunner {
                known_hosts,
                programs: ProcessRunner,
            };
            let error = runner
                .run(&remote_request())
                .expect_err("unusable host-key file");
            assert!(
                error.detail.starts_with("SUPERLOOP_ACCOUNT_KNOWN_HOSTS "),
                "{:?}: {}",
                runner.known_hosts,
                error.detail
            );
            assert_eq!(error.unsupported, None);
        }
    }

    /// ´test:unit:windows-pinned-host-key-path-keeps-percent-and-refuses-variables´
    #[test]
    fn windows_pinned_host_key_path_keeps_percent_and_refuses_variables() {
        assert_eq!(
            pinned_options(Path::new(r"C:\100%d\known_hosts")).expect("options")[1],
            "UserKnownHostsFile=C:/100%%d/known_hosts"
        );
        let fixture = tempfile::tempdir().expect("fixture");
        let hosts = fixture.path().join("${NAME}");
        std::fs::write(&hosts, "fixture pinned-host-key\n").expect("pinned hosts");
        let mut runner = PinnedRunner {
            known_hosts: Some(hosts),
            programs: ProcessRunner,
        };
        let error = runner.run(&remote_request()).expect_err("variable");
        assert_eq!(error.unsupported, Some("OpenSSH option paths without `${`"));
    }

    /// ´test:unit:windows-pinned-options-quote-hosts-and-name-null-device´
    #[test]
    fn windows_pinned_options_quote_hosts_and_name_null_device() {
        assert_eq!(
            pinned_options(Path::new(r"C:\Example User\known_hosts")).expect("options"),
            [
                "StrictHostKeyChecking=yes",
                "UserKnownHostsFile=\"C:/Example User/known_hosts\"",
                "GlobalKnownHostsFile=NUL",
                "UpdateHostKeys=no",
                "ControlMaster=no",
                "ControlPath=none",
                "PermitLocalCommand=no",
                "KnownHostsCommand=none",
            ]
        );
        assert_eq!(
            pinned_options(Path::new(r"C:\keys\known_hosts")).expect("options")[1],
            "UserKnownHostsFile=C:/keys/known_hosts"
        );
    }
}
