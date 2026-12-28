//! Production transport of the private gateway on a Windows host.
//!
//! The gateway invokes `gateway-runner MIRROR_CHECKOUT ARGV...`. The program keeps the contract
//! of the shell runner beside this package: the same settings, the same script on the node's
//! standard input, the same `ssh` operands, and the client's status unchanged. The node stays a
//! POSIX host, so its paths are text and never paths of this host.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`script_and_operands_equal_the_shell_runner`] |  | — |
//! | [`quoted_words_equal_the_shell_reading`] |  | — |
//! | [`mirror_remote_places_the_lane`] |  | — |
//! | [`unusable_settings_and_operands_refuse_by_name`] |  | — |
//! | [`client_end_and_delivery_give_status_and_line`] |  | — |

use std::io::{self, Write as _};
use std::process::ExitCode;

const COMMAND_NAME: &str = "gateway-runner";
/// Status of a refusal before anything starts.
const REFUSED: u8 = 2;
/// Status that the gateway reads as a lost transport.
#[cfg(any(windows, test))]
const TRANSPORT_LOST: u8 = 255;

fn main() -> ExitCode {
    superloop_machine_output::version_or_exit(COMMAND_NAME, env!("CARGO_PKG_VERSION"), None);
    superloop_machine_output::install_json_panic_hook(COMMAND_NAME);
    ExitCode::from(run())
}

/// Write one line in the text form of the shell runner, which the gateway stores as evidence.
fn report(message: &str) {
    drop(writeln!(io::stderr().lock(), "{COMMAND_NAME}: {message}"));
}

/// Refuse: the shell runner of this package is the transport of a Unix host.
#[cfg(unix)]
fn run() -> u8 {
    report("host-unsupported: gateway-runner requires a Windows host");
    REFUSED
}

/// Run the registered command on the node through the configured OpenSSH client.
#[cfg(windows)]
fn run() -> u8 {
    let prepared =
        invocation::Invocation::read(|name| std::env::var_os(name), std::env::args_os().skip(1))
            .and_then(|invocation| {
                Ok((invocation, transport::program()?, transport::stop_signal()?))
            });
    match prepared {
        Ok((invocation, program, stop)) => transport::run(&invocation, program, stop.as_ref()),
        Err(refusal) => {
            report(&refusal);
            REFUSED
        }
    }
}

/// Status of this program after the client's own end, with the line that explains it.
///
/// Only a status that the client reported itself is called its exit status.
#[cfg(any(windows, test))]
fn conclude(code: u32, delivered: io::Result<()>, alias: &str) -> (u8, Option<String>) {
    match (u8::try_from(code), delivered) {
        // The host ended the client, so the command never reported a status.
        (Err(_), _) => (
            TRANSPORT_LOST,
            Some(format!("ssh ended abnormally ({code:#010x})")),
        ),
        (Ok(TRANSPORT_LOST), _) => (
            TRANSPORT_LOST,
            Some(format!("ssh transport failed (exit 255) to {alias}")),
        ),
        // The pipe broke before the last write. A script that fits into the pipe's buffer
        // counts as delivered even when the client never reads it.
        (Ok(0), Err(error)) => (
            TRANSPORT_LOST,
            Some(format!("ssh did not take the whole script: {error}")),
        ),
        (Ok(status), _) => (status, None),
    }
}

/// What one run sends to the node, derived from settings and operands alone.
#[cfg(any(windows, test))]
mod invocation {
    use std::ffi::OsString;
    use std::fmt::Write as _;

    use execute_command::posix::{self, Component};

    #[derive(Debug, PartialEq, Eq)]
    pub struct Invocation {
        /// The node as `ssh` names it.
        pub alias: String,
        /// The command line for the login shell of the node.
        pub remote_command: String,
        /// The script for the standard input of that command, with LF line ends.
        pub script: String,
    }

    impl Invocation {
        /// Read the settings and operands, or name the first one that is unusable.
        pub fn read(
            setting: impl Fn(&str) -> Option<OsString>,
            operands: impl IntoIterator<Item = OsString>,
        ) -> Result<Self, String> {
            let optional = |name: &str| {
                setting(name)
                    .filter(|value| !value.is_empty())
                    .map(|value| text(name, value))
                    .transpose()
            };
            let required = |name: &str| optional(name)?.ok_or_else(|| format!("missing {name}"));
            let node_path = |name: &str| {
                required(name).and_then(|path| {
                    if posix::is_absolute(&path) && !path.contains(['\n', '\r']) {
                        Ok(path)
                    } else {
                        Err(format!("{name} must be an absolute single-line path"))
                    }
                })
            };
            let configured = required("GATEWAY_RUNNER_SSH")?;
            let wrapper = node_path("GATEWAY_RUNNER_REMOTE_WRAPPER")?;
            let environment = node_path("GATEWAY_RUNNER_RUST_ENV")?;
            let lanes = node_path("GATEWAY_RUNNER_LANES")?;
            let search_path = required("GATEWAY_RUNNER_REMOTE_PATH")?;
            let budget = required("LANE_GATEWAY_WALL_BUDGET_SECONDS")?;
            let commit = required("LANE_GATEWAY_MIRROR_COMMIT")?;

            let mut operands = operands
                .into_iter()
                .map(|operand| text("an operand", operand));
            let checkout = operands.next().ok_or("missing the mirror checkout")??;
            let argv = operands.collect::<Result<Vec<_>, _>>()?;
            if argv.is_empty() {
                return Err("missing the registered command".to_owned());
            }

            let lane = lane(&checkout)?;
            let remote = optional("LANE_GATEWAY_MIRROR_REMOTE")?;
            let (alias, mirror) = remote.as_deref().and_then(placement).map_or_else(
                || (configured, posix::join(&lanes, &format!("{lane}.git"))),
                |(node, path)| (node.to_owned(), path.to_owned()),
            );
            // The client would read such a name as an option.
            if alias.is_empty() || alias.starts_with('-') {
                return Err("the SSH alias must name a node".to_owned());
            }
            let target = optional("CARGO_TARGET_DIR")?.map_or_else(
                || ":".to_owned(),
                |target| format!("export CARGO_TARGET_DIR={}", quote(&target)),
            );
            let mut command = String::new();
            for word in &argv {
                command.push(' ');
                command.push_str(&quote(word));
            }
            Ok(Self {
                alias,
                remote_command: format!("{} bash -s", quote(&wrapper)),
                script: format!(
                    "set -euo pipefail\n\
                     . {environment}\n\
                     export PATH={search_path}\n\
                     {target}\n\
                     cd {checkout}\n\
                     git fetch -q {mirror} \"+refs/lanes/gateway/{lane}:refs/gateway/incoming\"\n\
                     git checkout -qf {commit}\n\
                     git clean -qfd\n\
                     timeout {budget}{command}\n",
                    environment = quote(&environment),
                    search_path = quote(&search_path),
                    checkout = quote(&checkout),
                    mirror = quote(&mirror),
                    commit = quote(&commit),
                    budget = quote(&budget),
                ),
            })
        }

        /// The operands of the client. The probes make a dead peer visible in about two minutes
        /// and bound the connection attempt at thirty seconds.
        pub fn operands(&self) -> [&str; 8] {
            [
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=4",
                "-o",
                "ConnectTimeout=30",
                &self.alias,
                &self.remote_command,
            ]
        }
    }

    /// The value as text of the node, which knows no unpaired surrogate and no NUL.
    fn text(name: &str, value: OsString) -> Result<String, String> {
        value
            .into_string()
            .ok()
            .filter(|text| !text.contains('\0'))
            .ok_or_else(|| format!("name-not-representable: {name} has no form on the node"))
    }

    /// The lane that the last checkout component names.
    ///
    /// The ref stands in double quotes on the node, so only the grammar of registered lane names
    /// passes.
    fn lane(checkout: &str) -> Result<&str, String> {
        let name = match posix::components(checkout).last() {
            Some(Component::Normal(name)) if posix::is_absolute(checkout) => name,
            _ => "",
        };
        let valid = name.starts_with(|first: char| first.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte));
        if valid {
            Ok(name)
        } else {
            Err("the mirror checkout must be an absolute path that ends in a lane name".to_owned())
        }
    }

    /// Node and mirror path of an `ALIAS:/PATH` remote. Another form places nothing.
    fn placement(remote: &str) -> Option<(&str, &str)> {
        remote
            .match_indices(":/")
            .any(|(position, _)| position > 0)
            .then(|| remote.split_once(':'))
            .flatten()
    }

    /// Quote one word so that bash reads it back unchanged, as its `printf %q` does.
    pub fn quote(word: &str) -> String {
        if word.is_empty() {
            return "''".to_owned();
        }
        let mut quoted = String::new();
        if word.contains(|character: char| character.is_ascii_control()) {
            quoted.push_str("$'");
            for character in word.chars() {
                if character.is_ascii_control() {
                    let _infallible = write!(quoted, "\\{:03o}", u32::from(character));
                    continue;
                }
                if matches!(character, '\\' | '\'') {
                    quoted.push('\\');
                }
                quoted.push(character);
            }
            quoted.push('\'');
            return quoted;
        }
        let mut previous = None;
        for character in word.chars() {
            let special = match character {
                '#' => previous.is_none(),
                '~' => matches!(previous, None | Some(':' | '=')),
                _ => " !\"$&'()*,;<>?[\\]^`{|}".contains(character),
            };
            if special {
                quoted.push('\\');
            }
            quoted.push(character);
            previous = Some(character);
        }
        quoted
    }
}

/// The supervised OpenSSH client.
#[cfg(windows)]
mod transport {
    use std::error::Error;
    use std::io::{self, Write as _};
    use std::os::windows::io::AsHandle as _;
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    use superloop_cli_common::platform::process;
    use superloop_cli_common::platform::unit::{
        self, Limits, STOP_EVENT_ENV, StartRecord, StopRequest, StopSignal, Stream, Unit, Wait,
        same_name,
    };

    use crate::invocation::Invocation;
    use crate::{TRANSPORT_LOST, conclude, report};

    const PROGRAM_SETTING: &str = "GATEWAY_RUNNER_SSH_PROGRAM";
    /// Status of a client that cannot start, as a shell reports a command it cannot find.
    const NOT_STARTED: u8 = 127;
    /// Status after a requested stop, as a shell reports a termination signal.
    const STOPPED: u8 = 143;
    const STOP_POLL: Duration = Duration::from_millis(50);
    /// Bounds the request and the forced end each. Both together stay below the gateway's own
    /// grace, so the client ends before this program is ended.
    const STOP_GRACE: Duration = Duration::from_secs(2);

    /// The configured client. No search path applies.
    pub fn program() -> Result<PathBuf, String> {
        let program = std::env::var_os(PROGRAM_SETTING)
            .filter(|program| !program.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| format!("missing {PROGRAM_SETTING}"))?;
        if program.is_absolute() {
            Ok(program)
        } else {
            Err(format!("{PROGRAM_SETTING} must be an absolute path"))
        }
    }

    /// The stop event of the start that created this process, if it passed one.
    pub fn stop_signal() -> Result<Option<StopSignal>, String> {
        StopSignal::from_environment().map_err(|error| format!("unusable stop event: {error}"))
    }

    /// Run the client to its end and derive the status of this program.
    pub fn run(invocation: &Invocation, program: PathBuf, stop: Option<&StopSignal>) -> u8 {
        let client = match start(invocation, program) {
            Ok(client) => client,
            Err(error) => {
                report(&format!("ssh did not start: {error}"));
                return NOT_STARTED;
            }
        };
        let (status, line) = supervise(client, invocation, stop).unwrap_or_else(|error| {
            (
                TRANSPORT_LOST,
                Some(format!("ssh supervision failed: {error}")),
            )
        });
        if let Some(line) = line {
            report(&line);
        }
        status
    }

    fn start(invocation: &Invocation, program: PathBuf) -> Result<Unit, Box<dyn Error>> {
        Ok(unit::spawn(StartRecord {
            program,
            arguments: invocation.operands().map(Into::into).into(),
            // The stop event belongs to this process; the client gets none.
            environment: std::env::vars_os()
                .filter(|(name, _)| !same_name(name, STOP_EVENT_ENV.as_ref()))
                .collect(),
            directory: std::env::current_dir()?,
            inherited: Vec::new(),
            stdin: Stream::Pipe,
            stdout: Stream::Handle(io::stdout().as_handle().try_clone_to_owned()?),
            stderr: Stream::Handle(io::stderr().as_handle().try_clone_to_owned()?),
            priority: process::priority()?,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        })?)
    }

    /// Deliver the script and wait for the client's end or a requested stop.
    ///
    /// Dropping the unit ends what is left of it and waits for that end. Only a requested stop
    /// reports an end that stays unconfirmed.
    fn supervise(
        mut client: Unit,
        invocation: &Invocation,
        stop: Option<&StopSignal>,
    ) -> Result<(u8, Option<String>), Box<dyn Error>> {
        let input = client.stdin.take().ok_or("the client has no input pipe")?;
        let script = invocation.script.clone();
        // A full pipe blocks, which must not delay a stop.
        let delivery = thread::spawn(move || {
            let mut input = input;
            input.write_all(script.as_bytes())
        });
        let code = loop {
            if let Wait::Exited(code) = client.wait(stop.map(|_| STOP_POLL))? {
                break code;
            }
            if let Some(stop) = stop
                && stop.wait(Duration::ZERO)?
            {
                // The stop was requested, so its failure changes the line and not the status.
                let line = end(&client)
                    .err()
                    .map(|error| format!("ssh stop failed: {error}"));
                if line.is_some() {
                    // The drop would wait past the gateway's grace. The end of this program
                    // closes the unit all the same.
                    std::mem::forget(client);
                }
                return Ok((STOPPED, line));
            }
        };
        // Ends a descendant that still holds the input pipe, so the delivery returns, and
        // leaves none that the gateway's own unit no longer lists.
        drop(client);
        let delivered = delivery
            .join()
            .unwrap_or_else(|_panic| Err(io::Error::other("the script delivery panicked")));
        Ok(conclude(code, delivered, &invocation.alias))
    }

    /// Ask the client to end, then end what is left of its unit and confirm that nothing runs.
    fn end(client: &Unit) -> Result<(), Box<dyn Error>> {
        let asked = client.request_stop().and_then(|request| {
            if request != StopRequest::NoPath {
                client.wait(Some(STOP_GRACE))?;
            }
            Ok(())
        });
        // A failed request leaves the forced end.
        if !client.end(STOPPED.into(), STOP_GRACE)? {
            return Err("ssh or a descendant did not end after the stop".into());
        }
        Ok(asked?)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io;

    use super::conclude;
    use super::invocation::{Invocation, quote};

    const SETTINGS: [(&str, &str); 8] = [
        ("GATEWAY_RUNNER_SSH", "server-alpha"),
        ("GATEWAY_RUNNER_REMOTE_WRAPPER", "/opt/fixture/bin/report"),
        ("GATEWAY_RUNNER_RUST_ENV", "/opt/fixture/rust-env.sh"),
        ("GATEWAY_RUNNER_LANES", "/remote/lanes"),
        ("GATEWAY_RUNNER_REMOTE_PATH", "/opt/fixture/bin:/usr/bin"),
        ("LANE_GATEWAY_WALL_BUDGET_SECONDS", "37"),
        ("LANE_GATEWAY_MIRROR_COMMIT", "deadbeef1234"),
        ("CARGO_TARGET_DIR", "/remote/target dir"),
    ];
    const OPERANDS: [&str; 3] = ["/remote/checkouts/lane-one", "cargo", "test"];

    /// Read the fixture with one setting replaced, or removed by `None`.
    fn read(name: &str, value: Option<&str>, operands: &[&str]) -> Result<Invocation, String> {
        Invocation::read(
            |wanted| {
                if wanted == name {
                    return value.map(OsString::from);
                }
                SETTINGS
                    .iter()
                    .find(|(known, _)| *known == wanted)
                    .map(|(_, value)| value.into())
            },
            operands.iter().map(OsString::from),
        )
    }

    /// The bytes that `tests/gateway-runner-run.sh` demands of the shell runner.
    ///
    /// ´test:unit:script-and-operands-equal-the-shell-runner´
    #[test]
    fn script_and_operands_equal_the_shell_runner() {
        let operands = [
            "/remote/checkouts/lane-one",
            "cargo",
            "test",
            "--package",
            "lane-gateway",
            "--",
            "case name",
        ];
        for (target, line) in [
            (
                Some("/remote/target dir"),
                "export CARGO_TARGET_DIR=/remote/target\\ dir",
            ),
            (Some(""), ":"),
            (None, ":"),
        ] {
            let invocation = read("CARGO_TARGET_DIR", target, &operands).expect("invocation");
            assert_eq!(
                invocation.script,
                [
                    "set -euo pipefail",
                    ". /opt/fixture/rust-env.sh",
                    "export PATH=/opt/fixture/bin:/usr/bin",
                    line,
                    "cd /remote/checkouts/lane-one",
                    "git fetch -q /remote/lanes/lane-one.git \
                     \"+refs/lanes/gateway/lane-one:refs/gateway/incoming\"",
                    "git checkout -qf deadbeef1234",
                    "git clean -qfd",
                    "timeout 37 cargo test --package lane-gateway -- case\\ name",
                    "",
                ]
                .join("\n")
            );
            assert_eq!(
                invocation.operands(),
                [
                    "-o",
                    "ServerAliveInterval=30",
                    "-o",
                    "ServerAliveCountMax=4",
                    "-o",
                    "ConnectTimeout=30",
                    "server-alpha",
                    "/opt/fixture/bin/report bash -s",
                ]
            );
        }
    }

    /// Words without control characters equal the output of bash 5.3 `printf %q` in a UTF-8
    /// locale. Control characters use octal escapes where bash prefers letters.
    ///
    /// ´test:unit:quoted-words-equal-the-shell-reading´
    #[test]
    fn quoted_words_equal_the_shell_reading() {
        for (word, quoted) in [
            ("", "''"),
            ("plain-1.2_x/@%+:=", "plain-1.2_x/@%+:="),
            ("a b", "a\\ b"),
            ("it's", "it\\'s"),
            ("say \"x\"", "say\\ \\\"x\\\""),
            ("~/x", "\\~/x"),
            ("a~b", "a~b"),
            ("a:~/x", "a:\\~/x"),
            ("K=~/x", "K=\\~/x"),
            ("#c", "\\#c"),
            ("a#b", "a#b"),
            ("a,b", "a\\,b"),
            ("grün", "grün"),
            ("$(id)`id`", "\\$\\(id\\)\\`id\\`"),
            ("a\\b", "a\\\\b"),
            (
                "{a}*[b]?^!|&;<>()",
                "\\{a\\}\\*\\[b\\]\\?\\^\\!\\|\\&\\;\\<\\>\\(\\)",
            ),
            ("a\nb", "$'a\\012b'"),
            ("a\r1", "$'a\\0151'"),
            ("grün\t'\\\u{7f}", "$'grün\\011\\'\\\\\\177'"),
        ] {
            assert_eq!(quote(word), quoted, "{word:?}");
        }
    }

    /// A registered remote names node and mirror; any other form keeps the configured ones.
    ///
    /// ´test:unit:mirror-remote-places-the-lane´
    #[test]
    fn mirror_remote_places_the_lane() {
        let configured = ("server-alpha", "/remote/lanes/lane-one.git");
        for (remote, (alias, mirror)) in [
            (None, configured),
            (Some(""), configured),
            (Some("/srv/local.git"), configured),
            (Some("node:relative.git"), configured),
            (
                Some("server-beta:/srv/lane mirrors/one.git"),
                ("server-beta", "/srv/lane\\ mirrors/one.git"),
            ),
        ] {
            let invocation =
                read("LANE_GATEWAY_MIRROR_REMOTE", remote, &OPERANDS).expect("invocation");
            assert_eq!(invocation.alias, alias, "{remote:?}");
            assert!(
                invocation.script.contains(&format!("fetch -q {mirror} ")),
                "{remote:?}: {}",
                invocation.script
            );
        }
        assert_eq!(
            read(
                "LANE_GATEWAY_MIRROR_REMOTE",
                Some("-oProxyCommand=x:/y"),
                &OPERANDS
            ),
            Err("the SSH alias must name a node".to_owned())
        );
    }

    /// Nothing is guessed: each unusable input has its own refusal.
    ///
    /// ´test:unit:unusable-settings-and-operands-refuse-by-name´
    #[test]
    fn unusable_settings_and_operands_refuse_by_name() {
        for (name, _) in &SETTINGS[..7] {
            for value in [None, Some("")] {
                assert_eq!(read(name, value, &OPERANDS), Err(format!("missing {name}")));
            }
        }
        for name in [
            "GATEWAY_RUNNER_REMOTE_WRAPPER",
            "GATEWAY_RUNNER_RUST_ENV",
            "GATEWAY_RUNNER_LANES",
        ] {
            for value in ["relative", "C:\\lanes", "/two\nlines", "/carriage\rreturn"] {
                assert_eq!(
                    read(name, Some(value), &OPERANDS),
                    Err(format!("{name} must be an absolute single-line path"))
                );
            }
        }
        assert_eq!(
            read("CARGO_TARGET_DIR", Some("/a\0b"), &OPERANDS),
            Err("name-not-representable: CARGO_TARGET_DIR has no form on the node".to_owned())
        );
        assert_eq!(
            read("", None, &[]),
            Err("missing the mirror checkout".to_owned())
        );
        assert_eq!(
            read("", None, &OPERANDS[..1]),
            Err("missing the registered command".to_owned())
        );
        for checkout in [
            "checkouts/lane-one",
            "C:\\checkouts\\lane-one",
            "/",
            "/checkouts/..",
            "/checkouts/$(id)",
            "/checkouts/-lane",
        ] {
            assert_eq!(
                read("", None, &[checkout, "true"]),
                Err(
                    "the mirror checkout must be an absolute path that ends in a lane name"
                        .to_owned()
                ),
                "{checkout}"
            );
        }
    }

    /// Only a 255 of the client itself is named as its exit status, and an incomplete script
    /// turns no failure of the client into another one.
    ///
    /// ´test:unit:client-end-and-delivery-give-status-and-line´
    #[test]
    fn client_end_and_delivery_give_status_and_line() {
        let transport = Some("ssh transport failed (exit 255) to server-alpha");
        let truncated = Some("ssh did not take the whole script: broken pipe");
        for (code, whole, broken) in [
            (0, (0, None), (255, truncated)),
            (124, (124, None), (124, None)),
            (255, (255, transport), (255, transport)),
            (
                256,
                (255, Some("ssh ended abnormally (0x00000100)")),
                (255, Some("ssh ended abnormally (0x00000100)")),
            ),
            (
                0xC000_013A,
                (255, Some("ssh ended abnormally (0xc000013a)")),
                (255, Some("ssh ended abnormally (0xc000013a)")),
            ),
        ] {
            for (delivered, (status, line)) in [
                (Ok(()), whole),
                (Err(io::Error::other("broken pipe")), broken),
            ] {
                assert_eq!(
                    conclude(code, delivered, "server-alpha"),
                    (status, line.map(str::to_owned)),
                    "{code:#x}"
                );
            }
        }
    }
}
