use std::fmt::Write as _;
use std::io::{self, Write as _};
#[cfg(windows)]
use std::path::{Component, Path, PathBuf, Prefix};
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use superloop_cli_common::platform::collect::collect;
#[cfg(windows)]
use superloop_cli_common::platform::process::{priority, system_directory};
#[cfg(windows)]
use superloop_cli_common::platform::unit::{self, Limits, STOP_EVENT_ENV, StartRecord, Stream};

use crate::error::{ProvisionError, publication_error};

fn quote_remote_argument(argument: &str) -> String {
    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('\'');
    quoted.push_str(&argument.replace('\'', "'\\''"));
    quoted.push('\'');
    quoted
}

/// Exact external command request passed to a runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    /// Human-readable step identity.
    pub label: String,
    /// Exact local argv, including `ssh` for every remote command.
    pub argv: Vec<String>,
    /// Bytes supplied on standard input.
    pub input: Vec<u8>,
    /// Whether this command changes remote or local durable state.
    pub mutation: bool,
    /// Whether this command executes remotely.
    pub remote: bool,
    /// Whether the remote command passes through `sudo -n`.
    pub privileged: bool,
}

impl CommandSpec {
    pub(crate) fn local(
        label: impl Into<String>,
        argv: Vec<String>,
        input: Vec<u8>,
        mutation: bool,
    ) -> Self {
        Self {
            label: label.into(),
            argv,
            input,
            mutation,
            remote: false,
            privileged: false,
        }
    }

    pub(crate) fn remote(
        alias: &str,
        label: impl Into<String>,
        privileged: bool,
        arguments: impl IntoIterator<Item = String>,
        input: Vec<u8>,
        mutation: bool,
    ) -> Self {
        let mut argv = vec![String::from("ssh"), alias.to_owned()];
        if privileged {
            argv.extend(
                [String::from("sudo"), String::from("-n")]
                    .into_iter()
                    .map(|argument| quote_remote_argument(&argument)),
            );
        }
        argv.extend(
            arguments
                .into_iter()
                .map(|argument| quote_remote_argument(&argument)),
        );
        Self {
            label: label.into(),
            argv,
            input,
            mutation,
            remote: true,
            privileged,
        }
    }
}

/// Captured command result and its measured wall duration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    /// Process exit status, with signal exits normalized to one.
    pub status: i32,
    /// Captured standard output.
    pub stdout: Vec<u8>,
    /// Captured standard error.
    pub stderr: Vec<u8>,
    /// Monotonic wall duration.
    pub wall: Duration,
}

/// Command-spawn failure retaining the measured wall duration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunError {
    /// Stable I/O detail.
    pub detail: String,
    /// Monotonic wall duration before failure.
    pub wall: Duration,
    /// Property the host cannot establish, when that is why nothing ran.
    pub unsupported: Option<&'static str>,
}

/// Injectable command boundary used by both binaries and all tests.
pub trait Runner {
    /// Execute one exact command request.
    ///
    /// # Errors
    ///
    /// Returns a timed spawn, standard-input, or wait failure.
    fn run(&mut self, command: &CommandSpec) -> Result<CommandOutput, RunError>;

    /// Check, without starting it, that a program of the plan is available.
    ///
    /// A command that writes files before it starts a program asks first, so that
    /// its refusal leaves nothing behind.
    ///
    /// # Errors
    ///
    /// Names the property that the host lacks.
    #[cfg(windows)]
    fn require_program(&self, name: &str) -> Result<(), &'static str>;
}

/// Property that a host without its own OpenSSH programs lacks.
#[cfg(windows)]
const BUNDLED_PROGRAMS: &str = "the bundled OpenSSH programs at their system directory path";

/// Locate an OpenSSH program that Windows installs below `system_directory`.
///
/// `PATH` can select an `ssh` that splits its command line by other rules, which
/// could undo the quoting of a remote `sudo` command, so no search takes place. A
/// directory without a drive letter, such as a network share, is refused.
#[cfg(windows)]
fn bundled_program(name: &str, system_directory: &Path) -> Result<PathBuf, &'static str> {
    Some(system_directory.join("OpenSSH").join(format!("{name}.exe")))
        .filter(|program| {
            let on_drive = matches!(
                program.components().next(),
                Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
            );
            on_drive && program.is_absolute() && program.is_file()
        })
        .ok_or(BUNDLED_PROGRAMS)
}

/// Locate an OpenSSH program below the system directory that the host names.
#[cfg(windows)]
fn installed_program(name: &str) -> Result<PathBuf, &'static str> {
    let directory = system_directory().map_err(|_error| BUNDLED_PROGRAMS)?;
    bundled_program(name, &directory)
}

/// Run one program in a unit of its own and capture its streams and status.
///
/// The caller's environment is passed on with `LC_ALL=C`. The unit ends with its first
/// process. As on Unix, neither the time nor the output has a limit: a remote change
/// takes as long as its host needs.
///
/// A program that ends while the pipe still refuses part of the input is a failure even
/// with status zero, because a key file can be cut short that way. Unread input that
/// fits into the pipe goes unnoticed, as on Unix. `collect` reports neither, so the
/// input has a writer of its own here.
#[cfg(windows)]
fn capture(
    program: PathBuf,
    arguments: &[String],
    input: &[u8],
) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let environment = std::env::vars_os()
        .filter(|(name, _)| {
            !["LC_ALL", STOP_EVENT_ENV]
                .iter()
                .any(|replaced| unit::same_name(name, replaced.as_ref()))
        })
        .chain([("LC_ALL".into(), "C".into())])
        .collect();
    let mut unit = unit::spawn(StartRecord {
        program,
        arguments: arguments.iter().map(Into::into).collect(),
        environment,
        directory: std::env::current_dir()?,
        inherited: Vec::new(),
        stdin: if input.is_empty() {
            Stream::Null
        } else {
            Stream::Pipe
        },
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: priority().map_err(io::Error::other)?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .map_err(io::Error::other)?;
    let writer = unit.stdin.take().map(|mut stdin| {
        let input = input.to_vec();
        std::thread::spawn(move || stdin.write_all(&input))
    });
    let collected = collect(unit, None, usize::MAX, Duration::MAX).map_err(io::Error::other)?;
    if let Some(writer) = writer {
        writer
            .join()
            .map_err(|_panic| io::Error::other("the input writer failed"))??;
    }
    Ok((
        collected.code.cast_signed(),
        collected.stdout,
        collected.stderr,
    ))
}

/// Real process runner.
#[derive(Default)]
pub struct ProcessRunner;

#[cfg(unix)]
impl Runner for ProcessRunner {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        let started = Instant::now();
        let Some(program) = request.argv.first() else {
            return Err(RunError {
                detail: String::from("empty argv"),
                wall: started.elapsed(),
                unsupported: None,
            });
        };
        let mut command = Command::new(program);
        command
            .args(&request.argv[1..])
            .env("LC_ALL", "C")
            .stdin(if request.input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|error| RunError {
            detail: error.to_string(),
            wall: started.elapsed(),
            unsupported: None,
        })?;
        if !request.input.is_empty() {
            let write_result = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "missing child stdin"))
                .and_then(|mut input| input.write_all(&request.input));
            if let Err(error) = write_result {
                let _ignored = child.kill();
                let _ignored = child.wait();
                return Err(RunError {
                    detail: error.to_string(),
                    wall: started.elapsed(),
                    unsupported: None,
                });
            }
        }
        let output = child.wait_with_output().map_err(|error| RunError {
            detail: error.to_string(),
            wall: started.elapsed(),
            unsupported: None,
        })?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(1),
            stdout: output.stdout,
            stderr: output.stderr,
            wall: started.elapsed(),
        })
    }
}

/// Run one request with the program that `locate` finds for its first word.
#[cfg(windows)]
fn run_located(
    request: &CommandSpec,
    locate: impl FnOnce(&str) -> Result<PathBuf, &'static str>,
) -> Result<CommandOutput, RunError> {
    let started = Instant::now();
    let failure = |detail: String, unsupported| RunError {
        detail,
        wall: started.elapsed(),
        unsupported,
    };
    let (name, arguments) = request
        .argv
        .split_first()
        .ok_or_else(|| failure(String::from("empty argv"), None))?;
    let program = locate(name)
        .map_err(|property| failure(format!("{name} is unavailable"), Some(property)))?;
    let (status, stdout, stderr) = capture(program, arguments, &request.input)
        .map_err(|error| failure(error.to_string(), None))?;
    Ok(CommandOutput {
        status,
        stdout,
        stderr,
        wall: started.elapsed(),
    })
}

/// Starts only the OpenSSH programs of the Windows system directory, each with its
/// exact argv and without a shell.
#[cfg(windows)]
impl Runner for ProcessRunner {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        run_located(request, installed_program)
    }

    fn require_program(&self, name: &str) -> Result<(), &'static str> {
        installed_program(name).map(drop)
    }
}

pub(crate) fn render_argv(argv: &[String]) -> String {
    let mut rendered = String::from("[");
    for (index, argument) in argv.iter().enumerate() {
        if index > 0 {
            rendered.push_str(", ");
        }
        write!(&mut rendered, "{argument:?}").expect("writing to a String cannot fail");
    }
    rendered.push(']');
    rendered
}

fn render_input(input: &[u8]) -> String {
    String::from_utf8(input.to_vec()).map_or_else(
        |_error| format!("[{} non-UTF-8 bytes]", input.len()),
        |text| format!("{text:?}"),
    )
}

pub(crate) fn invoke<R: Runner, W: io::Write>(
    tool: &str,
    runner: &mut R,
    command: &CommandSpec,
    output: &mut W,
) -> Result<CommandOutput, ProvisionError> {
    let result = runner.run(command);
    let wall = result
        .as_ref()
        .map_or_else(|error| error.wall, |completed| completed.wall);
    writeln!(
        output,
        "[{tool}] step={} wall={:.3}s argv={}",
        command.label,
        wall.as_secs_f64(),
        render_argv(&command.argv)
    )
    .map_err(publication_error)?;
    result.map_err(|error| {
        error.unsupported.map_or_else(
            || {
                ProvisionError::runtime(
                    "command_failure",
                    format!("{}: {}", command.label, error.detail),
                )
            },
            |property| ProvisionError::host_unsupported(tool, property),
        )
    })
}

pub(crate) fn failed_command(command: &CommandSpec, output: &CommandOutput) -> ProvisionError {
    let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let detail = if detail.is_empty() {
        format!("exit {}", output.status)
    } else {
        format!("exit {}: {detail}", output.status)
    };
    if command.remote && output.status == 255 {
        ProvisionError::runtime("ssh_failure", format!("{} through {detail}", command.label))
    } else if command.privileged {
        ProvisionError::refusal(
            "sudo_refused",
            format!("{} through {detail}", command.label),
        )
    } else if command.remote {
        ProvisionError::runtime("ssh_failure", format!("{} through {detail}", command.label))
    } else {
        ProvisionError::runtime("command_failure", format!("{}: {detail}", command.label))
    }
}

pub(crate) fn require_success(
    command: &CommandSpec,
    output: CommandOutput,
) -> Result<CommandOutput, ProvisionError> {
    if output.status == 0 {
        Ok(output)
    } else {
        Err(failed_command(command, &output))
    }
}

pub(crate) fn print_plan<W: io::Write>(
    commands: &[CommandSpec],
    output: &mut W,
) -> Result<(), ProvisionError> {
    for command in commands {
        writeln!(
            output,
            "[account] plan={} argv={} stdin={}",
            if command.mutation { "MUTATE" } else { "PROBE" },
            render_argv(&command.argv),
            render_input(&command.input)
        )
        .map_err(publication_error)?;
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn system_program(name: &str) -> PathBuf {
        system_directory().expect("system directory").join(name)
    }

    /// ´test:unit:windows-programs-come-from-the-system-directory-or-refuse´
    #[test]
    fn windows_programs_come_from_the_system_directory_or_refuse() {
        let fixture = tempfile::tempdir().expect("fixture");
        for absent in [
            Path::new("System32"),
            Path::new(r"\\server.invalid\share"),
            fixture.path(),
        ] {
            assert_eq!(
                bundled_program("ssh", absent),
                Err("the bundled OpenSSH programs at their system directory path")
            );
        }
        let program = fixture.path().join(r"OpenSSH\ssh.exe");
        std::fs::create_dir_all(program.parent().expect("parent")).expect("directories");
        std::fs::write(&program, "").expect("program");
        assert_eq!(bundled_program("ssh", fixture.path()), Ok(program));
        assert!(bundled_program("ssh-keygen", fixture.path()).is_err());
    }

    /// `cmd` is on every `PATH` and in the system directory itself, so a runner that
    /// searched there would start it.
    /// ´test:unit:windows-runner-refuses-a-program-that-is-not-bundled´
    #[test]
    fn windows_runner_refuses_a_program_that_is_not_bundled() {
        let argv = ["cmd", "/d", "/c", "exit", "0"].map(String::from);
        let request = CommandSpec::local("fixture", argv.into(), Vec::new(), false);
        let error = ProcessRunner.run(&request).expect_err("no bundled program");
        assert_eq!(error.detail, "cmd is unavailable");
        assert_eq!(error.unsupported, Some(BUNDLED_PROGRAMS));
    }

    /// ´test:unit:windows-bundled-client-receives-exact-arguments-and-input´
    #[test]
    fn windows_bundled_client_receives_exact_arguments_and_input() {
        use superloop_test_support::stand_in::{Case, StandIn};

        let stand_in = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
            .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
        let fixture = tempfile::tempdir().expect("fixture");
        let programs = fixture.path().join("OpenSSH");
        std::fs::create_dir(&programs).expect("program directory");
        let record = fixture.path().join("calls");
        // The stand-in answers no other argument list.
        let arguments = [
            "-o",
            "UserKnownHostsFile=\"C:/Example User/known_hosts\"",
            "fixture-owner",
            "'sudo' '-n' 'install' 'it'\\''s'",
            "",
        ]
        .map(String::from);
        StandIn {
            record: Some(record.clone()),
            cases: vec![Case {
                arguments: arguments.to_vec(),
                read_stdin: true,
                stdout: b"answer\n".to_vec(),
                stderr: b"refused\n".to_vec(),
                status: 255,
                ..Case::default()
            }],
        }
        .publish(Path::new(&stand_in), &programs, "ssh")
        .expect("client stand-in");
        let request = CommandSpec::local(
            "fixture",
            [&[String::from("ssh")], arguments.as_slice()].concat(),
            b"ssh-ed25519 AAAA key\n".to_vec(),
            false,
        );
        let output = run_located(&request, |name| bundled_program(name, fixture.path()))
            .expect("client run");
        assert_eq!(
            (output.status, output.stdout, output.stderr),
            (255, b"answer\n".to_vec(), b"refused\n".to_vec())
        );
        let calls = std::fs::read_to_string(record).expect("client invoked");
        assert!(
            calls
                .lines()
                .any(|line| line == "STDIN\tssh-ed25519 AAAA key\\n"),
            "{calls}"
        );
    }

    /// The input exceeds the pipe buffer, and the program ends with status zero without
    /// reading it.
    /// ´test:unit:windows-capture-refuses-an-input-that-is-not-taken´
    #[test]
    fn windows_capture_refuses_an_input_that_is_not_taken() {
        let shell = system_program("cmd.exe");
        let arguments = ["/d", "/c", "exit", "0"].map(String::from);
        assert_eq!(
            capture(shell.clone(), &arguments, b"").expect("no input"),
            (0, Vec::new(), Vec::new())
        );
        let error = capture(shell, &arguments, &vec![b'x'; 1 << 20]).expect_err("untaken input");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    /// The input exceeds every pipe buffer, so a runner that writes all of it before
    /// it reads would block.
    /// ´test:unit:windows-capture-exchanges-streams-larger-than-a-pipe´
    #[test]
    fn windows_capture_exchanges_streams_larger_than_a_pipe() {
        let line = "a line of ordinary length for the sorted fixture\r\n";
        let input = line.repeat(20_000);
        let (status, stdout, stderr) = capture(
            system_program("findstr.exe"),
            &[String::from("/C:ordinary length")],
            input.as_bytes(),
        )
        .expect("findstr");
        assert_eq!((status, stderr), (0, Vec::new()));
        assert_eq!(stdout.len(), input.len());
    }

    /// ´test:unit:windows-capture-reports-status-and-replaces-the-locale´
    #[test]
    fn windows_capture_reports_status_and_replaces_the_locale() {
        let shell = system_program("cmd.exe");
        let arguments = ["/d", "/c", "set", "LC_ALL"].map(String::from);
        let (status, stdout, _stderr) =
            capture(shell.clone(), &arguments, b"").expect("environment listing");
        assert_eq!((status, stdout.as_slice()), (0, b"LC_ALL=C\r\n".as_slice()));
        let arguments = ["/d", "/c", "exit", "255"].map(String::from);
        let (status, stdout, _stderr) = capture(shell, &arguments, b"").expect("failed command");
        assert_eq!((status, stdout), (255, Vec::new()));
    }
}
