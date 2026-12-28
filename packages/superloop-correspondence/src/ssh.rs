use std::collections::BTreeSet;
#[cfg(windows)]
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::ExitStatus;
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(windows)]
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;
#[cfg(windows)]
use superloop_cli_common::platform::{
    detail, process,
    unit::{self, Limits, StartRecord, Stream, UnitError, Wait},
};

#[cfg(unix)]
const GLOBAL_KNOWN_HOSTS: &str = "GlobalKnownHostsFile=/dev/null";
#[cfg(windows)]
const GLOBAL_KNOWN_HOSTS: &str = "GlobalKnownHostsFile=NUL";

pub fn name(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Resolve a path below the user root, which `HOME` names.
#[cfg(unix)]
pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(relative))
        .ok_or_else(|| io::Error::other("HOME is required"))
}

/// Resolve a path below the user root, which is the profile directory; `HOME` is not read.
#[cfg(windows)]
pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::home_dir()
        .filter(|home| home.is_absolute())
        .map(|home| home.join(relative))
        .ok_or_else(|| io::Error::other("a user profile directory is required"))
}

/// Spell the known-hosts path as the value of an ssh option.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Windows refuses paths the option cannot carry"
)]
fn known_hosts_operand(path: &Path) -> io::Result<String> {
    Ok(path.display().to_string())
}

/// Spell the known-hosts path as the value of an ssh option.
///
/// ssh splits the value at spaces, reads a backslash as an escape and expands
/// `%` and `${}`: the path is quoted, uses forward slashes and doubles `%`.
/// A path that this spelling cannot carry refuses.
#[cfg(windows)]
fn known_hosts_operand(path: &Path) -> io::Result<String> {
    path.to_str()
        .filter(|text| !text.starts_with(r"\\?\") && !text.contains("${"))
        .map(|text| format!("\"{}\"", text.replace('\\', "/").replace('%', "%%")))
        .ok_or_else(|| {
            io::Error::other(crate::cursor::Refusal(format!(
                "name-not-representable: known-hosts path {}",
                path.display()
            )))
        })
}

pub fn milliseconds(variable: &str, default: u64, positive: bool) -> io::Result<Duration> {
    let value = match std::env::var(variable) {
        Ok(value) => value
            .parse::<u64>()
            .map_err(|_| io::Error::other(format!("invalid {variable}")))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(_) => return Err(io::Error::other(format!("invalid {variable}"))),
    };
    if positive && value == 0 {
        return Err(io::Error::other(format!("invalid {variable}")));
    }
    Ok(Duration::from_millis(value))
}

fn matches(pattern: &[u8], value: &[u8]) -> bool {
    match pattern.split_first() {
        None => value.is_empty(),
        Some((b'*', rest)) => {
            matches(rest, value) || (!value.is_empty() && matches(pattern, &value[1..]))
        }
        Some((first, rest)) => value.split_first().is_some_and(|(next, tail)| {
            (*first == b'?' || first.eq_ignore_ascii_case(next)) && matches(rest, tail)
        }),
    }
}

fn declares(
    path: &Path,
    base: &Path,
    alias: &str,
    seen: &mut BTreeSet<PathBuf>,
) -> io::Result<bool> {
    if seen.len() > 64 {
        return Err(io::Error::other("too many SSH includes"));
    }
    if !seen.insert(path.to_path_buf()) {
        return Ok(false);
    }
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for line in source.lines() {
        let mut words = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let key = words.next().unwrap_or_default();
        if key.eq_ignore_ascii_case("host") {
            let patterns: Vec<_> = words.collect();
            let excluded = patterns.iter().any(|p| {
                p.strip_prefix('!')
                    .is_some_and(|p| matches(p.as_bytes(), alias.as_bytes()))
            });
            if !excluded
                && patterns.iter().any(|p| {
                    *p != "*" && !p.starts_with('!') && matches(p.as_bytes(), alias.as_bytes())
                })
            {
                return Ok(true);
            }
        } else if key.eq_ignore_ascii_case("include") {
            for raw in words {
                let include = if let Some(rest) = raw.strip_prefix("~/") {
                    home_path(rest)?
                } else {
                    PathBuf::from(raw)
                };
                let include = if include.is_absolute() {
                    include
                } else {
                    base.join(include)
                };
                let parent = include
                    .parent()
                    .ok_or_else(|| io::Error::other("SSH include parent"))?;
                let pattern = include
                    .file_name()
                    .and_then(|p| p.to_str())
                    .unwrap_or_default();
                if pattern.contains(['*', '?']) {
                    let entries = match fs::read_dir(parent) {
                        Ok(entries) => entries,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error),
                    };
                    for entry in entries {
                        let entry = entry?;
                        if matches(pattern.as_bytes(), entry.file_name().as_encoded_bytes())
                            && declares(&entry.path(), base, alias, seen)?
                        {
                            return Ok(true);
                        }
                    }
                } else if declares(&include, base, alias, seen)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub struct Transport {
    config: PathBuf,
    keys: String,
}

impl Transport {
    pub fn new(config: Option<PathBuf>, keys: &Path, aliases: &[String]) -> io::Result<Self> {
        let config = config.map_or_else(|| home_path(".ssh/config"), Ok)?;
        if !keys.is_absolute() || !fs::metadata(keys)?.is_file() {
            return Err(io::Error::other(
                "known-hosts must be an absolute regular file",
            ));
        }
        let base = config
            .parent()
            .ok_or_else(|| io::Error::other("SSH config parent"))?;
        for alias in aliases {
            if !name(alias) || !declares(&config, base, alias, &mut BTreeSet::new())? {
                return Err(io::Error::other(format!("unknown ssh alias: {alias}")));
            }
        }
        Ok(Self {
            config,
            keys: known_hosts_operand(keys)?,
        })
    }

    fn command(&self, alias: &str) -> Command {
        let mut command = Command::new("ssh");
        command.arg("-F").arg(&self.config);
        for option in [
            "ConnectTimeout=5",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=1",
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            GLOBAL_KNOWN_HOSTS,
            "VerifyHostKeyDNS=no",
            "KnownHostsCommand=none",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ControlPersist=no",
        ] {
            command.arg("-o").arg(option);
        }
        command
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", self.keys))
            .arg(alias);
        command
    }

    /// Run one remote read; the `timeout` program bounds it and returns 124 at the limit.
    #[cfg(unix)]
    pub fn read(&self, alias: &str, remote: &str, limit: Duration) -> io::Result<Output> {
        let ssh = self.command(alias);
        Command::new("timeout")
            .args(["--foreground", "--kill-after=1s"])
            .arg(format!("{}s", limit.as_secs_f64().max(0.001)))
            .arg(ssh.get_program())
            .args(ssh.get_args())
            .arg(remote)
            .stdin(Stdio::null())
            .output()
    }

    /// Run one remote read; this process bounds it and returns 124 at the limit.
    #[cfg(windows)]
    pub fn read(&self, alias: &str, remote: &str, limit: Duration) -> io::Result<Output> {
        bounded_output(self.command(alias).arg(remote), limit)
    }
}

/// How long streams may still deliver after the unit has ended.
#[cfg(windows)]
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// How long the processes of an ended unit may take to be gone.
#[cfg(windows)]
const END_LIMIT: Duration = Duration::from_secs(10);

/// The status `timeout` returns at its limit.
#[cfg(windows)]
const TIMED_OUT: u32 = 124;

/// Run a child to its end or to `limit`; the limit reports [`TIMED_OUT`].
///
/// The child runs in a kill unit. The end of the child, the limit and the end of this
/// process each end the unit, so no descendant such as a proxy command outlives the
/// call. The limit counts while the host is awake. The output that arrived before it is
/// kept, because it can name the cause.
///
/// The runs of the platform layer do not fit. `collect` discards that output. `gather`
/// waits at most two seconds for a stream that a process outside the unit holds, where
/// this call grants the rest of its limit.
#[cfg(windows)]
fn bounded_output(command: &Command, limit: Duration) -> io::Result<Output> {
    let started = Instant::now();
    let failed = |error: UnitError| io::Error::other(format!("ssh: {}", detail(&error)));
    let mut unit = unit::spawn(StartRecord {
        program: find_program(command.get_program())?,
        arguments: command.get_args().map(OsString::from).collect(),
        environment: unit::passed_environment(std::env::vars_os()),
        directory: std::env::current_dir()?,
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: process::priority().map_err(io::Error::other)?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .map_err(failed)?;
    let missing = || io::Error::other("ssh stream is missing");
    let (sender, chunks) = channel();
    forward(unit.stdout.take().ok_or_else(missing)?, 0, sender.clone())?;
    forward(unit.stderr.take().ok_or_else(missing)?, 1, sender)?;
    let waited = unit.wait(Some(limit)).map_err(failed)?;
    if !unit.end(TIMED_OUT, END_LIMIT).map_err(failed)? {
        return Err(io::Error::other(
            "ssh: the end of its processes is unconfirmed",
        ));
    }
    let rest = limit.saturating_sub(started.elapsed()).max(DRAIN_GRACE);
    finish(waited, &chunks, rest)
}

/// Gather the output of an ended unit for at most `limit` and give it its status.
///
/// A process outside the unit can still hold a stream open. Output that is not known
/// to be complete is no success and reports [`TIMED_OUT`].
#[cfg(windows)]
fn finish(waited: Wait, chunks: &Receiver<Chunk>, limit: Duration) -> io::Result<Output> {
    use std::os::windows::process::ExitStatusExt as _;

    let mut streams = [Vec::new(), Vec::new()];
    let complete = drain(chunks, &mut streams, Instant::now(), limit)?;
    let status = match waited {
        Wait::Exited(code) if complete => code,
        Wait::Exited(_) | Wait::DeadlineReached => TIMED_OUT,
    };
    let [stdout, stderr] = streams;
    Ok(Output {
        status: ExitStatus::from_raw(status),
        stdout,
        stderr,
    })
}

/// Find a program as a start by its bare name does: beside this program, in the system
/// and the Windows directory, then on `PATH`. A relative entry of `PATH` is passed over.
#[cfg(windows)]
fn find_program(name: &OsStr) -> io::Result<PathBuf> {
    let own = std::env::current_exe()?;
    let first = [
        own.parent().map(Path::to_path_buf),
        Some(process::system_directory().map_err(io::Error::other)?),
        Some(process::windows_directory().map_err(io::Error::other)?),
    ];
    let path = std::env::var_os("PATH").unwrap_or_default();
    first
        .into_iter()
        .flatten()
        .chain(std::env::split_paths(&path))
        .map(|directory| directory.join(name).with_extension("exe"))
        .find(|program| program.is_absolute() && program.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("start {}: program not found", name.display()),
            )
        })
}

#[cfg(windows)]
type Chunk = (usize, io::Result<Vec<u8>>);

/// Pass one stream on until it ends or nobody receives it.
///
/// shortcut: a process outside the unit that holds the stream keeps its reader thread
/// blocked; use `gather` of the platform layer once its time for such a stream is a choice.
#[cfg(windows)]
fn forward(
    mut stream: impl io::Read + Send + 'static,
    index: usize,
    sender: Sender<Chunk>,
) -> io::Result<()> {
    std::thread::Builder::new().spawn(move || {
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let chunk = match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(length) => Ok(buffer[..length].to_vec()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => Err(error),
            };
            let failed = chunk.is_err();
            if sender.send((index, chunk)).is_err() || failed {
                break;
            }
        }
    })?;
    Ok(())
}
/// Gather chunks; true once both streams ended, false at the limit.
#[cfg(windows)]
fn drain(
    chunks: &Receiver<Chunk>,
    streams: &mut [Vec<u8>; 2],
    started: Instant,
    limit: Duration,
) -> io::Result<bool> {
    loop {
        let remaining = limit.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Ok(false);
        }
        match chunks.recv_timeout(remaining) {
            Ok((index, chunk)) => streams[index].extend_from_slice(&chunk?),
            Err(RecvTimeoutError::Timeout) => return Ok(false),
            Err(RecvTimeoutError::Disconnected) => return Ok(true),
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::unit::passed_environment as child_environment;

    use super::{
        OsString, Transport, Wait, bounded_output, channel, finish, home_path, known_hosts_operand,
        unit,
    };

    /// A file that a descendant keeps open while it lives.
    struct Held(tempfile::TempDir);

    impl Held {
        fn new() -> Self {
            Self(tempfile::tempdir().expect("fixture directory"))
        }

        fn path(&self) -> PathBuf {
            self.0.path().join("held")
        }

        /// The path as the target of a redirection, whose spaces the shell reads escaped.
        fn operand(&self) -> String {
            self.path()
                .to_str()
                .expect("Unicode path")
                .replace(' ', "^ ")
        }

        /// An open that shares nothing fails beside every other open file.
        #[track_caller]
        fn assert_released(&self) {
            std::fs::File::options()
                .read(true)
                .share_mode(0)
                .open(self.path())
                .expect("the descendant wrote the file and has ended");
        }
    }

    fn shell(script: &str) -> Command {
        let mut command = Command::new("cmd");
        command.args(["/d", "/c", script]);
        command
    }

    /// # Panics
    /// Panics only if a finished child loses its status or either stream.
    /// ´test:unit:windows-bounded-child-keeps-status-and-both-streams´
    #[test]
    fn windows_bounded_child_keeps_status_and_both_streams() {
        let output = bounded_output(
            &shell("echo out& echo err>&2& exit /b 7"),
            Duration::from_mins(2),
        )
        .expect("child runs");
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"out\r\n");
        assert_eq!(output.stderr, b"err\r\n");
    }

    /// # Panics
    /// Panics only if the deadline waits for a descendant, loses earlier output or leaves
    /// the descendant running.
    /// ´test:unit:windows-deadline-returns-124-while-a-descendant-holds-the-streams´
    #[test]
    fn windows_deadline_returns_124_while_a_descendant_holds_the_streams() {
        let started = Instant::now();
        let held = Held::new();
        let output = bounded_output(
            &shell(&format!(
                "echo early& ping -n 60 127.0.0.1 >{}",
                held.operand()
            )),
            Duration::from_secs(3),
        )
        .expect("deadline is a result");
        assert!(started.elapsed() < Duration::from_secs(40));
        assert_eq!(output.status.code(), Some(124));
        assert!(output.stdout.starts_with(b"early\r\n"));
        held.assert_released();
    }

    /// # Panics
    /// Panics only if a child that ended loses its status to a descendant that holds its
    /// error stream, or the descendant outlives the call.
    /// ´test:unit:windows-ended-child-takes-its-descendants-along´
    #[test]
    fn windows_ended_child_takes_its_descendants_along() {
        let held = Held::new();
        let output = bounded_output(
            &shell(&format!(
                "start /b ping -n 60 127.0.0.1 >{}& echo out& exit /b 7",
                held.operand()
            )),
            Duration::from_secs(40),
        )
        .expect("child runs");
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"out\r\n");
        held.assert_released();
    }

    /// # Panics
    /// Panics only if output whose end is unconfirmed passes as a success, loses what
    /// arrived or is awaited past its limit, or complete output loses the child's status.
    /// ´test:unit:windows-output-without-a-confirmed-end-is-no-success´
    #[test]
    fn windows_output_without_a_confirmed_end_is_no_success() {
        let (sender, chunks) = channel();
        sender.send((0, Ok(b"out".to_vec()))).expect("chunk");
        sender.send((1, Ok(b"err".to_vec()))).expect("chunk");
        // The holder lets go by itself in the end, so an unbounded wait fails the test
        // instead of hanging it.
        let (release, held) = channel::<()>();
        let holder = std::thread::spawn(move || {
            let _ = held.recv_timeout(Duration::from_secs(30));
            drop(sender);
        });
        let cut = finish(Wait::Exited(0), &chunks, Duration::from_millis(200))
            .expect("an open stream is a result");
        assert_eq!(cut.status.code(), Some(124));
        assert_eq!(cut.stdout, b"out");
        assert_eq!(cut.stderr, b"err");

        drop(release);
        holder.join().expect("holder ends");
        for (waited, status) in [
            (Wait::Exited(0), 0),
            (Wait::Exited(7), 7),
            (Wait::DeadlineReached, 124),
        ] {
            let output = finish(waited, &chunks, Duration::from_mins(1)).expect("streams ended");
            assert_eq!(output.status.code(), Some(status));
        }
    }

    /// # Panics
    /// Panics only if an absent program is started, or
    /// the child receives another process's handles or one name twice.
    /// ´test:unit:windows-start-names-an-absent-program-and-cleans-the-environment´
    #[test]
    fn windows_start_names_an_absent_program_and_cleans_the_environment() {
        let error = bounded_output(&Command::new("superloop-absent"), Duration::from_secs(3))
            .expect_err("absent program");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            "start superloop-absent: program not found"
        );
        let entries = |names: &[&str]| {
            names
                .iter()
                .map(|name| (OsString::from(name), OsString::from(name)))
                .collect::<Vec<_>>()
        };
        let own = [
            "Path",
            "PATH",
            unit::STOP_EVENT_ENV,
            unit::INHERITED_ENV,
            "=C:",
        ];
        assert_eq!(
            child_environment(entries(&own).into_iter()),
            entries(&["Path", "=C:"])
        );
    }

    /// # Panics
    /// Panics only if ssh would read the option as another path or an unusable path is accepted.
    /// ´test:unit:windows-ssh-operands-carry-spaces-separators-and-percent´
    #[test]
    fn windows_ssh_operands_carry_spaces_separators_and_percent() {
        let transport = Transport {
            config: PathBuf::from(r"C:\fixture\config"),
            keys: known_hosts_operand(Path::new(r"C:\fix ture\50%\keys")).expect("operand"),
        };
        let command = transport.command("alpha");
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_str().expect("argument is Unicode"))
            .collect();
        assert_eq!(command.get_program(), "ssh");
        assert_eq!(arguments[..2], ["-F", r"C:\fixture\config"]);
        assert!(arguments.contains(&"GlobalKnownHostsFile=NUL"));
        assert!(arguments.contains(&"StrictHostKeyChecking=yes"));
        assert!(arguments.contains(&r#"UserKnownHostsFile="C:/fix ture/50%%/keys""#));
        assert_eq!(arguments.last(), Some(&"alpha"));
        for path in [r"\\?\C:\fixture\keys", r"C:\fixture\${NAME}\keys"] {
            let error = known_hosts_operand(Path::new(path)).expect_err("path refuses");
            assert!(error.to_string().starts_with("name-not-representable: "));
        }
    }

    /// # Panics
    /// Panics only if the user root is not the absolute profile directory.
    /// ´test:unit:windows-user-root-is-the-profile-directory´
    #[test]
    fn windows_user_root_is_the_profile_directory() {
        let profile = std::env::home_dir().expect("profile directory");
        assert!(profile.is_absolute());
        assert_eq!(
            home_path(".ssh/config").expect("user path"),
            profile.join(".ssh/config")
        );
    }
}
