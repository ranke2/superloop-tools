use std::collections::BTreeSet;
#[cfg(windows)]
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;
#[cfg(windows)]
use superloop_cli_common::platform::{
    collect::{CollectError, collect},
    process::system_directory,
    unit::{self, Limits, Priority, STOP_EVENT_ENV, StartRecord, Stream},
};

/// The host's empty device in place of ambient global host keys.
#[cfg(unix)]
const NO_GLOBAL_KEYS: &str = "GlobalKnownHostsFile=/dev/null";
/// The host's empty device in place of ambient global host keys.
#[cfg(windows)]
const NO_GLOBAL_KEYS: &str = "GlobalKnownHostsFile=NUL";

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

/// Resolve below the user root that `HOME` names.
#[cfg(unix)]
pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(relative))
        .ok_or_else(|| io::Error::other("HOME is required"))
}

/// Resolve below the profile directory; `HOME` is not read.
#[cfg(windows)]
pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::home_dir()
        .map(|home| home.join(relative))
        .ok_or_else(|| io::Error::other("the user profile directory is required"))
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

/// The key file as `ssh` reads it from one option value.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Windows refuses paths the option cannot carry"
)]
fn known_hosts_operand(path: &Path) -> io::Result<String> {
    Ok(path.display().to_string())
}

/// The key file as `ssh` reads it from one option value.
///
/// The option splits at blanks, treats a backslash as an escape and expands
/// `%` and `${`. Quotes, forward slashes and a doubled percent sign keep a
/// drive path whole; any other path refuses.
#[cfg(windows)]
pub fn known_hosts_operand(path: &Path) -> io::Result<String> {
    use std::path::{Component, Prefix};

    let on_drive = matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    );
    path.to_str()
        .filter(|text| on_drive && !text.contains("${"))
        .map(|text| format!("\"{}\"", text.replace('\\', "/").replace('%', "%%")))
        .ok_or_else(|| {
            crate::host::refuse(format!(
                "name-not-representable: known-hosts {}",
                path.display()
            ))
        })
}

/// Run one program to completion within `limit`, or end it with status 124.
///
/// The program runs in a kill unit, and nobody stops the run from outside. The
/// return confirms that the program and its descendants, such as a proxy command,
/// have ended; an unconfirmed end is an error, also after the limit. Descendants end
/// with the program, so the output is complete for what the program itself waits
/// for. The end of this process ends the unit too. `command` supplies the absolute
/// program and its arguments; the environment and the working directory are the
/// caller's.
#[cfg(windows)]
pub fn bounded(command: &Command, limit: Duration) -> io::Result<Output> {
    use std::os::windows::process::ExitStatusExt as _;

    const EXPIRED: u32 = 124;
    let started = Instant::now();
    let failure = |error: &dyn std::error::Error| {
        crate::host::failure(command.get_program().display(), error)
    };
    let unit = unit::spawn(StartRecord {
        program: command.get_program().into(),
        arguments: command.get_args().map(OsString::from).collect(),
        // A stop event of this process names no object in the child.
        environment: std::env::vars_os()
            .filter(|(name, _)| !unit::same_name(name, STOP_EVENT_ENV.as_ref()))
            .collect(),
        directory: std::env::current_dir()?,
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .map_err(|error| failure(&error))?;
    // The streams have no size limit, as on Unix.
    let left = limit.saturating_sub(started.elapsed());
    let (code, stdout, stderr) = match collect(unit, None, usize::MAX, left) {
        Ok(run) => (run.code, run.stdout, run.stderr),
        Err(CollectError::Deadline) => (EXPIRED, Vec::new(), Vec::new()),
        Err(error) => return Err(failure(&error)),
    };
    Ok(Output {
        status: std::process::ExitStatus::from_raw(code),
        stdout,
        stderr,
    })
}

/// The `ssh` that the program search finds.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Windows refuses a host without its own client"
)]
fn client() -> io::Result<Command> {
    Ok(Command::new("ssh"))
}

/// The `ssh` of the Windows system directory, never one found by search.
///
/// The host's search prefers a program beside this one and otherwise takes any
/// `ssh` in `PATH`, whose reading of `NUL` and drive paths is unknown. The host
/// names the directory; the environment has no part in it.
#[cfg(windows)]
fn client() -> io::Result<Command> {
    let system = system_directory()
        .map_err(|error| crate::host::failure("Windows system directory", &error))?;
    let program = system_client(&system)?;
    Ok(Command::new(program))
}

/// Locate the OpenSSH client that Windows installs below its system directory.
#[cfg(windows)]
pub fn system_client(system: &Path) -> io::Result<PathBuf> {
    Some(system.join(r"OpenSSH\ssh.exe"))
        .filter(|program| program.is_absolute() && program.is_file())
        .ok_or_else(|| {
            crate::host::refuse(
                "host-unsupported: superloop-steward requires the OpenSSH client in the Windows system directory",
            )
        })
}

pub struct Transport {
    config: PathBuf,
    keys: String,
}

impl Transport {
    pub fn send(&self, alias: &str, remote: &str) -> io::Result<u8> {
        let status = self
            .command(alias)?
            .arg(remote)
            .stdin(Stdio::null())
            .status()?;
        Ok(status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1))
    }
    pub fn new(config: Option<PathBuf>, keys: &Path, aliases: &[String]) -> io::Result<Self> {
        let config = config.map_or_else(|| home_path(".ssh/config"), Ok)?;
        if !keys.is_absolute() || !fs::metadata(keys)?.is_file() {
            return Err(io::Error::other(
                "known-hosts must be an absolute regular file",
            ));
        }
        let keys = known_hosts_operand(keys)?;
        let base = config
            .parent()
            .ok_or_else(|| io::Error::other("SSH config parent"))?;
        for alias in aliases {
            if !name(alias) || !declares(&config, base, alias, &mut BTreeSet::new())? {
                return Err(io::Error::other(format!("unknown ssh alias: {alias}")));
            }
        }
        Ok(Self { config, keys })
    }

    pub fn command(&self, alias: &str) -> io::Result<Command> {
        let mut command = client()?;
        command.arg("-F").arg(&self.config);
        for option in [
            "ConnectTimeout=5",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=1",
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            NO_GLOBAL_KEYS,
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
        Ok(command)
    }

    /// Run one remote command under `timeout`, which reports expiry as 124.
    #[cfg(unix)]
    pub fn read(&self, alias: &str, remote: &str, limit: Duration) -> io::Result<Output> {
        let ssh = self.command(alias)?;
        Command::new("timeout")
            .args(["--foreground", "--kill-after=1s"])
            .arg(format!("{}s", limit.as_secs_f64().max(0.001)))
            .arg(ssh.get_program())
            .args(ssh.get_args())
            .arg(remote)
            .stdin(Stdio::null())
            .output()
    }

    /// Run one remote command under [`bounded`], which reports expiry as 124.
    #[cfg(windows)]
    pub fn read(&self, alias: &str, remote: &str, limit: Duration) -> io::Result<Output> {
        bounded(self.command(alias)?.arg(remote), limit)
    }
}
