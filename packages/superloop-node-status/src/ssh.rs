use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
use std::time::Duration;
#[cfg(windows)]
use std::{
    ffi::OsString, os::windows::process::ExitStatusExt as _, process::ExitStatus, time::Instant,
};
#[cfg(windows)]
use superloop_cli_common::platform::{
    collect::{self, CollectError},
    detail, process,
    unit::{self, Limits, StartRecord, Stream},
};

/// The Unix null device: SSH finds no global host keys there.
#[cfg(unix)]
const NO_GLOBAL_KEYS: &str = "GlobalKnownHostsFile=/dev/null";
/// The Windows null device, reserved by the system in every directory.
#[cfg(windows)]
const NO_GLOBAL_KEYS: &str = "GlobalKnownHostsFile=NUL";

/// Bytes that a reading accepts on each output, far above a load line and the
/// messages of SSH.
#[cfg(windows)]
const OUTPUT_LIMIT: usize = 1 << 20;

pub fn name(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Resolve below the user root, which Unix takes from the required `HOME`.
#[cfg(unix)]
pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(relative))
        .ok_or_else(|| io::Error::other("HOME is required"))
}

/// Resolve below the user root, which Windows takes from the profile directory;
/// `HOME` is not consulted.
#[cfg(windows)]
pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::home_dir()
        .map(|home| home.join(relative))
        .ok_or_else(|| io::Error::other("the user profile directory is required"))
}

/// Spell the host-key file for SSH; a Unix path passes through unchanged.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Windows sibling refuses paths that SSH cannot name"
)]
fn known_hosts_operand(keys: &Path) -> io::Result<String> {
    Ok(keys.display().to_string())
}

/// Spell the host-key file for SSH. The option value is a list of words with
/// backslash escapes and percent tokens, so a Windows path is quoted, written
/// with forward slashes and has its percent signs doubled. A verbatim path has
/// no forward-slash form and `${` has no escape; both refuse.
#[cfg(windows)]
fn known_hosts_operand(keys: &Path) -> io::Result<String> {
    keys.to_str()
        .filter(|text| !text.starts_with(r"\\?\") && !text.contains("${"))
        .map(|text| format!("\"{}\"", text.replace('\\', "/").replace('%', "%%")))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "name-not-representable: configuration known-hosts=\"{}\"",
                    keys.to_string_lossy().escape_debug()
                ),
            )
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

/// Locate the OpenSSH client that Windows installs in its system directory.
///
/// No search applies: it would prefer a program beside this one and otherwise
/// take any `ssh` in `PATH`, whose reading of `NUL` and drive paths is unknown.
#[cfg(windows)]
fn system_client(system: &Path) -> io::Result<PathBuf> {
    Some(system.join(r"OpenSSH\ssh.exe"))
        .filter(|program| program.is_absolute() && program.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "host-unsupported: superloop-node-status requires the OpenSSH client in the Windows system directory",
            )
        })
}

/// Describe a start that takes over this process's environment, directory and
/// priority, reads nothing and hands both output streams back.
#[cfg(windows)]
fn start_record(program: PathBuf, arguments: Vec<OsString>) -> io::Result<StartRecord> {
    Ok(StartRecord {
        program,
        arguments,
        environment: unit::passed_environment(std::env::vars_os()),
        directory: std::env::current_dir()?,
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: process::priority().map_err(|error| io::Error::other(detail(&error)))?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
}

/// Run a child to its end or to the deadline. Every return ends the child and all
/// its descendants; the end of the child completes its output, so a descendant that
/// still holds a stream then does not delay the reading.
///
/// The inner error describes a run without an accepted output, which no status of
/// the child can imitate: a missed deadline, or output that is too long or that a
/// process beyond the reach of the unit holds open.
#[cfg(windows)]
fn bounded(record: StartRecord, limit: Duration) -> io::Result<Result<Output, String>> {
    let started = Instant::now();
    let unit = unit::spawn(record).map_err(|error| io::Error::other(detail(&error)))?;
    let remaining = limit.saturating_sub(started.elapsed());
    match collect::collect(unit, None, OUTPUT_LIMIT, remaining) {
        Ok(ended) => Ok(Ok(Output {
            status: ExitStatus::from_raw(ended.code),
            stdout: ended.stdout,
            stderr: ended.stderr,
        })),
        Err(CollectError::Deadline) => Ok(Err(crate::deadline(limit))),
        Err(error @ (CollectError::OutputExceeded(_) | CollectError::StreamHeldOpen(_))) => {
            Ok(Err(format!("output_refused=\"{error}\"")))
        }
        Err(error) => Err(io::Error::other(detail(&error))),
    }
}

pub struct Transport {
    config: PathBuf,
    keys: String,
    #[cfg(windows)]
    client: PathBuf,
}

impl Transport {
    pub fn new(config: Option<PathBuf>, keys: &Path, aliases: &[String]) -> io::Result<Self> {
        let config = config
            .map_or_else(|| home_path(".ssh/config"), Ok)
            .map_err(|error| io::Error::other(format!("configuration SSH config: {error}")))?;
        let metadata = fs::metadata(keys).map_err(|error| {
            io::Error::other(format!(
                "configuration known-hosts=\"{}\": {error}",
                keys.to_string_lossy().escape_debug()
            ))
        })?;
        if !keys.is_absolute() || !metadata.is_file() {
            return Err(io::Error::other(format!(
                "configuration known-hosts=\"{}\": expected an absolute regular file",
                keys.to_string_lossy().escape_debug()
            )));
        }
        let keys = known_hosts_operand(keys)?;
        let base = config
            .parent()
            .ok_or_else(|| io::Error::other("SSH config parent"))?;
        for alias in aliases {
            let declared =
                declares(&config, base, alias, &mut BTreeSet::new()).map_err(|error| {
                    io::Error::other(format!(
                        "configuration alias={alias} ssh_config=\"{}\": {error}",
                        config.to_string_lossy().escape_debug()
                    ))
                })?;
            if !name(alias) || !declared {
                return Err(io::Error::other(format!(
                    "configuration alias={alias} ssh_config=\"{}\": unknown or invalid SSH alias",
                    config.to_string_lossy().escape_debug()
                )));
            }
        }
        Ok(Self {
            config,
            keys,
            #[cfg(windows)]
            client: system_client(
                &process::system_directory().map_err(|error| io::Error::other(detail(&error)))?,
            )?,
        })
    }

    /// The SSH call up to its remote command. Windows takes only the arguments
    /// from it and starts the located client in place of a searched `ssh`.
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
        command
    }

    /// Read through the `timeout` program, which ends SSH at the limit and
    /// reports that in its own status, so there is always an output.
    #[cfg(unix)]
    pub fn read(
        &self,
        alias: &str,
        remote: &str,
        limit: Duration,
    ) -> io::Result<Result<Output, String>> {
        let ssh = self.command(alias);
        Command::new("timeout")
            .args(["--foreground", "--kill-after=1s"])
            .arg(format!("{}s", limit.as_secs_f64().max(0.001)))
            .arg(ssh.get_program())
            .args(ssh.get_args())
            .arg(remote)
            .stdin(Stdio::null())
            .output()
            .map(Ok)
    }

    /// Read with the limit kept in this process, which ends SSH and everything it
    /// started; without an accepted output the inner error says why.
    #[cfg(windows)]
    pub fn read(
        &self,
        alias: &str,
        remote: &str,
        limit: Duration,
    ) -> io::Result<Result<Output, String>> {
        let mut arguments: Vec<_> = self
            .command(alias)
            .get_args()
            .map(ToOwned::to_owned)
            .collect();
        arguments.push(remote.into());
        bounded(start_record(self.client.clone(), arguments)?, limit)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::{io::Write as _, process::ExitCode, thread};
    use superloop_cli_common::platform::unit::passed_environment as child_environment;
    use superloop_test_support::stand_in::{Case, StandIn};

    const CHILD: &str = "NODE_STATUS_TEST_CHILD";
    const LOCK: &str = "NODE_STATUS_TEST_LOCK";

    const FIXTURE: [&str; 2] = ["--exact", "ssh::tests::bounded_child_fixture"];

    fn fixture(mode: &str) -> StartRecord {
        let program = std::env::current_exe().unwrap();
        let mut record = start_record(program, FIXTURE.map(Into::into).into()).unwrap();
        record.environment.push((CHILD.into(), mode.into()));
        record
    }

    /// Run a fixture whose idle process holds a lock, and find the lock released.
    fn run_releases_the_lock(mode: &str, limit: Duration) -> Result<Output, String> {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("lock");
        let mut record = fixture(mode);
        record.environment.push((LOCK.into(), path.clone().into()));
        let started = Instant::now();
        let result = bounded(record, limit).unwrap();
        // A surviving holder would keep the lock for its whole idle minute.
        let released = fs::File::open(&path).unwrap();
        released.lock().unwrap();
        assert!(started.elapsed() < Duration::from_secs(50));
        assert_eq!(io::read_to_string(&released).unwrap(), "held");
        result
    }

    /// Stands in for SSH when a test below reexecutes this image: `idle` holds
    /// a lock far past the deadline, `orphan` ends and leaves such an idle process
    /// that keeps the inherited output open, and `full` and `loud` write as much
    /// as a reading accepts and more.
    ///
    /// # Panics
    /// Panics when the selected mode asks for a failing child.
    /// ´test:unit:bounded-child-fixture´
    #[test]
    fn bounded_child_fixture() {
        match std::env::var(CHILD).unwrap_or_default().as_str() {
            "idle" => {
                let mut held = fs::File::create(std::env::var_os(LOCK).unwrap()).unwrap();
                held.lock().unwrap();
                held.write_all(b"held").unwrap();
                thread::sleep(Duration::from_secs(60));
            }
            "orphan" => {
                drop(
                    Command::new(std::env::current_exe().unwrap())
                        .args(FIXTURE)
                        .env(CHILD, "idle")
                        .spawn()
                        .unwrap(),
                );
                let lock = std::env::var_os(LOCK).unwrap();
                while fs::metadata(&lock).map_or(0, |found| found.len()) == 0 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            // The test harness writes its own lines to the standard output.
            "full" => io::stderr().write_all(&vec![b'x'; OUTPUT_LIMIT]).unwrap(),
            "loud" => io::stderr()
                .write_all(&vec![b'x'; OUTPUT_LIMIT + 1])
                .unwrap(),
            mode => assert_ne!(mode, "fail"),
        }
    }

    /// # Panics
    /// Panics if a finished child loses its status or its output.
    /// ´test:unit:bounded-read-keeps-status-and-output´
    #[test]
    fn bounded_read_keeps_status_and_output() {
        let limit = Duration::from_secs(60);
        let passed = bounded(fixture("pass"), limit).unwrap().unwrap();
        assert!(passed.status.success());
        assert!(String::from_utf8_lossy(&passed.stdout).contains("1 passed"));
        let failed = bounded(fixture("fail"), limit).unwrap().unwrap();
        assert_eq!(failed.status.code(), Some(101));
    }

    /// # Panics
    /// Panics if output up to the limit is refused, or if longer output is
    /// accepted or returned in part.
    /// ´test:unit:bounded-read-refuses-output-above-its-limit´
    #[test]
    fn bounded_read_refuses_output_above_its_limit() {
        let limit = Duration::from_secs(60);
        let full = bounded(fixture("full"), limit).unwrap().unwrap();
        assert!(full.status.success());
        assert_eq!(full.stderr.len(), OUTPUT_LIMIT);
        assert_eq!(
            bounded(fixture("loud"), limit).unwrap().unwrap_err(),
            "output_refused=\"the standard error of the run exceeded its limit\""
        );
    }

    /// # Panics
    /// Panics if an idle child outlives its deadline or appears to have ended.
    /// ´test:unit:bounded-read-ends-an-idle-child-at-the-deadline´
    #[test]
    fn bounded_read_ends_an_idle_child_at_the_deadline() {
        // The child must start and take the lock in time, even on a busy host.
        let limit = Duration::from_secs(20);
        let started = Instant::now();
        let missed = run_releases_the_lock("idle", limit).unwrap_err();
        assert_eq!(missed, "deadline_ms=20000 expired");
        assert!(started.elapsed() >= limit);
    }

    /// A proxy command stands in the same place: ending the child alone would
    /// leave the descendant with the lock and the output.
    ///
    /// # Panics
    /// Panics if a descendant outlives the child or holds up its result.
    /// ´test:unit:bounded-read-ends-descendants-with-the-child´
    #[test]
    fn bounded_read_ends_descendants_with_the_child() {
        let output = run_releases_the_lock("orphan", Duration::from_secs(45)).unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    /// # Panics
    /// Panics if names that differ only in case stop the start, or if the child
    /// gets another entry than the host's lookup finds here.
    /// ´test:unit:child-environment-keeps-the-first-of-names-differing-in-case´
    #[test]
    fn child_environment_keeps_the_first_of_names_differing_in_case() {
        let pairs = |entries: &[(&str, &str)]| -> Vec<(OsString, OsString)> {
            entries
                .iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect()
        };
        let given = pairs(&[
            ("HTTP_PROXY", "first"),
            ("Superloop_Stop_Event", "4"),
            ("Superloop_Inherited_Handles", "4"),
            ("http_proxy", "second"),
            ("NO_PROXY", "kept"),
        ]);
        let kept = child_environment(given.clone());
        assert_eq!(
            kept,
            pairs(&[("HTTP_PROXY", "first"), ("NO_PROXY", "kept")])
        );
        let mut record = fixture("pass");
        let inherited = std::mem::take(&mut record.environment);
        record.environment = child_environment(given.into_iter().chain(inherited));
        let output = bounded(record, Duration::from_secs(60)).unwrap().unwrap();
        assert!(output.status.success());
    }

    /// # Panics
    /// Panics if a failed start loses its cause or passes for a missed deadline.
    /// ´test:unit:bounded-read-names-a-failed-start´
    #[test]
    fn bounded_read_names_a_failed_start() {
        let root = tempfile::tempdir().unwrap();
        let mut record = fixture("pass");
        record.program = root.path().join("ssh.exe");
        fs::write(&record.program, "no image").unwrap();
        let error = bounded(record, Duration::from_secs(60)).unwrap_err();
        assert!(error.to_string().contains("is no executable image"));
        let mut record = fixture("pass");
        record.directory = PathBuf::from("relative");
        let error = bounded(record, Duration::from_secs(60)).unwrap_err();
        assert!(error.to_string().starts_with("unit::directory failed: "));
    }

    /// # Panics
    /// Panics if anything but an installed system client is accepted.
    /// ´test:unit:windows-client-is-the-system-one-or-refuses´
    #[test]
    fn windows_client_is_the_system_one_or_refuses() {
        let root = tempfile::tempdir().unwrap();
        for absent in [Path::new("System32"), root.path()] {
            let error = system_client(absent).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert_eq!(
                error.to_string(),
                "host-unsupported: superloop-node-status requires the OpenSSH client in the Windows system directory"
            );
        }
        let program = root.path().join(r"OpenSSH\ssh.exe");
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        fs::write(&program, "").unwrap();
        assert_eq!(system_client(root.path()).unwrap(), program);
    }

    /// # Panics
    /// Panics if SSH would read a host-key path other than the given one.
    /// ´test:unit:windows-host-key-path-stays-one-literal-word´
    #[test]
    fn windows_host_key_path_stays_one_literal_word() {
        let operand = known_hosts_operand(Path::new(r"C:\Fixture Root\50%h\keys")).unwrap();
        assert_eq!(operand, "\"C:/Fixture Root/50%%h/keys\"");
        for path in [r"\\?\C:\fixture\keys", r"C:\fixture\${NAME}\keys"] {
            let error = known_hosts_operand(Path::new(path)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().starts_with("name-not-representable: "));
        }
        let transport = Transport {
            config: PathBuf::from("config"),
            keys: operand,
            client: PathBuf::new(),
        };
        let command = transport.command("alpha-loop");
        let arguments: Vec<_> = command.get_args().collect();
        assert!(arguments.contains(&"GlobalKnownHostsFile=NUL".as_ref()));
        assert!(arguments.contains(&"UserKnownHostsFile=\"C:/Fixture Root/50%%h/keys\"".as_ref()));
    }

    /// Standard output, standard error, status and delay of one stand-in answer.
    type Reply = (&'static str, &'static str, u8, u64);

    const HALF: Reply = ("8 4 3 2\n", "", 0, 0);
    const EIGHTH: Reply = ("16 2 3 4\r\n", "", 0, 0);
    const FAILED: Reply = ("", "earlier detail\nfixture transport failed\n", 255, 0);

    /// `NODES`, both answers, the limit in milliseconds, the lighter node and one
    /// expected line.
    type Reading = (
        &'static str,
        Reply,
        Reply,
        u64,
        Option<&'static str>,
        &'static str,
    );

    /// One byte above what a reading accepts.
    const LOUD: Reply = (
        match std::str::from_utf8(&[b'x'; OUTPUT_LIMIT + 1]) {
            Ok(text) => text,
            Err(_) => "",
        },
        "",
        0,
        0,
    );

    const READINGS: [Reading; 10] = [
        (
            "alpha beta",
            LOUD,
            EIGHTH,
            60_000,
            Some("beta"),
            "alpha unreachable transport alias=alpha-first output_refused=\"the standard output of the run exceeded its limit\"",
        ),
        (
            "alpha beta",
            HALF,
            EIGHTH,
            60_000,
            Some("beta"),
            "alpha cores=8 load=4 3 2 ratio=0.500",
        ),
        (
            "alpha beta",
            HALF,
            EIGHTH,
            60_000,
            Some("beta"),
            "beta cores=16 load=2 3 4 ratio=0.125",
        ),
        (
            "alpha",
            HALF,
            EIGHTH,
            60_000,
            Some("alpha"),
            "alpha cores=8 load=4 3 2 ratio=0.500",
        ),
        (
            "alpha beta",
            HALF,
            HALF,
            60_000,
            Some("alpha"),
            "beta cores=8 load=4 3 2 ratio=0.500",
        ),
        (
            "alpha beta",
            FAILED,
            EIGHTH,
            60_000,
            Some("beta"),
            "alpha unreachable transport alias=alpha-first ssh_exit=255 stderr_last=\"fixture transport failed\"",
        ),
        (
            "alpha beta",
            FAILED,
            FAILED,
            60_000,
            None,
            "beta unreachable transport alias=beta-first ssh_exit=255 stderr_last=\"fixture transport failed\"",
        ),
        (
            "alpha",
            ("0 nan 1 2\n", "", 0, 0),
            HALF,
            60_000,
            None,
            "alpha invalid-load load alias=alpha-first unparsed=\"0 nan 1 2\\n\"",
        ),
        (
            "alpha",
            ("", "", 124, 0),
            HALF,
            60_000,
            None,
            "alpha unreachable transport alias=alpha-first ssh_exit=124 stderr_last=\"\"",
        ),
        (
            "alpha",
            ("8 4 3 2\n", "", 0, 30_000),
            HALF,
            500,
            None,
            "alpha unreachable transport alias=alpha-first deadline_ms=500 expired",
        ),
    ];

    /// Expect the whole argument list of one reading, so any other call fails.
    fn expected_call(config: &Path, keys: &Path, alias: &str, reply: Reply) -> Case {
        let mut arguments = vec!["-F".to_owned(), config.to_str().unwrap().to_owned()];
        let pinned = keys.to_str().unwrap().replace('\\', "/").replace('%', "%%");
        let pinned = format!("UserKnownHostsFile=\"{pinned}\"");
        for option in [
            "ConnectTimeout=5",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=1",
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "GlobalKnownHostsFile=NUL",
            "VerifyHostKeyDNS=no",
            "KnownHostsCommand=none",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ControlPersist=no",
            &pinned,
        ] {
            arguments.extend(["-o".to_owned(), option.to_owned()]);
        }
        arguments.extend([
            alias.to_owned(),
            "echo \"$(nproc) $(cut -d\" \" -f1-3 /proc/loadavg)\"".to_owned(),
        ]);
        let (stdout, stderr, status, delay_ms) = reply;
        Case {
            arguments,
            delay_ms,
            stdout: stdout.into(),
            stderr: stderr.into(),
            status,
            ..Case::default()
        }
    }

    /// The stand-in takes the place of the located client.
    ///
    /// # Panics
    /// Panics if fixture setup fails, the stand-in is not bound, or a reading, the
    /// duration line, the diagnostics or the status is misreported.
    /// ´test:unit:windows-load-comparison-names-each-peer-and-the-lighter-node´
    #[test]
    fn windows_load_comparison_names_each_peer_and_the_lighter_node() {
        let stand_in = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
            .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("client config");
        let keys = root.path().join("client keys");
        fs::write(&config, "Host alpha-* beta-*\n HostName fixture.invalid\n").unwrap();
        fs::write(&keys, "fixture key\n").unwrap();
        let ssh = StandIn::default()
            .publish(stand_in.as_ref(), root.path(), "ssh")
            .unwrap();
        for (nodes, alpha, beta, limit, lighter, line) in READINGS {
            StandIn {
                record: None,
                cases: vec![
                    expected_call(&config, &keys, "alpha-first", alpha),
                    expected_call(&config, &keys, "beta-first", beta),
                ],
            }
            .replace_table(&ssh)
            .unwrap();
            let nodes: Vec<_> = nodes.split(' ').collect();
            let aliases: Vec<_> = nodes.iter().map(|node| format!("{node}-first")).collect();
            let mut transport = Transport::new(Some(config.clone()), &keys, &aliases).unwrap();
            transport.client.clone_from(&ssh);
            let mut out = Vec::new();
            let result = crate::compare(
                &transport,
                &nodes,
                &aliases,
                Duration::from_millis(limit),
                &mut out,
            );
            let failure = result.as_ref().err().map(ToString::to_string);
            let mut diagnostics = Vec::new();
            let elapsed = Duration::from_millis(1_234);
            let status = crate::conclude(result, elapsed, &mut out, &mut diagnostics);
            let text = String::from_utf8(out).unwrap();
            let diagnostics = String::from_utf8(diagnostics).unwrap();
            assert!(
                text.lines().any(|found| found == line),
                "{text}{diagnostics}"
            );
            if let Some(node) = lighter {
                assert_eq!(status, ExitCode::SUCCESS);
                assert_eq!(diagnostics, "");
                assert!(text.ends_with(&format!("LIGHTER={node}\nNODE-STATUS-DURATION-MS 1234\n")));
            } else {
                assert_eq!(status, ExitCode::FAILURE);
                assert!(text.ends_with("\nNODE-STATUS-DURATION-MS 1234\n"));
                assert!(!text.contains("LIGHTER="));
                let (_, cause) = line.split_once(' ').unwrap();
                let (_, cause) = cause.split_once(' ').unwrap();
                let error = failure.unwrap();
                assert!(error.contains(cause), "{error}");
                assert_eq!(diagnostics, format!("NODE-STATUS-FAILED {error}\n"));
            }
            assert_eq!(fs::read(&keys).unwrap(), b"fixture key\n");
        }
    }
}
