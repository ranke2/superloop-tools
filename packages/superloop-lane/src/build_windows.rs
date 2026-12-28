//! Windows sibling of the bounded child runner, the digest and the publication.
//!
//! Every child runs in a unit of its own. Before a result or an error after the start is
//! returned, no process is left in the unit and every process seen in it has ended.
//! [`Unit::end`] names the one descendant that this does not cover.

use std::cell::RefCell;
use std::io::Cursor;
use std::os::windows::io::AsHandle as _;
use std::os::windows::process::ExitStatusExt as _;
use std::thread::JoinHandle;

use sha2::{Digest as _, Sha256};
use superloop_cli_common::platform::clock::awake_clock;
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, identity};
use superloop_cli_common::platform::process::priority;
use superloop_cli_common::platform::publish::{self, Existing, PublishError};
use superloop_cli_common::platform::unit::{Limits, StartRecord, Stream, Unit, Wait, spawn};

use super::*;
use crate::account::Account;
use crate::host_refusal::{detail, refused};
use crate::pinned::{image_machine, private_policy};

/// Exit code of a forcibly ended process, the host's own code for an end by Ctrl+C.
const STOPPED: u32 = 0xC000_013A;
/// The host's code for a read of bytes that another program locked.
const LOCK_VIOLATION: i32 = 33;
const POLL: Duration = Duration::from_millis(20);
/// The processor whose programs this host runs without emulation.
pub(super) const MACHINE: u16 = if cfg!(target_arch = "aarch64") {
    0xAA64
} else {
    0x8664
};

/// Read a bounded regular file whose name is no link.
///
/// A short name or a second name in the same folder opens a credential file without
/// spelling its reserved name, so the opened file is compared with the files that the
/// reserved names open.
pub(super) fn opened_source(
    path: &Path,
    name: &str,
    limit: u64,
    must_execute: bool,
) -> Result<(fs::File, Vec<u8>), LaneError> {
    let refusal = |reason: &str| {
        LaneError::input(
            "build-input",
            format!("{name} {}: {reason}", path.display()),
        )
    };
    let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
        return Err(refusal("path names no file"));
    };
    let parent =
        Dir::open_root_with(parent, Access::Traverse).map_err(|error| refusal(&detail(&error)))?;
    let mut file = parent
        .open_file(Path::new(leaf), Access::Read)
        .map_err(|error| refusal(&detail(&error)))?;
    let opened = identity(file.as_handle()).map_err(|error| refusal(&detail(&error)))?;
    for reserved in VENDOR_AUTH_NAMES.iter().chain(&AGY_AUTH_NAMES) {
        match parent.open_file(Path::new(reserved), Access::Traverse) {
            Ok(credential) => {
                if identity(credential.as_handle()).map_err(|error| refusal(&detail(&error)))?
                    == opened
                {
                    return Err(credential_input(path));
                }
            }
            // No file, or an object that is not the regular file opened above.
            Err(DirError::NotFound | DirError::KindMismatch | DirError::LinkRefused(_)) => {}
            Err(error) => return Err(refusal(&format!("{reserved}: {}", detail(&error)))),
        }
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refusal(&error.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(refusal(&format!("file exceeds {limit} bytes")));
    }
    if must_execute && !matches!(image_machine(&mut Cursor::new(&bytes)), Ok(Some(_))) {
        return Err(refusal("file is no executable image"));
    }
    Ok((file, bytes))
}

/// Digest bytes in this process, as lower-case hexadecimal text.
pub fn hex_digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Digest everything that is left to read, without holding it in memory.
pub fn read_digest(source: &mut impl std::io::Read) -> std::io::Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        match source.read(&mut buffer)? {
            0 => return Ok(hex(&digest.finalize())),
            length => digest.update(&buffer[..length]),
        }
    }
}

fn hex(digest: &[u8]) -> String {
    use std::fmt::Write as _;

    digest
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            write!(text, "{byte:02x}").expect("writing to a string succeeds");
            text
        })
}

/// Digest bytes in this process; the directory only serves the Unix hashing program.
///
/// # Errors
///
/// None; the result has the form of the Unix sibling.
pub fn sha256_bytes(bytes: &[u8], _cwd: &Path) -> Result<String, LaneError> {
    Ok(hex_digest(bytes))
}

/// Require a program image for this host's processor. Every Windows program loads
/// libraries of the host, so the file alone does not show which others it needs.
///
/// # Errors
///
/// Refuses a script, a library, and an image for another processor.
pub fn standalone_codex(bytes: &[u8], path: &Path) -> Result<(), LaneError> {
    match image_machine(&mut Cursor::new(bytes)) {
        Ok(Some(MACHINE)) => Ok(()),
        _ => Err(LaneError::input(
            "build-input",
            format!(
                "{} is no Codex program image for this processor; scripts and wrappers have unmeasured interpreters",
                path.display()
            ),
        )),
    }
}

/// Run one child to its end, its output limit or its deadline. The child receives
/// exactly the given environment, and an empty standard input when none is given.
///
/// A result means that the unit is empty and that every process seen in it has ended. A
/// descendant that starts and is ended with its job between two looks is not awaited, and
/// can hold its files for a moment longer. An error after the start ends the unit in the
/// same way first, and its text names a unit that did not end. The deadline counts only
/// time during which the host is awake.
///
/// The checked program is held until its start has returned. The platform layer's
/// `collect` does not take the place of this run: it ends the descendants with the first
/// process and gives a failure log no partial output.
pub(super) fn run_child_with_end(
    spec: &ChildSpec,
    input: Option<&[u8]>,
    failure_log: Option<(&Path, &str)>,
    on_start: impl FnOnce(u32) -> Result<(), LaneError>,
    end: &mut ChildEnd,
) -> Result<ChildResult, LaneError> {
    let failed = |error: &dyn std::error::Error| {
        LaneError::operation(
            spec.name,
            format!("{}: {}", spec.program.display(), detail(error)),
        )
    };
    *end = ChildEnd::default();
    let program = crate::pinned::hold_program(&spec.program, Account::Owner)?;
    if spec
        .capabilities
        .as_ref()
        .is_some_and(|held| *held != loop_home::CommandDescriptors::default())
    {
        // The values of inherited objects exist only after the start, so no argument
        // could name them to the child.
        return Err(refused(spec.name, "an announcement of inherited handles"));
    }
    let mut unit = spawn(StartRecord {
        program: spec.program.clone(),
        arguments: spec.argv.iter().map(Into::into).collect(),
        environment: spec
            .environment
            .iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect(),
        directory: spec.cwd.clone(),
        inherited: Vec::new(),
        stdin: if input.is_some() {
            Stream::Pipe
        } else {
            Stream::Null
        },
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: priority().map_err(|error| failed(&error))?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .map_err(|error| failed(&error))?;
    drop(program);
    let overflow = Arc::new(AtomicBool::new(false));
    let mut workers = (None, None, None);
    let observed = observe_child(
        &mut unit,
        spec,
        input,
        on_start,
        end,
        &overflow,
        &mut workers,
    );
    let emptied = empty_unit(&unit, spec);
    end.emptied = emptied.is_ok();
    let (status, exceeded) = match observed {
        Ok(observed) => emptied.map(|()| observed)?,
        Err(mut error) => {
            if let Err(left) = emptied {
                error.detail = format!("{}; {}", error.detail, left.detail);
            }
            let deadline = Instant::now() + CHILD_READER_GRACE;
            let _input = finish_child_worker(spec, "stdin", workers.0, deadline);
            let _stdout = finish_child_worker(spec, "stdout", workers.1, deadline);
            let _stderr = finish_child_worker(spec, "stderr", workers.2, deadline);
            return Err(error);
        }
    };
    settle_child(spec, workers, &overflow, exceeded, failure_log, status)
}

/// The threads of standard input, output and error.
type ChildWorkers = (ChildWorker<()>, ChildWorker<Vec<u8>>, ChildWorker<Vec<u8>>);

/// Follow a started child until it and its streams end or a limit is exceeded. Return
/// its status, if it ended, and the exceeded limit. The caller ends the unit. Every round
/// looks at its processes, also after the first one ended, so that the unit awaits those
/// that a descendant ends itself.
fn observe_child(
    unit: &mut Unit,
    spec: &ChildSpec,
    input: Option<&[u8]>,
    on_start: impl FnOnce(u32) -> Result<(), LaneError>,
    end: &mut ChildEnd,
    overflow: &Arc<AtomicBool>,
    (input_writer, out_reader, err_reader): &mut ChildWorkers,
) -> Result<(Option<ExitStatus>, Option<&'static str>), LaneError> {
    let failed = |error: &dyn std::error::Error| {
        LaneError::operation(
            spec.name,
            format!("{}: {}", spec.program.display(), detail(error)),
        )
    };
    let began = awake_clock().map_err(|error| failed(&error))?;
    on_start(unit.process_id())?;
    let (Some(stdout), Some(stderr)) = (unit.stdout.take(), unit.stderr.take()) else {
        return Err(LaneError::operation(spec.name, "output pipe absent"));
    };
    let (out_flag, err_flag) = (Arc::clone(overflow), Arc::clone(overflow));
    *out_reader = Some(spawn_child_worker(spec, "stdout", move || {
        read_capped(stdout, &out_flag)
    })?);
    *err_reader = Some(spawn_child_worker(spec, "stderr", move || {
        read_capped(stderr, &err_flag)
    })?);
    if let (Some(bytes), Some(mut pipe)) = (input, unit.stdin.take()) {
        let bytes = bytes.to_vec();
        *input_writer = Some(spawn_child_worker(spec, "stdin", move || {
            pipe.write_all(&bytes)
        })?);
    }
    let mut status = None;
    let exceeded = loop {
        if overflow.load(Ordering::Acquire) {
            break Some("output limit");
        }
        let elapsed = awake_clock()
            .map_err(|error| failed(&error))?
            .saturating_sub(began);
        if elapsed > Duration::from_secs(spec.timeout_seconds) {
            if status.is_none() {
                end.wall = Some(lane_lifecycle::AttemptWall {
                    wall_seconds: elapsed.as_secs(),
                    bound_seconds: spec.timeout_seconds,
                });
            }
            break Some("time limit");
        }
        if status.is_some() {
            // The wait below then returns after its look.
            std::thread::sleep(POLL);
        }
        if let Wait::Exited(code) = unit.wait(Some(POLL)).map_err(|error| failed(&error))? {
            status = Some(ExitStatus::from_raw(code));
        }
        if status.is_some()
            && out_reader.as_ref().is_none_or(JoinHandle::is_finished)
            && err_reader.as_ref().is_none_or(JoinHandle::is_finished)
            && input_writer.as_ref().is_none_or(JoinHandle::is_finished)
        {
            break None;
        }
    };
    Ok((status, exceeded))
}

/// End what is left of the unit and confirm that nothing remains, so that no process seen
/// still holds its files or its working directory.
fn empty_unit(unit: &Unit, spec: &ChildSpec) -> Result<(), LaneError> {
    let failed = |reason: String| {
        LaneError::operation(spec.name, format!("{}: {reason}", spec.program.display()))
    };
    match unit.end(STOPPED, CHILD_READER_GRACE) {
        Ok(true) => Ok(()),
        Ok(false) => Err(failed("a process outlived its forced end".into())),
        Err(error) => Err(failed(detail(&error))),
    }
}

/// Replace a private file by a staged sibling that carries the owner's rule alone from
/// its first moment. A file that somebody holds is refused at once.
pub(super) fn publish_attempt(path: &Path, bytes: &[u8], attempt: &str) -> Result<(), LaneError> {
    publish_within(Duration::ZERO, path, bytes, attempt, |_| Ok(true))
}

/// Replace a record of a running attempt, a build or an installation as
/// [`publish`](super::publish) does, and wait while it is held, as
/// [`publish_waiting`](crate::held::publish_waiting) states.
pub fn publish_evidence(path: &Path, bytes: &[u8]) -> Result<(), LaneError> {
    publish_within(hold_wait(), path, bytes, &super::attempt_id()?, |_| {
        Ok(true)
    })
}

/// Replace the settings as [`publish_evidence`] does while they are still `source`, from
/// which `updated` was made. The owner edits this file without the lock of the loop, also
/// during a wait. A change between the last comparison and the replacement is not seen. A
/// program that keeps the content from being read is waited for as well.
///
/// # Errors
///
/// `settings-changed` for other content, which then stays, and for a removed file;
/// `settings-read` with the host's reason for content that cannot be read otherwise.
pub fn publish_settings(path: &Path, source: &str, updated: &str) -> Result<(), LaneError> {
    let attempt = super::attempt_id()?;
    let refused =
        |kind, reason: &str| LaneError::input(kind, format!("{}: {reason}", path.display()));
    let name = Path::new(path.file_name().unwrap_or_default());
    publish_within(
        hold_wait(),
        path,
        updated.as_bytes(),
        &attempt,
        |directory| {
            let mut found = Vec::new();
            let read = match directory.open_file(name, Access::Read) {
                Err(DirError::Busy) => return Ok(false),
                Err(DirError::NotFound) => {
                    return Err(refused(
                        "settings-changed",
                        "the file was removed meanwhile; repeat the command",
                    ));
                }
                Err(error) => return Err(refused("settings-read", &detail(&error))),
                Ok(mut file) => file.read_to_end(&mut found),
            };
            match read {
                Err(error) if error.raw_os_error() == Some(LOCK_VIOLATION) => Ok(false),
                Err(error) => Err(refused("settings-read", &error.to_string())),
                Ok(_) if found == source.as_bytes() => Ok(true),
                Ok(_) => Err(refused(
                    "settings-changed",
                    "the file changed meanwhile; repeat the command",
                )),
            }
        },
    )
}

fn hold_wait() -> Duration {
    crate::held::hold_time_left().unwrap_or(crate::held::HOLD_LIMIT)
}

/// `admit` is asked before every attempt: `false` counts as a held file, and an error ends
/// the wait and is returned.
fn publish_within(
    wait: Duration,
    path: &Path,
    bytes: &[u8],
    attempt: &str,
    admit: impl Fn(&Dir) -> Result<bool, LaneError>,
) -> Result<(), LaneError> {
    let failed = |kind, error: &dyn std::error::Error| {
        LaneError::operation(kind, format!("{}: {}", path.display(), detail(error)))
    };
    let temporary = path.with_extension(format!("tmp-{attempt}"));
    let (Some(parent), Some(name), Some(staged)) =
        (path.parent(), path.file_name(), temporary.file_name())
    else {
        return Err(LaneError::input(
            "build-publish",
            format!("{} names no file", path.display()),
        ));
    };
    let directory = Dir::open_root(parent).map_err(|error| failed("build-write", &error))?;
    let policy = private_policy(Account::Owner, 0o600)?;
    publish::stage(&directory, staged, bytes, &policy)
        .map_err(|error| failed("build-write", &error))?;
    let refusal = RefCell::new(None);
    let admit = || match admit(&directory) {
        Ok(true) => Ok(()),
        Ok(false) => Err(PublishError::Busy { attempts: 1 }),
        Err(error) => {
            refusal.replace(Some(error));
            // Any error but `Busy` ends the wait.
            Err(PublishError::Changed)
        }
    };
    crate::held::publish_within(wait, &directory, staged, name, Existing::Replace, admit)
        .map(drop)
        .map_err(|error| {
            // The staged file is gone when only the last flush failed.
            let _removed = directory.remove(staged, Kind::File);
            refusal
                .take()
                .unwrap_or_else(|| failed("build-publish", &error))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::process::{ProcessState, process_identity};
    use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, spawn};

    use super::super::{
        CHILD_READER_GRACE, ChildEnd, checked_output, child, publish, publish_settings,
        refuse_credential_image_input, run_checked, run_checked_command, run_checked_with_pid,
        sha256,
    };
    use super::{MACHINE, opened_source, sha256_bytes, standalone_codex};
    use crate::account::Account;
    use crate::error::LaneError;
    use crate::held::holds;
    use crate::pinned::fixtures::{
        file, folder, image, junction, open_to_stranger, private, shared, system_program,
    };
    use crate::pinned::read_private;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn system_folder() -> PathBuf {
        system_program("")
    }

    /// The environment that host programs need, and nothing else.
    fn environment() -> BTreeMap<String, String> {
        let root = std::env::var("SystemRoot").expect("system folder");
        BTreeMap::from([
            ("PATH".into(), format!(r"{root}\System32")),
            ("SystemRoot".into(), root),
        ])
    }

    fn words(command: &str) -> Vec<String> {
        ["/D", "/C"]
            .into_iter()
            .chain(command.split(' '))
            .map(String::from)
            .collect()
    }

    fn shell(command: &str, seconds: u64) -> Result<String, LaneError> {
        run_checked(
            &system_program("cmd.exe"),
            words(command),
            &environment(),
            &system_folder(),
            seconds,
            "fixture",
        )
    }

    /// ´test:unit:windows-child-returns-output-status-and-given-environment-only´
    #[test]
    fn windows_child_returns_output_status_and_given_environment_only() {
        assert_eq!(shell("echo ready", 30).expect("output"), "ready\r\n");
        let failed = shell("exit 7", 30).expect_err("failing status");
        assert_eq!((failed.status, failed.kind), (1, "fixture"));
        assert!(failed.detail.contains("exited exit code: 7"), "{failed}");

        assert!(std::env::var_os("USERPROFILE").is_some());
        let listing = shell("set", 30).expect("environment").to_ascii_uppercase();
        assert!(listing.contains("SYSTEMROOT="), "{listing}");
        assert!(!listing.contains("USERPROFILE="), "{listing}");
    }

    /// ´test:unit:windows-child-reads-its-input-or-an-empty-one´
    #[test]
    fn windows_child_reads_its_input_or_an_empty_one() {
        let sort = child(
            &system_program("sort.exe"),
            Vec::new(),
            &environment(),
            &system_folder(),
            30,
            "fixture",
        );
        assert_eq!(
            checked_output(&sort, Some(b"b\r\na\r\n")).expect("sorted input"),
            "a\r\nb\r\n"
        );
        assert_eq!(checked_output(&sort, None).expect("empty input").trim(), "");
    }

    /// The descendant holds the output pipe: if it survived, the reader would not finish
    /// and the error would name the reader instead of the limit.
    ///
    /// ´test:unit:windows-child-and-descendant-end-at-the-deadline´
    #[test]
    fn windows_child_and_descendant_end_at_the_deadline() {
        for (command, running) in [
            ("ping -n 120 127.0.0.1", true),
            ("start /B ping -n 120 127.0.0.1", false),
        ] {
            let mut end = ChildEnd::default();
            let mut process = 0;
            let began = Instant::now();
            let error = run_checked_with_pid(
                &system_program("cmd.exe"),
                words(command),
                &environment(),
                &system_folder(),
                2,
                "fixture",
                &mut end,
                |id| {
                    process = id;
                    Ok(())
                },
            )
            .expect_err("deadline");
            assert_ne!(process, 0);
            assert!(end.emptied, "the failure hides no process");
            assert!(error.detail.ends_with("exceeded time limit"), "{error}");
            assert!(began.elapsed() < Duration::from_secs(2) + CHILD_READER_GRACE * 2);
            assert_eq!(
                end.wall.map(|wall| wall.bound_seconds),
                running.then_some(2)
            );
        }
    }

    /// ´test:unit:windows-child-ends-at-the-output-limit´
    #[test]
    fn windows_child_ends_at_the_output_limit() {
        let line = "x".repeat(200);
        let error = shell(&format!("for /L %i in (1,1,1000000) do @echo {line}"), 60)
            .expect_err("output limit");
        assert!(error.detail.ends_with("exceeded output limit"), "{error}");
    }

    /// The child holds its working directory, so the removal succeeds only after its end.
    ///
    /// ´test:unit:windows-child-start-error-is-returned-and-ends-the-child´
    #[test]
    fn windows_child_start_error_is_returned_and_ends_the_child() {
        let fixture = tempfile::tempdir().expect("fixture");
        let work = folder(fixture.path(), "work", &private());
        let mut started = None;
        let error = run_checked_with_pid(
            &system_program("ping.exe"),
            ["-n", "120", "127.0.0.1"].map(String::from).to_vec(),
            &environment(),
            &work,
            60,
            "fixture",
            &mut ChildEnd::default(),
            |id| {
                started = Some((id, process_identity(id)));
                Err(LaneError::operation("receipt", "fixture receipt"))
            },
        )
        .expect_err("start receipt");
        assert_eq!(
            (error.kind, error.detail.as_str()),
            ("receipt", "fixture receipt")
        );
        let (id, live) = started.expect("started child");
        assert!(matches!(live, ProcessState::Live(_)), "{live:?}");
        // Another process can have the identifier by now, but not the start stamp.
        let after = process_identity(id);
        assert!(!matches!(after, ProcessState::Unknown(_)), "{after:?}");
        assert_ne!(after, live);
        std::fs::remove_dir(&work).expect("released working directory");
    }

    /// The first process ends, and its descendant holds the working directory.
    ///
    /// ´test:unit:windows-child-end-outlasts-its-descendant´
    #[test]
    fn windows_child_end_outlasts_its_descendant() {
        let fixture = tempfile::tempdir().expect("fixture");
        for round in 0..20 {
            let work = folder(fixture.path(), "work", &private());
            let error = run_checked_with_pid(
                &system_program("cmd.exe"),
                words("start /B ping -n 120 127.0.0.1 & echo x>started"),
                &environment(),
                &work,
                60,
                "fixture",
                &mut ChildEnd::default(),
                |_| {
                    let begun = Instant::now();
                    while !work.join("started").exists() {
                        assert!(begun.elapsed() < Duration::from_secs(60), "no descendant");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(LaneError::operation("receipt", "fixture receipt"))
                },
            )
            .expect_err("start receipt");
            assert_eq!(error.detail, "fixture receipt");
            std::fs::remove_dir_all(&work).unwrap_or_else(|error| panic!("round {round}: {error}"));
        }
    }

    /// Ends units of its own and names their processes.
    ///
    /// ´test:unit:child-with-units´
    #[test]
    #[ignore = "the child of another test"]
    #[expect(clippy::exit, reason = "the drop of the units would await their end")]
    fn child_with_units() {
        let units = [(); 4].map(|()| {
            spawn(StartRecord {
                program: system_program("ping.exe"),
                arguments: ["-n", "120", "127.0.0.1"].map(Into::into).to_vec(),
                environment: environment()
                    .into_iter()
                    .map(|(name, value)| (name.into(), value.into()))
                    .collect(),
                directory: system_folder(),
                inherited: Vec::new(),
                stdin: Stream::Null,
                stdout: Stream::Null,
                stderr: Stream::Null,
                priority: Priority::Normal,
                limits: Limits::default(),
                stop_event: false,
                name: None,
            })
            .expect("unit")
        });
        let mut output = std::io::stdout().lock();
        for unit in &units {
            writeln!(
                output,
                "\nprocess {} {}",
                unit.process_id(),
                unit.stamp().as_raw()
            )
            .expect("process line");
        }
        // Time for the caller to see them.
        std::thread::sleep(Duration::from_millis(200));
        for unit in &units {
            unit.kill_all(1).expect("end");
        }
        // The caller has to meet processes that are off its list and still ending.
        std::process::exit(0);
    }

    /// Leaves the work to a descendant that keeps the output open.
    ///
    /// ´test:unit:child-with-units-of-a-descendant´
    #[test]
    #[ignore = "the child of another test"]
    fn child_with_units_of_a_descendant() {
        drop(
            Command::new(std::env::current_exe().expect("test program"))
                .args([
                    "build::windows::tests::child_with_units",
                    "--exact",
                    "--ignored",
                ])
                .stdin(Stdio::null())
                .spawn()
                .expect("descendant"),
        );
    }

    /// The child, or a descendant that outlives it, ends units of its own and does not await
    /// them. Their processes leave the list of the child's unit before the host reports them
    /// as ended, so a runner that looks at the list only after the end of all, or stops
    /// looking when the child ended, can return while they live. The rounds repeat the
    /// attempt to meet that moment.
    ///
    /// ´test:unit:windows-child-result-outlasts-the-units-of-the-child´
    #[test]
    fn windows_child_result_outlasts_the_units_of_the_child() {
        let program = std::env::current_exe().expect("test program");
        for round in 0..40 {
            let role = ["child_with_units", "child_with_units_of_a_descendant"][round % 2];
            let output = run_checked(
                &program,
                vec![
                    format!("build::windows::tests::{role}"),
                    "--exact".into(),
                    "--ignored".into(),
                ],
                &environment(),
                &system_folder(),
                60,
                "fixture",
            )
            .expect("output");
            let states: Vec<_> = output
                .lines()
                .filter_map(|line| line.strip_prefix("process "))
                .map(|line| {
                    let (id, stamp) = line.split_once(' ').expect("identifier and stamp");
                    let state = process_identity(id.parse().expect("identifier"));
                    (state, stamp.parse::<u64>().expect("stamp"))
                })
                .collect();
            assert_eq!(states.len(), 4, "{output}");
            for (state, stamp) in states {
                let reused = matches!(state, ProcessState::Live(found) if found.as_raw() != stamp);
                assert!(
                    state == ProcessState::Dead || reused,
                    "round {round}: {state:?}"
                );
            }
        }
    }

    /// ´test:unit:windows-child-refuses-unsafe-programs-and-unnamed-handles´
    #[test]
    fn windows_child_refuses_unsafe_programs_and_unnamed_handles() {
        let fixture = tempfile::tempdir().expect("fixture");
        let script = file(fixture.path(), "tool.cmd", &private(), b"@echo ran\r\n");
        let start = |program: &Path| {
            run_checked(
                program,
                Vec::new(),
                &environment(),
                fixture.path(),
                30,
                "fixture",
            )
            .expect_err("unsafe program")
        };
        let program = file(
            fixture.path(),
            "tool.exe",
            &private(),
            &std::fs::read(system_program("whoami.exe")).expect("host program"),
        );
        let written = std::fs::OpenOptions::new()
            .write(true)
            .open(&program)
            .expect("writer");
        let error = start(&program);
        assert_eq!((error.status, error.kind), (2, "owner-program"), "{error}");
        drop(written);
        open_to_stranger(&program);
        for path in [script.as_path(), &program, Path::new("cmd.exe")] {
            let error = start(path);
            assert_eq!((error.status, error.kind), (2, "owner-program"), "{path:?}");
        }

        let mut request = loop_home::CommandSpec {
            label: "fixture".into(),
            argv: vec![
                system_program("cmd.exe").to_str().expect("text").into(),
                "/D".into(),
                "/C".into(),
                "echo".into(),
                "ready".into(),
            ],
            io: loop_home::IoMode::Capture,
            descriptors: loop_home::CommandDescriptors::default(),
        };
        let run = |request: &loop_home::CommandSpec| {
            run_checked_command(request, &environment(), &system_folder(), 30, "fixture")
        };
        assert_eq!(run(&request).expect("plain command"), "ready\r\n");
        let held = std::fs::File::open(&script).expect("handle");
        request.descriptors =
            loop_home::CommandDescriptors::inherit(vec![held.into()]).expect("held object");
        let error = run(&request).expect_err("inherited object");
        assert_eq!(
            error.line(),
            "host-unsupported: fixture requires an announcement of inherited handles"
        );
        request.argv.clear();
        assert_eq!(
            run(&request).expect_err("no program").detail,
            "empty command"
        );
    }

    /// ´test:unit:windows-digest-matches-the-published-value´
    #[test]
    fn windows_digest_matches_the_published_value() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        assert_eq!(sha256_bytes(b"abc", root).expect("digest"), ABC);
        let real = folder(root, "real", &private());
        let path = file(&real, "input", &private(), b"abc");
        assert_eq!(sha256(&path).expect("file digest"), ABC);

        junction(&root.join("link"), &real);
        for path in [
            root.join("link").join("input"),
            root.join("absent"),
            real,
            "input".into(),
            "C:input".into(),
        ] {
            let error = sha256(&path).expect_err("unusable input");
            assert_eq!((error.status, error.kind), (2, "build-input"), "{path:?}");
        }
    }

    /// ´test:unit:windows-credential-files-are-refused-by-every-name´
    #[test]
    fn windows_credential_files_are_refused_by_every_name() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        file(root, "auth.json", &private(), b"abc");
        file(root, "Antigravity-OAuth-Token", &private(), b"abc");
        std::fs::hard_link(root.join("auth.json"), root.join("second")).expect("second name");
        for name in [
            "auth.json",
            "AUTH.JSON",
            "Auth.Json",
            "antigravity-oauth-token",
            "ANTIGRAVITY-OAUTH-TOKEN",
            "second",
        ] {
            let error = sha256(&root.join(name)).expect_err("credential file");
            assert_eq!(
                (error.status, error.kind),
                (2, "credential-image-input"),
                "{name}"
            );
        }
        let plain = file(root, "input", &private(), b"abc");
        assert_eq!(sha256(&plain).expect("neighbour"), ABC);

        let check = |name: &str, text: &str| {
            refuse_credential_image_input(Path::new(name), text.as_bytes())
        };
        for name in ["Containerfile", "CONTAINERFILE", "Box-Init", "a.Service.In"] {
            for text in ["COPY Auth.JSON /state", "ENV OPENAI_API_KEY=value"] {
                assert!(check(name, text).is_err(), "{name}: {text}");
            }
            check(name, "COPY tool /tool").expect("plain template");
        }
    }

    /// ´test:unit:windows-source-reader-bounds-files-and-requires-an-image´
    #[test]
    fn windows_source_reader_bounds_files_and_requires_an_image() {
        let fixture = tempfile::tempdir().expect("fixture");
        let text = file(fixture.path(), "text.exe", &private(), b"text");
        assert_eq!(
            opened_source(&text, "input", 4, false)
                .expect("exact bound")
                .1,
            b"text"
        );
        assert!(opened_source(&text, "input", 3, false).is_err());
        assert!(opened_source(&text, "input", 4, true).is_err());
        let program = file(
            fixture.path(),
            "program.exe",
            &private(),
            &image(MACHINE, 0x0022),
        );
        opened_source(&program, "input", 88, true).expect("program image");
    }

    /// ´test:unit:windows-codex-program-names-this-processor´
    #[test]
    fn windows_codex_program_names_this_processor() {
        let path = Path::new("codex.exe");
        standalone_codex(&image(MACHINE, 0x0022), path).expect("program image");
        for bytes in [
            image(0x014C, 0x0022),
            image(MACHINE, 0x2022),
            b"\x7fELF".to_vec(),
            b"#!/bin/sh\n".to_vec(),
        ] {
            let error = standalone_codex(&bytes, path).expect_err("other content");
            assert_eq!((error.status, error.kind), (2, "build-input"));
        }
    }

    /// ´test:unit:windows-publication-replaces-a-file-with-the-private-rule´
    #[test]
    fn windows_publication_replaces_a_file_with_the_private_rule() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let read = |path: &Path| read_private(root, path, Account::Owner, 0o600, 16);
        let path = root.join("record.json");
        publish(&path, b"first").expect("new file");
        assert_eq!(read(&path).expect("private file"), b"first");
        let open = file(root, "shared.json", &shared(), b"earlier");
        assert!(read(&open).is_err());
        publish(&open, b"second").expect("replacement");
        assert_eq!(read(&open).expect("private file"), b"second");

        let taken = folder(root, "taken", &private());
        file(&taken, "content", &private(), b"kept");
        let error = publish(&taken, b"third").expect_err("folder as target");
        assert_eq!((error.status, error.kind), (1, "build-publish"));
        assert!(taken.join("content").exists());
        assert_eq!(std::fs::read_dir(root).expect("listing").count(), 3);
        assert!(publish(&root.join("absent").join("record"), b"").is_err());
    }

    /// The owner writes in place while the replacement waits. A comparison before the wait
    /// alone would use up the wait or replace the edit.
    ///
    /// ´test:unit:windows-settings-changed-during-a-wait-are-kept´
    #[test]
    fn windows_settings_changed_during_a_wait_are_kept() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let path = file(root, "workers.toml", &private(), b"earlier");
        holds::hold(&path, holds::Until::Refused(1000));
        let error = std::thread::scope(|scope| {
            scope.spawn(|| {
                // The staged file shows that the replacement began.
                while std::fs::read_dir(root).expect("listing").count() < 2 {
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::thread::sleep(Duration::from_millis(200));
                std::fs::write(&path, b"by the owner").expect("edit in place");
            });
            publish_settings(&path, "earlier", "updated").expect_err("changed settings")
        });
        assert_eq!((error.status, error.kind), (2, "settings-changed"));
        assert!(holds::holding());
        assert_eq!(std::fs::read(&path).expect("settings"), b"by the owner");
        assert_eq!(std::fs::read_dir(root).expect("listing").count(), 1);
    }

    /// The content is unreadable while another program shares nothing or locks the bytes.
    /// One refusal is what a single attempt meets, so the second shows the wait.
    ///
    /// ´test:unit:windows-settings-wait-for-a-holder-that-excludes-readers´
    #[test]
    fn windows_settings_wait_for_a_holder_that_excludes_readers() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let fixture = tempfile::tempdir().expect("fixture");
        let path = file(fixture.path(), "workers.toml", &private(), b"earlier");
        let unshared = std::fs::File::options()
            .read(true)
            .share_mode(0)
            .open(&path)
            .expect("holder that shares nothing");
        holds::keep(unshared, holds::Until::Refused(2));
        publish_settings(&path, "earlier", "updated").expect("settings after the hold");
        assert!(!holds::holding());

        let locked = holds::open(&path);
        locked.lock().expect("locked bytes");
        let read = std::fs::read(&path).expect_err("locked content");
        assert_eq!(read.raw_os_error(), Some(super::LOCK_VIOLATION));
        holds::keep(locked, holds::Until::Refused(2));
        publish_settings(&path, "updated", "last").expect("settings after the lock");
        assert!(!holds::holding());
        assert_eq!(std::fs::read(&path).expect("settings"), b"last");
    }

    /// ´test:unit:windows-settings-refusals-name-their-cause´
    #[test]
    fn windows_settings_refusals_name_their_cause() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let refused = |kind, reason| {
            let error = publish_settings(&root.join("workers.toml"), "earlier", "updated")
                .expect_err("no settings to replace");
            assert_eq!((error.status, error.kind), (2, kind));
            assert!(error.to_string().contains(reason), "{error}");
        };
        refused("settings-changed", "was removed meanwhile");
        folder(root, "workers.toml", &private());
        refused("settings-read", "a file where a directory is required");
        assert_eq!(std::fs::read_dir(root).expect("listing").count(), 1);
    }
}
