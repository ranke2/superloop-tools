//! Windows sibling of the permission helper's start.
//!
//! Every directory above the instance file and the helper, the drive root included, is
//! entered without following a link, and nobody but the owner and the host may be able to
//! replace one of them. One kill unit holds the helper and has ended before an answer
//! counts.

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use session_core::host::user_root;
use superloop_cli_common::platform::access::verify_only_trusted_can_replace;
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::process;
use superloop_cli_common::platform::trusted::hold_trusted;
use superloop_cli_common::platform::unit::{
    INHERITED_ENV, Limits, STOP_EVENT_ENV, StartRecord, Stream, Unit, UnitError, Wait, spawn,
};

use super::{judged, parse_instance};
use crate::Reply;

/// Most bytes of the instance file and of each stream of the helper.
const LIMIT: u64 = 65_536;
/// Longest wait for the helper's end and its streams together. The registration
/// allows 60 seconds, and a hook that the harness ends has denied nothing, so the denial
/// comes earlier.
const LONGEST: Duration = Duration::from_secs(58);
/// Time beyond the helper's own ceiling in which its answer still arrives.
const GRACE: Duration = Duration::from_secs(2);
/// Longest delay of a denial by the end of a unit that is not over at the deadline.
const END_GRACE: Duration = Duration::from_secs(1);
/// The denial when the helper or one of its streams outlasts the wait.
const UNFINISHED: &str = "permission helper unfinished";
/// The denial when the adapter itself fails.
const FAULT: &str = "wrapper internal error";

pub fn invoke_checked(input: &[u8]) -> Result<Reply, &'static str> {
    let started = Instant::now();
    let home = user_root().map_err(|_| "instance file missing")?;
    let instance = option_env!("PERMISSION_TRIAGE_INSTANCE")
        .map_or_else(|| home.join(".claude/permission-triage.env"), PathBuf::from);
    let binary = option_env!("PERMISSION_TRIAGE_HOOK_BIN").map_or_else(
        || home.join(".local/libexec/superloop/hooks/permission-triage-hook.exe"),
        PathBuf::from,
    );
    let host = owner_and_host().map_err(|_| FAULT)?;
    let installer = Principal::installer().map_err(|_| FAULT)?;
    let instance = open_trusted(&instance, &host, &installer, |folder, name| {
        folder.open_file(name, Access::Read)
    })
    .ok_or("instance file missing")?;
    // The held helper also keeps every folder above it in place.
    let held =
        open_trusted(&binary, &host, &installer, Dir::hold_file).ok_or("hook binary missing")?;
    let mut text = String::new();
    instance
        .take(LIMIT + 1)
        .read_to_string(&mut text)
        .map_err(|_| "instance file missing")?;
    if text.len() as u64 > LIMIT {
        return Err("instance file malformed");
    }
    let values = parse_instance(&text)?;
    let limit = values
        .get("PERMISSION_TRIAGE_HOOK_CEILING_MS")
        .and_then(|value| value.parse().ok())
        .map_or(LONGEST, |ceiling| {
            LONGEST.min(Duration::from_millis(ceiling) + GRACE)
        });
    let deadline = started + limit;
    let mut unit = spawn(StartRecord {
        program: binary,
        arguments: vec![OsString::from("hook")],
        environment: env::vars_os()
            .filter(|(name, _)| inherits(&name.to_string_lossy()))
            .chain(
                values
                    .iter()
                    .map(|(name, value)| (name.into(), value.into())),
            )
            .collect(),
        directory: env::current_dir().map_err(|_| FAULT)?,
        inherited: Vec::new(),
        stdin: Stream::Pipe,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: process::priority().map_err(|_| FAULT)?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .map_err(|error| match error {
        UnitError::ProgramRejected(_) => "hook binary missing",
        _ => FAULT,
    })?;
    drop(held);
    let mut stdin = unit.stdin.take().ok_or(FAULT)?;
    let input = input.to_vec();
    let written = detached(move || stdin.write_all(&input));
    let streams = [unit.stdout.take(), unit.stderr.take()].map(|stream| {
        detached(move || {
            let mut bytes = Vec::new();
            stream?.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
            (bytes.len() as u64 <= LIMIT).then_some(bytes)
        })
    });
    let Some(code) = ended(&unit, deadline) else {
        release(unit);
        return Err(UNFINISHED);
    };
    // A descendant from an app package is outside the unit and can hold the pipes open, so
    // the streams are awaited only to the deadline. The layer's `collect` does not fit: its
    // bounds for the end and the streams begin after the limit and would pass the moment at
    // which the harness ends the hook.
    let [stdout, stderr] =
        streams.map(|stream| awaited(&stream, deadline).and_then(|bytes| bytes.ok_or(FAULT)));
    awaited(&written, deadline)?.map_err(|_| FAULT)?;
    judged(u8::try_from(code).map_err(|_| FAULT)?, stdout?, stderr?)
}

/// Wait for the helper and end what it left in the unit. There is a code only when every
/// process seen in the unit has ended by the deadline.
fn ended(unit: &Unit, deadline: Instant) -> Option<u32> {
    let Ok(Wait::Exited(code)) = unit.wait(Some(remaining(deadline))) else {
        return None;
    };
    confirmed(code, &unit.end(code, remaining(deadline)))
}

/// The helper's code counts only with the confirmed end of its unit. An end that is not over
/// in time or cannot be observed leaves no code, and the call is denied.
fn confirmed(code: u32, end: &Result<bool, UnitError>) -> Option<u32> {
    matches!(end, Ok(true)).then_some(code)
}

/// End the unit of a denied call. Its drop can wait ten seconds, which holds the denial up
/// for [`END_GRACE`] at most; the end of this process closes the unit's last handle, and
/// that ends what is left.
fn release(unit: Unit) {
    // Whether the end came in time changes nothing about the denial.
    let _ended = detached(move || drop(unit)).recv_timeout(END_GRACE);
}

/// Run blocking work on a thread that nobody joins, so it cannot hold up the denial.
fn detached<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Receiver<T> {
    let (sender, receiver) = mpsc::channel();
    // The receiver is gone when the call is already denied.
    thread::spawn(move || drop(sender.send(work())));
    receiver
}

/// Take the result of detached work, or deny when it is not there by the deadline.
fn awaited<T>(result: &Receiver<T>, deadline: Instant) -> Result<T, &'static str> {
    result
        .recv_timeout(remaining(deadline))
        .map_err(|error| match error {
            RecvTimeoutError::Timeout => UNFINISHED,
            RecvTimeoutError::Disconnected => FAULT,
        })
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Whether the helper receives a variable of this process. Its own settings come from the
/// instance file alone. The entries for a stop event and for inherited objects belong to the
/// process that received them, and a start refuses both.
fn inherits(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    !name.starts_with("PERMISSION_TRIAGE_") && name != STOP_EVENT_ENV && name != INHERITED_ENV
}

/// Open a file with `open` after a link-free descent from the drive root in which only
/// `host` and the installer can replace a directory, and judge the file itself.
///
/// The installer owns the root of the system drive, so the descent needs it. Its service
/// runs as `SYSTEM`, which `host` holds already. The file is judged by `host` alone.
fn open_trusted(
    path: &Path,
    host: &[Principal],
    installer: &Principal,
    open: impl FnOnce(&Dir, &Path) -> Result<File, DirError>,
) -> Option<File> {
    let above = [host, std::slice::from_ref(installer)].concat();
    let folder = hold_trusted(path.parent()?, &above, Access::Traverse).ok()?;
    let file = open(&folder, Path::new(path.file_name()?)).ok()?;
    verify_only_trusted_can_replace(file.as_handle(), host).ok()?;
    Some(file)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read as _};
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::dir::Dir;
    use superloop_cli_common::platform::identity::{Principal, owner_and_host};
    use superloop_cli_common::platform::unit::UnitError;

    use super::{FAULT, UNFINISHED, awaited, confirmed, detached, inherits, open_trusted};
    use crate::permission::parse_instance;

    const COMPLETE: &str = "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_STATE_ROOT=C:\\fixture\\state\nPERMISSION_TRIAGE_CLI=C:/fixture/cli.exe\n";

    /// ´test:unit:windows-instance-takes-drive-paths-and-a-loop-name´
    #[test]
    fn windows_instance_takes_drive_paths_and_a_loop_name() {
        for (line, accepted) in [
            ("", true),
            (
                r"PERMISSION_TRIAGE_LOOP_REGISTRY=C:\fixture\registry.toml",
                true,
            ),
            (
                r"PERMISSION_TRIAGE_LOOP_REGISTRY=\\host\share\registry.toml",
                false,
            ),
            (
                r"PERMISSION_TRIAGE_LOOP_REGISTRY=\fixture\registry.toml",
                false,
            ),
            ("PERMISSION_TRIAGE_LOOP_REGISTRY=C:registry.toml", false),
            (
                "PERMISSION_TRIAGE_LOOP_REGISTRY=/fixture/registry.toml",
                false,
            ),
            ("PERMISSION_TRIAGE_ESTATE_LOOP=alpha", true),
            ("PERMISSION_TRIAGE_ESTATE_LOOP=Alpha/..", false),
            ("PERMISSION_TRIAGE_ESTATE_UID=41001", false),
            ("PERMISSION_TRIAGE_ISOLATION=classifier", false),
        ] {
            let parsed = parse_instance(&format!("{COMPLETE}{line}")).map(|_| ());
            let expected = accepted.then_some(()).ok_or("instance file malformed");
            assert_eq!(parsed, expected, "{line}");
        }
    }

    /// ´test:unit:windows-helper-settings-come-from-the-instance-alone´
    #[test]
    fn windows_helper_settings_come_from_the_instance_alone() {
        for name in [
            "PERMISSION_TRIAGE_MODE",
            "Permission_Triage_Isolation",
            "PERMISSION_TRIAGE_ESTATE_UID",
            "Superloop_Stop_Event",
            "Superloop_Inherited_Handles",
        ] {
            assert!(!inherits(name), "{name}");
        }
        assert!(inherits("SystemRoot"));
    }

    /// The system drive's root belongs to the installer. With another principal in its
    /// place only the judgement of the root can refuse the same file.
    /// ´test:unit:windows-drive-root-is-judged-before-a-file-counts´
    #[test]
    fn windows_drive_root_is_judged_before_a_file_counts() {
        let path = std::env::temp_dir().join(format!("hook-drive-root-{}", std::process::id()));
        std::fs::write(&path, "fixture").expect("file");
        let path = session_core::host::resolved(&path).expect("resolved file");
        let host = owner_and_host().expect("host");
        let opened = [Principal::installer().expect("installer"), host[0].clone()]
            .map(|installer| open_trusted(&path, &host, &installer, Dir::hold_file).is_some());
        std::fs::remove_file(&path).expect("remove file");
        assert_eq!(opened, [true, false]);
    }

    /// ´test:unit:windows-answer-needs-the-confirmed-end-of-its-unit´
    #[test]
    fn windows_answer_needs_the_confirmed_end_of_its_unit() {
        for code in [0, 2] {
            assert_eq!(confirmed(code, &Ok(true)), Some(code));
            assert_eq!(confirmed(code, &Ok(false)), None);
            assert_eq!(confirmed(code, &Err(UnitError::Denied)), None);
        }
    }

    /// ´test:unit:windows-stream-held-open-denies-at-the-deadline´
    #[test]
    fn windows_stream_held_open_denies_at_the_deadline() {
        let (mut reader, holder) = io::pipe().expect("pipe");
        let stream = detached(move || {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).map(|_| bytes).ok()
        });
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(awaited(&stream, deadline), Err(UNFINISHED));
        assert!(Instant::now() >= deadline);
        drop(holder);
        let later = Instant::now() + Duration::from_secs(30);
        assert_eq!(awaited(&stream, later), Ok(Some(Vec::new())));
        assert_eq!(awaited(&stream, later), Err(FAULT));
    }

    /// ´test:unit:windows-result-that-is-there-counts-after-the-deadline´
    #[test]
    fn windows_result_that_is_there_counts_after_the_deadline() {
        let (sender, result) = std::sync::mpsc::channel();
        sender.send(7).expect("result");
        assert_eq!(awaited(&result, Instant::now()), Ok(7));
    }
}
