use std::fs;
#[cfg(windows)]
use std::io::{self, Read as _};
use std::path::Path;
use std::time::Duration;

#[cfg(windows)]
use superloop_cli_common::platform::access::AccessError;
#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
#[cfg(windows)]
use superloop_cli_common::platform::process::{ProcessStamp, ProcessState, process_identity};

use crate::error::WorkerError;
#[cfg(windows)]
use crate::windows::store::{Place, access_failure, dir_failure};

/// What names the monitored child: its PID.
#[cfg(unix)]
pub type ChildId = u32;
/// What names the monitored child: its PID and creation stamp. The PID alone does not tell
/// it from a process that reused the number.
#[cfg(windows)]
pub type ChildId = (u32, ProcessStamp);

/// What the waiter found in a lane's run directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The step published its run report, whose first line is carried here.
    Report(String),
    /// The worker's journal gained a line, carried here.
    Escalation(String),
    /// The events file stopped growing while the child was alive.
    Stall,
    /// The budget passed with no report.
    Budget,
}

impl Outcome {
    /// Return the process status this outcome selects.
    #[must_use]
    pub const fn status(&self) -> u8 {
        match self {
            Self::Report(_) => 0,
            Self::Escalation(_) => 3,
            Self::Stall => 42,
            Self::Budget => 5,
        }
    }

    /// Return the outcome word printed after `WATCH`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Report(_) => "report",
            Self::Escalation(_) => "escalation",
            Self::Stall => "stall",
            Self::Budget => "budget",
        }
    }

    /// Return the evidence text carried beside the word.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::Report(line) | Self::Escalation(line) => line,
            Self::Stall => "events file stopped growing",
            Self::Budget => "budget passed without a run report",
        }
    }
}

/// What the waiter knows about the monitored child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Child {
    /// The lock names no child yet, so nothing is known.
    Unknown,
    /// The named process is still running.
    Alive,
    /// The named process is gone.
    Gone,
}

/// What a lane's run directory holds at one instant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// First line of the run report, when it exists.
    pub report: Option<String>,
    /// The first journal line beyond those already reported.
    pub escalation: Option<String>,
    /// Size of the events file, zero when it does not exist.
    pub events_size: u64,
    /// What is known about the monitored child.
    pub child: Child,
}

#[cfg(unix)]
fn first_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim_end();
    (!line.is_empty()).then(|| line.to_owned())
}

#[cfg(unix)]
fn nth_line(path: &Path, index: usize) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().nth(index)?.trim_end();
    (!line.is_empty()).then(|| line.to_owned())
}

/// Return one line of a file in the held run directory, when it exists.
///
/// The worker writes these files while they are read, so one that it holds alone or that ends
/// inside a character counts as absent until the next look. Every other failure is named.
#[cfg(windows)]
fn nth_line(run: &Dir, name: &str, index: usize) -> Result<Option<String>, WorkerError> {
    let mut text = String::new();
    match run.open_file(Path::new(name), Access::Read) {
        Ok(mut file) => match file.read_to_string(&mut text) {
            Err(error) if error.kind() != io::ErrorKind::InvalidData => {
                return Err(WorkerError::runtime(format!("run file {name}: {error}")));
            }
            _ => {}
        },
        Err(DirError::NotFound | DirError::Busy) => {}
        Err(error) => return Err(dir_failure(&format!("run file {name}"), &error)),
    }
    let line = text.lines().nth(index).map(str::trim_end);
    Ok(line.filter(|line| !line.is_empty()).map(str::to_owned))
}

/// Read the monitor's own PID and its child's PID from the lock.
#[must_use]
pub fn lock_pids(lock: &Path) -> Option<(u32, u32)> {
    let text = fs::read_to_string(lock).ok()?;
    let mut lines = text.lines();
    let monitor = lines.next()?.trim().parse().ok()?;
    let child = lines.next()?.trim().parse().ok()?;
    Some((monitor, child))
}

/// Ask the process table whether the child holds an entry.
#[cfg(unix)]
fn child_state(proc_root: &Path, pid: ChildId) -> Child {
    if proc_root.join(pid.to_string()).exists() {
        Child::Alive
    } else {
        Child::Gone
    }
}

/// Compare the process that has the PID with the recorded one. A child that cannot be
/// observed counts as running.
#[cfg(windows)]
pub(crate) fn child_state(_proc_root: &Path, (pid, recorded): ChildId) -> Child {
    match process_identity(pid) {
        ProcessState::Live(stamp) if stamp == recorded => Child::Alive,
        ProcessState::Live(_) | ProcessState::Dead => Child::Gone,
        ProcessState::Unknown(_) => Child::Alive,
    }
}

/// Read the child from the lock, whose third line carries its creation stamp.
///
/// Only an absent lock and an empty one name no child: the layout creates it empty, and the
/// monitor writes its three lines at once.
///
/// # Errors
///
/// Returns a status-two refusal for a lock without a child and its stamp, and the named
/// failure of a lock that cannot be read.
#[cfg(windows)]
pub fn lock_child(lock: &Place) -> Result<Option<ChildId>, WorkerError> {
    let text = lock.read_text(&format!("monitor lock {}", lock.display()))?;
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    let mut lines = text.lines().map(str::trim);
    let mut number = || lines.next()?.parse::<u64>().ok();
    let _monitor = number();
    let child = number().and_then(|pid| u32::try_from(pid).ok());
    child
        .zip(number())
        .map(|(pid, stamp)| Some((pid, ProcessStamp::from_raw(stamp))))
        .ok_or_else(|| {
            WorkerError::host_unsupported(
                "worker-run",
                "the creation stamp of the monitored child in its lock",
            )
        })
}

/// Read one instant of a lane's run directory.
///
/// # Errors
///
/// Returns a runtime failure when the run directory itself is absent.
#[cfg(unix)]
pub fn snapshot(
    run_dir: &Path,
    seen_escalations: usize,
    proc_root: &Path,
    child: Option<ChildId>,
) -> Result<Snapshot, WorkerError> {
    if !run_dir.is_dir() {
        return Err(WorkerError::runtime(format!(
            "no run directory: {}",
            run_dir.display()
        )));
    }
    let events = run_dir.join("events.jsonl");
    Ok(Snapshot {
        report: first_line(&run_dir.join("run-report.txt")),
        escalation: nth_line(&run_dir.join("escalation.jsonl"), seen_escalations),
        events_size: fs::metadata(&events).map_or(0, |metadata| metadata.len()),
        child: child.map_or(Child::Unknown, |id| child_state(proc_root, id)),
    })
}

/// Read one instant of a lane's run directory, which is held meanwhile. No link in it is
/// followed.
///
/// # Errors
///
/// Returns a runtime failure when the run directory itself is absent, and the named failure
/// of a directory or file that cannot be opened.
#[cfg(windows)]
pub fn snapshot(
    run_dir: &Place,
    seen_escalations: usize,
    proc_root: &Path,
    child: Option<ChildId>,
) -> Result<Snapshot, WorkerError> {
    let run = run_dir
        .open(Access::Traverse)
        .map_err(|error| match error {
            AccessError::Dir(DirError::NotFound) => {
                WorkerError::runtime(format!("no run directory: {}", run_dir.display()))
            }
            error => access_failure(&format!("run directory {}", run_dir.display()), &error),
        })?;
    let events_size = match run.open_file(Path::new("events.jsonl"), Access::Traverse) {
        Ok(events) => events
            .metadata()
            .map_err(|error| WorkerError::runtime(format!("run file events.jsonl: {error}")))?
            .len(),
        Err(DirError::NotFound | DirError::Busy) => 0,
        Err(error) => return Err(dir_failure("run file events.jsonl", &error)),
    };
    Ok(Snapshot {
        report: nth_line(&run, "run-report.txt", 0)?,
        escalation: nth_line(&run, "escalation.jsonl", seen_escalations)?,
        events_size,
        child: child.map_or(Child::Unknown, |id| child_state(proc_root, id)),
    })
}

/// Select the outcome one instant justifies, if any.
#[must_use]
pub fn evaluate(
    snapshot: &Snapshot,
    elapsed: Duration,
    since_growth: Duration,
    stall: Duration,
    budget: Duration,
) -> Option<Outcome> {
    if let Some(line) = &snapshot.report {
        return Some(Outcome::Report(line.clone()));
    }
    if let Some(line) = &snapshot.escalation {
        return Some(Outcome::Escalation(line.clone()));
    }
    if snapshot.child == Child::Gone {
        return Some(Outcome::Stall);
    }
    if snapshot.child == Child::Alive && since_growth >= stall {
        return Some(Outcome::Stall);
    }
    (elapsed >= budget).then_some(Outcome::Budget)
}

#[cfg(all(test, windows))]
mod tests {
    use std::fs::File;
    use std::os::windows::fs::OpenOptionsExt as _;

    use super::*;

    /// The files of a run directory decide an outcome, and a named child is judged by its PID and stamp.
    ///
    /// ´claim:runworker:a-windows-watch-decides-from-run-files-and-tells-a-reused-pid-by-its-stamp´
    /// ´test:unit:windows-watch-reads-run-files-and-judges-a-named-child´
    #[test]
    fn windows_watch_reads_run_files_and_judges_a_named_child() {
        let run_dir =
            std::env::temp_dir().join(format!("worker-windows-watch-{}", std::process::id()));
        let place = Place::from(run_dir.clone());
        let read = |child| snapshot(&place, 0, Path::new("unused"), child);
        let decide = |elapsed| {
            evaluate(
                &read(None).expect("snapshot without a child"),
                Duration::from_secs(elapsed),
                Duration::from_secs(elapsed),
                Duration::from_secs(1),
                Duration::from_secs(10),
            )
        };
        assert_eq!(read(None).expect_err("absent directory").status(), 1);
        fs::create_dir(&run_dir).expect("run directory");
        assert_eq!(decide(9), None);
        // The worker can hold a report alone or stop inside a character while it writes.
        let report = run_dir.join("run-report.txt");
        fs::write(&report, b"d\xc3").expect("partial report");
        assert_eq!(decide(9), None);
        fs::write(&report, "done").expect("report");
        let held = File::options()
            .read(true)
            .share_mode(0)
            .open(&report)
            .expect("held report");
        assert_eq!(decide(9), None);
        drop(held);
        fs::remove_file(&report).expect("removal");
        fs::create_dir(&report).expect("directory in the place of the report");
        assert_eq!(read(None).expect_err("no file").status(), 4);
        fs::remove_dir(&report).expect("removal");
        assert_eq!(decide(10), Some(Outcome::Budget));
        fs::write(run_dir.join("escalation.jsonl"), "{}\r\n").expect("journal");
        assert_eq!(decide(0), Some(Outcome::Escalation(String::from("{}"))));
        fs::write(run_dir.join("run-report.txt"), "done\r\n").expect("report");
        assert_eq!(decide(0), Some(Outcome::Report(String::from("done"))));
        let own = std::process::id();
        let ProcessState::Live(stamp) = process_identity(own) else {
            panic!("this process is not observed as running");
        };
        let judge = |child| read(Some(child)).expect("snapshot with a child").child;
        assert_eq!(judge((own, stamp)), Child::Alive);
        let reused = ProcessStamp::from_raw(stamp.as_raw() - 1);
        assert_eq!(judge((own, reused)), Child::Gone);
        fs::remove_dir_all(run_dir).expect("cleanup");
    }

    /// The lock yields its child only with a stamp, and nothing while it is absent or empty. A
    /// lock that cannot be read is no lock without a child.
    ///
    /// ´claim:runworker:a-windows-lock-yields-its-child-only-with-a-stamp´
    /// ´test:unit:windows-lock-names-the-monitor-and-its-child´
    #[test]
    fn windows_lock_names_the_monitor_and_its_child() {
        let lock = std::env::temp_dir().join(format!("worker-windows-lock-{}", std::process::id()));
        assert_eq!(lock_pids(&lock), None);
        for (text, pids) in [
            ("41\n42\n", Some((41, 42))),
            ("41\r\n42\r\n", Some((41, 42))),
            ("41\n", None),
            ("41\nchild\n", None),
        ] {
            fs::write(&lock, text).expect("lock");
            assert_eq!(lock_pids(&lock), pids, "{text:?}");
        }
        let place = Place::from(lock.clone());
        fs::write(&lock, "").expect("lock");
        assert_eq!(lock_child(&place), Ok(None));
        fs::write(&lock, "41\n42\n1337\n").expect("lock");
        assert_eq!(
            lock_child(&place),
            Ok(Some((42, ProcessStamp::from_raw(1337))))
        );
        let held = File::options()
            .read(true)
            .share_mode(0)
            .open(&lock)
            .expect("held lock");
        let failure = lock_child(&place).expect_err("held lock");
        assert_eq!(failure.status(), 1);
        assert!(failure.message().starts_with("monitor lock "), "{failure}");
        drop(held);
        for text in ["41\n", "41\nchild\n", "41\n42\n", "41\n42\nstamp\n"] {
            fs::write(&lock, text).expect("lock");
            assert_eq!(lock_child(&place).expect_err(text).status(), 2);
        }
        fs::remove_file(lock).expect("cleanup");
        assert_eq!(lock_child(&place), Ok(None));
    }
}
