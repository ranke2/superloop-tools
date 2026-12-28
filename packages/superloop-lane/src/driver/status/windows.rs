//! Liveness of a recorded driver from process identities and moved bytes.
//!
//! This host offers no table of a process's descendants and no count of its
//! connections. What a step lock records is enough for two answers: the recorded
//! driver has ended, or the recorded child still moves bytes. Between them lies a
//! live driver whose child waits, possibly for the network; that is refused by
//! name and never reported as stalled. So is a lock that exists and cannot be read,
//! because another program can hold it closed to readers while its driver lives.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use superloop_cli_common::bound_roots::{
    LockPid, ProcessObservation, lock_holders, pid_live_from_proc,
};
use superloop_cli_common::platform::clock::clock_with_sleep;
use superloop_cli_common::platform::process::{
    ProcessStamp, ProcessState, process_identity, process_io_movement,
};

use super::{IO_SAMPLE_WINDOW, LivenessEvidence, WatchError, monitor_lock, published_age};

/// From the first instant of a process stamp to the Unix epoch.
const STAMP_EPOCH_BEFORE_UNIX: Duration = Duration::from_secs(11_644_473_600);
/// Process and file times come from different readings of the wall clock. A process
/// that starts this shortly after the lock was written still counts as recorded.
const RECORD_TOLERANCE: Duration = Duration::from_secs(2);

/// Whole seconds since boot including host sleep, the clock that a monitor record's
/// `boot` field is written from.
pub(super) fn boot_seconds() -> Option<u64> {
    clock_with_sleep().ok().map(|time| time.as_secs())
}

/// The awake age by the locks and the processes that this host shows.
pub(super) fn recorded_age(run_dir: &Path) -> Option<i128> {
    let (_, driver, _, live, _) = select_lock(run_dir)?;
    if !live {
        return None;
    }
    published_age(run_dir, driver)
}

/// Whether a process that a lock names is the live process of that lock. A recorded
/// creation time has to match, and a driver must not have started after its lock was
/// written. A refused observation counts as present.
fn holder_live(run_dir: &Path, holder: LockPid) -> bool {
    !matches!(
        holder.observe(pid_live_from_proc(holder.pid)),
        ProcessObservation::Dead
    ) && !is_reused(run_dir, holder.pid)
}

/// The driver a step lock names, from the first line it carries. An identifier that
/// a later process has taken over does not make a lock the preferred one.
#[cfg(test)]
pub(super) fn read_driver_pid(run_dir: &Path) -> Option<u32> {
    select_lock(run_dir).map(|(_, driver, _, _, _)| driver)
}

fn select_lock(run_dir: &Path) -> Option<monitor_lock::DriverLock> {
    monitor_lock::select_observed_lock(run_dir, |holder| holder_live(run_dir, holder))
}

/// Measure the recorded child of a live driver.
///
/// A driver that has ended leaves no producer, because its unit ends with it. After a
/// crash the host ends the unit only then, so the recorded child can still run for some
/// tens of milliseconds in which this already reports no producer. The moved bytes are
/// those of the recorded child alone, so they prove a working producer and their absence
/// proves nothing.
///
/// # Errors
///
/// Returns [`WatchError::Unmeasured`] for a live driver without moved bytes and
/// [`WatchError::UnreadLock`] when no live driver is known and a lock was not read.
pub(super) fn producer_liveness(run_dir: &Path) -> Result<LivenessEvidence, WatchError> {
    let selected = select_lock(run_dir);
    if !selected.is_some_and(|(_, _, _, live, _)| live) && !every_lock_has_ended(run_dir) {
        return Err(WatchError::UnreadLock);
    }
    let Some((name, driver, child, live, child_live)) = selected else {
        return Ok(LivenessEvidence::default());
    };
    let evidence = LivenessEvidence {
        driver_pid: Some(driver),
        ..LivenessEvidence::default()
    };
    if !live {
        return Ok(evidence);
    }
    let child = child.filter(|_| child_live).ok_or(WatchError::Unmeasured)?;
    let written = modified(&run_dir.join(name)).ok_or(WatchError::Unmeasured)?;
    let io_delta = moved_bytes(
        &process_identity(child),
        written,
        |stamp| process_io_movement(child, stamp).ok(),
        || std::thread::sleep(IO_SAMPLE_WINDOW),
    )
    .ok_or(WatchError::Unmeasured)?;
    Ok(LivenessEvidence {
        producer_pid: Some(child),
        io_delta,
        ..evidence
    })
}

/// Whether each lock is absent or names a driver that has ended.
///
/// The selection skips a lock that it cannot read. This second reading also catches
/// one that became readable after the selection had skipped it.
fn every_lock_has_ended(run_dir: &Path) -> bool {
    monitor_lock::DRIVER_LOCK_FILES
        .into_iter()
        .all(|name| match fs::read(run_dir.join(name)) {
            Ok(bytes) => {
                lock_holders(&bytes).is_some_and(|(driver, _)| !holder_live(run_dir, driver))
            }
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        })
}

/// Bytes that the child of a lock moved during one wait, or `None` when it moved
/// none or cannot be measured as the recorded process.
fn moved_bytes(
    child: &ProcessState,
    written: SystemTime,
    total: impl Fn(ProcessStamp) -> Option<u64>,
    wait: impl FnOnce(),
) -> Option<u64> {
    let ProcessState::Live(stamp) = *child else {
        return None;
    };
    if started_after(stamp, written) {
        return None;
    }
    let before = total(stamp)?;
    wait();
    total(stamp)?.checked_sub(before).filter(|moved| *moved > 0)
}

/// Whether the identifier belongs to a process that started after every lock that
/// names it as the driver was written.
fn is_reused(run_dir: &Path, driver_pid: u32) -> bool {
    let ProcessState::Live(stamp) = process_identity(driver_pid) else {
        return false;
    };
    monitor_lock::DRIVER_LOCK_FILES
        .into_iter()
        .filter_map(|name| {
            let path = run_dir.join(name);
            let (driver, _) = lock_holders(&fs::read(&path).ok()?)?;
            (driver.pid == driver_pid).then(|| modified(&path))?
        })
        .max()
        .is_some_and(|written| started_after(stamp, written))
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
}

fn started_after(stamp: ProcessStamp, written: SystemTime) -> bool {
    // Both sides are shifted by the same span, so no time before 1970 is formed.
    UNIX_EPOCH + Duration::from_micros(stamp.as_raw() / 10)
        > written + STAMP_EPOCH_BEFORE_UNIX + RECORD_TOLERANCE
}

#[cfg(test)]
mod tests {
    use super::super::tests::{SleepingDriver, TestDir, config, evidence_age};
    use super::super::{Verdict, WatchError, observe};
    use super::{
        LivenessEvidence, ProcessStamp, ProcessState, RECORD_TOLERANCE, STAMP_EPOCH_BEFORE_UNIX,
        boot_seconds, holder_live, lock_holders, moved_bytes, process_identity, producer_liveness,
        read_driver_pid, started_after,
    };
    use std::cell::Cell;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn lock(directory: &TestDir, name: &str, driver: u32, child: Option<u32>) {
        let child = child.map_or_else(String::new, |child| format!("{child}\n"));
        directory.write(name, format!("{driver}\n{child}").as_bytes());
    }

    /// Whether the bare identifier of a driver is live for the locks of this run.
    fn driver_live(directory: &TestDir, driver: u32) -> bool {
        let (holder, _) = lock_holders(format!("{driver}\n").as_bytes()).expect("holder");
        holder_live(directory.path(), holder)
    }

    fn stamp(after_unix_epoch: Duration) -> ProcessStamp {
        let steps = (STAMP_EPOCH_BEFORE_UNIX + after_unix_epoch).as_micros() * 10;
        ProcessStamp::from_raw(u64::try_from(steps).expect("stamp range"))
    }

    /// ´test:unit:windows-stamp-after-the-lock-is-another-process´
    #[test]
    fn windows_stamp_after_the_lock_is_another_process() {
        let written = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let since = Duration::from_secs(1_800_000_000);
        assert!(!started_after(
            stamp(Duration::from_secs(1_799_999_995)),
            written
        ));
        assert!(!started_after(stamp(since + RECORD_TOLERANCE), written));
        assert!(started_after(
            stamp(since + RECORD_TOLERANCE + Duration::from_millis(1)),
            written
        ));
        // The conversion meets the host's own clock: this process started before now.
        let ProcessState::Live(own) = process_identity(std::process::id()) else {
            panic!("this process is live");
        };
        assert!(!started_after(own, SystemTime::now()));
        assert!(started_after(
            own,
            SystemTime::now() - Duration::from_secs(31_536_000)
        ));
    }

    /// ´test:unit:windows-live-and-ended-drivers-are-told-apart´
    #[test]
    fn windows_live_and_ended_drivers_are_told_apart() {
        let directory = TestDir::new("windows-driver-end");
        let mut driver = SleepingDriver::spawn();
        lock(&directory, ".codex-lane.lock", driver.pid(), None);
        assert!(driver_live(&directory, driver.pid()));
        assert_eq!(
            producer_liveness(directory.path()),
            Err(WatchError::Unmeasured)
        );

        driver.end();
        assert!(!driver_live(&directory, driver.pid()));
        assert_eq!(
            producer_liveness(directory.path()),
            Ok(LivenessEvidence {
                driver_pid: Some(driver.pid()),
                ..LivenessEvidence::default()
            })
        );
    }

    /// The host's system process exists on every host and can refuse the reading.
    /// ´test:unit:windows-uncertain-driver-counts-as-present´
    #[test]
    fn windows_uncertain_driver_counts_as_present() {
        let directory = TestDir::new("windows-driver-uncertain");
        lock(&directory, ".codex-lane.lock", 4, None);
        assert!(driver_live(&directory, 4));
        assert_eq!(
            producer_liveness(directory.path()),
            Err(WatchError::Unmeasured)
        );
    }

    /// The same live process counts for a lock that it can have written and not for
    /// an older one, whose monitor record would otherwise hide a dead run.
    /// ´test:unit:windows-reused-driver-identifier-is-not-the-recorded-run´
    #[test]
    fn windows_reused_driver_identifier_is_not_the_recorded_run() {
        let directory = TestDir::new("windows-driver-reused");
        let driver = SleepingDriver::spawn();
        let event = SystemTime::now() - Duration::from_secs(36_000);
        directory.write("events.jsonl", b"{\"type\":\"slept\"}\n");
        directory.set_modified("events.jsonl", event);
        lock(&directory, ".codex-lane.lock", driver.pid(), None);
        let boot = boot_seconds().expect("boot clock");
        directory.write(
            format!(".monitor-{}-0", driver.pid()),
            format!("quiet=30s wall=30s event_size=17 boot={boot}s awake=30s\n").as_bytes(),
        );
        let now = event + Duration::from_secs(36_000);
        let current = observe(&config(&directory, 300), now).expect("recorded driver");
        assert_eq!(current.verdict(), Verdict::Running);
        assert!((30_i128..=32).contains(&evidence_age(current.evidence())));

        directory.set_modified(".codex-lane.lock", event);
        let reused = observe(&config(&directory, 300), now).expect("reused identifier");
        assert_eq!(reused.verdict(), Verdict::Stalled);
        assert_eq!(
            reused.evidence(),
            format!(
                "STALLED age=36000s events=1 last=slept pid={} established=0 io_delta=0\n{{\"type\":\"slept\"}}\n",
                driver.pid()
            )
            .as_bytes()
        );
    }

    /// ´test:unit:windows-lock-choice-prefers-the-live-driver´
    #[test]
    fn windows_lock_choice_prefers_the_live_driver() {
        let directory = TestDir::new("windows-lock-choice");
        let live = SleepingDriver::spawn();
        lock(&directory, ".claude-lane.lock", live.pid(), None);
        lock(&directory, ".codex-lane.lock", u32::MAX, None);
        directory.set_modified(
            ".codex-lane.lock",
            SystemTime::now() + Duration::from_secs(60),
        );
        assert_eq!(read_driver_pid(directory.path()), Some(live.pid()));
        lock(&directory, ".claude-lane.lock", u32::MAX - 4, None);
        assert_eq!(read_driver_pid(directory.path()), Some(u32::MAX));
    }

    /// ´test:unit:windows-unread-lock-is-not-an-absent-driver´
    #[test]
    fn windows_unread_lock_is_not_an_absent_driver() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let directory = TestDir::new("windows-lock-unread");
        let observed = || producer_liveness(directory.path());
        assert_eq!(observed(), Ok(LivenessEvidence::default()));
        directory.write(".codex-lane.lock", b"");
        assert_eq!(observed(), Err(WatchError::UnreadLock));

        // The ended driver of another lock does not answer for the unread one.
        lock(&directory, ".claude-lane.lock", u32::MAX, None);
        assert_eq!(observed(), Err(WatchError::UnreadLock));
        lock(&directory, ".codex-lane.lock", u32::MAX - 4, None);
        let ended = observed().expect("two ended drivers");
        assert!(ended.driver_pid.is_some());

        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(directory.path().join(".codex-lane.lock"))
            .expect("exclusive reader");
        assert_eq!(observed(), Err(WatchError::UnreadLock));
        drop(held);
        assert_eq!(observed(), Ok(ended));
    }

    /// ´test:unit:windows-moving-child-proves-a-producer´
    #[test]
    fn windows_moving_child_proves_a_producer() {
        let directory = TestDir::new("windows-child-moving");
        let driver = SleepingDriver::spawn();
        let child = SleepingDriver::writing();
        lock(
            &directory,
            ".codex-lane.lock",
            driver.pid(),
            Some(child.pid()),
        );
        let evidence = producer_liveness(directory.path()).expect("moving child");
        assert_eq!(evidence.driver_pid, Some(driver.pid()));
        assert_eq!(evidence.producer_pid, Some(child.pid()));
        assert!(evidence.io_delta > 0);
    }

    /// ´test:unit:windows-recorded-creation-time-decides-the-holder´
    #[test]
    fn windows_recorded_creation_time_decides_the_holder() {
        let directory = TestDir::new("windows-holder-stamp");
        let driver = SleepingDriver::spawn();
        let child = SleepingDriver::writing();
        let recorded = |pid: u32| {
            let ProcessState::Live(stamp) = process_identity(pid) else {
                panic!("the stand-in is live");
            };
            stamp.as_raw()
        };
        let (driver_start, child_start) = (recorded(driver.pid()), recorded(child.pid()));
        let observed = |driver_start: u64, child_start: u64| {
            let record = format!(
                "{}:{driver_start}\n{}:{child_start}\n",
                driver.pid(),
                child.pid()
            );
            directory.write(".codex-lane.lock", record.as_bytes());
            producer_liveness(directory.path())
        };
        let moving = observed(driver_start, child_start).expect("recorded processes");
        assert_eq!(moving.producer_pid, Some(child.pid()));
        assert_eq!(
            observed(driver_start, child_start + 1),
            Err(WatchError::Unmeasured)
        );
        let reused = observed(driver_start + 1, child_start).expect("ended driver");
        assert_eq!(reused.driver_pid, Some(driver.pid()));
        assert_eq!(reused.producer_pid, None);
    }

    /// ´test:unit:windows-moved-bytes-need-the-recorded-child´
    #[test]
    fn windows_moved_bytes_need_the_recorded_child() {
        let written = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let recorded = ProcessState::Live(stamp(Duration::from_secs(1_799_999_999)));
        let later = ProcessState::Live(stamp(Duration::from_secs(1_800_000_060)));
        let measure = |child: &ProcessState, totals: [Option<u64>; 2]| {
            let sample = Cell::new(0);
            moved_bytes(child, written, |_| totals[sample.get()], || sample.set(1))
        };
        assert_eq!(measure(&recorded, [Some(10), Some(17)]), Some(7));
        assert_eq!(measure(&recorded, [Some(10), Some(10)]), None);
        assert_eq!(measure(&recorded, [Some(10), None]), None);
        assert_eq!(measure(&recorded, [None, Some(17)]), None);
        for other in [
            later,
            ProcessState::Dead,
            ProcessState::Unknown("denied".into()),
        ] {
            assert_eq!(measure(&other, [Some(10), Some(17)]), None, "{other:?}");
        }
    }
}
