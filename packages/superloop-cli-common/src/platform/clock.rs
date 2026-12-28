//! Two clocks since the host's start, with and without sleep, and the processor time of
//! a thread.
//!
//! Writer and reader of a recorded value use the same clock. The values are not
//! comparable across a restart. Both clocks advance with the host's timer tick, so two
//! close readings can be equal.

use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTime, QueryUnbiasedInterruptTime,
};

use super::SystemError;
use super::ffi::check;

/// Time that the host has spent awake. A budget counts on this clock.
///
/// Standby and hibernation do not advance it. In modern standby a host keeps
/// running in part; how much of that state counts is unmeasured.
///
/// # Errors
/// Returns the host's error.
#[allow(unsafe_code)]
pub fn awake_clock() -> Result<Duration, SystemError> {
    let mut steps = 0;
    // SAFETY: the output location is a writable integer for the whole call.
    check("clock::awake_clock", unsafe {
        QueryUnbiasedInterruptTime(&raw mut steps)
    })?;
    Ok(from_steps(steps))
}

/// Time since the start including standby and hibernation. A request's deadline
/// counts on this clock.
///
/// # Errors
/// The host reports no failure for this reading. The result has the form of
/// [`awake_clock`] so that a caller can choose between the clocks.
#[allow(unsafe_code)]
pub fn clock_with_sleep() -> Result<Duration, SystemError> {
    let mut steps = 0;
    // SAFETY: the output location is a writable integer for the whole call. The
    // function has no result to check.
    unsafe { QueryInterruptTime(&raw mut steps) };
    Ok(from_steps(steps))
}

/// Processor time that the calling thread has used since its start, in the program and in
/// the host on its behalf.
///
/// The host can count it in whole timer ticks, so a short piece of work can show as
/// nothing. Two readings belong together only when the same thread took them.
///
/// # Errors
/// Returns the host's error.
#[allow(unsafe_code)]
pub fn thread_cpu_time() -> Result<Duration, SystemError> {
    let mut unused = [FILETIME::default(); 2];
    let [created, ended] = &mut unused;
    let (mut kernel, mut user) = (FILETIME::default(), FILETIME::default());
    // SAFETY: the pseudo handle of the calling thread is always valid, and the four output
    // locations are distinct and writable for the whole call.
    check("clock::thread_cpu_time", unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &raw mut *created,
            &raw mut *ended,
            &raw mut kernel,
            &raw mut user,
        )
    })?;
    let steps =
        |time: FILETIME| u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    Ok(from_steps(steps(kernel).saturating_add(steps(user))))
}

/// Convert the host's 100-nanosecond steps.
const fn from_steps(steps: u64) -> Duration {
    Duration::from_nanos(steps.saturating_mul(100))
}

#[cfg(test)]
mod tests {
    use super::{awake_clock, clock_with_sleep, from_steps, thread_cpu_time};
    use std::time::{Duration, Instant};

    /// ´test:unit:interrupt-steps-are-tenths-of-microseconds´
    #[test]
    fn interrupt_steps_are_tenths_of_microseconds() {
        assert_eq!(from_steps(10_000_000), Duration::from_secs(1));
        assert_eq!(from_steps(1), Duration::from_nanos(100));
    }

    /// The order fails if the two readings are exchanged on a host that slept.
    /// ´test:unit:awake-time-never-exceeds-time-with-sleep´
    #[test]
    fn awake_time_never_exceeds_time_with_sleep() {
        let awake = awake_clock().expect("awake clock");
        let with_sleep = clock_with_sleep().expect("clock with sleep");
        assert!(awake > Duration::ZERO);
        assert!(awake <= with_sleep, "{awake:?} > {with_sleep:?}");
    }

    /// ´test:unit:both-clocks-advance-while-awake´
    #[test]
    fn both_clocks_advance_while_awake() {
        let awake = awake_clock().expect("awake clock");
        let with_sleep = clock_with_sleep().expect("clock with sleep");
        std::thread::sleep(Duration::from_millis(100));
        // The lower bound leaves room for one timer tick at each reading.
        let least = Duration::from_millis(50);
        assert!(awake_clock().expect("awake clock") >= awake + least);
        assert!(clock_with_sleep().expect("clock with sleep") >= with_sleep + least);
    }

    /// A clock of the process or of the wall would grow during the work of the other thread.
    /// ´test:unit:thread-time-grows-with-own-work-only´
    #[test]
    fn thread_time_grows_with_own_work_only() {
        let least = Duration::from_millis(100);
        let work = || {
            let (start, began) = (thread_cpu_time().expect("start"), Instant::now());
            while thread_cpu_time().expect("now") < start + least {
                assert!(began.elapsed() < Duration::from_secs(60), "no progress");
            }
        };
        work();
        let before = thread_cpu_time().expect("before");
        assert!(before >= least);
        std::thread::scope(|scope| {
            scope.spawn(work).join().expect("other thread");
        });
        std::thread::sleep(least);
        // The start of a thread and two waits cost at most a few timer ticks.
        let after = thread_cpu_time().expect("after");
        let grown = after.checked_sub(before).expect("time only grows");
        assert!(grown < least, "{grown:?}");
    }
}
