//! Kill units: jobs that end every process when their last handle closes.
//!
//! No job permits breakaway, so a descendant cannot break away. Two kinds of process
//! are outside all the same, survive the end of the job and are in no count: a program
//! from an app package that a descendant starts, because the system puts it into the job
//! of its package, and a process that a broker such as WMI starts on request of a
//! descendant. An empty job is no proof that a descendant left nothing behind.
//!
//! The system takes a process that is ended with its job, this one or one inside it, out
//! of the count and the list before it reports the process as ended. Until then the
//! process holds its files and its folder. A job therefore remembers every process that
//! it sees in its list, by number and creation time, and confirms an end only when each
//! of them shows it. One that joins and leaves the list between two looks is not seen,
//! and so not awaited. While processes end, the system can count more of them than it
//! lists; such a look confirms no end.

use super::handle::{adopt, last_error};
use super::program::{open_process, record_size, this_process};
use super::service::wait_any;
use super::wide;
use crate::refusal::{Refusal, Word};
use std::mem::offset_of;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME,
    SetLastError,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, OpenJobObjectW,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::SystemServices::JOB_OBJECT_QUERY;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

/// Pause between two looks at an ending job.
const POLL: Duration = Duration::from_millis(10);
/// Longest wait of a dropped job for the end of its processes.
const DROP_LIMIT: Duration = Duration::from_secs(5);
/// Exit value of processes that a dropped job ends.
const DROP_CODE: u32 = 1;

/// Job that ends its processes on close and admits no breakaway.
///
/// Dropping it ends them and waits up to five seconds until each one seen has ended. A
/// drop reports nothing; [`Job::end_and_wait`] does.
#[derive(Debug)]
pub struct Job {
    handle: OwnedHandle,
    /// Number and creation time of each process seen that has not ended. One without a
    /// time cannot be observed.
    seen: Mutex<Vec<(u32, Option<u64>)>>,
}

impl AsHandle for Job {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // The system ends the processes again when the last handle closes.
        let _ended = self.end_and_wait(DROP_CODE, DROP_LIMIT);
    }
}

impl Job {
    /// Create an unnamed job with a handle that is not inheritable.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value.
    pub fn new() -> Result<Self, Refusal> {
        Self::create(None)
    }

    /// Create a named job; an existing name is refused.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value, or `name-not-representable` for
    /// a NUL in the name.
    pub fn named(name: &str) -> Result<Self, Refusal> {
        Self::create(Some(&wide::terminated(name)?))
    }

    /// Create the job with its limit. `name` ends with a NUL.
    fn create(name: Option<&[u16]>) -> Result<Self, Refusal> {
        let name = name.map_or(std::ptr::null(), <[u16]>::as_ptr);
        // SAFETY: The call sets the error value of this thread, which reports a taken
        // name although the creation succeeds.
        #[allow(unsafe_code)]
        unsafe {
            SetLastError(0);
        }
        // SAFETY: Null attributes mean a handle that is not inheritable; the name is
        // null or NUL-terminated.
        #[allow(unsafe_code)]
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), name) };
        let outcome = last_error(Word::JobFailed);
        // SAFETY: The call returned null or a handle that belongs to this function.
        #[allow(unsafe_code)]
        let handle = unsafe { adopt(raw, Word::JobFailed) }?;
        if outcome.os == Some(ERROR_ALREADY_EXISTS) {
            return Err(outcome);
        }
        let job = Self {
            handle,
            seen: Mutex::default(),
        };
        job.end_on_close()?;
        Ok(job)
    }

    /// Bind the processes to the life of the job. No breakaway flag is set.
    fn end_on_close(&self) -> Result<(), Refusal> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: The job is open, and the class matches the record and its size.
        #[allow(unsafe_code)]
        let done = unsafe {
            SetInformationJobObject(
                self.handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                record_size::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            )
        };
        if done == 0 {
            return Err(last_error(Word::JobFailed));
        }
        Ok(())
    }

    /// Remember the processes that the job lists, forget those that have ended, and say
    /// whether none is left. One that the system does not let be observed counts as live,
    /// and an incomplete list says that some are left.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value.
    pub fn look(&self) -> Result<bool, Refusal> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let (listed, complete) = self.process_ids()?;
        seen.retain(|(id, created)| {
            living(*id).is_some_and(|found| match (found, created) {
                (Err(_), _) | (Ok(_), None) => true,
                (Ok(found), Some(created)) => found == *created,
            })
        });
        for id in listed {
            if seen.iter().any(|(known, _)| *known == id) {
                continue;
            }
            if let Some(found) = living(id)
                && !self.is_foreign(id)
            {
                seen.push((id, found.ok()));
            }
        }
        Ok(complete && seen.is_empty())
    }

    #[cfg(test)]
    pub(super) fn seen(&self) -> std::sync::MutexGuard<'_, Vec<(u32, Option<u64>)>> {
        self.seen.lock().expect("seen")
    }

    /// Whether the number passed to a process outside the job after the list was read.
    fn is_foreign(&self, id: u32) -> bool {
        open_process(id, PROCESS_QUERY_LIMITED_INFORMATION, Word::JobFailed)
            .and_then(|process| self.contains(process.as_handle()))
            == Ok(false)
    }

    /// Read the process list, growing the buffer until it has room for all. The second
    /// value says whether the list is complete.
    fn process_ids(&self) -> Result<(Vec<u32>, bool), Refusal> {
        let header =
            offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList) / size_of::<usize>();
        // Doubling passes any process count of a host well before the bound.
        for power in 6..22 {
            let capacity = 1 << power;
            let mut buffer = vec![0_usize; header + capacity];
            if let Some((assigned, listed)) = self.read_process_ids(&mut buffer)?
                && let Some(complete) = completeness(assigned, listed, capacity)
            {
                let ids = buffer
                    .get(header..header + listed)
                    .ok_or(Word::JobFailed)?
                    .iter()
                    .map(|id| u32::try_from(*id).map_err(|_| Word::JobFailed))
                    .collect::<Result<_, _>>()?;
                return Ok((ids, complete));
            }
        }
        Err(Word::JobFailed.into())
    }

    /// Fill `buffer` with the list and return the assigned and the listed number;
    /// `None` when it is too small. It holds the header and at least one entry.
    fn read_process_ids(&self, buffer: &mut [usize]) -> Result<Option<(usize, usize)>, Refusal> {
        let bytes = u32::try_from(size_of_val(buffer)).map_err(|_| Word::JobFailed)?;
        // SAFETY: The job is open, and the size is that of the writable buffer, whose
        // words carry the alignment of the record. The returned length is optional.
        #[allow(unsafe_code)]
        let done = unsafe {
            QueryInformationJobObject(
                self.handle.as_raw_handle(),
                JobObjectBasicProcessIdList,
                buffer.as_mut_ptr().cast(),
                bytes,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            let refusal = last_error(Word::JobFailed);
            return match refusal.os {
                Some(ERROR_MORE_DATA) => Ok(None),
                _ => Err(refusal),
            };
        }
        // SAFETY: The buffer holds the header and at least one entry, and the successful
        // call wrote the numbers.
        #[allow(unsafe_code)]
        let list = unsafe {
            buffer
                .as_ptr()
                .cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()
                .read()
        };
        Ok(Some((
            list.NumberOfAssignedProcesses as usize,
            list.NumberOfProcessIdsInList as usize,
        )))
    }

    /// Whether the job counts no process and every one seen in it has ended. Every call
    /// looks at the list.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value.
    pub fn is_empty(&self) -> Result<bool, Refusal> {
        // The look comes first and at every question: once the count is zero, the list no
        // longer names what a job inside this one left.
        let none_left = self.look()?;
        let mut counts = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: The job is open, and the class matches the writable record and its
        // size. The returned length is optional.
        #[allow(unsafe_code)]
        let done = unsafe {
            QueryInformationJobObject(
                self.handle.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut counts).cast(),
                record_size::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(),
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(last_error(Word::JobFailed));
        }
        Ok(none_left && counts.ActiveProcesses == 0)
    }

    /// Whether `process` belongs to the job.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value.
    pub fn contains(&self, process: BorrowedHandle<'_>) -> Result<bool, Refusal> {
        is_member(process, self.as_handle())
    }

    /// End every process of the job with `code`.
    ///
    /// The call returns before the processes are gone; [`Job::wait_empty`] waits.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value. An unreadable process list is such a
    /// failure, and the processes are ended all the same.
    pub fn end(&self, code: u32) -> Result<(), Refusal> {
        let looked = self.look();
        // SAFETY: The job is open; the call takes a value besides.
        #[allow(unsafe_code)]
        let done = unsafe { TerminateJobObject(self.handle.as_raw_handle(), code) };
        if done == 0 {
            return Err(last_error(Word::JobFailed));
        }
        looked.map(drop)
    }

    /// Wait until the job is empty and every process seen in it has ended; `false` when
    /// `limit` passes first. After `true` none of them holds a file or a folder.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value when the job cannot be read at the
    /// limit. An earlier failure does not shorten the wait.
    pub fn wait_empty(&self, limit: Duration) -> Result<bool, Refusal> {
        // A job handle does not signal that the job is empty, so the count is polled.
        let start = Instant::now();
        loop {
            let empty = self.is_empty();
            if empty == Ok(true) || start.elapsed() >= limit {
                return empty;
            }
            std::thread::sleep(POLL);
        }
    }

    /// [`Job::end`] and then [`Job::wait_empty`], also after a failure of the first.
    ///
    /// # Errors
    /// Returns the refusal of either.
    pub fn end_and_wait(&self, code: u32, limit: Duration) -> Result<bool, Refusal> {
        let ended = self.end(code);
        let empty = self.wait_empty(limit);
        ended.and(empty)
    }
}

/// Whether a list names every process that the system counts; `None` when the buffer is
/// too small for them. A list with room to spare falls short while processes end, and a
/// larger buffer does not complete it.
fn completeness(assigned: usize, listed: usize, capacity: usize) -> Option<bool> {
    (assigned <= capacity).then_some(listed >= assigned)
}

/// Creation time of the running process `id`; `None` after its end, and the refusal when
/// the system does not let it be observed.
fn living(id: u32) -> Option<Result<u64, Refusal>> {
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let process = match open_process(id, access, Word::JobFailed) {
        Ok(process) => process,
        // The answer of the system to a number without a process.
        Err(refusal) if refusal.os == Some(ERROR_INVALID_PARAMETER) => return None,
        Err(refusal) => return Some(Err(refusal)),
    };
    match wait_any(&[process.as_handle()], Some(Duration::ZERO)) {
        Ok(Some(_)) => None,
        Ok(None) => Some(created(process.as_handle())),
        Err(refusal) => Some(Err(refusal)),
    }
}

/// Creation time of an open process in steps of the system.
fn created(process: BorrowedHandle<'_>) -> Result<u64, Refusal> {
    let mut times = [FILETIME::default(); 4];
    let [created, ended, kernel, user] = &mut times;
    // SAFETY: The process is open, and the four records are distinct and writable.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &raw mut *created,
            &raw mut *ended,
            &raw mut *kernel,
            &raw mut *user,
        )
    };
    if done == 0 {
        return Err(last_error(Word::JobFailed));
    }
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

/// Whether this process belongs to the job `name`; an absent job is `false`.
///
/// # Errors
/// Returns `job-failed` when an existing job cannot be asked.
pub fn in_named_job(name: &str) -> Result<bool, Refusal> {
    let name = wide::terminated(name)?;
    // SAFETY: The name is NUL-terminated; the handle is not inheritable.
    #[allow(unsafe_code)]
    let raw = unsafe { OpenJobObjectW(JOB_OBJECT_QUERY, 0, name.as_ptr()) };
    // SAFETY: The call returned null or a handle that belongs to this function.
    #[allow(unsafe_code)]
    match unsafe { adopt(raw, Word::JobFailed) } {
        Ok(job) => is_member(this_process(), job.as_handle()),
        Err(refusal) if refusal.os == Some(ERROR_FILE_NOT_FOUND) => Ok(false),
        Err(refusal) => Err(refusal),
    }
}

fn is_member(process: BorrowedHandle<'_>, job: BorrowedHandle<'_>) -> Result<bool, Refusal> {
    let mut member = 0;
    // SAFETY: Both handles are open and `member` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe {
        IsProcessInJob(
            process.as_raw_handle(),
            job.as_raw_handle(),
            &raw mut member,
        )
    };
    if done == 0 {
        return Err(last_error(Word::JobFailed));
    }
    Ok(member != 0)
}

/// Processes that the tests end with their job.
#[cfg(test)]
pub(super) mod fixtures {
    use super::{Job, living};
    use crate::refusal::Refusal;
    use std::time::{Duration, Instant};

    /// Three descendants that run for ten minutes and write nothing.
    pub const DESCENDANTS: &str = "start /b ping.exe -n 600 127.0.0.1 >nul & \
        start /b ping.exe -n 600 127.0.0.1 >nul & start /b ping.exe -n 600 127.0.0.1 >nul";

    /// Environment that the descendants need. Without the drive they create a folder with
    /// the name of the variable in the folder where they work.
    pub fn system_environment() -> Vec<(String, String)> {
        ["SystemRoot", "SystemDrive"]
            .map(|name| (name.to_owned(), std::env::var(name).expect(name)))
            .to_vec()
    }

    /// Number of a process with the state that it had.
    pub type Seen = (u32, Option<Result<u64, Refusal>>);

    /// The live processes of `job`, at least `count`, read past its memory.
    pub fn listed(job: &Job, count: usize) -> Vec<Seen> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(30) {
            let live: Vec<_> = job
                .process_ids()
                .expect("list")
                .0
                .into_iter()
                .map(|id| (id, living(id)))
                .filter(|(_, state)| matches!(state, Some(Ok(_))))
                .collect();
            if live.len() >= count {
                return live;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the job did not reach {count} processes");
    }

    pub fn assert_ended(processes: &[Seen], context: &str) {
        let live: Vec<_> = processes
            .iter()
            .filter(|(id, state)| living(*id) == *state)
            .collect();
        assert!(live.is_empty(), "{context}: {live:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::super::program::this_process;
    use super::super::random_digits;
    use super::{Job, completeness, in_named_job, living};
    use crate::refusal::Word;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;

    /// ´test:unit:named-job-is-new-and-does-not-hold-its-maker´
    #[test]
    fn named_job_is_new_and_does_not_hold_its_maker() {
        let digits = random_digits::<8>().expect("random");
        let name = format!("superloop-entry-test-{digits}");
        assert!(!in_named_job(&name).expect("absent job"));
        let job = Job::named(&name).expect("job");
        assert!(!in_named_job(&name).expect("present job"));
        assert!(!job.contains(this_process()).expect("membership"));
        assert!(job.wait_empty(Duration::ZERO).expect("count"));
        let refused = Job::named(&name).expect_err("taken name");
        assert_eq!(refused.word, Word::JobFailed);
        assert_eq!(refused.os, Some(ERROR_ALREADY_EXISTS));
    }

    /// ´test:unit:short-list-with-room-to-spare-is-incomplete´
    #[test]
    fn short_list_with_room_to_spare_is_incomplete() {
        for (assigned, listed, capacity, expected) in [
            (0, 0, 64, Some(true)),
            (64, 64, 64, Some(true)),
            (3, 2, 64, Some(false)),
            (64, 0, 64, Some(false)),
            (65, 64, 64, None),
        ] {
            assert_eq!(completeness(assigned, listed, capacity), expected);
        }
    }

    /// This test program stands in for a process that has left the list and still runs,
    /// which the system shows only for a moment.
    ///
    /// ´test:unit:live-process-off-the-list-withholds-the-end´
    #[test]
    fn live_process_off_the_list_withholds_the_end() {
        let job = Job::new().expect("job");
        let own = std::process::id();
        let created = living(own).expect("running").expect("creation time");
        for known in [Some(created), None] {
            job.seen().push((own, known));
            job.end(1).expect("end");
            assert!(!job.wait_empty(Duration::from_millis(100)).expect("look"));
            job.seen().clear();
        }
        // Another process has the number by now.
        job.seen().push((own, Some(created - 1)));
        assert!(job.wait_empty(Duration::ZERO).expect("look"));
    }
}
