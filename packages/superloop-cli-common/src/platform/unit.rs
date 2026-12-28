//! Process start and the kill unit.
//!
//! A unit is a job object. The first process belongs to it from birth, and its
//! descendants cannot break away from it: the job does not permit that, so a
//! descendant that asks for it fails to start its child. The unit ends with its last
//! handle, so it also ends when the supervisor dies. No start passes the job
//! handle on. A unit that [`OwnerExit::Survive`] started is the exception: its processes
//! outlive the last handle.
//!
//! The host takes a process that is ended with its job, this unit or one inside it, out
//! of the job's count and list before it reports the process as ended. For that moment
//! the process still holds its files and its working directory. A unit therefore
//! remembers every process that it sees in its list, by identifier and creation stamp,
//! and confirms an end only when each of them shows it. It looks during
//! [`Unit::wait`], before a stop request, before a forced end and at every question for
//! the end. A process that joins and leaves the list between two looks is not seen, and
//! so not awaited. While processes end, the host can count more of them than it lists;
//! such a look confirms no end.
//!
//! A program from an app package is the exception on both sides. The host puts every
//! process of a package into one job of the package. A packaged program is therefore
//! refused as the first process, and one that a descendant starts leaves the unit:
//! it survives [`Unit::kill_all`] and is absent from every count.
//!
//! Processes that a broker starts on a descendant's behalf, such as WMI, are not
//! in the job. They survive [`Unit::kill_all`] and are absent from every count,
//! so an empty unit is no proof that a descendant left nothing behind. A job is no
//! security boundary: its processes hold the full token they were started with.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::marker::PhantomData;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use windows_sys::Wdk::Foundation::{NtQueryObject, ObjectTypeInformation};
use windows_sys::Wdk::System::SystemServices::RtlUpcaseUnicodeChar;
use windows_sys::Win32::Foundation::{
    APPMODEL_ERROR_NO_PACKAGE, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED,
    ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_ALREADY_EXISTS, ERROR_BAD_EXE_FORMAT,
    ERROR_CANT_ACCESS_FILE, ERROR_DIRECTORY, ERROR_ELEVATION_REQUIRED,
    ERROR_EXE_MACHINE_TYPE_MISMATCH, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, GetLastError, HANDLE, SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FileAttributeTagInfo,
    SYNCHRONIZE,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetPackageFullName;
#[cfg(test)]
use windows_sys::Win32::System::Console::HPCON;
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAndIoAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
#[cfg(test)]
use windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE;
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, NORMAL_PRIORITY_CLASS, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, SetEvent, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::PUBLIC_OBJECT_TYPE_INFORMATION;

use super::clock::awake_clock;
use super::console::{ConsoleSignalHold, has_console};
use super::dir::query;
use super::ffi::{check, create_event, own_handle, record_size, wait_millis, wide};
use super::process::{ProcessStamp, ProcessState, creation_stamp, open_process, process_identity};
use super::{SystemError, validate_component};

/// Longest command line that a start accepts, in UTF-16 units with the terminator.
const COMMAND_LINE_MAX_UNITS: usize = 32_767;

/// The host's answer when the job of a package cannot take the new process, because
/// the process is in the unit and other processes of the package are not.
const PACKAGE_JOB_DENIED: u32 = 0xc007_0005;

/// Pause between two looks at the processes of a unit whose first process is awaited.
const LOOK_PAUSE: Duration = Duration::from_millis(50);

/// Pause between two looks at a unit that is ending.
const END_POLL: Duration = Duration::from_millis(10);

/// Attempts, one pause apart, at a list that names every process that the host counts.
const LIST_ATTEMPTS: usize = 16;

/// Time that the processes of a dropped or confined unit have to end.
pub(super) const END_LIMIT: Duration = Duration::from_secs(10);

/// Exit code of processes that end without a code from the caller.
pub(super) const ENDED_EXIT_CODE: u32 = 1;

/// Environment name that carries the value of an inherited stop event.
pub const STOP_EVENT_ENV: &str = "SUPERLOOP_STOP_EVENT";

/// Environment name that announces inherited objects to the child.
///
/// The value holds the handle values of [`StartRecord::inherited`] as decimal numbers in
/// list order, separated by commas. It is empty for an empty list. The child takes the
/// objects with [`super::handle::inherited_from_environment`].
pub const INHERITED_ENV: &str = "SUPERLOOP_INHERITED_HANDLES";

/// Why a unit did not start or could not be controlled.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UnitError {
    /// The program path is relative, is no executable image, or names a script
    /// that would need a command interpreter. The word `program-packaged` in the
    /// reason marks a program from an app package or its execution alias.
    #[error("program rejected: {0}")]
    ProgramRejected(String),
    /// An argument or environment entry has no faithful command-line form.
    #[error("the start record has no faithful command-line form: {0}")]
    Quoting(String),
    /// The start options contradict each other, the record or the caller's state.
    #[error("start options refused: {0}")]
    OptionsRefused(String),
    /// The process that identifies a named unit has ended or is not in that unit.
    #[error("the recorded process is no live member of the named unit")]
    MemberAbsent,
    #[error("the host denied the start or the access to the unit")]
    Denied,
    #[error(transparent)]
    System(#[from] SystemError),
}

/// Source or sink of one standard stream.
#[derive(Debug)]
pub enum Stream {
    /// The null device.
    Null,
    /// An anonymous pipe whose other end the [`Unit`] hands out.
    Pipe,
    /// An open object. The start passes an inheritable duplicate.
    Handle(OwnedHandle),
}

/// Scheduling class of the unit's processes.
///
/// Descendants of a `BelowNormal` process start in that class unless they request
/// another one. The unit does not prevent such a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Priority {
    /// The class for a process that answers within a time limit. It applies also when the
    /// caller itself runs lower.
    Normal,
    /// Can get no processor time while programs of the normal class occupy every
    /// processor; see [`super::process::lower_priority`].
    BelowNormal,
}

/// Limits that the host enforces for the whole unit. An absent value sets no limit.
///
/// A limit of an enclosing job applies as well, and the strictest one wins. A zero
/// or an out-of-range value fails the start.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Limits {
    /// Committed memory in bytes. An allocation above it fails; nothing is killed.
    /// Memory that a program commits without touching it counts, so a program can
    /// fail earlier than under a limit on resident memory.
    pub memory_bytes: Option<u64>,
    /// Active processes. A start above it fails.
    pub processes: Option<u32>,
    /// Relative processor share from 1 to 9, where 5 is the host's default. The
    /// share is relative to the other jobs under the same enclosing job.
    pub cpu_weight: Option<u8>,
}

/// Everything that a start depends on. Nothing is taken from the caller's process.
#[derive(Debug)]
pub struct StartRecord {
    /// Absolute path of an executable image. No search path applies. An app
    /// execution alias and the program of an app package are refused.
    ///
    /// The file is held against writing and deletion during the start, but the host
    /// opens the path itself and follows links in it. A caller that has checked the
    /// file keeps its own handle, without sharing writing or deletion, until the
    /// start returns, and checks who can replace the directories above.
    pub program: PathBuf,
    /// Arguments after the program name.
    pub arguments: Vec<OsString>,
    /// The complete environment. The start adds only [`STOP_EVENT_ENV`], when
    /// `stop_event` is set, and [`INHERITED_ENV`], when the options ask for it. An
    /// entry of either name is refused at every start, because its value belongs to
    /// another process. Names that differ only in case are
    /// duplicates. Many programs need `SystemRoot`; the start does not supply it.
    pub environment: Vec<(OsString, OsString)>,
    /// Absolute working directory.
    pub directory: PathBuf,
    /// Objects that the child inherits besides its standard streams. The child
    /// sees the values that [`Unit::inherited_values`] reports, in this order, with
    /// the access rights of the given handles. They stay inheritable in the child,
    /// so the child decides what its own starts pass on. The receiver checks each
    /// object. Sockets do not belong here.
    pub inherited: Vec<OwnedHandle>,
    pub stdin: Stream,
    pub stdout: Stream,
    pub stderr: Stream,
    pub priority: Priority,
    pub limits: Limits,
    /// Give the child an event that [`Unit::request_stop`] sets.
    pub stop_event: bool,
    /// Name of the job object, or an anonymous job. A taken name fails the start.
    /// Without a prefix the name belongs to the logon session. A process that opens
    /// the job by its name, as [`super::named_unit::open_named`] does, holds a handle
    /// that keeps the unit alive after the end of the supervisor.
    pub name: Option<String>,
}

/// What a start does beyond its record. The default is the behaviour of [`spawn`].
#[derive(Debug, Default)]
pub struct StartOptions {
    pub console: ConsoleGroup,
    pub on_owner_exit: OwnerExit,
    /// Name the inherited objects to the child in [`INHERITED_ENV`].
    pub announce_inherited: bool,
}

/// The console process group of the first process.
#[derive(Debug, Default)]
pub enum ConsoleGroup {
    /// A group of its own, which Ctrl+C does not reach.
    #[default]
    Own,
    /// The caller's console and group. The child and its descendants in the group receive
    /// Ctrl+C and Ctrl+Break, and the hold keeps both from ending the caller, which waits.
    ///
    /// The unit keeps the hold until its processes have ended or, with
    /// [`OwnerExit::Survive`], until the unit is dropped. A failed start releases it. The
    /// hold has restored Ctrl+C in this process, so the child receives it even when an
    /// earlier start gave this process a group of its own. The hold belongs to the console
    /// it was taken on; a caller that changes its console takes a new one for the start.
    ///
    /// Measured on Windows 11 build 26300 on a hidden console with a generated event: the
    /// child and a grandchild receive one Ctrl+C exactly once, below a process that was
    /// started with `Own`. A chain without such a process above it and the key on a visible
    /// console are unmeasured.
    Caller(ConsoleSignalHold),
}

/// What happens to the unit's processes when their owner lets go of them.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OwnerExit {
    /// Dropping the [`Unit`] and the end of the owner end every process.
    #[default]
    Kill,
    /// After a successful start neither a drop nor the end of the owner ends a process.
    /// [`Unit::kill_all`] and [`Unit::end`] still act on all of them, and the limits stay
    /// in force. Until the start has succeeded, the unit ends like any other.
    ///
    /// Two bounds apply. An owner that itself runs in a job that ends with its last handle
    /// takes the processes along when that job ends. A name in [`StartRecord::name`] is
    /// refused: it lasts only while a handle is open, so a second start could take it while
    /// the first processes run.
    ///
    /// Measured on Windows 11 build 26300: the host withdraws the limit of a running job,
    /// also inside an enclosing job, and the processes live on after the last job handle
    /// has closed.
    Survive,
}

/// Result of waiting for the first process of a unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wait {
    /// The first process ended with this code. Descendants can still run.
    Exited(u32),
    DeadlineReached,
}

/// How a polite stop request reached the unit.
///
/// Windows has no signal that every program understands. A result other than
/// `EventSet` tells the caller to expect a forced end. An exit code does not say
/// whether a request or a forced end caused it; the caller records what it did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopRequest {
    /// The stop event is set. No console break is sent, because its default handler
    /// would end a cooperating program before it reads the event.
    EventSet,
    /// The unit has no stop event and the host accepted a console break; the default
    /// handler ends a program at once.
    ConsoleBreakOnly,
    /// The unit has neither a stop event nor a console that takes the break. A child in the
    /// caller's group counts as such, because a break would reach the caller as well.
    NoPath,
}

/// Accumulated use of a unit, including its ended processes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub user_time: Duration,
    pub kernel_time: Duration,
    /// Highest committed memory of the whole unit.
    pub peak_memory_bytes: u64,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub active_processes: u32,
    pub total_processes: u32,
}

/// A started process and all its descendants.
///
/// Unless [`OwnerExit::Survive`] started it, dropping the value ends every process in it
/// and waits up to ten seconds until each one seen has ended. A drop reports nothing, so a
/// caller that must know uses [`Unit::end`] first; a unit that has ended drops at once.
/// [`Unit::close`] is the end for a caller that has no time for such a drop.
#[derive(Debug)]
pub struct Unit {
    members: Members,
    process_id: u32,
    stamp: ProcessStamp,
    stop_event: Option<OwnedHandle>,
    /// The child was started on the caller's console in a group of its own.
    shares_console: bool,
    /// Declared after the members, so that it is released after their end.
    _console: Option<ConsoleSignalHold>,
    inherited_values: Vec<usize>,
    /// Parent ends of piped streams. Taking one hands over its only owner, and
    /// closing it ends the stream for the child.
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}

/// The job, its first process, and the processes seen in it that have not ended.
///
/// Dropping the value ends them if it was built so; see [`Unit`].
#[derive(Debug)]
pub(super) struct Members {
    job: OwnedHandle,
    process: OwnedHandle,
    ends_on_drop: bool,
    /// Identifier and stamp. A process without a stamp cannot be observed.
    seen: Mutex<Vec<(u32, Option<ProcessStamp>)>>,
}

impl Members {
    /// Take the job and one held process of it. The process handle needs the rights to
    /// query and to wait.
    pub(super) fn new(job: OwnedHandle, process: OwnedHandle, ends_on_drop: bool) -> Self {
        Self {
            job,
            process,
            ends_on_drop,
            seen: Mutex::default(),
        }
    }

    /// Remember the processes that the job lists, forget those that have ended, and
    /// return the identifiers of the others and whether the list was complete. One that
    /// the host does not let be observed counts as live.
    pub(super) fn look(&self) -> Result<(Vec<u32>, bool), SystemError> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let (listed, complete) = job_process_ids(self.job.as_handle())?;
        seen.retain(|(id, stamp)| match process_identity(*id) {
            ProcessState::Live(found) => stamp.is_none_or(|stamp| stamp == found),
            ProcessState::Unknown(_) => true,
            ProcessState::Dead => false,
        });
        for id in listed {
            if seen.iter().any(|(known, _)| *known == id) {
                continue;
            }
            match process_identity(id) {
                ProcessState::Live(stamp) if !self.is_foreign(id) => seen.push((id, Some(stamp))),
                ProcessState::Unknown(_) => seen.push((id, None)),
                _ => {}
            }
        }
        Ok((seen.iter().map(|(id, _)| *id).collect(), complete))
    }

    /// Whether the identifier passed to a process outside the job after the list was read.
    fn is_foreign(&self, id: u32) -> bool {
        open_process("unit::look", id)
            .and_then(|process| is_in_job(process.as_handle(), self.job.as_handle()))
            .is_ok_and(|member| !member)
    }

    /// Whether the job is empty and the first process and every other one seen has ended.
    pub(super) fn have_ended(&self) -> Result<bool, SystemError> {
        const OPERATION: &str = "unit::is_empty";
        // The look comes first and at every question: once the count is zero, the list no
        // longer names what a unit inside this one left.
        let (live, complete) = self.look()?;
        let accounting = job_accounting(OPERATION, self.job.as_handle())?;
        Ok(complete
            && live.is_empty()
            && accounting.BasicInfo.ActiveProcesses == 0
            && wait_signalled(OPERATION, self.process.as_handle(), Some(Duration::ZERO))?)
    }

    fn kill(&self, exit_code: u32) -> Result<(), SystemError> {
        // An unreadable list does not keep the processes running.
        let looked = self.look();
        terminate_job(self.job.as_handle(), exit_code)?;
        looked.map(drop)
    }

    /// Force the end and wait for it. A failure does not shorten the wait, because the
    /// processes can be ending all the same.
    pub(super) fn end(&self, exit_code: u32, limit: Duration) -> Result<bool, SystemError> {
        let killed = self.kill(exit_code);
        let began = awake_clock()?;
        loop {
            let ended = self.have_ended();
            if matches!(ended, Ok(true)) || awake_clock()?.saturating_sub(began) >= limit {
                return killed.and(ended);
            }
            std::thread::sleep(END_POLL);
        }
    }

    pub(super) fn usage(&self) -> Result<Usage, SystemError> {
        let accounting = job_accounting("unit::usage", self.job.as_handle())?;
        let limits = job_limits("unit::usage", self.job.as_handle())?;
        Ok(Usage {
            user_time: from_ticks(accounting.BasicInfo.TotalUserTime),
            kernel_time: from_ticks(accounting.BasicInfo.TotalKernelTime),
            peak_memory_bytes: limits.PeakJobMemoryUsed as u64,
            read_bytes: accounting.IoInfo.ReadTransferCount,
            written_bytes: accounting.IoInfo.WriteTransferCount,
            active_processes: accounting.BasicInfo.ActiveProcesses,
            total_processes: accounting.BasicInfo.TotalProcesses,
        })
    }
}

impl Drop for Members {
    fn drop(&mut self) {
        if self.ends_on_drop {
            // The job ends its processes again when its last handle closes.
            let _ended = self.end(ENDED_EXIT_CODE, END_LIMIT);
        }
    }
}

impl Unit {
    /// Wait for the first process to end. Without a limit the wait is unbounded.
    /// The limit counts only time during which the host is awake.
    ///
    /// Meanwhile the unit looks at its processes every 50 milliseconds, so that
    /// [`Unit::is_empty`] also awaits those that the first process ends in units of its
    /// own. A zero limit looks exactly once: for a caller that asks so and pauses in
    /// between, its own pause is the time in which a process can come and go unseen. A
    /// caller that waits with its pause as the limit keeps the 50 milliseconds.
    ///
    /// # Errors
    /// `System` when the wait, the exit code or the process list fails.
    pub fn wait(&self, limit: Option<Duration>) -> Result<Wait, UnitError> {
        let process = self.members.process.as_handle();
        let began = awake_clock()?;
        loop {
            self.members.look()?;
            let elapsed = awake_clock()?.saturating_sub(began);
            let left = limit.map(|limit| limit.saturating_sub(elapsed));
            let step = left.map_or(LOOK_PAUSE, |left| left.min(LOOK_PAUSE));
            if wait_signalled("unit::wait", process, Some(step))? {
                return Ok(Wait::Exited(exit_code(process)?));
            }
            if left.is_some_and(|left| left <= step) {
                return Ok(Wait::DeadlineReached);
            }
        }
    }

    /// Ask the unit to end by its stop event or, without one, by a console break
    /// where a console is shared. The break reaches the first process and the
    /// descendants that stayed in its console group. A descendant that is still
    /// starting and has not attached to the console misses it, and then outlives the
    /// first process. The request guarantees nothing; [`Unit::end`] confirms an end.
    ///
    /// # Errors
    /// `System` when setting the event fails, or when the process list cannot be read;
    /// the request is made in the second case too.
    pub fn request_stop(&self) -> Result<StopRequest, UnitError> {
        // A program can obey by ending units of its own, whose processes leave the list
        // before they are gone.
        let looked = self.members.look();
        let request = self.send_stop()?;
        looked?;
        Ok(request)
    }

    fn send_stop(&self) -> Result<StopRequest, SystemError> {
        if let Some(event) = &self.stop_event {
            set_event(event.as_handle())?;
            return Ok(StopRequest::EventSet);
        }
        // The held process handle keeps the identifier, and so the group, from
        // being reused.
        if self.shares_console && send_break(self.process_id).is_ok() {
            return Ok(StopRequest::ConsoleBreakOnly);
        }
        Ok(StopRequest::NoPath)
    }

    /// End every process in the unit with `exit_code` and wait until each one seen has
    /// ended. The result is false when one outlives the limit or stays unobservable;
    /// [`Unit::process_ids`] names those that remain.
    ///
    /// After `true` no process seen in the unit holds a file or a directory. A process
    /// that started and ended with its job between two looks is not awaited. The limit
    /// counts only time during which the host is awake.
    ///
    /// # Errors
    /// `System` when the host refuses, or when the process list cannot be read before the
    /// forced end or at the limit. The end is forced and awaited in the second case too.
    pub fn end(&self, exit_code: u32, limit: Duration) -> Result<bool, UnitError> {
        Ok(self.members.end(exit_code, limit)?)
    }

    /// End the unit as [`Unit::end`] does and let go of it. An unconfirmed end costs no more
    /// than `limit`, while [`Unit::end`] and the drop after it wait ten seconds longer.
    ///
    /// The last handle closes here, which ends the processes of an ordinary unit once more.
    ///
    /// # Errors
    /// As for [`Unit::end`].
    pub fn close(mut self, exit_code: u32, limit: Duration) -> Result<bool, UnitError> {
        self.members.ends_on_drop = false;
        self.end(exit_code, limit)
    }

    /// End every process in the unit with `exit_code`. The call returns before the
    /// processes are gone; [`Unit::is_empty`] confirms the end, and [`Unit::end`] does
    /// both.
    ///
    /// # Errors
    /// `System` when the host refuses, or when the process list cannot be read; the end
    /// is forced in the second case too.
    pub fn kill_all(&self, exit_code: u32) -> Result<(), UnitError> {
        Ok(self.members.kill(exit_code)?)
    }

    /// End only the first process, with `exit_code`. Its descendants run on. A process that
    /// has ended before keeps its own code, and the call succeeds. The call returns before
    /// the process is gone, except that it waits up to ten seconds for one that is already
    /// ending; [`Unit::wait`] confirms the end.
    ///
    /// Measured on Windows 11 build 26300: a grandchild outlives the call.
    ///
    /// # Errors
    /// `System` when the host refuses, or when the process list cannot be read; the end is
    /// forced in the second case too.
    pub fn kill_first(&self, exit_code: u32) -> Result<(), UnitError> {
        // The end of the process can end units of its own, whose processes leave the list
        // before they are gone.
        let looked = self.members.look();
        let process = self.members.process.as_handle();
        if let Err(error) = terminate_process(process, exit_code) {
            // The host refuses a process that has ended or is ending.
            if !wait_signalled("unit::kill_first", process, Some(END_LIMIT))? {
                return Err(error.into());
            }
        }
        looked?;
        Ok(())
    }

    /// Whether the job counts no process, and the first process and every other one seen
    /// in the unit has ended. One that the host does not let be observed counts as live.
    /// Processes that a broker started are not counted. Every call looks at the list, so
    /// the processes that a repeated question meets are awaited.
    ///
    /// # Errors
    /// `System` when the count or the list cannot be read. An unreadable unit is not
    /// empty.
    pub fn is_empty(&self) -> Result<bool, UnitError> {
        Ok(self.members.have_ended()?)
    }

    /// Read the unit's accumulated use. The number of active processes is the host's
    /// count, which reaches zero before the last process has ended.
    ///
    /// # Errors
    /// `System` when the accounting cannot be read.
    pub fn usage(&self) -> Result<Usage, UnitError> {
        Ok(self.members.usage()?)
    }

    /// Identifiers of the processes that have not ended at the time of the call: those
    /// that the job lists, and those seen in it before that have left the list.
    ///
    /// # Errors
    /// `System` when the list cannot be read, or stays incomplete for a moment longer
    /// than ending processes explain.
    pub fn process_ids(&self) -> Result<Vec<u32>, UnitError> {
        for _ in 0..LIST_ATTEMPTS {
            if let (live, true) = self.members.look()? {
                return Ok(live);
            }
            std::thread::sleep(END_POLL);
        }
        Err(invalid_list("the process list stayed incomplete").into())
    }

    /// Whether an open process belongs to this unit. The handle needs the limited
    /// query right.
    ///
    /// # Errors
    /// `System` when the membership cannot be read.
    pub fn contains(&self, process: BorrowedHandle<'_>) -> Result<bool, UnitError> {
        Ok(is_in_job(process, self.members.job.as_handle())?)
    }

    /// Identifier of the first process.
    #[must_use]
    pub const fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Creation stamp of the first process.
    #[must_use]
    pub const fn stamp(&self) -> ProcessStamp {
        self.stamp
    }

    /// Handle values of [`StartRecord::inherited`] inside the child, in order.
    #[must_use]
    pub fn inherited_values(&self) -> &[usize] {
        &self.inherited_values
    }
}

/// The child's side of [`StartRecord::stop_event`].
#[derive(Debug)]
pub struct StopSignal {
    event: OwnedHandle,
}

impl StopSignal {
    /// Take the inherited stop event named by [`STOP_EVENT_ENV`]. The result is
    /// `None` when the variable is absent. The event stays set once a stop is
    /// requested. The child can wait for it but cannot set or reset it.
    ///
    /// # Errors
    /// `System` when the variable is malformed or names no event.
    pub fn from_environment() -> Result<Option<Self>, UnitError> {
        std::env::var_os(STOP_EVENT_ENV)
            .map(|value| Self::from_value(&value))
            .transpose()
    }

    /// Duplicate the event that a handle value names. The inherited handle keeps
    /// its owner, so a wrong value closes nothing that belongs to other code.
    fn from_value(value: &OsStr) -> Result<Self, UnitError> {
        const OPERATION: &str = "unit::stop_signal_from_environment";
        let invalid = |reason| {
            let source = io::Error::new(io::ErrorKind::InvalidData, reason);
            UnitError::from(SystemError::new(OPERATION, source))
        };
        let value = value
            .to_str()
            .and_then(|text| text.parse::<usize>().ok())
            .ok_or_else(|| invalid("the stop event value is no handle number"))?;
        let event = duplicate(
            OPERATION,
            std::ptr::with_exposed_provenance_mut(value),
            None,
            false,
        )?;
        if !is_event(OPERATION, event.as_handle())? {
            return Err(invalid("the stop event value names another kind of object"));
        }
        Ok(Self { event })
    }

    /// Wait until a stop is requested. The result is false when `limit` passes first.
    /// The limit counts only time during which the host is awake.
    ///
    /// # Errors
    /// `System` when the wait fails.
    pub fn wait(&self, limit: Duration) -> Result<bool, UnitError> {
        Ok(wait_signalled(
            "unit::stop_signal_wait",
            self.event.as_handle(),
            Some(limit),
        )?)
    }
}

/// Build the command line whose standard parse returns the program and arguments.
///
/// Pure. The standard parse is that of the C runtime, `CommandLineToArgvW` and the
/// Rust standard library. A program with its own parser, such as `cmd.exe`, can
/// read other arguments out of the line; callers pass such programs no foreign
/// text. Batch files are refused by [`spawn`].
///
/// # Errors
/// `Quoting` for a NUL, a quotation mark in the program path, or a line above the
/// host's length limit.
pub fn command_line(program: &Path, arguments: &[OsString]) -> Result<OsString, UnitError> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let mut line = vec![QUOTE];
    line.extend(program.as_os_str().encode_wide());
    // The program name knows no escape, so a quotation mark in it has no form.
    if line[1..].contains(&QUOTE) {
        return Err(UnitError::Quoting(format!(
            "the program path {} contains a quotation mark",
            program.display()
        )));
    }
    line.push(QUOTE);
    for argument in arguments {
        line.push(u16::from(b' '));
        let units = argument.encode_wide().collect::<Vec<_>>();
        let quoted = units.is_empty()
            || units.iter().any(|unit| {
                [b' ', b'\t', b'\n', 0x0b, b'"']
                    .map(u16::from)
                    .contains(unit)
            });
        if !quoted {
            line.extend(units);
            continue;
        }
        line.push(QUOTE);
        let mut backslashes = 0;
        for unit in units {
            if unit == QUOTE {
                // Double the backslashes before the mark and escape the mark.
                line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
            }
            backslashes = if unit == BACKSLASH {
                backslashes + 1
            } else {
                0
            };
            line.push(unit);
        }
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
        line.push(QUOTE);
    }
    if line.contains(&0) {
        return Err(UnitError::Quoting("an argument contains NUL".into()));
    }
    if line.len() >= COMMAND_LINE_MAX_UNITS {
        return Err(UnitError::Quoting(format!(
            "the line has {} units and the host takes {}",
            line.len(),
            COMMAND_LINE_MAX_UNITS - 1
        )));
    }
    Ok(OsString::from_wide(&line))
}

/// Start the record's program as the first process of a new unit.
///
/// The child inherits exactly the standard streams, the listed objects and the
/// optional stop event. It shares the caller's console in a group of its own, where
/// Ctrl+C does not reach it; without a console it runs without a window. On an error
/// no process remains.
///
/// The passed objects exist as inheritable duplicates while the call runs. Starts
/// through this function never pick up those of another start. A start through
/// `std::process::Command` in the same process inherits every inheritable handle, so
/// a supervisor starts its children only here.
///
/// # Errors
/// `ProgramRejected`, with the word `program-packaged` for a program from an app
/// package; `Quoting`; `Denied`, also when the program requires elevation
/// or a policy blocks it; `System` for a taken job name, a limit out of range, a
/// working directory that is not absolute, or a failed call.
pub fn spawn(record: StartRecord) -> Result<Unit, UnitError> {
    spawn_with(record, None)
}

/// Start like [`spawn`], with options for the console group, the owner's end and the
/// announcement of inherited objects.
///
/// On an error no process remains, whatever `options` say: the processes outlive their
/// owner only once every check has passed and the first process runs.
///
/// # Errors
/// Those of [`spawn`], and `OptionsRefused` for [`OwnerExit::Survive`] with a job name and
/// for [`ConsoleGroup::Caller`] in a process that has given up its console. `System` also
/// when the unit cannot be made to outlive its owner; it is then ended.
pub fn spawn_with_options(record: StartRecord, options: StartOptions) -> Result<Unit, UnitError> {
    start(record, None, options, outlive_handles)
}

/// Start with optional container capabilities. The confine leaf passes them; both
/// starts share one implementation. The capabilities' pointers must stay valid for
/// the call, which the borrow of their owner in the caller provides.
///
/// A contained child never shares the caller's console: through it the child could
/// read the owner's keystrokes, whatever its standard streams are. It gets a
/// windowless console of its own, so its polite stop is the stop event alone.
pub(super) fn spawn_with(
    record: StartRecord,
    capabilities: Option<&SECURITY_CAPABILITIES>,
) -> Result<Unit, UnitError> {
    start(
        record,
        capabilities,
        StartOptions::default(),
        outlive_handles,
    )
}

/// The one start. `outlive` takes the job's bond to its handles back; it is a parameter so
/// that a test can make this last step fail.
fn start(
    record: StartRecord,
    capabilities: Option<&SECURITY_CAPABILITIES>,
    options: StartOptions,
    outlive: impl FnOnce(BorrowedHandle<'_>) -> Result<(), SystemError>,
) -> Result<Unit, UnitError> {
    let hold = match options.console {
        ConsoleGroup::Own => None,
        ConsoleGroup::Caller(hold) => Some(hold),
    };
    let survives = options.on_owner_exit == OwnerExit::Survive;
    if survives && record.name.is_some() {
        return Err(UnitError::OptionsRefused(
            "a unit that outlives its owner cannot have a name".into(),
        ));
    }
    let on_console = capabilities.is_none() && has_console();
    if hold.is_some() && !on_console {
        return Err(UnitError::OptionsRefused(
            "the caller's console group needs a console and no container".into(),
        ));
    }
    let line = command_line(&record.program, &record.arguments)?;
    let mut line = wide("unit::command_line", line)?;
    if !record.directory.is_absolute() {
        return Err(SystemError::from_win32("unit::directory", ERROR_DIRECTORY).into());
    }
    let directory = wide("unit::directory", &record.directory)?;
    let image = hold_image(&record.program)?;
    let program = wide("unit::program", &record.program)?;

    let job = create_job(record.name.as_deref())?;
    limit_job(job.as_handle(), record.limits)?;

    let (stdin, stdin_parent) = child_stream(record.stdin, true)?;
    let (stdout, stdout_parent) = child_stream(record.stdout, false)?;
    let (stderr, stderr_parent) = child_stream(record.stderr, false)?;
    let mut passed = vec![stdin, stdout, stderr];
    for object in &record.inherited {
        passed.push(inheritable("unit::inherit", object, None)?);
    }
    let inherited_values = passed[3..]
        .iter()
        .map(|object| object.as_raw_handle().expose_provenance())
        .collect::<Vec<_>>();
    let stop_event = record
        .stop_event
        .then(|| create_event("unit::stop_event"))
        .transpose()?;
    let mut environment = record.environment;
    refuse_handle_entries(&environment)?;
    if options.announce_inherited {
        environment.push((INHERITED_ENV.into(), announcement(&inherited_values)));
    }
    if let Some(event) = &stop_event {
        let event = inheritable("unit::stop_event", event, Some(SYNCHRONIZE))?;
        let value = event.as_raw_handle().expose_provenance().to_string();
        environment.push((STOP_EVENT_ENV.into(), value.into()));
        passed.push(event);
    }
    let environment = environment_block(&environment)?;

    let handles = passed
        .iter()
        .map(AsRawHandle::as_raw_handle)
        .collect::<Vec<_>>();
    let jobs = [job.as_raw_handle()];
    let mut attributes = AttributeList::new()?;
    attributes.set(&Attribute::Jobs(&jobs))?;
    attributes.set(&Attribute::Handles(&handles))?;
    if let Some(capabilities) = capabilities {
        attributes.set(&Attribute::Capabilities(capabilities))?;
    }
    let flags = creation_flags(record.priority, hold.is_none(), on_console);
    let (process, thread, process_id) = create_process(
        &program,
        &mut line,
        flags,
        &environment,
        &directory,
        [handles[0], handles[1], handles[2]],
        &attributes,
    )
    .map_err(|error| start_refusal(error, &record.program))?;
    drop(image);
    // From here on an early return drops the members, which ends the process before its
    // first instruction and waits for its end.
    let mut members = Members::new(job, process, true);
    if is_packaged(members.process.as_handle())? {
        return Err(packaged(&record.program));
    }
    let stamp = creation_stamp("unit::stamp", members.process.as_handle())?;
    resume(thread.as_handle())?;
    if survives {
        outlive(members.job.as_handle())?;
        members.ends_on_drop = false;
    }
    Ok(Unit {
        members,
        process_id,
        stamp,
        stop_event,
        shares_console: on_console && hold.is_none(),
        _console: hold,
        inherited_values,
        stdin: stdin_parent,
        stdout: stdout_parent,
        stderr: stderr_parent,
    })
}

/// The flags of a start, in a process group of its own or in the caller's.
const fn creation_flags(
    priority: Priority,
    own_group: bool,
    on_console: bool,
) -> PROCESS_CREATION_FLAGS {
    let class = match priority {
        Priority::Normal => NORMAL_PRIORITY_CLASS,
        Priority::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
    };
    let group = if own_group {
        CREATE_NEW_PROCESS_GROUP
    } else {
        0
    };
    let console = if on_console { 0 } else { CREATE_NO_WINDOW };
    group | class | console
}

/// Whether the host takes both names for the same one.
///
/// The host ignores letter case beyond ASCII and compares unit by unit by a table of its
/// own. It uses this rule for environment names. A volume keeps a table of its own for file
/// names, so equality here is no proof that two names lead to the same file.
#[must_use]
pub fn same_name(left: &OsStr, right: &OsStr) -> bool {
    folded(left) == folded(right)
}

/// The entries of a process's environment in the form that a start accepts.
///
/// The entries of [`STOP_EVENT_ENV`] and [`INHERITED_ENV`] stay out, in every spelling:
/// their values name objects of the process that carries them. Of names that
/// [`same_name`] takes for one, the first entry stays, because a start refuses the pair; a
/// POSIX shell can export one. Which of the two the host's own lookup finds is unmeasured.
/// A caller that sets entries of its own removes the ones it replaces first.
pub fn passed_environment(
    entries: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let mut seen = HashSet::from([STOP_EVENT_ENV, INHERITED_ENV].map(|own| folded(own.as_ref())));
    entries
        .into_iter()
        .filter(|(name, _)| seen.insert(folded(name)))
        .collect()
}

/// Refuse a caller's entry for the stop event or the inherited objects: its handle values
/// would name arbitrary objects of the child.
fn refuse_handle_entries(environment: &[(OsString, OsString)]) -> Result<(), UnitError> {
    for owned in [STOP_EVENT_ENV, INHERITED_ENV] {
        if environment
            .iter()
            .any(|(name, _)| same_name(name, owned.as_ref()))
        {
            return Err(UnitError::Quoting(format!(
                "the environment entry {owned} belongs to the start"
            )));
        }
    }
    Ok(())
}

/// The value of [`INHERITED_ENV`].
fn announcement(values: &[usize]) -> OsString {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
        .into()
}

/// Name the start failures that callers tell apart.
fn start_refusal(error: SystemError, program: &Path) -> UnitError {
    match error.code() {
        Some(ERROR_ACCESS_DENIED | ERROR_ELEVATION_REQUIRED | ERROR_ACCESS_DISABLED_BY_POLICY) => {
            UnitError::Denied
        }
        Some(ERROR_BAD_EXE_FORMAT | ERROR_EXE_MACHINE_TYPE_MISMATCH) => {
            rejected(program, "is no executable image for this host")
        }
        Some(PACKAGE_JOB_DENIED) => packaged(program),
        _ => error.into(),
    }
}

/// Refuse a program from an app package.
///
/// As the first process of its package it would take the package's job into the unit,
/// and every later process of the package, whoever starts it, would share the unit's
/// limits and its end. Beside a living process of the package the host denies the start.
fn packaged(program: &Path) -> UnitError {
    UnitError::ProgramRejected(format!(
        "program-packaged: {} comes from an app package, such as a Microsoft Store \
         installation, and cannot belong to a kill unit; install the program without a \
         package and name that file",
        program.display()
    ))
}

fn rejected(program: &Path, reason: &str) -> UnitError {
    UnitError::ProgramRejected(format!("{} {reason}", program.display()))
}

/// Check the program path and hold the file against writing and deletion.
///
/// The open follows links as the start by path does; a held descent would refuse
/// programs that the host starts.
fn hold_image(program: &Path) -> Result<File, UnitError> {
    if !program.is_absolute() {
        return Err(rejected(program, "is not absolute"));
    }
    let name = program
        .file_name()
        .ok_or_else(|| rejected(program, "names no file"))?;
    // The host drops trailing dots and spaces, which would hide a batch extension.
    validate_component(name).map_err(|refusal| {
        UnitError::ProgramRejected(format!("{}: {refusal}", program.display()))
    })?;
    if program.extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
    }) {
        return Err(rejected(program, "needs a command interpreter"));
    }
    let mut image = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(program)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => rejected(program, "does not exist"),
            io::ErrorKind::PermissionDenied => UnitError::Denied,
            _ => {
                let error = SystemError::new("unit::program", error);
                if error.code() == Some(ERROR_CANT_ACCESS_FILE) && is_alias(program) {
                    packaged(program)
                } else {
                    error.into()
                }
            }
        })?;
    match is_image(&mut image) {
        Ok(true) => Ok(image),
        Ok(false) => Err(rejected(program, "is no executable image")),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(rejected(program, "is no executable image"))
        }
        Err(error) => Err(SystemError::new("unit::program", error).into()),
    }
}

/// Whether the path names an app execution alias: an empty file whose reparse point
/// only the process creation follows. An unreadable one counts as none, and the caller
/// keeps the error it has.
#[allow(unsafe_code)]
fn is_alias(program: &Path) -> bool {
    const OPERATION: &str = "unit::program";
    let file = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(program);
    file.is_ok_and(|file| {
        // SAFETY: `FileAttributeTagInfo` fills a `FILE_ATTRIBUTE_TAG_INFO`, which is
        // two integers.
        unsafe {
            query::<FILE_ATTRIBUTE_TAG_INFO>(OPERATION, file.as_handle(), FileAttributeTagInfo)
        }
        .is_ok_and(|found| found.ReparseTag == IO_REPARSE_TAG_APPEXECLINK)
    })
}

/// Whether the process carries the identity of an app package.
#[allow(unsafe_code)]
fn is_packaged(process: BorrowedHandle<'_>) -> Result<bool, SystemError> {
    let mut units = 0;
    // SAFETY: the borrowed handle is open, and a zero length asks for the size alone.
    let code = unsafe {
        GetPackageFullName(
            process.as_raw_handle(),
            &raw mut units,
            std::ptr::null_mut(),
        )
    };
    match code {
        APPMODEL_ERROR_NO_PACKAGE => Ok(false),
        ERROR_INSUFFICIENT_BUFFER => Ok(true),
        code => Err(SystemError::from_win32("unit::package", code)),
    }
}

/// Let the suspended first thread run.
#[allow(unsafe_code)]
fn resume(thread: BorrowedHandle<'_>) -> Result<(), SystemError> {
    // SAFETY: the borrowed handle is open and the call touches no memory.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(SystemError::last("unit::resume"));
    }
    Ok(())
}

/// Whether the file starts with the headers of a portable executable.
fn is_image(file: &mut File) -> io::Result<bool> {
    let mut header = [0_u8; 64];
    file.read_exact(&mut header)?;
    if !header.starts_with(b"MZ") {
        return Ok(false);
    }
    let offset = u32::from_le_bytes([header[60], header[61], header[62], header[63]]);
    file.seek(SeekFrom::Start(offset.into()))?;
    let mut signature = [0_u8; 4];
    file.read_exact(&mut signature)?;
    Ok(&signature == b"PE\0\0")
}

/// Encode the environment as the sorted, doubly terminated block of a start.
fn environment_block(environment: &[(OsString, OsString)]) -> Result<Vec<u16>, UnitError> {
    let mut entries = environment
        .iter()
        .map(|(name, value)| (folded(name), name, value))
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    if let Some(pair) = entries.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        return Err(UnitError::Quoting(format!(
            "the environment names {} twice",
            pair[1].1.display()
        )));
    }
    let mut block = Vec::new();
    for (_, name, value) in entries {
        let start = block.len();
        block.extend(name.encode_wide());
        // The host's own per-drive entries begin with an equals sign.
        if block.len() == start || block[start + 1..].contains(&u16::from(b'=')) {
            return Err(UnitError::Quoting(format!(
                "the environment name {} is empty or contains an equals sign",
                name.display()
            )));
        }
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        if block[start..].contains(&0) {
            return Err(UnitError::Quoting(format!(
                "the environment entry {} contains NUL",
                name.display()
            )));
        }
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Fold a name as the host compares environment names: unit by unit, with its own table.
fn folded(name: &OsStr) -> Vec<u16> {
    name.encode_wide().map(upper_case).collect()
}

/// The host's upper-case form of one unit, or the unit itself.
#[allow(unsafe_code)]
fn upper_case(unit: u16) -> u16 {
    // SAFETY: the function takes a unit by value and touches no memory of the caller.
    unsafe { RtlUpcaseUnicodeChar(unit) }
}

/// Prepare one standard stream: the child's inheritable end and, for a pipe, the
/// parent's end.
fn child_stream(
    stream: Stream,
    child_reads: bool,
) -> Result<(OwnedHandle, Option<File>), UnitError> {
    const OPERATION: &str = "unit::stream";
    let (child, parent) = match stream {
        Stream::Null => {
            let null = OpenOptions::new()
                .read(child_reads)
                .write(!child_reads)
                .open(r"\\.\NUL")
                .map_err(|error| SystemError::new(OPERATION, error))?;
            (null.into(), None)
        }
        Stream::Pipe => {
            let (reader, writer) =
                io::pipe().map_err(|error| SystemError::new(OPERATION, error))?;
            let (reader, writer) = (OwnedHandle::from(reader), OwnedHandle::from(writer));
            if child_reads {
                (reader, Some(writer.into()))
            } else {
                (writer, Some(reader.into()))
            }
        }
        Stream::Handle(handle) => (handle, None),
    };
    Ok((inheritable(OPERATION, &child, None)?, parent))
}

/// Duplicate an object for the child. Without `access` the rights stay the same.
fn inheritable(
    operation: &'static str,
    object: &OwnedHandle,
    access: Option<u32>,
) -> Result<OwnedHandle, SystemError> {
    duplicate(operation, object.as_raw_handle(), access, true)
}

/// Duplicate a handle value of this process. The host rejects a value that names
/// no open handle, so any value is a sound input.
#[allow(unsafe_code)]
pub(super) fn duplicate(
    operation: &'static str,
    source: HANDLE,
    access: Option<u32>,
    inheritable: bool,
) -> Result<OwnedHandle, SystemError> {
    let mut target: HANDLE = std::ptr::null_mut();
    // SAFETY: the process handle is the caller's own pseudo handle, the source is
    // checked by the host, and the output location is writable.
    check(operation, unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            GetCurrentProcess(),
            &raw mut target,
            access.unwrap_or(0),
            inheritable.into(),
            if access.is_none() {
                DUPLICATE_SAME_ACCESS
            } else {
                0
            },
        )
    })?;
    // SAFETY: the successful call created this handle for the caller alone.
    unsafe { own_handle(operation, target) }
}

/// Whether the object behind the handle is an event.
#[allow(unsafe_code)]
fn is_event(operation: &'static str, object: BorrowedHandle<'_>) -> Result<bool, SystemError> {
    // Eight-byte words give the record its alignment; the host appends the name.
    let mut buffer = [0_u64; 128];
    // SAFETY: the handle is open, and the size is that of the writable buffer. The
    // returned length is optional.
    let status = unsafe {
        NtQueryObject(
            object.as_raw_handle(),
            ObjectTypeInformation,
            buffer.as_mut_ptr().cast(),
            record_size::<[u64; 128]>(),
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus(operation, status));
    }
    // SAFETY: the successful call wrote this record at the aligned buffer start.
    let name = unsafe {
        buffer
            .as_ptr()
            .cast::<PUBLIC_OBJECT_TYPE_INFORMATION>()
            .read()
    }
    .TypeName;
    if name.Buffer.is_null() {
        return Ok(false);
    }
    // SAFETY: the name points into the live buffer and its length counts bytes.
    let name = unsafe { std::slice::from_raw_parts(name.Buffer, usize::from(name.Length) / 2) };
    Ok(name.iter().copied().eq("Event".encode_utf16()))
}

#[allow(unsafe_code)]
fn set_event(event: BorrowedHandle<'_>) -> Result<(), SystemError> {
    // SAFETY: the borrowed handle is open for the call.
    check("unit::request_stop", unsafe {
        SetEvent(event.as_raw_handle())
    })
}

/// Send Ctrl+Break to one console process group.
#[allow(unsafe_code)]
fn send_break(group: u32) -> Result<(), SystemError> {
    // SAFETY: the call takes two numbers and touches no memory of this process.
    check("unit::request_stop", unsafe {
        GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, group)
    })
}

/// Wait until the object is signalled. The result is false when the limit passes.
#[allow(unsafe_code)]
fn wait_signalled(
    operation: &'static str,
    object: BorrowedHandle<'_>,
    limit: Option<Duration>,
) -> Result<bool, SystemError> {
    let mut remaining = limit;
    loop {
        let step = remaining.map_or(INFINITE, wait_millis);
        // SAFETY: the borrowed handle stays open for the whole wait.
        match unsafe { WaitForSingleObject(object.as_raw_handle(), step) } {
            WAIT_OBJECT_0 => return Ok(true),
            WAIT_TIMEOUT => {
                let left = remaining
                    .unwrap_or_default()
                    .saturating_sub(Duration::from_millis(step.into()));
                if left.is_zero() {
                    return Ok(false);
                }
                remaining = Some(left);
            }
            _ => return Err(SystemError::last(operation)),
        }
    }
}

/// Exit code of a process that has ended.
#[allow(unsafe_code)]
fn exit_code(process: BorrowedHandle<'_>) -> Result<u32, SystemError> {
    let mut code = 0;
    // SAFETY: the borrowed handle is open and the output location is writable.
    check("unit::wait", unsafe {
        GetExitCodeProcess(process.as_raw_handle(), &raw mut code)
    })?;
    Ok(code)
}

/// Create the job, not inheritable and under a free name.
#[allow(unsafe_code)]
fn create_job(name: Option<&str>) -> Result<OwnedHandle, SystemError> {
    const OPERATION: &str = "unit::job";
    let name = name.map(|name| wide(OPERATION, name)).transpose()?;
    let name = name.as_ref().map_or(std::ptr::null(), Vec::as_ptr);
    // SAFETY: the call only sets this thread's error value, which reports a taken
    // name on an otherwise successful creation.
    unsafe { SetLastError(0) };
    // SAFETY: null attributes select the defaults; the name is null or terminated.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), name) };
    // SAFETY: the call reads this thread's error value.
    let taken = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    // SAFETY: the call created the handle for this caller or failed with null.
    let job = unsafe { own_handle(OPERATION, job) }?;
    if taken {
        return Err(SystemError::from_win32(OPERATION, ERROR_ALREADY_EXISTS));
    }
    Ok(job)
}

/// Bind the job's life to its handles and set the caller's limits.
fn limit_job(job: BorrowedHandle<'_>, limits: Limits) -> Result<(), SystemError> {
    let invalid = || SystemError::from_win32("unit::limits", ERROR_INVALID_PARAMETER);
    let mut record = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // Neither breakaway flag is set, so no descendant can leave.
    record.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(bytes) = limits.memory_bytes {
        record.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        record.JobMemoryLimit = usize::try_from(bytes)
            .ok()
            .filter(|bytes| *bytes != 0)
            .ok_or_else(invalid)?;
    }
    if let Some(processes) = limits.processes {
        if processes == 0 {
            return Err(invalid());
        }
        record.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        record.BasicLimitInformation.ActiveProcessLimit = processes;
    }
    set_job_limits(job, &record)?;
    if let Some(weight) = limits.cpu_weight {
        if !(1..=9).contains(&weight) {
            return Err(invalid());
        }
        set_job_weight(job, weight.into())?;
    }
    Ok(())
}

/// Let the processes of the job outlive its handles. Every other limit stays.
fn outlive_handles(job: BorrowedHandle<'_>) -> Result<(), SystemError> {
    let mut limits = job_limits("unit::outlive", job)?;
    limits.BasicLimitInformation.LimitFlags &= !JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    set_job_limits(job, &limits)
}

#[allow(unsafe_code)]
fn set_job_limits(
    job: BorrowedHandle<'_>,
    limits: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
) -> Result<(), SystemError> {
    // SAFETY: the job is open, and the class matches the record and its size.
    check("unit::limits", unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(limits).cast(),
            record_size::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
        )
    })
}

#[allow(unsafe_code)]
fn set_job_weight(job: BorrowedHandle<'_>, weight: u32) -> Result<(), SystemError> {
    let rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED,
        Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { Weight: weight },
    };
    // SAFETY: the job is open, and the class matches the record and its size.
    check("unit::limits", unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectCpuRateControlInformation,
            (&raw const rate).cast(),
            record_size::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>(),
        )
    })
}

#[allow(unsafe_code)]
fn job_limits(
    operation: &'static str,
    job: BorrowedHandle<'_>,
) -> Result<JOBOBJECT_EXTENDED_LIMIT_INFORMATION, SystemError> {
    let mut record = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: the job is open, and the class matches the writable record and its
    // size. The returned length is optional.
    check(operation, unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw mut record).cast(),
            record_size::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            std::ptr::null_mut(),
        )
    })?;
    Ok(record)
}

#[allow(unsafe_code)]
fn job_accounting(
    operation: &'static str,
    job: BorrowedHandle<'_>,
) -> Result<JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION, SystemError> {
    let mut record = JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION::default();
    // SAFETY: the job is open, and the class matches the writable record and its
    // size. The returned length is optional.
    check(operation, unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicAndIoAccountingInformation,
            (&raw mut record).cast(),
            record_size::<JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION>(),
            std::ptr::null_mut(),
        )
    })?;
    Ok(record)
}

const LIST_OPERATION: &str = "unit::process_ids";

fn invalid_list(reason: &'static str) -> SystemError {
    SystemError::new(
        LIST_OPERATION,
        io::Error::new(io::ErrorKind::InvalidData, reason),
    )
}

/// Whether a list names every process that the host counts; nothing when the buffer is
/// too small for them. A list with room to spare falls short while processes end, and a
/// larger buffer does not complete it.
fn completeness(assigned: usize, listed: usize, capacity: usize) -> Option<bool> {
    (assigned <= capacity).then_some(listed >= assigned)
}

/// Read the job's process list, growing the buffer until it has room for all. The second
/// value says whether the list is complete.
fn job_process_ids(job: BorrowedHandle<'_>) -> Result<(Vec<u32>, bool), SystemError> {
    let header = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList) / size_of::<usize>();
    let mut capacity = 64;
    // Doubling passes any process count that a host carries well before the bound.
    for _ in 0..16 {
        let mut buffer = vec![0_usize; header + capacity];
        if let Some((assigned, listed)) = read_process_ids(LIST_OPERATION, job, &mut buffer)?
            && let Some(complete) = completeness(assigned, listed, capacity)
        {
            let ids = buffer
                .get(header..header + listed)
                .ok_or_else(|| invalid_list("the process list exceeds its buffer"))?
                .iter()
                .map(|id| {
                    u32::try_from(*id).map_err(|_| invalid_list("a process number is too large"))
                })
                .collect::<Result<_, _>>()?;
            return Ok((ids, complete));
        }
        capacity *= 2;
    }
    Err(invalid_list("the process list exceeds every buffer"))
}

/// Fill the buffer with the job's process list. The result holds the assigned and
/// the listed count, or nothing when the buffer is too small.
#[allow(unsafe_code)]
fn read_process_ids(
    operation: &'static str,
    job: BorrowedHandle<'_>,
    buffer: &mut [usize],
) -> Result<Option<(usize, usize)>, SystemError> {
    let bytes = u32::try_from(size_of_val(buffer))
        .map_err(|_| SystemError::from_win32(operation, ERROR_INVALID_PARAMETER))?;
    // SAFETY: the job is open, and the size is that of the writable buffer, whose
    // words carry the record's alignment. The returned length is optional.
    let read = check(operation, unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicProcessIdList,
            buffer.as_mut_ptr().cast(),
            bytes,
            std::ptr::null_mut(),
        )
    });
    match read {
        Err(error) if error.code() == Some(ERROR_MORE_DATA) => return Ok(None),
        read => read?,
    }
    // SAFETY: the caller's buffer holds the header and at least one entry, and the
    // successful call wrote the counts.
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

#[allow(unsafe_code)]
pub(super) fn is_in_job(
    process: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
) -> Result<bool, SystemError> {
    let mut member = 0;
    // SAFETY: both borrowed handles are open and the output location is writable.
    check("unit::contains", unsafe {
        IsProcessInJob(
            process.as_raw_handle(),
            job.as_raw_handle(),
            &raw mut member,
        )
    })?;
    Ok(member != 0)
}

#[allow(unsafe_code)]
fn terminate_job(job: BorrowedHandle<'_>, exit_code: u32) -> Result<(), SystemError> {
    // SAFETY: the borrowed handle is open and belongs to this unit's job.
    check("unit::kill_all", unsafe {
        TerminateJobObject(job.as_raw_handle(), exit_code)
    })
}

#[allow(unsafe_code)]
fn terminate_process(process: BorrowedHandle<'_>, exit_code: u32) -> Result<(), SystemError> {
    // SAFETY: the borrowed handle is open and the call touches no memory.
    check("unit::kill_first", unsafe {
        TerminateProcess(process.as_raw_handle(), exit_code)
    })
}

/// Convert the host's 100-nanosecond count, which is never negative.
fn from_ticks(ticks: i64) -> Duration {
    let ticks = u64::try_from(ticks).unwrap_or_default();
    Duration::from_micros(ticks / 10) + Duration::from_nanos(ticks % 10 * 100)
}

/// One start attribute together with the type that its number requires.
enum Attribute<'a> {
    Jobs(&'a [HANDLE]),
    Handles(&'a [HANDLE]),
    Capabilities(&'a SECURITY_CAPABILITIES),
    #[cfg(test)]
    PseudoConsole(HPCON),
}

/// The attribute list of one start. It stores pointers to the values, which the
/// lifetime keeps in place.
struct AttributeList<'a> {
    buffer: Vec<usize>,
    values: PhantomData<&'a ()>,
}

impl<'a> AttributeList<'a> {
    const OPERATION: &'static str = "unit::attributes";
    const CAPACITY: u32 = 3;

    #[allow(unsafe_code)]
    fn new() -> Result<Self, SystemError> {
        let mut bytes = 0;
        // SAFETY: a null list asks only for the size, which is written to `bytes`.
        let sized = check(Self::OPERATION, unsafe {
            InitializeProcThreadAttributeList(
                std::ptr::null_mut(),
                Self::CAPACITY,
                0,
                &raw mut bytes,
            )
        });
        if let Err(error) = sized
            && error.code() != Some(ERROR_INSUFFICIENT_BUFFER)
        {
            return Err(error);
        }
        let mut buffer = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: the aligned buffer has at least the size that the host named.
        check(Self::OPERATION, unsafe {
            InitializeProcThreadAttributeList(
                buffer.as_mut_ptr().cast(),
                Self::CAPACITY,
                0,
                &raw mut bytes,
            )
        })?;
        Ok(Self {
            buffer,
            values: PhantomData,
        })
    }

    #[allow(unsafe_code)]
    fn set(&mut self, attribute: &Attribute<'a>) -> Result<(), SystemError> {
        let (number, value, bytes): (u32, *const c_void, usize) = match attribute {
            Attribute::Jobs(jobs) => (
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast(),
                size_of_val(*jobs),
            ),
            Attribute::Handles(handles) => (
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                size_of_val(*handles),
            ),
            Attribute::Capabilities(capabilities) => (
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                std::ptr::from_ref(*capabilities).cast(),
                size_of_val(*capabilities),
            ),
            // The host takes this one by value in place of the pointer.
            #[cfg(test)]
            Attribute::PseudoConsole(console) => (
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                std::ptr::with_exposed_provenance(console.cast_unsigned()),
                size_of::<HPCON>(),
            ),
        };
        // SAFETY: the list is initialized, the value has the type and size of its
        // attribute, and its borrow outlives the list. The last two arguments are
        // reserved.
        check(Self::OPERATION, unsafe {
            UpdateProcThreadAttribute(
                self.buffer.as_mut_ptr().cast(),
                0,
                number as usize,
                value,
                bytes,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        })
    }
}

impl Drop for AttributeList<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: construction initialized the list and nothing else deletes it.
        unsafe { DeleteProcThreadAttributeList(self.buffer.as_mut_ptr().cast()) };
    }
}

/// The one process creation of the workspace. All text is terminated, and the
/// three standard handles are among the listed ones. The first thread is suspended.
#[allow(unsafe_code)]
fn create_process(
    program: &[u16],
    line: &mut [u16],
    flags: PROCESS_CREATION_FLAGS,
    environment: &[u16],
    directory: &[u16],
    standard: [HANDLE; 3],
    attributes: &AttributeList<'_>,
) -> Result<(OwnedHandle, OwnedHandle, u32), SystemError> {
    const OPERATION: &str = "unit::spawn";
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = record_size::<STARTUPINFOEXW>();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = standard;
    startup.lpAttributeList = attributes.buffer.as_ptr().cast_mut().cast();
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: the texts are terminated and the line is writable; the environment is
    // a doubly terminated wide block, as its flag says; the startup record is the
    // extended one that its size and flag name; the attribute list and the values
    // it points to live through the call; the output location is writable.
    check(OPERATION, unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            flags | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            (&raw const startup).cast(),
            &raw mut created,
        )
    })?;
    // SAFETY: the successful call opened both handles for this caller.
    let (process, thread) = unsafe {
        (
            own_handle(OPERATION, created.hProcess),
            own_handle(OPERATION, created.hThread),
        )
    };
    Ok((process?, thread?, created.dwProcessId))
}

/// A record that runs the ignored test at the module path `test` of this test program as a
/// child process, which reads its `role` from `variable`. The streams are empty.
#[cfg(test)]
pub(super) fn test_role(test: &str, variable: &str, role: &str) -> StartRecord {
    let (_, test) = test.split_once("::").expect("crate prefix");
    let kept = ["PATH", "SystemRoot", "TEMP"]
        .into_iter()
        .filter_map(|name| Some((name.into(), std::env::var_os(name)?)));
    StartRecord {
        program: std::env::current_exe().expect("test program"),
        arguments: [test, "--exact", "--ignored", "--nocapture"]
            .map(OsString::from)
            .to_vec(),
        environment: kept.chain([(variable.into(), role.into())]).collect(),
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Null,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    }
}

/// Let the unit wait for this test program, which does not end, as for a process of its own.
#[cfg(test)]
pub(super) fn remember_own_process(unit: &Unit) {
    let entry = (std::process::id(), None);
    unit.members.seen.lock().expect("seen").push(entry);
}

/// Start the record's program on a pseudo console, which a test can close. `output` takes
/// both output streams, and the streams of the record are left out. The process belongs to
/// no unit but the caller's.
#[cfg(test)]
pub(super) fn start_on_pseudo_console(
    record: &StartRecord,
    output: &OwnedHandle,
    console: HPCON,
) -> Result<OwnedHandle, UnitError> {
    const OPERATION: &str = "probe";
    let line = command_line(&record.program, &record.arguments)?;
    let (input, _) = child_stream(Stream::Null, true)?;
    let output = inheritable(OPERATION, output, None)?;
    let listed = [input.as_raw_handle(), output.as_raw_handle()];
    let mut attributes = AttributeList::new()?;
    attributes.set(&Attribute::Handles(&listed))?;
    attributes.set(&Attribute::PseudoConsole(console))?;
    let (process, thread, _) = create_process(
        &wide(OPERATION, &record.program)?,
        &mut wide(OPERATION, line)?,
        creation_flags(record.priority, false, true),
        &environment_block(&record.environment)?,
        &wide(OPERATION, &record.directory)?,
        [listed[0], listed[1], listed[1]],
        &attributes,
    )?;
    resume(thread.as_handle())?;
    Ok(process)
}

#[cfg(test)]
mod tests {
    use super::{
        COMMAND_LINE_MAX_UNITS, ConsoleGroup, END_LIMIT, INHERITED_ENV, Limits, OwnerExit,
        Priority, STOP_EVENT_ENV, StartOptions, StartRecord, StopRequest, StopSignal, Stream, Unit,
        UnitError, Wait, command_line, completeness, creation_flags, duplicate, environment_block,
        from_ticks, inheritable, job_limits, job_process_ids, outlive_handles, passed_environment,
        remember_own_process, same_name, spawn, spawn_with_options, start, terminate_process,
        test_role, wait_signalled,
    };
    use crate::platform::SystemError;
    use crate::platform::console::{has_console, hold_console_signals};
    use crate::platform::ffi::{LocalBuffer, create_event, wide};
    use crate::platform::process::{ProcessStamp, ProcessState, process_identity};
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{
        AsHandle as _, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle,
    };
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_DIRECTORY, ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
    use windows_sys::Win32::System::JobObjects::{
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::SystemServices::{
        IO_REPARSE_TAG_APPEXECLINK, JOB_OBJECT_TERMINATE,
    };
    use windows_sys::Win32::System::Threading::{
        BELOW_NORMAL_PRIORITY_CLASS, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, GetPriorityClass,
        NORMAL_PRIORITY_CLASS, OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    const ROLE_ENV: &str = "SUPERLOOP_UNIT_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);

    /// A record that runs [`child_role`] of this test program.
    fn role(name: &str) -> StartRecord {
        test_role(concat!(module_path!(), "::child_role"), ROLE_ENV, name)
    }

    fn command_interpreter() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"))
            .join("System32")
            .join("cmd.exe")
    }

    fn ended(unit: &Unit) -> u32 {
        match unit.wait(Some(PATIENCE)).expect("wait") {
            Wait::Exited(code) => code,
            Wait::DeadlineReached => panic!("the child did not end"),
        }
    }

    fn becomes_empty(unit: &Unit) -> bool {
        (0..200).any(|_| {
            let empty = unit.is_empty().expect("count");
            if !empty {
                std::thread::sleep(Duration::from_millis(50));
            }
            empty
        })
    }

    /// Read a stream to its end, or fail when a writer stays open.
    fn read_to_end(mut stream: File) -> String {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            let read = stream.read_to_string(&mut text).map(|_| text);
            // The receiver is gone when the deadline has already failed the test.
            drop(sender.send(read));
        });
        receiver
            .recv_timeout(PATIENCE)
            .expect("every writer is closed")
            .expect("text")
    }

    /// Read until the marker line, which the test harness output can precede.
    fn read_until(stream: &mut File, marker: &str) {
        let mut text = Vec::new();
        let mut byte = [0];
        while !text.ends_with(marker.as_bytes()) {
            assert_eq!(stream.read(&mut byte).expect("read"), 1, "stream ended");
            text.push(byte[0]);
        }
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    #[expect(clippy::exit, reason = "one role ends before the harness can delay it")]
    fn child_role() {
        let Some(name) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let mut output = std::io::stdout();
        match name.to_str().expect("role") {
            "sleep" => std::thread::sleep(PATIENCE * 4),
            "report-and-sleep" => {
                writeln!(output, "[ready]").expect("report");
                std::thread::sleep(PATIENCE * 4);
            }
            "environment" => {
                // The harness can leave an unfinished line before the report.
                writeln!(output).expect("report");
                for (name, value) in std::env::vars() {
                    writeln!(output, "[{name}={value}]").expect("report");
                }
                let directory = std::env::current_dir().expect("directory");
                writeln!(output, "[cwd={}]", directory.display()).expect("report");
            }
            "lookup" => {
                writeln!(output).expect("report");
                for (index, (_, name, _)) in COMPARED.into_iter().enumerate() {
                    let found = std::env::var_os(name).is_some();
                    writeln!(output, "[{index} {found}]").expect("report");
                }
            }
            "echo" => {
                let mut text = String::new();
                std::io::stdin().read_to_string(&mut text).expect("input");
                writeln!(output, "[{text}]").expect("echo");
            }
            "inherited" => {
                let mut value = String::new();
                std::io::stdin().read_line(&mut value).expect("input");
                let value = value.trim().parse::<usize>().expect("handle value");
                let source = std::ptr::with_exposed_provenance_mut(value);
                let object = duplicate("probe", source, None, false).expect("listed object");
                File::from(object).write_all(b"listed").expect("write");
            }
            "tree" => {
                // The grandchild reports itself: it takes a console break only once it
                // has attached to the console, which precedes its own code.
                let mut child = grandchild()
                    .env(ROLE_ENV, "report-and-sleep")
                    .stdout(std::process::Stdio::inherit())
                    .spawn()
                    .expect("grandchild");
                child.wait().expect("grandchild end");
            }
            "inner-unit" => {
                let inner = pings(&std::env::temp_dir());
                writeln!(output, "[ready]").expect("report");
                std::io::stdin().read_line(&mut String::new()).expect("go");
                inner.kill_all(1).expect("kill");
                // The drop would wait for the ends, and the harness takes its time.
                std::process::exit(0);
            }
            "refused-start" => {
                assert!(
                    grandchild().spawn().is_err(),
                    "the limit admits one process"
                );
            }
            "allocate" => {
                let mut memory = Vec::<u8>::new();
                let reserved = memory.try_reserve_exact(1 << 30);
                std::hint::black_box(&memory);
                assert!(reserved.is_err(), "the limit admits no such allocation");
            }
            "stop" => {
                let signal = StopSignal::from_environment()
                    .expect("event")
                    .expect("variable");
                assert!(!signal.wait(Duration::ZERO).expect("wait"));
                writeln!(output, "[ready]").expect("report");
                assert!(signal.wait(PATIENCE).expect("wait"));
            }
            other => option_role(other),
        }
    }

    /// Roles of the starts with options.
    #[expect(
        clippy::exit,
        reason = "a role ends without dropping its unit or child"
    )]
    fn option_role(name: &str) {
        match name {
            "announced" => {
                let values = std::env::var(INHERITED_ENV).expect("announcement");
                for (index, value) in values.split(',').enumerate() {
                    let value = value.parse::<usize>().expect("handle value");
                    let source = std::ptr::with_exposed_provenance_mut(value);
                    let object = duplicate("probe", source, None, false).expect("object");
                    write!(File::from(object), "object {index}").expect("write");
                }
            }
            "leave" => {
                drop(grandchild().spawn().expect("grandchild"));
                std::process::exit(0);
            }
            owner @ ("owner-survive" | "owner-kill") => {
                let exit = if owner == "owner-survive" {
                    OwnerExit::Survive
                } else {
                    OwnerExit::Kill
                };
                let unit = spawn_with_options(role("sleep"), leaving(exit)).expect("start");
                // The value is not dropped, as when its owner dies.
                std::mem::forget(unit);
                std::process::exit(0);
            }
            "caller-in-container" => {
                let hold = hold_console_signals().expect("hold");
                let options = StartOptions {
                    console: ConsoleGroup::Caller(hold),
                    ..StartOptions::default()
                };
                let capabilities = SECURITY_CAPABILITIES::default();
                let refused = start(role("sleep"), Some(&capabilities), options, outlive_handles);
                assert!(
                    matches!(refused, Err(UnitError::OptionsRefused(_))),
                    "{refused:?}"
                );
                // The refused start has released the hold.
                drop(hold_console_signals().expect("free hold"));
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    fn grandchild() -> std::process::Command {
        let mut command = std::process::Command::new(std::env::current_exe().expect("program"));
        command
            .args(role("sleep").arguments)
            .env(ROLE_ENV, "sleep")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        command
    }

    /// A unit of the interpreter and four descendants, all of which work in `directory`.
    fn pings(directory: &Path) -> Unit {
        let mut record = role("unused");
        record.program = command_interpreter();
        let ping = "ping.exe -n 600 127.0.0.1";
        let line = format!("start /b {ping} & start /b {ping} & start /b {ping} & {ping}");
        record.arguments = ["/d", "/c", &line].map(OsString::from).to_vec();
        record.directory = directory.to_owned();
        let unit = spawn(record).expect("start");
        listed(&unit, 5);
        unit
    }

    /// The options of a start that differ only in what the owner's end means.
    fn leaving(on_owner_exit: OwnerExit) -> StartOptions {
        StartOptions {
            on_owner_exit,
            ..StartOptions::default()
        }
    }

    /// A process that a test left behind on purpose. The drop ends it.
    struct Reaped(OwnedHandle);

    impl Reaped {
        #[allow(unsafe_code)]
        fn open(process_id: u32) -> Self {
            // SAFETY: the call takes values only.
            let process =
                unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, process_id) };
            assert!(!process.is_null(), "{}", std::io::Error::last_os_error());
            // SAFETY: the call opened the handle for this caller alone.
            Self(unsafe { OwnedHandle::from_raw_handle(process) })
        }

        fn is_live(&self) -> bool {
            !wait_signalled("probe", self.0.as_handle(), Some(Duration::ZERO)).expect("wait")
        }
    }

    impl Drop for Reaped {
        fn drop(&mut self) {
            // The host refuses a process that has ended already.
            drop(terminate_process(self.0.as_handle(), 1));
        }
    }

    /// Whether this process has a child that runs `program`.
    #[allow(unsafe_code)]
    fn has_child(program: &Path) -> bool {
        // SAFETY: the call takes values only.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        assert_ne!(snapshot, INVALID_HANDLE_VALUE);
        // SAFETY: the call opened the handle for this caller alone.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).expect("size"),
            ..PROCESSENTRY32W::default()
        };
        // SAFETY: the snapshot is open and the record names its own size.
        let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &raw mut entry) };
        while more != 0 {
            let name = entry.szExeFile.split(|unit| *unit == 0).next();
            let name = OsString::from_wide(name.expect("name"));
            if entry.th32ParentProcessID == std::process::id()
                && program
                    .file_name()
                    .is_some_and(|program| program.eq_ignore_ascii_case(&name))
            {
                return true;
            }
            // SAFETY: as for the first entry.
            more = unsafe { Process32NextW(snapshot.as_raw_handle(), &raw mut entry) };
        }
        false
    }

    /// The live processes that the job lists.
    fn live_in(job: BorrowedHandle<'_>) -> Vec<(u32, ProcessState)> {
        job_process_ids(job)
            .expect("list")
            .0
            .into_iter()
            .map(|id| (id, process_identity(id)))
            .filter(|(_, state)| matches!(state, ProcessState::Live(_)))
            .collect()
    }

    /// The live processes of the job, at least `count`, read past the unit's memory.
    fn listed(unit: &Unit, count: usize) -> Vec<(u32, ProcessState)> {
        for _ in 0..3000 {
            let live = live_in(unit.members.job.as_handle());
            if live.len() >= count {
                return live;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the unit did not reach {count} processes");
    }

    fn assert_ended(processes: &[(u32, ProcessState)], context: &str) {
        let live = processes
            .iter()
            .filter(|(id, state)| process_identity(*id) == *state)
            .collect::<Vec<_>>();
        assert!(live.is_empty(), "{context}: {live:?}");
    }

    /// Ask without a pause, so that the first confirmation is the one that counts.
    fn confirmed(unit: &Unit) {
        let began = std::time::Instant::now();
        while !unit.is_empty().expect("count") {
            assert!(began.elapsed() < PATIENCE, "the unit did not end");
        }
    }

    #[allow(unsafe_code)]
    fn host_parse(line: &OsStr) -> Vec<OsString> {
        let line = wide("probe", line).expect("line");
        let mut count = 0;
        // SAFETY: the line is terminated and the count is writable.
        let list = unsafe { CommandLineToArgvW(line.as_ptr(), &raw mut count) };
        // SAFETY: the call allocated the list for this caller or returned null.
        let owned = unsafe { LocalBuffer::own(list.cast()) }.expect("parsed line");
        let arguments = (0..usize::try_from(count).expect("count"))
            .map(|index| {
                // SAFETY: the list holds `count` pointers to terminated texts.
                let text = unsafe { list.add(index).read() };
                // SAFETY: every read stops at the text's terminator.
                let length = (0..COMMAND_LINE_MAX_UNITS)
                    .find(|offset| unsafe { text.add(*offset).read() } == 0)
                    .expect("terminator");
                // SAFETY: `length` units before the terminator were just read.
                OsString::from_wide(unsafe { std::slice::from_raw_parts(text, length) })
            })
            .collect();
        drop(owned);
        arguments
    }

    /// ´test:unit:command-line-survives-the-host-parse´
    #[test]
    fn command_line_survives_the_host_parse() {
        let program = Path::new(r"C:\two words\tool.exe");
        let arguments = [
            "",
            "plain",
            "two words",
            "tab\tand\nline",
            r"trailing\",
            r"spaced trailing\\",
            r#"quote"inside"#,
            r#"slashes\\"before"#,
            r#"""#,
            r#"\""#,
            r"C:\a\b c\",
            "%PATH% ^& | > <",
            "\u{fc}\u{1f600}",
        ]
        .map(OsString::from);
        let line = command_line(program, &arguments).expect("line");
        let mut expected = vec![program.as_os_str().to_owned()];
        expected.extend(arguments);
        assert_eq!(host_parse(&line), expected);
        let unpaired = [OsString::from_wide(&[0xd800, 0x20])];
        let line = command_line(program, &unpaired).expect("line");
        assert_eq!(host_parse(&line)[1..], unpaired);
    }

    /// ´test:unit:command-line-refuses-what-it-cannot-carry´
    #[test]
    fn command_line_refuses_what_it_cannot_carry() {
        let program = Path::new(r"C:\t.exe");
        for (program, argument) in [
            (Path::new("C:\\a\" b.exe"), OsString::new()),
            (program, "a\0b".into()),
            (program, "a".repeat(32_767).into()),
        ] {
            assert!(matches!(
                command_line(program, &[argument]),
                Err(UnitError::Quoting(_))
            ));
        }
        // The quoted program and the separating space take eleven units.
        let longest = OsString::from("a".repeat(32_766 - 11));
        assert!(command_line(program, &[longest]).is_ok());
        let longer = OsString::from("a".repeat(32_767 - 11));
        assert!(command_line(program, &[longer]).is_err());
    }

    /// ´test:unit:environment-block-is-sorted-and-terminated´
    #[test]
    fn environment_block_is_sorted_and_terminated() {
        let block = |entries: &[(&str, &str)]| {
            let entries = entries
                .iter()
                .map(|(name, value)| (OsString::from(name), OsString::from(value)))
                .collect::<Vec<_>>();
            environment_block(&entries).map(|units| String::from_utf16(&units).expect("text"))
        };
        assert_eq!(block(&[]).expect("empty"), "\0\0");
        assert_eq!(
            block(&[("b", "2"), ("=C:", r"C:\x"), ("A", "x=y"), ("C", "")]).expect("block"),
            "=C:=C:\\x\0A=x=y\0b=2\0C=\0\0"
        );
        for refused in [
            &[("Path", "1"), ("PATH", "2")][..],
            &[("\u{fc}", "1"), ("\u{dc}", "2")],
            &[("", "1")],
            &[("a=b", "1")],
            &[("a\0b", "1")],
            &[("a", "1\0b=2")],
        ] {
            assert!(
                matches!(block(refused), Err(UnitError::Quoting(_))),
                "{refused:?}"
            );
        }
    }

    /// Names, the names to look up for them, and whether the host finds one by the other.
    const COMPARED: [(&str, &str, bool); 10] = [
        ("Gr\u{f6}\u{df}e", "GR\u{d6}\u{df}E", true),
        ("\u{e4}\u{f6}\u{fc}", "\u{c4}\u{d6}\u{dc}", true),
        ("PROBE", "Probe", true),
        ("PROBE", "PROBES", false),
        ("\u{e4}", "a", false),
        // A letter with a mark of its own is another name than the composed letter.
        ("\u{e4}", "a\u{308}", false),
        ("stra\u{df}e", "STRASSE", false),
        // The Unicode tables of the standard library decide the next three the other way.
        ("\u{17f}", "S", false),
        ("\u{131}", "I", false),
        ("\u{1f80}", "\u{1f88}", true),
    ];

    /// The child looks each second name up among entries of the first ones, so the host
    /// itself gives the answers.
    /// ´test:unit:name-comparison-agrees-with-the-lookup-of-the-host´
    #[test]
    fn name_comparison_agrees_with_the_lookup_of_the_host() {
        let mut record = role("lookup");
        let carried = COMPARED.map(|(name, _, _)| (name.into(), "1".into()));
        record.environment.extend(carried);
        record.environment = passed_environment(record.environment);
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        let output = read_to_end(unit.stdout.take().expect("pipe"));
        assert_eq!(ended(&unit), 0);
        for (index, (left, right, same)) in COMPARED.into_iter().enumerate() {
            let line = format!("[{index} {same}]");
            assert!(output.contains(&line), "{left:?} {right:?}: {output}");
            assert_eq!(same_name(left.as_ref(), right.as_ref()), same, "{left:?}");
            assert_eq!(same_name(right.as_ref(), left.as_ref()), same, "{left:?}");
        }
        // Text without a Unicode form compares by its units.
        let lone = OsString::from_wide(&[0xd800]);
        assert!(same_name(&lone, &lone));
        assert!(!same_name(&lone, OsStr::new("\u{fffd}")));
    }

    /// The child starts, so the start accepts what the function hands on.
    /// ´test:unit:passed-environment-leaves-out-foreign-objects´
    #[test]
    fn passed_environment_leaves_out_foreign_objects() {
        let entry = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        let mut record = role("environment");
        let own = record.environment.clone();
        let mut carried = own.clone();
        carried.extend([
            entry("Superloop_Stop_Event", "4"),
            entry(STOP_EVENT_ENV, "999999996"),
            entry("superloop_inherited_handles", "12,16"),
            entry("SUPERLOOP_STOP_EVENT_LOG", "kept"),
            entry("gr\u{f6}\u{df}e", "first"),
            entry("GR\u{d6}\u{df}E", "second"),
        ]);
        let mut expected = own;
        expected.extend([
            entry("SUPERLOOP_STOP_EVENT_LOG", "kept"),
            entry("gr\u{f6}\u{df}e", "first"),
        ]);
        record.environment = passed_environment(carried);
        assert_eq!(record.environment, expected);

        record.stop_event = true;
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        let output = read_to_end(unit.stdout.take().expect("pipe"));
        assert_eq!(ended(&unit), 0);
        assert!(output.contains("[gr\u{f6}\u{df}e=first]"), "{output}");
        // The one entry of this name is the new one of the start.
        assert_eq!(output.matches("[SUPERLOOP_STOP_EVENT=").count(), 1);
        assert!(
            !output.contains("[SUPERLOOP_STOP_EVENT=999999996]"),
            "{output}"
        );
        assert!(!output.contains("12,16"), "{output}");
    }

    /// ´test:unit:host-ticks-are-tenths-of-microseconds´
    #[test]
    fn host_ticks_are_tenths_of_microseconds() {
        assert_eq!(from_ticks(12_345_678), Duration::from_nanos(1_234_567_800));
    }

    /// ´test:unit:start-refuses-programs-without-an-image´
    #[test]
    fn start_refuses_programs_without_an_image() {
        let folder = tempfile::tempdir().expect("folder");
        let image = std::fs::read(command_interpreter()).expect("image");
        for (name, content) in [
            ("batch.CMD", &image[..]),
            ("batch.bat", &image),
            (
                "script.exe",
                b"#!/bin/sh\necho no image here, only text that is long enough\n",
            ),
            ("short.exe", b"MZ"),
            ("old.exe", &[b"MZ".as_slice(), &[0; 200]].concat()),
        ] {
            std::fs::write(folder.path().join(name), content).expect("fixture");
        }
        for program in [
            PathBuf::from("cmd.exe"),
            PathBuf::from(r"\Windows\System32\cmd.exe"),
            folder.path().join("absent.exe"),
            folder.path().join("batch.CMD"),
            folder.path().join("batch.bat"),
            folder.path().join("batch.bat."),
            folder.path().join("batch.bat "),
            folder.path().join("script.exe"),
            folder.path().join("short.exe"),
            folder.path().join("old.exe"),
        ] {
            let mut record = role("sleep");
            record.program.clone_from(&program);
            assert!(
                matches!(spawn(record), Err(UnitError::ProgramRejected(_))),
                "{}",
                program.display()
            );
        }
    }

    /// Send one request about a reparse point and return the size of the answer.
    #[allow(unsafe_code)]
    fn reparse(file: &File, code: u32, input: &[u8], output: &mut [u8]) -> usize {
        let mut returned = 0;
        // SAFETY: both buffers have the given sizes, and the count is writable on this
        // synchronous handle.
        let done = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                code,
                input.as_ptr().cast(),
                u32::try_from(input.len()).expect("size"),
                output.as_mut_ptr().cast(),
                u32::try_from(output.len()).expect("size"),
                &raw mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(done, 0, "{}", std::io::Error::last_os_error());
        usize::try_from(returned).expect("size")
    }

    fn assert_packaged(program: PathBuf, on_owner_exit: OwnerExit) {
        let mut record = role("sleep");
        record.program = program;
        let refused = spawn_with_options(record, leaving(on_owner_exit));
        assert!(
            matches!(&refused, Err(UnitError::ProgramRejected(reason))
                if reason.starts_with("program-packaged: ")),
            "{refused:?}"
        );
    }

    /// The alias is made here and names a program that would start by its own path.
    ///
    /// ´test:unit:start-refuses-an-execution-alias-by-its-word´
    #[test]
    fn start_refuses_an_execution_alias_by_its_word() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("alias.exe");
        let mut body = 3_u32.to_le_bytes().to_vec();
        let target = command_interpreter();
        let target = target.to_str().expect("text");
        for unit in format!("Example_0\0Example_0!App\0{target}\0{}\0", 0).encode_utf16() {
            body.extend(unit.to_le_bytes());
        }
        let mut data = IO_REPARSE_TAG_APPEXECLINK.to_le_bytes().to_vec();
        data.extend(u32::try_from(body.len()).expect("size").to_le_bytes());
        data.extend(body);
        let file = File::create(&path).expect("file");
        reparse(&file, FSCTL_SET_REPARSE_POINT, &data, &mut []);
        drop(file);
        assert_packaged(path, OwnerExit::Kill);
    }

    /// Uses the aliases of the host, and ends early on a host that has none of them.
    /// No packaged program runs an instruction: each one is refused while suspended, and
    /// none stays behind, even where the processes were to outlive their owner.
    ///
    /// ´test:unit:start-refuses-an-installed-packaged-program´
    #[test]
    fn start_refuses_an_installed_packaged_program() {
        let aliases = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let aliases = aliases.expect("folder").join(r"Microsoft\WindowsApps");
        let mut seen = 0;
        for name in ["winget.exe", "pwsh.exe"] {
            let alias = aliases.join(name);
            let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&alias)
            else {
                continue;
            };
            let mut data = vec![0; 16 << 10];
            let size = reparse(&file, FSCTL_GET_REPARSE_POINT, &[], &mut data);
            let (units, _) = data[12..size].as_chunks::<2>();
            let units = units
                .iter()
                .map(|unit| u16::from_le_bytes(*unit))
                .collect::<Vec<_>>();
            let target = units.split(|unit| *unit == 0).nth(2).expect("target");
            let target = PathBuf::from(OsString::from_wide(target));
            assert!(target.is_file(), "{}", target.display());
            for exit in [OwnerExit::Kill, OwnerExit::Survive] {
                assert_packaged(alias.clone(), exit);
                assert_packaged(target.clone(), exit);
            }
            assert!(!has_child(&target), "{} stayed", target.display());
            seen += 1;
        }
        if seen == 0 {
            writeln!(
                std::io::stderr(),
                "skipped: no packaged program on this host"
            )
            .expect("report");
        }
    }

    /// ´test:unit:start-refuses-a-relative-directory-and-bad-limits´
    #[test]
    fn start_refuses_a_relative_directory_and_bad_limits() {
        let code = |record| match spawn(record) {
            Err(UnitError::System(error)) => error.code(),
            other => panic!("unexpected result {other:?}"),
        };
        let mut record = role("sleep");
        record.directory = PathBuf::from("relative");
        assert_eq!(code(record), Some(ERROR_DIRECTORY));
        for limits in [
            Limits {
                memory_bytes: Some(0),
                ..Limits::default()
            },
            Limits {
                processes: Some(0),
                ..Limits::default()
            },
            Limits {
                cpu_weight: Some(0),
                ..Limits::default()
            },
            Limits {
                cpu_weight: Some(10),
                ..Limits::default()
            },
        ] {
            let mut record = role("sleep");
            record.limits = limits;
            assert_eq!(code(record), Some(ERROR_INVALID_PARAMETER), "{limits:?}");
        }
    }

    /// ´test:unit:start-refuses-a-foreign-stop-entry´
    #[test]
    fn start_refuses_a_foreign_stop_entry() {
        for stop_event in [false, true] {
            let mut record = role("sleep");
            record.stop_event = stop_event;
            record
                .environment
                .push((STOP_EVENT_ENV.to_lowercase().into(), "4".into()));
            assert!(matches!(spawn(record), Err(UnitError::Quoting(_))));
        }
    }

    /// ´test:unit:start-refuses-a-foreign-announcement´
    #[test]
    fn start_refuses_a_foreign_announcement() {
        let foreign = || {
            let mut record = role("sleep");
            record
                .environment
                .push((INHERITED_ENV.to_lowercase().into(), "4".into()));
            record
        };
        assert!(matches!(spawn(foreign()), Err(UnitError::Quoting(_))));
        for announce_inherited in [false, true] {
            let options = StartOptions {
                announce_inherited,
                ..StartOptions::default()
            };
            assert!(matches!(
                spawn_with_options(foreign(), options),
                Err(UnitError::Quoting(_))
            ));
        }
    }

    /// ´test:unit:child-finds-its-objects-by-the-announcement´
    #[test]
    fn child_finds_its_objects_by_the_announcement() {
        let announced = || StartOptions {
            announce_inherited: true,
            ..StartOptions::default()
        };
        let mut record = role("announced");
        let (readers, writers) = (0..2)
            .map(|_| std::io::pipe().expect("pipe"))
            .collect::<(Vec<_>, Vec<_>)>();
        record.inherited = writers.into_iter().map(OwnedHandle::from).collect();
        let unit = spawn_with_options(record, announced()).expect("start");
        for (index, reader) in readers.into_iter().enumerate() {
            let text = read_to_end(OwnedHandle::from(reader).into());
            assert_eq!(text, format!("object {index}"));
        }
        assert_eq!(ended(&unit), 0);

        // An empty list is announced as such.
        let mut record = role("environment");
        record.stdout = Stream::Pipe;
        let mut unit = spawn_with_options(record, announced()).expect("start");
        let output = read_to_end(unit.stdout.take().expect("pipe"));
        assert!(output.contains(&format!("[{INHERITED_ENV}=]")), "{output}");
    }

    /// ´test:unit:default-options-keep-the-start-flags´
    #[test]
    fn default_options_keep_the_start_flags() {
        let options = StartOptions::default();
        assert!(matches!(options.console, ConsoleGroup::Own));
        assert_eq!(options.on_owner_exit, OwnerExit::Kill);
        assert!(!options.announce_inherited);
        let own = CREATE_NEW_PROCESS_GROUP | NORMAL_PRIORITY_CLASS;
        for (own_group, on_console, flags) in [
            (true, true, own),
            (true, false, own | CREATE_NO_WINDOW),
            (false, true, NORMAL_PRIORITY_CLASS),
        ] {
            let found = creation_flags(Priority::Normal, own_group, on_console);
            assert_eq!(found, flags, "{own_group} {on_console}");
        }
        let unit = spawn_with_options(role("sleep"), options).expect("start");
        assert_eq!(unit.shares_console, has_console());
        let limits = job_limits("probe", unit.members.job.as_handle()).expect("limits");
        let flags = limits.BasicLimitInformation.LimitFlags;
        assert_eq!(flags, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
    }

    /// ´test:unit:a-container-never-gets-the-callers-group´
    #[test]
    fn a_container_never_gets_the_callers_group() {
        assert_eq!(
            ended(&spawn(role("caller-in-container")).expect("start")),
            0
        );
    }

    /// The first process has ended and left a descendant when the unit is dropped. The
    /// same descendant ends with an ordinary unit.
    ///
    /// ´test:unit:a-surviving-unit-outlives-its-value´
    #[test]
    fn a_surviving_unit_outlives_its_value() {
        for (exit, survives) in [(OwnerExit::Survive, true), (OwnerExit::Kill, false)] {
            let unit = spawn_with_options(role("leave"), leaving(exit)).expect("start");
            assert_eq!(ended(&unit), 0);
            let processes = listed(&unit, 1);
            let left = processes
                .iter()
                .map(|(id, _)| Reaped::open(*id))
                .collect::<Vec<_>>();
            drop(unit);
            if survives {
                std::thread::sleep(Duration::from_millis(500));
                assert!(left.iter().all(Reaped::is_live));
            } else {
                assert_ended(&processes, "ordinary unit");
            }
        }
    }

    /// The owner runs in a unit of the test, so its own unit is a job inside another one.
    ///
    /// ´test:unit:a-surviving-unit-outlives-its-owner´
    #[test]
    fn a_surviving_unit_outlives_its_owner() {
        let outer = spawn(role("owner-survive")).expect("start");
        assert_eq!(ended(&outer), 0);
        std::thread::sleep(Duration::from_millis(500));
        let processes = listed(&outer, 1);
        assert!(outer.end(1, PATIENCE).expect("end"));
        assert_ended(&processes, "enclosing unit");

        let outer = spawn(role("owner-kill")).expect("start");
        assert_eq!(ended(&outer), 0);
        confirmed(&outer);
    }

    /// ´test:unit:a-surviving-unit-still-ends-on-demand´
    #[test]
    fn a_surviving_unit_still_ends_on_demand() {
        let options = leaving(OwnerExit::Survive);
        let unit = spawn_with_options(role("leave"), options).expect("start");
        assert_eq!(ended(&unit), 0);
        let processes = listed(&unit, 1);
        assert!(unit.end(1, PATIENCE).expect("end"));
        assert_ended(&processes, "surviving unit");
    }

    /// ´test:unit:a-surviving-unit-cannot-have-a-name´
    #[test]
    fn a_surviving_unit_cannot_have_a_name() {
        let mut record = role("sleep");
        record.name = Some(format!("superloop-unit-survive-{}", std::process::id()));
        let refused = spawn_with_options(record, leaving(OwnerExit::Survive));
        assert!(
            matches!(refused, Err(UnitError::OptionsRefused(_))),
            "{refused:?}"
        );
    }

    /// ´test:unit:a-late-failure-leaves-no-surviving-process´
    #[test]
    fn a_late_failure_leaves_no_surviving_process() {
        let mut processes = Vec::new();
        let fail = |job: BorrowedHandle<'_>| {
            processes = live_in(job);
            Err(SystemError::from_win32("probe", ERROR_INVALID_PARAMETER))
        };
        let refused = start(role("sleep"), None, leaving(OwnerExit::Survive), fail);
        assert!(
            matches!(&refused, Err(UnitError::System(error)) if error.operation() == "probe"),
            "{refused:?}"
        );
        assert_ne!(processes, Vec::<(u32, ProcessState)>::new());
        assert_ended(&processes, "late failure");
    }

    /// ´test:unit:a-surviving-unit-keeps-its-limits´
    #[test]
    fn a_surviving_unit_keeps_its_limits() {
        for name in ["refused-start", "allocate"] {
            let mut record = role(name);
            record.limits.processes = Some(1);
            record.limits.memory_bytes = Some(256 << 20);
            let options = leaving(OwnerExit::Survive);
            let unit = spawn_with_options(record, options).expect("start");
            let limits = job_limits("probe", unit.members.job.as_handle()).expect("limits");
            assert_eq!(
                limits.BasicLimitInformation.LimitFlags,
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_MEMORY
            );
            assert_eq!(limits.BasicLimitInformation.ActiveProcessLimit, 1);
            assert_eq!(limits.JobMemoryLimit, 256 << 20);
            assert_eq!(ended(&unit), 0, "{name}");
        }
    }

    /// ´test:unit:kill-first-spares-the-descendants´
    #[test]
    fn kill_first_spares_the_descendants() {
        let mut record = role("tree");
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        read_until(unit.stdout.as_mut().expect("pipe"), "[ready]");
        unit.kill_first(9).expect("kill");
        assert_eq!(ended(&unit), 9);
        std::thread::sleep(Duration::from_millis(200));
        assert!(!unit.is_empty().expect("count"));
        let left = listed(&unit, 1);
        assert!(left.iter().all(|(id, _)| *id != unit.process_id()));
        // An ended process keeps the code that it has.
        unit.kill_first(5).expect("kill");
        assert_eq!(ended(&unit), 9);
        assert!(unit.end(1, PATIENCE).expect("end"));
    }

    /// ´test:unit:unit-reports-the-exit-code-and-its-use´
    #[test]
    fn unit_reports_the_exit_code_and_its_use() {
        let mut record = role("unused");
        record.program = command_interpreter();
        record.arguments = ["/d", "/c", "exit 7"].map(OsString::from).to_vec();
        let unit = spawn(record).expect("start");
        assert_eq!(ended(&unit), 7);
        // The unit still holds the ended process, which must not count as active.
        assert!(becomes_empty(&unit));
        assert_eq!(unit.process_ids().expect("list"), Vec::<u32>::new());
        let usage = unit.usage().expect("usage");
        assert_eq!(usage.active_processes, 0);
        assert!(usage.total_processes >= 1);
        assert!(usage.peak_memory_bytes > 0);
    }

    /// ´test:unit:child-sees-exactly-the-recorded-environment´
    #[test]
    fn child_sees_exactly_the_recorded_environment() {
        let folder = tempfile::tempdir().expect("folder");
        let mut record = role("environment");
        record.directory = folder.path().to_owned();
        record.stdout = Stream::Pipe;
        let mut expected = record
            .environment
            .iter()
            .map(|(name, value)| format!("[{}={}]", name.display(), value.display()))
            .collect::<Vec<_>>();
        expected.push(format!("[cwd={}]", folder.path().display()));
        let mut unit = spawn(record).expect("start");
        let output = read_to_end(unit.stdout.take().expect("pipe"));
        assert_eq!(ended(&unit), 0);
        let mut seen = output
            .lines()
            .filter(|line| line.starts_with('[') && !line.starts_with("[="))
            .collect::<Vec<_>>();
        seen.sort_unstable();
        expected.sort_unstable();
        assert_eq!(seen, expected);
    }

    /// ´test:unit:closing-the-input-pipe-ends-the-child-input´
    #[test]
    fn closing_the_input_pipe_ends_the_child_input() {
        let mut record = role("echo");
        record.stdin = Stream::Pipe;
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        let mut input = unit.stdin.take().expect("pipe");
        input.write_all(b"spoken").expect("write");
        drop(input);
        assert!(read_to_end(unit.stdout.take().expect("pipe")).contains("[spoken]"));
        assert_eq!(ended(&unit), 0);
        assert!(unit.stderr.is_none());
    }

    /// ´test:unit:child-receives-the-listed-object´
    #[test]
    fn child_receives_the_listed_object() {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let mut record = role("inherited");
        record.stdin = Stream::Pipe;
        record.inherited = vec![writer.into()];
        let mut unit = spawn(record).expect("start");
        let [value] = unit.inherited_values() else {
            panic!("one object was listed");
        };
        let value = format!("{value}\n");
        let mut input = unit.stdin.take().expect("pipe");
        input.write_all(value.as_bytes()).expect("write");
        assert_eq!(read_to_end(OwnedHandle::from(reader).into()), "listed");
        assert_eq!(ended(&unit), 0);
    }

    /// ´test:unit:child-does-not-receive-an-unlisted-inheritable-object´
    #[test]
    fn child_does_not_receive_an_unlisted_inheritable_object() {
        let (reader, writer) = std::io::pipe().expect("pipe");
        let writer = OwnedHandle::from(writer);
        let leaking = inheritable("probe", &writer, None).expect("inheritable duplicate");
        let unit = spawn(role("sleep")).expect("start");
        drop((writer, leaking));
        // The end arrives while the child runs only if the child holds no writer.
        assert_eq!(read_to_end(OwnedHandle::from(reader).into()), "");
        assert_eq!(
            unit.wait(Some(Duration::ZERO)).expect("wait"),
            Wait::DeadlineReached
        );
    }

    /// ´test:unit:kill-all-ends-the-descendants´
    #[test]
    fn kill_all_ends_the_descendants() {
        let mut record = role("tree");
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        let mut output = unit.stdout.take().expect("pipe");
        read_until(&mut output, "[ready]");
        let ids = unit.process_ids().expect("list");
        assert!(ids.len() >= 2, "{ids:?}");
        assert!(ids.contains(&unit.process_id()));
        assert!(!unit.is_empty().expect("count"));
        unit.kill_all(9).expect("kill");
        assert_eq!(ended(&unit), 9);
        assert!(becomes_empty(&unit));
    }

    /// The host takes the processes out of the count before they have ended, so each round
    /// can meet that moment. The removal fails while one still works in the directory.
    ///
    /// ´test:unit:a-confirmed-end-outlasts-every-process´
    #[test]
    fn a_confirmed_end_outlasts_every_process() {
        let folder = tempfile::tempdir().expect("folder");
        for round in 0..20 {
            for way in ["end", "kill_all", "drop"] {
                let context = format!("round {round}, {way}");
                let work = folder.path().join("work");
                std::fs::create_dir(&work).expect("directory");
                let unit = pings(&work);
                let processes = listed(&unit, 5);
                match way {
                    "end" => assert!(unit.end(1, PATIENCE).expect("end"), "{context}"),
                    "kill_all" => {
                        unit.kill_all(1).expect("kill");
                        confirmed(&unit);
                    }
                    _ => drop(unit),
                }
                assert_ended(&processes, &context);
                std::fs::remove_dir(&work).unwrap_or_else(|error| panic!("{context}: {error}"));
            }
        }
    }

    /// The first process ends a unit of its own and then itself, so the outer list loses
    /// the inner processes before the outer unit is asked to end. The caller waits for the
    /// first process or asks only whether the unit is empty.
    ///
    /// ´test:unit:a-confirmed-end-outlasts-the-units-of-the-child´
    #[test]
    fn a_confirmed_end_outlasts_the_units_of_the_child() {
        for round in 0..120 {
            let waits = round < 20;
            let mut record = role("inner-unit");
            record.stdin = Stream::Pipe;
            record.stdout = Stream::Pipe;
            let mut unit = spawn(record).expect("start");
            read_until(unit.stdout.as_mut().expect("pipe"), "[ready]");
            let processes = listed(&unit, 6);
            let mut input = unit.stdin.take().expect("pipe");
            // This look precedes the end of the inner unit.
            if waits {
                let waited = unit.wait(Some(Duration::ZERO)).expect("wait");
                assert_eq!(waited, Wait::DeadlineReached);
            } else {
                assert!(!unit.is_empty().expect("count"));
            }
            input.write_all(b"\n").expect("go");
            if waits {
                assert_eq!(ended(&unit), 0);
            }
            confirmed(&unit);
            assert_ended(&processes, &format!("round {round}, waits: {waits}"));
        }
    }

    /// ´test:unit:a-short-list-with-room-to-spare-is-incomplete´
    #[test]
    fn a_short_list_with_room_to_spare_is_incomplete() {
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

    /// The job stays under a handle that admits only the forced end.
    ///
    /// ´test:unit:an-unreadable-list-does-not-shorten-the-wait-for-the-end´
    #[test]
    fn an_unreadable_list_does_not_shorten_the_wait_for_the_end() {
        const LIMIT: Duration = Duration::from_millis(500);
        let mut unit = pings(&std::env::temp_dir());
        let processes = listed(&unit, 5);
        let source = unit.members.job.as_raw_handle();
        let blind = duplicate("probe", source, Some(JOB_OBJECT_TERMINATE), false).expect("job");
        let job = std::mem::replace(&mut unit.members.job, blind);
        let began = std::time::Instant::now();
        assert!(matches!(unit.end(1, LIMIT), Err(UnitError::System(_))));
        assert!(began.elapsed() >= LIMIT);
        unit.members.job = job;
        assert!(unit.end(1, PATIENCE).expect("end"));
        assert_ended(&processes, "unreadable list");
    }

    /// This test program stands in for a process that has left the list and still runs,
    /// which the host shows only for a moment.
    ///
    /// ´test:unit:a-live-process-off-the-list-withholds-the-end´
    #[test]
    fn a_live_process_off_the_list_withholds_the_end() {
        let unit = pings(&std::env::temp_dir());
        let waited = unit.wait(Some(Duration::ZERO)).expect("wait");
        assert_eq!(waited, Wait::DeadlineReached);
        assert!(unit.members.seen.lock().expect("seen").len() >= 5);

        let own = std::process::id();
        let ProcessState::Live(stamp) = process_identity(own) else {
            panic!("this process runs");
        };
        let remember = |stamp| unit.members.seen.lock().expect("seen").push((own, stamp));
        for known in [Some(stamp), None] {
            remember(known);
            assert!(!unit.end(1, Duration::from_millis(500)).expect("end"));
            assert!(!unit.is_empty().expect("count"));
            assert!(unit.process_ids().expect("list").contains(&own));
            unit.members.seen.lock().expect("seen").clear();
        }
        // Another process has the identifier by now.
        remember(Some(ProcessStamp::from_raw(stamp.as_raw() - 1)));
        assert!(unit.end(1, PATIENCE).expect("end"));
    }

    /// This test program is again the process that does not end. The drop of the same unit
    /// would wait for it beyond the limit.
    ///
    /// ´test:unit:closing-a-unit-keeps-to-its-limit´
    #[test]
    fn closing_a_unit_keeps_to_its_limit() {
        let unit = pings(&std::env::temp_dir());
        let processes = listed(&unit, 5);
        assert!(unit.close(1, PATIENCE).expect("close"));
        assert_ended(&processes, "confirmed close");

        let unit = pings(&std::env::temp_dir());
        let processes = listed(&unit, 5);
        remember_own_process(&unit);
        let began = std::time::Instant::now();
        assert!(!unit.close(1, Duration::from_millis(500)).expect("close"));
        assert!(began.elapsed() < END_LIMIT);
        while processes
            .iter()
            .any(|(id, state)| process_identity(*id) == *state)
        {
            assert!(began.elapsed() < PATIENCE, "the unit did not end");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// ´test:unit:dropping-the-unit-ends-its-process´
    #[test]
    fn dropping_the_unit_ends_its_process() {
        let unit = spawn(role("sleep")).expect("start");
        assert_eq!(
            unit.wait(Some(Duration::from_millis(50))).expect("wait"),
            Wait::DeadlineReached
        );
        let source = unit.members.process.as_raw_handle();
        let process = duplicate("probe", source, None, false).expect("process");
        drop(unit);
        assert!(wait_signalled("probe", process.as_handle(), Some(PATIENCE)).expect("wait"));
    }

    /// ´test:unit:membership-separates-two-units´
    #[test]
    fn membership_separates_two_units() {
        let first = spawn(role("sleep")).expect("start");
        let second = spawn(role("sleep")).expect("start");
        assert!(
            first
                .contains(first.members.process.as_handle())
                .expect("member")
        );
        assert!(
            !first
                .contains(second.members.process.as_handle())
                .expect("member")
        );
        assert_ne!(first.process_id(), second.process_id());
        assert_ne!(first.stamp().as_raw(), 0);
    }

    /// ´test:unit:a-taken-unit-name-fails-the-start´
    #[test]
    fn a_taken_unit_name_fails_the_start() {
        let named = || {
            let mut record = role("sleep");
            record.name = Some(format!("superloop-unit-test-{}", std::process::id()));
            record
        };
        let first = spawn(named()).expect("free name");
        let Err(UnitError::System(error)) = spawn(named()) else {
            panic!("the name is taken");
        };
        assert_eq!(error.code(), Some(ERROR_ALREADY_EXISTS));
        // The refused start neither ended nor joined the first unit.
        assert_eq!(
            first.wait(Some(Duration::ZERO)).expect("wait"),
            Wait::DeadlineReached
        );
    }

    /// ´test:unit:process-limit-refuses-a-second-process´
    #[test]
    fn process_limit_refuses_a_second_process() {
        let mut record = role("refused-start");
        record.limits.processes = Some(1);
        assert_eq!(ended(&spawn(record).expect("start")), 0);
        let unlimited = spawn(role("refused-start")).expect("start");
        assert_ne!(ended(&unlimited), 0);
    }

    /// ´test:unit:memory-limit-refuses-an-allocation´
    #[test]
    fn memory_limit_refuses_an_allocation() {
        let mut record = role("allocate");
        record.limits.memory_bytes = Some(256 << 20);
        record.limits.cpu_weight = Some(1);
        assert_eq!(ended(&spawn(record).expect("start")), 0);
        let unlimited = spawn(role("allocate")).expect("start");
        assert_ne!(ended(&unlimited), 0);
    }

    /// ´test:unit:start-sets-the-recorded-priority´
    #[test]
    #[allow(unsafe_code)]
    fn start_sets_the_recorded_priority() {
        for (priority, class) in [
            (Priority::Normal, NORMAL_PRIORITY_CLASS),
            (Priority::BelowNormal, BELOW_NORMAL_PRIORITY_CLASS),
        ] {
            let mut record = role("sleep");
            record.priority = priority;
            let unit = spawn(record).expect("start");
            // SAFETY: the unit holds the process handle open.
            let seen = unsafe { GetPriorityClass(unit.members.process.as_raw_handle()) };
            assert_eq!(seen, class);
        }
    }

    /// ´test:unit:stop-event-reaches-the-child´
    #[test]
    fn stop_event_reaches_the_child() {
        let mut record = role("stop");
        record.stop_event = true;
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        read_until(unit.stdout.as_mut().expect("pipe"), "[ready]");
        assert_eq!(unit.request_stop().expect("request"), StopRequest::EventSet);
        assert_eq!(ended(&unit), 0);
    }

    /// ´test:unit:console-break-reaches-a-shared-console-only´
    #[test]
    fn console_break_reaches_a_shared_console_only() {
        let mut record = role("tree");
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("start");
        read_until(unit.stdout.as_mut().expect("pipe"), "[ready]");
        assert_eq!(unit.shares_console, has_console());
        if unit.shares_console {
            let request = unit.request_stop().expect("request");
            assert_eq!(request, StopRequest::ConsoleBreakOnly);
            assert_ne!(ended(&unit), 0);
            assert!(becomes_empty(&unit));
        } else {
            assert_eq!(unit.request_stop().expect("request"), StopRequest::NoPath);
            assert!(!unit.is_empty().expect("count"));
        }
    }

    /// ´test:unit:stop-without-event-or-console-has-no-path´
    #[test]
    fn stop_without_event_or_console_has_no_path() {
        let mut unit = spawn(role("sleep")).expect("start");
        unit.shares_console = false;
        assert_eq!(unit.request_stop().expect("request"), StopRequest::NoPath);
        assert_eq!(
            unit.wait(Some(Duration::from_millis(50))).expect("wait"),
            Wait::DeadlineReached
        );
    }

    /// ´test:unit:stop-signal-accepts-only-an-event´
    #[test]
    fn stop_signal_accepts_only_an_event() {
        let value = |object: &OwnedHandle| {
            OsString::from(object.as_raw_handle().expose_provenance().to_string())
        };
        let event = create_event("probe").expect("event");
        let signal = StopSignal::from_value(&value(&event)).expect("event value");
        assert!(!signal.wait(Duration::ZERO).expect("wait"));
        super::set_event(event.as_handle()).expect("set");
        assert!(signal.wait(Duration::ZERO).expect("wait"));

        let file = OwnedHandle::from(tempfile::tempfile().expect("file"));
        assert!(StopSignal::from_value(&value(&file)).is_err());
        for malformed in ["", "0", "-1", "0x10", "event", "18446744073709551615"] {
            assert!(
                StopSignal::from_value(OsStr::new(malformed)).is_err(),
                "{malformed:?}"
            );
        }
    }
}
