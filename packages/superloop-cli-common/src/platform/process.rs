//! Information about processes, their command lines, the host's folders, the calling
//! process's priority and end, and random bytes.
//!
//! These operations supply what the Unix code reads from `/proc`. The Windows
//! siblings in `bound_roots` and `host_priority` call them.

use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::path::PathBuf;

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, FILETIME, MAX_PATH,
    NO_ERROR, UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetSystemWindowsDirectoryW,
};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetPriorityClass, GetProcessId,
    GetProcessIoCounters, GetProcessTimes, IDLE_PRIORITY_CLASS, IO_COUNTERS, OpenProcess,
    PROCESS_BASIC_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    SetPriorityClass, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows_sys::core::BOOL;

use super::SystemError;
use super::ffi::{check, detail, own_handle, record_size};
use super::unit::{Priority, Unit, UnitError};

/// Creation time of a process in 100-nanosecond steps since 1601.
///
/// Process identifier and stamp together identify one process on one host. The
/// value is not comparable with the start ticks that Unix records hold.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProcessStamp(u64);

impl ProcessStamp {
    /// Rebuild a stamp from a record that this host wrote.
    #[must_use]
    pub const fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The number for a record on this host.
    #[must_use]
    pub const fn as_raw(self) -> u64 {
        self.0
    }
}

/// What one observation of a process identifier establishes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessState {
    Live(ProcessStamp),
    /// No process has the identifier, or the process has ended and only open
    /// handles keep its record.
    Dead,
    /// The host refused the observation. Callers treat the process as live.
    Unknown(String),
}

/// Observe a process by its identifier without affecting it.
///
/// A process of another account or a protected process can deny the observation;
/// that is `Unknown` and never `Dead`. An ended process is recognized by its
/// signalled handle, because an exit code can equal the still-active value.
///
/// An identifier is reused after its process has ended. `Live` therefore names
/// whichever process has the identifier; only an equal recorded stamp shows that
/// it is the recorded process.
#[must_use]
pub fn process_identity(process_id: u32) -> ProcessState {
    const OPERATION: &str = "process::process_identity";
    let process = match open_process(OPERATION, process_id) {
        Ok(process) => process,
        Err(error) => return unopened(&error),
    };
    observe(OPERATION, process.as_handle(), process_id)
        .unwrap_or_else(|error| ProcessState::Unknown(detail(&error)))
}

/// What a refused open establishes. The host answers an identifier without a
/// process with an invalid parameter; every other refusal leaves the state open.
fn unopened(error: &SystemError) -> ProcessState {
    if error.code() == Some(ERROR_INVALID_PARAMETER) {
        ProcessState::Dead
    } else {
        ProcessState::Unknown(detail(error))
    }
}

fn observe(
    operation: &'static str,
    process: BorrowedHandle<'_>,
    process_id: u32,
) -> Result<ProcessState, SystemError> {
    // The host ignores the low bits of an identifier when it opens a process, so
    // the opened process can have a different identifier than the requested one.
    if identifier(operation, process)? != process_id || has_ended(operation, process)? {
        return Ok(ProcessState::Dead);
    }
    creation_stamp(operation, process).map(ProcessState::Live)
}

/// Open a process for observation only. The handle is not inheritable.
#[allow(unsafe_code)]
pub(super) fn open_process(
    operation: &'static str,
    process_id: u32,
) -> Result<OwnedHandle, SystemError> {
    // SAFETY: the call takes values only; its result is null or a new handle
    // that nothing else owns.
    unsafe {
        own_handle(
            operation,
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                process_id,
            ),
        )
    }
}

#[allow(unsafe_code)]
fn identifier(operation: &'static str, process: BorrowedHandle<'_>) -> Result<u32, SystemError> {
    // SAFETY: the borrow keeps the handle open for the call.
    let process_id = unsafe { GetProcessId(process.as_raw_handle()) };
    if process_id == 0 {
        Err(SystemError::last(operation))
    } else {
        Ok(process_id)
    }
}

#[allow(unsafe_code)]
fn has_ended(operation: &'static str, process: BorrowedHandle<'_>) -> Result<bool, SystemError> {
    // SAFETY: the borrow keeps the handle open, and a zero limit does not block.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(SystemError::last(operation)),
    }
}

/// Read the creation stamp through an open process handle with the limited query
/// right. An ended process keeps its stamp while a handle is open.
#[allow(unsafe_code)]
pub(super) fn creation_stamp(
    operation: &'static str,
    process: BorrowedHandle<'_>,
) -> Result<ProcessStamp, SystemError> {
    let mut created = FILETIME::default();
    let mut unused = [FILETIME::default(); 3];
    let [ended, kernel, user] = &mut unused;
    // SAFETY: the borrow keeps the handle open, and the four output locations are
    // distinct and writable for the whole call.
    check(operation, unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &raw mut created,
            &raw mut *ended,
            &raw mut *kernel,
            &raw mut *user,
        )
    })?;
    Ok(ProcessStamp(
        u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime),
    ))
}

/// Open the live process that a record names by identifier and stamp. While the
/// handle is open, the identifier passes to no other process.
fn open_recorded(
    operation: &'static str,
    process_id: u32,
    stamp: ProcessStamp,
) -> Result<OwnedHandle, SystemError> {
    let process = open_process(operation, process_id)?;
    require_recorded(operation, process.as_handle(), process_id, stamp)?;
    Ok(process)
}

fn require_recorded(
    operation: &'static str,
    process: BorrowedHandle<'_>,
    process_id: u32,
    stamp: ProcessStamp,
) -> Result<(), SystemError> {
    if observe(operation, process, process_id)? == ProcessState::Live(stamp) {
        return Ok(());
    }
    Err(SystemError::new(
        operation,
        io::Error::new(io::ErrorKind::NotFound, "the recorded process has ended"),
    ))
}

/// Open a process that the host names by identifier alone. `None` means that it has
/// ended; a refusal is an error.
fn open_live(
    operation: &'static str,
    process_id: u32,
) -> Result<Option<(ProcessStamp, OwnedHandle)>, SystemError> {
    let process = match open_process(operation, process_id) {
        Ok(process) => process,
        Err(error) if unopened(&error) == ProcessState::Dead => return Ok(None),
        Err(error) => return Err(error),
    };
    match observe(operation, process.as_handle(), process_id)? {
        ProcessState::Live(stamp) => Ok(Some((stamp, process))),
        _ => Ok(None),
    }
}

/// What a process's own record says about its start.
#[derive(Clone, Copy, Debug)]
struct Origin {
    stamp: ProcessStamp,
    parent_id: u32,
}

impl Origin {
    fn read(operation: &'static str, process: BorrowedHandle<'_>) -> Result<Self, SystemError> {
        Ok(Self {
            stamp: creation_stamp(operation, process)?,
            parent_id: parent_identifier(operation, process)?,
        })
    }

    /// Whether the process with this identifier and stamp started the process.
    ///
    /// The host keeps a parent's identifier after the parent has ended, and can give it
    /// to a new process. Only the age tells the two apart. Equal stamps pass, because a
    /// parent can start a child within one step of the clock.
    const fn is_child_of(self, process_id: u32, stamp: ProcessStamp) -> bool {
        self.parent_id == process_id && stamp.0 <= self.stamp.0
    }
}

/// Read the identifier of the process that started this one, with the limited query
/// right.
#[allow(unsafe_code)]
fn parent_identifier(
    operation: &'static str,
    process: BorrowedHandle<'_>,
) -> Result<u32, SystemError> {
    let mut information = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: the borrow keeps the handle open, the output location is a writable
    // structure of the class's type and the length names its size. The returned length
    // is optional.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            ProcessBasicInformation,
            (&raw mut information).cast(),
            record_size::<PROCESS_BASIC_INFORMATION>(),
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus(operation, status));
    }
    u32::try_from(information.InheritedFromUniqueProcessId).map_err(|error| {
        SystemError::new(operation, io::Error::new(io::ErrorKind::InvalidData, error))
    })
}

/// The calling process, borrowed as its pseudo handle.
#[allow(unsafe_code)]
pub(super) fn own_process() -> BorrowedHandle<'static> {
    // SAFETY: the pseudo handle of the calling process is valid until its end and is
    // never closed.
    unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) }
}

/// Open the live process that started the one with this origin. `None` means that it has
/// ended, also when a younger process has its identifier.
fn open_parent(operation: &'static str, child: Origin) -> Result<Option<OwnedHandle>, SystemError> {
    Ok(open_live(operation, child.parent_id)?
        .filter(|(stamp, _)| child.is_child_of(child.parent_id, *stamp))
        .map(|(_, process)| process))
}

/// A hold on the process that started the calling process.
///
/// The direct starter is meant. An intermediary, such as a shell or a test harness, is
/// watched in place of the program behind it.
#[derive(Debug)]
pub struct ParentWatch {
    /// `None` when the parent had ended before the watch was opened.
    process: Option<OwnedHandle>,
}

impl ParentWatch {
    /// Open the watch. A parent that has ended counts as lost from the start, also when
    /// a process younger than the caller has its identifier.
    ///
    /// The ages are compared once, here, on the adjustable clock of the host:
    ///
    /// - A clock that was set back between the start of the parent and the start of the
    ///   caller can make a live parent count as lost.
    /// - A clock that was set back after the end of the parent can make a new process
    ///   with its identifier count as the live parent.
    /// - An identifier that has passed to a protected process gives an error instead of
    ///   a lost parent.
    ///
    /// Measured on Windows 11 build 26300: a parent that ends before or after the opening
    /// counts as lost. Unmeasured: a parent that ends while the watch is being opened, a
    /// start through the usual harness, and the clock step, which needs a run that may set
    /// the clock.
    ///
    /// # Errors
    /// Returns the host's error. A parent that the host does not let be observed is an
    /// error and never a live parent.
    pub fn open() -> Result<Self, SystemError> {
        const OPERATION: &str = "process::ParentWatch::open";
        let own = Origin::read(OPERATION, own_process())?;
        let process = open_parent(OPERATION, own)?;
        Ok(Self { process })
    }

    /// Whether the parent has ended. The answer changes from false to true only.
    ///
    /// # Errors
    /// Returns the host's error, which establishes neither answer.
    pub fn lost(&self) -> Result<bool, SystemError> {
        self.process.as_ref().map_or(Ok(true), |process| {
            has_ended("process::ParentWatch::lost", process.as_handle())
        })
    }
}

/// The live descendants of the process with this identifier and stamp, without the
/// process itself.
///
/// The host's process list only names candidates. Each is opened, and its identifier,
/// stamp and parent are read from the held process. It belongs to the result only if its
/// parent is the one that the list named and is not younger than itself. The parents
/// stay open during the whole descent, so none of their identifiers passes on.
///
/// The list can be incomplete without a sign: the children of a process that has ended
/// can no longer be attributed, and a process that starts after the list was read is not
/// in it. The result can therefore show activity and never the absence of descendants.
/// Helpers of the host, such as the console host of a child, are descendants too.
///
/// The comparison of ages requires that the clock was not set back between the starts. A
/// clock that was set back can hide a descendant or attribute the child of an earlier
/// holder of an identifier.
///
/// # Errors
/// Returns the host's error, an error when the identifier no longer belongs to the live
/// process with this stamp, and an error when a candidate cannot be observed.
pub fn descendants(
    process_id: u32,
    stamp: ProcessStamp,
) -> Result<Vec<(u32, ProcessStamp)>, SystemError> {
    const OPERATION: &str = "process::descendants";
    // Opened before the list is read, so that the list means this process by the number.
    let process = open_recorded(OPERATION, process_id, stamp)?;
    let listed = listed_processes(OPERATION)?;
    descend(OPERATION, (process_id, stamp, process), &listed)
}

/// Follow a list of identifiers and parent identifiers down from a held process. The
/// list only names candidates; the held processes decide.
fn descend(
    operation: &'static str,
    first: (u32, ProcessStamp, OwnedHandle),
    listed: &[(u32, u32)],
) -> Result<Vec<(u32, ProcessStamp)>, SystemError> {
    let mut held = vec![first];
    let mut next = 0;
    while let Some(&(parent_id, parent_stamp, _)) = held.get(next) {
        next += 1;
        for &(id, _) in listed.iter().filter(|(_, parent)| *parent == parent_id) {
            if held.iter().any(|(known, ..)| *known == id) {
                continue;
            }
            let Some((stamp, process)) = open_live(operation, id)? else {
                continue;
            };
            let origin = Origin::read(operation, process.as_handle())?;
            if origin.is_child_of(parent_id, parent_stamp) {
                held.push((id, stamp, process));
            }
        }
    }
    Ok(held
        .iter()
        .skip(1)
        .map(|(id, stamp, _)| (*id, *stamp))
        .collect())
}

/// The command line that a process was started with, as far as the host shows it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommandLine {
    /// The line as one text, never empty. [`super::unit::command_line`] builds such a line.
    ///
    /// The host reads it from the memory of the process, which can overwrite it. The line
    /// is a hint and no proof of what runs.
    Known(OsString),
    /// The host refused the line or showed an empty one, with the reason. A search for a
    /// process counts it as a possible match and never as a miss.
    Unknown(String),
}

/// One live process of [`all_processes`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListedProcess {
    pub process_id: u32,
    /// `None` when the host refused the observation. Callers treat the process as live.
    pub stamp: Option<ProcessStamp>,
    pub command_line: CommandLine,
}

/// Every process of the host with its command line, also those of other accounts.
///
/// A process that the host does not let be observed stays in the list, with
/// [`CommandLine::Unknown`]. Measured on Windows 11 build 26300 without elevation: that is
/// the rule for the host's services under other accounts, about a third of all processes,
/// while the processes of the caller's own account show their lines. The absence of a line
/// in the result therefore proves nothing about the unknown ones.
///
/// The host's list is read once. A process that starts later is missing; one that has ended
/// before it could be read is left out. The host's idle process is no process here. Every
/// line and stamp is read through one held handle, so both belong to the same process.
///
/// # Errors
/// Returns the host's error when the list itself cannot be read.
pub fn all_processes() -> Result<Vec<ListedProcess>, SystemError> {
    const OPERATION: &str = "process::all_processes";
    Ok(listed_processes(OPERATION)?
        .into_iter()
        .filter_map(|(process_id, _)| {
            listed(OPERATION, process_id, open_live(OPERATION, process_id))
        })
        .collect())
}

/// The entry of one identifier from the host's list, or `None` for an ended process.
fn listed(
    operation: &'static str,
    process_id: u32,
    opened: Result<Option<(ProcessStamp, OwnedHandle)>, SystemError>,
) -> Option<ListedProcess> {
    let (stamp, command_line) = match opened {
        Ok(None) => return None,
        Err(error) => (None, CommandLine::Unknown(detail(&error))),
        Ok(Some((stamp, process))) => {
            let line = match recorded_command_line(operation, process.as_handle()) {
                Ok(line) if line.is_empty() => {
                    CommandLine::Unknown("the host shows an empty command line".to_owned())
                }
                Ok(line) => CommandLine::Known(line),
                // An ending process loses its memory before it counts as ended.
                Err(_) if matches!(has_ended(operation, process.as_handle()), Ok(true)) => {
                    return None;
                }
                Err(error) => CommandLine::Unknown(detail(&error)),
            };
            (Some(stamp), line)
        }
    };
    Some(ListedProcess {
        process_id,
        stamp,
        command_line,
    })
}

/// Read the command line through an open process handle with the limited query right.
#[allow(unsafe_code)]
fn recorded_command_line(
    operation: &'static str,
    process: BorrowedHandle<'_>,
) -> Result<OsString, SystemError> {
    // The longest line of a counted text, its terminator and the record before it. The
    // eight-byte words give the record its alignment.
    const WORDS: usize = (size_of::<UNICODE_STRING>() + 65536).div_ceil(8);
    let mut buffer = vec![0_u64; WORDS];
    // SAFETY: the borrow keeps the handle open, and the size is that of the writable buffer.
    // The returned length is optional.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast(),
            record_size::<[u64; WORDS]>(),
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus(operation, status));
    }
    // SAFETY: the successful call wrote this record at the aligned buffer start.
    let line = unsafe { buffer.as_ptr().cast::<UNICODE_STRING>().read() };
    if line.Buffer.is_null() {
        return Ok(OsString::new());
    }
    // SAFETY: the text points into the live buffer and its length counts bytes.
    let units = unsafe { std::slice::from_raw_parts(line.Buffer, usize::from(line.Length) / 2) };
    Ok(OsString::from_wide(units))
}

/// Identifier and parent identifier of every process that the host lists.
fn listed_processes(operation: &'static str) -> Result<Vec<(u32, u32)>, SystemError> {
    let list = process_list(operation)?;
    let mut entry = PROCESSENTRY32W {
        dwSize: record_size::<PROCESSENTRY32W>(),
        ..PROCESSENTRY32W::default()
    };
    // The caller is a process, so a list without a first entry is an error.
    first_process(operation, list.as_handle(), &mut entry)?;
    let mut processes = Vec::new();
    loop {
        processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
        match next_process(operation, list.as_handle(), &mut entry) {
            Ok(()) => {}
            Err(error) if error.code() == Some(ERROR_NO_MORE_FILES) => return Ok(processes),
            Err(error) => return Err(error),
        }
    }
}

#[allow(unsafe_code)]
fn process_list(operation: &'static str) -> Result<OwnedHandle, SystemError> {
    // SAFETY: the call takes values only; its result is the failure value or a new
    // handle that nothing else owns.
    unsafe { own_handle(operation, CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) }
}

#[allow(unsafe_code)]
fn first_process(
    operation: &'static str,
    list: BorrowedHandle<'_>,
    entry: &mut PROCESSENTRY32W,
) -> Result<(), SystemError> {
    // SAFETY: the borrow keeps the list open, and the entry is writable and names its
    // own size.
    check(operation, unsafe {
        Process32FirstW(list.as_raw_handle(), entry)
    })
}

#[allow(unsafe_code)]
fn next_process(
    operation: &'static str,
    list: BorrowedHandle<'_>,
    entry: &mut PROCESSENTRY32W,
) -> Result<(), SystemError> {
    // SAFETY: the borrow keeps the list open, and the entry is writable and names its
    // own size.
    check(operation, unsafe {
        Process32NextW(list.as_raw_handle(), entry)
    })
}

/// Bytes that the unit's processes have moved so far, ended processes included.
///
/// Two readings show whether a silent unit still works. The count covers the
/// bytes of read and write requests on files, pipes and devices. A program that
/// moves network data by other requests can work without raising it, so an equal
/// count alone does not prove a standstill.
///
/// # Errors
/// Returns the host's error; an unreadable count is not a standstill.
pub fn io_movement(unit: &Unit) -> Result<u64, SystemError> {
    let usage = unit
        .usage()
        .map_err(|error| system_error("process::io_movement", error))?;
    Ok(usage.read_bytes.saturating_add(usage.written_bytes))
}

/// Bytes that one recorded process has moved so far, by the rule of
/// [`io_movement`]. Its descendants are not included.
///
/// This is the reading for an observer that has a record and no unit.
///
/// # Errors
/// Returns the host's error, and an error when the identifier no longer belongs
/// to the live process with this stamp.
pub fn process_io_movement(process_id: u32, stamp: ProcessStamp) -> Result<u64, SystemError> {
    const OPERATION: &str = "process::process_io_movement";
    let process = open_recorded(OPERATION, process_id, stamp)?;
    let counters = io_counters(OPERATION, process.as_handle())?;
    Ok(counters
        .ReadTransferCount
        .saturating_add(counters.WriteTransferCount))
}

#[allow(unsafe_code)]
fn io_counters(
    operation: &'static str,
    process: BorrowedHandle<'_>,
) -> Result<IO_COUNTERS, SystemError> {
    let mut counters = IO_COUNTERS::default();
    // SAFETY: the borrow keeps the handle open, and the output location is a
    // writable structure of the expected type.
    check(operation, unsafe {
        GetProcessIoCounters(process.as_raw_handle(), &raw mut counters)
    })?;
    Ok(counters)
}

fn system_error(operation: &'static str, error: UnitError) -> SystemError {
    match error {
        UnitError::System(error) => error,
        other => SystemError::new(operation, io::Error::other(other)),
    }
}

/// Whether a process of the unit has an established TCP connection, over IPv4 or
/// IPv6.
///
/// Loopback connections count. The process list and the two tables are read one
/// after another, so a connection that opens or closes meanwhile can be missed.
///
/// # Errors
/// Returns the host's error when either table or the process list cannot be read.
pub fn has_connection(unit: &Unit) -> Result<bool, SystemError> {
    const OPERATION: &str = "process::has_connection";
    let process_ids = unit
        .process_ids()
        .map_err(|error| system_error(OPERATION, error))?;
    connections(OPERATION, &process_ids).map(|count| count > 0)
}

/// Number of established TCP connections of these processes, over IPv4 and IPv6.
///
/// Each end counts for its owner, so a loopback connection between two of the processes
/// counts twice. A listener counts nothing. The two tables are read one after another,
/// so a connection that opens or closes meanwhile can be missed.
///
/// # Errors
/// Returns the host's error when a table cannot be read, and an error when one of the
/// identifiers does not belong to the live process with its stamp, before or after the
/// tables were read.
pub fn established_connections(processes: &[(u32, ProcessStamp)]) -> Result<usize, SystemError> {
    const OPERATION: &str = "process::established_connections";
    let held = processes
        .iter()
        .map(|(id, stamp)| open_recorded(OPERATION, *id, *stamp))
        .collect::<Result<Vec<_>, _>>()?;
    let process_ids = processes.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    let count = connections(OPERATION, &process_ids)?;
    for ((id, stamp), process) in processes.iter().zip(&held) {
        require_recorded(OPERATION, process.as_handle(), *id, *stamp)?;
    }
    Ok(count)
}

/// Position of the used fields in one row of an address family's table, in
/// 32-bit words.
#[derive(Clone, Copy)]
struct RowForm {
    family: u16,
    words: usize,
    state: usize,
    owner: usize,
}

/// State, local address and port, remote address and port, owner.
const ROW_V4: RowForm = RowForm {
    family: AF_INET,
    words: 6,
    state: 0,
    owner: 5,
};
/// Local address of four words, scope and port, the same for the remote side,
/// state, owner.
const ROW_V6: RowForm = RowForm {
    family: AF_INET6,
    words: 14,
    state: 12,
    owner: 13,
};

fn connections(operation: &'static str, process_ids: &[u32]) -> Result<usize, SystemError> {
    let mut count = 0;
    for form in [ROW_V4, ROW_V6] {
        let table = tcp_table(operation, form.family)?;
        count += established(&table, form, process_ids).ok_or_else(|| {
            SystemError::new(
                operation,
                io::Error::new(io::ErrorKind::InvalidData, "incomplete connection table"),
            )
        })?;
    }
    Ok(count)
}

/// Count the matching rows of a table that starts with its row count. `None` means that the table is
/// shorter than its count claims.
fn established(table: &[u32], form: RowForm, process_ids: &[u32]) -> Option<usize> {
    const ESTABLISHED: u32 = 5;
    let (count, rows) = table.split_first()?;
    let words = usize::try_from(*count).ok()?.checked_mul(form.words)?;
    Some(
        rows.get(..words)?
            .chunks_exact(form.words)
            .filter(|row| row[form.state] == ESTABLISHED && process_ids.contains(&row[form.owner]))
            .count(),
    )
}

/// Read the host's table of connections with their owning processes.
fn tcp_table(operation: &'static str, family: u16) -> Result<Vec<u32>, SystemError> {
    // The table can grow between the size answer and the next read.
    const ATTEMPTS: usize = 8;
    const SPARE_WORDS: usize = 256;
    let mut table = Vec::new();
    for _ in 0..ATTEMPTS {
        match query_tcp_table(&mut table, family) {
            (NO_ERROR, _) => return Ok(table),
            (ERROR_INSUFFICIENT_BUFFER, bytes) => {
                table = vec![0; bytes.div_ceil(4) as usize + SPARE_WORDS];
            }
            (code, _) => return Err(SystemError::from_win32(operation, code)),
        }
    }
    Err(SystemError::from_win32(
        operation,
        ERROR_INSUFFICIENT_BUFFER,
    ))
}

// The workspace's feature set of `windows-sys` leaves out the IP helper module.
#[link(name = "iphlpapi", kind = "raw-dylib")]
#[allow(unsafe_code)]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        bytes: *mut u32,
        sorted: BOOL,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}

/// Fill `table` and return the result code with the size that the host names.
#[allow(unsafe_code)]
fn query_tcp_table(table: &mut [u32], family: u16) -> (u32, u32) {
    /// Connections without listeners, with the owning process identifier.
    const OWNER_PID_CONNECTIONS: i32 = 4;
    let mut bytes = u32::try_from(size_of_val(table)).unwrap_or(u32::MAX);
    // SAFETY: the buffer is writable for at least `bytes` bytes and has the
    // four-byte alignment of the table; the size location is writable.
    let code = unsafe {
        GetExtendedTcpTable(
            table.as_mut_ptr().cast(),
            &raw mut bytes,
            0,
            u32::from(family),
            OWNER_PID_CONNECTIONS,
            0,
        )
    };
    (code, bytes)
}

/// The host's folder for system programs and libraries.
///
/// The host names it. The environment has no part in it, so a caller that sets
/// `SystemRoot` does not redirect a program that is started from here.
///
/// # Errors
/// Returns the host's error.
pub fn system_directory() -> Result<PathBuf, SystemError> {
    host_directory("process::system_directory", query_system_directory)
}

/// The host's own folder, which holds the system folder. On a host with several
/// sessions it is the shared folder and not one of the user's. The environment has no
/// part in it.
///
/// # Errors
/// Returns the host's error.
pub fn windows_directory() -> Result<PathBuf, SystemError> {
    host_directory("process::windows_directory", query_windows_directory)
}

/// Ask for a path with a buffer of the usual size, and once more with the size that the
/// host names. An answer below the buffer's size is the length without the terminator.
fn host_directory(
    operation: &'static str,
    query: fn(&mut [u16]) -> u32,
) -> Result<PathBuf, SystemError> {
    let mut units = vec![0; MAX_PATH as usize];
    for _ in 0..2 {
        let length = query(&mut units) as usize;
        if length == 0 {
            return Err(SystemError::last(operation));
        }
        if let Some(path) = units.get(..length).filter(|_| length < units.len()) {
            return Ok(OsString::from_wide(path).into());
        }
        units = vec![0; length];
    }
    Err(SystemError::from_win32(
        operation,
        ERROR_INSUFFICIENT_BUFFER,
    ))
}

#[allow(unsafe_code)]
fn query_system_directory(units: &mut [u16]) -> u32 {
    let size = u32::try_from(units.len()).unwrap_or(u32::MAX);
    // SAFETY: the buffer is writable for at least `size` units.
    unsafe { GetSystemDirectoryW(units.as_mut_ptr(), size) }
}

#[allow(unsafe_code)]
fn query_windows_directory(units: &mut [u16]) -> u32 {
    let size = u32::try_from(units.len()).unwrap_or(u32::MAX);
    // SAFETY: the buffer is writable for at least `size` units.
    unsafe { GetSystemWindowsDirectoryW(units.as_mut_ptr(), size) }
}

/// The host's folder for installed programs, which the host registers as a fixed path. The
/// environment has no part in it, so a caller that sets `ProgramFiles` does not redirect it.
///
/// The folder for the shared data of programs has no operation here: measured on Windows 11
/// build 26300, the host composes its path from `SystemDrive` of the asking process.
///
/// # Errors
/// Returns the host's error, also when the folder does not exist.
#[allow(unsafe_code)]
pub fn program_files_directory() -> Result<PathBuf, SystemError> {
    let mut text = std::ptr::null_mut::<u16>();
    // SAFETY: the identifier and the output location are valid for the call; the null
    // token selects the calling user.
    let result = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_ProgramFiles,
            KF_FLAG_DEFAULT.cast_unsigned(),
            std::ptr::null_mut(),
            &raw mut text,
        )
    };
    let path = if result == 0 {
        // SAFETY: the successful call wrote terminated text.
        Ok(unsafe { terminated(text) }.into())
    } else {
        Err(SystemError::from_hresult(
            "process::program_files_directory",
            result,
        ))
    };
    // SAFETY: the caller releases the text after success and failure; null is admitted.
    unsafe { CoTaskMemFree(text.cast()) };
    path
}

/// Copy terminated text of the host.
///
/// # Safety
/// `text` points to readable UTF-16 units that end with NUL.
#[allow(unsafe_code)]
unsafe fn terminated(text: *const u16) -> OsString {
    let mut length = 0;
    // SAFETY: every read up to the terminator is in bounds by contract.
    while unsafe { text.add(length).read() } != 0 {
        length += 1;
    }
    // SAFETY: `length` units before the terminator were just read.
    OsString::from_wide(unsafe { std::slice::from_raw_parts(text, length) })
}

/// End the calling process with a full 32-bit code.
///
/// `std::process::ExitCode` carries eight bits; a host's exception code needs all of
/// them. No value is dropped: the caller flushes its own output first, and a unit that
/// it still holds ends only because the host closes the job, without a confirmed end.
#[expect(
    clippy::exit,
    reason = "the operation is the end of the process, and callers choose it by name"
)]
pub fn exit_with_code(code: u32) -> ! {
    std::process::exit(code.cast_signed())
}

/// The calling process's scheduling class. Classes at or below `BelowNormal` read
/// as `BelowNormal`, all others as `Normal`.
///
/// # Errors
/// Returns the host's error.
pub fn priority() -> Result<Priority, SystemError> {
    priority_class("process::priority").map(from_class)
}

const fn from_class(class: u32) -> Priority {
    match class {
        BELOW_NORMAL_PRIORITY_CLASS | IDLE_PRIORITY_CLASS => Priority::BelowNormal,
        _ => Priority::Normal,
    }
}

/// Move the calling process to the below-normal class. Later children inherit it.
/// A process that already runs lower keeps its class.
///
/// The class affects processor time only. A child can ask for a higher class
/// unless the limits of its unit hold it.
///
/// The class is no share. While programs of the normal class occupy every processor, the
/// lowered process can get no processor time at all, for as long as that load lasts; a
/// niceness of 10 on Linux keeps a share. Its start, its output, its answer to a stop
/// request and its own deadlines then have no upper limit. Measured on Windows 11 build
/// 26300 with sixteen processors: under full load the first output of a lowered program
/// came after 0.17 to 11.6 seconds, against at most 0.21 seconds in the normal class, and
/// below twenty busy programs of the normal class a lowered run took 239 seconds and ended
/// only when that load did. A caller that sets a time limit for a process starts it with
/// [`Priority::Normal`] and does not lower it, or takes a passed limit as a sign of load
/// and not of a failure. Nothing here lifts a process that is lowered already.
///
/// # Errors
/// Returns the host's error; the class is then unchanged. A job that holds the
/// class makes the host ignore the request, which is an error as well.
pub fn lower_priority() -> Result<(), SystemError> {
    const OPERATION: &str = "process::lower_priority";
    if from_class(priority_class(OPERATION)?) == Priority::BelowNormal {
        return Ok(());
    }
    set_priority_class(OPERATION, BELOW_NORMAL_PRIORITY_CLASS)?;
    match from_class(priority_class(OPERATION)?) {
        Priority::BelowNormal => Ok(()),
        Priority::Normal => Err(SystemError::new(
            OPERATION,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the host kept the priority class",
            ),
        )),
    }
}

#[allow(unsafe_code)]
fn priority_class(operation: &'static str) -> Result<u32, SystemError> {
    // SAFETY: the pseudo handle of the calling process is always valid.
    let class = unsafe { GetPriorityClass(GetCurrentProcess()) };
    if class == 0 {
        Err(SystemError::last(operation))
    } else {
        Ok(class)
    }
}

#[allow(unsafe_code)]
fn set_priority_class(operation: &'static str, class: u32) -> Result<(), SystemError> {
    // SAFETY: the pseudo handle of the calling process is always valid.
    check(operation, unsafe {
        SetPriorityClass(GetCurrentProcess(), class)
    })
}

/// Unpredictable bytes from the host's preferred cryptographic generator.
///
/// The bytes suit keys and names that nobody may guess. There is no weaker
/// fallback.
///
/// # Errors
/// Returns the host's error; no bytes are then available.
#[allow(unsafe_code)]
pub fn random_bytes<const N: usize>() -> Result<[u8; N], SystemError> {
    const OPERATION: &str = "process::random_bytes";
    let mut bytes = [0; N];
    let length = u32::try_from(N).map_err(|error| {
        SystemError::new(
            OPERATION,
            io::Error::new(io::ErrorKind::InvalidInput, error),
        )
    })?;
    // SAFETY: the buffer is writable for `length` bytes. The flag selects the
    // system generator, for which the algorithm handle must be null.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(bytes)
    } else {
        Err(SystemError::from_ntstatus(OPERATION, status))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CommandLine, ListedProcess, Origin, ParentWatch, ProcessStamp, ProcessState, ROW_V4,
        ROW_V6, all_processes, connections, descend, descendants, established,
        established_connections, exit_with_code, from_class, has_connection, host_directory,
        io_movement, listed, lower_priority, open_live, open_parent, open_process, own_process,
        priority, process_identity, process_io_movement, program_files_directory, random_bytes,
        system_directory, unopened, windows_directory,
    };
    use crate::platform::SystemError;
    use crate::platform::unit::{
        Limits, Priority, StartRecord, Stream, Unit, Wait, spawn, test_role,
    };
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY,
    };
    use windows_sys::Win32::System::Threading::{
        BELOW_NORMAL_PRIORITY_CLASS, GetPriorityClass, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
        NORMAL_PRIORITY_CLASS,
    };

    const ROLE_ENV: &str = "SUPERLOOP_PROCESS_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);
    /// An exception code of the host's runtime form, which eight bits cannot carry.
    const FULL_CODE: u32 = 0xe053_4f54;

    /// A record that runs [`process_child_role`] of this test program.
    fn role(name: &str) -> StartRecord {
        test_role(
            concat!(module_path!(), "::process_child_role"),
            ROLE_ENV,
            name,
        )
    }

    /// Start [`process_child_role`] in a unit that also holds what the role starts.
    fn start_role(name: &str, changed: Option<(&str, OsString)>) -> Unit {
        let mut record = role(name);
        if let Some((variable, value)) = changed {
            record.environment.retain(|(kept, _)| kept != variable);
            record.environment.push((variable.into(), value));
        }
        record.stdin = Stream::Pipe;
        record.stdout = Stream::Pipe;
        spawn(record).expect("unit")
    }

    /// Start another role from inside one. It reports through the same output.
    fn start_below(name: &str) -> Child {
        Command::new(std::env::current_exe().expect("program"))
            .args(role(name).arguments)
            .env(ROLE_ENV, name)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("descendant")
    }

    /// Read up to the marker, which the test harness output can precede.
    fn read_until(stream: &mut File, marker: &str) -> String {
        let mut text = Vec::new();
        let mut byte = [0];
        while !text.ends_with(marker.as_bytes()) {
            assert_eq!(stream.read(&mut byte).expect("read"), 1, "stream ended");
            text.push(byte[0]);
        }
        String::from_utf8(text).expect("text")
    }

    fn live_stamp(process_id: u32) -> ProcessStamp {
        match process_identity(process_id) {
            ProcessState::Live(stamp) => stamp,
            state => panic!("process is not live: {state:?}"),
        }
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:process-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    fn process_child_role() {
        let Some(role) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let mut output = std::io::stdout();
        let own = std::process::id();
        match role.to_str().expect("role") {
            "starter" => {
                let child = start_below("watcher");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).expect("end of input");
                // The watcher outlives this process; the unit of the test ends it.
                drop(child);
            }
            "watcher" => {
                // The starter keeps the output open, so a failure here is reported and
                // does not show as an end of the stream.
                let opened = ParentWatch::open();
                let lost = opened.as_ref().map(ParentWatch::lost);
                writeln!(output, "[early {lost:?}][reported]").expect("report");
                let watch = opened.expect("watch");
                let began = std::time::Instant::now();
                while !watch.lost().expect("parent") {
                    assert!(began.elapsed() < PATIENCE, "the parent did not end");
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(watch.lost().expect("the loss is final"));
                let late = ParentWatch::open().expect("late watch");
                assert!(late.lost().expect("parent that ended before the open"));
                writeln!(output, "[lost]").expect("report");
            }
            "chain" => {
                writeln!(output, "[process {own}]").expect("report");
                start_below("chain-middle").wait().expect("middle end");
            }
            "chain-middle" => {
                writeln!(output, "[process {own}]").expect("report");
                start_below("chain-end").wait().expect("last end");
            }
            "chain-end" => {
                writeln!(output, "[process {own}]").expect("report");
                writeln!(output, "[ready]").expect("report");
                std::thread::sleep(PATIENCE * 4);
            }
            "listen" => {
                let mut held = Vec::new();
                for address in ["127.0.0.1:0", "[::1]:0"] {
                    let listener = TcpListener::bind(address).expect("listener");
                    let address = listener.local_addr().expect("address");
                    writeln!(output, "[address {address}>").expect("report");
                    held.push((listener.accept().expect("connection"), listener));
                    writeln!(output, "[accepted]").expect("report");
                }
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).expect("end of input");
                drop(held);
            }
            "folders" => {
                let system = system_directory().expect("system folder");
                let windows = windows_directory().expect("host folder");
                let named = std::env::var("SystemRoot").expect("variable");
                writeln!(output, "[system {}|", system.display()).expect("report");
                writeln!(output, "[windows {}|", windows.display()).expect("report");
                writeln!(output, "[named {named}|").expect("report");
                writeln!(output, "[done]").expect("report");
            }
            "program-folder" => {
                let programs = program_files_directory().expect("program folder");
                writeln!(output, "[programs {}|", programs.display()).expect("report");
                let named = std::env::var("ProgramFiles").expect("variable");
                writeln!(output, "[named {named}|").expect("report");
                writeln!(output, "[done]").expect("report");
            }
            "sleep" => std::thread::sleep(PATIENCE * 4),
            "lowered" => lowered_role(),
            "exit" => exit_with_code(FULL_CODE),
            unknown => panic!("unknown role {unknown}"),
        }
    }

    /// The starter ends while the watch is open and before a second one opens. A watch
    /// that only looked up the number would still find the held record of the starter.
    /// ´test:unit:parent-watch-turns-lost-when-the-starter-ends´
    #[test]
    fn parent_watch_turns_lost_when_the_starter_ends() {
        let mut unit = start_role("starter", None);
        let mut output = unit.stdout.take().expect("piped output");
        let report = read_until(&mut output, "[reported]");
        assert!(report.contains("[early Ok(Ok(false))]"), "{report}");
        drop(unit.stdin.take());
        read_until(&mut output, "[lost]");
        assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
    }

    /// ´test:unit:parent-rule-needs-the-number-and-the-age´
    #[test]
    fn parent_rule_needs_the_number_and_the_age() {
        let at = ProcessStamp::from_raw;
        let child = Origin {
            stamp: at(100),
            parent_id: 44,
        };
        assert!(child.is_child_of(44, at(90)));
        assert!(child.is_child_of(44, at(100)));
        // The number alone would call a younger holder the parent.
        assert!(!child.is_child_of(44, at(101)));
        // The age alone would admit a candidate that another process started.
        assert!(!child.is_child_of(48, at(90)));
        // The named weakness: a clock set back by 50 between the two starts makes the
        // parent look younger, and one set back later makes a new holder look older.
        let after_step = Origin {
            stamp: at(100 - 50),
            ..child
        };
        assert!(!after_step.is_child_of(44, at(90)));
        assert!(child.is_child_of(44, at(120 - 50)));
    }

    /// The younger process is live and has the number, as after a reuse of the number.
    /// ´test:unit:younger-holder-of-the-number-is-not-opened-as-parent´
    #[test]
    fn younger_holder_of_the_number_is_not_opened_as_parent() {
        let younger = sleeper();
        let process = open_process("probe", younger.process_id()).expect("held process");
        let started = Origin::read("probe", process.as_handle()).expect("child");
        assert!(open_parent("probe", started).expect("parent").is_some());

        let own = Origin {
            parent_id: younger.process_id(),
            ..Origin::read("probe", own_process()).expect("this process")
        };
        assert!(open_live("probe", own.parent_id).expect("holder").is_some());
        assert!(open_parent("probe", own).expect("no parent").is_none());
    }

    /// ´test:unit:descent-drops-what-the-list-attributes-wrongly´
    #[test]
    fn descent_drops_what_the_list_attributes_wrongly() {
        let own = std::process::id();
        let children = [sleeper(), sleeper()];
        let [first, second] = children.each_ref().map(Unit::process_id);
        let [first_stamp, second_stamp] = [first, second].map(live_stamp);
        let below = |id: u32, stamp: ProcessStamp, listed: &[(u32, u32)]| {
            let process = open_process("probe", id).expect("held process");
            descend("probe", (id, stamp, process), listed).expect("descent")
        };
        assert_eq!(
            below(own, live_stamp(own), &[(first, own), (second, own)]),
            [(first, first_stamp), (second, second_stamp)]
        );

        // The second process is no child of the first, though its age would allow it.
        assert!(first_stamp.as_raw() <= second_stamp.as_raw());
        assert_eq!(below(first, first_stamp, &[(second, first)]), []);
        // The number is right, but its holder is younger than the listed child.
        let reused = ProcessStamp::from_raw(first_stamp.as_raw() + 1);
        assert_eq!(below(own, reused, &[(first, own)]), []);
    }

    /// The host adds processes of its own, such as a console host, to the chain.
    /// ´test:unit:descendants-name-every-link-of-a-chain´
    #[test]
    fn descendants_name_every_link_of_a_chain() {
        let mut unit = start_role("chain", None);
        let mut output = unit.stdout.take().expect("piped output");
        let report = read_until(&mut output, "[ready]");
        let chain = report
            .split("[process ")
            .skip(1)
            .map(|rest| rest.split(']').next().expect("number"))
            .map(|number| number.parse::<u32>().expect("number"))
            .map(|id| (id, live_stamp(id)))
            .collect::<Vec<_>>();
        let [first, middle, last] = chain[..] else {
            panic!("three links, not {chain:?}");
        };
        assert_eq!(first, (unit.process_id(), unit.stamp()));

        let below = descendants(first.0, first.1).expect("below the first");
        assert!(
            below.contains(&middle) && below.contains(&last),
            "{below:?}"
        );
        assert!(!below.contains(&first), "{below:?}");
        assert!(!below.contains(&(std::process::id(), live_stamp(std::process::id()))));
        let below = descendants(middle.0, middle.1).expect("below the middle");
        assert!(
            below.contains(&last) && !below.contains(&first),
            "{below:?}"
        );

        let reused = ProcessStamp::from_raw(first.1.as_raw() + 1);
        assert!(descendants(first.0, reused).is_err());
        assert!(unit.end(1, PATIENCE).expect("end"));
        assert!(descendants(first.0, first.1).is_err());
    }

    /// ´test:unit:connections-are-counted-and-listeners-are-not´
    #[test]
    fn connections_are_counted_and_listeners_are_not() {
        let mut unit = start_role("listen", None);
        let mut output = unit.stdout.take().expect("piped output");
        let process = (unit.process_id(), unit.stamp());
        let mut clients = Vec::new();
        for connected in 0..2 {
            read_until(&mut output, "[address ");
            let address = read_until(&mut output, ">");
            assert_eq!(
                established_connections(&[process]).expect("listening"),
                connected
            );
            clients.push(TcpStream::connect(address.trim_end_matches('>')).expect("client"));
            read_until(&mut output, "[accepted]");
            assert_eq!(
                established_connections(&[process]).expect("connected"),
                connected + 1
            );
        }
        assert!(has_connection(&unit).expect("connection"));
        drop(clients);
        assert_eq!(established_connections(&[]).expect("no process"), 0);
        let reused = ProcessStamp::from_raw(process.1.as_raw() + 1);
        assert!(established_connections(&[process, (process.0, reused)]).is_err());
        assert!(unit.end(1, PATIENCE).expect("end"));
        assert!(established_connections(&[process]).is_err());
    }

    /// The variable names another folder in the child, so a reader of the environment
    /// would answer with that one.
    /// ´test:unit:system-folders-ignore-the-environment´
    #[test]
    fn system_folders_ignore_the_environment() {
        let system = system_directory().expect("system folder");
        let windows = windows_directory().expect("host folder");
        assert!(system.join("cmd.exe").is_file());
        let below = windows.join("System32");
        assert!(below.as_os_str().eq_ignore_ascii_case(&system));

        let other = tempfile::tempdir().expect("other folder");
        let changed = ("SystemRoot", other.path().as_os_str().to_owned());
        let mut unit = start_role("folders", Some(changed));
        let mut output = unit.stdout.take().expect("piped output");
        let report = read_until(&mut output, "[done]");
        for (name, folder) in [
            ("system", system.as_path()),
            ("windows", windows.as_path()),
            ("named", other.path()),
        ] {
            let line = format!("[{name} {}|", folder.display());
            assert!(report.contains(&line), "{line} in {report}");
        }
        assert_ne!(windows, other.path());
    }

    /// Every variable that names the folder or a part of its place leads elsewhere in the
    /// child.
    /// ´test:unit:forged-variables-do-not-move-the-program-folder´
    #[test]
    fn forged_variables_do_not_move_the_program_folder() {
        let programs = program_files_directory().expect("program folder");
        assert!(programs.is_absolute() && programs.is_dir());

        let other = tempfile::tempdir().expect("other folder");
        // The forged places exist, so a reader of the environment would get an answer.
        std::fs::create_dir(other.path().join("Program Files")).expect("forged folder");
        let forged = [
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "SystemDrive",
            "SystemRoot",
            "windir",
        ];
        let mut record = role("program-folder");
        record
            .environment
            .retain(|(name, _)| !forged.iter().any(|own| name == own));
        record
            .environment
            .extend(forged.map(|name| (name.into(), other.path().into())));
        record.stdout = Stream::Pipe;
        let mut unit = spawn(record).expect("unit");
        let mut output = unit.stdout.take().expect("piped output");
        let report = read_until(&mut output, "[done]");
        for (name, folder) in [("programs", programs.as_path()), ("named", other.path())] {
            let line = format!("[{name} {}|", folder.display());
            assert!(report.contains(&line), "{line} in {report}");
        }
    }

    /// ´test:unit:folder-query-grows-its-buffer-once´
    #[test]
    fn folder_query_grows_its_buffer_once() {
        let long = |units: &mut [u16]| {
            if units.len() < 301 {
                return 301;
            }
            units[..300].fill(u16::from(b'a'));
            300
        };
        let path = host_directory("probe", long).expect("long path");
        assert_eq!(path.as_os_str().len(), 300);
        // A host that keeps asking for more gets no endless loop and no cut path.
        let growing = |units: &mut [u16]| u32::try_from(units.len()).expect("size") + 1;
        assert!(host_directory("probe", growing).is_err());
        assert!(host_directory("probe", |_| 0).is_err());
    }

    /// ´test:unit:full-exit-code-reaches-the-starter´
    #[test]
    fn full_exit_code_reaches_the_starter() {
        let unit = start_role("exit", None);
        assert_eq!(
            unit.wait(Some(PATIENCE)).expect("wait"),
            Wait::Exited(FULL_CODE)
        );
    }

    /// A direct child of this process that stays until its unit ends. The standard library
    /// would hand it the pipes of every start that another test makes at that moment.
    fn sleeper() -> Unit {
        spawn(role("sleep")).expect("sleeping child")
    }

    /// The child's handle stays open after its end, so the host still opens the
    /// identifier. Without the signal check the ended child would read as live.
    /// ´test:unit:ended-process-with-open-handle-is-dead´
    #[test]
    fn ended_process_with_open_handle_is_dead() {
        let child = sleeper();
        let process_id = child.process_id();
        let first = process_identity(process_id);
        assert!(matches!(first, ProcessState::Live(_)), "{first:?}");
        assert_eq!(process_identity(process_id), first);
        assert!(child.end(1, PATIENCE).expect("ended child"));
        assert_eq!(process_identity(process_id), ProcessState::Dead);
    }

    /// The host opens this process for the neighbouring identifier as well.
    /// ´test:unit:neighbouring-identifier-is-not-this-process´
    #[test]
    fn neighbouring_identifier_is_not_this_process() {
        let own = std::process::id();
        assert!(matches!(process_identity(own), ProcessState::Live(_)));
        assert_eq!(process_identity(own + 1), ProcessState::Dead);
        assert_eq!(process_identity(0), ProcessState::Dead);
    }

    /// ´test:unit:stamps-separate-processes-and-survive-a-record´
    #[test]
    fn stamps_separate_processes_and_survive_a_record() {
        let child = sleeper();
        let ProcessState::Live(own) = process_identity(std::process::id()) else {
            panic!("this process is live");
        };
        let ProcessState::Live(other) = process_identity(child.process_id()) else {
            panic!("the child is live");
        };
        assert!(own.as_raw() < other.as_raw());
        assert_eq!(ProcessStamp::from_raw(own.as_raw()), own);
    }

    /// ´test:unit:refused-observation-is-never-death´
    #[test]
    fn refused_observation_is_never_death() {
        for code in [ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_MEMORY] {
            let state = unopened(&SystemError::from_win32("probe", code));
            assert!(
                matches!(&state, ProcessState::Unknown(cause) if cause.starts_with("probe failed: ")),
                "{state:?}"
            );
        }
        assert_eq!(
            unopened(&SystemError::from_win32("probe", ERROR_INVALID_PARAMETER)),
            ProcessState::Dead
        );
        // The host's system process exists on every host and can refuse the open.
        assert_ne!(process_identity(4), ProcessState::Dead);
    }

    fn entry(processes: &[ListedProcess], process_id: u32) -> &ListedProcess {
        let mut found = processes.iter().filter(|one| one.process_id == process_id);
        let entry = found.next().expect("listed process");
        assert!(found.next().is_none(), "one entry for each process");
        entry
    }

    /// ´test:unit:process-list-carries-command-line-and-stamp´
    #[test]
    fn process_list_carries_command_line_and_stamp() {
        // The last argument brings the line near the host's limit. The child takes all four
        // for names of further tests, of which none exists.
        let long = "x".repeat(30_000);
        let mut record = role("sleep");
        let further = ["", "zwei W\u{f6}rter", "a\"b", &long];
        record.arguments.extend(further.map(OsString::from));
        let child = spawn(record).expect("sleeping child");
        let id = child.process_id();
        let processes = all_processes().expect("list");
        let listed = entry(&processes, id);
        assert_eq!(listed.stamp, Some(live_stamp(id)));
        let CommandLine::Known(line) = &listed.command_line else {
            panic!("own child: {:?}", listed.command_line);
        };
        let line = line.to_str().expect("text");
        for part in [r#" "" "#, "\"zwei W\u{f6}rter\"", r#"a\"b"#, &long] {
            assert!(line.contains(part), "{part}");
        }
        let own = entry(&processes, std::process::id());
        assert!(matches!(own.command_line, CommandLine::Known(_)));

        // The open handle of the child keeps its number from passing on.
        assert!(child.end(1, PATIENCE).expect("ended child"));
        let processes = all_processes().expect("list");
        assert!(processes.iter().all(|one| one.process_id != id));
    }

    /// The host's system process is protected and has no command line.
    /// ´test:unit:unreadable-command-line-is-unknown-and-never-empty´
    #[test]
    fn unreadable_command_line_is_unknown_and_never_empty() {
        let processes = all_processes().expect("list");
        let system = entry(&processes, 4);
        assert!(matches!(&system.command_line, CommandLine::Unknown(cause) if !cause.is_empty()));
        assert!(processes.iter().all(|one| match &one.command_line {
            CommandLine::Known(line) => !line.is_empty() && one.stamp.is_some(),
            CommandLine::Unknown(_) => true,
        }));

        let refused = SystemError::from_win32("probe", ERROR_ACCESS_DENIED);
        let protected = listed("probe", 44, Err(refused)).expect("a refusal keeps the entry");
        assert_eq!(protected.stamp, None);
        assert!(matches!(
            &protected.command_line,
            CommandLine::Unknown(cause) if cause.starts_with("probe failed: ")
        ));
        assert_eq!(listed("probe", 44, Ok(None)), None);
    }

    /// ´test:unit:recorded-process-movement-needs-its-stamp´
    #[test]
    fn recorded_process_movement_needs_its_stamp() {
        let own = std::process::id();
        let ProcessState::Live(stamp) = process_identity(own) else {
            panic!("this process is live");
        };
        let before = process_io_movement(own, stamp).expect("first count");
        let mut file = tempfile::tempfile().expect("scratch file");
        std::io::Write::write_all(&mut file, &[7; 4096]).expect("write");
        let after = process_io_movement(own, stamp).expect("second count");
        assert!(after >= before + 4096, "{before} to {after}");
        let reused = ProcessStamp::from_raw(stamp.as_raw() + 1);
        assert!(process_io_movement(own, reused).is_err());
    }

    /// ´test:unit:ended-unit-keeps-movement-and-has-no-connection´
    #[test]
    fn ended_unit_keeps_movement_and_has_no_connection() {
        let program = std::env::current_exe().expect("test program");
        let directory = program.parent().expect("program directory").to_owned();
        let mut unit = spawn(StartRecord {
            program,
            arguments: vec!["--list".into()],
            environment: std::env::vars_os().collect(),
            directory,
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Pipe,
            stderr: Stream::Null,
            priority: Priority::BelowNormal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        })
        .expect("unit");
        let mut listing = Vec::new();
        let mut output = unit.stdout.take().expect("piped output");
        output.read_to_end(&mut listing).expect("listing");
        assert_eq!(
            unit.wait(Some(Duration::from_secs(60))).expect("wait"),
            Wait::Exited(0)
        );
        let written = u64::try_from(listing.len()).expect("listing length");
        assert!(written > 0);
        assert!(io_movement(&unit).expect("movement") >= written);
        assert!(!has_connection(&unit).expect("connections"));
    }

    /// ´test:unit:connection-table-finds-owner-in-both-families´
    #[test]
    fn connection_table_finds_owner_in_both_families() {
        for form in [ROW_V4, ROW_V6] {
            let mut row = vec![0; form.words];
            row[form.state] = 5;
            row[form.owner] = 44;
            let mut table = vec![1];
            table.extend(&row);
            assert_eq!(established(&table, form, &[40, 44]), Some(1));
            assert_eq!(established(&table, form, &[40]), Some(0));
            assert_eq!(established(&table, form, &[]), Some(0));
            // A closing connection of the same owner is no connection.
            table[1 + form.state] = 8;
            assert_eq!(established(&table, form, &[44]), Some(0));
            // A row past the count is spare buffer, a missing row is an error.
            table[0] = 0;
            assert_eq!(established(&table, form, &[44]), Some(0));
            table[0] = 2;
            assert_eq!(established(&table, form, &[44]), None);
            assert_eq!(established(&[], form, &[44]), None);
        }
    }

    /// ´test:unit:host-table-attributes-loopback-connection´
    #[test]
    fn host_table_attributes_loopback_connection() {
        let child = sleeper();
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(address).expect("loopback listener");
            let client = TcpStream::connect(listener.local_addr().expect("address"));
            let _client = client.expect("client");
            let _server = listener.accept().expect("server");
            assert!(connections("probe", &[std::process::id()]).expect("tables") > 0);
            assert_eq!(
                connections("probe", &[child.process_id()]).expect("tables"),
                0
            );
        }
    }

    /// ´test:unit:scheduling-classes-reduce-to-two´
    #[test]
    fn scheduling_classes_reduce_to_two() {
        for (class, expected) in [
            (IDLE_PRIORITY_CLASS, Priority::BelowNormal),
            (BELOW_NORMAL_PRIORITY_CLASS, Priority::BelowNormal),
            (NORMAL_PRIORITY_CLASS, Priority::Normal),
            (HIGH_PRIORITY_CLASS, Priority::Normal),
        ] {
            assert_eq!(from_class(class), expected);
        }
    }

    /// Lower the class of this process and read the class of a child that takes it over.
    #[allow(unsafe_code)]
    fn lowered_role() {
        assert_eq!(priority().expect("class"), Priority::Normal);
        lower_priority().expect("lower class");
        assert_eq!(priority().expect("class"), Priority::BelowNormal);
        lower_priority().expect("a repeated request keeps the class");
        // The unit of the test ends the child.
        let child = start_below("sleep");
        // SAFETY: the child value keeps its process handle open for the call.
        let class = unsafe { GetPriorityClass(child.as_raw_handle()) };
        assert_eq!(from_class(class), Priority::BelowNormal);
        assert_ne!(class, 0);
    }

    /// A process of its own is lowered, because no operation lifts it again and the other
    /// tests of this program have time limits.
    /// ´test:unit:lowered-class-reaches-child´
    #[test]
    fn lowered_class_reaches_child() {
        let unit = start_role("lowered", None);
        assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
    }

    /// ´test:unit:random-bytes-fill-and-differ´
    #[test]
    fn random_bytes_fill_and_differ() {
        let first = random_bytes::<32>().expect("first");
        assert_ne!(first, random_bytes::<32>().expect("second"));
        assert_ne!(first[16..], [0; 16]);
    }
}
