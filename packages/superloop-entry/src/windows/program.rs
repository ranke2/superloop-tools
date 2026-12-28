//! Start of the entered program inside a kill unit.

use super::directory::attribute_tag_of;
use super::handle::{adopt, last_error};
use super::job::Job;
use super::wide;
use crate::command_line::{command_line, environment_block};
use crate::refusal::{Refusal, Word};
use crate::wire::Launch;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    APPMODEL_ERROR_NO_PACKAGE, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle,
    ERROR_DIRECTORY, ERROR_INSUFFICIENT_BUFFER, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::Storage::Packaging::Appx::GetPackageFullName;
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, GetConsoleProcessList, GetStdHandle, STD_ERROR_HANDLE,
    STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcess, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, PROCESS_ACCESS_RIGHTS, PROCESS_INFORMATION,
    QueryFullProcessImageNameW, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::core::BOOL;

/// The answer of the system when the job of a package cannot take the new process,
/// because the process is in the kill unit and others of the package are not.
const PACKAGE_JOB_DENIED: u32 = 0xC007_0005;

/// Pause between two looks at the kill unit of an awaited program.
const LOOK_PAUSE: Duration = Duration::from_millis(50);

/// Standard streams of the program; an absent one is the null device.
#[derive(Debug)]
pub struct ProgramStreams {
    /// Standard input.
    pub stdin: Option<OwnedHandle>,
    /// Standard output.
    pub stdout: Option<OwnedHandle>,
    /// Standard error.
    pub stderr: Option<OwnedHandle>,
}

impl ProgramStreams {
    /// Duplicates of the streams of this process.
    ///
    /// # Errors
    /// Returns `handle-duplicate-failed` with the system value.
    pub fn of_this_process() -> Result<Self, Refusal> {
        Ok(Self {
            stdin: own_stream(STD_INPUT_HANDLE)?,
            stdout: own_stream(STD_OUTPUT_HANDLE)?,
            stderr: own_stream(STD_ERROR_HANDLE)?,
        })
    }
}

/// Duplicate one standard stream; a process without that stream has `None`.
fn own_stream(stream: STD_HANDLE) -> Result<Option<OwnedHandle>, Refusal> {
    // SAFETY: The call reads a value of this process.
    #[allow(unsafe_code)]
    let raw = unsafe { GetStdHandle(stream) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Ok(None);
    }
    // SAFETY: The source stays open.
    #[allow(unsafe_code)]
    unsafe { duplicate(raw, false, false) }.map(Some)
}

/// Running program and the kill unit around it. Dropping it ends the tree and waits as
/// [`Job`] describes.
#[derive(Debug)]
pub struct Program {
    pub(super) process: OwnedHandle,
    pub(super) job: Job,
}

impl AsHandle for Program {
    /// The process, for waiting.
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }
}

impl Program {
    /// The kill unit.
    #[must_use]
    pub const fn job(&self) -> &Job {
        &self.job
    }

    /// Wait for the process and return its full exit value; `None` at the limit.
    ///
    /// Meanwhile the kill unit looks at its processes, so that [`Job::wait_empty`] also
    /// awaits those that the program ends in jobs of its own. A zero limit looks once.
    ///
    /// # Errors
    /// Returns `internal` or `job-failed` with the system value.
    pub fn wait(&self, limit: Option<Duration>) -> Result<Option<u32>, Refusal> {
        let start = Instant::now();
        loop {
            self.job.look()?;
            let left = limit.map(|limit| limit.saturating_sub(start.elapsed()));
            let step = left.map_or(LOOK_PAUSE, |left| left.min(LOOK_PAUSE));
            if has_ended_within(self.process.as_handle(), step)? {
                // The value is read only after the end, so 259 is a value like any other.
                return exit_value(self.process.as_handle()).map(Some);
            }
            if left.is_some_and(|left| left <= step) {
                return Ok(None);
            }
        }
    }

    /// Wait for the program and end what it left. The second value is `job-failed` when
    /// a process seen in the kill unit has not ended within `limit` after that.
    ///
    /// # Errors
    /// Returns the refusal of [`Program::wait`].
    pub fn finish(&self, limit: Duration) -> Result<(u32, Result<(), Refusal>), Refusal> {
        let code = self.wait(None)?.ok_or(Word::Internal)?;
        let ended = self
            .job
            .end_and_wait(code, limit)
            .and_then(|empty| empty.then_some(()).ok_or(OUTLIVED));
        Ok((code, ended))
    }
}

/// Refusal of an entry whose processes did not end.
pub(super) const OUTLIVED: Refusal = Refusal::with_detail(
    Word::JobFailed,
    "a process of the entry outlived its forced end",
);

/// Whether the process ends within `limit`, which is rounded up to milliseconds.
fn has_ended_within(process: BorrowedHandle<'_>, limit: Duration) -> Result<bool, Refusal> {
    let milliseconds = u32::try_from(limit.as_nanos().div_ceil(1_000_000))
        .map_or(INFINITE - 1, |value| value.min(INFINITE - 1));
    // SAFETY: The process handle stays open during the wait.
    #[allow(unsafe_code)]
    let outcome = unsafe { WaitForSingleObject(process.as_raw_handle(), milliseconds) };
    match outcome {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(last_error(Word::Internal)),
    }
}

/// Exit value of an ended process.
fn exit_value(process: BorrowedHandle<'_>) -> Result<u32, Refusal> {
    let mut code = 0;
    // SAFETY: The handle is open and `code` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(code)
}

/// Start `launch` in a new kill unit, named when `job_name` is given.
///
/// The program path is the application name of the call. Only the three streams
/// are inherited, by an explicit list. The process joins the job at creation and
/// shares console and control group with this process, so Ctrl+C reaches it.
/// Without a console here the program gets one without a window.
///
/// A program from an app package is refused before its first instruction. The system
/// keeps all processes of a package in one job of the package, so a kill unit around
/// one of them would either fail or take in processes that others start.
///
/// # Errors
/// Returns `command-line`, `environment-rejected`, `directory-unavailable`,
/// `handle-duplicate-failed`, `job-failed`, `program-packaged` or
/// `program-start-failed`.
pub fn spawn(
    launch: &Launch,
    streams: ProgramStreams,
    job_name: Option<&str>,
) -> Result<Program, Refusal> {
    if !is_direct_program(Path::new(&launch.program)) {
        return Err(Refusal::with_detail(
            Word::ProgramStartFailed,
            Word::ProgramRejected.detail(),
        ));
    }
    if is_alias(Path::new(&launch.program)) {
        return Err(Word::ProgramPackaged.into());
    }
    let program = wide::terminated(&launch.program)?;
    let mut line = command_line(&launch.program, &launch.arguments)?;
    let environment = environment_block(&launch.environment)?;
    let directory = working_directory(Path::new(&launch.directory))?;
    let job = job_name.map_or_else(Job::new, Job::named)?;

    let stdin = inheritable(streams.stdin, true)?;
    let stdout = inheritable(streams.stdout, false)?;
    let stderr = inheritable(streams.stderr, false)?;
    let passed = [&stdin, &stdout, &stderr].map(AsRawHandle::as_raw_handle);
    let jobs = [job.as_handle().as_raw_handle()];
    let mut attributes = AttributeList::new(Word::ProgramStartFailed)?;
    attributes.join(&jobs)?;
    attributes.inherit(&passed)?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = record_size::<STARTUPINFOEXW>();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = passed;
    startup.lpAttributeList = attributes.as_ptr();
    let console = if has_console() { 0 } else { CREATE_NO_WINDOW };
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: The texts end with a NUL and the line is writable; the environment is a
    // wide block with both closing NULs; the startup record has the extended form its
    // size and flag name; the attribute list and its values live through the call.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            console | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            (&raw const startup).cast(),
            &raw mut created,
        )
    };
    if done == 0 {
        let refusal = last_error(Word::ProgramStartFailed);
        return Err(match refusal.os {
            Some(code @ ERROR_DIRECTORY) => Refusal::with_os(Word::DirectoryUnavailable, code),
            Some(PACKAGE_JOB_DENIED) => Word::ProgramPackaged.into(),
            _ => refusal,
        });
    }
    // SAFETY: The successful call filled the record for this function alone.
    #[allow(unsafe_code)]
    let (process, thread) = unsafe {
        (
            adopt(created.hProcess, Word::ProgramStartFailed)?,
            adopt(created.hThread, Word::ProgramStartFailed)?,
        )
    };
    // From here on an early return drops the job, which ends the program and waits.
    if is_packaged(process.as_handle())? {
        return Err(Word::ProgramPackaged.into());
    }
    resume(thread.as_handle())?;
    Ok(Program { process, job })
}

/// Whether the path names an app execution alias. One that cannot be opened counts as
/// none, and the start names the reason.
fn is_alias(program: &Path) -> bool {
    let file = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(program);
    file.is_ok_and(|file| {
        attribute_tag_of(file.as_handle())
            .is_ok_and(|found| found.ReparseTag == IO_REPARSE_TAG_APPEXECLINK)
    })
}

/// Whether the process carries the identity of an app package.
fn is_packaged(process: BorrowedHandle<'_>) -> Result<bool, Refusal> {
    let mut units = 0;
    // SAFETY: The handle is open, and a zero length asks for the size alone.
    #[allow(unsafe_code)]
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
        code => Err(Refusal::with_os(Word::ProgramStartFailed, code)),
    }
}

/// Let the suspended first thread run.
fn resume(thread: BorrowedHandle<'_>) -> Result<(), Refusal> {
    // SAFETY: The handle is open and the call touches no memory.
    #[allow(unsafe_code)]
    let count = unsafe { ResumeThread(thread.as_raw_handle()) };
    if count == u32::MAX {
        return Err(last_error(Word::ProgramStartFailed));
    }
    Ok(())
}

/// Whether process creation starts the file itself. A batch file would pass its
/// arguments through a command interpreter with other quoting rules.
fn is_direct_program(program: &Path) -> bool {
    program.is_absolute()
        && program.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("exe") || extension.eq_ignore_ascii_case("com")
        })
}

/// Check the folder with the rights of this process, so that its absence has its
/// own word.
fn working_directory(directory: &Path) -> Result<Vec<u16>, Refusal> {
    if !directory.is_absolute() {
        return Err(Word::DirectoryUnavailable.into());
    }
    let found = std::fs::metadata(directory)
        .map_err(|error| io_refusal(Word::DirectoryUnavailable, &error))?;
    if !found.is_dir() {
        return Err(Refusal::with_os(
            Word::DirectoryUnavailable,
            ERROR_DIRECTORY,
        ));
    }
    wide::terminated(directory)
}

/// Inheritable duplicate of a stream; the given handle closes.
fn inheritable(stream: Option<OwnedHandle>, input: bool) -> Result<OwnedHandle, Refusal> {
    let source = match stream {
        Some(stream) => stream,
        None => OpenOptions::new()
            .read(input)
            .write(!input)
            .open(r"\\.\NUL")
            .map_err(|error| io_refusal(Word::HandleDuplicateFailed, &error))?
            .into(),
    };
    // SAFETY: `source` keeps its owner.
    #[allow(unsafe_code)]
    unsafe {
        duplicate(source.as_raw_handle(), true, false)
    }
}

/// Duplicate a handle value of this process with the same rights. The system
/// refuses a value that names no open handle.
///
/// # Safety
/// With `close_source` the value has no owner in this process.
///
/// # Errors
/// Returns `handle-duplicate-failed` with the system value.
#[allow(unsafe_code)]
pub(super) unsafe fn duplicate(
    source: HANDLE,
    inherit: bool,
    close_source: bool,
) -> Result<OwnedHandle, Refusal> {
    let close = if close_source {
        DUPLICATE_CLOSE_SOURCE
    } else {
        0
    };
    let process = this_process().as_raw_handle();
    let mut target: HANDLE = std::ptr::null_mut();
    // SAFETY: Both process values name this process, the system checks the source,
    // and `target` receives one handle. The caller vouches for closing the source.
    let done = unsafe {
        DuplicateHandle(
            process,
            source,
            process,
            &raw mut target,
            0,
            inherit.into(),
            DUPLICATE_SAME_ACCESS | close,
        )
    };
    if done == 0 {
        return Err(last_error(Word::HandleDuplicateFailed));
    }
    // SAFETY: The successful call created the handle for this function.
    unsafe { adopt(target, Word::HandleDuplicateFailed) }
}

/// Pseudo handle of this process, which needs no closing.
pub(super) fn this_process() -> BorrowedHandle<'static> {
    // SAFETY: The value is a constant that is valid for the life of the process.
    #[allow(unsafe_code)]
    unsafe {
        BorrowedHandle::borrow_raw(GetCurrentProcess())
    }
}

/// Own the process of a finished creation and close its thread handle.
///
/// # Safety
/// `created` comes from a successful creation and its handles have no other owner.
///
/// # Errors
/// Returns `word` when the system reported no handles.
#[allow(unsafe_code)]
pub(super) unsafe fn created_process(
    created: &PROCESS_INFORMATION,
    word: Word,
) -> Result<OwnedHandle, Refusal> {
    // SAFETY: The caller passes both handles on.
    let (process, thread) =
        unsafe { (adopt(created.hProcess, word), adopt(created.hThread, word)) };
    drop(thread?);
    process
}

/// Open the process `process_id`, not inheritable.
///
/// # Errors
/// Returns `word` with the system value.
pub(super) fn open_process(
    process_id: u32,
    access: PROCESS_ACCESS_RIGHTS,
    word: Word,
) -> Result<OwnedHandle, Refusal> {
    // SAFETY: The call takes values only.
    #[allow(unsafe_code)]
    let raw = unsafe { OpenProcess(access, 0, process_id) };
    // SAFETY: The call returned null or an open handle without another owner.
    #[allow(unsafe_code)]
    unsafe {
        adopt(raw, word)
    }
}

/// Program file of a process.
pub(super) fn image_of(process: BorrowedHandle<'_>) -> Result<OsString, Refusal> {
    let mut units = vec![0_u16; 32 * 1024];
    let mut length = u32::try_from(units.len()).map_err(|_| Refusal::from(Word::Internal))?;
    // SAFETY: The handle is open; `length` names the units of the writable buffer and
    // receives the number that was written. 0 asks for the form of the Win32 layer.
    #[allow(unsafe_code)]
    let done = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            0,
            units.as_mut_ptr(),
            &raw mut length,
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    let text = units.get(..length as usize).ok_or(Word::Internal)?;
    Ok(OsString::from_wide(text))
}

/// Size of a record for the system interface.
#[expect(
    clippy::cast_possible_truncation,
    reason = "records of the system interface are far smaller than 4 GiB"
)]
pub(super) const fn record_size<T>() -> u32 {
    size_of::<T>() as u32
}

/// Refusal with the system value of an operation of the standard library.
pub(super) fn io_refusal(word: Word, error: &io::Error) -> Refusal {
    Refusal {
        os: error.raw_os_error().map(i32::cast_unsigned),
        ..word.into()
    }
}

/// Attribute list of one process creation. It stores pointers to its values, which
/// the lifetime keeps in place.
pub(super) struct AttributeList<'a> {
    buffer: Vec<usize>,
    values: PhantomData<&'a [HANDLE]>,
}

impl<'a> AttributeList<'a> {
    const CAPACITY: u32 = 3;

    /// Prepare an empty list.
    ///
    /// # Errors
    /// Returns `word` with the system value.
    pub(super) fn new(word: Word) -> Result<Self, Refusal> {
        let mut bytes = 0;
        // SAFETY: A null list asks for the size only, which `bytes` receives.
        #[allow(unsafe_code)]
        let sized = unsafe {
            InitializeProcThreadAttributeList(
                std::ptr::null_mut(),
                Self::CAPACITY,
                0,
                &raw mut bytes,
            )
        };
        if sized == 0 {
            let refusal = last_error(word);
            if refusal.os != Some(ERROR_INSUFFICIENT_BUFFER) {
                return Err(refusal);
            }
        }
        let mut buffer = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: The aligned buffer has at least the size that the system named.
        #[allow(unsafe_code)]
        let done = unsafe {
            InitializeProcThreadAttributeList(
                buffer.as_mut_ptr().cast(),
                Self::CAPACITY,
                0,
                &raw mut bytes,
            )
        };
        if done == 0 {
            return Err(last_error(word));
        }
        Ok(Self {
            buffer,
            values: PhantomData,
        })
    }

    /// Put the process into `jobs` at its creation.
    ///
    /// # Errors
    /// Returns `job-failed` with the system value.
    pub(super) fn join(&mut self, jobs: &'a [HANDLE]) -> Result<(), Refusal> {
        self.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs, Word::JobFailed)
    }

    /// Make the one process in `parent` the parent, whose handles are inherited.
    /// Only a measurement does this.
    ///
    /// # Errors
    /// Returns `program-start-failed` with the system value.
    pub(super) fn below(&mut self, parent: &'a [HANDLE; 1]) -> Result<(), Refusal> {
        self.set(
            PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
            parent,
            Word::ProgramStartFailed,
        )
    }

    /// Let the process inherit exactly `handles`.
    ///
    /// # Errors
    /// Returns `handle-duplicate-failed` with the system value.
    pub(super) fn inherit(&mut self, handles: &'a [HANDLE]) -> Result<(), Refusal> {
        self.set(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles,
            Word::HandleDuplicateFailed,
        )
    }

    /// Set an attribute whose value is an array of handles.
    fn set(&mut self, attribute: u32, value: &'a [HANDLE], word: Word) -> Result<(), Refusal> {
        // SAFETY: The list is initialized, every attribute takes an array of handles of
        // the given size, and the borrow keeps the array in place for the list. The
        // last two arguments are reserved.
        #[allow(unsafe_code)]
        let done = unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute as usize,
                value.as_ptr().cast(),
                size_of_val(value),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if done == 0 {
            return Err(last_error(word));
        }
        Ok(())
    }

    /// Pointer for the startup record, valid while this value lives.
    pub(super) const fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList<'_> {
    fn drop(&mut self) {
        // SAFETY: `new` initialized the list and nothing else deletes it.
        #[allow(unsafe_code)]
        unsafe {
            DeleteProcThreadAttributeList(self.as_ptr());
        }
    }
}

/// Whether this process is attached to a console, visible or not.
fn has_console() -> bool {
    let mut first = 0;
    // SAFETY: The buffer holds the one entry that the count names. The call returns
    // zero without a console.
    #[allow(unsafe_code)]
    unsafe {
        GetConsoleProcessList(&raw mut first, 1) != 0
    }
}

/// Swallow Ctrl+C and Ctrl+Break in this process with a handler function, so the
/// setting is not inherited by the program.
///
/// Attaching to a console resets the handlers, so a process attaches first.
///
/// # Errors
/// Returns `internal` with the system value.
pub fn swallow_console_signals() -> Result<(), Refusal> {
    // SAFETY: The handler is a function without state that lives as long as the
    // process.
    #[allow(unsafe_code)]
    let done = unsafe { SetConsoleCtrlHandler(Some(swallow), 1) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// Report Ctrl+C and Ctrl+Break as handled. Closing the console, logging off and
/// shutting down keep their default, which ends the process and with it the tree.
#[allow(unsafe_code)]
unsafe extern "system" fn swallow(event: u32) -> BOOL {
    matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT).into()
}

#[cfg(test)]
mod tests {
    use super::super::job::fixtures::{DESCENDANTS, assert_ended, listed, system_environment};
    use super::{ProgramStreams, spawn};
    use crate::refusal::Word;
    use crate::wire::Launch;
    use std::fs::{File, OpenOptions};
    use std::io::Write as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::os::windows::process::CommandExt as _;
    use std::process::Command;
    use std::time::Duration;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_APPEXECLINK;
    use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

    const PATIENCE: Duration = Duration::from_secs(30);
    /// Names the folder to the child of the test for jobs inside a job.
    const CHILD_FOLDER: &str = "SUPERLOOP_ENTRY_TEST_FOLDER";

    /// The command interpreter with one command, in the system folder.
    fn interpreter(command: &str) -> Launch {
        let root = std::env::var("SystemRoot").expect("system folder");
        let mut environment = system_environment();
        environment.push(("EXAMPLE".to_owned(), "from the request".to_owned()));
        Launch {
            program: format!(r"{root}\System32\cmd.exe"),
            arguments: ["/d", "/c", command].map(str::to_owned).to_vec(),
            directory: root,
            environment,
        }
    }

    const fn no_streams() -> ProgramStreams {
        ProgramStreams {
            stdin: None,
            stdout: None,
            stderr: None,
        }
    }

    /// 259 is also the mark of a running process, and the last value needs 32 bits.
    /// ´test:unit:exit-values-pass-in-full´
    #[test]
    fn exit_values_pass_in_full() {
        for (command, value) in [
            ("exit 0", 0),
            ("exit 259", 259),
            ("exit -1073741510", 0xC000_013A),
        ] {
            let program = spawn(&interpreter(command), no_streams(), None).expect(command);
            assert_eq!(program.wait(Some(PATIENCE)).expect("wait"), Some(value));
        }
    }

    /// ´test:unit:program-gets-the-given-stream-and-environment-only´
    #[test]
    fn program_gets_the_given_stream_and_environment_only() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("output");
        let streams = ProgramStreams {
            stdout: Some(File::create(&path).expect("file").into()),
            ..no_streams()
        };
        let launch = interpreter("echo [%EXAMPLE%][%USERPROFILE%]");
        let program = spawn(&launch, streams, None).expect("start");
        assert_eq!(program.wait(Some(PATIENCE)).expect("wait"), Some(0));
        assert_eq!(
            std::fs::read_to_string(&path).expect("output").trim_end(),
            "[from the request][%USERPROFILE%]"
        );
    }

    /// The program waits for input that never comes until its job ends it.
    /// ´test:unit:ending-the-job-ends-the-program´
    #[test]
    fn ending_the_job_ends_the_program() {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let streams = ProgramStreams {
            stdin: Some(reader.into()),
            ..no_streams()
        };
        let program = spawn(&interpreter("set /p LINE="), streams, None).expect("start");
        let limit = Duration::from_millis(50);
        assert_eq!(program.wait(Some(limit)).expect("wait"), None);
        let process = std::os::windows::io::AsHandle::as_handle(&program);
        assert!(program.job().contains(process).expect("membership"));
        assert!(!program.job().is_empty().expect("count"));
        program.job().end(9).expect("end");
        assert_eq!(program.wait(Some(PATIENCE)).expect("wait"), Some(9));
        assert!(program.job().wait_empty(PATIENCE).expect("count"));
    }

    /// The system takes the processes out of the count before they have ended, so each
    /// round can meet that moment. The removal fails while one still works in the folder.
    ///
    /// ´test:unit:confirmed-end-outlasts-every-process´
    #[test]
    fn confirmed_end_outlasts_every_process() {
        let folder = tempfile::tempdir().expect("folder");
        let work = folder.path().join("work");
        for round in 0..20 {
            for dropped in [false, true] {
                let context = format!("round {round}, dropped: {dropped}");
                std::fs::create_dir(&work).expect("folder");
                let mut launch = interpreter(&format!("{DESCENDANTS} & set /p LINE="));
                work.to_str()
                    .expect("text")
                    .clone_into(&mut launch.directory);
                let (reader, _writer) = std::io::pipe().expect("pipe");
                let streams = ProgramStreams {
                    stdin: Some(reader.into()),
                    ..no_streams()
                };
                let program = spawn(&launch, streams, None).expect("start");
                let processes = listed(program.job(), 4);
                if !dropped {
                    program.job().end(1).expect("end");
                    assert!(program.job().wait_empty(PATIENCE).expect("look"));
                    assert_ended(&processes, &context);
                }
                drop(program);
                assert_ended(&processes, &context);
                std::fs::remove_dir(&work).unwrap_or_else(|error| panic!("{context}: {error}"));
            }
        }
    }

    /// The child of this test runs the same test. It ends a job of its own and then
    /// itself, so the outer list loses the inner processes before the outer job ends. The
    /// caller finishes the program or asks only whether the job is empty.
    ///
    /// ´test:unit:confirmed-end-outlasts-the-jobs-of-the-program´
    #[test]
    fn confirmed_end_outlasts_the_jobs_of_the_program() {
        let until = |path: &std::path::Path| {
            let start = std::time::Instant::now();
            while !path.exists() {
                assert!(start.elapsed() < PATIENCE, "{}", path.display());
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        if let Some(folder) = std::env::var_os(CHILD_FOLDER) {
            let folder = std::path::PathBuf::from(folder);
            let launch = interpreter(&format!(
                "{DESCENDANTS} & start /b /wait ping.exe -n 600 127.0.0.1 >nul"
            ));
            let inner = spawn(&launch, no_streams(), None).expect("start");
            listed(inner.job(), 5);
            std::fs::write(folder.join("ready"), []).expect("ready");
            until(&folder.join("go"));
            inner.job().end(1).expect("end");
            // The drop would wait for the ends, and the harness takes its time.
            super::super::end_process(0);
        }
        for round in 0..120 {
            let by_finish = round < 20;
            let folder = tempfile::tempdir().expect("folder");
            let mut launch = interpreter("");
            let program = std::env::current_exe().expect("test program");
            program
                .to_str()
                .expect("text")
                .clone_into(&mut launch.program);
            launch.arguments = [
                "windows::program::tests::confirmed_end_outlasts_the_jobs_of_the_program",
                "--exact",
            ]
            .map(str::to_owned)
            .to_vec();
            let path = folder.path().to_str().expect("text").to_owned();
            launch.environment.push((CHILD_FOLDER.to_owned(), path));
            let program = spawn(&launch, no_streams(), None).expect("start");
            until(&folder.path().join("ready"));
            let processes = listed(program.job(), 6);
            // This look precedes the end of the inner job.
            if by_finish {
                assert_eq!(program.wait(Some(Duration::ZERO)).expect("wait"), None);
            } else {
                assert!(!program.job().is_empty().expect("look"));
            }
            std::fs::write(folder.path().join("go"), []).expect("go");
            let context = format!("round {round}, by_finish: {by_finish}");
            if by_finish {
                let finished = program.finish(PATIENCE).expect("end");
                assert_ended(&processes, &context);
                assert_eq!(finished, (0, Ok(())));
            } else {
                let start = std::time::Instant::now();
                while !program.job().is_empty().expect("look") {
                    assert!(start.elapsed() < PATIENCE, "{context}");
                }
                assert_ended(&processes, &context);
            }
        }
    }

    /// Send one request about a reparse point and return the size of the answer.
    fn reparse(file: &File, code: u32, input: &[u8], output: &mut [u8]) -> usize {
        let mut returned = 0;
        // SAFETY: Both buffers have the given sizes, and the count is writable on this
        // synchronous handle.
        #[allow(unsafe_code)]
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

    fn assert_packaged(program: &str) {
        let launch = Launch {
            program: program.to_owned(),
            ..interpreter("exit 0")
        };
        let refused = spawn(&launch, no_streams(), None).expect_err(program);
        assert_eq!(refused, Word::ProgramPackaged.into(), "{program}");
    }

    /// The alias is made here and names a program that would start by its own path.
    /// ´test:unit:execution-alias-is-refused-by-its-word´
    #[test]
    fn execution_alias_is_refused_by_its_word() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("alias.exe");
        let target = interpreter("exit 0").program;
        let mut body = 3_u32.to_le_bytes().to_vec();
        for unit in format!("Example_0\0Example_0!App\0{target}\0{}\0", 0).encode_utf16() {
            body.extend(unit.to_le_bytes());
        }
        let mut data = IO_REPARSE_TAG_APPEXECLINK.to_le_bytes().to_vec();
        data.extend(u32::try_from(body.len()).expect("size").to_le_bytes());
        data.extend(body);
        let file = File::create(&path).expect("file");
        reparse(&file, FSCTL_SET_REPARSE_POINT, &data, &mut []);
        drop(file);
        assert_packaged(path.to_str().expect("text"));
    }

    /// Uses the aliases of the host and the package files they name, and ends early on
    /// a host that has none of them. A package file is refused by the identity of its
    /// process when it is the first of its package, and by the system beside another
    /// one. No packaged program runs an instruction.
    /// ´test:unit:installed-packaged-program-is-refused-by-its-word´
    #[test]
    fn installed_packaged_program_is_refused_by_its_word() {
        let folder = std::env::var("LOCALAPPDATA").expect("folder");
        let mut seen = 0;
        for name in ["winget.exe", "pwsh.exe"] {
            let alias = format!(r"{folder}\Microsoft\WindowsApps\{name}");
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
            let target = String::from_utf16(target).expect("text");
            assert_packaged(&alias);
            assert_packaged(&target);
            let mut other = Command::new(&target)
                .creation_flags(CREATE_SUSPENDED)
                .spawn()
                .expect("suspended process of the package");
            let beside = std::panic::catch_unwind(|| assert_packaged(&target));
            other.kill().expect("end");
            other.wait().expect("wait");
            beside.expect("refusal beside another process of the package");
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
    /// ´test:unit:unusable-program-or-folder-is-refused-by-name´
    #[test]
    fn unusable_program_or_folder_is_refused_by_name() {
        let folder = tempfile::tempdir().expect("folder");
        let inside = |name: &str| {
            let path = folder.path().join(name);
            path.to_str().expect("text").to_owned()
        };
        let refused = |change: &dyn Fn(&mut Launch)| {
            let mut launch = interpreter("exit 0");
            change(&mut launch);
            spawn(&launch, no_streams(), None)
                .expect_err("refusal")
                .word
        };
        for program in ["cmd.exe".to_owned(), inside("a.cmd"), inside("absent.exe")] {
            assert_eq!(
                refused(&|launch| launch.program.clone_from(&program)),
                Word::ProgramStartFailed,
                "{program}"
            );
        }
        for directory in ["relative".to_owned(), inside("absent")] {
            assert_eq!(
                refused(&|launch| launch.directory.clone_from(&directory)),
                Word::DirectoryUnavailable,
                "{directory}"
            );
        }
    }
}
