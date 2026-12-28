//! Start of the stage under a finished token, and handover of streams.

use super::handle::last_error;
use super::job::Job;
use super::program::{AttributeList, created_process, io_refusal, record_size};
use super::service::wait_any;
use super::wide;
use crate::command_line::{command_line, environment_block};
use crate::refusal::{Refusal, Word};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::time::Duration;
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, MAX_PATH};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, STARTUPINFOEXW, TerminateProcess,
};

/// Longest wait for the end of a stage that did not join its job.
const END_LIMIT: Duration = Duration::from_secs(5);
/// Desktop that the ordinary programs of a session use.
const DESKTOP: &str = r"winsta0\default";

/// Start this program file as `stage PIPE` with `token`.
///
/// Nothing is inherited. The stage has no console, a small environment made by
/// the service, the default desktop, and belongs to `job` from its creation;
/// `None` leaves the kill unit to the stage.
///
/// # Errors
/// Returns `job-failed` or `stage-start-failed` with the system value.
pub fn start_stage(
    token: BorrowedHandle<'_>,
    pipe: &str,
    job: Option<&Job>,
) -> Result<(u32, OwnedHandle), Refusal> {
    let file =
        std::env::current_exe().map_err(|error| io_refusal(Word::StageStartFailed, &error))?;
    let folder = file.parent().ok_or(Word::StageStartFailed)?;
    let environment = environment_block(&stage_environment()?).map_err(stage_refusal)?;
    let mut line = wide::exact(file.as_os_str())
        .and_then(|program| command_line(program, &["stage".to_owned(), pipe.to_owned()]))
        .map_err(stage_refusal)?;
    let program = wide::terminated(&file).map_err(stage_refusal)?;
    let folder = wide::terminated(folder).map_err(stage_refusal)?;
    let mut desktop = wide::terminated(DESKTOP).map_err(stage_refusal)?;

    let jobs = job.map(|job| [job.as_handle().as_raw_handle()]);
    let mut attributes = AttributeList::new(Word::StageStartFailed)?;
    if let Some(jobs) = &jobs {
        attributes.join(jobs)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = record_size::<STARTUPINFOEXW>();
    startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    startup.lpAttributeList = attributes.as_ptr();
    let mut created = PROCESS_INFORMATION::default();
    // Without inheritance and with `DETACHED_PROCESS` no handle of the service, its
    // standard streams included, reaches the stage.
    // SAFETY: The token is open; the texts end with a NUL, and line and desktop are
    // writable; the environment is a wide block with both closing NULs; the startup
    // record has the extended form its size and flag name; the attribute list and its
    // values live through the call.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            folder.as_ptr(),
            (&raw const startup).cast(),
            &raw mut created,
        )
    };
    if done == 0 {
        return Err(last_error(Word::StageStartFailed));
    }
    // SAFETY: The successful call filled the record for this function alone.
    #[allow(unsafe_code)]
    let process = unsafe { created_process(&created, Word::StageStartFailed) }?;
    if let Some(job) = job {
        let joined = job.contains(process.as_handle());
        if joined != Ok(true) {
            // A stage outside the job would outlive the entry.
            end_stage(process.as_handle())?;
            return Err(joined.err().unwrap_or_else(|| Word::JobFailed.into()));
        }
    }
    Ok((created.dwProcessId, process))
}

/// End a stage that did not join its job and wait for it.
fn end_stage(process: BorrowedHandle<'_>) -> Result<(), Refusal> {
    // SAFETY: The handle comes from the creation and carries every right.
    #[allow(unsafe_code)]
    let done =
        unsafe { TerminateProcess(process.as_raw_handle(), Word::JobFailed.status().into()) };
    if done == 0 {
        return Err(last_error(Word::JobFailed));
    }
    wait_any(&[process], Some(END_LIMIT))?
        .map(drop)
        .ok_or_else(|| Word::JobFailed.into())
}

/// Same system value under the word of the stage start.
fn stage_refusal(refusal: Refusal) -> Refusal {
    Refusal {
        os: refusal.os,
        ..Word::StageStartFailed.into()
    }
}

/// Environment of the stage and of the PowerShell of the system, from the system folder
/// that the host names. Nothing comes from the environment of this process or from the
/// request.
pub(super) fn stage_environment() -> Result<Vec<(String, String)>, Refusal> {
    let root = system_root()?;
    let drive = root
        .get(..2)
        .filter(|drive| drive.ends_with(':'))
        .ok_or(Word::StageStartFailed)?
        .to_owned();
    Ok(vec![
        ("PATH".to_owned(), format!(r"{root}\System32")),
        ("SystemDrive".to_owned(), drive),
        ("SystemRoot".to_owned(), root.clone()),
        ("windir".to_owned(), root),
    ])
}

/// Windows folder of the host.
pub(super) fn system_root() -> Result<String, Refusal> {
    let mut units = [0_u16; MAX_PATH as usize];
    // SAFETY: The pointer and the length describe `units`.
    #[allow(unsafe_code)]
    let length = unsafe { GetSystemWindowsDirectoryW(units.as_mut_ptr(), MAX_PATH) };
    if length == 0 {
        return Err(last_error(Word::StageStartFailed));
    }
    // A length beyond the buffer reports a longer path that was not written.
    usize::try_from(length)
        .ok()
        .and_then(|length| units.get(..length))
        .and_then(|path| String::from_utf16(path).ok())
        .ok_or_else(|| Word::StageStartFailed.into())
}

/// Copy the handle `value` of process `source` into process `target` with the
/// same rights and not inheritable; return its value there.
///
/// The handle never enters this process.
///
/// # Errors
/// Returns `handle-value` for a value outside the admitted range, else
/// `handle-duplicate-failed` with the system value.
pub fn duplicate_between(
    source: BorrowedHandle<'_>,
    value: u32,
    target: BorrowedHandle<'_>,
) -> Result<u32, Refusal> {
    // Negative values are pseudo handles, which would name this process instead.
    if value == 0 || i32::try_from(value).is_err() || !value.is_multiple_of(4) {
        return Err(Word::HandleValue.into());
    }
    let mut copy: HANDLE = std::ptr::null_mut();
    // SAFETY: Both process handles are open, the system looks the value up in the
    // table of `source`, and `copy` receives a number that is valid in `target` only.
    #[allow(unsafe_code)]
    let done = unsafe {
        DuplicateHandle(
            source.as_raw_handle(),
            std::ptr::without_provenance_mut(value as usize),
            target.as_raw_handle(),
            &raw mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if done == 0 {
        return Err(last_error(Word::HandleDuplicateFailed));
    }
    u32::try_from(copy.addr()).map_err(|_| Word::HandleDuplicateFailed.into())
}

#[cfg(test)]
mod tests {
    use super::super::program::{duplicate, this_process};
    use super::{duplicate_between, stage_environment};
    use crate::refusal::Word;
    use std::fs::File;
    use std::io::{Read as _, Seek as _, Write as _};
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;

    /// The largest values are the pseudo handles of a process and a thread.
    /// ´test:unit:handle-values-outside-the-table-are-refused´
    #[test]
    fn handle_values_outside_the_table_are_refused() {
        for value in [0, 1, 6, 0x8000_0000, 0xFFFF_FFFC, u32::MAX - 1, u32::MAX] {
            let refused = duplicate_between(this_process(), value, this_process())
                .expect_err("value outside the range");
            assert_eq!(refused.word, Word::HandleValue, "{value:#x}");
        }
        let refused = duplicate_between(this_process(), 0x7FFF_FFFC, this_process())
            .expect_err("value without a handle");
        assert_eq!(refused.word, Word::HandleDuplicateFailed);
        assert!(refused.os.is_some());
    }

    /// ´test:unit:duplicated-handle-names-the-same-file´
    #[test]
    fn duplicated_handle_names_the_same_file() {
        let mut file = tempfile::tempfile().expect("file");
        let value = u32::try_from(file.as_raw_handle().addr()).expect("value");
        let copy = duplicate_between(this_process(), value, this_process()).expect("copy");
        assert_ne!(copy, value);
        let raw = std::ptr::without_provenance_mut(copy as usize);
        // SAFETY: The copy has no owner in this process.
        #[allow(unsafe_code)]
        let taken = unsafe { duplicate(raw, false, true) }.expect("owned copy");
        File::from(taken).write_all(b"shared").expect("write");
        let mut text = String::new();
        file.rewind().expect("rewind");
        file.read_to_string(&mut text).expect("read");
        assert_eq!(text, "shared");
    }

    /// ´test:unit:stage-environment-names-the-system-folder-only´
    #[test]
    fn stage_environment_names_the_system_folder_only() {
        let environment = stage_environment().expect("environment");
        let names: Vec<_> = environment.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["PATH", "SystemDrive", "SystemRoot", "windir"]);
        assert!(Path::new(&environment[0].1).join("ntdll.dll").is_file());
    }
}
