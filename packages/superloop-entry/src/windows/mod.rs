//! System side of the entry broker. Every system call of the package lives here.

// Setup, service, exposure check and caller side of the service strength are private to this
// module, so that other code reaches them only through `dispatch`, which refuses that strength, or
// through the measuring program.
pub mod accounts;
pub mod area;
mod client;
pub mod directory;
pub mod dispatch;
mod exposure;
pub mod handle;
pub mod held;
pub mod job;
pub mod lock;
pub mod logon;
pub mod measure;
pub mod pipe;
pub mod program;
pub mod security;
mod service;
mod setup;
pub mod sid;
pub mod stage;
pub mod start;
pub mod status;
pub mod token;
pub mod tree;
pub mod wide;

use crate::PROGRAM;
use crate::entry_mark::{ISSUED_FORM, MarkForm};
use crate::refusal::{Refusal, Word};
use std::path::PathBuf;
use windows_sys::Win32::Security::Cryptography::ProcessPrng;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Threading::ExitProcess;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

/// Who holds the outer kill unit of an entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KillForm {
    /// The service holds a job that the stage is created in.
    ServiceJob,
    /// The stage holds the only job; the service ends the stage.
    StageJob,
}

/// What distinguishes the installed service from the measuring service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    /// Name of the service pipe.
    pub pipe: String,
    /// Start of every stage pipe name; random digits follow.
    pub stage_prefix: String,
    /// Folder that holds the loops folder.
    pub data_root: PathBuf,
    /// Form of the issued marks.
    pub marks: MarkForm,
    /// Holder of the outer kill unit.
    pub kill: KillForm,
}

impl Endpoint {
    /// Endpoint of the installed service, the only one the main program knows.
    ///
    /// # Errors
    /// Returns `internal` when the data folder of the host is not available.
    pub fn installed() -> Result<Self, Refusal> {
        Ok(Self {
            pipe: installed_pipe(),
            stage_prefix: format!(r"\\.\pipe\{PROGRAM}-stage-"),
            data_root: program_data()?.join(PROGRAM),
            marks: ISSUED_FORM,
            kill: KillForm::ServiceJob,
        })
    }
}

/// Pipe name of the installed service. It asks the host for nothing, so a caller that
/// reaches no folder can compare it too.
fn installed_pipe() -> String {
    format!(r"\\.\pipe\{PROGRAM}")
}

/// Load libraries at run time only from the system folder.
///
/// # Errors
/// Returns `internal` with the system value.
pub fn restrict_library_search() -> Result<(), Refusal> {
    // SAFETY: The call takes flags only and changes the search order of this process.
    #[allow(unsafe_code)]
    let done = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if done == 0 {
        return Err(handle::last_error(Word::Internal));
    }
    Ok(())
}

/// End this process with all 32 bits of `code`.
///
/// Destructors do not run and buffered output is lost, so a caller flushes first.
pub fn end_process(code: u32) -> ! {
    // SAFETY: The call takes a value and does not return.
    #[allow(unsafe_code)]
    unsafe {
        ExitProcess(code)
    }
}

/// Program folder of the host, never read from the environment.
///
/// # Errors
/// Returns `internal` with the system value.
pub fn program_files() -> Result<PathBuf, Refusal> {
    known_folder(&FOLDERID_ProgramFiles)
}

/// Shared data folder of the host, never read from the environment.
///
/// # Errors
/// Returns `internal` with the system value.
pub fn program_data() -> Result<PathBuf, Refusal> {
    known_folder(&FOLDERID_ProgramData)
}

fn known_folder(folder: &GUID) -> Result<PathBuf, Refusal> {
    let mut text = std::ptr::null_mut();
    // SAFETY: `folder` and `text` are valid for the call; no token is passed.
    #[allow(unsafe_code)]
    let result = unsafe { SHGetKnownFolderPath(folder, 0, std::ptr::null_mut(), &raw mut text) };
    let path = if result == 0 {
        // SAFETY: On success `text` is a NUL-terminated string from the system.
        #[allow(unsafe_code)]
        let path = unsafe { wide::from_pointer(text) };
        Ok(PathBuf::from(path))
    } else {
        Err(Refusal::with_os(Word::Internal, result.cast_unsigned()))
    };
    // SAFETY: The caller owns `text` on success and on failure; null is admitted.
    #[allow(unsafe_code)]
    unsafe {
        CoTaskMemFree(text.cast());
    }
    path
}

/// Random lowercase hexadecimal text of `2 * N` digits for names.
///
/// # Errors
/// Returns `internal` when the host gives no random bytes.
pub fn random_digits<const N: usize>() -> Result<String, Refusal> {
    let mut bytes = [0_u8; N];
    // SAFETY: The pointer and the length describe `bytes`.
    #[allow(unsafe_code)]
    let done = unsafe { ProcessPrng(bytes.as_mut_ptr(), N) };
    if done == 0 {
        return Err(Word::Internal.into());
    }
    Ok(bytes.map(|byte| format!("{byte:02x}")).concat())
}

#[cfg(test)]
mod tests {
    use super::{Endpoint, program_files, random_digits};

    /// ´test:unit:installed-endpoint-is-absolute-and-named´
    #[test]
    fn installed_endpoint_is_absolute_and_named() {
        let endpoint = Endpoint::installed().expect("endpoint");
        assert_eq!(endpoint.pipe, r"\\.\pipe\superloop-entry");
        assert!(endpoint.data_root.is_absolute());
        assert!(endpoint.data_root.ends_with("superloop-entry"));
        assert!(program_files().expect("program folder").is_dir());
    }

    /// ´test:unit:random-digits-differ´
    #[test]
    fn random_digits_differ() {
        let first = random_digits::<16>().expect("random");
        assert_eq!(first.len(), 32);
        assert_ne!(first, random_digits::<16>().expect("random"));
    }
}
