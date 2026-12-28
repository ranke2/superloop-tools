//! Ownership of system values: kernel handles and local allocations.

use crate::refusal::{Refusal, Word};
use std::ffi::c_void;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree};

/// Refusal with the last system error. Call it directly after the failed call.
#[must_use]
pub fn last_error(word: Word) -> Refusal {
    // SAFETY: The call reads a value of this thread.
    #[allow(unsafe_code)]
    let code = unsafe { GetLastError() };
    Refusal::with_os(word, code)
}

/// Take ownership of a handle that a system call returned; it closes on drop.
///
/// # Safety
/// `raw` is null, the invalid value, or an open handle that nothing else closes
/// and that `CloseHandle` ends.
///
/// # Errors
/// Returns `word` with the last system error for null and the invalid value.
#[allow(unsafe_code)]
pub unsafe fn adopt(raw: HANDLE, word: Word) -> Result<OwnedHandle, Refusal> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(last_error(word));
    }
    // SAFETY: The caller passes an open handle without another owner.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Memory that the system allocated with `LocalAlloc`; it is freed on drop.
#[derive(Debug)]
pub struct LocalMemory(NonNull<c_void>);

impl LocalMemory {
    /// Take ownership of an allocation; null is `None`.
    ///
    /// # Safety
    /// `raw` is null or a `LocalAlloc` allocation that nothing else frees.
    #[allow(unsafe_code)]
    pub const unsafe fn adopt(raw: *mut c_void) -> Option<Self> {
        match NonNull::new(raw) {
            Some(memory) => Some(Self(memory)),
            None => None,
        }
    }

    /// Start of the allocation, valid while this value lives.
    #[must_use]
    pub const fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: This value is the only owner of the allocation.
        #[allow(unsafe_code)]
        unsafe {
            LocalFree(self.0.as_ptr());
        }
    }
}
