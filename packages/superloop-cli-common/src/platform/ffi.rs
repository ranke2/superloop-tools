//! Shared conversions between Rust values and the Windows system interface.
//!
//! Handles are the standard library's `OwnedHandle` and `BorrowedHandle`, which
//! close on drop. This module adds what the library lacks: error capture,
//! terminated wide text, events, wait limits, buffers released by `LocalFree`, and
//! copied SIDs.

use std::error::Error;
use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::ptr::NonNull;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, LocalFree, NTSTATUS, RtlNtStatusToDosError,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, GetLengthSid, IsValidSid, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_MAX_SID_SIZE, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE};
use windows_sys::core::{BOOL, HRESULT};

/// A failed system operation: which contract operation ran and what the host said.
#[derive(Debug, thiserror::Error)]
#[error("{operation} failed")]
pub struct SystemError {
    operation: &'static str,
    #[source]
    source: io::Error,
}

impl SystemError {
    /// Wrap an error that the standard library already captured.
    pub(super) const fn new(operation: &'static str, source: io::Error) -> Self {
        Self { operation, source }
    }

    /// Capture the calling thread's last error. Call directly after the failure.
    pub(super) fn last(operation: &'static str) -> Self {
        Self::new(operation, io::Error::last_os_error())
    }

    /// Wrap a Win32 code that a function returned instead of setting last error.
    pub(super) fn from_win32(operation: &'static str, code: u32) -> Self {
        Self::new(operation, io::Error::from_raw_os_error(code.cast_signed()))
    }

    /// Translate a native status to the Win32 code with the same meaning.
    #[allow(unsafe_code)]
    pub(super) fn from_ntstatus(operation: &'static str, status: NTSTATUS) -> Self {
        // SAFETY: the function takes a status by value and touches no memory.
        Self::from_win32(operation, unsafe { RtlNtStatusToDosError(status) })
    }

    /// Unwrap a COM result to its Win32 code where it carries one.
    pub(super) fn from_hresult(operation: &'static str, result: HRESULT) -> Self {
        let bits = result.cast_unsigned();
        let code = if bits & 0xffff_0000 == 0x8007_0000 {
            bits & 0xffff
        } else {
            bits
        };
        Self::from_win32(operation, code)
    }

    /// The contract operation that failed.
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        self.operation
    }

    /// The Win32 code, when the host supplied one.
    #[must_use]
    pub fn code(&self) -> Option<u32> {
        self.source.raw_os_error().map(i32::cast_unsigned)
    }
}

/// The error with the host's reason, which its own text leaves to the source.
pub fn detail(error: &dyn Error) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}"))
}

/// Turn a Win32 success flag into a result, capturing last error on failure.
pub(super) fn check(operation: &'static str, succeeded: BOOL) -> Result<(), SystemError> {
    if succeeded == 0 {
        Err(SystemError::last(operation))
    } else {
        Ok(())
    }
}

/// Take ownership of a handle that a system call has just created.
///
/// Both failure values, null and `INVALID_HANDLE_VALUE`, become the last error.
///
/// # Safety
/// `handle` is null, `INVALID_HANDLE_VALUE`, or an open handle that no other
/// value owns and that `CloseHandle` releases.
#[allow(unsafe_code)]
pub(super) unsafe fn own_handle(
    operation: &'static str,
    handle: HANDLE,
) -> Result<OwnedHandle, SystemError> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(SystemError::last(operation));
    }
    // SAFETY: the handle is open and the caller hands over its only ownership.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Size of a fixed record in the form that the system calls take.
#[allow(
    clippy::cast_possible_truncation,
    reason = "every record of this layer is far below the limit of the type"
)]
pub(super) const fn record_size<T>() -> u32 {
    size_of::<T>() as u32
}

/// A limit in milliseconds, rounded up so that a short limit is not zero. The
/// value never becomes the host's marker for an unbounded wait.
pub(super) fn wait_millis(limit: Duration) -> u32 {
    u32::try_from(limit.as_nanos().div_ceil(1_000_000))
        .unwrap_or(INFINITE)
        .min(INFINITE - 1)
}

/// Create an event: unnamed, not inheritable, unset, and set until the end once it
/// is set.
#[allow(unsafe_code)]
pub(super) fn create_event(operation: &'static str) -> Result<OwnedHandle, SystemError> {
    // SAFETY: null attributes and a null name select the defaults.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    // SAFETY: the call created the handle for this caller or failed with null.
    unsafe { own_handle(operation, event) }
}

/// Encode text as terminated UTF-16.
///
/// An interior NUL would silently shorten the value at the call, so it is refused.
pub(super) fn wide(
    operation: &'static str,
    text: impl AsRef<OsStr>,
) -> Result<Vec<u16>, SystemError> {
    let mut units = text.as_ref().encode_wide().collect::<Vec<_>>();
    if units.contains(&0) {
        return Err(SystemError::new(
            operation,
            io::Error::new(io::ErrorKind::InvalidInput, "text contains NUL"),
        ));
    }
    units.push(0);
    Ok(units)
}

/// Memory that the system allocated with `LocalAlloc` for the caller.
#[derive(Debug)]
pub(super) struct LocalBuffer(NonNull<c_void>);

impl LocalBuffer {
    /// # Safety
    /// `memory` is null or a `LocalAlloc` allocation that no other value owns.
    #[allow(unsafe_code)]
    pub(super) const unsafe fn own(memory: *mut c_void) -> Option<Self> {
        match NonNull::new(memory) {
            Some(memory) => Some(Self(memory)),
            None => None,
        }
    }

    pub(super) const fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for LocalBuffer {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: construction established sole ownership of this allocation.
        unsafe { LocalFree(self.0.as_ptr()) };
    }
}

/// A self-relative security descriptor ready for an atomic creation.
#[derive(Debug)]
pub(super) struct SecurityDescriptor(LocalBuffer);

impl SecurityDescriptor {
    /// Build the descriptor from its SDDL text.
    ///
    /// The host refuses an entry that it cannot read completely, but it ignores text
    /// that follows the last complete part and opens no entry. A lone opening bracket
    /// is such text and leaves an empty list. Callers therefore write the text from
    /// whole entries.
    #[allow(unsafe_code)]
    pub(super) fn from_sddl(operation: &'static str, text: &str) -> Result<Self, SystemError> {
        let text = wide(operation, text)?;
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the text is terminated and the output location is writable;
        // the size output is optional.
        check(operation, unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        })?;
        // SAFETY: the successful call allocated the descriptor for this caller.
        unsafe { LocalBuffer::own(descriptor) }
            .map(Self)
            .ok_or_else(|| SystemError::last(operation))
    }

    pub(super) const fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.as_ptr()
    }
}

/// An owned security identifier. Equal values denote the same identity.
///
/// The words keep the four-byte alignment that the system expects of a SID.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Sid(Box<[u32]>);

impl Sid {
    /// Copy a SID out of memory that the system or a buffer owns.
    ///
    /// # Safety
    /// `sid` is null or points to a readable, complete SID.
    #[allow(unsafe_code)]
    pub(super) unsafe fn copy(operation: &'static str, sid: PSID) -> Result<Self, SystemError> {
        // SAFETY: a non-null pointer refers to a readable SID by contract.
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(SystemError::new(
                operation,
                io::Error::new(io::ErrorKind::InvalidData, "the host supplied no valid SID"),
            ));
        }
        // SAFETY: the SID was just checked.
        let bytes = unsafe { GetLengthSid(sid) };
        let mut words = vec![0_u32; bytes.div_ceil(4) as usize];
        // SAFETY: the destination holds at least `bytes` bytes and is aligned.
        check(operation, unsafe {
            CopySid(bytes, words.as_mut_ptr().cast(), sid)
        })?;
        Ok(Self(words.into_boxed_slice()))
    }

    /// One of the identities that every Windows host defines.
    #[allow(unsafe_code)]
    pub(super) fn well_known(
        operation: &'static str,
        kind: WELL_KNOWN_SID_TYPE,
    ) -> Result<Self, SystemError> {
        let mut words = [0_u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
        let mut bytes = SECURITY_MAX_SID_SIZE;
        // SAFETY: the buffer has the maximum SID size and the size names it.
        check(operation, unsafe {
            CreateWellKnownSid(
                kind,
                std::ptr::null_mut(),
                words.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        })?;
        // SAFETY: the successful call wrote a complete SID into the buffer.
        unsafe { Self::copy(operation, words.as_mut_ptr().cast()) }
    }

    /// Read the `S-1-...` text form. The derived mark of a loop starts as text.
    #[allow(unsafe_code)]
    pub(super) fn from_text(operation: &'static str, text: &str) -> Result<Self, SystemError> {
        let text = wide(operation, text)?;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: the text is terminated and the output location is writable.
        check(operation, unsafe {
            windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW(
                text.as_ptr(),
                &raw mut sid,
            )
        })?;
        // SAFETY: the successful call allocated the SID for this caller.
        let owned = unsafe { LocalBuffer::own(sid) };
        // SAFETY: the pointer is null or the complete SID that `owned` keeps alive.
        let copied = unsafe { Self::copy(operation, sid) };
        drop(owned);
        copied
    }

    /// Write the `S-1-...` text form that SDDL accepts.
    #[allow(unsafe_code)]
    pub(super) fn to_text(&self, operation: &'static str) -> Result<String, SystemError> {
        let mut text = std::ptr::null_mut::<u16>();
        // SAFETY: the SID is valid and the output location is writable.
        check(operation, unsafe {
            ConvertSidToStringSidW(self.as_psid(), &raw mut text)
        })?;
        // SAFETY: the successful call allocated the text for this caller.
        let owned =
            unsafe { LocalBuffer::own(text.cast()) }.ok_or_else(|| SystemError::last(operation))?;
        let first = owned.as_ptr().cast::<u16>();
        let mut length = 0;
        // SAFETY: the text is terminated, so every read up to its NUL is in bounds.
        while unsafe { first.add(length).read() } != 0 {
            length += 1;
        }
        // SAFETY: `length` units before the terminator were just read.
        let units = unsafe { std::slice::from_raw_parts(first, length) };
        Ok(String::from_utf16_lossy(units))
    }

    /// The pointer form for system calls, valid while this value lives. The
    /// system reads a SID through a mutable pointer type and does not write it.
    pub(super) const fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
}

#[cfg(test)]
mod tests {
    use super::{SecurityDescriptor, Sid, SystemError, check, own_handle, wait_millis, wide};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, INVALID_HANDLE_VALUE,
        STATUS_OBJECT_NAME_NOT_FOUND, SetLastError,
    };
    use windows_sys::Win32::Security::WinLocalSystemSid;
    use windows_sys::Win32::System::Threading::INFINITE;

    /// ´test:unit:system-errors-keep-operation-and-code´
    #[test]
    #[allow(unsafe_code)]
    fn system_errors_keep_operation_and_code() {
        // SAFETY: the call only sets this thread's error value.
        unsafe { SetLastError(ERROR_ACCESS_DENIED) };
        let error = check("probe", 0).expect_err("a zero flag is a failure");
        assert_eq!(error.operation(), "probe");
        assert_eq!(error.code(), Some(ERROR_ACCESS_DENIED));
        let status = SystemError::from_ntstatus("probe", STATUS_OBJECT_NAME_NOT_FOUND);
        assert_eq!(status.code(), Some(ERROR_FILE_NOT_FOUND));
        let result = SystemError::from_hresult("probe", 0x8007_0005_u32.cast_signed());
        assert_eq!(result.code(), Some(ERROR_ACCESS_DENIED));
    }

    /// ´test:unit:both-handle-failure-values-are-errors´
    #[test]
    #[allow(unsafe_code)]
    fn both_handle_failure_values_are_errors() {
        for failed in [std::ptr::null_mut(), INVALID_HANDLE_VALUE] {
            // SAFETY: both values are the documented failure values.
            assert!(unsafe { own_handle("probe", failed) }.is_err());
        }
    }

    /// ´test:unit:wait-limits-never-become-unbounded´
    #[test]
    fn wait_limits_never_become_unbounded() {
        assert_eq!(wait_millis(Duration::ZERO), 0);
        assert_eq!(wait_millis(Duration::from_nanos(1)), 1);
        assert_eq!(wait_millis(Duration::from_millis(7)), 7);
        let marker = Duration::from_millis(INFINITE.into());
        assert_eq!(wait_millis(marker), INFINITE - 1);
        assert_eq!(wait_millis(Duration::MAX), INFINITE - 1);
    }

    /// ´test:unit:wide-text-is-terminated-and-refuses-nul´
    #[test]
    fn wide_text_is_terminated_and_refuses_nul() {
        assert_eq!(wide("probe", "ab").expect("text"), [97, 98, 0]);
        assert!(wide("probe", "a\0b").is_err());
    }

    /// ´test:unit:sid-text-round-trip-keeps-identity´
    #[test]
    fn sid_text_round_trip_keeps_identity() {
        let system = Sid::well_known("probe", WinLocalSystemSid).expect("system identity");
        let text = system.to_text("probe").expect("text form");
        assert_eq!(text, "S-1-5-18");
        assert_eq!(Sid::from_text("probe", &text).expect("parsed"), system);
        assert!(Sid::from_text("probe", "not-a-sid").is_err());
    }

    /// ´test:unit:descriptor-text-is-checked-by-the-host´
    #[test]
    fn descriptor_text_is_checked_by_the_host() {
        let descriptor = SecurityDescriptor::from_sddl("probe", "D:P(A;;FA;;;SY)");
        assert!(!descriptor.expect("descriptor").as_ptr().is_null());
        for refused in [
            "nonsense",
            "D:P(A",
            "D:P()",
            "D:P(A;;FA;;;SY",
            "D:P(A;;FA;;;SY)(A;;FA",
            "D:P(A;;FA;;;)",
            "D:P(A;;FA;;;S-1-)",
            "D:P(Q;;FA;;;SY)",
            "O:",
        ] {
            assert!(
                SecurityDescriptor::from_sddl("probe", refused).is_err(),
                "{refused}"
            );
        }
        // The host's tolerance that the contract of `from_sddl` names.
        for accepted in ["D:P(", "D:P(A;;FA;;;SY)(", "D:P(A;;FA;;;SY)rest"] {
            assert!(
                SecurityDescriptor::from_sddl("probe", accepted).is_ok(),
                "{accepted}"
            );
        }
    }
}
