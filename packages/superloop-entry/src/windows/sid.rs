//! SIDs between their text form and the binary form of the system.

use super::handle::{LocalMemory, last_error};
use super::wide;
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::PSID;

/// Binary SID in memory of the system.
#[derive(Debug)]
pub struct Sid(LocalMemory);

impl Sid {
    /// Convert a checked text.
    ///
    /// # Errors
    /// Returns `internal` with the system value.
    pub fn from_text(text: &SidText) -> Result<Self, Refusal> {
        let units = wide::terminated(text.as_str())?;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: `units` is NUL-terminated and `sid` receives one pointer.
        #[allow(unsafe_code)]
        let done = unsafe { ConvertStringSidToSidW(units.as_ptr(), &raw mut sid) };
        if done == 0 {
            return Err(last_error(Word::Internal));
        }
        // SAFETY: On success the call hands over a `LocalAlloc` allocation.
        #[allow(unsafe_code)]
        let memory = unsafe { LocalMemory::adopt(sid) };
        memory.map(Self).ok_or_else(|| Word::Internal.into())
    }

    /// Pointer for a system call, valid while this value lives.
    #[must_use]
    pub const fn as_ptr(&self) -> PSID {
        self.0.as_ptr()
    }
}

/// Text of a binary SID.
///
/// # Safety
/// `sid` points to a readable, valid SID.
///
/// # Errors
/// Returns `internal` when the system or the canonical text form refuses it.
#[allow(unsafe_code)]
pub unsafe fn text_of(sid: PSID) -> Result<SidText, Refusal> {
    let mut text = std::ptr::null_mut();
    // SAFETY: The caller passes a valid SID and `text` receives one pointer.
    let done = unsafe { ConvertSidToStringSidW(sid, &raw mut text) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    // SAFETY: On success the call hands over a `LocalAlloc` allocation.
    let memory =
        unsafe { LocalMemory::adopt(text.cast()) }.ok_or_else(|| Refusal::from(Word::Internal))?;
    // SAFETY: The allocation holds a NUL-terminated string and is still owned.
    let copy = unsafe { wide::from_pointer(memory.as_ptr().cast()) };
    SidText::parse(wide::exact(&copy)?).map_err(|_| Word::Internal.into())
}

#[cfg(test)]
mod tests {
    use super::{Sid, text_of};
    use crate::entry_mark::{ISSUED_FORM, LoopName, SidText, marks};

    /// ´test:unit:mark-survives-the-binary-sid-form´
    #[test]
    fn mark_survives_the_binary_sid_form() {
        let owner = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-1001").expect("SID");
        let name = LoopName::parse("example-loop").expect("loop");
        let mark = marks(ISSUED_FORM, &owner, &name, None).loop_mark;
        let binary = Sid::from_text(&mark).expect("binary SID");
        // SAFETY: `binary` holds a valid SID for the call.
        #[allow(unsafe_code)]
        let text = unsafe { text_of(binary.as_ptr()) };
        assert_eq!(text.expect("text"), mark);
    }
}
