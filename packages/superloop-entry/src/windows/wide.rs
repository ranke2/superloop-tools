//! UTF-16 text at the system interface.

use crate::refusal::{Refusal, Word};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};

/// Units of `text` with a closing NUL.
///
/// # Errors
/// Returns `name-not-representable` for a NUL inside the text, which would cut it.
pub fn terminated(text: impl AsRef<OsStr>) -> Result<Vec<u16>, Refusal> {
    let mut units: Vec<u16> = text.as_ref().encode_wide().collect();
    if units.contains(&0) {
        return Err(Word::NameNotRepresentable.into());
    }
    units.push(0);
    Ok(units)
}

/// Exact Unicode text of `text`.
///
/// # Errors
/// Returns `name-not-representable` for an unpaired surrogate; nothing is replaced.
pub fn exact(text: &OsStr) -> Result<&str, Refusal> {
    text.to_str()
        .ok_or_else(|| Word::NameNotRepresentable.into())
}

/// Copy a NUL-terminated string.
///
/// # Safety
/// `text` points to a readable string that ends with a NUL.
#[allow(unsafe_code)]
#[must_use]
pub unsafe fn from_pointer(text: *const u16) -> OsString {
    let mut length = 0;
    // SAFETY: Every unit up to the closing NUL is readable.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: The loop read exactly `length` units from `text`.
    OsString::from_wide(unsafe { std::slice::from_raw_parts(text, length) })
}

#[cfg(test)]
mod tests {
    use super::{exact, from_pointer, terminated};
    use crate::refusal::Word;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    /// ´test:unit:wide-text-round-trips-and-refuses-loss´
    #[test]
    fn wide_text_round_trips_and_refuses_loss() {
        let units = terminated("a\u{1f600}").expect("text");
        assert_eq!(units, [0x61, 0xd83d, 0xde00, 0]);
        // SAFETY: `units` ends with a NUL and outlives the call.
        #[allow(unsafe_code)]
        let copy = unsafe { from_pointer(units.as_ptr()) };
        assert_eq!(exact(&copy).expect("text"), "a\u{1f600}");
        let refused = terminated("a\0b").expect_err("inner NUL");
        assert_eq!(refused.word, Word::NameNotRepresentable);
        let half = OsString::from_wide(&[0xd83d]);
        let refused = exact(&half).expect_err("half pair");
        assert_eq!(refused.word, Word::NameNotRepresentable);
    }
}
