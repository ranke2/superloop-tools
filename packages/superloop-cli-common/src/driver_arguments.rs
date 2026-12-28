//! Shared interpretation of a durable driver's option words and effective root.

use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

/// Return the last value of a selected short option before the driver's tail.
///
/// The driver accepts clustered short options and attached values. A bare
/// separator, prompt marker or positional word ends option interpretation.
#[must_use]
pub fn option_value(arguments: &[OsString], selected: u8) -> Option<&OsStr> {
    scan(arguments, selected)?.0
}

/// Index of the first marker or operand after complete driver options.
#[must_use]
pub fn operand_index(arguments: &[OsString]) -> Option<usize> {
    scan(arguments, 0).map(|(_, index)| index)
}

fn scan(arguments: &[OsString], selected: u8) -> Option<(Option<&OsStr>, usize)> {
    let mut words = arguments.iter();
    let mut found = None;
    while let Some(word) = words.next() {
        let bytes = word.as_encoded_bytes();
        match bytes {
            b"--ignore-pool" => continue,
            b"--pool-threshold"
            | b"--gateway-lane"
            | b"--step-letter"
            | b"--step-letter-sha256" => {
                words.next()?;
                continue;
            }
            b"--" | b"-" => return Some((found, arguments.len() - words.len() - 1)),
            _ if !bytes.starts_with(b"-") => {
                return Some((found, arguments.len() - words.len() - 1));
            }
            _ => {}
        }
        let Some(index) = bytes
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(index, byte)| (*byte != b'P').then_some(index))
        else {
            continue;
        };
        if !matches!(
            bytes[index],
            b't' | b'C' | b's' | b'm' | b'e' | b'n' | b'r' | b'd'
        ) {
            return None;
        }
        let value = if index + 1 < bytes.len() {
            attached_value(word, index + 1)
        } else {
            words.next()?.as_os_str()
        };
        if bytes[index] == selected {
            found = Some(value);
        }
    }
    Some((found, arguments.len()))
}

/// The value attached to a short option, as the bytes after the option letter.
#[cfg(unix)]
fn attached_value(word: &OsStr, start: usize) -> &OsStr {
    OsStr::from_bytes(&word.as_bytes()[start..])
}

/// The value attached to a short option. A value that is not well-formed UTF-16
/// passes through unchanged, as a non-UTF-8 value does on Unix.
#[cfg(windows)]
#[allow(unsafe_code)]
fn attached_value(word: &OsStr, start: usize) -> &OsStr {
    // SAFETY: the caller matched the byte before `start` as an ASCII option
    // letter, and an encoded string may be split directly after such a character.
    unsafe { OsStr::from_encoded_bytes_unchecked(&word.as_encoded_bytes()[start..]) }
}

/// Read a continuation directory's parent as the effective root.
#[must_use]
pub fn resume_runs_root(arguments: &[OsString]) -> Option<&Path> {
    option_value(arguments, b'd').and_then(|value| Path::new(value).parent())
}

/// Choose the driver's effective absolute root, preferring a continuation.
#[must_use]
pub fn selected_runs_root(runs: Option<&Path>, arguments: &[OsString]) -> Option<PathBuf> {
    resume_runs_root(arguments)
        .or(runs)
        .filter(|path| path.is_absolute())
        .map(Path::to_path_buf)
}

#[cfg(all(test, windows))]
mod tests {
    use super::option_value;
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    /// ´test:unit:attached-windows-values-pass-through-unchanged´
    #[test]
    fn attached_windows_values_pass_through_unchanged() {
        let root = [OsString::from("-PdC:\\runs\\one")];
        assert_eq!(option_value(&root, b'd'), Some(OsStr::new("C:\\runs\\one")));
        let digest = ["--step-letter-sha256", "0a", "-dC:\\runs\\two"].map(OsString::from);
        assert_eq!(
            option_value(&digest, b'd'),
            Some(OsStr::new("C:\\runs\\two"))
        );
        let units = [u16::from(b'-'), u16::from(b'd'), 0xd800, u16::from(b'x')];
        let unpaired = [OsString::from_wide(&units)];
        let value = option_value(&unpaired, b'd').expect("attached value");
        assert!(value.encode_wide().eq([0xd800, u16::from(b'x')]));
    }
}
