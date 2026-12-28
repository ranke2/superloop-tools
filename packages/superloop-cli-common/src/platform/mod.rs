//! Platform operations whose system calls have one home in the workspace.
//!
//! The name rule, the durability vocabulary and the derivation of entry marks are
//! pure and exist on every host. Every other module is a Windows leaf: Unix consumers keep their own
//! system calls beside their code, and no operation here has a Unix body that
//! could pass without doing its work.
//!
//! Each leaf states its contract at the operation. Refusals are values of the
//! error type; no operation reports a weaker result than the caller asked for.

use std::ffi::OsStr;

#[cfg(not(any(unix, windows)))]
compile_error!("the platform operations are defined for Unix and Windows hosts only");

#[cfg(windows)]
pub mod access;
#[cfg(windows)]
pub mod channel;
#[cfg(windows)]
pub mod clock;
#[cfg(windows)]
pub mod collect;
#[cfg(windows)]
pub mod confine;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod dir;
pub mod entry_mark;
#[cfg(windows)]
mod ffi;
#[cfg(windows)]
pub mod handle;
#[cfg(windows)]
pub mod identity;
#[cfg(windows)]
pub mod lock;
#[cfg(windows)]
pub mod named_unit;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod publish;
#[cfg(windows)]
pub mod trusted;
#[cfg(windows)]
pub mod unit;

#[cfg(windows)]
pub use ffi::{SystemError, detail};

/// Longest name NTFS stores for one component, in UTF-16 code units.
const COMPONENT_MAX_UNITS: usize = 255;

/// What a publication established about surviving a power loss.
///
/// The value names what was done, so a report cannot claim more than that.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Durability {
    /// The file and its directory entry were synchronized. Unix only.
    DirectorySynced,
    /// Write-through was requested from the host; its survival of a power loss
    /// is unmeasured. This is the strongest value a Windows publication returns.
    Requested,
    /// The caller asked for no durability.
    NotRequested,
}

/// Why a name cannot be one Windows path component.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NameRefusal {
    #[error("name-not-representable: the name is empty")]
    Empty,
    #[error("name-not-representable: the name is not Unicode text")]
    NotText,
    #[error("name-not-representable: the name refers to a directory by position")]
    Relative,
    /// A separator, a stream colon, a wildcard, a control character or another
    /// character that Windows excludes from names.
    #[error("name-not-representable: character {0:?} is excluded from names")]
    Character(char),
    #[error("name-not-representable: the name ends in a space or a dot")]
    TrailingSpaceOrDot,
    #[error("name-not-representable: the name is reserved for a device")]
    Device,
    #[error("name-not-representable: the name exceeds {COMPONENT_MAX_UNITS} UTF-16 units")]
    TooLong,
}

/// Accept `name` only if Windows stores and reopens it as exactly one component.
///
/// The Windows rule applies on every host, so its tests run on every host. Opens
/// relative to a directory handle bypass the Win32 name checks; this function is
/// the check they rely on. A colon would address an alternate data stream. The
/// comparison of accepted names stays case-insensitive on the host, and an
/// existing 8.3 short name passes because its form is an ordinary name.
///
/// # Errors
/// Returns the first rule that the name breaks. Nothing is shortened or replaced.
pub fn validate_component(name: &OsStr) -> Result<&str, NameRefusal> {
    let name = name.to_str().ok_or(NameRefusal::NotText)?;
    if name.is_empty() {
        return Err(NameRefusal::Empty);
    }
    if name == "." || name == ".." {
        return Err(NameRefusal::Relative);
    }
    if let Some(excluded) = name.chars().find(|character| {
        *character < ' '
            || matches!(
                character,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
            )
    }) {
        return Err(NameRefusal::Character(excluded));
    }
    if name.ends_with([' ', '.']) {
        return Err(NameRefusal::TrailingSpaceOrDot);
    }
    if is_device(name) {
        return Err(NameRefusal::Device);
    }
    if name.encode_utf16().count() > COMPONENT_MAX_UNITS {
        return Err(NameRefusal::TooLong);
    }
    Ok(name)
}

/// Whether Windows resolves the name to a device, with or without an extension.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    stem.strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|port| {
            matches!(
                port,
                "1" | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{b9}"
                    | "\u{b2}"
                    | "\u{b3}"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::{NameRefusal, validate_component};
    use std::ffi::OsStr;
    use std::fs;
    use std::path::Path;

    /// Every system call has its home in this layer, and the package builds with a
    /// stable compiler. The split word keeps this file free of what it looks for.
    /// ´test:unit:system-interface-stays-inside-the-platform-layer´
    #[test]
    fn system_interface_stays_inside_the_platform_layer() {
        let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let layer = sources.join("platform");
        let mut pending = vec![sources];
        let (mut inside, mut outside) = (0, 0);
        while let Some(path) = pending.pop() {
            if path.is_dir() {
                let entries = fs::read_dir(&path).expect("source directory");
                pending.extend(entries.map(|entry| entry.expect("source entry").path()));
                continue;
            }
            let source = fs::read_to_string(&path).expect("source text");
            let unstable = concat!("feature", "(");
            assert!(
                !source.contains(unstable),
                "{unstable} in {}",
                path.display()
            );
            if path.starts_with(&layer) {
                inside += usize::from(source.contains("windows_sys"));
                continue;
            }
            outside += 1;
            for marker in [
                "windows_sys",
                "windows_link",
                "raw-dylib",
                "extern \"system\"",
            ] {
                assert!(!source.contains(marker), "{marker} in {}", path.display());
            }
        }
        // Without these counts a moved directory would let the guard pass unread.
        assert!(inside > 0 && outside > 0);
    }

    /// ´test:unit:component-rule-refuses-names-windows-redirects´
    #[test]
    fn component_rule_refuses_names_windows_redirects() {
        for (name, refusal) in [
            ("", NameRefusal::Empty),
            (".", NameRefusal::Relative),
            ("..", NameRefusal::Relative),
            ("a/b", NameRefusal::Character('/')),
            ("a\\b", NameRefusal::Character('\\')),
            ("file:stream", NameRefusal::Character(':')),
            ("a\0b", NameRefusal::Character('\0')),
            ("a\u{1f}", NameRefusal::Character('\u{1f}')),
            ("name.", NameRefusal::TrailingSpaceOrDot),
            ("name ", NameRefusal::TrailingSpaceOrDot),
            ("nul", NameRefusal::Device),
            ("NUL.tar.gz", NameRefusal::Device),
            ("con .txt", NameRefusal::Device),
            ("Com1.log", NameRefusal::Device),
            ("lpt\u{b2}", NameRefusal::Device),
        ] {
            assert_eq!(
                validate_component(OsStr::new(name)),
                Err(refusal),
                "{name:?}"
            );
        }
        let long = "\u{1f600}".repeat(128);
        assert_eq!(
            validate_component(OsStr::new(&long)),
            Err(NameRefusal::TooLong)
        );
    }

    /// The error's own text names the operation alone; the shared text adds the reason and
    /// repeats nothing where an error has no source.
    /// ´test:unit:error-text-carries-the-reason-of-the-host´
    #[cfg(windows)]
    #[test]
    fn error_text_carries_the_reason_of_the_host() {
        let error = super::SystemError::from_win32("probe", 5);
        assert_eq!(error.to_string(), "probe failed");
        let reason = std::io::Error::from_raw_os_error(5);
        assert_eq!(super::detail(&error), format!("probe failed: {reason}"));
        assert_eq!(
            super::detail(&NameRefusal::Empty),
            NameRefusal::Empty.to_string()
        );
    }

    /// ´test:unit:component-rule-keeps-ordinary-names´
    #[test]
    fn component_rule_keeps_ordinary_names() {
        let longest = "a".repeat(255);
        for name in [
            ".config",
            "console",
            "com10",
            "COM0",
            "nul-record",
            "two words",
            longest.as_str(),
        ] {
            assert_eq!(validate_component(OsStr::new(name)), Ok(name));
        }
    }
}
