//! Host rules of the session store: roots, spellings, names and replacement.
//!
//! A toggle command and a hook must derive the same file name from the same
//! project, so every rule that turns a host path or a foreign identity into a
//! state name has its one definition here.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Named refusal of a host rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostRefusal {
    /// The project root has no key that fits one file name.
    ProjectKeyUnrepresentable,
    /// The identity does not fit into one file name.
    NameNotRepresentable,
    /// The host names no user root.
    UserRootMissing,
    /// The host names no working directory.
    WorkingRootMissing,
}

impl HostRefusal {
    /// Stable diagnostic word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::ProjectKeyUnrepresentable => "project-key-unrepresentable",
            Self::NameNotRepresentable => "name-not-representable",
            Self::UserRootMissing => "user-root-missing",
            Self::WorkingRootMissing => "working-root-missing",
        }
    }
}

/// Longest file name of the host, in UTF-16 units.
#[cfg(windows)]
const MAX_NAME_UNITS: usize = 255;

/// Room left for a project key beside `orchestrator-disabled`.
#[cfg(windows)]
const MAX_KEY_UNITS: usize = MAX_NAME_UNITS - "orchestrator-disabled".len();

/// Room left for an identity beside the longest name built around it.
#[cfg(windows)]
const MAX_IDENTITY_UNITS: usize =
    MAX_NAME_UNITS - "orchestration-snapshot-".len() - "-current.md.tmp".len();

/// Unix separates components at the slash alone.
#[cfg(unix)]
const fn folds(character: char) -> bool {
    character == '/'
}

/// Windows forbids both separators, the drive and stream colon, wildcards,
/// quotes, redirections and control characters in a file name.
#[cfg(windows)]
const fn folds(character: char) -> bool {
    matches!(
        character,
        '\0'..='\x1f' | '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
    )
}

/// Whether Windows stores exactly this text as part of a file name.
///
/// Trailing dots and spaces are refused because the host drops them, which
/// would join two different identities in one file. Device names need no rule:
/// every state name starts with a role prefix.
#[cfg(windows)]
fn representable(name: &str, limit: usize) -> bool {
    !name.contains(folds) && !name.ends_with(['.', ' ']) && name.encode_utf16().count() <= limit
}

/// Fold a project root into the suffix of its flag names.
///
/// Every character the host forbids in a file name becomes a hyphen. Under Unix
/// that is the slash, and an overlong name is refused by the filesystem call
/// that receives it.
///
/// # Errors
/// Never fails on this host.
#[cfg(unix)]
pub fn project_key(root: &Path) -> Result<String, HostRefusal> {
    Ok(root.to_string_lossy().replace(folds, "-"))
}

/// Fold a project root into the suffix of its flag names.
///
/// Every character the host forbids in a file name becomes a hyphen. The root is
/// first resolved to the spelling the filesystem stores, so letter case, short
/// names and separators of the caller do not change the key.
///
/// # Errors
/// Refuses a root that cannot be resolved, is not Unicode, or whose key exceeds
/// one file name. A key is never shortened. A root that names a drive or a
/// leading separator without being absolute (`/c/work`, `\work`, `C:work`) is
/// refused too: its key would never match the one of the absolute root.
#[cfg(windows)]
pub fn project_key(root: &Path) -> Result<String, HostRefusal> {
    use std::path::Component;

    if !root.is_absolute()
        && matches!(
            root.components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        )
    {
        return Err(HostRefusal::ProjectKeyUnrepresentable);
    }
    resolved(root)
        .ok()
        .and_then(|root| root.to_str().map(|text| text.replace(folds, "-")))
        .filter(|key| representable(key, MAX_KEY_UNITS))
        .ok_or(HostRefusal::ProjectKeyUnrepresentable)
}

/// Admit a session identity as part of a state file name.
///
/// Unix passes the identity through; a slash names a missing directory and is
/// refused by the filesystem call that receives it.
///
/// # Errors
/// Never fails on this host.
#[cfg(unix)]
pub const fn state_component(identity: &str) -> Result<&str, HostRefusal> {
    Ok(identity)
}

/// Admit a session identity as part of a state file name.
///
/// Windows would read a colon as an alternate data stream of another file and a
/// backslash as a directory, so the text is checked before any path is built.
///
/// # Errors
/// Refuses forbidden characters, trailing dots or spaces and overlong text.
#[cfg(windows)]
pub fn state_component(identity: &str) -> Result<&str, HostRefusal> {
    if representable(identity, MAX_IDENTITY_UNITS) {
        Ok(identity)
    } else {
        Err(HostRefusal::NameNotRepresentable)
    }
}

/// User root of the host: `HOME`, as given.
///
/// # Errors
/// Refuses when `HOME` is not set.
#[cfg(unix)]
pub fn user_root() -> Result<PathBuf, HostRefusal> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(HostRefusal::UserRootMissing)
}

/// User root of the host: the profile directory. `HOME` is not read.
///
/// # Errors
/// Refuses when the host names no profile directory.
#[cfg(windows)]
pub fn user_root() -> Result<PathBuf, HostRefusal> {
    std::env::home_dir()
        .filter(|home| !home.as_os_str().is_empty())
        .ok_or(HostRefusal::UserRootMissing)
}

/// Working root of the session: `PWD`, the shell's unresolved spelling.
///
/// # Errors
/// Refuses when `PWD` is not set or not Unicode.
#[cfg(unix)]
pub fn working_root() -> Result<PathBuf, HostRefusal> {
    std::env::var("PWD")
        .map(PathBuf::from)
        .map_err(|_| HostRefusal::WorkingRootMissing)
}

/// Working root of the session: the process working directory. `PWD` is not
/// read, because a POSIX shell sets it to a spelling this host cannot open.
///
/// # Errors
/// Refuses when the working directory cannot be read.
#[cfg(windows)]
pub fn working_root() -> Result<PathBuf, HostRefusal> {
    std::env::current_dir().map_err(|_| HostRefusal::WorkingRootMissing)
}

/// Spelling under which roots are compared: Unix compares them as given.
///
/// # Errors
/// Never fails on this host.
#[cfg(unix)]
pub fn resolved(path: &Path) -> io::Result<PathBuf> {
    Ok(path.to_path_buf())
}

/// Spelling under which roots are compared: Windows reaches one directory
/// through several spellings, so the stored one is asked from the filesystem and
/// returned without its verbatim prefix.
///
/// A relative path is returned as given. Of a missing path the nearest existing
/// ancestor is resolved and the missing rest keeps its given spelling, so a
/// deleted directory still compares below its boundary.
///
/// # Errors
/// Returns every resolution failure other than a missing entry.
#[cfg(windows)]
pub fn resolved(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    match fs::canonicalize(path) {
        Ok(stored) => return Ok(without_verbatim_prefix(&stored)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors().skip(1) {
        let stored = match fs::canonicalize(ancestor) {
            Ok(stored) => without_verbatim_prefix(&stored),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let Ok(rest) = path.strip_prefix(ancestor) else {
            break;
        };
        // Joined as text: a rest such as `a:b` would replace the whole path.
        let mut spelled = stored.join("").into_os_string();
        spelled.push(rest);
        return Ok(PathBuf::from(spelled));
    }
    Ok(path)
}

/// Rewrite a verbatim drive or share prefix into its ordinary form.
#[cfg(windows)]
fn without_verbatim_prefix(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::path::{Component, Prefix};

    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return path.to_path_buf();
    };
    let mut plain = OsString::new();
    match prefix.kind() {
        Prefix::VerbatimDisk(letter) => plain.push(format!("{}:", char::from(letter))),
        Prefix::VerbatimUNC(server, share) => {
            plain.push(r"\\");
            plain.push(server);
            plain.push(r"\");
            plain.push(share);
        }
        _ => return path.to_path_buf(),
    }
    plain.push(components.as_path());
    PathBuf::from(plain)
}

/// Signed distance of the modification time from the Unix epoch.
fn epoch_nanos(metadata: &Metadata) -> Option<i128> {
    match metadata.modified().ok()?.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).ok(),
        Err(before) => i128::try_from(before.duration().as_nanos())
            .ok()
            .map(|nanos| -nanos),
    }
}

/// Modification time in nanoseconds since the Unix epoch.
///
/// NTFS stores steps of 100 nanoseconds. `None` marks a time outside the range.
#[must_use]
pub fn modified_nanos(metadata: &Metadata) -> Option<i64> {
    i64::try_from(epoch_nanos(metadata)?).ok()
}

/// Modification time in whole seconds since the Unix epoch, rounded down.
#[must_use]
pub fn modified_seconds(metadata: &Metadata) -> Option<i128> {
    Some(epoch_nanos(metadata)?.div_euclid(1_000_000_000))
}

/// Whether a transcript path lies inside a `subagents` directory.
///
/// The separators are those of the host; the directory needs a parent and a
/// member, so a file or project of that name is no subagent transcript.
#[must_use]
pub fn is_subagent_transcript(path: &str) -> bool {
    let mut parts = path.split(std::path::is_separator);
    parts.next();
    parts.next_back();
    parts.any(|part| part == "subagents")
}

/// Whether a failed lookup proves that the entry is absent.
#[cfg(unix)]
#[must_use]
pub fn proves_absence(_path: &Path, error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

/// Whether a failed lookup proves that the entry is absent.
///
/// Windows also reports a file in the place of a parent directory as not found;
/// that is a damaged store, not an absent entry.
#[cfg(windows)]
#[must_use]
pub fn proves_absence(path: &Path, error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound && !path.ancestors().skip(1).any(Path::is_file)
}

/// Replace `to` by `from` in one step.
///
/// # Errors
/// Returns the rename failure.
#[cfg(unix)]
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Replace `to` by `from` in one step, outlasting a brief foreign handle.
///
/// # Errors
/// Returns the last rename failure once the retries are used up.
#[cfg(windows)]
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    outlasting_foreign_handles(|| fs::rename(from, to))
}

/// Remove a state file.
///
/// # Errors
/// Returns the removal failure.
#[cfg(unix)]
pub fn remove_file(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

/// Remove a state file, outlasting a brief foreign handle.
///
/// # Errors
/// Returns the last removal failure once the retries are used up.
#[cfg(windows)]
pub fn remove_file(path: &Path) -> io::Result<()> {
    outlasting_foreign_handles(|| fs::remove_file(path))
}

/// Run one file operation until no other program holds the file.
///
/// A scanner or indexer that holds a file without delete sharing makes renaming
/// and removal fail for a moment, so those failures are retried with pauses of at
/// most 1275 ms together. Most callers are hooks, for which the harness and the
/// person in front of it wait. One event replaces a few files in a row and must end
/// before the harness gives up on it, so the retries do not outlast the minutes for
/// which the host can hold a file that was published shortly before. The operation
/// then fails, the old file stays complete and the caller records or reports it.
#[cfg(windows)]
fn outlasting_foreign_handles(operation: impl Fn() -> io::Result<()>) -> io::Result<()> {
    // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
    const HELD: [i32; 3] = [5, 32, 33];
    for delay in [5, 10, 20, 40, 80, 160, 320, 640] {
        match operation() {
            Err(error)
                if error
                    .raw_os_error()
                    .is_some_and(|code| HELD.contains(&code)) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            settled => return settled,
        }
    }
    operation()
}

#[cfg(test)]
mod tests;
