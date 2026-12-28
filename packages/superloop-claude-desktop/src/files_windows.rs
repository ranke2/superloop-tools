//! Windows leaves of the application-state access.
//!
//! Opens and listings stand on held directories, so no component of an input is
//! a link, and every read goes through a handle that leaves the access time
//! alone. The way the application locks its state is unmeasured, so a present
//! lock file and every write step refuse by name.

use std::error::Error;
use std::fmt;
use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Entry, EntryKind};
use superloop_cli_common::platform::validate_component;

const LOCK_PROBE: &str = "a measured application-lock probe";
const PRESERVED_ACCESS_TIMES: &str = "reads that preserve access times";

/// A property that the host lacks. [`name_refusal`] adds the command.
#[derive(Debug)]
struct Requires(&'static str);

impl fmt::Display for Requires {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "requires {}", self.0)
    }
}

impl Error for Requires {}

/// Refuse because the host lacks `property`.
pub fn requires(property: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, Requires(property))
}

/// Spell a refusal of [`requires`] with its command; other errors stay as they are.
pub fn name_refusal(command: &str, error: io::Error) -> io::Error {
    let named = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<Requires>())
        .map(|refusal| format!("host-unsupported: {command} {refusal}"));
    named.map_or(error, |text| {
        io::Error::new(io::ErrorKind::Unsupported, text)
    })
}

/// Keep the absence of an object distinguishable; every other cause is a refusal.
fn io_error(error: DirError) -> io::Error {
    match error {
        DirError::NotFound => io::Error::new(io::ErrorKind::NotFound, error),
        error => io::Error::other(error),
    }
}

/// Open for reading without a change of the access time.
///
/// Only an object that opens for a plain read lacks the property and not the access.
fn preserving<T>(open: impl Fn(Access) -> Result<T, DirError>) -> io::Result<T> {
    open(Access::ReadPreserving).map_err(|error| match error {
        DirError::System(_) if open(Access::Read).is_ok() => requires(PRESERVED_ACCESS_TIMES),
        error => io_error(error),
    })
}

/// Hold the parent folder of an input and pass on the input's name.
fn parent_and_name(path: &Path) -> io::Result<(Dir, &Path)> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::other("input has no parent folder"));
    };
    let parent = Dir::open_root_with(parent, Access::Traverse).map_err(io_error)?;
    Ok((parent, Path::new(name)))
}

/// Open one input below its held parent folder, without following a link or
/// changing its access time.
///
/// The open shares reading, writing and deletion, so it does not stop a program
/// that replaces the file.
pub fn open(path: &Path) -> io::Result<File> {
    let (parent, name) = parent_and_name(path)?;
    preserving(|access| parent.open_file(name, access))
}

/// List a held directory in name order without changing its access time. An absent
/// directory is empty.
pub fn list(path: &Path) -> io::Result<Vec<PathBuf>> {
    let directory = match preserving(|access| Dir::open_root_with(path, access)) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    entry_paths(path, &directory.read_dir().map_err(io_error)?)
}

/// Join listed names to their folder and refuse the whole view for one bad entry.
///
/// A stored name that ends in a dot would address its neighbour as a path.
fn entry_paths(folder: &Path, entries: &[Entry]) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in entries {
        if entry.kind == EntryKind::Link {
            return Err(io::Error::other("application-state link refused"));
        }
        paths.push(folder.join(validate_component(&entry.name).map_err(io::Error::other)?));
    }
    paths.sort();
    Ok(paths)
}

/// Decide whether the application is open. An absent lock file means closed.
///
/// The way the application locks an existing file is unmeasured, so its presence
/// refuses instead of reporting either state.
pub fn app_running(path: &Path) -> io::Result<bool> {
    let lock = parent_and_name(path)
        .and_then(|(parent, name)| parent.open_file(name, Access::Traverse).map_err(io_error));
    match lock {
        Ok(_) => Err(requires(LOCK_PROBE)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse the first step of every write: no probe shows that the application is closed.
pub fn backup(_root: &Path, _prefix: &str) -> io::Result<PathBuf> {
    Err(requires(LOCK_PROBE))
}

/// Refuse to append to the application's log, by the rule of [`backup`].
pub fn open_append(_log: &Path) -> io::Result<File> {
    Err(requires(LOCK_PROBE))
}

/// Refuse to publish a session index, by the rule of [`backup`].
pub fn replace(_destination: &Path, _source: &[u8], _metadata: &Metadata) -> io::Result<()> {
    Err(requires(LOCK_PROBE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::fs;
    use std::process::Command;

    fn entry(name: &str, kind: EntryKind) -> Entry {
        Entry {
            name: OsString::from(name),
            kind,
        }
    }

    fn refusal<T: fmt::Debug>(result: io::Result<T>) -> String {
        name_refusal("probe", result.expect_err("refusal")).to_string()
    }

    /// ´test:unit:windows-listing-is-ordered-and-refuses-links-and-redirected-names´
    #[test]
    fn windows_listing_is_ordered_and_refuses_links_and_redirected_names() {
        let folder = Path::new("C:\\state");
        let plain = [
            entry("b", EntryKind::File),
            entry("a", EntryKind::Directory),
        ];
        assert_eq!(
            entry_paths(folder, &plain).expect("plain listing"),
            [folder.join("a"), folder.join("b")]
        );
        for refused in [entry("c", EntryKind::Link), entry("a.", EntryKind::File)] {
            entry_paths(folder, &[plain[0].clone(), refused]).expect_err("refused listing");
        }
    }

    /// The rule lets the owner read both objects and not write their attributes.
    /// ´test:unit:windows-reads-without-the-preserving-right-refuse-by-name´
    #[test]
    fn windows_reads_without_the_preserving_right_refuse_by_name() {
        let root = tempfile::tempdir().expect("fixture root");
        let file = root.path().join("input");
        let folder = root.path().join("folder");
        fs::write(&file, b"bytes").expect("input");
        fs::create_dir(&folder).expect("folder");
        assert!(open(&file).is_ok() && list(&folder).is_ok(), "control");
        for limited in [&file, &folder] {
            let output = Command::new("icacls")
                .arg(limited)
                .args(["/inheritance:r", "/grant", "*S-1-3-4:(RX)"])
                .output()
                .expect("access rule");
            assert!(output.status.success(), "{output:?}");
        }
        let expected = "host-unsupported: probe requires reads that preserve access times";
        assert_eq!(refusal(open(&file)), expected);
        assert_eq!(refusal(list(&folder)), expected);
    }

    /// ´test:unit:windows-reads-return-the-state-and-absence-stays-absence´
    #[test]
    fn windows_reads_return_the_state_and_absence_stays_absence() {
        let root = tempfile::tempdir().expect("fixture root");
        let file = root.path().join("input");
        let absent = root.path().join("absent");
        assert_eq!(list(&absent).expect("absent folder"), Vec::<PathBuf>::new());
        assert_eq!(
            open(&absent).expect_err("absent file").kind(),
            io::ErrorKind::NotFound
        );
        fs::write(&file, b"bytes").expect("input");
        assert_eq!(crate::files::read(&file).expect("input"), b"bytes");
        assert_eq!(list(root.path()).expect("folder"), [file]);
    }

    /// ´test:unit:windows-lock-file-presence-refuses-and-absence-means-closed´
    #[test]
    fn windows_lock_file_presence_refuses_and_absence_means_closed() {
        let root = tempfile::tempdir().expect("fixture root");
        let lock = root.path().join("LOCK");
        assert!(!app_running(&lock).expect("absent lock file"));
        fs::write(&lock, b"").expect("lock file");
        assert_eq!(
            refusal(app_running(&lock)),
            "host-unsupported: probe requires a measured application-lock probe"
        );
    }

    /// ´test:unit:windows-write-steps-refuse-and-leave-the-folder-unchanged´
    #[test]
    fn windows_write_steps_refuse_and_leave_the_folder_unchanged() {
        let root = tempfile::tempdir().expect("fixture root");
        let state = root.path().join("state");
        fs::write(&state, b"kept").expect("state");
        let metadata = fs::metadata(&state).expect("metadata");
        let expected = "host-unsupported: probe requires a measured application-lock probe";
        assert_eq!(refusal(backup(&state, "backup")), expected);
        assert_eq!(refusal(open_append(&state)), expected);
        assert_eq!(refusal(replace(&state, b"new", &metadata)), expected);
        assert_eq!(fs::read(&state).expect("state"), b"kept");
        assert_eq!(fs::read_dir(root.path()).expect("folder").count(), 1);
    }

    /// ´test:unit:windows-other-errors-are-not-named-as-host-refusals´
    #[test]
    fn windows_other_errors_are_not_named_as_host_refusals() {
        let error = io::Error::new(io::ErrorKind::Unsupported, "device answer");
        assert_eq!(name_refusal("probe", error).to_string(), "device answer");
    }
}
