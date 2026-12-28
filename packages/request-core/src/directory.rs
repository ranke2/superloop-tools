//! The held directory that callers pass to every storage operation.

#[cfg(windows)]
use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    os::windows::io::AsHandle as _,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(windows)]
use superloop_cli_common::platform::{
    access::{AccessError, AccessPolicy, create_new_with},
    dir::{Access, Dir, DirError},
    identity::Principal,
    publish::PublishError,
    validate_component,
};

#[cfg(windows)]
use crate::Error;

/// A held directory. An open descriptor pins the directory object itself.
#[cfg(unix)]
pub type Directory = std::fs::File;

/// A held directory whose name stays in place.
///
/// The handle shares no deletion, so the host refuses to rename or remove the directory while the value lives. Every storage operation
/// opens its files relative to this handle and follows no link.
#[cfg(windows)]
#[derive(Debug)]
pub struct Directory {
    held: Arc<Dir>,
}

#[cfg(windows)]
impl Directory {
    /// Hold one existing directory whose own name is not a link.
    ///
    /// Links in earlier components are resolved, as they are for an opened
    /// descriptor on other hosts. The directory's own name is not resolved: it
    /// joins its resolved parent, and the platform layer opens that path one
    /// component at a time and refuses a link in each.
    ///
    /// The caller remains responsible for the custody of the path, as it is for
    /// an opened descriptor on other hosts.
    ///
    /// # Errors
    /// Refuses a missing path, a name that is not a directory, a directory name
    /// that is itself a reparse point, and a directory another handle opened for
    /// deletion or that the caller may not write. A network share, a drive root
    /// and storage other than a local NTFS volume are refused with
    /// `host-unsupported` and the kind `Unsupported`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        // A trailing separator would select a link's target instead of the link.
        let named: PathBuf = std::path::absolute(path)?.components().collect();
        let resolved = match (named.parent(), named.file_name()) {
            (Some(parent), Some(name)) => parent.canonicalize()?.join(name),
            // A root has no name that could be a link.
            _ => named.canonicalize()?,
        };
        let held = Dir::open_root(&resolved).map_err(|error| open_failure(&error))?;
        Ok(Self::from_held(held))
    }

    pub(crate) fn from_held(held: Dir) -> Self {
        Self {
            held: Arc::new(held),
        }
    }

    /// The platform layer's directory, for operations relative to its handle.
    pub(crate) fn held(&self) -> &Dir {
        &self.held
    }

    pub(crate) fn metadata(&self) -> io::Result<Metadata> {
        File::from(self.held.as_handle().try_clone_to_owned()?).metadata()
    }

    /// A second holder of the same handle.
    #[allow(clippy::unnecessary_wraps)] // Callers share the signature of an opened descriptor.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            held: Arc::clone(&self.held),
        })
    }

    /// Always refuses: this host never reports a directory entry as durable.
    /// Callers ask [`declared_durability`] before any effect, which keeps the
    /// refusal's own class.
    pub(crate) fn sync_all(&self) -> io::Result<()> {
        declared_durability(self).map_err(io::Error::other)
    }

    /// The path of one basename inside the held directory.
    #[cfg(test)]
    pub(crate) fn child(&self, name: &str) -> PathBuf {
        self.held
            .current_path()
            .expect("held directory path")
            .join(name)
    }
}

/// The error with the host's reason, which its own text leaves to the source.
#[cfg(windows)]
pub fn reason(error: &dyn std::error::Error) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}"))
}

/// The refusal of a directory that the platform layer did not hold. A resolved
/// path whose form the layer refuses names a network share or a drive root.
#[cfg(windows)]
fn open_failure(error: &DirError) -> io::Error {
    let kind = match error {
        DirError::NotFound => io::ErrorKind::NotFound,
        DirError::LinkRefused(_) | DirError::KindMismatch => io::ErrorKind::NotADirectory,
        DirError::StorageUnsupported(_) | DirError::PathForm => {
            return io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "host-unsupported: request storage requires a directory below the root of a local NTFS volume: {error}"
                ),
            );
        }
        DirError::System(error) => error.code().map_or(io::ErrorKind::Other, |code| {
            io::Error::from_raw_os_error(code.cast_signed()).kind()
        }),
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, reason(error))
}

/// Open one checked basename as a file without following a link, or report that
/// the name is absent.
#[cfg(windows)]
pub fn open_file(
    directory: &Directory,
    name: &str,
    access: Access,
) -> Result<Option<File>, String> {
    match directory.held().open_file(Path::new(name), access) {
        Ok(file) => Ok(Some(file)),
        Err(DirError::NotFound) => Ok(None),
        Err(error) => Err(reason(&error)),
    }
}

/// Create one file that grants its owner alone access from its first moment, or
/// report that its name is occupied.
#[cfg(windows)]
pub fn create_private(directory: &Directory, name: &str) -> Result<Option<File>, String> {
    let owner = Principal::current().map_err(|error| reason(&error))?;
    let policy = AccessPolicy::owner_only(owner);
    match create_new_with(directory.held(), OsStr::new(name), &policy) {
        Ok(file) => Ok(Some(file)),
        Err(AccessError::Dir(DirError::AlreadyExists)) => Ok(None),
        Err(error) => Err(reason(&error)),
    }
}

/// Class a failed publication. A failure after the rename leaves the new bytes
/// under the final name, so it is uncertain rather than without effect.
#[cfg(windows)]
pub fn publication_failure(error: &PublishError) -> Error {
    let class = if error.is_unsettled() {
        "requests-commit-uncertain"
    } else {
        "requests-storage"
    };
    Error::new(class, reason(error))
}

/// The refusal of an operation whose contract needs established durability. The
/// host accepts a request to write `object` through and confirms nothing.
#[cfg(windows)]
pub fn undeclared_durability(command: &str, object: &str) -> Error {
    Error::new(
        "durability-undeclared",
        format!("{command} requires a declared durability for {object}"),
    )
}

/// Refuse a publication before any effect: directory entries carry no declared
/// durability on this host, and a later sync could not establish it.
#[cfg(windows)]
pub fn declared_durability(_directory: &Directory) -> Result<(), Error> {
    Err(undeclared_durability(
        "request publication",
        "directory entries",
    ))
}

/// Refuse a basename that this host reads as a stream, a device, a different
/// name or no name at all.
#[cfg(windows)]
pub fn representable(name: &str) -> Result<(), Error> {
    validate_component(OsStr::new(name))
        .map(|_name| ())
        .map_err(|_refusal| {
            Error::new(
                "name-not-representable",
                "storage name is not a plain file name on this host",
            )
        })
}

/// Hold a fixture directory through the host's own directory type.
#[cfg(all(test, unix))]
pub fn hold(path: impl AsRef<std::path::Path>) -> std::io::Result<Directory> {
    std::fs::File::open(path)
}

/// Hold a fixture directory through the host's own directory type.
#[cfg(all(test, windows))]
pub fn hold(path: impl AsRef<Path>) -> io::Result<Directory> {
    Directory::open(path)
}

#[cfg(all(test, windows))]
pub mod tests {
    use std::{
        fs::{self, File},
        io::ErrorKind,
        os::windows::io::AsHandle as _,
        path::Path,
        process::Command,
    };

    use superloop_cli_common::platform::{
        dir::{Access, Dir, DirError, identity},
        publish::{PublishError, move_between, request_directory_flush},
    };

    use super::{Directory, create_private, open_failure, publication_failure, representable};

    /// Make a junction, the link kind that needs no privilege.
    pub fn junction(parent: &Path, link: &str, target: &str) {
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J", link, target])
            .current_dir(parent)
            .output()
            .expect("junction command");
        assert!(made.status.success());
    }

    /// ´test:unit:windows-directory-opening-refuses-a-junction-as-its-own-name´
    #[test]
    fn windows_directory_opening_refuses_a_junction_as_its_own_name() {
        let temp = tempfile::tempdir().expect("root");
        let inner = temp.path().join("target").join("inner");
        fs::create_dir_all(&inner).expect("target directory");
        junction(temp.path(), "link", "target");
        let link = temp.path().join("link");
        assert!(link.join("inner").is_dir());
        for path in [link.clone(), link.join(""), link.join(".")] {
            let refusal = Directory::open(&path).expect_err("junction refusal");
            assert_eq!(
                refusal.kind(),
                ErrorKind::NotADirectory,
                "{}",
                path.display()
            );
            assert!(refusal.to_string().contains("is a link"), "{refusal}");
        }
        let held = Directory::open(link.join("inner")).expect("directory behind a junction");
        fs::write(held.child("record"), b"bytes").expect("record");
        assert_eq!(fs::read(inner.join("record")).expect("target"), b"bytes");
    }

    /// ´test:unit:windows-directory-opening-names-the-reason-of-a-refusal´
    #[test]
    fn windows_directory_opening_names_the_reason_of_a_refusal() {
        const UNSUPPORTED: &str = "host-unsupported: request storage requires a directory below the root of a local NTFS volume: ";
        for (error, kind, prefix) in [
            (
                DirError::StorageUnsupported("FAT32".into()),
                ErrorKind::Unsupported,
                UNSUPPORTED,
            ),
            (DirError::PathForm, ErrorKind::Unsupported, UNSUPPORTED),
            (DirError::NotFound, ErrorKind::NotFound, ""),
            (
                DirError::LinkRefused("link".into()),
                ErrorKind::NotADirectory,
                "",
            ),
            (DirError::KindMismatch, ErrorKind::NotADirectory, ""),
            (DirError::Busy, ErrorKind::Other, ""),
        ] {
            let refusal = open_failure(&error);
            assert_eq!(refusal.kind(), kind, "{error}");
            assert_eq!(refusal.to_string(), format!("{prefix}{error}"));
        }
        let temp = tempfile::tempdir().expect("root");
        let drive = temp.path().ancestors().last().expect("drive root");
        let refusal = Directory::open(drive).expect_err("drive root");
        assert_eq!(refusal.kind(), ErrorKind::Unsupported);
        assert!(refusal.to_string().starts_with(UNSUPPORTED), "{refusal}");
    }

    /// ´test:unit:windows-publication-class-separates-both-sides-of-the-rename´
    #[test]
    fn windows_publication_class_separates_both_sides_of_the_rename() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        fs::create_dir(directory.child("target")).expect("target");
        // The host renames into this directory and refuses to flush it.
        let target = fs::canonicalize(directory.child("target")).expect("resolved target");
        let target = Dir::open_root_with(&target, Access::Read).expect("read-only target");
        fs::write(directory.child("staged"), b"new").expect("staged bytes");
        let staged = File::open(directory.child("staged")).expect("staged file");
        let staged = identity(staged.as_handle()).expect("staged identity");
        let after = move_between(
            directory.held(),
            "staged".as_ref(),
            staged,
            None,
            &target,
            "record".as_ref(),
            true,
        )
        .expect_err("refused flush after the rename");
        assert_eq!(
            fs::read(directory.child("target").join("record")).expect("renamed file"),
            b"new"
        );
        let before = request_directory_flush(&target).expect_err("refused flush alone");
        for (error, class) in [
            (after, "requests-commit-uncertain"),
            (before, "requests-storage"),
            (PublishError::Exists, "requests-storage"),
        ] {
            assert_eq!(publication_failure(&error).class, class, "{error}");
        }
    }

    /// ´test:unit:held-windows-directory-refuses-replacement-until-dropped´
    #[test]
    fn held_windows_directory_refuses_replacement_until_dropped() {
        let temp = tempfile::tempdir().expect("root");
        let path = temp.path().join("held");
        let moved = temp.path().join("moved");
        fs::create_dir(&path).expect("directory");
        let directory = Directory::open(&path).expect("held directory");
        let second = directory.try_clone().expect("second holder");
        assert!(directory.metadata().expect("metadata").is_dir());
        drop(directory);
        assert!(fs::rename(&path, &moved).is_err());
        assert!(path.is_dir());
        drop(second);
        fs::rename(&path, &moved).expect("released directory");
    }

    /// ´test:unit:windows-directory-opening-refuses-files-and-missing-paths´
    #[test]
    fn windows_directory_opening_refuses_files_and_missing_paths() {
        let temp = tempfile::tempdir().expect("root");
        let file = temp.path().join("file");
        fs::write(&file, b"bytes").expect("file");
        for (path, kind) in [
            (file, ErrorKind::NotADirectory),
            (temp.path().join("missing"), ErrorKind::NotFound),
            (temp.path().join("missing/below"), ErrorKind::NotFound),
        ] {
            assert_eq!(
                Directory::open(&path).expect_err("refused path").kind(),
                kind,
                "{}",
                path.display()
            );
        }
        assert!(!temp.path().join("missing").exists());
    }

    /// ´test:unit:windows-directory-never-reports-durable-entries´
    #[test]
    fn windows_directory_never_reports_durable_entries() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        let error = directory.sync_all().expect_err("undeclared durability");
        assert!(error.to_string().starts_with("durability-undeclared: "));
    }

    /// ´test:unit:windows-private-creation-keeps-an-occupied-name´
    #[test]
    fn windows_private_creation_keeps_an_occupied_name() {
        let temp = tempfile::tempdir().expect("root");
        let directory = Directory::open(temp.path()).expect("held directory");
        fs::write(directory.child("Record"), b"old").expect("occupied name");
        assert!(
            create_private(&directory, "record")
                .expect("creation attempt")
                .is_none()
        );
        assert_eq!(fs::read(directory.child("Record")).expect("record"), b"old");
    }

    /// ´test:unit:windows-storage-names-refuse-streams-devices-and-trimmed-names´
    #[test]
    fn windows_storage_names_refuse_streams_devices_and_trimmed_names() {
        for name in [
            "collection",
            ".command-requests.lock",
            "request.rev.0",
            "console",
            "COM10",
        ] {
            assert_eq!(representable(name), Ok(()), "{name}");
        }
        let long = "a".repeat(256);
        for name in [
            "data:stream",
            "a\\b",
            "a*",
            "a\u{1f}",
            "nul",
            "CON.json",
            "aux .txt",
            "com1.0",
            "LPT\u{b2}",
            "trailing.",
            "trailing ",
            long.as_str(),
        ] {
            assert_eq!(
                representable(name).expect_err(name).class,
                "name-not-representable"
            );
        }
    }
}
