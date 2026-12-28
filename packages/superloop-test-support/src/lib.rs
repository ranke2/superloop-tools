//! Isolated publication of executable fixtures in private test directories.

#[cfg(unix)]
use std::fs::{self, File, Permissions};
#[cfg(windows)]
use std::fs::{File, OpenOptions};
#[cfg(windows)]
use std::io::Read as _;
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
use tempfile::NamedTempFile;

pub mod stand_in;

/// `FILE_SHARE_READ`: other handles may read.
#[cfg(windows)]
const SHARE_READ: u32 = 0x1;
/// `FILE_SHARE_WRITE`: other handles may write.
#[cfg(windows)]
const SHARE_WRITE: u32 = 0x2;
/// `FILE_SHARE_DELETE`: other handles may rename or delete.
#[cfg(windows)]
const SHARE_DELETE: u32 = 0x4;
/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, never its target.
#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `FILE_ATTRIBUTE_DIRECTORY`.
#[cfg(windows)]
const ATTRIBUTE_DIRECTORY: u32 = 0x10;
/// `FILE_ATTRIBUTE_REPARSE_POINT`: symbolic links, junctions and other redirections.
#[cfg(windows)]
const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Publish a previously absent executable from bytes.
///
/// # Errors
/// Returns a preparation error if the destination exists, or when staging, the copy or
/// verification fails. A failure after the copy starts may leave a file at the destination.
#[cfg(unix)]
pub fn publish_new(destination: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "fixture exists",
            ));
        }
    }
    publish(destination, bytes, mode, None, |_| Ok(()))
}

/// Publish a previously absent executable from bytes.
///
/// Creation is atomic in its refusal of an existing name. The writing handle is not
/// inheritable, so no child started meanwhile can keep it, and it is closed before the
/// image is opened the way the program loader opens it. The mode has no effect: Windows
/// decides execution by name and contents.
///
/// # Errors
/// Returns a preparation error if the destination exists, or when the write or verification
/// fails. A failure after creation may leave a file at the destination.
#[cfg(windows)]
pub fn publish_new(destination: &Path, bytes: &[u8], _mode: u32) -> io::Result<()> {
    publish(destination, bytes, true, || Ok(()))
}

/// Change a published executable's bytes while retaining its device and inode.
///
/// # Errors
/// Returns a preparation error for a missing, linked, nonregular or changed destination,
/// or when the copy or verification fails. A failed copy may leave partial contents.
#[cfg(unix)]
pub fn modify_existing(destination: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let metadata = regular_metadata(destination)?;
    let held = File::open(destination)?;
    if identity(&metadata) != identity(&held.metadata()?) {
        return Err(io::Error::other("fixture changed before opening"));
    }
    publish(destination, bytes, mode, Some(&held), |_| Ok(()))
}

/// Change a published executable's bytes while retaining its file identity.
///
/// The existing file is truncated and rewritten through one handle that refuses other
/// writers, renames and deletion, so the name keeps denoting the same file throughout. The
/// mode has no effect, and a read-only destination is refused rather than made writable.
///
/// # Errors
/// Returns a preparation error for a missing, linked, nonregular, read-only, running or
/// otherwise open-for-write destination, or when the write or verification fails. A failed
/// write may leave partial contents.
#[cfg(windows)]
pub fn modify_existing(destination: &Path, bytes: &[u8], _mode: u32) -> io::Result<()> {
    publish(destination, bytes, false, || Ok(()))
}

#[cfg(unix)]
fn regular_metadata(path: &Path) -> io::Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::other(
            "fixture must be a regular, non-symlink file",
        ));
    }
    Ok(metadata)
}

#[cfg(unix)]
fn identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn publish(
    destination: &Path,
    bytes: &[u8],
    mode: u32,
    held: Option<&File>,
    before_copy: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("fixture has no parent"))?;
    let mut stage = NamedTempFile::new_in(parent)?;
    stage.write_all(bytes)?;
    stage.flush()?;
    before_copy(stage.path())?;

    if let Some(file) = held {
        let current = regular_metadata(destination)?;
        if identity(&current) != identity(&file.metadata()?) {
            return Err(io::Error::other("fixture changed before copy"));
        }
        if current.permissions().mode() & 0o200 == 0 {
            fs::set_permissions(
                destination,
                Permissions::from_mode(current.permissions().mode() | 0o200),
            )?;
        }
    }

    let status = Command::new("/usr/bin/cp")
        .args(["--no-target-directory", "--reflink=never", "--"])
        .arg(stage.path())
        .arg(destination)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("fixture copy failed: {status}")));
    }
    let current = regular_metadata(destination)?;
    if let Some(file) = held {
        if identity(&current) != identity(&file.metadata()?) {
            return Err(io::Error::other("fixture inode changed"));
        }
    } else if identity(&current) == identity(&stage.as_file().metadata()?) {
        return Err(io::Error::other(
            "staging inode became executable destination",
        ));
    }
    if fs::read(destination)? != bytes {
        return Err(io::Error::other("fixture bytes differ"));
    }
    fs::set_permissions(destination, Permissions::from_mode(mode))?;
    if regular_metadata(destination)?.permissions().mode() & 0o7777 != mode & 0o7777 {
        return Err(io::Error::other("fixture mode differs"));
    }
    Ok(())
}

/// Write the destination in this process, close it and verify it as the loader sees it.
///
/// `while_writing` runs with the writing handle open.
#[cfg(windows)]
fn publish(
    destination: &Path,
    bytes: &[u8],
    fresh: bool,
    while_writing: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(fresh)
        .share_mode(SHARE_READ)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(destination)?;
    require_regular(writer.metadata()?.file_attributes())?;
    writer.set_len(0)?;
    writer.write_all(bytes)?;
    while_writing()?;

    // Without delete sharing this handle keeps the name on the written file until the check ends.
    let _pin = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ | SHARE_WRITE)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(destination)?;
    drop(writer);

    let mut published = Vec::new();
    open_as_loader(destination)?.read_to_end(&mut published)?;
    if published != bytes {
        return Err(io::Error::other("fixture bytes differ"));
    }
    Ok(())
}

/// Refuse directories and every kind of link by their file attributes.
#[cfg(windows)]
fn require_regular(attributes: u32) -> io::Result<()> {
    if attributes & (ATTRIBUTE_DIRECTORY | ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::other(
            "fixture must be a regular, non-symlink file",
        ));
    }
    Ok(())
}

/// Open an image with the sharing the program loader grants.
///
/// The open fails with a sharing violation while any handle can write to the file, which is
/// the condition under which starting it fails.
#[cfg(windows)]
fn open_as_loader(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ | SHARE_DELETE)
        .open(path)
}

#[cfg(test)]
mod tests;
