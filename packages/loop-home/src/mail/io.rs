//! Opened-object operations shared by service resolution and provisioning.

use super::journal::{Directory, Identity, MailError, Result};
#[cfg(unix)]
use nix::fcntl::{OFlag, OpenHow, RenameFlags, ResolveFlag, openat2, renameat2};
#[cfg(unix)]
use nix::sys::stat::Mode;
#[cfg(unix)]
use nix::unistd::{UnlinkatFlags, unlinkat};
#[cfg(unix)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs::File;
#[cfg(unix)]
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::path::Path;
#[cfg(windows)]
use superloop_cli_common::platform::{
    access::{self, AccessPolicy, ObservedRule},
    dir::{self, Access, ChangeStamp, Dir, DirError, Kind},
    identity::Principal,
    publish::{self, Existing},
};

/// Open one object beneath a held directory; the kernel refuses links and escapes.
#[cfg(unix)]
pub(super) fn child(parent: &File, name: &Path, directory: bool) -> Result<File> {
    Ok(File::from(openat2(
        parent,
        name,
        OpenHow::new()
            .flags(
                OFlag::O_RDONLY
                    | OFlag::O_CLOEXEC
                    | OFlag::O_NONBLOCK
                    | if directory {
                        OFlag::O_DIRECTORY
                    } else {
                        OFlag::empty()
                    },
            )
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?))
}

/// Open one object beneath a held directory. The platform descends one component
/// at a time and refuses links. A directory comes back as a second handle on the
/// held object; [`child_directory`] gives the form that later opens start from.
#[cfg(windows)]
pub(super) fn child(parent: &Directory, name: &Path, directory: bool) -> Result<File> {
    if directory {
        duplicate(child_directory(parent, name, Access::Read)?.as_handle())
    } else {
        Ok(parent.open_file(name, Access::Read)?)
    }
}

/// Hold a directory beneath a held directory with the named rights. Publishing in
/// it needs [`Access::Write`].
#[cfg(windows)]
pub(super) fn child_directory(
    parent: &Directory,
    name: &Path,
    access: Access,
) -> Result<Directory> {
    Ok(parent.open_dir(name, access)?)
}

/// Open an object by absolute path without following a link anywhere on it.
#[cfg(unix)]
pub(super) fn absolute(path: &Path, directory: bool) -> Result<File> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| MailError::Invalid("unsafe-storage: absolute path required"))?;
    child(&File::open("/")?, relative, directory)
}

/// Open an object by absolute path without following a link anywhere on it. The
/// path starts at a local NTFS drive; network, device and relative forms refuse.
#[cfg(windows)]
pub(super) fn absolute(path: &Path, directory: bool) -> Result<File> {
    if directory {
        return duplicate(absolute_directory(path)?.as_handle());
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(MailError::Invalid("unsafe-storage: absolute path required"));
    };
    child(&search_directory(parent)?, Path::new(name), false)
}

/// Hold a directory by absolute path in the form that later opens start from.
#[cfg(unix)]
pub(super) fn absolute_directory(path: &Path) -> Result<Directory> {
    absolute(path, true)
}

/// Hold a directory by absolute path in the form that later opens start from.
#[cfg(windows)]
pub(super) fn absolute_directory(path: &Path) -> Result<Directory> {
    Ok(Dir::open_root_with(path, Access::Read)?)
}

/// Hold a directory for descent only, through a search-only descriptor.
#[cfg(unix)]
pub(super) fn search_directory(path: &Path) -> Result<File> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| MailError::Invalid("unsafe-storage: absolute path required"))?;
    search_child(&File::open("/")?, relative)
}

/// Hold a directory for descent only, through a handle without the listing right.
#[cfg(windows)]
pub(super) fn search_directory(path: &Path) -> Result<Directory> {
    Ok(Dir::open_root_with(path, Access::Traverse)?)
}

/// Hold a directory beneath another for descent only.
#[cfg(unix)]
pub(super) fn search_child(parent: &File, path: &Path) -> Result<File> {
    Ok(File::from(openat2(
        parent,
        path,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?))
}

/// Hold a directory beneath another for descent only, without the listing right.
#[cfg(windows)]
pub(super) fn search_child(parent: &Directory, path: &Path) -> Result<Directory> {
    child_directory(parent, path, Access::Traverse)
}

/// List every entry, links included, through a fresh descriptor.
#[cfg(unix)]
pub(super) fn names(directory: &File) -> Result<Vec<OsString>> {
    #[cfg(test)]
    NAME_SCANS.with(|count| count.set(count.get() + 1));
    let descriptor = child(directory, Path::new("."), true)?;
    let mut stream = nix::dir::Dir::from_fd(descriptor.into())?;
    let mut names = Vec::new();
    for entry in stream.iter() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            use std::os::unix::ffi::OsStrExt as _;
            names.push(OsStr::from_bytes(name).to_owned());
        }
    }
    Ok(names)
}

/// List every entry, links included, through the held handle.
#[cfg(windows)]
pub(super) fn names(directory: &Directory) -> Result<Vec<OsString>> {
    #[cfg(test)]
    NAME_SCANS.with(|count| count.set(count.get() + 1));
    Ok(directory
        .read_dir()?
        .into_iter()
        .map(|entry| entry.name)
        .collect())
}

/// Read a single-link file whose size and times stay the same across the read.
#[cfg(unix)]
pub(super) fn bounded(file: &File, limit: u64) -> Result<Vec<u8>> {
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 {
        return Err(MailError::Invalid(
            "invalid-file: single-link regular file required",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(MailError::Invalid("oversize: bounded metadata"));
    }
    let after = file.metadata()?;
    if before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(MailError::Invalid("changed-source: opened file changed"));
    }
    Ok(bytes)
}

/// Read a single-link file whose change stamp stays the same across the read.
///
/// The stamp misses a writer that keeps its handle open. A file that [`held`] opened has
/// none, and there a new name, another access rule or other attributes refuse. A writer's
/// mapping that outlives its handle is found by neither; the result is one copy, and
/// callers use only that copy.
#[cfg(windows)]
pub(super) fn bounded(file: &File, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let before = stamp(file)?;
    if !file.metadata()?.is_file() || !single_link(file)? {
        return Err(MailError::Invalid(
            "invalid-file: single-link regular file required",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(MailError::Invalid("oversize: bounded metadata"));
    }
    if !unchanged(before, file)? {
        return Err(MailError::Invalid("changed-source: opened file changed"));
    }
    Ok(bytes)
}

/// The state of an open file that [`unchanged`] compares.
#[cfg(windows)]
pub(super) fn stamp(file: &File) -> Result<ChangeStamp> {
    Ok(dir::change_stamp(file.as_handle()).map_err(DirError::from)?)
}

/// Whether the file still has the state of an earlier [`stamp`].
#[cfg(windows)]
pub(super) fn unchanged(before: ChangeStamp, file: &File) -> Result<bool> {
    #[cfg(test)]
    BEFORE_COMPARISON.with_borrow_mut(|step| {
        if let Some(step) = step {
            step(file);
        }
    });
    Ok(stamp(file)? == before)
}

/// Open a file for a read that [`bounded`] compares with its state before.
#[cfg(unix)]
pub(super) fn held(parent: &File, name: &Path) -> Result<File> {
    child(parent, name, false)
}

/// Open a file for reading and keep writers and deletion out while it is open. A file
/// that a writer has open refuses as busy. A transfer of the file needs it closed.
#[cfg(windows)]
pub(super) fn held(parent: &Directory, name: &Path) -> Result<File> {
    Ok(parent.hold_file(name)?)
}

/// Read a file that only the service writes, by the rule of [`bounded`].
#[cfg(unix)]
pub(super) fn bounded_own(file: &File, limit: u64) -> Result<Vec<u8>> {
    bounded(file, limit)
}

/// Read a single-link file whose access rule excludes every writer but the running
/// identity, so that it need not be held. The rule does not end handles from
/// a wider earlier one: the caller compares identity and digest with those of a
/// file that it created under such a rule.
#[cfg(windows)]
pub(super) fn bounded_own(file: &File, limit: u64) -> Result<Vec<u8>> {
    bounded_by(file, limit, &[Principal::current()?])
}

/// Read a single-link file whose access rule leaves only the named writers, and
/// refuse when a second read finds other content. The rule of [`bounded_own`] applies
/// to the named writers together. A writer among them that restores the first content
/// between the two reads goes unnoticed.
#[cfg(windows)]
pub(super) fn bounded_settled(file: &File, limit: u64, writers: &[Principal]) -> Result<Vec<u8>> {
    use std::io::Seek as _;
    let mut reader = file;
    reader.rewind()?;
    let bytes = bounded_by(file, limit, writers)?;
    reader.rewind()?;
    if bounded_by(file, limit, writers)? != bytes {
        return Err(MailError::Invalid("changed-source: opened file changed"));
    }
    Ok(bytes)
}

#[cfg(windows)]
fn bounded_by(file: &File, limit: u64, writers: &[Principal]) -> Result<Vec<u8>> {
    access::verify_only_trusted_can_replace(file.as_handle(), writers)?;
    bounded(file, limit)
}

/// Whether no second name reaches the file.
#[cfg(unix)]
pub(super) fn single_link(file: &File) -> Result<bool> {
    Ok(file.metadata()?.nlink() == 1)
}

/// Whether no second name reaches the file.
#[cfg(windows)]
pub(super) fn single_link(file: &File) -> Result<bool> {
    Ok(dir::link_count(file.as_handle())? == 1)
}

/// Create a private file, mode 0600, and fail when the name is taken.
#[cfg(unix)]
pub(super) fn create_new(parent: &Directory, name: &str) -> Result<File> {
    Ok(File::from(openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC)
            .mode(Mode::S_IRUSR | Mode::S_IWUSR)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?))
}

/// Create a file that carries the private rule from its first moment, and fail
/// when the name is taken.
#[cfg(windows)]
pub(super) fn create_new(parent: &Directory, name: &str) -> Result<File> {
    Ok(access::create_new_with(
        parent,
        name.as_ref(),
        &private_rule()?,
    )?)
}

/// Rename within one directory; without `replace` a taken name refuses.
#[cfg(unix)]
pub(super) fn rename(parent: &Directory, from: &str, to: &str, replace: bool) -> Result<()> {
    renameat2(
        parent,
        from,
        parent,
        to,
        if replace {
            RenameFlags::empty()
        } else {
            RenameFlags::RENAME_NOREPLACE
        },
    )?;
    Ok(())
}

/// Longest wait of one [`rename`] for a program that holds the file of the final name.
///
/// A scanner or a backup usually lets go within this time. The host's own hold on a fresh
/// file can last for minutes, so the wait stays short of it: other writers stand at the
/// caller's lock meanwhile, and one with a shorter wait of its own reports the lock as taken.
#[cfg(windows)]
pub(super) const HELD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Rename within one directory; without `replace` a taken name refuses. The
/// caller closes the file first. Write-through is requested, not proven.
///
/// While a program holds the file of the final name, the rename is repeated for
/// [`HELD_WAIT`]. It then ends as `ResourceBusy`, with that file complete and the other one
/// under its earlier name. The caller keeps its lock for the whole wait, so the order of the
/// writers stays.
#[cfg(windows)]
pub(super) fn rename(parent: &Directory, from: &str, to: &str, replace: bool) -> Result<()> {
    let existing = if replace {
        Existing::Replace
    } else {
        Existing::Refuse
    };
    publish::repeat_while_busy(HELD_WAIT, || {
        publish::publish(parent, from.as_ref(), to.as_ref(), existing, true)
    })?;
    Ok(())
}

/// Rename into another held directory; a taken name refuses.
#[cfg(unix)]
pub(super) fn transfer(from: &Directory, name: &str, to: &Directory, target: &str) -> Result<()> {
    renameat2(from, name, to, target, RenameFlags::RENAME_NOREPLACE)?;
    Ok(())
}

/// Rename into another held directory; a taken name refuses. As on Unix the source is
/// what stands under the name; a caller that depends on one object checks it afterwards.
/// Write-through of the file and both directories is requested, not proven.
#[cfg(windows)]
pub(super) fn transfer(from: &Directory, name: &str, to: &Directory, target: &str) -> Result<()> {
    let source = from.open_file(name.as_ref(), Access::Traverse)?;
    publish::move_between(
        from,
        name.as_ref(),
        dir::identity(source.as_handle())?,
        None,
        to,
        target.as_ref(),
        true,
    )?;
    Ok(())
}

/// Remove one file name.
#[cfg(unix)]
pub(super) fn unlink(parent: &Directory, name: &str) -> Result<()> {
    unlinkat(parent, name, UnlinkatFlags::NoRemoveDir)?;
    Ok(())
}

/// Remove one file name; a link refuses instead of being removed.
#[cfg(windows)]
pub(super) fn unlink(parent: &Directory, name: &str) -> Result<()> {
    Ok(parent.remove(name.as_ref(), Kind::File)?)
}

/// Synchronize the directory's entries.
#[cfg(unix)]
pub(super) fn sync_directory(directory: &Directory) -> Result<()> {
    Ok(directory.sync_all()?)
}

/// Ask the host to write the directory's entries through. The directory is held
/// with [`Access::Write`]. Success means that the request was accepted; survival
/// of a power loss is not established.
#[cfg(windows)]
pub(super) fn sync_directory(directory: &Directory) -> Result<()> {
    publish::request_directory_flush(directory)?;
    Ok(())
}

/// The rule of every service-private object: the running identity alone.
#[cfg(windows)]
pub(super) fn private_rule() -> Result<AccessPolicy> {
    Ok(AccessPolicy::owner_only(Principal::current()?))
}

/// A second handle on a held object, with the same rights.
#[cfg(windows)]
fn duplicate(object: BorrowedHandle<'_>) -> Result<File> {
    Ok(File::from(object.try_clone_to_owned()?))
}

/// Whether the held object is a directory.
#[cfg(windows)]
pub(super) fn is_directory(object: BorrowedHandle<'_>) -> Result<bool> {
    Ok(duplicate(object)?.metadata()?.is_dir())
}

/// The recorded form of an open object's identity.
#[cfg(unix)]
pub(super) fn identified(object: &File) -> Result<Identity> {
    let info = object.metadata()?;
    Ok(Identity {
        device: info.dev(),
        inode: info.ino(),
    })
}

/// The recorded form of an open file's or a held directory's identity.
#[cfg(windows)]
pub(super) fn identified(object: &impl AsHandle) -> Result<Identity> {
    identity(object.as_handle())
}

/// The recorded form of a held object's identity.
#[cfg(windows)]
pub(super) fn identity(object: BorrowedHandle<'_>) -> Result<Identity> {
    Ok(dir::identity(object)?.into())
}

/// What a look at one name found, without reading content.
#[cfg(windows)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Observed {
    pub identity: Identity,
    pub directory: bool,
    pub bytes: u64,
    pub links: u32,
    /// Last write time in units of the host.
    pub written: u64,
    /// Owner and access rule.
    pub rule: ObservedRule,
}

/// Look at one name without following a link, which refuses. A free name is `None`.
#[cfg(windows)]
pub(super) fn observe(parent: &Directory, name: &Path) -> Result<Option<Observed>> {
    let object = match parent.open_file(name, Access::Traverse) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(DirError::KindMismatch) => {
            duplicate(child_directory(parent, name, Access::Traverse)?.as_handle())?
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = object.metadata()?;
    Ok(Some(Observed {
        identity: identity(object.as_handle())?,
        directory: metadata.is_dir(),
        bytes: metadata.len(),
        links: dir::link_count(object.as_handle())?,
        written: metadata.last_write_time(),
        rule: access::observed(object.as_handle())?,
    }))
}

/// Interference between a read and its comparison.
#[cfg(all(test, windows))]
type Interference = Option<Box<dyn FnMut(&File)>>;
#[cfg(all(test, windows))]
thread_local! { static BEFORE_COMPARISON: std::cell::RefCell<Interference> = const { std::cell::RefCell::new(None) }; }

/// Give the file at `path` the second name `alias` during `operation`, before the
/// comparison that follows `earlier` other ones of the same file.
///
/// # Panics
/// Panics if the comparison does not take place.
#[cfg(all(test, windows))]
pub(super) fn with_late_name<T>(
    path: &Path,
    alias: &Path,
    earlier: usize,
    operation: impl FnOnce() -> T,
) -> T {
    let expected = identified(&File::open(path).expect("file")).expect("identity");
    let (path, name) = (path.to_owned(), alias.to_owned());
    let mut comparisons = 0;
    BEFORE_COMPARISON.set(Some(Box::new(move |file| {
        if identified(file).expect("identity") == expected {
            if comparisons == earlier {
                std::fs::hard_link(&path, &name).expect("second name");
            }
            comparisons += 1;
        }
    })));
    let result = operation();
    BEFORE_COMPARISON.set(None);
    std::fs::remove_file(alias).expect("the comparison took place");
    result
}

#[cfg(test)]
thread_local! { pub(super) static NAME_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
