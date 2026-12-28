//! Descriptor-relative, service-private durable metadata storage.

use std::fs::File;
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::io::AsHandle;

#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg, OFlag, OpenHow, ResolveFlag, openat2};
#[cfg(unix)]
use nix::sys::stat::{Mode, mkdirat};
#[cfg(unix)]
use nix::unistd::geteuid;
use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(windows)]
use superloop_cli_common::platform::{
    access,
    dir::{self, Access},
    lock::{FileLock, LockMode},
};

use super::io;
use super::journal::{Directory, JOURNAL_MAX_BYTES, MailError, Result, SUMMARY_MAX_BYTES};

/// The lock file that stands for the journal directory, which Windows cannot lock.
#[cfg(windows)]
const ADMISSION_LOCK: &str = ".admission.lock";
/// How long a successor waits for the host to release an ended writer's lock.
#[cfg(windows)]
const WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// A held journal lock; dropping it releases the lock.
#[cfg(unix)]
pub(super) type Lock = Flock<File>;
/// A held journal lock; dropping it releases the lock.
#[cfg(windows)]
pub(super) type Lock = FileLock;

/// Require the service's own object without any group or other mode bit.
#[cfg(unix)]
pub(super) fn private(file: &File, directory: bool) -> Result<()> {
    let info = file.metadata()?;
    if info.uid() != geteuid().as_raw()
        || info.mode() & 0o077 != 0
        || info.is_dir() != directory
        || (!directory && (!info.is_file() || info.nlink() != 1))
    {
        return Err(MailError::Invalid(
            "unsafe-storage: service-private object required",
        ));
    }
    Ok(())
}

/// Require an object that the running identity owns and that carries exactly the
/// private access rule. An additional entry of any kind refuses.
#[cfg(windows)]
pub(super) fn private(object: &impl AsHandle, directory: bool) -> Result<()> {
    let object = object.as_handle();
    access::verify_exact(object, &io::private_rule()?)?;
    if io::is_directory(object)? != directory || (!directory && dir::link_count(object)? != 1) {
        return Err(MailError::Invalid(
            "unsafe-storage: service-private object required",
        ));
    }
    Ok(())
}

/// Open one private object without following a link.
#[cfg(unix)]
pub(super) fn open(parent: &File, name: &str, directory: bool) -> Result<File> {
    let flags = OFlag::O_RDONLY
        | OFlag::O_CLOEXEC
        | OFlag::O_NONBLOCK
        | if directory {
            OFlag::O_DIRECTORY
        } else {
            OFlag::empty()
        };
    let file = File::from(openat2(
        parent,
        name,
        OpenHow::new()
            .flags(flags)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?);
    private(&file, directory)?;
    Ok(file)
}

/// Open one private object without following a link.
#[cfg(windows)]
pub(super) fn open(parent: &Directory, name: &str, directory: bool) -> Result<File> {
    let file = io::child(parent, name.as_ref(), directory)?;
    private(&file, directory)?;
    Ok(file)
}

/// Hold one private directory, whose descriptor carries later opens.
#[cfg(unix)]
pub(super) fn open_directory(parent: &Directory, name: &str) -> Result<Directory> {
    open(parent, name, true)
}

/// Hold one private directory with the right to publish in it.
#[cfg(windows)]
pub(super) fn open_directory(parent: &Directory, name: &str) -> Result<Directory> {
    let directory = io::child_directory(parent, name.as_ref(), Access::Write)?;
    private(&directory, true)?;
    Ok(directory)
}

/// Create one private directory, mode 0700.
#[cfg(unix)]
pub(super) fn directory(parent: &File, name: &str) -> Result<File> {
    mkdirat(parent, name, Mode::S_IRWXU)?;
    parent.sync_all()?;
    open(parent, name, true)
}

/// Create one directory that carries the private rule from its first moment.
#[cfg(windows)]
pub(super) fn directory(parent: &Directory, name: &str) -> Result<Directory> {
    let created = access::create_dir_with(parent, name.as_ref(), &io::private_rule()?)?;
    io::sync_directory(parent)?;
    Ok(created)
}

/// Take the single-writer lock on the journal's own lock file, or refuse.
#[cfg(unix)]
pub(super) fn writer(root: &Directory) -> Result<Lock> {
    Flock::lock(
        open(root, "writer.lock", false)?,
        FlockArg::LockExclusiveNonblock,
    )
    .map_err(|(_, error)| MailError::from(error))
}

/// Take the single-writer lock on the journal's own lock file, or refuse.
#[cfg(windows)]
pub(super) fn writer(root: &Directory) -> Result<Lock> {
    // The platform creates an absent lock file; a missing one is lost state here.
    drop(open(root, "writer.lock", false)?);
    let lock = FileLock::acquire(
        root,
        "writer.lock".as_ref(),
        LockMode::Exclusive,
        WRITER_WAIT,
    )?;
    private(&lock, false)?;
    Ok(lock)
}

/// Wait for the exclusive lock on the journal directory itself.
#[cfg(unix)]
pub(super) fn admission(root: &Directory) -> Result<Lock> {
    Flock::lock(open(root, ".", true)?, FlockArg::LockExclusive)
        .map_err(|(_, error)| MailError::from(error))
}

/// Create the lock file that stands for the journal directory. Only the creation
/// of a journal calls this, so every later caller finds the file or refuses.
#[cfg(windows)]
pub(super) fn create_admission(root: &Directory) -> Result<()> {
    drop(io::create_new(root, ADMISSION_LOCK)?);
    io::sync_directory(root)
}

/// Wait for the exclusive lock on the lock file that stands for the journal
/// directory.
#[cfg(windows)]
pub(super) fn admission(root: &Directory) -> Result<Lock> {
    // The platform creates an absent lock file; a missing one is lost state here.
    drop(open(root, ADMISSION_LOCK, false)?);
    let lock = FileLock::acquire(
        root,
        ADMISSION_LOCK.as_ref(),
        LockMode::Exclusive,
        std::time::Duration::MAX,
    )?;
    private(&lock, false)?;
    Ok(lock)
}

pub(super) fn bytes(parent: &Directory, name: &str, limit: u64) -> Result<Vec<u8>> {
    let file = open(parent, name, false)?;
    if file.metadata()?.len() > limit {
        return Err(MailError::Invalid("oversize journal object"));
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(MailError::Invalid("growing journal object"));
    }
    Ok(data)
}

pub(super) fn read<T: DeserializeOwned>(parent: &Directory, name: &str, limit: u64) -> Result<T> {
    let data = bytes(parent, name, limit)?;
    let text = std::str::from_utf8(&data).map_err(|_| MailError::Invalid("journal encoding"))?;
    toml::from_str(text).map_err(|_| MailError::Invalid("journal schema"))
}

pub(super) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    toml::to_string(value)
        .map(String::into_bytes)
        .map_err(|_| MailError::Invalid("journal serialization"))
}

pub(super) fn remove(parent: &Directory, name: &str) -> Result<()> {
    io::unlink(parent, name)?;
    io::sync_directory(parent)
}

/// List the entries in order through a fresh descriptor.
#[cfg(unix)]
pub(super) fn names(parent: &File) -> Result<Vec<String>> {
    let mut directory = nix::dir::Dir::from_fd(openat2(
        parent,
        ".",
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?)?;
    let mut names = Vec::new();
    for entry in directory.iter() {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| MailError::Invalid("journal filename"))?;
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// List the entries in order, without the admission lock file: it stands for the
/// directory and is no content of it.
#[cfg(windows)]
pub(super) fn names(parent: &Directory) -> Result<Vec<String>> {
    let mut names = io::names(parent)?
        .into_iter()
        .filter(|name| name != ADMISSION_LOCK)
        .map(|name| {
            name.into_string()
                .map_err(|_| MailError::Invalid("journal filename"))
        })
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

pub(super) fn size(parent: &Directory) -> Result<u64> {
    #[cfg(test)]
    SIZE_SCANS.with(|count| count.set(count.get() + 1));
    let mut total = 0u64;
    for name in names(parent)? {
        let length = if name == "deliveries" {
            size(&open_directory(parent, &name)?)?
        } else {
            open(parent, &name, false)?.metadata()?.len()
        };
        total = total.checked_add(length).ok_or(MailError::Capacity)?;
    }
    Ok(total)
}

pub(super) fn write<T: Serialize>(
    root: &Directory,
    parent: &Directory,
    name: &str,
    value: &T,
    replace: bool,
) -> Result<()> {
    write_at_size(size(root)?, parent, name, value, replace)
}
fn write_at_size<T: Serialize>(
    total: u64,
    parent: &Directory,
    name: &str,
    value: &T,
    replace: bool,
) -> Result<()> {
    let data = encode(value)?;
    // Record growth must leave enough space to compact safely even at capacity.
    // State and checkpoint writes consume that reserved metadata scratch.
    let compaction_scratch =
        if name != "state.toml" && name != "checkpoint.toml" && name != "writer.lock" {
            2 * SUMMARY_MAX_BYTES
        } else {
            0
        };
    if total
        .checked_add(data.len() as u64 + compaction_scratch)
        .is_none_or(|n| n > JOURNAL_MAX_BYTES)
    {
        return Err(MailError::Capacity);
    }
    let temp = format!(".{name}.replace");
    // A prior interrupted replacement is unpublished. Recovery validates the
    // committed object before removing this exact scratch name.
    let mut file = io::create_new(parent, &temp)?;
    file.write_all(&data)?;
    file.sync_all()?;
    drop(file);
    #[cfg(test)]
    interruption(1)?;
    io::sync_directory(parent)?;
    #[cfg(test)]
    interruption(2)?;
    io::rename(parent, &temp, name, replace)?;
    #[cfg(test)]
    interruption(3)?;
    io::sync_directory(parent)?;
    #[cfg(test)]
    interruption(4)?;
    Ok(())
}

#[cfg(test)]
thread_local! { pub(super) static INTERRUPT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
fn interruption(boundary: u8) -> Result<()> {
    #[cfg(test)]
    if INTERRUPT.with(|selected| selected.get() == boundary && selected.replace(0) != 0) {
        return Err(MailError::Invalid("injected metadata interruption"));
    }
    Ok(())
}

#[cfg(test)]
thread_local! { pub(super) static SIZE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// Running byte accounting belongs to the exclusive journal writer. The root
/// admission lock additionally serializes outside reservation updates.
#[derive(Default)]
pub(super) struct Usage {
    total: std::cell::Cell<Option<u64>>,
    external: std::cell::Cell<u64>,
    admission: std::rc::Rc<std::cell::RefCell<Option<Lock>>>,
}
pub(super) struct Admission(Option<std::rc::Rc<std::cell::RefCell<Option<Lock>>>>);
impl Drop for Admission {
    fn drop(&mut self) {
        if let Some(held) = &self.0 {
            held.borrow_mut().take();
        }
    }
}
impl Usage {
    pub fn admit(&self, root: &Directory) -> Result<Admission> {
        if self.admission.borrow().is_some() {
            return Ok(Admission(None));
        }
        *self.admission.borrow_mut() = Some(admission(root)?);
        Ok(Admission(Some(std::rc::Rc::clone(&self.admission))))
    }
    pub fn remeasure(&self, root: &Directory) -> Result<()> {
        let _admission = self.admit(root)?;
        self.total.set(None);
        let total = size(root)?;
        self.external.set(external_size(root)?);
        self.total.set(Some(total));
        Ok(())
    }
    pub fn total(&self, root: &Directory) -> Result<u64> {
        let _admission = self.admit(root)?;
        if self.total.get().is_none() {
            self.remeasure(root)?;
        }
        let external = external_size(root)?;
        let total = self
            .total
            .get()
            .ok_or(MailError::Capacity)?
            .checked_sub(self.external.get())
            .and_then(|n| n.checked_add(external))
            .ok_or(MailError::Capacity)?;
        self.external.set(external);
        self.total.set(Some(total));
        Ok(total)
    }
    pub fn write<T: Serialize>(
        &self,
        root: &Directory,
        parent: &Directory,
        name: &str,
        value: &T,
        replace: bool,
    ) -> Result<()> {
        let _admission = self.admit(root)?;
        let total = self.total(root)?;
        let before = replacement_size(parent, name)?;
        let result = write_at_size(total, parent, name, value, replace);
        let accounted = self.changed(root, parent, name, before);
        result.and(accounted)
    }
    pub fn remove(&self, root: &Directory, parent: &Directory, name: &str) -> Result<()> {
        let _admission = self.admit(root)?;
        self.total(root)?;
        let before = replacement_size(parent, name)?;
        let result = remove(parent, name);
        let accounted = self.changed(root, parent, name, before);
        result.and(accounted)
    }
    fn changed(&self, root: &Directory, parent: &Directory, name: &str, before: u64) -> Result<()> {
        let previous = self.total.take().ok_or(MailError::Capacity)?;
        let after = replacement_size(parent, name)?;
        let total = previous
            .checked_sub(before)
            .and_then(|n| n.checked_add(after))
            .ok_or(MailError::Capacity)?;
        if name == "reservation-pins.toml" || name == ".reservation-pins.toml.replace" {
            self.external.set(external_size(root)?);
        }
        self.total.set(Some(total));
        Ok(())
    }
}
fn object_size(parent: &Directory, name: &str) -> Result<u64> {
    match open(parent, name, false) {
        Ok(file) => Ok(file.metadata()?.len()),
        Err(MailError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}
fn replacement_size(parent: &Directory, name: &str) -> Result<u64> {
    object_size(parent, name)?
        .checked_add(object_size(parent, &format!(".{name}.replace"))?)
        .ok_or(MailError::Capacity)
}
fn external_size(root: &Directory) -> Result<u64> {
    replacement_size(root, "reservation-pins.toml")
}
