//! A folder the program writes into, reached without following links.
//!
//! The folder is opened as a directory that is not a symbolic link, and every
//! path inside it is reached component by component from that directory, each
//! directory opened with no-follow and each file created exclusively or
//! opened with no-follow, so a link placed anywhere below the folder, before
//! or during a run, redirects nothing. A write goes to a temporary file in the
//! folder's staging folder, a private directory the folder makes at its first
//! write, exclusively and with owner-only mode, and removes when it is
//! dropped; the file is created exclusively there and renamed from the staging
//! folder's descriptor over the destination, and a failed write removes it.
//!
//! On Windows the folder is a directory held by handle through the host layer,
//! which reaches every entry from that handle and refuses each link, junction
//! and other reparse point. There a temporary file is created exclusively
//! beside its destination, with the access rule the finished file keeps, and
//! renamed by its handle; every folder and file the run creates, the output
//! folder and the missing folders above it among them, is its user's alone,
//! whatever rule the folder above passes on.

#[cfg(windows)]
use std::error::Error;
#[cfg(windows)]
use std::ffi::OsStr;
use std::fs::File;
#[cfg(unix)]
use std::io::Write as _;
use std::io::{self, Read as _};
#[cfg(unix)]
use std::os::fd::{AsRawFd as _, OwnedFd};
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::path::Path;
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Mutex, PoisonError};
#[cfg(windows)]
use std::time::Duration;

#[cfg(unix)]
use nix::dir::{Dir, Type};
#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::fcntl::{AtFlags, OFlag, openat, renameat};
#[cfg(unix)]
use nix::sys::stat::{FchmodatFlags, Mode, SFlag, fchmodat, fstat, fstatat, mkdirat};
#[cfg(unix)]
use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with,
};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError};
#[cfg(windows)]
use superloop_cli_common::platform::identity::Principal;
#[cfg(windows)]
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, stage,
};
#[cfg(windows)]
use superloop_cli_common::platform::validate_component;

/// The most bytes the program reads back from a manifest or a journal.
pub const MAX_RECORD_FILE: u64 = 64 << 20;

/// A directory held open: its descriptor.
#[cfg(unix)]
pub(crate) type Held = OwnedFd;

/// A directory held open: its handle, which also keeps its name in place.
#[cfg(windows)]
pub(crate) type Held = Dir;

/// The refusal of a `property` this host does not give the program, under the
/// stable name every caller prints.
#[cfg(windows)]
fn host_unsupported(property: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("host-unsupported: superloop-chat-export requires {property}"),
    )
}

/// How long a write waits while another program holds its destination. A
/// scanner or a program that loads the page is expected to let go within it; the
/// host's own holds can last many minutes, and a later run writes what this
/// one could not, so whoever waits for the export is not made to sit them out.
#[cfg(windows)]
const DESTINATION_WAIT: Duration = Duration::from_secs(10);

/// What holding any folder of the input or the output rests on.
#[cfg(windows)]
const LOCAL_FOLDER: &str = "a folder below the root of a local NTFS drive";

/// A failed host operation with the host's reason and its kind.
#[cfg(windows)]
pub(crate) fn host_error(error: &dyn Error) -> io::Error {
    error
        .source()
        .and_then(<dyn Error>::downcast_ref)
        .map_or_else(
            || io::Error::other(error.to_string()),
            |cause: &io::Error| io::Error::new(cause.kind(), format!("{error}: {cause}")),
        )
}

/// A refused open or creation under the kind its Linux counterpart has; a
/// name or a storage the host does not serve is `Unsupported`.
#[cfg(windows)]
pub(crate) fn refusal(error: &DirError) -> io::Error {
    let kind = match error {
        DirError::NotFound => io::ErrorKind::NotFound,
        DirError::AlreadyExists => io::ErrorKind::AlreadyExists,
        DirError::LinkRefused(_) | DirError::KindMismatch => io::ErrorKind::InvalidInput,
        DirError::NameRefused(_) => io::ErrorKind::Unsupported,
        DirError::Busy => io::ErrorKind::ResourceBusy,
        DirError::PathForm => return host_unsupported(LOCAL_FOLDER),
        DirError::StorageUnsupported(found) => {
            return host_unsupported(&format!("{LOCAL_FOLDER}, found {found}"));
        }
        _ => return host_error(error),
    };
    io::Error::new(kind, error.to_string())
}

#[cfg(windows)]
fn creation_refusal(error: &AccessError) -> io::Error {
    match error {
        AccessError::Dir(error) => refusal(error),
        _ => host_error(error),
    }
}

#[cfg(windows)]
fn publication_refusal(error: &PublishError) -> io::Error {
    match error {
        PublishError::Access(error) => creation_refusal(error),
        PublishError::Dir(error) => refusal(error),
        PublishError::Busy { .. } => io::Error::new(io::ErrorKind::ResourceBusy, error.to_string()),
        _ => host_error(error),
    }
}

/// Holds the directory at `path`, the folders above it resolved as the system
/// resolves them and, with `follow` set, the directory itself as well.
///
/// The system's answer is a path without links, which the host layer descends
/// again refusing any link, so one placed in between is refused.
#[cfg(windows)]
pub(crate) fn hold(path: &Path, follow: bool, access: Access) -> io::Result<Dir> {
    let resolved = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !follow => folder_or_here(parent).canonicalize()?.join(name),
        _ => folder_or_here(path).canonicalize()?,
    };
    Dir::open_root_with(&resolved, access).map_err(|error| refusal(&error))
}

/// The folder `path` names, the working directory when it is empty.
#[cfg(windows)]
fn folder_or_here(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

/// The access rule of every folder and file the run creates: this user's
/// alone, passed on to what is created later in such a folder.
#[cfg(windows)]
fn own_rule() -> io::Result<AccessPolicy> {
    let owner = Principal::current().map_err(|error| host_error(&error))?;
    Ok(AccessPolicy::owner_only(owner).for_subtree())
}

/// The flags every directory is opened with.
#[cfg(unix)]
const DIRECTORY: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// Numbers the staging folders and the temporary files of this process.
static TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// The only mode a staging folder has: its owner's alone.
#[cfg(unix)]
const STAGING_MODE: u32 = 0o700;

/// What stands at a path inside a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    /// A symbolic link, a device, a socket or a pipe: never the program's.
    Other,
}

/// One entry found under a folder, by its `/`-separated path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
}

/// A directory the program writes into.
#[derive(Debug)]
pub struct Folder {
    directory: Held,
    /// The staging folder, once the first write has made it.
    #[cfg(unix)]
    staging: Mutex<Option<Staging>>,
    /// The access rule of what the run creates in it.
    #[cfg(windows)]
    rule: AccessPolicy,
    /// Whether a write used up its wait. The run into the folder has failed
    /// then, so its other writes try once and do not add their waits.
    #[cfg(windows)]
    gave_up: AtomicBool,
}

/// A folder's private staging directory: its descriptor and its name in the
/// folder.
#[cfg(unix)]
#[derive(Debug)]
struct Staging {
    directory: OwnedFd,
    name: String,
}

#[cfg(unix)]
fn refused(what: &str, path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{what} {path:?} is a symbolic link or not a directory"),
    )
}

#[cfg(unix)]
const fn kind_of(mode: u32) -> Kind {
    let format = mode & SFlag::S_IFMT.bits();
    if format == SFlag::S_IFREG.bits() {
        Kind::File
    } else if format == SFlag::S_IFDIR.bits() {
        Kind::Directory
    } else {
        Kind::Other
    }
}

/// Opens the directory `name` inside `parent` with no-follow, creating it
/// first when `create` is set; a symbolic link or a file there is refused.
#[cfg(unix)]
fn descend(parent: &OwnedFd, name: &str, create: bool) -> io::Result<OwnedFd> {
    if create {
        match mkdirat(parent, name, Mode::from_bits_truncate(0o755)) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    openat(parent, name, DIRECTORY, Mode::empty()).map_err(|errno| {
        if matches!(errno, Errno::ELOOP | Errno::ENOTDIR) {
            refused("folder", name)
        } else {
            io::Error::from(errno)
        }
    })
}

/// Checks that the folder at `path` can be held, itself and the folders above
/// it resolved as the system resolves them.
///
/// # Errors
///
/// Returns the error of a path that cannot be opened as a directory, an
/// `Unsupported` one for a path that is no folder below the root of a local
/// NTFS drive.
#[cfg(windows)]
pub fn holdable(path: &Path) -> io::Result<()> {
    hold(path, true, Access::Traverse).map(drop)
}

/// Creates the folder at `path` and the missing folders above it, with the
/// mode the process's umask leaves; an existing folder stays as it is.
///
/// # Errors
///
/// Returns the error of a folder that cannot be created.
#[cfg(unix)]
pub fn create_folders(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Creates the folder at `path` and the missing folders above it, each as this
/// user's alone from its first moment; an existing folder stays as it is.
///
/// The nearest existing folder is held and every missing name checked before
/// anything is created, so a refused path leaves nothing behind. The host
/// layer holds no drive's root, so nothing is created directly in one.
///
/// # Errors
///
/// Returns the error of a folder that cannot be held or created, an
/// `Unsupported` one for a name the host does not store and for a place that
/// is no folder below the root of a local NTFS drive.
#[cfg(windows)]
pub fn create_folders(path: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut existing = path;
    let resolved = loop {
        match folder_or_here(existing).canonicalize() {
            Ok(resolved) => break resolved,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename
                ) =>
            {
                let (Some(parent), Some(name)) =
                    (existing.parent(), existing.components().next_back())
                else {
                    return Err(error);
                };
                missing.push(name.as_os_str());
                existing = parent;
            }
            Err(error) => return Err(error),
        }
    };
    if missing.is_empty() {
        return Ok(());
    }
    let names = missing
        .into_iter()
        .rev()
        .map(|name| validate_component(name).map_err(|error| refusal(&error.into())))
        .collect::<io::Result<Vec<_>>>()?;
    if resolved.file_name().is_none() {
        return Err(host_unsupported(
            "an existing folder below the root of a local NTFS drive to create the output folder in",
        ));
    }
    let rule = own_rule()?;
    let mut held = hold(&resolved, true, Access::Write)?;
    for name in names {
        held = descend(&held, name, Some(&rule))?;
    }
    Ok(())
}

/// Opens the directory `name` inside `parent`, creating it with `rule` first
/// when one is given and nothing stands there; a link or a file there is
/// refused.
#[cfg(windows)]
fn descend(parent: &Dir, name: &str, rule: Option<&AccessPolicy>) -> io::Result<Dir> {
    let open = || parent.open_dir(Path::new(name), Access::Write);
    match (open(), rule) {
        (Err(DirError::NotFound), Some(rule)) => {
            match create_dir_with(parent, OsStr::new(name), rule) {
                Err(AccessError::Dir(DirError::AlreadyExists)) => {
                    open().map_err(|error| refusal(&error))
                }
                created => created.map_err(|error| creation_refusal(&error)),
            }
        }
        (opened, _) => opened.map_err(|error| refusal(&error)),
    }
}

impl Folder {
    /// Opens `path` as a folder; a symbolic link or anything but a directory
    /// there is refused.
    ///
    /// # Errors
    ///
    /// Returns the error of a path that cannot be opened as a directory.
    #[cfg(unix)]
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = nix::fcntl::open(path, DIRECTORY, Mode::empty()).map_err(|errno| {
            if matches!(errno, Errno::ELOOP | Errno::ENOTDIR) {
                refused("output folder", &path.display().to_string())
            } else {
                io::Error::from(errno)
            }
        })?;
        Ok(Self::at(directory))
    }

    /// Opens `path` as a folder, the folders above it resolved as the system
    /// resolves them; a link or anything but a directory there is refused. The
    /// folder keeps its name and place while the value lives.
    ///
    /// # Errors
    ///
    /// Returns the error of a path that cannot be opened as a directory, an
    /// `Unsupported` one for a path that is no folder below the root of a
    /// local NTFS drive.
    #[cfg(windows)]
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            directory: hold(path, false, Access::Write)?,
            rule: own_rule()?,
            gave_up: AtomicBool::new(false),
        })
    }

    #[cfg(unix)]
    const fn at(directory: OwnedFd) -> Self {
        Self {
            directory,
            staging: Mutex::new(None),
        }
    }

    /// Opens the directory `name` inside this folder, creating it when absent;
    /// a symbolic link or a file there is refused.
    ///
    /// # Errors
    ///
    /// Returns the error of a directory that cannot be created or opened.
    #[cfg(unix)]
    pub fn child(&self, name: &str) -> io::Result<Self> {
        Ok(Self::at(descend(&self.directory, name, true)?))
    }

    /// Opens the directory `name` inside this folder, creating it as this
    /// user's alone when absent; a link or a file there is refused.
    ///
    /// # Errors
    ///
    /// Returns the error of a directory that cannot be created or opened.
    #[cfg(windows)]
    pub fn child(&self, name: &str) -> io::Result<Self> {
        Ok(Self {
            directory: descend(&self.directory, name, Some(&self.rule))?,
            rule: self.rule.clone(),
            gave_up: AtomicBool::new(false),
        })
    }

    /// The staging folder's descriptor, making the folder at the first call.
    #[cfg(unix)]
    fn staging(&self) -> io::Result<OwnedFd> {
        let mut slot = self.staging.lock().unwrap_or_else(PoisonError::into_inner);
        let staging = match slot.take() {
            Some(staging) => staging,
            None => self.make_staging()?,
        };
        let directory = staging.directory.try_clone();
        *slot = Some(staging);
        drop(slot);
        directory
    }

    /// Makes a staging folder under a name no entry of the folder has, with
    /// owner-only mode, and settles it; a folder that cannot be settled is
    /// removed again, so a failed setup leaves nothing behind.
    #[cfg(unix)]
    fn make_staging(&self) -> io::Result<Staging> {
        loop {
            let name = staging_name(TEMPORARY.fetch_add(1, Ordering::Relaxed));
            match mkdirat(
                &self.directory,
                name.as_str(),
                Mode::from_bits_truncate(STAGING_MODE),
            ) {
                Ok(()) => {}
                Err(Errno::EEXIST) => continue,
                Err(errno) => return Err(errno.into()),
            }
            return self.settle_staging(&name).inspect_err(|_| {
                let _removed = unlinkat(&self.directory, name.as_str(), UnlinkatFlags::RemoveDir);
            });
        }
    }

    /// Opens the staging folder just made at `name`: pinned without following
    /// a link, given owner-only mode through the pinned descriptor when the
    /// process's umask took any of it away, then opened from that descriptor
    /// and checked to be this user's directory of that mode, so no other user
    /// can place or replace an entry in it.
    #[cfg(unix)]
    fn settle_staging(&self, name: &str) -> io::Result<Staging> {
        let not_own = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("staging folder {name:?} is not this user's own"),
            )
        };
        let pinned_flags =
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let pinned = openat(&self.directory, name, pinned_flags, Mode::empty())?;
        let stat = fstat(&pinned)?;
        if stat.st_uid != geteuid().as_raw() {
            return Err(not_own());
        }
        if stat.st_mode & 0o7777 != STAGING_MODE {
            let entry = format!("/proc/self/fd/{}", pinned.as_raw_fd());
            fchmodat(
                &pinned,
                entry.as_str(),
                Mode::from_bits_truncate(STAGING_MODE),
                FchmodatFlags::FollowSymlink,
            )?;
        }
        let directory = openat(&pinned, ".", DIRECTORY, Mode::empty())?;
        let stat = fstat(&directory)?;
        if stat.st_uid != geteuid().as_raw() || stat.st_mode & 0o7777 != STAGING_MODE {
            return Err(not_own());
        }
        Ok(Staging {
            directory,
            name: name.to_owned(),
        })
    }

    /// The directory holding `path` and the file name within it, each
    /// directory reached with no-follow and created when `create` is set.
    #[cfg(unix)]
    fn parent<'p>(&self, path: &'p str, create: bool) -> io::Result<(OwnedFd, &'p str)> {
        let mut directory = self.directory.try_clone()?;
        let mut parts = path.split('/').peekable();
        loop {
            let part = parts.next().unwrap_or_default();
            if parts.peek().is_none() {
                return Ok((directory, part));
            }
            directory = descend(&directory, part, create)?;
        }
    }

    /// The directory holding `path`, none when it is the folder itself, and the
    /// file name within it, each directory reached without following a link
    /// and created when `create` is set.
    #[cfg(windows)]
    fn parent<'p>(&self, path: &'p str, create: bool) -> io::Result<(Option<Dir>, &'p str)> {
        let Some((folders, name)) = path.rsplit_once('/') else {
            return Ok((None, path));
        };
        let mut held: Option<Dir> = None;
        for folder in folders.split('/') {
            let parent = held.as_ref().unwrap_or(&self.directory);
            held = Some(descend(parent, folder, create.then_some(&self.rule))?);
        }
        Ok((held, name))
    }

    /// Every file, directory and other entry under the folder, found without
    /// following links; with `deep` unset, only the folder's own entries.
    ///
    /// # Errors
    ///
    /// Returns the error of a directory that cannot be listed.
    #[cfg(unix)]
    pub fn list(&self, deep: bool) -> io::Result<Vec<Entry>> {
        let mut found = Vec::new();
        let mut pending = vec![(self.directory.try_clone()?, String::new())];
        while let Some((directory, prefix)) = pending.pop() {
            let mut listing = Dir::openat(&directory, ".", DIRECTORY, Mode::empty())?;
            let mut names = Vec::new();
            for entry in listing.iter() {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name != "." && name != ".." {
                    names.push((name, entry.file_type()));
                }
            }
            for (name, known) in names {
                let kind = match known {
                    Some(Type::File) => Kind::File,
                    Some(Type::Directory) => Kind::Directory,
                    Some(_) => Kind::Other,
                    None => kind_of(
                        fstatat(&directory, name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW)?.st_mode,
                    ),
                };
                let path = format!("{prefix}{name}");
                if kind == Kind::Directory && deep {
                    let inner = descend(&directory, &name, false)?;
                    pending.push((inner, format!("{path}/")));
                }
                found.push(Entry { path, kind });
            }
        }
        found.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(found)
    }

    /// Every file, directory and other entry under the folder, found without
    /// following links; with `deep` unset, only the folder's own entries. A
    /// directory whose name the host does not reopen is another entry.
    ///
    /// # Errors
    ///
    /// Returns the error of a directory that cannot be listed.
    #[cfg(windows)]
    pub fn list(&self, deep: bool) -> io::Result<Vec<Entry>> {
        let mut found = Vec::new();
        let mut pending: Vec<(Option<Dir>, String)> = vec![(None, String::new())];
        while let Some((held, prefix)) = pending.pop() {
            let directory = held.as_ref().unwrap_or(&self.directory);
            let entries = directory.read_dir().map_err(|error| refusal(&error))?;
            for entry in entries {
                let path = format!("{prefix}{}", entry.name.to_string_lossy());
                let mut kind = match entry.kind {
                    dir::EntryKind::File => Kind::File,
                    dir::EntryKind::Directory => Kind::Directory,
                    dir::EntryKind::Link => Kind::Other,
                };
                if kind == Kind::Directory && deep {
                    match directory.open_dir(Path::new(&entry.name), Access::Read) {
                        Ok(inner) => pending.push((Some(inner), format!("{path}/"))),
                        Err(DirError::NameRefused(_)) => kind = Kind::Other,
                        Err(error) => return Err(refusal(&error)),
                    }
                }
                found.push(Entry { path, kind });
            }
        }
        found.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(found)
    }

    /// Opens the regular file at `path` for reading without following a link
    /// anywhere on the way; none when something else stands there.
    #[cfg(unix)]
    fn open_file(&self, path: &str) -> io::Result<Option<File>> {
        let (directory, name) = match self.parent(path, false) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => return Ok(None),
            Err(error) => return Err(error),
        };
        match fstatat(&directory, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) if kind_of(stat.st_mode) == Kind::File => {}
            Ok(_) | Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(None),
            Err(errno) => return Err(errno.into()),
        }
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let file = match openat(&directory, name, flags, Mode::empty()) {
            Ok(file) => file,
            Err(Errno::ENOENT | Errno::ELOOP | Errno::ENOTDIR | Errno::ENXIO) => return Ok(None),
            Err(errno) => return Err(errno.into()),
        };
        if kind_of(fstat(&file)?.st_mode) != Kind::File {
            return Ok(None);
        }
        Ok(Some(File::from(file)))
    }

    /// Opens the regular file at `path` for reading without following a link
    /// anywhere on the way; none when something else stands there, or when the
    /// host stores no file under such a name.
    #[cfg(windows)]
    fn open_file(&self, path: &str) -> io::Result<Option<File>> {
        match self.directory.open_file(Path::new(path), Access::Read) {
            Ok(file) => Ok(Some(file)),
            Err(
                DirError::NotFound
                | DirError::LinkRefused(_)
                | DirError::KindMismatch
                | DirError::NameRefused(_),
            ) => Ok(None),
            Err(error) => Err(refusal(&error)),
        }
    }

    /// The SHA-256 digest of the regular file at `path`, as lower-case hex;
    /// none when no regular file is reached there without a link.
    ///
    /// # Errors
    ///
    /// Returns the error of a file that cannot be read.
    pub fn digest(&self, path: &str) -> io::Result<Option<String>> {
        let Some(mut file) = self.open_file(path)? else {
            return Ok(None);
        };
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 1 << 16];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(Some(hex(&hasher.finalize())))
    }

    /// The bytes of the regular file at `path`, when one is reached without a
    /// link and holds at most [`MAX_RECORD_FILE`] bytes.
    ///
    /// # Errors
    ///
    /// Returns the error of a file that cannot be read.
    pub fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        let Some(file) = self.open_file(path)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_FILE + 1).read_to_end(&mut bytes)?;
        let within = u64::try_from(bytes.len()).is_ok_and(|len| len <= MAX_RECORD_FILE);
        Ok(within.then_some(bytes))
    }

    /// Writes `bytes` to `path`: to a temporary file created exclusively in the
    /// staging folder, then renamed from there over the destination. A
    /// failure removes the temporary file.
    ///
    /// # Errors
    ///
    /// Returns the error of a directory, a temporary file or a rename.
    #[cfg(unix)]
    pub fn write(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let (directory, name) = self.parent(path, true)?;
        let staging = self.staging()?;
        let flags =
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let temporary = format!("{}.tmp", TEMPORARY.fetch_add(1, Ordering::Relaxed));
        let file = openat(
            &staging,
            temporary.as_str(),
            flags,
            Mode::from_bits_truncate(0o644),
        )?;
        let written = write_all(File::from(file), bytes).and_then(|()| {
            renameat(&staging, temporary.as_str(), &directory, name).map_err(io::Error::from)
        });
        if written.is_err() {
            let _removed = unlinkat(&staging, temporary.as_str(), UnlinkatFlags::NoRemoveDir);
        }
        written
    }

    /// Writes `bytes` to `path`: to a temporary file created exclusively beside
    /// it under a staging name, as this user's alone, then renamed by its
    /// handle over the destination. A destination in use is waited for, until
    /// one write into the folder has waited in vain. A failure removes the
    /// temporary file.
    ///
    /// # Errors
    ///
    /// Returns the error of a directory, a temporary file or a rename, a
    /// `ResourceBusy` one when another process keeps the destination in use.
    #[cfg(windows)]
    pub fn write(&self, path: &str, bytes: &[u8]) -> io::Result<()> {
        let (held, name) = self.parent(path, true)?;
        let directory = held.as_ref().unwrap_or(&self.directory);
        loop {
            let temporary = staging_name(TEMPORARY.fetch_add(1, Ordering::Relaxed));
            let temporary = OsStr::new(&temporary);
            let written = match stage(directory, temporary, bytes, &self.rule) {
                Err(PublishError::Access(AccessError::Dir(DirError::AlreadyExists))) => continue,
                staged => staged.and_then(|()| {
                    let wait = if self.gave_up.load(Ordering::Relaxed) {
                        Duration::ZERO
                    } else {
                        DESTINATION_WAIT
                    };
                    repeat_while_busy(wait, || {
                        publish(
                            directory,
                            temporary,
                            OsStr::new(name),
                            Existing::Replace,
                            false,
                        )
                    })
                }),
            };
            return written.map(drop).map_err(|error| {
                if matches!(error, PublishError::Busy { .. }) {
                    self.gave_up.store(true, Ordering::Relaxed);
                }
                let _removed = directory.remove(temporary, dir::Kind::File);
                publication_refusal(&error)
            });
        }
    }

    /// Opens `path` for appending, creating it when absent, without following
    /// a link.
    ///
    /// # Errors
    ///
    /// Returns the error of a file that cannot be opened.
    #[cfg(unix)]
    pub fn append(&self, path: &str) -> io::Result<File> {
        let (directory, name) = self.parent(path, true)?;
        let flags = OFlag::O_WRONLY
            | OFlag::O_CREAT
            | OFlag::O_APPEND
            | OFlag::O_NOFOLLOW
            | OFlag::O_CLOEXEC;
        let file = openat(&directory, name, flags, Mode::from_bits_truncate(0o644))?;
        Ok(File::from(file))
    }

    /// Opens `path` for writing on after what it holds, creating it as this
    /// user's alone when absent, without following a link.
    ///
    /// The file starts at its first byte: the host layer opens no file whose
    /// every write goes to its end, so the caller places its writes.
    ///
    /// # Errors
    ///
    /// Returns the error of a file that cannot be opened.
    #[cfg(windows)]
    pub fn append(&self, path: &str) -> io::Result<File> {
        let (held, name) = self.parent(path, true)?;
        let directory = held.as_ref().unwrap_or(&self.directory);
        let open = || directory.open_file(Path::new(name), Access::Write);
        match open() {
            Err(DirError::NotFound) => {
                match create_new_with(directory, OsStr::new(name), &self.rule) {
                    Err(AccessError::Dir(DirError::AlreadyExists)) => {
                        open().map_err(|error| refusal(&error))
                    }
                    created => created.map_err(|error| creation_refusal(&error)),
                }
            }
            opened => opened.map_err(|error| refusal(&error)),
        }
    }

    /// Removes the file at `path`, a link itself and not its target.
    ///
    /// # Errors
    ///
    /// Returns the error of an entry that cannot be removed.
    #[cfg(unix)]
    pub fn remove(&self, path: &str) -> io::Result<()> {
        let (directory, name) = self.parent(path, false)?;
        unlinkat(&directory, name, UnlinkatFlags::NoRemoveDir).map_err(io::Error::from)
    }

    /// Removes the file at `path`; a link there is refused and stays, and so
    /// does its target.
    ///
    /// # Errors
    ///
    /// Returns the error of an entry that cannot be removed.
    #[cfg(windows)]
    pub fn remove(&self, path: &str) -> io::Result<()> {
        let (held, name) = self.parent(path, false)?;
        held.as_ref()
            .unwrap_or(&self.directory)
            .remove(OsStr::new(name), dir::Kind::File)
            .map_err(|error| refusal(&error))
    }
}

#[cfg(unix)]
impl Drop for Folder {
    /// Removes the staging folder, which every write has emptied; one that
    /// cannot be removed stays behind as a folder the next run does not own.
    fn drop(&mut self) {
        let staging = self
            .staging
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(staging) = staging {
            drop(staging.directory);
            let _removed = unlinkat(
                &self.directory,
                staging.name.as_str(),
                UnlinkatFlags::RemoveDir,
            );
        }
    }
}

/// Creates the new file `path` through its folder's descriptor, refusing a
/// folder that is or lies under one of the named directories in `apart`.
///
/// The folder the operator named is opened once; its ancestors are reached
/// from that descriptor by `..` up to the root, each compared with every
/// directory of `apart` by device and inode, and the file is created
/// exclusively, without following a link, in the folder so checked.
///
/// # Errors
///
/// Returns an `InvalidInput` error naming the role of the directory the
/// folder lies under, and the error of a folder that cannot be opened or a
/// file that exists or cannot be created.
#[cfg(unix)]
pub fn create_apart(path: &Path, apart: &[(&Path, &str)]) -> io::Result<File> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "it names no file"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let followed = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let folder = nix::fcntl::open(parent, followed, Mode::empty())?;
    let fenced: Vec<_> = apart
        .iter()
        .filter_map(|(tree, role)| {
            let stat = nix::sys::stat::stat(*tree).ok()?;
            Some(((stat.st_dev, stat.st_ino), *role))
        })
        .collect();
    let mut at = folder.try_clone()?;
    loop {
        let stat = fstat(&at)?;
        let here = (stat.st_dev, stat.st_ino);
        if let Some((_, role)) = fenced.iter().find(|(tree, _)| *tree == here) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("it lies under the {role} directory"),
            ));
        }
        let up = openat(&at, "..", followed, Mode::empty())?;
        let above = fstat(&up)?;
        if (above.st_dev, above.st_ino) == here {
            break;
        }
        at = up;
    }
    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let file = openat(&folder, name, flags, Mode::from_bits_truncate(0o644))?;
    Ok(File::from(file))
}

/// Creates the new file `path` as this user's alone in its held folder,
/// refusing a folder that is or lies under one of the named directories in
/// `apart`.
///
/// The folder the operator named is resolved and held once. While it is held
/// the host renames neither it nor a folder above it, so the path the held
/// folder has names its ancestors; each is compared with every directory of
/// `apart` by volume and file number, and the file is created exclusively in
/// the folder so checked.
///
/// # Errors
///
/// Returns an `InvalidInput` error naming the role of the directory the
/// folder lies under, and the error of a folder that cannot be opened, of a
/// directory of `apart` that exists and cannot be identified, or of a file
/// that exists or cannot be created.
#[cfg(windows)]
pub fn create_apart(path: &Path, apart: &[(&Path, &str)]) -> io::Result<File> {
    let identity = |held: &Dir| dir::identity(held.as_handle()).map_err(|error| host_error(&error));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "it names no file"))?;
    let folder = hold(path.parent().unwrap_or(path), true, Access::Write)?;
    let mut fenced = Vec::new();
    for (tree, role) in apart {
        match hold(tree, true, Access::Traverse) {
            Ok(held) => fenced.push((identity(&held)?, *role)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let place = folder.current_path().map_err(|error| refusal(&error))?;
    // The drive's root has no name, and no directory of `apart` can be it.
    for above in place
        .ancestors()
        .filter(|above| above.file_name().is_some())
    {
        let held = Dir::open_root_with(above, Access::Traverse).map_err(|error| refusal(&error))?;
        let here = identity(&held)?;
        if let Some((_, role)) = fenced.iter().find(|(tree, _)| *tree == here) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("it lies under the {role} directory"),
            ));
        }
    }
    create_new_with(&folder, name, &own_rule()?).map_err(|error| creation_refusal(&error))
}

/// The name of this process's staging folder number `number`, on Windows of its
/// temporary file of that number: hidden, and outside the grammar of the files the program writes.
#[must_use]
pub fn staging_name(number: u64) -> String {
    format!(".chat-export-{}-{number}", std::process::id())
}

/// How many staging and temporary names this process has drawn so far.
#[must_use]
pub fn temporaries_drawn() -> u64 {
    TEMPORARY.load(Ordering::Relaxed)
}

#[cfg(unix)]
fn write_all(mut file: File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()
}

/// Lower-case hexadecimal of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    text
}

/// The SHA-256 digest of `bytes`, as lower-case hex.
#[must_use]
pub fn digest_of(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// The SHA-256 digest of a stated sequence of fields, the kind of key that
/// decides whether something on disk may be kept.
///
/// Each field is written after its length as eight little-endian bytes, a list
/// after its count and a field that may be absent after a mark of whether it
/// is there, so two different sequences of fields never write the same bytes;
/// the first field names what the digest keys, so keys of different things
/// never meet.
pub struct Fields(Sha256);

impl Fields {
    /// A digest of the fields of `what`.
    #[must_use]
    pub fn new(what: &str) -> Self {
        let mut fields = Self(Sha256::new());
        fields.field(what.as_bytes());
        fields
    }

    /// Writes one field.
    pub fn field(&mut self, bytes: &[u8]) {
        self.count(bytes.len());
        self.0.update(bytes);
    }

    /// Writes how many fields or groups of fields follow.
    pub fn count(&mut self, count: usize) {
        self.0
            .update(u64::try_from(count).unwrap_or(u64::MAX).to_le_bytes());
    }

    /// Writes a field that may be absent.
    pub fn optional(&mut self, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => {
                self.count(1);
                self.field(bytes);
            }
            None => self.count(0),
        }
    }

    /// The digest of the fields written.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::Path;
    use std::time::Duration;

    use superloop_cli_common::platform::clock::awake_clock;

    use super::{DESTINATION_WAIT, Folder};

    /// Opens the page as a program does that shares reading and writing and
    /// not deletion.
    fn occupy(page: &Path) -> fs::File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        fs::File::options()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(page)
            .expect("holder")
    }

    /// The hold ends a second after the temporary file appears, later than one
    /// publication tries by itself.
    ///
    /// ´test:unit:a-windows-write-outlasts-a-short-hold-on-its-destination´
    #[test]
    fn a_windows_write_outlasts_a_short_hold_on_its_destination() {
        let root = tempfile::tempdir().expect("temporary directory");
        let folder = Folder::open(root.path()).expect("root");
        folder.write("page.html", b"old").expect("first write");
        let holder = occupy(&root.path().join("page.html"));
        std::thread::scope(|scope| {
            let writing = scope.spawn(|| folder.write("page.html", b"new"));
            let staged = || fs::read_dir(root.path()).expect("list").count() == 2;
            while !staged() && !writing.is_finished() {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(1));
            drop(holder);
            writing.join().expect("writing thread").expect("written");
        });
        assert_eq!(folder.read("page.html").expect("read"), Some(b"new".into()));
        assert_eq!(fs::read_dir(root.path()).expect("list").count(), 1);
    }

    /// The first write waits in vain; the second one into the folder reports
    /// its held destination without a wait of its own.
    ///
    /// ´test:unit:windows-writes-into-one-folder-wait-in-vain-only-once´
    #[test]
    fn windows_writes_into_one_folder_wait_in_vain_only_once() {
        let root = tempfile::tempdir().expect("temporary directory");
        let folder = Folder::open(root.path()).expect("root");
        let _holders = ["one.html", "two.html"].map(|page| {
            folder.write(page, b"old").expect("first write");
            occupy(&root.path().join(page))
        });
        let refused = |page: &str| {
            let started = awake_clock().expect("clock");
            let busy = folder.write(page, b"new").expect_err("held");
            assert_eq!(busy.kind(), ErrorKind::ResourceBusy, "{busy}");
            assert_eq!(folder.read(page).expect("read"), Some(b"old".into()));
            awake_clock().expect("clock").saturating_sub(started)
        };
        assert!(refused("one.html") >= DESTINATION_WAIT);
        assert!(refused("two.html") < DESTINATION_WAIT);
        assert_eq!(fs::read_dir(root.path()).expect("list").count(), 2);
    }
}
