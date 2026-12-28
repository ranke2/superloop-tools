//! Handle-relative access to the managed files of a sign-in home on Windows.
//!
//! No link is followed or written. A published charter is a private copy that is
//! compared with its publication, and a lock file takes the place of the lock on a
//! directory, which Windows does not offer.

use super::Result;
use crate::held::{
    DRIVEN_HOLD_LIMIT, HOLD_LIMIT, hold_time_left, publish_within, within_hold_limit,
};
use crate::host_refusal::detail;
use crate::pinned::hold_trusted;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, identity, link_count};
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::lock::{FileLock, LockError, LockMode};
use superloop_cli_common::platform::publish::{Existing, PublishError, stage};

/// The lock file of a directory whose content one preparation changes at a time.
pub(super) const LOCK_FILE: &str = ".signin-home.lock";
/// A preparation that waits for held files keeps the lock, and two seconds more is the
/// longest last attempt.
const LOCK_WAIT: Duration = Duration::from_secs(15);
const _: () = assert!(LOCK_WAIT.as_secs() > DRIVEN_HOLD_LIMIT.as_secs() + 2);
const FILE_LIMIT: u64 = 4_194_304;

pub fn current_owner() -> Result<Principal> {
    Principal::current().map_err(|error| format!("sign-in-home-owner: {}", detail(&error)))
}

pub(super) fn trusted() -> Result<[Principal; 3]> {
    owner_and_host().map_err(|error| format!("sign-in-home-owner: {}", detail(&error)))
}

/// The rule of a private directory. What a vendor program creates below it later
/// carries the owner's entry too.
pub fn private_directory() -> Result<AccessPolicy> {
    Ok(AccessPolicy::owner_only(current_owner()?).for_subtree())
}

/// Hold a directory below the owner's home after a link-free descent in which only the
/// owner, the host and its administrators can replace a directory. With `create` an
/// absent directory is made for the owner alone.
pub fn hold(owner: &Path, path: &Path, create: bool) -> Result<Dir> {
    let relative = path
        .strip_prefix(owner)
        .map_err(|_| "sign-in-home-path: outside owner home")?;
    let trusted = trusted()?;
    let refusal = |path: &Path, error: &AccessError| {
        format!("sign-in-home-path: {}: {}", path.display(), detail(error))
    };
    let mut held = hold_trusted(owner, &trusted, Access::Traverse)
        .map_err(|(reached, error)| refusal(&reached, &error))?;
    let mut reached = owner.to_path_buf();
    let mut parts = relative.components().peekable();
    if parts.peek().is_none() {
        return Err("sign-in-home-path: names the owner home itself".into());
    }
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err("sign-in-home-path: invalid component".into());
        };
        reached.push(name);
        let access = if parts.peek().is_none() {
            Access::Write
        } else {
            Access::Traverse
        };
        let open = || {
            held.open_dir(Path::new(name), access)
                .map_err(AccessError::from)
        };
        let next = match open() {
            Err(AccessError::Dir(DirError::NotFound)) if create => {
                match create_dir_with(&held, name, &private_directory()?) {
                    Err(AccessError::Dir(DirError::AlreadyExists)) => open(),
                    created => created,
                }
            }
            opened => opened,
        }
        .and_then(|next| verify_only_trusted_can_replace(next.as_handle(), &trusted).map(|()| next))
        .map_err(|error| refusal(&reached, &error))?;
        held = next;
    }
    Ok(held)
}

/// Require a complete rule that lists the owner alone, the counterpart of modes 0700
/// and 0600.
pub fn verify_private(object: BorrowedHandle<'_>) -> Result<()> {
    crate::held::verify_private(object, &current_owner()?)
        .map_err(|error| format!("sign-in-home-access: {error}"))
}

fn read_bounded(file: File) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(FILE_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > FILE_LIMIT {
        return Err(std::io::Error::other(format!("exceeds {FILE_LIMIT} bytes")));
    }
    Ok(bytes)
}

/// Read a managed file that only the owner, the host and its administrators can
/// replace. An absent file is `None`; a link, a directory and a second name refuse.
pub fn read(directory: &Dir, name: &str) -> Result<Option<Vec<u8>>> {
    let refusal = |reason: String| format!("sign-in-home-file: {name}: {reason}");
    let file = match directory.open_file(Path::new(name), Access::Read) {
        Err(DirError::NotFound) => return Ok(None),
        opened => opened.map_err(|error| refusal(detail(&error)))?,
    };
    verify_only_trusted_can_replace(file.as_handle(), &trusted()?)
        .map_err(|error| refusal(detail(&error)))?;
    if link_count(file.as_handle()).map_err(|error| refusal(detail(&error)))? != 1 {
        return Err(refusal("file has more than one name".into()));
    }
    read_bounded(file)
        .map(Some)
        .map_err(|error| refusal(error.to_string()))
}

/// Give a staged file its final name while that name still has the content `before`;
/// `None` stands for a free name. The call waits for the end of a hold like
/// [`publish_waiting`](crate::held::publish_waiting).
///
/// The content is compared before each attempt, because the owner and vendor programs write
/// these files without a lock and a late replacement would undo their change. Comparison
/// and rename are two steps: a change during the last attempt, which takes two seconds at
/// most, is still lost.
///
/// # Errors
///
/// `Changed` when the name has other content or none, `Exists` when a name that was free is
/// taken, and otherwise the errors of the publication.
pub fn publish_unchanged(
    directory: &Dir,
    staged: &OsStr,
    name: &OsStr,
    before: Option<&[u8]>,
) -> std::result::Result<(), PublishError> {
    let wait = hold_time_left().unwrap_or(HOLD_LIMIT);
    let existing = if before.is_some() {
        Existing::Replace
    } else {
        Existing::Refuse
    };
    publish_within(wait, directory, staged, name, existing, || {
        let Some(before) = before else {
            return Ok(());
        };
        let file = match directory.open_file(Path::new(name), Access::Read) {
            Err(DirError::Busy) => return Err(PublishError::Busy { attempts: 1 }),
            Err(DirError::NotFound) => return Err(PublishError::Changed),
            opened => opened?,
        };
        if read_bounded(file).is_ok_and(|bytes| bytes == before) {
            Ok(())
        } else {
            Err(PublishError::Changed)
        }
    })
    .map(drop)
}

/// Put a new file with the owner's rule alone in the place of a managed one. A reader
/// sees the complete old or the complete new content; a failure before the rename
/// leaves the old one, and so does a change that another program makes during the wait.
///
/// Another preparation can wait for the caller's lock, so the wait for a held file has the
/// limit for such a caller. A caller with several files sets one limit around them.
pub fn replace(directory: &Dir, name: &str, bytes: &[u8]) -> Result<()> {
    let before = read(directory, name)?;
    let rule = AccessPolicy::owner_only(current_owner()?);
    let staged = format!(".{name}.new.{}", std::process::id());
    let staged = OsStr::new(&staged);
    stage(directory, staged, bytes, &rule)
        .and_then(|()| {
            let published = within_hold_limit(DRIVEN_HOLD_LIMIT, || {
                publish_unchanged(directory, staged, OsStr::new(name), before.as_deref())
            });
            if published.is_err() {
                drop(directory.remove(staged, Kind::File));
            }
            published
        })
        .map_err(|error| match error {
            PublishError::Changed => format!("claude-home-input-changed: {name}"),
            error => format!("sign-in-home-file: {name}: {}", detail(&error)),
        })
}

/// Hold a file and change it a second after a staged file appeared beside it, so that the
/// change falls into the wait. The thread returns the hold.
#[cfg(test)]
pub fn change_during_a_hold(path: &Path, content: &'static [u8]) -> std::thread::JoinHandle<File> {
    let holder = crate::held::holds::open(path);
    let path = path.to_path_buf();
    let folder = path.parent().expect("folder").to_path_buf();
    let names = move || std::fs::read_dir(&folder).expect("folder").count();
    let before = names();
    std::thread::spawn(move || {
        let end = std::time::Instant::now() + Duration::from_secs(60);
        while names() == before && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_secs(1));
        std::fs::write(&path, content).expect("change during the hold");
        holder
    })
}

/// Read a published charter: a regular file that no link reaches.
pub fn read_charter(charter: &Path) -> Result<Vec<u8>> {
    read_charter_apart(charter, &[])
}

/// Read a published charter that is none of `secrets`, whatever name reaches it. A secret
/// whose own path cannot be opened refuses under that path, because nothing then shows
/// that the charter is another file.
pub(super) fn read_charter_apart(charter: &Path, secrets: &[PathBuf]) -> Result<Vec<u8>> {
    let refusal = |reason: String| format!("charter-source: {}: {reason}", charter.display());
    let open = |path: &Path, access| {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(DirError::PathForm);
        };
        Dir::open_root_with(folder, Access::Traverse)?.open_file(Path::new(name), access)
    };
    let file = open(charter, Access::Read).map_err(|error| refusal(detail(&error)))?;
    let own = identity(file.as_handle()).map_err(|error| refusal(detail(&error)))?;
    for secret in secrets {
        let other = match open(secret, Access::Traverse) {
            Err(DirError::NotFound) => continue,
            opened => opened.map_err(|error| {
                format!(
                    "sign-in-home-path: {}: {}",
                    secret.display(),
                    detail(&error)
                )
            })?,
        };
        if identity(other.as_handle()).map_err(|error| refusal(detail(&error)))? == own {
            return Err(refusal("is a credential, which no home copies".into()));
        }
    }
    read_bounded(file).map_err(|error| refusal(error.to_string()))
}

/// Compare the charter copy under `name` with its publication. An absent copy is
/// `None`.
pub(super) fn copy_matches(directory: &Dir, name: &str, charter: &Path) -> Result<Option<bool>> {
    let Some(copy) = read(directory, name)? else {
        return Ok(None);
    };
    Ok(Some(copy == read_charter(charter)?))
}

/// A held directory whose lock file this value holds.
pub(super) struct Directory {
    pub held: Dir,
    _lock: FileLock,
}

impl Directory {
    pub fn open(owner: &Path, path: &Path, create: bool) -> Result<Self> {
        Self::open_within(owner, path, create, LOCK_WAIT)
    }

    fn open_within(owner: &Path, path: &Path, create: bool, wait: Duration) -> Result<Self> {
        let held = hold(owner, path, create)?;
        let lock = FileLock::acquire(&held, OsStr::new(LOCK_FILE), LockMode::Exclusive, wait)
            .map_err(|error| match error {
                LockError::Timeout(_) => format!("sign-in-home-locked: {}", path.display()),
                error => format!("sign-in-home-lock: {}: {}", path.display(), detail(&error)),
            })?;
        Ok(Self { held, _lock: lock })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::held::holds;
    use crate::pinned::fixtures::{file, folder, junction, open_to_stranger, private, shared};

    /// ´test:unit:windows-signin-directory-is-created-private-and-held-by-one-preparation´
    #[test]
    fn windows_signin_directory_is_created_private_and_held_by_one_preparation() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let path = owner.join("loops").join("alpha");
        assert!(hold(owner, &path, false).is_err());
        assert!(!owner.join("loops").exists());
        let first = Directory::open(owner, &path, true).expect("new directory");
        verify_private(first.held.as_handle()).expect("private rule");
        assert_eq!(
            Directory::open_within(owner, &path, false, Duration::ZERO)
                .err()
                .expect("second holder"),
            format!("sign-in-home-locked: {}", path.display())
        );
        drop(first);
        Directory::open_within(owner, &path, false, Duration::ZERO).expect("released directory");
    }

    /// ´test:unit:windows-signin-directory-refuses-links-and-paths-outside-the-owner´
    #[test]
    fn windows_signin_directory_refuses_links_and_paths_outside_the_owner() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = folder(fixture.path(), "owner", &private());
        let outside = folder(fixture.path(), "outside", &private());
        junction(&owner.join("link"), &outside);
        for path in [
            owner.clone(),
            outside.clone(),
            owner.join("..").join("outside"),
            owner.join("link"),
            owner.join("link").join("inner"),
        ] {
            let refusal = hold(&owner, &path, true).expect_err("refused path");
            assert!(refusal.starts_with("sign-in-home-path: "), "{refusal}");
        }
        assert_eq!(std::fs::read_dir(&outside).expect("target").count(), 0);
    }

    /// ´test:unit:windows-signin-file-refuses-links-second-names-and-foreign-writers´
    #[test]
    fn windows_signin_file_refuses_links_second_names_and_foreign_writers() {
        let fixture = tempfile::tempdir().expect("fixture");
        let home = folder(fixture.path(), "home", &private());
        let held = hold(fixture.path(), &home, false).expect("held home");
        assert_eq!(read(&held, "config.toml").expect("absent"), None);
        let path = file(&home, "config.toml", &private(), b"text");
        assert_eq!(
            read(&held, "config.toml").expect("file").as_deref(),
            Some(b"text".as_slice())
        );
        std::fs::hard_link(&path, home.join("second")).expect("second name");
        assert!(
            read(&held, "config.toml")
                .expect_err("two names")
                .contains("more than one name")
        );
        open_to_stranger(&file(&home, "open", &private(), b"text"));
        assert!(
            read(&held, "open")
                .expect_err("foreign writer")
                .contains("untrusted-replacer")
        );
        junction(&home.join("link"), fixture.path());
        read(&held, "link").expect_err("junction in the place of a file");
        folder(&home, "folder", &private());
        read(&held, "folder").expect_err("folder in the place of a file");
    }

    /// ´test:unit:windows-signin-file-is-replaced-whole-or-not-at-all´
    #[test]
    fn windows_signin_file_is_replaced_whole_or_not_at_all() {
        let fixture = tempfile::tempdir().expect("fixture");
        let home = folder(fixture.path(), "home", &private());
        let held = hold(fixture.path(), &home, false).expect("held home");
        let path = file(&home, "ssh_config", &shared(), b"old");
        replace(&held, "ssh_config", b"new").expect("replacement");
        replace(&held, "settings.json", b"{}").expect("new file");
        assert_eq!(std::fs::read(&path).expect("content"), b"new");
        for name in ["ssh_config", "settings.json"] {
            let file = held
                .open_file(Path::new(name), Access::Read)
                .expect("managed file");
            verify_private(file.as_handle()).expect("private rule");
        }

        let reader = holds::open(&path);
        let refusal = within_hold_limit(Duration::ZERO, || replace(&held, "ssh_config", b"next"))
            .expect_err("held file");
        assert!(
            refusal.starts_with("sign-in-home-file: ssh_config: "),
            "{refusal}"
        );
        drop(reader);
        assert_eq!(std::fs::read(&path).expect("retained"), b"new");
        holds::hold(&path, holds::Until::Refused(1));
        replace(&held, "ssh_config", b"next").expect("replacement after the hold");
        assert!(!holds::holding());
        assert_eq!(std::fs::read(&path).expect("content"), b"next");
        let changing = change_during_a_hold(&path, b"changed");
        assert_eq!(
            replace(&held, "ssh_config", b"late"),
            Err("claude-home-input-changed: ssh_config".into())
        );
        drop(changing.join().expect("change"));
        assert_eq!(std::fs::read(&path).expect("kept change"), b"changed");
        folder(&home, "CLAUDE.md", &private());
        replace(&held, "CLAUDE.md", b"text").expect_err("folder in the place of a file");
        assert_eq!(std::fs::read_dir(&home).expect("home").count(), 3);
    }

    /// ´test:unit:windows-signin-private-rule-refuses-a-reader´
    #[test]
    fn windows_signin_private_rule_refuses_a_reader() {
        let fixture = tempfile::tempdir().expect("fixture");
        for (name, rule, accepted) in [
            ("private", private(), true),
            ("subtree", private_directory().expect("rule"), true),
            ("shared", shared(), false),
        ] {
            let path = folder(fixture.path(), name, &rule);
            let held = hold(fixture.path(), &path, false).expect("held folder");
            assert_eq!(verify_private(held.as_handle()).is_ok(), accepted, "{name}");
        }
    }
}
