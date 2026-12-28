//! A descent to a directory whose every ancestor only trusted principals can replace.

use std::os::windows::io::AsHandle as _;
use std::path::{Component, Path, PathBuf, Prefix};

use super::access::{AccessError, verify_only_trusted_can_replace};
use super::detail;
use super::dir::{Access, Dir, DirError};
use super::identity::Principal;
use super::validate_component;

/// The directory at which [`hold_trusted`] or [`hold_trusted_below`] stopped, and why.
#[derive(Debug, thiserror::Error)]
#[error("{}: {}", path.display(), detail(error))]
pub struct RefusedAt {
    /// The directory that was refused or could not be opened. For a path of the wrong
    /// form it is the whole path as given; every other one begins with the plain form
    /// `X:\` of the drive root, also when the given path is verbatim.
    pub path: PathBuf,
    pub error: AccessError,
}

/// Hold the directory at an absolute path after judging every directory on the way.
///
/// The path has the form that [`Dir::open_root`] takes. The descent starts at the drive
/// root. Each directory, the root and the last one included, is judged through its held
/// handle by [`verify_only_trusted_can_replace`] before the next name is opened, and a
/// link is refused at every level. The last directory is held with `access`.
///
/// The result holds for the time of the descent. Afterwards it binds only those outside
/// `trusted`: a trusted principal can still rename or replace a directory above the held
/// one. The trusted set is the caller's decision. The system drive belongs to the host's
/// installer, so a caller usually passes [`super::identity::owner_and_host`] and
/// [`Principal::installer`]. That admits the installer to every directory on the way;
/// [`hold_trusted_below`] can admit it to the drive root alone. Data drives often let
/// ordinary accounts change their root; paths on such a drive are refused, with no
/// exception.
///
/// A program is started from a judged place in this order: `hold_trusted` for its
/// directory, [`Dir::hold_file`] for the program, [`verify_only_trusted_can_replace`] on
/// that file, and both values kept until the start returns. The start itself goes by the
/// path. That the checked file runs therefore holds only against those outside
/// `trusted`, never against the caller's own account.
///
/// Measured on one host with Windows 11 build 26300: the descent to the user profile on
/// the system drive succeeds with the set named above, and without the installer it ends at
/// the drive root. The result on a data drive with its usual rule is unmeasured.
///
/// An entry that lets anyone outside the set replace a directory on the way ends the
/// descent, as the errors below say; an entry that only lets others read or traverse does
/// not.
///
/// # Errors
/// [`RefusedAt`] names the directory. Its error is `UntrustedReplacer` for a rule that
/// admits someone else, `Dir` with the errors of [`Dir::open_drive_root`] and
/// [`Dir::open_dir`], or `System` when a rule cannot be read.
pub fn hold_trusted(path: &Path, trusted: &[Principal], access: Access) -> Result<Dir, RefusedAt> {
    hold_trusted_below(path, trusted, trusted, access)
}

/// [`hold_trusted`] with a trusted set of its own for the drive root.
///
/// `at_root` alone judges the drive root, and `trusted` alone every directory below it,
/// the last one included. Neither set is added to the other, so `at_root` names everyone
/// who may replace the root. For the owner's own directories on the system drive that is
/// `trusted` and [`Principal::installer`], which owns that root. Below the root the
/// installer is then refused like any other principal outside `trusted`.
///
/// # Errors
/// Those of [`hold_trusted`].
pub fn hold_trusted_below(
    path: &Path,
    at_root: &[Principal],
    trusted: &[Principal],
    access: Access,
) -> Result<Dir, RefusedAt> {
    let (root, names) = root_and_names(path).map_err(|error| RefusedAt {
        path: path.to_owned(),
        error: error.into(),
    })?;
    match Dir::open_drive_root(&root) {
        Ok(drive) => descend(drive, root, &names, at_root, trusted, access),
        Err(error) => Err(RefusedAt {
            path: root,
            error: error.into(),
        }),
    }
}

/// Split an absolute path into its drive root and the names below it, and refuse every
/// name that is not one component before anything is opened.
fn root_and_names(path: &Path) -> Result<(PathBuf, Vec<&str>), DirError> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(DirError::PathForm);
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return Err(DirError::PathForm);
    };
    if components.next() != Some(Component::RootDir) {
        return Err(DirError::PathForm);
    }
    let names = components
        .map(|component| validate_component(component.as_os_str()))
        .collect::<Result<Vec<_>, _>>()?;
    if names.is_empty() {
        return Err(DirError::PathForm);
    }
    Ok((format!(r"{}:\", char::from(letter)).into(), names))
}

/// Judge `start`, which stands at `place`, by `at_start`, and every directory below it
/// down to the last name by `trusted`. The names have passed [`validate_component`].
fn descend(
    start: Dir,
    mut place: PathBuf,
    names: &[&str],
    at_start: &[Principal],
    trusted: &[Principal],
    access: Access,
) -> Result<Dir, RefusedAt> {
    let mut held = judged(start, at_start);
    for (position, name) in names.iter().enumerate() {
        let Ok(parent) = &held else { break };
        place.push(name);
        let access = if position + 1 == names.len() {
            access
        } else {
            Access::Traverse
        };
        held = parent
            .open_dir(Path::new(name), access)
            .map_err(AccessError::from)
            .and_then(|next| judged(next, trusted));
    }
    held.map_err(|error| RefusedAt { path: place, error })
}

/// Return the directory only if nobody outside `trusted` can replace it.
fn judged(directory: Dir, trusted: &[Principal]) -> Result<Dir, AccessError> {
    verify_only_trusted_can_replace(directory.as_handle(), trusted)?;
    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::{RefusedAt, descend, hold_trusted, hold_trusted_below};
    use crate::platform::NameRefusal;
    use crate::platform::access::{AccessError, AccessPolicy, create_dir_with};
    use crate::platform::dir::links::junction;
    use crate::platform::dir::{Access, Dir, DirError, identity};
    use crate::platform::identity::{Principal, owner_and_host};
    use crate::platform::process::windows_directory;
    use std::ffi::OsStr;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    fn me() -> Principal {
        Principal::current().expect("current principal")
    }

    /// A principal outside the trusted set of these tests.
    fn stranger() -> Principal {
        Principal::all_containers().expect("containers")
    }

    fn host() -> Vec<Principal> {
        owner_and_host().expect("host principals").to_vec()
    }

    /// A directory `start` with a rule of its own, so that no result depends on the rules
    /// above the temporary folder. Bind the temporary directory first, so that every held
    /// handle closes before the cleanup.
    fn place() -> (TempDir, PathBuf, Dir) {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let root = Dir::open_root(temporary.path()).expect("held directory");
        let start = made(&root, "start", &AccessPolicy::owner_only(me()));
        let path = temporary.path().join("start");
        (temporary, path, start)
    }

    fn made(parent: &Dir, name: &str, policy: &AccessPolicy) -> Dir {
        create_dir_with(parent, OsStr::new(name), policy).expect("directory")
    }

    /// Descend from the directory at `start` with a value of its own.
    fn from(start: &Path, names: &[&str], trusted: &[Principal]) -> Result<Dir, RefusedAt> {
        below(start, names, trusted, trusted)
    }

    /// Descend from the directory at `start`, which stands for a drive root.
    fn below(
        start: &Path,
        names: &[&str],
        at_start: &[Principal],
        trusted: &[Principal],
    ) -> Result<Dir, RefusedAt> {
        let held = Dir::open_root_with(start, Access::Traverse).expect("start");
        let place = start.to_owned();
        descend(held, place, names, at_start, trusted, Access::Read)
    }

    /// ´test:unit:trusted-descent-names-the-directory-with-a-foreign-writer´
    #[test]
    fn trusted_descent_names_the_directory_with_a_foreign_writer() {
        let (_temporary, path, start) = place();
        let own = AccessPolicy::owner_only(me());
        let open = made(
            &start,
            "open",
            &AccessPolicy::owner_and_writer(me(), stranger()),
        );
        let inner = made(&open, "inner", &own);
        made(&inner, "last", &own);
        // On the way and as the last directory.
        for names in [["open", "inner", "last"].as_slice(), &["open"]] {
            let refused = from(&path, names, &host()).expect_err("foreign writer");
            assert_eq!(refused.path, path.join("open"));
            assert!(
                matches!(refused.error, AccessError::UntrustedReplacer { .. }),
                "{refused}"
            );
        }
        // The starting directory is judged as well.
        let refused = from(&path.join("open"), &["inner"], &host()).expect_err("start");
        assert_eq!(refused.path, path.join("open"));

        let mut wider = host();
        wider.push(stranger());
        let held = from(&path, &["open", "inner", "last"], &wider).expect("trusted writer");
        assert_eq!(held.read_dir().expect("listing"), []);
        // Control: the descent without judgement opens the same path.
        Dir::open_root_with(&path.join(r"open\inner\last"), Access::Read)
            .expect("descent without judgement");
    }

    /// ´test:unit:trusted-descent-passes-foreign-readers´
    #[test]
    fn trusted_descent_passes_foreign_readers() {
        let (_temporary, path, start) = place();
        let read = made(
            &start,
            "read",
            &AccessPolicy::owner_and_readers(me(), stranger()),
        );
        made(&read, "traverse", &AccessPolicy::traverse(me(), stranger()));
        // Each entry once on the way or as the last directory.
        for names in [["read", "traverse"].as_slice(), &["read"]] {
            from(&path, names, &host()).unwrap_or_else(|refused| panic!("{refused}"));
        }
    }

    /// ´test:unit:trusted-descent-refuses-a-link-on-the-way´
    #[test]
    fn trusted_descent_refuses_a_link_on_the_way() {
        let (_temporary, path, start) = place();
        let own = AccessPolicy::owner_only(me());
        made(&made(&start, "target", &own), "inner", &own);
        junction(&path.join("link"), &path.join("target"));
        let refused = from(&path, &["link", "inner"], &host()).expect_err("link");
        assert_eq!(refused.path, path.join("link"));
        assert!(
            matches!(&refused.error, AccessError::Dir(DirError::LinkRefused(name)) if name == "link"),
            "{refused}"
        );
        // Control: the ordinary path passes the link, and the plain way is accepted.
        assert!(path.join(r"link\inner").is_dir());
        from(&path, &["target", "inner"], &host()).expect("plain way");
        std::fs::remove_dir(path.join("link")).expect("remove the junction itself");
    }

    /// ´test:unit:trusted-descent-names-an-absent-directory´
    #[test]
    fn trusted_descent_names_an_absent_directory() {
        let (_temporary, path, start) = place();
        made(&start, "present", &AccessPolicy::owner_only(me()));
        let refused = from(&path, &["present", "absent"], &host()).expect_err("absent");
        assert_eq!(refused.path, path.join(r"present\absent"));
        assert!(matches!(
            refused.error,
            AccessError::Dir(DirError::NotFound)
        ));
    }

    /// ´test:unit:trusted-descent-refuses-other-path-forms´
    #[test]
    fn trusted_descent_refuses_other_path_forms() {
        for path in [
            "",
            "relative",
            r"\rooted",
            r"C:relative",
            r"C:\",
            r"\\server\share\directory",
            r"\\.\C:\directory",
        ] {
            let refused = hold_trusted(Path::new(path), &host(), Access::Read);
            let refused = refused.expect_err("path form");
            assert_eq!(refused.path, Path::new(path));
            assert!(
                matches!(refused.error, AccessError::Dir(DirError::PathForm)),
                "{path:?}"
            );
        }
        // A verbatim path keeps the slash in one name, which would hide a directory.
        for (path, reason) in [
            (r"C:\one\..\two", NameRefusal::Relative),
            (r"\\?\C:\one/two", NameRefusal::Character('/')),
        ] {
            let refused = hold_trusted(Path::new(path), &host(), Access::Read);
            let error = refused.expect_err("name").error;
            assert!(
                matches!(&error, AccessError::Dir(DirError::NameRefused(found)) if *found == reason),
                "{path:?}: {error}"
            );
        }
    }

    /// ´test:unit:trusted-descent-keeps-the-set-of-its-start-to-the-start´
    #[test]
    fn trusted_descent_keeps_the_set_of_its_start_to_the_start() {
        let (_temporary, path, start) = place();
        let own = AccessPolicy::owner_only(me());
        let written = AccessPolicy::owner_and_writer(me(), stranger());
        let root = made(&start, "root", &written);
        made(&made(&root, "plain", &own), "last", &own);
        made(&made(&root, "open", &written), "last", &own);
        let path = path.join("root");
        junction(&path.join("link"), &path.join("plain"));
        let mut wider = host();
        wider.push(stranger());

        below(&path, &["plain", "last"], &wider, &host()).expect("start with a set of its own");
        // The set below the start is not added to the one of the start.
        for at_start in [host(), Vec::new()] {
            let refused = below(&path, &["plain", "last"], &at_start, &wider).expect_err("start");
            assert_eq!(refused.path, path);
            assert!(
                matches!(refused.error, AccessError::UntrustedReplacer { .. }),
                "{refused}"
            );
        }
        // On the way and as the last directory.
        for names in [["open", "last"].as_slice(), &["open"]] {
            let refused = below(&path, names, &wider, &host()).expect_err("foreign writer");
            assert_eq!(refused.path, path.join("open"));
            assert!(
                matches!(refused.error, AccessError::UntrustedReplacer { .. }),
                "{refused}"
            );
        }
        let refused = below(&path, &["link", "last"], &wider, &host()).expect_err("link");
        assert_eq!(refused.path, path.join("link"));
        assert!(
            matches!(&refused.error, AccessError::Dir(DirError::LinkRefused(name)) if name == "link"),
            "{refused}"
        );
        // Control: the same way passes once the set below the start admits the writer.
        below(&path, &["open", "last"], &wider, &wider).expect("trusted writer");
        std::fs::remove_dir(path.join("link")).expect("remove the junction itself");
    }

    /// The installer owns the system drive's root and the Windows folder, so the place of
    /// the refusal shows where each set counts.
    /// ´test:unit:trusted-descent-admits-the-installer-to-the-drive-root-alone´
    #[test]
    fn trusted_descent_admits_the_installer_to_the_drive_root_alone() {
        let system = windows_directory().expect("Windows folder");
        let root = system.ancestors().last().expect("drive root");
        let own = host();
        let mut wider = host();
        wider.push(Principal::installer().expect("installer"));
        let place = |path: &Path, at_root: &[Principal], trusted: &[Principal]| {
            hold_trusted_below(path, at_root, trusted, Access::Traverse)
                .map(drop)
                .map_err(|refused| {
                    assert!(
                        matches!(refused.error, AccessError::UntrustedReplacer { .. }),
                        "{refused}"
                    );
                    refused.path
                })
        };
        assert_eq!(place(&system, &own, &own), Err(root.to_owned()));
        assert_eq!(place(&system, &own, &wider), Err(root.to_owned()));
        assert_eq!(place(&system, &wider, &own), Err(system.clone()));
        assert_eq!(place(&system, &wider, &wider), Ok(()));
        // The owner's own directories need the installer at the root alone.
        let profile = std::env::home_dir().expect("profile");
        assert_eq!(place(&profile, &wider, &own), Ok(()));
        // A verbatim path is judged alike and named in the plain form.
        let verbatim = PathBuf::from(format!(r"\\?\{}", system.display()));
        assert_eq!(place(&verbatim, &wider, &own), Err(system));
    }

    /// Measures the descent on the host's own rules.
    /// ´test:unit:trusted-descent-reaches-the-user-profile´
    #[test]
    fn trusted_descent_reaches_the_user_profile() {
        let profile = std::env::home_dir().expect("profile");
        let mut trusted = host();
        // Without the installer the descent ends at the drive root, which it owns.
        let refused = hold_trusted(&profile, &trusted, Access::Traverse).expect_err("installer");
        assert_eq!(
            refused.path,
            profile.ancestors().last().expect("drive root")
        );
        trusted.push(Principal::installer().expect("installer"));
        let held = hold_trusted(&profile, &trusted, Access::Traverse)
            .unwrap_or_else(|refused| panic!("{refused}"));
        let direct = Dir::open_root_with(&profile, Access::Traverse).expect("profile");
        assert_eq!(
            identity(held.as_handle()).expect("identity"),
            identity(direct.as_handle()).expect("identity")
        );
    }
}
