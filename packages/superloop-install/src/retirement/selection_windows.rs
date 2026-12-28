//! Establishment of the owner's selection directory on Windows.
//!
//! Two exact access rules take the place of the modes: a missing directory on the way
//! is reached by the owner alone, and `SYSTEM` and administrators read the last one.
//! An existing directory is judged and never changed.

use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use loop_home::program_selection::{SelectionRoot, selection_root_path};
use superloop_cli_common::platform::access::{
    create_dir_with, verify_exact, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::Principal;

use super::filesystem_windows::{
    absolute, error, identity_of, private_rule, shared_rule, sync_directory, trusted_principals,
};
use super::{SelectionDirectoryError, SelectionDirectoryReport};

type Result<T> = std::result::Result<T, SelectionDirectoryError>;

/// Establish only the owner's derived selection directory and missing private ancestors.
///
/// The host's installer owns the root of the system drive and is trusted there alone.
pub(super) fn establish_selection_directory(owner_home: &Path) -> Result<SelectionDirectoryReport> {
    let installer =
        Principal::installer().map_err(|cause| error("identify the host's installer", cause))?;
    let report = establish_trusting(owner_home, &[installer])?;
    let [caller, system, administrators] = trusted_principals()?;
    SelectionRoot::open_bound(&report.path, caller, &[system, administrators])
        .map_err(|cause| format!("check established selection directory: {cause}"))?;
    Ok(report)
}

/// Judge the drive root and every existing directory, then create what is missing.
/// `root_owners` may replace the drive root beside the caller and the host.
fn establish_trusting(
    owner_home: &Path,
    root_owners: &[Principal],
) -> Result<SelectionDirectoryReport> {
    absolute(owner_home).map_err(SelectionDirectoryError::invalid_home)?;
    // Collecting the components leaves one kind of separator in the reported path.
    let target: PathBuf = selection_root_path(owner_home).components().collect();
    let (existing, existing_path) = hold_existing(owner_home, &target, root_owners)?;
    let missing = target
        .strip_prefix(&existing_path)
        .map_err(|cause| error("resolve selection directory", cause))?;
    if missing.as_os_str().is_empty() {
        return Ok(SelectionDirectoryReport {
            path: target,
            created: false,
        });
    }
    // The held directory carries no right to create entries.
    let mut parent = Dir::open_root_with(&existing_path, Access::Write)
        .map_err(|cause| error(&format!("open {}", existing_path.display()), cause))?;
    if identity_of(&parent)? != identity_of(&existing)? {
        return Err(format!("directory changed: {}", existing_path.display()).into());
    }
    let mut path = existing_path;
    for name in missing {
        path.push(name);
        let rule = if path == target {
            shared_rule()?
        } else {
            private_rule()?
        };
        let created = create_dir_with(&parent, name, &rule).map_err(|cause| {
            error(
                &format!("create selection directory component {}", path.display()),
                cause,
            )
        })?;
        sync_directory(&parent, "sync selection directory parent")?;
        parent = created;
    }
    Ok(SelectionDirectoryReport {
        path: target,
        created: true,
    })
}

/// Descend from the drive root to the last existing directory of the target without
/// following a link.
///
/// Only the caller, `SYSTEM` and administrators may replace a directory on the way, and
/// the target itself must carry its exact rule. The home must exist. `hold_trusted` of
/// the platform layer takes one set for the whole descent, which would trust the owners
/// of the drive root below it too, and it demands that the last directory exists.
fn hold_existing(
    owner_home: &Path,
    target: &Path,
    root_owners: &[Principal],
) -> Result<(Dir, PathBuf)> {
    let trusted = trusted_principals()?;
    let mut components = target.components();
    let mut path: PathBuf = components.by_ref().take(2).collect();
    let mut held = Dir::open_drive_root(&path).map_err(|cause| {
        let context = format!("open the drive root {}", path.display());
        SelectionDirectoryError::invalid_home(error(&context, cause))
    })?;
    verify_only_trusted_can_replace(held.as_handle(), &[&trusted, root_owners].concat()).map_err(
        |cause| {
            let context = format!("the drive root {} is replaceable", path.display());
            SelectionDirectoryError::invalid_home(error(&context, cause))
        },
    )?;
    for name in components {
        path.push(name);
        let below_home = path != owner_home && path.starts_with(owner_home);
        let refusal = |detail: String| {
            if below_home {
                detail.into()
            } else {
                SelectionDirectoryError::invalid_home(detail)
            }
        };
        let next = match held.open_dir(Path::new(name.as_os_str()), Access::Traverse) {
            Ok(next) => next,
            Err(DirError::NotFound) if below_home => {
                path.pop();
                break;
            }
            Err(DirError::NotFound) => {
                return Err(refusal(format!(
                    "owner home ancestor is absent: {}",
                    path.display()
                )));
            }
            Err(cause) => {
                return Err(refusal(error(
                    &format!("open selection directory component {}", path.display()),
                    cause,
                )));
            }
        };
        if path == target {
            verify_exact(next.as_handle(), &shared_rule()?).map_err(|cause| {
                refusal(error(
                    &format!(
                        "selection directory {} must carry its exact shared access rule",
                        path.display()
                    ),
                    cause,
                ))
            })?;
        } else {
            verify_only_trusted_can_replace(next.as_handle(), &trusted).map_err(|cause| {
                refusal(error(
                    &format!(
                        "selection directory has a replaceable ancestor: {}",
                        path.display()
                    ),
                    cause,
                ))
            })?;
        }
        held = next;
    }
    Ok((held, path))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use superloop_cli_common::platform::access::{AccessPolicy, Rights};
    use superloop_cli_common::platform::dir::FileIdentity;

    use super::super::SelectionDirectoryErrorKind;
    use super::super::windows_tests::allow_other_on_directory;
    use super::establish_selection_directory as establish;
    use super::*;
    use crate::tests::link_directory;

    fn held(path: &Path) -> Dir {
        Dir::open_root_with(path, Access::Traverse).expect("directory")
    }

    fn identity(path: &Path) -> FileIdentity {
        identity_of(&held(path)).expect("identity")
    }

    fn assert_rule(path: &Path, rule: &AccessPolicy) {
        verify_exact(held(path).as_handle(), rule).expect("exact rule");
    }

    fn assert_refusal(
        result: Result<SelectionDirectoryReport>,
        kind: SelectionDirectoryErrorKind,
        cause: &str,
    ) {
        let refused = result.expect_err("refusal");
        assert_eq!(refused.kind(), kind, "{refused}");
        assert!(refused.to_string().contains(cause), "{refused}");
    }

    /// ´test:unit:windows-selection-directory-is-made-once-with-its-rules´
    #[test]
    fn windows_selection_directory_is_made_once_with_its_rules() {
        let home = tempfile::tempdir().expect("home");
        let first = establish(home.path()).expect("establishment");
        assert!(first.created);
        assert_eq!(first.path, selection_root_path(home.path()));
        let private = private_rule().expect("private rule");
        assert_rule(&home.path().join(".config"), &private);
        assert_rule(&home.path().join(".config").join("loops"), &private);
        assert_rule(&first.path, &shared_rule().expect("shared rule"));
        assert_eq!(fs::read_dir(&first.path).expect("listing").count(), 0);
        // The establishment tolerates no refusal of this later open.
        let [caller, system, administrators] = trusted_principals().expect("principals");
        SelectionRoot::open_bound(&first.path, caller, &[system, administrators])
            .expect("the later open accepts the directory");

        let before = identity(&first.path);
        let second = establish(home.path()).expect("repetition");
        assert!(!second.created);
        assert_eq!(identity(&second.path), before);
    }

    /// Without its owner in the trusted set, the root of the system drive stands for the
    /// root of a drive that another account can change.
    /// ´test:unit:windows-selection-directory-refuses-a-replaceable-drive-root-first´
    #[test]
    fn windows_selection_directory_refuses_a_replaceable_drive_root_first() {
        let home = tempfile::tempdir().expect("home");
        let refuse = || {
            assert_refusal(
                establish_trusting(home.path(), &[]),
                SelectionDirectoryErrorKind::InvalidHome,
                "is replaceable: untrusted-replacer",
            );
        };
        refuse();
        assert_eq!(fs::read_dir(home.path()).expect("home").count(), 0);
        establish(home.path()).expect("the host's installer owns the root");
        refuse();
    }

    /// ´test:unit:windows-selection-directory-refuses-replaceable-ancestors´
    #[test]
    fn windows_selection_directory_refuses_replaceable_ancestors() {
        let home = tempfile::tempdir().expect("home");
        let above = home.path().join(".config");
        fs::create_dir(&above).expect("ancestor");
        allow_other_on_directory(&above, Rights::Modify);
        assert_refusal(
            establish(home.path()),
            SelectionDirectoryErrorKind::Custody,
            "replaceable ancestor",
        );
        assert_eq!(fs::read_dir(&above).expect("ancestor").count(), 0);

        let home = tempfile::tempdir().expect("home that others read");
        allow_other_on_directory(home.path(), Rights::Read);
        establish(home.path()).expect("a reader replaces nothing");

        let home = tempfile::tempdir().expect("open home");
        allow_other_on_directory(home.path(), Rights::Modify);
        assert_refusal(
            establish(home.path()),
            SelectionDirectoryErrorKind::InvalidHome,
            "replaceable ancestor",
        );
        assert_eq!(fs::read_dir(home.path()).expect("home").count(), 0);
    }

    /// ´test:unit:windows-selection-directory-refuses-junctions´
    #[test]
    fn windows_selection_directory_refuses_junctions() {
        let fixture = tempfile::tempdir().expect("fixture");
        let home = fixture.path().join("home");
        let elsewhere = fixture.path().join("elsewhere");
        fs::create_dir(&home).expect("home");
        fs::create_dir(&elsewhere).expect("link target");
        link_directory(&elsewhere, &home.join(".config"));
        assert_refusal(
            establish(&home),
            SelectionDirectoryErrorKind::Custody,
            "open selection directory component",
        );
        let linked_home = fixture.path().join("linked");
        link_directory(&elsewhere, &linked_home);
        assert_refusal(
            establish(&linked_home),
            SelectionDirectoryErrorKind::InvalidHome,
            "open selection directory component",
        );
        assert_eq!(fs::read_dir(&elsewhere).expect("target").count(), 0);
        establish(&elsewhere).expect("the same directory by its own path");
    }

    /// ´test:unit:windows-selection-directory-with-another-rule-is-kept-and-refused´
    #[test]
    fn windows_selection_directory_with_another_rule_is_kept_and_refused() {
        let home = tempfile::tempdir().expect("home");
        let target = establish(home.path()).expect("establishment").path;
        // A reader replaces nothing, so only the exact comparison finds the entry.
        allow_other_on_directory(&target, Rights::Read);
        assert_refusal(
            establish(home.path()),
            SelectionDirectoryErrorKind::Custody,
            "exact shared access rule",
        );
        verify_exact(
            held(&target).as_handle(),
            &shared_rule().expect("shared rule"),
        )
        .expect_err("the refusal repaired nothing");
    }

    /// ´test:unit:windows-selection-directory-refuses-unusable-homes´
    #[test]
    fn windows_selection_directory_refuses_unusable_homes() {
        let fixture = tempfile::tempdir().expect("fixture");
        let file = fixture.path().join("file");
        fs::write(&file, b"").expect("file");
        let absent = fixture.path().join("absent");
        for (home, cause) in [
            (Path::new("home"), "path must be absolute"),
            (Path::new(r"\\server.invalid\home"), "path must be absolute"),
            (Path::new(r"C:\"), "path must be absolute"),
            (&absent, "owner home ancestor is absent"),
            (&file, "open selection directory component"),
        ] {
            assert_refusal(
                establish(home),
                SelectionDirectoryErrorKind::InvalidHome,
                cause,
            );
        }
        assert!(!absent.exists());
    }
}
