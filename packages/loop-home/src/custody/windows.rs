//! Held custody directories and the checked descent beneath a held directory.
//!
//! No mount takes part: the entry's environment names the custody directories by
//! their own paths, so holding them under their checked rule is the whole step.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use superloop_cli_common::platform::dir::{Access, Dir, DirError};

use crate::ensure::{RootIdentity, require_root, standard_roots};
use crate::planner::custody_tier;
use crate::registry::{hold_trusted_directory, validate_name};

/// A refused custody path and its reason.
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyFailure {
    /// Path whose open or check was refused.
    pub path: PathBuf,
    /// The reason for the refusal.
    pub reason: String,
}

impl fmt::Display for CustodyFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "custody refused: {}: {}",
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for CustodyFailure {}

fn refused(path: &Path, reason: impl fmt::Display) -> CustodyFailure {
    CustodyFailure {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    }
}

/// The checked custody directories. Each keeps its name and place while it is held;
/// its owner can still change its rule.
#[derive(Debug)]
pub struct PinnedCustody {
    /// The custody tier.
    pub tier: Dir,
    /// The tier's SSH directory.
    pub ssh: Dir,
    /// The tier's key ring directory, when present.
    pub gpg: Option<Dir>,
    /// The tier's forge configuration directory, when present.
    pub gh: Option<Dir>,
}

/// Hold a loop's custody tier and its directories, each under its declared rule.
///
/// The tier and its `ssh` directory are required, as on Unix. The entry needs the
/// others too once it names them in the environment, and refuses their absence there.
///
/// # Errors
///
/// Returns the first path that is absent, redirected, replaceable by others or
/// under another rule.
pub fn pin_custody(
    identity: &RootIdentity,
    caller_home: &Path,
    name: &str,
) -> Result<PinnedCustody, CustodyFailure> {
    validate_name(name).map_err(|error| refused(caller_home, error))?;
    let rows = standard_roots(caller_home, name);
    let tier_path = custody_tier(caller_home, name);
    let checked = |parent: &Dir, path: &Path| {
        let row = rows
            .iter()
            .find(|row| row.path == path)
            .ok_or_else(|| refused(path, "undeclared custody directory"))?;
        let child = path.file_name().unwrap_or_default();
        let dir = match parent.open_dir(Path::new(child), Access::Traverse) {
            Ok(dir) => dir,
            Err(DirError::NotFound) => return Ok(None),
            Err(error) => return Err(refused(path, error)),
        };
        require_root(&dir, row, identity)
            .map_err(|failure| refused(&failure.path, failure.reason))?;
        Ok(Some(dir))
    };
    let absent = |path: &Path| refused(path, DirError::NotFound);
    let above = tier_path
        .parent()
        .ok_or_else(|| refused(&tier_path, "no parent"))?;
    let above = hold_trusted_directory(above, identity.trusted())
        .map_err(|(directory, error)| refused(&directory, error))?;
    let tier = checked(&above, &tier_path)?.ok_or_else(|| absent(&tier_path))?;
    let ssh_path = tier_path.join("ssh");
    Ok(PinnedCustody {
        ssh: checked(&tier, &ssh_path)?.ok_or_else(|| absent(&ssh_path))?,
        gpg: checked(&tier, &tier_path.join("gpg"))?,
        gh: checked(&tier, &tier_path.join("gh"))?,
        tier,
    })
}

/// Walk normal directory components beneath a held directory.
///
/// The caller supplies its already checked anchor and its custody policy, which
/// compares each held parent with its held child. Every directory is opened with
/// `access`, and no link or other redirection is followed.
///
/// # Errors
///
/// Returns the caller's error for a non-normal component, a failed open, or a
/// rejected parent-to-child custody check.
pub fn walk_directories<E>(
    mut parent: Dir,
    prefix: &Path,
    relative: &Path,
    access: Access,
    mut verify: impl FnMut(&Dir, &Dir, &Path) -> Result<(), E>,
    error: impl Fn(&Path, String) -> E,
) -> Result<Dir, E> {
    let mut path = prefix.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(error(&path, "dotted component".into()));
        };
        let parent_path = path.clone();
        path.push(name);
        let next = parent
            .open_dir(Path::new(name), access)
            .map_err(|failure| error(&path, failure.to_string()))?;
        verify(&parent, &next, &parent_path)?;
        parent = next;
    }
    Ok(parent)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use superloop_cli_common::platform::access::AccessPolicy;
    use superloop_cli_common::platform::dir::{Access, Dir, identity};

    use super::{pin_custody, walk_directories};
    use crate::allocations::tests::junction;
    use crate::ensure::ensure_roots;
    use crate::ensure::tests::Fixture;
    use std::os::windows::io::AsHandle as _;

    /// A prepared home whose custody tier holds `ssh`.
    fn prepared(label: &str) -> Fixture {
        let fixture = Fixture::new(label);
        let mut report = Vec::new();
        ensure_roots(&fixture.rows, &fixture.identity, &mut report).expect("standard roots");
        fixture.add(".config/loops/alpha/private", &fixture.tree_rule());
        fixture.add(".config/loops/alpha/private/ssh", &fixture.tree_rule());
        fixture
    }

    fn refusal(fixture: &Fixture) -> String {
        pin_custody(&fixture.identity, &fixture.home, "alpha")
            .expect_err("unsafe custody")
            .to_string()
    }

    /// ´claim:loophome:windows-custody-holds-its-directories-against-renaming-until-release´
    /// ´test:unit:windows-custody-holds-the-declared-directories´
    #[test]
    fn windows_custody_holds_the_declared_directories() {
        let fixture = prepared("custody-held");
        let tier = fixture.home.join(".config/loops/alpha/private");
        let pinned = pin_custody(&fixture.identity, &fixture.home, "alpha").expect("custody");
        assert!(pinned.gpg.is_none() && pinned.gh.is_none());
        // A held directory keeps its name.
        std::fs::rename(tier.join("ssh"), tier.join("moved")).expect_err("held directory");
        drop(pinned);
        std::fs::rename(tier.join("ssh"), tier.join("moved")).expect("released directory");
        std::fs::rename(tier.join("moved"), tier.join("ssh")).expect("restored directory");

        ensure_roots(&fixture.rows, &fixture.identity, &mut Vec::new()).expect("custody rows");
        let pinned = pin_custody(&fixture.identity, &fixture.home, "alpha").expect("custody");
        assert!(pinned.gpg.is_none() && pinned.gh.is_some());
    }

    /// ´claim:loophome:windows-custody-refuses-absent-linked-and-widened-directories´
    /// ´test:unit:windows-custody-refuses-absent-linked-and-widened-directories´
    #[test]
    fn windows_custody_refuses_absent_linked_and_widened_directories() {
        let fixture = Fixture::new("custody-absent");
        ensure_roots(&fixture.rows, &fixture.identity, &mut Vec::new()).expect("standard roots");
        assert!(refusal(&fixture).ends_with("private: no object has this name"));
        fixture.add(".config/loops/alpha/private", &fixture.tree_rule());
        assert!(refusal(&fixture).ends_with("ssh: no object has this name"));

        let fixture = prepared("custody-linked");
        let gpg = fixture.home.join(".config/loops/alpha/private/gpg");
        junction(&gpg, &fixture.home.join(".var"));
        assert!(refusal(&fixture).contains("is a link"));
        std::fs::remove_dir(&gpg).expect("link removal");

        let fixture = prepared("custody-widened");
        fixture.add(".config/loops/alpha/private/gpg", &fixture.shared_rule());
        let message = refusal(&fixture);
        assert!(
            message.ends_with("rule unrecognized, expected loop-private=owner-only-tree"),
            "{message}"
        );
    }

    /// ´claim:loophome:windows-directory-walk-checks-every-held-step-and-refuses-links´
    /// ´test:unit:windows-directory-walk-checks-every-held-step´
    #[test]
    fn windows_directory_walk_checks_every_held_step() {
        let fixture = Fixture::new("custody-walk");
        let rule = AccessPolicy::owner_only(fixture.owner());
        fixture.add(".var/one", &rule);
        fixture.add(".var/one/two", &rule);
        let anchor = || Dir::open_root(&fixture.home).expect("anchor");
        let walk = |relative: &str, refused_at: Option<&str>| {
            let mut seen = Vec::new();
            let result = walk_directories(
                anchor(),
                &fixture.home,
                Path::new(relative),
                Access::Traverse,
                |parent, next, path| {
                    assert_ne!(
                        identity(parent.as_handle()).expect("parent"),
                        identity(next.as_handle()).expect("child")
                    );
                    seen.push(path.to_path_buf());
                    if refused_at.is_some_and(|name| path.ends_with(name)) {
                        Err(String::from("refused by the caller"))
                    } else {
                        Ok(())
                    }
                },
                |path, reason| format!("{}: {reason}", path.display()),
            );
            (
                result.map(|dir| identity(dir.as_handle()).expect("end")),
                seen,
            )
        };
        let (end, seen) = walk(".var/one/two", None);
        let expected = Dir::open_root(&fixture.home.join(".var/one/two")).expect("expected end");
        assert_eq!(end, Ok(identity(expected.as_handle()).expect("identity")));
        let var = fixture.home.join(".var");
        assert_eq!(seen, [fixture.home.clone(), var.clone(), var.join("one")]);

        assert_eq!(
            walk(".var/one/two", Some(".var")),
            (
                Err(String::from("refused by the caller")),
                vec![fixture.home.clone(), var.clone()]
            )
        );
        assert!(
            walk(".var/../.var", None)
                .0
                .is_err_and(|reason| reason.ends_with("dotted component"))
        );
        junction(&var.join("link"), &var.join("one"));
        assert!(
            walk(".var/link/two", None)
                .0
                .is_err_and(|reason| reason.contains("is a link"))
        );
        std::fs::remove_dir(var.join("link")).expect("link removal");
    }
}
