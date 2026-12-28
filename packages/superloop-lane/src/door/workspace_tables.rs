//! Protected workspace policy bodies, read anew for each workspace request.

use execute_command::workspace::{Blacklist, QuickPolicy, canonical_digest};

use super::WorkspaceRequest;
#[cfg(unix)]
use super::transport;
use crate::error::LaneError;
use crate::held::{HeldDir, OwnerRef};

fn differs(file: &str, detail: impl std::fmt::Display) -> LaneError {
    LaneError::input(
        "door-workspace-context-differs",
        format!("{file}: {detail}; publish the matching workspace policy and grant"),
    )
}

/// Read a policy file that the owner alone can access, by its owner and mode.
#[cfg(unix)]
fn read_leaf(directory: &HeldDir, file: &str, owner: OwnerRef<'_>) -> Result<Vec<u8>, LaneError> {
    transport::read_owner_leaf(directory, file, owner)
}

/// Read a policy file that the owner alone can access, by its complete access rule.
#[cfg(windows)]
fn read_leaf(directory: &HeldDir, file: &str, owner: OwnerRef<'_>) -> Result<Vec<u8>, LaneError> {
    crate::held::read_leaf(directory, file, owner, 65_536)
        .and_then(|bytes| bytes.ok_or_else(|| std::io::ErrorKind::NotFound.into()))
        .map_err(|error| LaneError::input("door-compute-registration", error.to_string()))
}

fn read_table<T: serde::de::DeserializeOwned>(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
    file: &str,
) -> Result<T, LaneError> {
    let bytes = read_leaf(directory, file, owner).map_err(|error| differs(file, error.line()))?;
    serde_json::from_slice(&bytes).map_err(|error| differs(file, error))
}

pub(super) fn digests(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
) -> Result<(String, String), LaneError> {
    let quick: QuickPolicy = read_table(directory, owner, "workspace-quick-policy.json")?;
    let blacklist: Blacklist = read_table(directory, owner, "workspace-blacklist.json")?;
    let quick = canonical_digest(&quick)
        .map_err(|error| differs("workspace-quick-policy.json", error.detail))?;
    let blacklist = canonical_digest(&blacklist)
        .map_err(|error| differs("workspace-blacklist.json", error.detail))?;
    Ok((quick, blacklist))
}

/// The bodies that the request's grant names.
pub(super) fn read(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
    request: &WorkspaceRequest,
) -> Result<(QuickPolicy, Blacklist), LaneError> {
    let grant = request.grant();
    read_granted(
        directory,
        owner,
        &grant.quick_policy_digest,
        &grant.blacklist_digest,
    )
}

/// Read both bodies and require the digests of the grant and of `workers.toml`.
fn read_granted(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
    quick_digest: &str,
    blacklist_digest: &str,
) -> Result<(QuickPolicy, Blacklist), LaneError> {
    let workers = read_leaf(directory, "workers.toml", owner)
        .map_err(|error| differs("workers.toml", error.line()))?;
    let workers = std::str::from_utf8(&workers).map_err(|error| differs("workers.toml", error))?;
    let workers: toml::Table =
        toml::from_str(workers).map_err(|error| differs("workers.toml", error))?;
    let published = workers
        .get("workspace_policy")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| differs("workers.toml", "workspace_policy is absent"))?;
    let quick: QuickPolicy = read_table(directory, owner, "workspace-quick-policy.json")?;
    let blacklist: Blacklist = read_table(directory, owner, "workspace-blacklist.json")?;
    for (file, field, actual, expected) in [
        (
            "workspace-quick-policy.json",
            "quick_policy_digest",
            canonical_digest(&quick)
                .map_err(|error| differs("workspace-quick-policy.json", error.detail))?,
            quick_digest,
        ),
        (
            "workspace-blacklist.json",
            "blacklist_digest",
            canonical_digest(&blacklist)
                .map_err(|error| differs("workspace-blacklist.json", error.detail))?,
            blacklist_digest,
        ),
    ] {
        if actual != expected
            || published.get(field).and_then(toml::Value::as_str) != Some(expected)
        {
            return Err(differs(
                file,
                format!("digest differs from workers.toml or the grant ({field})"),
            ));
        }
    }
    Ok((quick, blacklist))
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::{digests, read_granted};
    use crate::account::Account;
    use crate::pinned::fixtures::{file, folder, private, shared};

    /// ´test:unit:windows-workspace-tables-require-private-files-and-granted-digests´
    #[test]
    fn windows_workspace_tables_require_private_files_and_granted_digests() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = crate::held::current_owner().expect("own identity");
        let place = folder(fixture.path(), "alpha", &private());
        let quick = br#"{"revision":"one","rules":[]}"#;
        file(&place, "workspace-quick-policy.json", &private(), quick);
        let directory = crate::pinned::open_protected(fixture.path(), &place, Account::Owner)
            .expect("held directory");
        let absent = digests(&directory, &owner).expect_err("absent blacklist");
        assert_eq!(
            (absent.status, absent.kind),
            (2, "door-workspace-context-differs")
        );
        assert!(
            absent.detail.starts_with("workspace-blacklist.json"),
            "{absent}"
        );
        let blacklist = file(
            &place,
            "workspace-blacklist.json",
            &private(),
            br#"{"revision":"one","entries":[]}"#,
        );
        let (quick, denied) = digests(&directory, &owner).expect("digests");
        file(
            &place,
            "workers.toml",
            &private(),
            format!("[workspace_policy]\nquick_policy_digest = '{quick}'\nblacklist_digest = '{denied}'\n")
                .as_bytes(),
        );
        read_granted(&directory, &owner, &quick, &denied).expect("granted tables");
        let error = read_granted(&directory, &owner, &denied, &denied).expect_err("other grant");
        assert!(error.detail.contains("quick_policy_digest"), "{error}");

        // The same bytes with a further reader are no longer the owner's own file.
        std::fs::remove_file(blacklist).expect("remove private file");
        file(
            &place,
            "workspace-blacklist.json",
            &shared(),
            br#"{"revision":"one","entries":[]}"#,
        );
        let error = digests(&directory, &owner).expect_err("file with a reader");
        assert!(error.detail.contains("access-policy-mismatch"), "{error}");
    }
}
