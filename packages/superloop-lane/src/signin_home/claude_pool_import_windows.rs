//! Windows sibling of the launch checks of a Claude pool import.
//!
//! This host neither imports nor returns a pool, so it cannot tell a finished record from
//! an open one. A home that carries either record is refused, whatever its phase.

use super::Result;
use crate::host_refusal::refused;
use std::path::Path;

fn refuse_record(host: &Path, name: &str) -> Result<()> {
    match std::fs::symlink_metadata(host.join(name)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(refused(
            "claude-lane",
            &format!("a Claude home whose {name} can be examined: {error}"),
        )
        .line()),
        Ok(_) => Err(refused(
            "claude-lane",
            &format!("a Claude home without the pool record {name}"),
        )
        .line()),
    }
}

/// Refuse a home that records a pool return.
/// # Errors
/// Refuses a record of any phase and a name that cannot be examined.
pub fn refuse_pending_return(host: &Path) -> Result<()> {
    refuse_record(host, ".pool-rollback.json")
}

/// Refuse a home that records a pool import.
/// # Errors
/// Refuses a record of any phase and a name that cannot be examined.
pub fn refuse_host_after_import(host: &Path) -> Result<()> {
    refuse_record(host, ".pool-import.json")
}

#[cfg(test)]
mod tests {
    use super::{refuse_host_after_import, refuse_pending_return};
    use std::fs;

    /// ´test:unit:windows-claude-home-with-a-pool-record-is-refused´
    #[test]
    fn windows_claude_home_with_a_pool_record_is_refused() {
        let home = tempfile::tempdir().expect("home");
        let checks = [
            (
                refuse_pending_return as fn(&std::path::Path) -> super::Result<()>,
                ".pool-rollback.json",
            ),
            (refuse_host_after_import, ".pool-import.json"),
        ];
        for (check, name) in checks {
            assert_eq!(check(home.path()), Ok(()));
            let record = home.path().join(name);
            for text in ["", "{\"phase\":\"pending\"}", "{\"phase\":\"complete\"}"] {
                fs::write(&record, text).expect("record");
                assert_eq!(
                    check(home.path()).expect_err("recorded pool"),
                    format!(
                        "host-unsupported: claude-lane requires a Claude home without the pool record {name}"
                    )
                );
            }
            fs::remove_file(&record).expect("removed record");
            fs::create_dir(&record).expect("folder in place of the record");
            check(home.path()).expect_err("folder in place of the record");
            fs::remove_dir(&record).expect("removed folder");
        }
    }
}
