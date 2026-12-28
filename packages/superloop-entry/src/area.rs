//! Places and access rules of the private areas, as pure text.

use crate::entry_mark::{LoopName, SidText, owner_key};
use std::path::{Path, PathBuf};

/// Largest number of loops of one owner.
pub const LOOPS_PER_OWNER: usize = 256;
/// Largest number of enrolled owners.
pub const OWNERS_MAX: usize = 16;
/// Folder below the data root that holds the owner folders.
pub const LOOPS_FOLDER: &str = "loops";
/// Rule of every folder above a loop folder in the service strength.
pub const PARENT_RULE: &str = "O:SYD:P(A;OICI;FA;;;SY)";
/// Rule of the program folder: administrators write, users read and run.
pub const PROGRAM_FOLDER_RULE: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// Rule of a closed area in the lock strength.
pub const LOCK_CLOSED_RULE: &str = "D:P(A;OICI;FA;;;SY)";
/// Digits in the name of a lease.
const LEASE_DIGITS: usize = 16;

/// Rule of a loop folder in the service strength.
///
/// At the folder itself the mark may fill it but not delete, move or rule it.
/// The owner rights entry keeps other programs of the owner from rewriting the
/// rule of files that an entered process creates.
#[must_use]
pub fn service_rule(loop_mark: &SidText) -> String {
    format!(
        "O:SYD:P(A;OICI;FA;;;SY)(A;;0x1200ef;;;{loop_mark})(A;OICIIO;FA;;;{loop_mark})(A;OICI;RC;;;OW)"
    )
}

/// Rule of an open area in the lock strength.
#[must_use]
pub fn lock_open_rule(owner: &SidText) -> String {
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{owner})")
}

/// Rule of the service pipe: enrolled owners read and write, may not create an
/// instance, and nothing below medium integrity reaches it.
#[must_use]
pub fn pipe_rule(owners: &[SidText]) -> String {
    let entries = owners
        .iter()
        .map(|owner| format!("(A;;0x120183;;;{owner})"))
        .collect::<Vec<_>>()
        .concat();
    format!("O:SYD:P(A;;GA;;;SY){entries}S:(ML;;NWNR;;;ME)")
}

/// Rule of a stage pipe: the system and the mark of the loop.
#[must_use]
pub fn stage_pipe_rule(loop_mark: &SidText) -> String {
    format!("O:SYD:P(A;;GA;;;SY)(A;;0x120183;;;{loop_mark})")
}

/// Loop folder of the service strength below the data root.
#[must_use]
pub fn service_area(root: &Path, owner: &SidText, name: &LoopName) -> PathBuf {
    root.join(LOOPS_FOLDER)
        .join(owner_key(owner))
        .join(name.as_str())
}

/// Loop folder of the lock and owner strengths below the user root.
#[must_use]
pub fn lock_area(user_root: &Path, name: &LoopName) -> PathBuf {
    user_root.join(".var").join("loops").join(name.as_str())
}

/// Folder with the gate, the leases and the open marker of a loop.
#[must_use]
pub fn lock_state(user_root: &Path, name: &LoopName) -> PathBuf {
    [".local", "state", "superloop-tools", "entry", name.as_str()]
        .iter()
        .fold(user_root.to_owned(), |path, part| path.join(part))
}

/// Job name of an entry, from the file name of its lease. A name that is not 16
/// lowercase hexadecimal digits and `.lease` is no lease.
#[must_use]
pub fn job_name(name: &LoopName, lease: &str) -> Option<String> {
    let digits = lease.strip_suffix(".lease")?;
    let hexadecimal = digits
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
    (digits.len() == LEASE_DIGITS && hexadecimal)
        .then(|| format!("superloop-entry-{}-{digits}", name.as_str()))
}

#[cfg(test)]
mod tests {
    use super::{job_name, lock_area, lock_state, pipe_rule, service_area, service_rule};
    use crate::entry_mark::{LoopName, SidText};
    use std::path::Path;

    /// ´test:unit:lease-name-gives-the-job-name´
    #[test]
    fn lease_name_gives_the_job_name() {
        let name = LoopName::parse("example-loop").expect("loop");
        assert_eq!(
            job_name(&name, "0123456789abcdef.lease").as_deref(),
            Some("superloop-entry-example-loop-0123456789abcdef")
        );
        for lease in [
            "gate.lock",
            "0123456789abcde.lease",
            "0123456789ABCDEF.lease",
            "0123456789abcdef",
            "0123456789abcdef0.lease",
        ] {
            assert_eq!(job_name(&name, lease), None, "{lease}");
        }
    }

    /// ´test:unit:area-paths-and-rules-follow-the-names´
    #[test]
    fn area_paths_and_rules_follow_the_names() {
        let name = LoopName::parse("example-loop").expect("loop");
        let owner = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-1001").expect("SID");
        let root = Path::new("root");
        assert_eq!(
            service_area(root, &owner, &name),
            Path::new("root/loops/9b725bb4e8f15651/example-loop")
        );
        assert_eq!(
            lock_area(root, &name),
            Path::new("root/.var/loops/example-loop")
        );
        assert_eq!(
            lock_state(root, &name),
            Path::new("root/.local/state/superloop-tools/entry/example-loop")
        );
        let mark = SidText::parse("S-1-5-21-1-2-3-4").expect("SID");
        assert_eq!(
            service_rule(&mark),
            "O:SYD:P(A;OICI;FA;;;SY)(A;;0x1200ef;;;S-1-5-21-1-2-3-4)(A;OICIIO;FA;;;S-1-5-21-1-2-3-4)(A;OICI;RC;;;OW)"
        );
        assert_eq!(
            pipe_rule(&[mark]),
            "O:SYD:P(A;;GA;;;SY)(A;;0x120183;;;S-1-5-21-1-2-3-4)S:(ML;;NWNR;;;ME)"
        );
    }
}
