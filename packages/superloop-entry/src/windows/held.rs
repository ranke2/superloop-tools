//! Strength that this process holds for a loop.

use super::{job, lock, token};
use crate::entry_mark::{ISSUED_FORM, LoopName, marks};
use crate::refusal::Refusal;
use crate::strength::Strength;
use std::path::Path;

/// `service` when the token carries the active mark, `lock` when the process
/// belongs to the job of a lease, else `owner`. No environment variable counts.
///
/// # Errors
/// Returns the refusal of the token, the lease folder or the job.
pub fn held(user_root: &Path, name: &LoopName) -> Result<Strength, Refusal> {
    let facts = token::current_facts()?;
    if facts.has_active(&marks(ISSUED_FORM, &facts.user, name, None).loop_mark) {
        return Ok(Strength::Service);
    }
    // The file name carries the job name; a held lease is not readable.
    for (_, job_name) in lock::leases(user_root, name)? {
        if job::in_named_job(&job_name)? {
            return Ok(Strength::Lock);
        }
    }
    Ok(Strength::Owner)
}
