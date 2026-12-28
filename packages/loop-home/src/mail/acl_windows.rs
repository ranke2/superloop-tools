//! Exact Windows access rules keep service access scoped to one held object.
//!
//! The Unix sibling names the service by its numeric identity inside a POSIX ACL.
//! Here a complete protected rule lists the owner and the service, so any further
//! entry is a mismatch. No mode number is translated into a rule.

use std::os::windows::io::AsHandle;

use superloop_cli_common::platform::access::{self, AccessPolicy};
use superloop_cli_common::platform::identity::Principal;

use super::io;
use super::journal::{MailError, Result};

/// Read for the service on a file, traversal without listing on a directory. A
/// service that has the owner's identity gets no entry of its own: the owner's entry
/// covers it, and the host may merge two entries of one identity. Such a service is not
/// separated from the owner's other processes.
pub(super) fn service_rule(service: &Principal, directory: bool) -> Result<AccessPolicy> {
    let owner = Principal::current()?;
    Ok(if *service == owner {
        AccessPolicy::owner_only(owner)
    } else if directory {
        AccessPolicy::traverse(owner, service.clone())
    } else {
        AccessPolicy::owner_and_readers(owner, service.clone())
    })
}

fn require_kind(object: &impl AsHandle, directory: bool) -> Result<()> {
    if io::is_directory(object.as_handle())? == directory {
        Ok(())
    } else {
        Err(MailError::Invalid(
            "unsafe-storage: object kind differs from the service grant",
        ))
    }
}

/// Verify the exact file-only read or directory-only search grant.
///
/// # Errors
/// Refuses an absent grant, widened access, another owner and further entries.
pub fn verify(object: &impl AsHandle, service: &Principal, directory: bool) -> Result<()> {
    require_kind(object, directory)?;
    Ok(access::verify_exact(
        object.as_handle(),
        &service_rule(service, directory)?,
    )?)
}

/// Install the grant on one object without changing the rules of its children.
/// The handle carries the platform's right to manage the rule.
///
/// Unlike the Unix sibling, this requests no write-through: success means that the
/// host reports the exact rule, not that the rule survives a power loss. After a
/// restart the caller verifies the grant again; [`ensure_private`] restores a lost one.
///
/// # Errors
/// Refuses the wrong object kind and a host that stores another rule.
pub fn install(object: &impl AsHandle, service: &Principal, directory: bool) -> Result<()> {
    require_kind(object, directory)?;
    Ok(access::apply(
        object.as_handle(),
        &service_rule(service, directory)?,
    )?)
}

/// Grant the service only search on a private directory or read on a private file.
///
/// The grant has the limit of [`install`]: no write-through is requested. A lost
/// grant leaves the narrower private rule, from which a repeated call restores it.
///
/// # Errors
/// Refuses every rule other than the private one and the finished grant, instead
/// of erasing it.
pub fn ensure_private(object: &impl AsHandle, service: &Principal, directory: bool) -> Result<()> {
    if verify(object, service, directory).is_ok() {
        return Ok(());
    }
    access::verify_exact(object.as_handle(), &io::private_rule()?)?;
    install(object, service, directory)
}
