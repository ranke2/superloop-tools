//! Windows siblings of the storage and process operations of the crate root.
//!
//! `storage` replaces, opens and checks run files; `step` starts, watches and
//! ends the child of one step. Each names through its `refusal` the property
//! the host does not provide. The driver asks both before it reads or writes a
//! run directory, and an operation without its property refuses with the same
//! wording.

use std::io;
use std::path::Path;

pub mod step;
pub mod storage;

/// The first property a step beneath `run_root` cannot have on this host.
///
/// The directory may not exist, because a fresh dispatch is refused before
/// anything is allocated.
pub fn refusal(run_root: &Path) -> Option<&'static str> {
    storage::refusal(run_root).or_else(step::refusal)
}

/// The named refusal of one operation as an I/O error.
pub fn unsupported(property: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("host-unsupported: lane-lifecycle requires {property}"),
    )
}
