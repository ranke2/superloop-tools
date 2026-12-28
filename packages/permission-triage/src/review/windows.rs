//! Windows siblings of the outbox reader: every open is relative to the held outbox.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::path::Path;

use superloop_cli_common::platform::access::verify_exact;
use superloop_cli_common::platform::dir::{Access, Dir};

use crate::journal::outbox_event_rule;
use crate::role::io_error;

/// The names in an outbox, listed through its handle.
pub(super) fn outbox_names(directory: &Dir) -> io::Result<Vec<OsString>> {
    directory
        .read_dir()
        .map(|entries| entries.into_iter().map(|entry| entry.name).collect())
        .map_err(|error| io_error(&error))
}

/// Open one event file beneath the held outbox. A link and a directory are refused.
pub(super) fn open_event_file(directory: &Dir, name: &OsStr) -> io::Result<File> {
    directory
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| io_error(&error))
}

/// Whether an open event file carries exactly the rule that a depositor gives it.
pub(super) fn has_event_rule(file: &File) -> bool {
    outbox_event_rule().is_ok_and(|rule| verify_exact(file.as_handle(), &rule).is_ok())
}

#[cfg(test)]
mod tests;
