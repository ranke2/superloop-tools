//! Named refusal of a command whose property the host cannot establish.

use std::io::Write as _;
use std::process::ExitCode;

use crate::error::LaneError;

/// Build the status-two refusal of one command and the property it requires.
#[must_use]
pub fn refused(command: &str, property: &str) -> LaneError {
    LaneError::input("host-unsupported", format!("{command} requires {property}"))
}

/// The text of a platform error together with the host's reason, which its own text
/// leaves to the source.
#[cfg(windows)]
#[must_use]
pub fn detail(error: &dyn std::error::Error) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}"))
}

/// Print the refusal on standard error and return its status.
pub fn exit(command: &str, property: &str) -> ExitCode {
    let error = refused(command, property);
    let _written = writeln!(std::io::stderr().lock(), "{error}");
    ExitCode::from(error.status)
}
