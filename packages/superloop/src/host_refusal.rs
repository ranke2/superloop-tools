//! Named refusals of the commands whose required property Windows lacks.

use std::error::Error;
use std::io::Write as _;

/// Refuse one command by name with status 2.
pub fn refuse(command: &str, property: &str) -> u8 {
    let _written = writeln!(
        std::io::stderr().lock(),
        "host-unsupported: {command} requires {property}"
    );
    2
}

/// The text of an error together with its cause.
pub fn detail(error: &dyn Error) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}"))
}
