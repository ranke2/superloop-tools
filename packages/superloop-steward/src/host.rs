use std::error::Error;
use std::fmt::{self, Write as _};
use std::io;

/// A property this host does not supply, distinct from an operational failure.
#[derive(Debug)]
struct Refusal(String);

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for Refusal {}

pub fn refuse(text: impl Into<String>) -> io::Error {
    io::Error::other(Refusal(text.into()))
}

pub fn refused(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<Refusal>())
}

/// An operational failure of `subject` with every cause that the error names.
///
/// Errors of the platform layer leave the host's reason to their source.
pub fn failure(subject: impl fmt::Display, error: &dyn Error) -> io::Error {
    let mut text = format!("{subject}: {error}");
    let mut cause = error.source();
    while let Some(inner) = cause {
        let _written = write!(text, ": {inner}");
        cause = inner.source();
    }
    io::Error::other(text)
}
