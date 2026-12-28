//! Lexical POSIX paths for shell operands and paths of the compute node.
//!
//! Such a path is text of a POSIX system, whichever host judges it. These functions read only
//! that text, so one spelling has one meaning on every host: `/` is the sole separator, and a
//! backslash or a drive letter is an ordinary name character. Nothing is resolved, and a caller
//! that refuses NUL does so before calling.

/// One lexical component of a POSIX path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component<'a> {
    /// The leading separator run of an absolute path.
    Root,
    /// A leading `.`; every later `.` is dropped.
    Current,
    /// A `..`, never folded into the component before it.
    Parent,
    /// Any other name.
    Normal(&'a str),
}

/// Whether the path starts at the root.
#[must_use]
pub fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
}

/// Split a path into components, dropping repeated separators and every `.` but a leading one.
pub fn components(path: &str) -> impl Iterator<Item = Component<'_>> {
    let root = is_absolute(path).then_some(Component::Root);
    let current = (path == "." || path.starts_with("./")).then_some(Component::Current);
    let names = path.split('/').filter_map(|name| match name {
        "" | "." => None,
        ".." => Some(Component::Parent),
        name => Some(Component::Normal(name)),
    });
    root.into_iter().chain(current).chain(names)
}

/// Count the named components; the root, `.` and `..` add nothing.
#[must_use]
pub fn depth(path: &str) -> usize {
    components(path)
        .filter(|component| matches!(component, Component::Normal(_)))
        .count()
}

/// Append `rest` to `base` with one separator; an absolute `rest` replaces `base`.
#[must_use]
pub fn join(base: &str, rest: &str) -> String {
    if base.is_empty() || is_absolute(rest) {
        rest.to_owned()
    } else if base.ends_with('/') {
        format!("{base}{rest}")
    } else {
        format!("{base}/{rest}")
    }
}

/// The text after the last separator: the whole word without one, empty after a trailing one.
#[must_use]
pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
