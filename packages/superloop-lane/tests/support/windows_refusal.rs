//! Run one program on Windows and check that it refuses by name without an effect.

use std::path::Path;
use std::process::Command;

/// Assert status two, an empty standard output, the exact refusal and an empty
/// directory that serves as profile, application data, temporary and working
/// directory. `timed` states whether the refusal ends with `wall_seconds`.
///
/// # Panics
/// Panics if the program does anything but refuse with this command and property.
pub fn assert_refused(program: &str, words: &[&str], command: &str, property: &str, timed: bool) {
    assert_refusal(program, words, timed, |_| {
        format!("host-unsupported: {command} requires {property}")
    });
}

/// Assert the same for a refusal that can name a path of the empty profile.
///
/// # Panics
/// Panics if the program does anything but refuse with this text.
pub fn assert_refusal(
    program: &str,
    words: &[&str],
    timed: bool,
    expected: impl FnOnce(&Path) -> String,
) {
    let profile = tempfile::tempdir().expect("empty profile");
    let output = Command::new(program)
        .args(words)
        .current_dir(profile.path())
        .envs(
            ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"]
                .map(|name| (name, profile.path())),
        )
        .output()
        .expect("built program");
    let line = String::from_utf8(output.stderr).expect("UTF-8 refusal");
    let refusal = line.trim_end();
    let (refusal, seconds) = refusal
        .split_once(" wall_seconds=")
        .map_or((refusal, None), |(text, seconds)| (text, Some(seconds)));
    assert_eq!(seconds.is_some(), timed, "{words:?}: {line}");
    assert!(
        seconds.is_none_or(|seconds| seconds.parse::<f64>().is_ok()),
        "{words:?}: {line}"
    );
    assert_eq!(refusal, expected(profile.path()), "{words:?}");
    assert_eq!(output.status.code(), Some(2), "{words:?}");
    assert!(output.stdout.is_empty(), "{words:?}");
    assert_eq!(
        std::fs::read_dir(profile.path()).expect("profile").count(),
        0,
        "{words:?} created an entry"
    );
}
