//! Host rules of the fixtures, shared by the test programs of this package.

#![allow(dead_code)]

use std::path::Path;
use std::process::Command;

/// Complete permission instance with paths of this host.
#[cfg(unix)]
pub const INSTANCE: &str = "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_STATE_ROOT=/fixture/state\nPERMISSION_TRIAGE_CLI=/fixture/cli\n";
/// Complete permission instance with paths of this host.
#[cfg(windows)]
pub const INSTANCE: &str = "PERMISSION_TRIAGE_MODE=audit\nPERMISSION_TRIAGE_STATE_ROOT=C:\\fixture\\state\nPERMISSION_TRIAGE_CLI=C:\\fixture\\cli.exe\n";

/// Select the user root and the working root of a program under test.
pub trait HostRoots {
    /// Name the fixture directory that stands for the user root.
    fn user_root(&mut self, home: &Path) -> &mut Self;
    /// Name the directory in which the session works.
    fn working_root(&mut self, cwd: &Path) -> &mut Self;
}

/// Unix reads both roots from the variables `HOME` and `PWD`.
#[cfg(unix)]
impl HostRoots for Command {
    fn user_root(&mut self, home: &Path) -> &mut Self {
        self.env("HOME", home)
    }

    fn working_root(&mut self, cwd: &Path) -> &mut Self {
        self.env("PWD", cwd)
    }
}

/// Windows reads the profile directory and the process working directory. The
/// Unix variables are removed, so no program can reach a real root through them.
#[cfg(windows)]
impl HostRoots for Command {
    fn user_root(&mut self, home: &Path) -> &mut Self {
        self.env("USERPROFILE", home).env_remove("HOME")
    }

    fn working_root(&mut self, cwd: &Path) -> &mut Self {
        self.env_remove("PWD").current_dir(cwd)
    }
}

/// Spelling in which the programs name a root; under Unix the given one.
pub fn spelled(path: &Path) -> String {
    session_core::host::resolved(path)
        .expect("resolve fixture path")
        .to_string_lossy()
        .into_owned()
}

/// Suffix of the flag names that belong to a project root.
pub fn project_key(root: &Path) -> String {
    session_core::host::project_key(root).expect("fixture project key")
}

/// Timestamp as the filesystem keeps it: exact.
#[cfg(unix)]
pub const fn stored_nanos(nanos: u64) -> u64 {
    nanos
}

/// Timestamp as the filesystem keeps it: NTFS drops the part below 100 ns.
#[cfg(windows)]
pub const fn stored_nanos(nanos: u64) -> u64 {
    nanos - nanos % 100
}

/// Recorded reply text with its rulebook timestamps as this host stores them.
pub fn recorded(text: &str) -> String {
    [1_700_000_000_123_456_789, 1_700_000_010_987_654_321]
        .into_iter()
        .fold(text.to_owned(), |text, nanos| {
            text.replace(&nanos.to_string(), &stored_nanos(nanos).to_string())
        })
}

/// Reply text with the state directory, escaped as in JSON, made neutral.
pub fn neutral_state_dir(output: &[u8], state_dir: &Path) -> String {
    let prefix = serde_json::to_string(&state_dir.join("").to_string_lossy())
        .expect("quote state directory");
    String::from_utf8(output.to_vec())
        .expect("hook output UTF-8")
        .replace(prefix.trim_matches('"'), "<STATE_DIR>/")
}

/// Diagnostic records of a hook run without its duration records.
///
/// A run above the slow-run limit appends one more record, and a loaded host
/// reaches the limit in any test.
pub fn diagnostics(log: &str) -> Vec<serde_json::Value> {
    log.lines()
        .map(|line| serde_json::from_str(line).expect("diagnostic line"))
        .filter(|record: &serde_json::Value| record["action"] != "slow_run")
        .collect()
}

/// Hold a file so that it stays readable while nobody can replace it.
#[cfg(windows)]
pub fn hold_against_replacement(path: &Path) -> std::fs::File {
    use superloop_cli_common::platform::dir::Dir;

    Dir::open_root(path.parent().expect("fixture folder"))
        .and_then(|folder| folder.hold_file(Path::new(path.file_name().expect("file name"))))
        .expect("hold fixture file")
}
