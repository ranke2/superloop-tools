//! Windows siblings of the gateway's host operations.
//!
//! `service` carries the private state, the service lock and the stop watch. `worker_files`
//! opens and publishes worker files through held directories, and `runner` runs commands in a
//! process unit. [`admit_host`] stops a command that lacks a host property before it has an
//! effect.

mod runner;
mod service;
#[cfg(test)]
mod service_tests;
#[cfg(test)]
mod tests;
mod worker_files;
#[cfg(test)]
mod worker_files_tests;

use std::os::windows::process::CommandExt as _;
#[cfg(test)]
use std::path::Path;
use std::process::Command;

use crate::gateway::GatewayError;

pub use runner::execute_runner;
pub use service::{
    admit_state_root, install_signal_watch, observed_termination_signal, prepare_state_root,
    replace_state_file, retire_proposal, state_is_inside, verify_layout,
};
pub use worker_files::{ensure_worker_directory, read_worker_regular, write_json};

const fn unsupported(command: &'static str, property: &'static str) -> GatewayError {
    GatewayError::HostUnsupported { command, property }
}

/// Admit a `gateway-service` command on this host before it reads or writes a file.
///
/// `serve` needs a stop path: without one a stop would leave a running heartbeat.
///
/// # Errors
///
/// Names the command and the property that is missing for it.
pub fn admit_host(command: &str) -> Result<(), GatewayError> {
    match command {
        "register" | "deregister" | "status" | "check-request" | "migrate-proposals" => Ok(()),
        "serve" => install_signal_watch(),
        _ => Err(unsupported(
            "gateway-service",
            "a command with a Windows implementation",
        )),
    }
}

/// Give a program that the service waits for a console group of its own.
///
/// Ctrl+C does not reach it there, and neither does a break that is sent to the service. The
/// step that it serves is finished, and the service stops in order after it.
pub fn own_console_group(command: &mut Command) {
    /// Start option of the host.
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
    command.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

/// Make a junction, the link kind that needs no privilege. `link` has no slash, which
/// `mklink` reads as the start of a switch.
#[cfg(test)]
pub fn junction(link: &Path, target: &Path) {
    let linked = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("junction command");
    assert!(linked.status.success(), "{linked:?}");
}

/// The text of a valid registration with the whole command roster.
#[cfg(test)]
pub fn registration_source(lane: &str, worktree: &Path) -> String {
    let commands = [
        "fmt-check",
        "fmt-diff",
        "clippy",
        "test",
        "corpus-names",
        "clippy-fix-diff",
    ]
    .map(|name| {
        format!(
            "[commands.{name}]\nargv = [\"cargo\", \"test\", \"--package\", \"part\"]\nwall_budget_seconds = 60\n"
        )
    })
    .concat();
    format!(
        "schema = 1\nlane = \"{lane}\"\nworktree = '{}'\npackages = [\"part\"]\nbase_commit = \"{}\"\nmirror_remote = \"node:/srv/lane.git\"\nmirror_checkout = \"/srv/lane\"\n{commands}",
        worktree.display(),
        "0".repeat(40)
    )
}
