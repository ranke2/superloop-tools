use std::ffi::OsString;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, String>;

const ENGINE: &str = "a Podman container engine";

/// Name the property a Windows host lacks for the verb. The container verbs
/// refuse here before they read a setting or start a program.
fn refuse(verb: &str, property: &str) -> Result<()> {
    Err(format!("host-unsupported: {verb} requires {property}"))
}

pub fn create() -> Result<()> {
    refuse("create", ENGINE)
}

pub fn status() -> Result<()> {
    refuse("status", ENGINE)
}

pub fn execute(_args: &[OsString]) -> Result<()> {
    refuse("exec", ENGINE)
}

/// Start the agent in a kill unit and return its status. No portal setting or
/// container marker is read, because this host has neither.
pub fn run_host(args: &[OsString]) -> Result<ExitCode> {
    crate::direct_host::run(args)
}

pub fn run_toolbox(_args: &[OsString]) -> Result<()> {
    refuse("run-toolbox", "a Toolbox container")
}
