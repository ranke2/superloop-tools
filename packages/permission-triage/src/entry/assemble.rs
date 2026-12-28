use std::process::ExitCode;

#[path = "../bin/permission-triage-assemble.rs"]
mod command;

/// Run the command.
fn main() -> ExitCode {
    command::main()
}
