use std::process::ExitCode;

#[cfg(unix)]
#[path = "../bin/permission-triage-topology.rs"]
mod command;

/// Run the command.
#[cfg(unix)]
fn main() -> ExitCode {
    command::main()
}

/// Answer a version request and refuse everything else by name, before any
/// operand or setting is read.
#[cfg(windows)]
fn main() -> ExitCode {
    use std::io::Write as _;

    superloop_machine_output::version_or_exit(
        env!("CARGO_BIN_NAME"),
        env!("CARGO_PKG_VERSION"),
        None,
    );
    let _written = writeln!(
        std::io::stderr().lock(),
        "host-unsupported: permission-triage-topology requires a measured harness topology"
    );
    ExitCode::from(2)
}
