#[cfg(unix)]
use std::env;
use std::io;
use std::process::ExitCode;

#[cfg(unix)]
use superloop_run_report::{Mounts, run_report};

fn main() -> ExitCode {
    superloop_machine_output::version_or_exit(
        "superloop-run-report",
        env!("CARGO_PKG_VERSION"),
        None,
    );
    report_command()
}

/// Run the command from the argument vector and append its report line.
#[cfg(unix)]
fn report_command() -> ExitCode {
    let command: Vec<_> = env::args_os().skip(1).collect();
    ExitCode::from(run_report(&command, &Mounts::from_env(), io::stderr()))
}

/// Refuse every command: the report describes a Linux compute node, so none is
/// started and no report line is written.
#[cfg(windows)]
fn report_command() -> ExitCode {
    use std::io::Write as _;

    let _ignored = writeln!(
        io::stderr(),
        "host-unsupported: superloop-run-report requires a Linux compute node"
    );
    ExitCode::from(2)
}
