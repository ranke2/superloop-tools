//! Installed protocol-one workspace entry on the registered compute node.
#[cfg(unix)]
use std::io::{self, Write as _};
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
fn main() {
    superloop_machine_output::version_or_exit(
        "superloop-lane-node-exec",
        env!("CARGO_PKG_VERSION"),
        None,
    );
    if std::env::args_os().len() != 1 {
        let _written = writeln!(io::stderr().lock(), "node-exec-usage: no arguments");
        std::process::exit(2);
    }
    if let Err(error) = superloop_lane::workspace_node::serve_standard_input(
        io::stdout().lock(),
        Path::new("/etc/superloop/node-identity"),
        0,
    ) {
        let _written = writeln!(io::stderr().lock(), "node-exec-refusal: {error}");
        std::process::exit(1);
    }
}

/// Refuse by name before any operand, input or path is read.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    superloop_machine_output::version_or_exit(
        "superloop-lane-node-exec",
        env!("CARGO_PKG_VERSION"),
        None,
    );
    superloop_lane::host_refusal::exit(
        "superloop-lane-node-exec",
        "a registered Linux compute node",
    )
}
