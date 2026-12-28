//! Exact-path dispatch to the separate gateway service.

use std::ffi::OsString;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
use std::process::ExitCode;

/// Execute the configured gateway service; successful exec preserves its streams and status.
#[cfg(unix)]
pub fn command(args: &[OsString]) -> ExitCode {
    let program = std::env::var_os("SUPERLOOP_GATEWAY_SERVICE_BIN")
        .or_else(|| option_env!("SUPERLOOP_GATEWAY_SERVICE_BIN").map(OsString::from));
    let Some(program) = program.filter(|path| Path::new(path).is_absolute()) else {
        let _written = writeln!(
            std::io::stderr().lock(),
            "SUPERLOOP_GATEWAY_SERVICE_BIN must name the configured absolute private gateway-service helper"
        );
        return ExitCode::from(2);
    };
    let failure = Command::new(&program).args(args).exec();
    let _written = writeln!(std::io::stderr().lock(), "gateway-service: {failure}");
    ExitCode::from(1)
}

/// Run the configured gateway service in a kill unit and end with its status.
#[cfg(windows)]
pub fn command(args: &[OsString]) -> ExitCode {
    const GATEWAY_SERVICE: crate::program_start::Sibling = crate::program_start::Sibling {
        command: "gateway",
        helper: "gateway-service",
        setting: "SUPERLOOP_GATEWAY_SERVICE_BIN",
    };
    match GATEWAY_SERVICE.selected(option_env!("SUPERLOOP_GATEWAY_SERVICE_BIN")) {
        Ok(program) => GATEWAY_SERVICE.run(&program, args.to_vec()),
        Err(refusal) => refusal,
    }
}
