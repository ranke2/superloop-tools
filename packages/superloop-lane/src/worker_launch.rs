//! Exact-path dispatch to the separate host worker helper.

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

/// Execute the configured host helper; successful exec preserves its streams and status.
#[cfg(unix)]
pub fn command(args: &[OsString]) -> ExitCode {
    let program = std::env::var_os("SUPERLOOP_WORKER_RUN_BIN")
        .or_else(|| option_env!("SUPERLOOP_WORKER_RUN_BIN").map(OsString::from));
    let Some(program) = program.filter(|path| Path::new(path).is_absolute()) else {
        let _written = writeln!(
            std::io::stderr().lock(),
            "SUPERLOOP_WORKER_RUN_BIN must name the configured absolute private worker-run helper"
        );
        return ExitCode::from(2);
    };
    if let Some(loop_name) = args.first().and_then(|name| name.to_str()) {
        // SAFETY: this helper runs before starting any thread or child.
        #[allow(unsafe_code)]
        unsafe {
            superloop_cli_common::host_priority::apply(
                Some(loop_name),
                superloop_cli_common::host_priority::ChainRole::Descendant,
                &mut std::io::stderr().lock(),
            );
        }
    }
    let failure = Command::new(&program).arg("launch").args(args).exec();
    let _written = writeln!(std::io::stderr().lock(), "worker-run: {failure}");
    ExitCode::from(1)
}

/// Run the configured host helper in a kill unit and end with its status.
#[cfg(windows)]
pub fn command(args: &[OsString]) -> ExitCode {
    const WORKER_RUN: crate::program_start::Sibling = crate::program_start::Sibling {
        command: "launch --host",
        helper: "worker-run",
        setting: "SUPERLOOP_WORKER_RUN_BIN",
    };
    let program = match WORKER_RUN.selected(option_env!("SUPERLOOP_WORKER_RUN_BIN")) {
        Ok(program) => program,
        Err(refusal) => return refusal,
    };
    if let Some(loop_name) = args.first().and_then(|name| name.to_str()) {
        // SAFETY: this command runs before starting any thread or child.
        #[allow(unsafe_code)]
        unsafe {
            superloop_cli_common::host_priority::apply(
                Some(loop_name),
                superloop_cli_common::host_priority::ChainRole::Descendant,
                &mut std::io::stderr().lock(),
            );
        }
    }
    let mut arguments = vec![OsString::from("launch")];
    arguments.extend_from_slice(args);
    WORKER_RUN.run(&program, arguments)
}
