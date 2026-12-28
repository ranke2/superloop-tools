//! Measuring program for the assumptions of the service strength.

use superloop_entry::MEASURE_PROGRAM;

/// The stage and the probe report full 32-bit values through the system call.
#[cfg(windows)]
fn main() {
    let restricted = superloop_entry::windows::restrict_library_search();
    superloop_machine_output::version_or_exit(MEASURE_PROGRAM, env!("CARGO_PKG_VERSION"), None);
    let code =
        superloop_entry::windows::measure::run(restricted, std::env::args_os().skip(1).collect());
    superloop_entry::windows::end_process(code)
}

/// The measured service exists on Windows only; other hosts are refused.
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    superloop_machine_output::version_or_exit(MEASURE_PROGRAM, env!("CARGO_PKG_VERSION"), None);
    superloop_entry::refusal::refuse_host(MEASURE_PROGRAM)
}
