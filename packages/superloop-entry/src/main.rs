//! Command, service and stage of the entry broker in one program file.

use superloop_entry::PROGRAM;

/// The full 32-bit value of the entered program leaves through the system call.
#[cfg(windows)]
fn main() {
    let restricted = superloop_entry::windows::restrict_library_search();
    superloop_machine_output::version_or_exit(PROGRAM, env!("CARGO_PKG_VERSION"), None);
    let code =
        superloop_entry::windows::dispatch::run(restricted, std::env::args_os().skip(1).collect());
    superloop_entry::windows::end_process(code)
}

/// Group marks are a property of Windows tokens; other hosts are refused.
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    superloop_machine_output::version_or_exit(PROGRAM, env!("CARGO_PKG_VERSION"), None);
    superloop_entry::refusal::refuse_host(PROGRAM)
}
