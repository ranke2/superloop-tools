use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    superloop_machine_output::version_or_exit("worker-run", env!("CARGO_PKG_VERSION"), None);
    run(std::env::args_os().skip(1).collect())
}

/// Run one command line. The driver starts below the normal priority by its own plan.
#[cfg(windows)]
fn run(arguments: Vec<OsString>) -> ExitCode {
    ExitCode::from(run_worker::run_worker_entry(
        arguments,
        &run_worker::windows::app::Environment::from_process(),
        &mut run_worker::windows::app::ProcessHost,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    ))
}

/// Run a private mail entry or a public command through the process runner.
#[cfg(unix)]
fn run(arguments: Vec<OsString>) -> ExitCode {
    if arguments.first().is_some_and(|argument| {
        argument == "_mail-worker-birth"
            || argument == "_mail-worker-home"
            || argument == "_mail-worker-state"
            || argument == "_mail-worker-pins"
    }) {
        return ExitCode::from(loop_home::mail::worker_provision::entry(
            &arguments,
            &mut std::io::stderr().lock(),
        ));
    }
    let environment = run_worker::Environment::from_process();
    let mut runner = loop_home::ProcessRunner;
    let mut output = std::io::stdout().lock();
    let mut error = std::io::stderr().lock();
    ExitCode::from(run_worker::run_worker_entry(
        arguments,
        &environment,
        &mut runner,
        &mut output,
        &mut error,
        &mut |loop_name, report| {
            // SAFETY: this entry has not started threads before parsing its action.
            #[allow(unsafe_code)]
            unsafe {
                superloop_cli_common::host_priority::apply(
                    Some(loop_name),
                    superloop_cli_common::host_priority::ChainRole::Descendant,
                    report,
                );
            }
        },
    ))
}
