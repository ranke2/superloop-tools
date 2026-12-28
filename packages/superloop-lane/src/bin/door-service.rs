use std::io::{self, Write as _};
#[cfg(unix)]
fn main() {
    superloop_machine_output::version_or_exit("door-service", env!("CARGO_PKG_VERSION"), None);
    let mut args = std::env::args().skip(1);
    let Some(loop_name) = args.next() else {
        let _written = writeln!(io::stderr().lock(), "door-service-usage: LOOP");
        std::process::exit(2);
    };
    if loop_name == "_set-socket-group" {
        let words = args.collect::<Vec<_>>();
        match superloop_lane::door::run_socket_group_private(&words) {
            Ok(uid_map) => {
                let _written = writeln!(
                    io::stdout().lock(),
                    "{}",
                    serde_json::json!({"schema":1,"status":"door-socket-ready","uid_map":uid_map})
                );
            }
            Err(error) => {
                let _written = writeln!(io::stderr().lock(), "{}", error.line());
                std::process::exit(i32::from(error.status));
            }
        }
        return;
    }
    if args.next().is_some() {
        let _written = writeln!(io::stderr().lock(), "door-service-usage: LOOP");
        std::process::exit(2);
    }
    // SAFETY: this service has not started threads before its entry.
    #[allow(unsafe_code)]
    unsafe {
        superloop_cli_common::host_priority::apply(
            Some(&loop_name),
            superloop_cli_common::host_priority::ChainRole::Entry,
            &mut io::stderr().lock(),
        );
    }
    if let Err(error) = superloop_lane::door::run_service(&loop_name) {
        let _written = writeln!(io::stderr().lock(), "{}", error.line());
        std::process::exit(i32::from(error.status));
    }
}

/// Serve one loop. The private entry of the socket group is refused by name.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    superloop_machine_output::version_or_exit("door-service", env!("CARGO_PKG_VERSION"), None);
    let words = std::env::args_os().skip(1).collect::<Vec<_>>();
    if words
        .first()
        .is_some_and(|word| word == "_set-socket-group")
    {
        return superloop_lane::host_refusal::exit(
            "door-service _set-socket-group",
            "a Unix socket with a worker group",
        );
    }
    let [loop_name] = words.as_slice() else {
        let _written = writeln!(io::stderr().lock(), "door-service-usage: LOOP");
        return std::process::ExitCode::from(2);
    };
    // A name in another encoding is no loop name, and its readable form is refused as one.
    let loop_name = loop_name.to_string_lossy();
    // SAFETY: this service has not started threads before its entry.
    #[allow(unsafe_code)]
    unsafe {
        superloop_cli_common::host_priority::apply(
            Some(&loop_name),
            superloop_cli_common::host_priority::ChainRole::Entry,
            &mut io::stderr().lock(),
        );
    }
    match superloop_lane::door::run_service(&loop_name) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let _written = writeln!(io::stderr().lock(), "{}", error.line());
            std::process::ExitCode::from(error.status)
        }
    }
}
