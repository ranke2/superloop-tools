//! Windows entry of `worker-run`.
//!
//! The commands in [`app`] use the run table in [`store`], the worker tree in [`layout`]
//! and the confined start in [`plan`]. A private mail entry refuses by name before it reads
//! anything, and a public command refuses before its first effect what the host lacks.

use std::ffi::OsString;
use std::io;
use std::time::Instant;

use crate::cli::parse_invocation;
use crate::error::WorkerError;

pub mod app;
#[cfg(test)]
mod app_tests;
pub mod layout;
pub mod plan;
pub mod store;

const PRIVATE_ENTRIES: [&str; 4] = [
    "_mail-worker-birth",
    "_mail-worker-home",
    "_mail-worker-state",
    "_mail-worker-pins",
];

fn publish_refusal<E: io::Write>(error: &mut E, failure: &WorkerError) -> io::Result<()> {
    let mut escaped = String::new();
    for character in failure.message().chars() {
        if character.is_control() {
            escaped.extend(character.escape_debug());
        } else {
            escaped.push(character);
        }
    }
    writeln!(error, "REFUSED {escaped}")
}

const fn verdict(status: u8) -> &'static str {
    match status {
        0 => "ok",
        2 => "usage",
        3 => "escalation",
        4 => "refused",
        5 => "budget",
        42 => "stall",
        _ => "failed",
    }
}

/// Run one `worker-run` command line and return its process status.
///
/// A private mail entry writes no run report, as on Unix. Neither does the copy inside the
/// loop, whose status the calling program reports.
#[must_use]
pub fn run_worker_entry<H: app::Host, W: io::Write, E: io::Write>(
    mut arguments: Vec<OsString>,
    environment: &app::Environment,
    host: &mut H,
    output: &mut W,
    error: &mut E,
) -> u8 {
    let started = Instant::now();
    if let Some(entry) = PRIVATE_ENTRIES
        .iter()
        .find(|entry| arguments.first().is_some_and(|word| word == **entry))
    {
        let failure = WorkerError::host_unsupported(&format!("worker-run {entry}"), "mail-store");
        return publish_refusal(error, &failure).map_or(1, |()| failure.status());
    }
    let entered = arguments.first().is_some_and(|word| word == app::ENTERED);
    if entered {
        arguments.remove(0);
    }
    let outcome = parse_invocation(arguments.iter().cloned()).and_then(|invocation| {
        app::execute(&invocation, &arguments, entered, environment, host, output)
    });
    let status = match outcome {
        Ok(status) => status,
        Err(failure) => {
            if publish_refusal(error, &failure).is_err() {
                return 1;
            }
            failure.status()
        }
    };
    if entered {
        return status;
    }
    writeln!(
        output,
        "RUN-REPORT exit={status} wall={:.3}s verdict={}",
        started.elapsed().as_secs_f64(),
        verdict(status)
    )
    .map_or(1, |()| status)
}
