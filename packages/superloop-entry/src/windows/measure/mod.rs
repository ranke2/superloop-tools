//! Parts of the measuring program. A run changes the host and needs consent, so
//! no test starts one.

pub mod caller;
pub mod coordinator;
pub mod host;
pub mod probe;
pub mod service;
mod task;

use crate::MEASURE_PROGRAM;
use crate::entry_mark::is_own_branch;
use crate::measurement::{self, MeasureInvocation};
use crate::refusal::Refusal;
use std::ffi::OsString;

/// Run the part that the arguments name and return the exit value. `restricted` is
/// the outcome of the library restriction, which precedes everything else.
#[must_use]
pub fn run(restricted: Result<(), Refusal>, arguments: Vec<OsString>) -> u32 {
    restricted
        .and_then(|()| measurement::parse(arguments))
        .and_then(execute)
        .unwrap_or_else(|refusal| super::dispatch::report(&refusal, MEASURE_PROGRAM, false))
}

fn execute(invocation: MeasureInvocation) -> Result<u32, Refusal> {
    match invocation {
        MeasureInvocation::Run {
            report,
            expect,
            ask_elevation,
        } => coordinator::run(&report, &expect, ask_elevation).map(|()| 0),
        MeasureInvocation::Value { file } => coordinator::check_value(&file).map(|()| 0),
        MeasureInvocation::Clean { expect } => coordinator::clean(&expect).map(|()| 0),
        MeasureInvocation::Host {
            channel,
            suffix,
            expect,
        } => host::run(&channel, &suffix, &expect).map(|()| 0),
        MeasureInvocation::Service {
            suffix,
            process_id,
            stamp,
            logon_session,
        } => service::run(&suffix, process_id, stamp, logon_session).map(|()| 0),
        MeasureInvocation::Stage { pipe } => Ok(super::stage::run(&pipe)),
        MeasureInvocation::Caller { suffix, step, case } => caller::run(&suffix, step, case),
        MeasureInvocation::Probe { step, case } => {
            Ok(probe::run(step, case).unwrap_or_else(|refusal| {
                let entered = super::token::current_facts()
                    .is_ok_and(|own| own.groups.iter().any(|group| is_own_branch(&group.sid)));
                failed_probe(&refusal, entered)
            }))
        }
    }
}

/// Report the failure of a probe and return its exit value. The coordinator reads the reason
/// from the value of an entered one, whose error stream is closed. The helper shows the value
/// of its ordinary copy as a system value, so that one keeps the plain status.
fn failed_probe(refusal: &Refusal, entered: bool) -> u32 {
    let status = super::dispatch::report(refusal, MEASURE_PROGRAM, false);
    if entered {
        caller::failure_value(refusal)
    } else {
        status
    }
}

#[cfg(test)]
mod tests {
    use super::caller::failure_of;
    use super::failed_probe;
    use crate::refusal::{Refusal, Word};

    /// ´test:unit:only-an-entered-probe-puts-its-reason-into-the-exit-value´
    #[test]
    fn only_an_entered_probe_puts_its_reason_into_the_exit_value() {
        let refusal = Refusal::with_os(Word::ProgramStartFailed, 5);
        assert_eq!(failed_probe(&refusal, false), 2);
        let read = failure_of(failed_probe(&refusal, true));
        assert_eq!((read.word, read.os), (refusal.word, refusal.os));
    }
}
