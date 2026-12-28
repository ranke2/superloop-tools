//! Stage: runs under the finished token and starts the requested program.

use super::handle::last_error;
use super::pipe::{Connection, connect_attested};
use super::program::{
    Program, ProgramStreams, duplicate, io_refusal, spawn, swallow_console_signals,
};
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use crate::token_facts::SYSTEM;
use crate::wire::{
    MESSAGE_MAX, StageOrder, StageReply, StreamSource, encode_stage_reply, parse_order,
};
use std::fs::OpenOptions;
use std::os::windows::io::OwnedHandle;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;
use windows_sys::Win32::System::Console::AttachConsole;

/// Limit of each exchange with the service before the program runs, and of the wait for
/// what the program left.
const LIMIT: Duration = Duration::from_secs(10);

/// Serve one order from the stage pipe `pipe` and return the program's value.
///
/// The stage checks that the system owns the pipe, joins the console on request,
/// starts the program, reports the start, waits and ends what the program left. When
/// the pipe breaks first, it ends at once and its kill unit takes the tree along.
#[must_use]
pub fn run(pipe: &str) -> u32 {
    // The service has the word already; the stage has no stream to show it on.
    serve(pipe).unwrap_or_else(|refusal| refusal.word.status().into())
}

fn serve(pipe: &str) -> Result<u32, Refusal> {
    let system = SidText::parse(SYSTEM).map_err(|_| Refusal::from(Word::Internal))?;
    let connection = connect_attested(pipe, &system, LIMIT)?;
    let started = connection
        .read_message(MESSAGE_MAX, Some(LIMIT))
        .and_then(|bytes| parse_order(&bytes))
        // The watch exists before the program, so no program runs without one.
        .and_then(|order| Ok((watch()?, start(&order)?)));
    let (watch, program) = match started {
        Ok(started) => started,
        Err(refusal) => {
            connection.write_message(&encode_stage_reply(&refused(&refusal))?, LIMIT)?;
            return Err(refusal);
        }
    };
    // From here on every early return drops the program and with it the tree.
    connection.write_message(&encode_stage_reply(&StageReply::Started)?, LIMIT)?;
    watch
        .send(connection)
        .map_err(|_| Refusal::from(Word::Internal))?;
    // The end of this process tells the service that the program ended.
    value_of(&program, LIMIT)
}

/// The value of the program after the end of what it left. An unconfirmed end takes the
/// place of the value 0: the service looks less often and may never have seen the process
/// that remains.
fn value_of(program: &Program, limit: Duration) -> Result<u32, Refusal> {
    let (code, ended) = program.finish(limit)?;
    if code == 0 {
        ended?;
    }
    Ok(code)
}

/// Prepare the thread that ends this process when the service goes away.
///
/// The service sends nothing after its order, so a further message counts as an
/// end as well. The job handle closes with the process and ends the program.
fn watch() -> Result<Sender<Connection>, Refusal> {
    let (sender, receiver) = channel::<Connection>();
    std::thread::Builder::new()
        .spawn(move || {
            if let Ok(connection) = receiver.recv() {
                let _ended = connection.read_message(1, None);
                super::end_process(Word::ServiceLost.status().into());
            }
        })
        .map_err(|error| io_refusal(Word::StageStartFailed, &error))?;
    Ok(sender)
}

/// Answer for a failed start. A word outside the start group does not travel, so
/// it becomes the general one with the same system value.
const fn refused(refusal: &Refusal) -> StageReply {
    StageReply::Refused {
        word: if refusal.word.is_start() {
            refusal.word
        } else {
            Word::ProgramStartFailed
        },
        os: refusal.os,
    }
}

/// Join the console, take the streams over and start the program.
fn start(order: &StageOrder) -> Result<Program, Refusal> {
    if let Some(caller) = order.console_of {
        attach_console(caller)?;
        // Attaching resets the handlers, so this follows it.
        swallow_console_signals()?;
    }
    let streams = ProgramStreams {
        stdin: take_stream(order.streams.stdin, "CONIN$")?,
        stdout: take_stream(order.streams.stdout, "CONOUT$")?,
        stderr: take_stream(order.streams.stderr, "CONOUT$")?,
    };
    spawn(&order.launch, streams, None)
}

/// Join the console of the process `caller`. The service holds that process open,
/// so its number is not reused.
fn attach_console(caller: u32) -> Result<(), Refusal> {
    // SAFETY: The call takes a value and changes the console of this process.
    #[allow(unsafe_code)]
    let done = unsafe { AttachConsole(caller) };
    if done == 0 {
        return Err(last_error(Word::ConsoleAttachFailed));
    }
    Ok(())
}

/// Own one stream of the order. `console` names the console device of its side.
fn take_stream(source: StreamSource, console: &str) -> Result<Option<OwnedHandle>, Refusal> {
    match source {
        StreamSource::Null => Ok(None),
        // Programs query and set modes, which needs both rights on either side.
        StreamSource::Console => OpenOptions::new()
            .read(true)
            .write(true)
            .open(console)
            .map(|file| Some(file.into()))
            .map_err(|error| io_refusal(Word::ConsoleAttachFailed, &error)),
        StreamSource::Handle(value) => {
            let raw = std::ptr::without_provenance_mut(value as usize);
            // Closing the source leaves one owner, and a repeated value fails.
            // SAFETY: The attested service put the handle into this process for the
            // stage; no other code here knows it.
            #[allow(unsafe_code)]
            unsafe { duplicate(raw, false, true) }.map(Some)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::random_digits;
    use super::{refused, run, take_stream, value_of};
    use crate::refusal::{Refusal, Word};
    use crate::windows::job::fixtures::system_environment;
    use crate::windows::program::{ProgramStreams, spawn};
    use crate::wire::{Launch, StageReply, StreamSource};
    use std::fs::File;
    use std::os::windows::io::IntoRawHandle as _;
    use std::time::Duration;

    /// ´test:unit:stage-without-a-service-pipe-refuses´
    #[test]
    fn stage_without_a_service_pipe_refuses() {
        let digits = random_digits::<16>().expect("random");
        assert_eq!(run(&format!(r"\\.\pipe\superloop-entry-test-{digits}")), 2);
    }

    /// This test program stands in for a process that only the stage has seen and that does
    /// not end.
    ///
    /// ´test:unit:stage-returns-an-unconfirmed-end-in-place-of-the-value-0´
    #[test]
    fn stage_returns_an_unconfirmed_end_in_place_of_the_value_0() {
        let root = std::env::var("SystemRoot").expect("system folder");
        for (code, outlived, expected) in [
            (0, false, Ok(0)),
            (0, true, Err(Word::JobFailed)),
            (7, true, Ok(7)),
        ] {
            let launch = Launch {
                program: format!(r"{root}\System32\cmd.exe"),
                arguments: ["/d", "/c", &format!("exit {code}")]
                    .map(str::to_owned)
                    .to_vec(),
                directory: root.clone(),
                environment: system_environment(),
            };
            let streams = ProgramStreams {
                stdin: None,
                stdout: None,
                stderr: None,
            };
            let program = spawn(&launch, streams, None).expect("start");
            let limit = if outlived {
                program.job().seen().push((std::process::id(), None));
                Duration::from_millis(100)
            } else {
                Duration::from_secs(30)
            };
            let value = value_of(&program, limit).map_err(|refusal| refusal.word);
            assert_eq!(value, expected, "{code}, {outlived}");
            program.job().seen().clear();
        }
    }

    /// ´test:unit:stage-refusal-carries-a-start-word-and-the-system-value´
    #[test]
    fn stage_refusal_carries_a_start_word_and_the_system_value() {
        for (word, sent) in [
            (Word::ConsoleAttachFailed, Word::ConsoleAttachFailed),
            (Word::CommandLine, Word::ProgramStartFailed),
        ] {
            let expected = StageReply::Refused {
                word: sent,
                os: Some(5),
            };
            assert_eq!(refused(&Refusal::with_os(word, 5)), expected);
        }
    }

    /// ´test:unit:stage-takes-a-handle-once´
    #[test]
    fn stage_takes_a_handle_once() {
        let file: File = tempfile::tempfile().expect("file");
        let value = u32::try_from(file.into_raw_handle().addr()).expect("value");
        let taken = take_stream(StreamSource::Handle(value), "CONOUT$").expect("stream");
        assert!(taken.is_some());
        assert!(
            take_stream(StreamSource::Null, "CONOUT$")
                .expect("no stream")
                .is_none()
        );
    }
}
