//! Further callers of a run, among them the wrong ones that must be refused.
//!
//! A caller that waits for its admission reads one line from its standard input
//! first. The contained caller has no streams; the coordinator resumes it after
//! the admission.

use super::service::entry_pipe;
use crate::entry_mark::LoopName;
use crate::measurement::{Step, encode_step};
use crate::refusal::{Refusal, Word};
use crate::windows::client::{self, handle_source, system};
use crate::windows::handle::last_error;
use crate::windows::program::io_refusal;
use crate::windows::{dispatch, pipe, wide};
use crate::wire::{EnterRequest, Launch, StreamSource, Streams};
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::System::Console::{CTRL_C_EVENT, GenerateConsoleCtrlEvent};

/// Loop of the run that every step but one enters.
pub(super) const LOOP: &str = "measure";
/// Loop whose empty folder a probe turns into a redirection.
pub(super) const REDIRECTED_LOOP: &str = "measure-redirected";
/// Case of `X3` that opens the entry pipe for another process.
pub(super) const OPENER: u32 = 0;
/// Case of `X3` that runs in an app container.
pub(super) const CONTAINED: u32 = 1;
/// Exit value of the contained caller that the rule of the pipe kept out.
pub(super) const AT_PIPE: u32 = 50;
/// Exit value of the contained caller that the rule for app containers refused.
pub(super) const BY_RULE: u32 = 51;
/// Exit value of the contained caller for every other answer of the service.
pub(super) const OTHERWISE: u32 = 52;
/// Highest byte of the exit value of the contained caller or a probe for its failure.
/// Its bit 29 marks a value that no part of Windows gives.
const FAILED: u8 = 0xA7;
/// Answer to an entry that ran.
const ENTERED: &str = "entered";
/// Answer to a caller that could not open the pipe.
pub(super) const PIPE_RULE: &str = "refused by the rule of the pipe";
/// Longest life of a process that waits for its end from outside.
pub(super) const IDLE: Duration = Duration::from_secs(60);
/// Head start of the program before the first Ctrl+C.
const SIGNAL_DELAY: Duration = Duration::from_secs(3);
/// Pause between two Ctrl+C.
const SIGNAL_PAUSE: Duration = Duration::from_millis(500);

/// Call the measuring service as the fixed `case` of `step` describes.
///
/// # Errors
/// Returns `usage` for a step without callers, or the refusal it received.
pub fn run(suffix: &str, step: Step, case: u32) -> Result<u32, Refusal> {
    let pipe = entry_pipe(suffix);
    match (step, case) {
        (Step::M4c, 0) => {
            wait_for_line()?;
            enter_console(&pipe)
        }
        (Step::M4d, 0) => {
            wait_for_line()?;
            let mut request = own_request(LOOP, step, case)?;
            request.streams.stdout = handle_source(io::stdout().as_raw_handle())?;
            client::enter(&pipe, &request)
        }
        (Step::X3, OPENER) => {
            wait_for_line()?;
            let connection = pipe::connect_attested(&pipe, &system()?, Duration::from_secs(5))?;
            let value = connection.as_handle().as_raw_handle().addr();
            dispatch::say(value)?;
            std::thread::sleep(IDLE);
            Ok(0)
        }
        // This caller has no streams, so its exit value alone tells a failure.
        (Step::X3, CONTAINED) => {
            let answer = own_request(LOOP, step, 1)
                .and_then(|request| answer_to(client::enter(&pipe, &request)));
            Ok(match answer {
                Ok(PIPE_RULE) => AT_PIPE,
                Ok(answer) if answer == Word::CallerContained.as_str() => BY_RULE,
                Ok(_) => OTHERWISE,
                Err(refusal) => failure_value(&refusal),
            })
        }
        _ => Err(Word::Usage.into()),
    }
}

/// Exit value for `refusal`: [`FAILED`], the number of the word and the lower half of the
/// system value.
pub(super) fn failure_value(refusal: &Refusal) -> u32 {
    let word = Word::ALL.iter().position(|word| *word == refusal.word);
    let word = word.and_then(|number| u8::try_from(number).ok());
    let [low, high, ..] = refusal.os.unwrap_or_default().to_le_bytes();
    u32::from_le_bytes([low, high, word.unwrap_or(u8::MAX), FAILED])
}

/// What the exit value `code` of the contained caller or a probe says when it is no answer.
/// It is always a failure and never keeps a caller out.
#[must_use]
pub fn failure_of(code: u32) -> Refusal {
    let [low, high, word, mark] = code.to_le_bytes();
    match Word::ALL.get(usize::from(word)) {
        Some(word) if mark == FAILED => Refusal {
            word: *word,
            detail: "the process failed before its end; only half of a system value is kept",
            os: Some(u32::from(u16::from_le_bytes([low, high]))).filter(|value| *value != 0),
        },
        // One short sentence per step; the value is none of the system.
        _ => Refusal::with_detail(
            Word::MeasurementStopped,
            format!("the process ended without an answer; exit value of the process: {code:#x}")
                .leak(),
        ),
    }
}

/// Enter with the console of this process and press Ctrl+C there until the
/// program ends. Its value arrives only when this process survives the signal.
fn enter_console(pipe: &str) -> Result<u32, Refusal> {
    let mut request = own_request(LOOP, Step::M4c, 0)?;
    request.console = true;
    request.streams = Streams {
        stdin: StreamSource::Console,
        stdout: StreamSource::Console,
        stderr: StreamSource::Console,
    };
    let ended = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let signals = scope.spawn(|| -> Result<(), Refusal> {
            std::thread::sleep(SIGNAL_DELAY);
            while !ended.load(Ordering::Relaxed) {
                press_control_c()?;
                std::thread::sleep(SIGNAL_PAUSE);
            }
            Ok(())
        });
        let code = client::enter(pipe, &request);
        ended.store(true, Ordering::Relaxed);
        signals
            .join()
            .unwrap_or_else(|_| Err(Word::Internal.into()))?;
        code
    })
}

fn press_control_c() -> Result<(), Refusal> {
    // SAFETY: The call takes values and signals the console of this process only.
    #[allow(unsafe_code)]
    let done = unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// What the service answered to an entry: the word for a refused caller,
/// [`PIPE_RULE`], which keeps some callers out before any word, or [`ENTERED`].
///
/// # Errors
/// Returns every other failure, because it says nothing about the caller.
pub(super) fn answer_to(entry: Result<u32, Refusal>) -> Result<&'static str, Refusal> {
    match entry {
        Ok(_) => Ok(ENTERED),
        Err(refusal) => match refusal.word {
            Word::CallerNotAttested
            | Word::CallerNotOwner
            | Word::CallerIntegrity
            | Word::CallerContained
            | Word::CallerRestricted
            | Word::CallerElevated
            | Word::CallerEntered
            | Word::CallerSession
            | Word::CallerLogonType
            | Word::CallerProcessMismatch => Ok(refusal.word.as_str()),
            Word::PipeFailed if refusal.os == Some(ERROR_ACCESS_DENIED) => Ok(PIPE_RULE),
            _ => Err(refusal),
        },
    }
}

/// Whether `answer` keeps a caller out for the right reason, with a note about
/// which one: the rule of the pipe or the word `expected`.
pub(super) fn keeps_out(answer: &str, expected: Word, notes: &mut Vec<String>) -> bool {
    notes.push(format!("answer: {answer}"));
    answer == PIPE_RULE || answer == expected.as_str()
}

/// Wait until the coordinator had this process admitted.
pub(super) fn wait_for_line() -> Result<(), Refusal> {
    let read = io::stdin()
        .read_line(&mut String::new())
        .map_err(|error| io_refusal(Word::MeasurementStopped, &error))?;
    if read == 0 {
        return Err(Word::MeasurementStopped.into());
    }
    Ok(())
}

/// Entry of a fixed probe by a process that runs the protected program file.
pub(super) fn own_request(name: &str, step: Step, case: u32) -> Result<EnterRequest, Refusal> {
    let program = std::env::current_exe().map_err(|error| io_refusal(Word::Internal, &error))?;
    request(&program, name, step, case)
}

/// Entry of the fixed probe `case` of `step`, without streams.
pub(super) fn request(
    program: &Path,
    name: &str,
    step: Step,
    case: u32,
) -> Result<EnterRequest, Refusal> {
    let directory = program.parent().ok_or(Word::Internal)?;
    Ok(EnterRequest {
        name: LoopName::parse(name).map_err(|_| Refusal::from(Word::Internal))?,
        helper: None,
        launch: Launch {
            program: wide::exact(program.as_os_str())?.to_owned(),
            arguments: vec!["probe".to_owned(), encode_step(step)?, case.to_string()],
            directory: wide::exact(directory.as_os_str())?.to_owned(),
            environment: client::carried_environment(std::env::vars_os())?,
        },
        console: false,
        streams: Streams {
            stdin: StreamSource::Null,
            stdout: StreamSource::Null,
            stderr: StreamSource::Null,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::{AT_PIPE, BY_RULE, OTHERWISE, failure_of, failure_value};
    use super::{ENTERED, PIPE_RULE, answer_to, keeps_out, request, run};
    use crate::measurement::Step;
    use crate::refusal::{Refusal, Word};
    use std::path::Path;

    /// ´test:unit:caller-refusal-is-told-from-other-failures´
    #[test]
    fn caller_refusal_is_told_from_other_failures() {
        assert_eq!(answer_to(Ok(0)), Ok(ENTERED));
        let word = answer_to(Err(Word::CallerIntegrity.into())).expect("answer");
        let denied = answer_to(Err(Refusal::with_os(Word::PipeFailed, 5)));
        assert_eq!(denied, Ok(PIPE_RULE));
        let mut notes = Vec::new();
        assert!(keeps_out(word, Word::CallerIntegrity, &mut notes));
        assert!(keeps_out(PIPE_RULE, Word::CallerIntegrity, &mut notes));
        assert!(!keeps_out(word, Word::CallerContained, &mut notes));
        assert!(!keeps_out(ENTERED, Word::CallerIntegrity, &mut notes));
        assert_eq!(notes[0], "answer: caller-integrity");
        for other in [
            Refusal::with_os(Word::PipeFailed, 6),
            Word::ServiceTimeout.into(),
            Word::AreaAbsent.into(),
        ] {
            assert_eq!(answer_to(Err(other)), Err(other));
        }
    }

    /// ´test:unit:failure-in-an-exit-value-keeps-word-and-system-value´
    #[test]
    fn failure_in_an_exit_value_keeps_word_and_system_value() {
        for word in Word::ALL {
            for (os, kept) in [
                (None, None),
                (Some(5), Some(5)),
                (Some(0x8007_0005), Some(5)),
                (Some(0xFFFF), Some(0xFFFF)),
            ] {
                let value = failure_value(&Refusal {
                    os,
                    ..Refusal::from(*word)
                });
                let read = failure_of(value);
                assert_eq!((read.word, read.os), (*word, kept));
                assert!(![AT_PIPE, BY_RULE, OTHERWISE].contains(&value));
            }
        }
        for code in [0, 1, 2, 101, 0xC000_0135, 0xA7FF_0005] {
            let read = failure_of(code);
            assert_eq!((read.word, read.os), (Word::MeasurementStopped, None));
            let said = format!("exit value of the process: {code:#x}");
            assert!(read.detail.ends_with(&said), "{}", read.detail);
        }
    }

    /// ´test:unit:measured-entry-starts-only-a-probe´
    #[test]
    fn measured_entry_starts_only_a_probe() {
        let request =
            request(Path::new(r"C:\example\tool.exe"), "measure", Step::M4b, 3).expect("request");
        assert_eq!(request.launch.program, r"C:\example\tool.exe");
        assert_eq!(request.launch.directory, r"C:\example");
        assert_eq!(request.launch.arguments, ["probe", "M4b", "3"]);
        assert_eq!(
            run("0123abcd", Step::M1, 0).expect_err("no caller").word,
            Word::Usage
        );
    }
}
