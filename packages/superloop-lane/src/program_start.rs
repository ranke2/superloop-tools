//! Start of a configured sibling program on Windows, which cannot replace the
//! calling process.
//!
//! The program is the first process of a kill unit that this process holds. It
//! ends with this process, and its descendants end with it.

use std::error::Error;
use std::ffi::OsString;
use std::io::{self, Write as _};
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use superloop_cli_common::platform::process;
use superloop_cli_common::platform::unit::{
    self, INHERITED_ENV, Limits, STOP_EVENT_ENV, StartRecord, StopSignal, Stream, Unit, UnitError,
    Wait,
};

use crate::host_refusal::{self, detail};

/// Longest delay between a stop request to this process and its passing on.
const STOP_POLL: Duration = Duration::from_millis(100);

/// A separate program that serves one command of this one.
pub struct Sibling {
    /// The command as its refusal names it.
    pub command: &'static str,
    /// The program without its Windows extension.
    pub helper: &'static str,
    /// The setting that holds the program's absolute path.
    pub setting: &'static str,
}

impl Sibling {
    /// Select the program from the setting or else the compiled default. A path
    /// without an extension names the `.exe` file.
    ///
    /// # Errors
    /// Reports a missing or relative path and returns status 2.
    pub fn selected(&self, compiled: Option<&str>) -> Result<PathBuf, ExitCode> {
        let configured = std::env::var_os(self.setting).or_else(|| compiled.map(OsString::from));
        let Some(mut program) = configured
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        else {
            let _written = writeln!(
                io::stderr().lock(),
                "{} must name the configured absolute private {} helper",
                self.setting,
                self.helper
            );
            return Err(ExitCode::from(2));
        };
        if program.extension().is_none() {
            program.set_extension(std::env::consts::EXE_EXTENSION);
        }
        Ok(program)
    }

    /// Run the program with this process's streams, environment, directory and
    /// priority class, and end with its status.
    ///
    /// A status above 255 has no form here. It is named and becomes 1, because a
    /// shortened one could read as success.
    pub fn run(&self, program: &Path, arguments: Vec<OsString>) -> ExitCode {
        match supervise(program, arguments) {
            Ok(status) => u8::try_from(status).map_or_else(
                |_| self.failed(&format!("exit status {status} exceeds 255")),
                ExitCode::from,
            ),
            Err(Failure::Start(error)) => missing_property(&error, program, self.setting)
                .map_or_else(
                    || self.failed(&format!("{}: {}", program.display(), detail(&error))),
                    |property| host_refusal::exit(self.command, &property),
                ),
            Err(Failure::Host(reason)) => self.failed(&reason),
        }
    }

    fn failed(&self, reason: &str) -> ExitCode {
        let _written = writeln!(io::stderr().lock(), "{}: {reason}", self.helper);
        ExitCode::from(1)
    }
}

/// The property that a refused start lacks, or `None` for a failure of the host.
/// `source` names where the program's path came from.
pub fn missing_property(error: &UnitError, program: &Path, source: &str) -> Option<String> {
    let image = |reason: &str| {
        Some(format!(
            "an executable image at an absolute path in {source}; {reason}"
        ))
    };
    match error {
        UnitError::ProgramRejected(reason) => image(reason),
        // The host refuses to open a directory with the same error as a protected file.
        UnitError::Denied if program.is_dir() => {
            image(&format!("{} is a directory", program.display()))
        }
        UnitError::Quoting(reason) => {
            Some(format!("a faithful command line and environment; {reason}"))
        }
        _ => None,
    }
}

/// Why no status of the program is known.
enum Failure {
    Start(UnitError),
    Host(String),
}

/// Start the program and own it to its end.
fn supervise(program: &Path, arguments: Vec<OsString>) -> Result<u32, Failure> {
    let host = |operation: &str, error: &dyn Error| {
        Failure::Host(format!("{operation}: {}", detail(error)))
    };
    let stop = StopSignal::from_environment().map_err(|error| host("stop event", &error))?;
    let record = inherited_record(program, arguments, stop.is_some()).map_err(Failure::Host)?;
    let unit = unit::spawn(record).map_err(Failure::Start)?;
    wait(&unit, stop.as_ref()).map_err(|error| host("wait", &error))
}

/// The start of a program with this process's streams, environment, directory and
/// priority class.
pub fn inherited_record(
    program: &Path,
    arguments: Vec<OsString>,
    stop_event: bool,
) -> Result<StartRecord, String> {
    let host = |operation: &str, error: &dyn Error| format!("{operation}: {}", detail(error));
    let stream = |stream| host("standard stream", &stream);
    Ok(StartRecord {
        program: program.to_owned(),
        arguments,
        environment: passed_on(std::env::vars_os()),
        directory: std::env::current_dir().map_err(|error| host("current directory", &error))?,
        inherited: Vec::new(),
        stdin: own_stream(&io::stdin()).map_err(stream)?,
        stdout: own_stream(&io::stdout()).map_err(stream)?,
        stderr: own_stream(&io::stderr()).map_err(stream)?,
        priority: process::priority().map_err(|error| host("host priority", &error))?,
        limits: Limits::default(),
        stop_event,
        name: None,
    })
}

/// The caller's variables without the two that name objects of the caller alone. The start
/// refuses both; the unit gives the program an event of its own.
fn passed_on(variables: impl Iterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    variables
        .filter(|(name, _)| {
            [STOP_EVENT_ENV, INHERITED_ENV]
                .iter()
                .all(|own| !name.eq_ignore_ascii_case(own))
        })
        .collect()
}

/// Pass one standard stream of this process on. A stream that the caller left out
/// becomes the null device.
fn own_stream(stream: &(impl AsHandle + AsRawHandle)) -> io::Result<Stream> {
    let raw = stream.as_raw_handle();
    // The invalid value also names the process itself, so it is never duplicated.
    if raw.is_null() || raw.addr() == usize::MAX {
        return Ok(Stream::Null);
    }
    stream.as_handle().try_clone_to_owned().map(Stream::Handle)
}

/// Wait without a limit and pass a stop request on once.
fn wait(unit: &Unit, stop: Option<&StopSignal>) -> Result<u32, UnitError> {
    let mut pending = stop;
    loop {
        if let Wait::Exited(status) = unit.wait(pending.map(|_| STOP_POLL))? {
            return Ok(status);
        }
        if let Some(signal) = pending
            && signal.wait(Duration::ZERO)?
        {
            unit.request_stop()?;
            pending = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use superloop_cli_common::platform::unit::{INHERITED_ENV, STOP_EVENT_ENV};

    use super::passed_on;

    /// ´test:unit:windows-program-start-drops-what-names-the-callers-objects´
    #[test]
    fn windows_program_start_drops_what_names_the_callers_objects() {
        let pair = |name: &str| (OsString::from(name), OsString::from("4"));
        let variables = [
            pair(STOP_EVENT_ENV),
            pair(&INHERITED_ENV.to_lowercase()),
            pair("KEPT"),
            pair(INHERITED_ENV),
        ];
        assert_eq!(passed_on(variables.into_iter()), [pair("KEPT")]);
    }
}
