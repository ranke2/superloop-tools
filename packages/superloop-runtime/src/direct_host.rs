//! `run-host` as a supervised child, because Windows cannot replace the calling
//! process with the agent.
//!
//! The agent is the first process of a kill unit that this process holds. The unit
//! ends with this process, so an agent never outlives a killed runtime.

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use superloop_cli_common::host_priority::{self, ChainRole};
use superloop_cli_common::platform::process;
use superloop_cli_common::platform::unit::{
    self, Limits, STOP_EVENT_ENV, StartRecord, StopSignal, Stream, Unit, UnitError, Wait,
};

type Result<T> = std::result::Result<T, String>;

/// Pause between two looks at the stop event. The delay of a request can be longer,
/// because this process waits in its lowered class for processor time.
const STOP_POLL: Duration = Duration::from_millis(100);

/// Niceness that stands for the lowest class that `host_priority` requests.
const LOWEST_NICENESS: i32 = 10;

/// Run the agent with the caller's arguments, streams, directory and environment,
/// and return its exit status. A status above 255 ends this process instead.
pub fn run(args: &[OsString]) -> Result<ExitCode> {
    let program = agent()?;
    if io::stdin().is_terminal() || io::stdout().is_terminal() || io::stderr().is_terminal() {
        return Err(
            "host-unsupported: run-host requires redirected standard streams, because a console interrupt would end the runtime before its agent"
                .into(),
        );
    }
    let stop = StopSignal::from_environment()
        .map_err(|error| format!("inherited stop event: {}", detail(&error)))?;
    lower_priority();
    let record = StartRecord {
        program: program.clone(),
        arguments: args.to_vec(),
        // The unit gives the agent an event of its own under this name.
        environment: env::vars_os()
            .filter(|(name, _)| !name.eq_ignore_ascii_case(STOP_EVENT_ENV))
            .collect(),
        directory: env::current_dir().map_err(|error| format!("current directory: {error}"))?,
        inherited: Vec::new(),
        stdin: inherited(&io::stdin())?,
        stdout: inherited(&io::stdout())?,
        stderr: inherited(&io::stderr())?,
        priority: process::priority()
            .map_err(|error| format!("host priority: {}", detail(&error)))?,
        limits: Limits::default(),
        stop_event: stop.is_some(),
        name: None,
    };
    let unit = unit::spawn(record).map_err(|error| match error {
        UnitError::ProgramRejected(reason) => format!(
            "host-unsupported: run-host requires an executable image at an absolute path in CODEX_REAL_BIN; {reason}"
        ),
        // The host refuses to open a directory with the same error as a protected file.
        UnitError::Denied if program.is_dir() => format!(
            "host-unsupported: run-host requires an executable image at an absolute path in CODEX_REAL_BIN; {} is a directory",
            program.display()
        ),
        UnitError::Quoting(reason) => format!(
            "host-unsupported: run-host requires a faithful command line and environment; {reason}"
        ),
        error => format!("runtime exec {}: {}", program.display(), detail(&error)),
    })?;
    let status = wait(&unit, stop.as_ref())
        .map_err(|error| format!("runtime wait {}: {}", program.display(), detail(&error)))?;
    // The end of the process drops no value, so the unit ends its processes here.
    drop(unit);
    Ok(exit_code(status))
}

/// The agent program. Unlike on Unix no installed location is assumed.
fn agent() -> Result<PathBuf> {
    match env::var_os("CODEX_REAL_BIN") {
        Some(value) if value.is_empty() => Err("CODEX_REAL_BIN is empty".into()),
        Some(value) => Ok(value.into()),
        None => {
            Err("host-unsupported: run-host requires the agent program in CODEX_REAL_BIN".into())
        }
    }
}

/// Adopt the driver's priority or enter the host chain. The agent inherits the
/// marker by the environment and the class by the start record.
fn lower_priority() {
    let raw = env::var_os("SUPERLOOP_NICE_TARGET");
    let carried = raw
        .as_ref()
        .and_then(|value| value.to_str()?.parse::<i32>().ok())
        .filter(|target| (-20..=19).contains(target));
    if raw.is_some() && carried.is_none() {
        drop(writeln!(
            io::stderr().lock(),
            "host priority: invalid carried niceness target; using inherited chain"
        ));
    }
    if let Some(target) = carried {
        if let Err(error) = host_priority::adopt_niceness(target) {
            drop(writeln!(
                io::stderr().lock(),
                "host priority: could not adopt driver niceness {target}: {error}; continuing"
            ));
            // No class stands for a value above 10. The lowest class is still nearer
            // to the request than the class of the caller.
            if target > LOWEST_NICENESS
                && let Err(error) = host_priority::adopt_niceness(LOWEST_NICENESS)
            {
                drop(writeln!(
                    io::stderr().lock(),
                    "host priority: could not lower the priority class: {error}; continuing"
                ));
            }
        }
    } else {
        // SAFETY: execution reaches this point before starting threads or children.
        #[allow(unsafe_code)]
        unsafe {
            host_priority::apply(None, ChainRole::Descendant, &mut io::stderr().lock());
        }
    }
}

/// Pass one of this process's standard streams on. A stream that the caller left
/// out becomes the null device.
fn inherited(stream: &(impl AsHandle + AsRawHandle)) -> Result<Stream> {
    let raw = stream.as_raw_handle();
    // The invalid value also names the process itself, so it is never duplicated.
    if raw.is_null() || raw.addr() == usize::MAX {
        return Ok(Stream::Null);
    }
    stream
        .as_handle()
        .try_clone_to_owned()
        .map(Stream::Handle)
        .map_err(|error| format!("standard stream: {error}"))
}

/// Wait for the agent and pass a stop request on once.
fn wait(unit: &Unit, stop: Option<&StopSignal>) -> std::result::Result<u32, UnitError> {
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

/// Carry the agent's status. `ExitCode` holds eight bits and a shortened status could
/// read as success, so this process ends at once with a wider one. Its own messages go
/// to the unbuffered standard error and are written by then.
fn exit_code(status: u32) -> ExitCode {
    u8::try_from(status).map_or_else(|_| process::exit_with_code(status), ExitCode::from)
}

/// The error with the host's reason, which its own text leaves to the source.
fn detail(error: &dyn Error) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}"))
}
