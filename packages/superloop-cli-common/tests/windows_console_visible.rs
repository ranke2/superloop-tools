//! What a console key and the closing of a console do to a caller and its child.
//!
//! The measuring half is the ignored role test. A person runs its role `caller` from the
//! shell of a visible console, presses Ctrl+C or closes the window, and every process
//! writes what it saw to a file of its own, so that the record outlives the console. The
//! other test runs the same roles on a hidden console with a generated break. It shows that
//! the record works, and it measures neither the key nor a window.
//!
//! The caller and the child take the console signals over, which switches Ctrl+C on. That
//! could hide a process above them that had it switched off. Each of them therefore starts
//! a witness before it does so. A witness takes nothing over: only the default ends it.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`windows_console_visible_role`] |  | — |
//! | [`windows_console_visible_records_a_generated_break`] |  | — |

#![cfg(windows)]

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{IsTerminal as _, Write as _, stderr, stdin, stdout};
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use superloop_cli_common::platform::console::{ConsoleStop, StopReason, hold_console_signals};
use superloop_cli_common::platform::process::{ProcessState, exit_with_code, process_identity};
use superloop_cli_common::platform::unit::{
    ConsoleGroup, INHERITED_ENV, Limits, Priority, STOP_EVENT_ENV, StartOptions, StartRecord,
    StopRequest, Stream, Unit, Wait, spawn, spawn_with_options,
};

const ROLE_ENV: &str = "SUPERLOOP_CONSOLE_VISIBLE_ROLE";
/// Existing folder that takes one file for each role.
const REPORT_ENV: &str = "SUPERLOOP_CONSOLE_VISIBLE_REPORT";
/// Sentence that the caller shows once every process is ready for the key.
const PROMPT_ENV: &str = "SUPERLOOP_CONSOLE_VISIBLE_PROMPT";

/// Time that a person has for the key or the window.
const PERSON: Duration = Duration::from_secs(600);
const PATIENCE: Duration = Duration::from_secs(30);
/// Time in which a second delivery of the same key would arrive.
const DELIVERY: Duration = Duration::from_millis(500);
const CLEANUP: Duration = Duration::from_secs(1);
/// The child's own code, which no default of the host produces.
const CHILD_CODE: u32 = 23;

type Outcome = Result<(), Box<dyn Error>>;

/// The file of one role. A line is with the host once `line` returns, so it stays when the
/// host ends the process.
struct Report(File);

impl Report {
    /// Create the file and name the process by identifier and creation stamp.
    fn open(role: &str) -> Result<Self, Box<dyn Error>> {
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(file_of(role)?)?;
        let mut report = Self(file);
        let id = std::process::id();
        let ProcessState::Live(stamp) = process_identity(id) else {
            return Err("the own process cannot be observed".into());
        };
        report.line(&format!("process {id} {}", stamp.as_raw()))?;
        Ok(report)
    }

    fn line(&mut self, text: &str) -> std::io::Result<()> {
        self.0.write_all(format!("{text}\n").as_bytes())
    }
}

fn file_of(role: &str) -> Result<PathBuf, Box<dyn Error>> {
    let folder = std::env::var_os(REPORT_ENV).ok_or("no report folder")?;
    Ok(Path::new(&folder).join(format!("{role}.txt")))
}

/// Wait until the file holds a line, while the process that writes it lives.
fn await_line(
    file: &Path,
    line: &str,
    mut ended: impl FnMut() -> Result<bool, Box<dyn Error>>,
) -> Outcome {
    let began = Instant::now();
    loop {
        let gone = ended()?;
        // The file is absent until the process has created it.
        let text = std::fs::read_to_string(file).unwrap_or_default();
        if text.lines().any(|found| found == line) {
            return Ok(());
        }
        if gone || began.elapsed() > PATIENCE {
            return Err(format!("no line {line:?}, process ended: {gone}, file: {text:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

const ROLE_ARGUMENTS: [&str; 4] = [
    "windows_console_visible_role",
    "--exact",
    "--ignored",
    "--nocapture",
];

/// Start a witness in the console group of this process, with the state of Ctrl+C that
/// this process was started with.
fn start_witness(role: &str) -> Result<Child, Box<dyn Error>> {
    let program = std::env::current_exe()?;
    let mut witness = Command::new(program)
        .args(ROLE_ARGUMENTS)
        .env(ROLE_ENV, role)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let ready = await_line(&file_of(role)?, "ready", || {
        Ok(witness.try_wait()?.is_some())
    });
    if ready.is_err() {
        end_witness(&mut witness)?;
    }
    ready.map(|()| witness)
}

/// A witness that has ended by itself refuses the end, which is as good.
fn end_witness(witness: &mut Child) -> std::io::Result<()> {
    drop(witness.kill());
    witness.wait().map(drop)
}

/// Record the code by which the witness ended, or that the event did not end it.
fn record_witness(report: &mut Report, witness: &mut Child) -> Outcome {
    let began = Instant::now();
    let code = loop {
        if let Some(status) = witness.try_wait()? {
            break status.code();
        }
        if began.elapsed() > PATIENCE {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if let Some(code) = code {
        report.line(&format!("witness-ended {:08x}", code.cast_unsigned()))?;
    } else {
        report.line("witness-unmoved")?;
        end_witness(witness)?;
    }
    Ok(())
}

fn start_record(role: &str, [stdin, stdout, stderr]: [Stream; 3]) -> std::io::Result<StartRecord> {
    let own = [ROLE_ENV, STOP_EVENT_ENV, INHERITED_ENV];
    let kept = std::env::vars_os()
        .filter(|(name, _)| !own.iter().any(|own| name.eq_ignore_ascii_case(own)));
    Ok(StartRecord {
        program: std::env::current_exe()?,
        arguments: ROLE_ARGUMENTS.map(Into::into).into(),
        environment: kept.chain([(ROLE_ENV.into(), role.into())]).collect(),
        directory: std::env::current_dir()?,
        inherited: Vec::new(),
        stdin,
        stdout,
        stderr,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
}

fn own_stream(stream: &impl AsHandle) -> std::io::Result<Stream> {
    let own = stream.as_handle().try_clone_to_owned()?;
    Ok(Stream::Handle(own))
}

/// The process that a shell starts, and that waits for its child.
fn caller(report: &mut Report) -> Outcome {
    let terminals = [
        stdin().is_terminal(),
        stdout().is_terminal(),
        stderr().is_terminal(),
    ];
    report.line(&format!("terminals {terminals:?}"))?;
    let mut witness = start_witness("caller-witness")?;
    let observed = call(report, &mut witness);
    if observed.is_err() {
        end_witness(&mut witness)?;
    }
    observed
}

fn call(report: &mut Report, witness: &mut Child) -> Outcome {
    let options = StartOptions {
        console: ConsoleGroup::Caller(hold_console_signals()?),
        ..StartOptions::default()
    };
    let streams = [
        own_stream(&stdin())?,
        own_stream(&stdout())?,
        own_stream(&stderr())?,
    ];
    let unit = spawn_with_options(start_record("child", streams)?, options)?;
    await_line(&file_of("child")?, "ready", || {
        Ok(unit.wait(Some(Duration::ZERO))? != Wait::DeadlineReached)
    })?;
    report.line("ready")?;
    if let Some(prompt) = std::env::var_os(PROMPT_ENV) {
        writeln!(stdout(), "\n{}\n", prompt.display())?;
    }
    match unit.wait(Some(PERSON))? {
        Wait::Exited(code) => report.line(&format!("child-ended {code}"))?,
        Wait::DeadlineReached => report.line("child-unmoved")?,
    }
    record_witness(report, witness)?;
    let left = unit.process_ids()?.len();
    report.line(&format!("left-in-unit {left}"))?;
    if !unit.end(1, PATIENCE)? {
        return Err("a process of the unit outlived its forced end".into());
    }
    report.line("outlived")?;
    Ok(())
}

/// The program that the caller waits for. It records every event that reaches it.
///
/// Between two values an event meets the default, so it ends the process and shows in the
/// code that the caller records. A repetition that arrives before the first value is
/// dropped is not seen.
fn child(report: &mut Report) -> Outcome {
    let mut witness = start_witness("child-witness")?;
    let stop = ConsoleStop::install()?;
    report.line("ready")?;
    let Some(reason) = stop.wait(PERSON)? else {
        report.line("no-event")?;
        return end_witness(&mut witness).map_err(Into::into);
    };
    report.line(&format!("event {reason:?}"))?;
    if reason == StopReason::Close {
        // The host ends the process after the drop. The cleanup shows that it waits so long.
        std::thread::sleep(CLEANUP);
        report.line("clean")?;
        drop(stop);
        std::thread::sleep(PATIENCE);
        report.line("outlived")?;
        return Ok(());
    }
    drop(stop);
    let stop = ConsoleStop::install()?;
    record_witness(report, &mut witness)?;
    if let Some(reason) = stop.wait(DELIVERY)? {
        report.line(&format!("event {reason:?}"))?;
    }
    report.line("clean")?;
    exit_with_code(CHILD_CODE)
}

/// Give the caller a console that nobody sees and send its group a break. A unit always has
/// a console for its first process, and this role is one; the caller shares it.
fn host(report: &mut Report) -> Outcome {
    let quiet = [Stream::Null, Stream::Null, Stream::Null];
    let unit = spawn(start_record("caller", quiet)?)?;
    await_line(&file_of("caller")?, "ready", || {
        Ok(unit.wait(Some(Duration::ZERO))? != Wait::DeadlineReached)
    })?;
    let request = unit.request_stop()?;
    if request != StopRequest::ConsoleBreakOnly {
        return Err(format!("the break has no path: {request:?}").into());
    }
    let ended = unit.wait(Some(PATIENCE))?;
    report.line(&format!("caller {ended:?}"))?;
    Ok(())
}

/// One process of the measurement. Without a role it does nothing.
///
/// ´test:integration:windows-console-visible-role´
#[test]
#[ignore = "a person starts it from a visible console, and the other test as its child process"]
fn windows_console_visible_role() {
    let Some(role) = std::env::var_os(ROLE_ENV) else {
        return;
    };
    let role = role.to_str().expect("role");
    let mut report = Report::open(role).expect("report");
    let outcome = match role {
        "caller" => caller(&mut report),
        "child" => child(&mut report),
        "host" => host(&mut report),
        "caller-witness" | "child-witness" => {
            report.line("ready").expect("report");
            std::thread::sleep(PERSON);
            Ok(())
        }
        unknown => panic!("unknown role {unknown}"),
    };
    if let Err(error) = outcome {
        // The console can be gone before anybody has read it there.
        report.line(&format!("failed {error}")).expect("report");
        panic!("{role}: {error}");
    }
}

/// The lines of a role after the one that names its process, which has ended.
fn recorded(folder: &Path, role: &str) -> Vec<String> {
    let text = std::fs::read_to_string(folder.join(format!("{role}.txt"))).expect("record");
    let mut lines = text.lines().map(String::from);
    let process = lines.next().expect("process line");
    let words: Vec<_> = process.split(' ').collect();
    let id = words[1].parse().expect("identifier");
    // Another process can have taken the identifier, and only its stamp tells them apart.
    if let ProcessState::Live(stamp) = process_identity(id) {
        assert_ne!(stamp.as_raw().to_string(), words[2], "{role} is left");
    }
    lines.collect()
}

fn run_host(folder: &Path) -> Unit {
    let quiet = [Stream::Null, Stream::Null, Stream::Null];
    let mut record = start_record("host", quiet).expect("record");
    record
        .environment
        .retain(|(name, _)| !name.eq_ignore_ascii_case(REPORT_ENV));
    record.environment.push((REPORT_ENV.into(), folder.into()));
    spawn(record).expect("start")
}

/// The caller outlives a break that ends both witnesses, reports the child's own code and
/// leaves no process.
///
/// ´test:integration:windows-console-visible-records-a-generated-break´
#[test]
fn windows_console_visible_records_a_generated_break() {
    let folder = tempfile::tempdir().expect("report folder");
    let unit = run_host(folder.path());
    let ended = unit.wait(Some(PATIENCE * 4)).expect("wait");
    assert!(unit.end(1, PATIENCE).expect("end"));
    let roles = ["host", "caller", "caller-witness", "child", "child-witness"];
    let [host, caller, caller_witness, child, child_witness] =
        roles.map(|role| recorded(folder.path(), role));
    assert_eq!(ended, Wait::Exited(0), "{host:?} {caller:?} {child:?}");
    assert_eq!(host, ["caller Exited(0)"]);
    // The default of the host ends a program with this code.
    let by_default = "witness-ended c000013a";
    assert_eq!(
        caller,
        [
            "terminals [false, false, false]",
            "ready",
            &format!("child-ended {CHILD_CODE}"),
            by_default,
            "left-in-unit 0",
            "outlived",
        ]
    );
    assert_eq!(child, ["ready", "event Break", by_default, "clean"]);
    assert_eq!(caller_witness, ["ready"]);
    assert_eq!(child_witness, ["ready"]);
}
