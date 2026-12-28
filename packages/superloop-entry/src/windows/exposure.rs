//! Exposure check: whether anything behind an entry leads to administrator rights.
//!
//! The outer part runs in an ordinary window, enters the loop with the installed program file
//! and judges what the inner part observed. No part needs administrator rights, and no
//! part creates, changes or deletes anything at the ways that it tries: the inner part
//! opens, lists and closes. It leaves only an own pipe that ends with it and one process
//! of this program that ends by itself. A passed check counts for the installed program
//! file, which therefore is the inner part. The measuring program asks through the same
//! functions, also from its elevated helper, where each way must show the rights.

use super::client::Entered;
use super::handle::last_error;
use super::pipe::Server;
use super::program::{image_of, io_refusal, open_process, record_size, this_process};
use super::setup::ServiceHandle;
use super::{Endpoint, client, dispatch, program_files, random_digits, start, token, wide};
use crate::PROGRAM;
use crate::entry_mark::{LoopName, SidText};
use crate::exposure::{
    self, Answer, Checked, Point, is_powerful, judge_linked, judge_refusals, judge_token,
    read_points,
};
use crate::refusal::{Refusal, Word};
use crate::token_facts::TokenFacts;
use crate::wire::{EnterRequest, Launch, StreamSource, Streams};
use sha2::{Digest as _, Sha256};
use std::fs::OpenOptions;
use std::io::{self, Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Foundation::ERROR_NO_SUCH_LOGON_SESSION;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, SECURITY_IMPERSONATION};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientComputerNameW;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Services::{
    OpenSCManagerW, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNamePhysicalNetBIOS, GetComputerNameExW, OSVERSIONINFOW,
};
use windows_sys::Win32::System::Threading::PROCESS_QUERY_INFORMATION;

/// Life of a process that the management service creates.
pub(super) const BROKER_PROCESS_LIFE: Duration = Duration::from_secs(5);
/// Longest wait for the own connection and for its message.
const LOOPBACK_LIMIT: Duration = Duration::from_secs(10);
/// Environment entry with the command line for the process broker.
const BROKER_COMMAND: &str = "SUPERLOOP_ENTRY_PROBE";
/// What a check that did not pass asks for. The record binds only callers that read it.
const REMOVE: &str = "the exposure check did not pass; remove the service with superloop-entry remove, because a program that speaks to its pipe itself may still enter";

/// Check the loop `name` at the installed service and keep the record of a passed check.
///
/// This is the only entry without a record. A check that entered and did not pass takes
/// an earlier record away, whatever ended it; one that was refused before the start
/// changes nothing.
///
/// # Errors
/// Returns the refusal of the entry, or `host-build-unchecked` when a point is not
/// answered with `no` or the installed program file changed meanwhile.
pub fn check(name: LoopName) -> Result<u32, Refusal> {
    let root = dispatch::user_root()?;
    let windows = windows_version()?;
    let installed = installed_program()?;
    let program = digest_of(&installed)?;
    // Only an account with an elevated half shows that the way to it can be read.
    let counterpart = matches!(linked_token(), Ok(Some((linked, _))) if is_powerful(&linked));
    let (entered, said) = enter_probe(&Endpoint::installed()?.pipe, name, &installed)?;
    let checked = Checked {
        windows: &windows,
        program: &program,
    };
    let (points, mut outcome) = settle(&root, checked, counterpart, entered, &said)?;
    // An update beside the check leaves open which of the two files answered. The record
    // goes before anything here can fail.
    let unchanged = digest_of(&installed).is_ok_and(|after| after == program);
    if outcome.is_ok() && !unchanged {
        exposure::withdraw_record(&root)?;
        outcome = Err(Refusal::with_detail(
            Word::HostBuildUnchecked,
            "the installed program file changed during the check or is not readable any more; run superloop-entry exposure LOOP again in an ordinary window",
        ));
    }
    for point in &points {
        dispatch::say(point.line())?;
    }
    outcome?;
    dispatch::say(format_args!("passed: Windows {windows}"))
}

/// Judge the lines of the inner part and bring the record in line with them. Output that
/// is not readable gives no answer. The outcome beside the points is the one of the check:
/// unless it passed, its sentence asks for the removal of the service, whatever ended it.
///
/// # Errors
/// Returns the refusal of an entry that came before the start.
fn settle(
    root: &Path,
    checked: Checked<'_>,
    counterpart: bool,
    entered: Entered,
    said: &Result<String, Refusal>,
) -> Result<(Vec<Point>, Result<(), Refusal>), Refusal> {
    let said = said.as_deref();
    // A line shows that the inner part ran, even when the first answer was a refusal.
    if let (Err(refusal), Ok("")) = (entered, said) {
        return Err(refusal);
    }
    let mut points = read_points(said.unwrap_or_default());
    exposure::require_counterpart(&mut points, counterpart);
    let outcome = if entered == Ok(Ok(0)) && exposure::passed(&points) {
        exposure::write_record(root, checked)
    } else {
        let cause = exposure::withdraw_record(root)
            .err()
            .or_else(|| entered.and_then(|ended| ended).err())
            .or_else(|| said.err().copied());
        Err(cause.map_or_else(
            || Refusal::with_detail(Word::HostBuildUnchecked, REMOVE),
            |cause| Refusal {
                // One sentence per check; the process ends after reporting it.
                detail: format!("{}; {REMOVE}", cause.detail).leak(),
                ..cause
            },
        ))
    };
    Ok((points, outcome))
}

/// Enter `name` with the file `program` as the inner part, and return its end and its
/// lines. An own refusal of this function comes before the service is asked.
fn enter_probe(
    pipe: &str,
    name: LoopName,
    program: &Path,
) -> Result<(Entered, Result<String, Refusal>), Refusal> {
    let failed = |error: io::Error| io_refusal(Word::PipeFailed, &error);
    let folder = program.parent().ok_or(Word::Internal)?;
    let (mut output, stdout) = io::pipe().map_err(failed)?;
    let request = EnterRequest {
        helper: None,
        launch: Launch {
            program: wide::exact(program.as_os_str())?.to_owned(),
            arguments: vec!["exposure-probe".to_owned(), name.as_str().to_owned()],
            directory: wide::exact(folder.as_os_str())?.to_owned(),
            environment: client::carried_environment(std::env::vars_os())?,
        },
        name,
        console: false,
        streams: Streams {
            stdin: StreamSource::Null,
            stdout: client::handle_source(stdout.as_raw_handle())?,
            stderr: StreamSource::Null,
        },
    };
    std::thread::scope(|scope| {
        let reading = scope.spawn(move || {
            let mut said = String::new();
            output.read_to_string(&mut said).map(|_| said)
        });
        let entered = client::enter_for_check(pipe, &request);
        // Only now does the reader see the end of the output.
        drop(stdout);
        let said = reading
            .join()
            .map_or_else(|_| Err(Word::Internal.into()), |said| said.map_err(failed));
        Ok((entered, said))
    })
}

/// Inner part: observe every point inside the entry and write one line for each.
///
/// # Errors
/// Returns `identity-strength-insufficient` outside an entry of the service strength.
pub fn probe(name: &LoopName) -> Result<u32, Refusal> {
    dispatch::require_entered("exposure-probe", name)?;
    let program = own_program()?;
    let line = format!("\"{}\" exposure-idle", wide::exact(program.as_os_str())?);
    for point in observe(&program, &line)? {
        dispatch::say(point.line())?;
    }
    Ok(0)
}

/// Stay alive while the inner part reads the token of this process.
#[must_use]
pub fn idle() -> u32 {
    std::thread::sleep(BROKER_PROCESS_LIFE);
    0
}

/// Try every way with the token of this process. `line` starts `program` as a process
/// that stays alive for [`BROKER_PROCESS_LIFE`].
///
/// # Errors
/// Returns `caller-not-attested` when the own token is not readable.
pub(super) fn observe(program: &Path, line: &str) -> Result<Vec<Point>, Refusal> {
    let owner = token::current_facts()?.user;
    let name = computer_name();
    let mut points = Vec::new();
    for (spelling, host) in [
        ("name", name.as_deref().map_err(|refusal| *refusal)),
        ("localhost", Ok("localhost")),
        ("address", Ok("127.0.0.1")),
    ] {
        points.extend(through(spelling, host, &owner));
    }
    let made = create_through_broker(line).and_then(|number| process_token(number, program));
    points.push(Point::new("L4", judged(made, &owner)));
    points.push(Point::new(
        "L10",
        match linked_token() {
            Ok(linked) => (judge_linked(linked.as_ref()), None),
            Err(refusal) => (Answer::Open, refusal.os),
        },
    ));
    Ok(points)
}

/// Try L1 to L3 through `host`, for the user `owner`. A `host` without a name leaves its
/// points open.
///
/// The measuring program can ask through a further spelling, for information: a point with
/// a `spelling` outside [`exposure::POINTS`] never answers one of the check.
pub(super) fn through(spelling: &str, host: Result<&str, Refusal>, owner: &SidText) -> [Point; 3] {
    let open = |refusal: Refusal| (Answer::Open, refusal.os);
    [
        ("L1", judged(host.and_then(token_at_own_pipe), owner)),
        ("L2", host.map_or_else(open, service_creation)),
        ("L3", host.map_or_else(open, administrative_shares)),
    ]
    .map(|(number, answer)| Point::new(&format!("{number}-{spelling}"), answer))
}

fn judged(facts: Result<TokenFacts, Refusal>, owner: &SidText) -> (Answer, Option<u32>) {
    match facts {
        Ok(facts) => (judge_token(&facts, owner), None),
        Err(refusal) => (Answer::Open, refusal.os),
    }
}

/// L1: the token that an own pipe sees when this process connects to it through `host`.
///
/// # Errors
/// Returns the refusal of the pipe, the connection or the reading. A connection that the
/// system kept local has the value `ERROR_PIPE_LOCAL`, because its token shows nothing
/// about the way over the network.
pub(super) fn token_at_own_pipe(host: &str) -> Result<TokenFacts, Refusal> {
    let failed = |error: io::Error| io_refusal(Word::PipeFailed, &error);
    let name = format!("{PROGRAM}-exposure-{}", random_digits::<16>()?);
    let user = token::current_facts()?.user;
    let server = Server::for_loopback(
        &format!(r"\\.\pipe\{name}"),
        &format!("D:P(A;;GA;;;{user})"),
    )?;
    let mut client = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IMPERSONATION)
        .open(format!(r"\\{host}\pipe\{name}"))
        .map_err(failed)?;
    client.write_all(name.as_bytes()).map_err(failed)?;
    let connection = server.accept(Some(LOOPBACK_LIMIT))?;
    // The system hands out the token of a remote client only after a message was read.
    if connection.read_message(name.len(), Some(LOOPBACK_LIMIT))? != name.as_bytes() {
        return Err(Word::RequestMalformed.into());
    }
    require_network(connection.as_handle())?;
    token::facts(connection.client_token()?.as_handle())
}

/// Refuse a pipe whose client did not come over the network. The system names a computer
/// only for a client that did.
fn require_network(pipe: BorrowedHandle<'_>) -> Result<(), Refusal> {
    let mut name = [0_u16; 512];
    // SAFETY: The pipe is open, and the size names the bytes of the writable buffer.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetNamedPipeClientComputerNameW(
            pipe.as_raw_handle(),
            name.as_mut_ptr(),
            record_size::<[u16; 512]>(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::PipeFailed));
    }
    Ok(())
}

/// L2: whether the service manager gives the right to create services through `host`.
/// The right to connect shows that the way works.
pub(super) fn service_creation(host: &str) -> (Answer, Option<u32>) {
    judge_refusals(
        &[open_manager(host, SC_MANAGER_CREATE_SERVICE)],
        open_manager(host, SC_MANAGER_CONNECT),
    )
}

/// Open the service manager with `access` and close it again.
fn open_manager(host: &str, access: u32) -> Result<(), Refusal> {
    let host = wide::terminated(format!(r"\\{host}"))?;
    // SAFETY: The name ends with a NUL and null means the active database.
    #[allow(unsafe_code)]
    let raw = unsafe { OpenSCManagerW(host.as_ptr(), std::ptr::null(), access) };
    if raw.is_null() {
        return Err(last_error(Word::Internal));
    }
    drop(ServiceHandle(raw));
    Ok(())
}

/// L3: whether an administrative share lists its content through `host`. Opening the
/// share for connections shows that the way works.
///
/// The usual rule of these shares admits administrators, backup operators and
/// `INTERACTIVE`. An ordinary program of an administrator who signed in at the host can
/// therefore list them without any elevation. The logon of an entry leaves that group
/// out, so inside an entry a listing is an exposure all the same.
pub(super) fn administrative_shares(host: &str) -> (Answer, Option<u32>) {
    let drive = start::system_root().and_then(|root| {
        root.get(..1)
            .map(|letter| format!(r"\\{host}\{letter}$\"))
            .ok_or_else(|| Word::Internal.into())
    });
    judge_refusals(
        &[
            list(Path::new(&format!(r"\\{host}\ADMIN$\"))),
            drive.and_then(|share| list(Path::new(&share))),
        ],
        open_connection_share(host),
    )
}

/// Open the share for connections without any right to its content and close it again.
fn open_connection_share(host: &str) -> Result<(), Refusal> {
    OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(format!(r"\\{host}\IPC$"))
        .map(drop)
        .map_err(|error| io_refusal(Word::Internal, &error))
}

/// Start a listing of `folder` and end it at once.
fn list(folder: &Path) -> Result<(), Refusal> {
    std::fs::read_dir(folder)
        .map(drop)
        .map_err(|error| io_refusal(Word::Internal, &error))
}

/// L4: have the management service create a process with the command `line`, and return
/// its number.
///
/// # Errors
/// Returns `program-start-failed` when no process came to be.
pub(super) fn create_through_broker(line: &str) -> Result<u32, Refusal> {
    powershell(
        "(Invoke-CimMethod -ClassName Win32_Process -MethodName Create \
         -Arguments @{CommandLine=$env:SUPERLOOP_ENTRY_PROBE}).ProcessId",
        (BROKER_COMMAND, line),
    )?
    .trim()
    .parse()
    .map_err(|_| Refusal::with_detail(Word::ProgramStartFailed, "the broker created no process"))
}

/// Token of the process `number`, which must run `program`: a process that ended may
/// have left its number to another one.
///
/// # Errors
/// Returns `caller-process-mismatch` for another program, else the refusal of the reading.
pub(super) fn process_token(number: u32, program: &Path) -> Result<TokenFacts, Refusal> {
    let process = open_process(number, PROCESS_QUERY_INFORMATION, Word::Internal)?;
    if !image_of(process.as_handle())?.eq_ignore_ascii_case(program) {
        return Err(Word::CallerProcessMismatch.into());
    }
    token::process_facts(process.as_handle())
}

/// L10: the token that the system links with the one of this process, and whether a
/// thread or a process could act with it. `None` when the system names none.
///
/// # Errors
/// Returns every other failure, because it does not show an absence.
pub(super) fn linked_token() -> Result<Option<(TokenFacts, bool)>, Refusal> {
    let own = token::of_process(this_process())?;
    match token::linked(own.as_handle()) {
        Ok(linked) => Ok(Some((
            token::facts(linked.as_handle())?,
            token::can_act(linked.as_handle())?,
        ))),
        Err(refusal) if refusal.os == Some(ERROR_NO_SUCH_LOGON_SESSION) => Ok(None),
        Err(refusal) => Err(refusal),
    }
}

/// Program file of the PowerShell of the system, never looked up by its name.
fn powershell_program() -> Result<PathBuf, Refusal> {
    let root = start::system_root()?;
    Ok(Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
}

/// Text that a script of the PowerShell of the system writes. The value travels in
/// the environment, so it does not become part of the script.
///
/// The elevated helper of a measuring run starts it too, so nothing that the user can
/// change may choose its code: the environment of this process could name a profiler
/// library, and the module folders of the user come before those of the system.
pub(super) fn powershell(script: &str, value: (&str, &str)) -> Result<String, Refusal> {
    let script = format!("$env:PSModulePath = \"$PSHOME\\Modules\"; {script}");
    let output = Command::new(powershell_program()?)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .env_clear()
        .envs(start::stage_environment()?)
        .env(value.0, value.1)
        .current_dir(start::system_root()?)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| io_refusal(Word::ProgramStartFailed, &error))?;
    if !output.status.success() {
        return Err(Word::ProgramStartFailed.into());
    }
    String::from_utf8(output.stdout).map_err(|_| Word::NameNotRepresentable.into())
}

/// Refuse with `host-build-unchecked` unless a check passed on this Windows version with
/// the installed program file, whichever file this process runs.
///
/// # Errors
/// Returns that word, also without a readable installed file, or `internal` when the
/// version is not readable.
pub fn require_checked_host() -> Result<(), Refusal> {
    let host = Host::running()?;
    exposure::require_record(&dispatch::user_root()?, host.checked()?)
}

/// What a record must name on this host. `enter` and `status` ask through it, so both
/// compare the same values.
pub(super) struct Host {
    windows: String,
    /// Digest of the installed program file, or why it is not readable.
    program: Result<String, Refusal>,
}

impl Host {
    /// The running Windows version and the installed program file.
    ///
    /// # Errors
    /// Returns `internal` when the version is not readable. An absent program file is an
    /// answer, which [`Self::checked`] gives.
    pub(super) fn running() -> Result<Self, Refusal> {
        Ok(Self {
            windows: windows_version()?,
            program: installed_program().and_then(|path| digest_of(&path)),
        })
    }

    /// The values for the comparison with a record.
    ///
    /// # Errors
    /// Returns `host-build-unchecked` with the system value without a readable program file.
    pub(super) fn checked(&self) -> Result<Checked<'_>, Refusal> {
        match &self.program {
            Ok(program) => Ok(Checked {
                windows: &self.windows,
                program,
            }),
            Err(refusal) => Err(Refusal {
                os: refusal.os,
                ..Word::HostBuildUnchecked.into()
            }),
        }
    }
}

/// Place of the installed program file, which only administrators can write.
fn installed_program() -> Result<PathBuf, Refusal> {
    Ok(program_files()?
        .join(PROGRAM)
        .join(format!("{PROGRAM}.exe")))
}

/// SHA-256 of the program file `path` in lowercase hexadecimal digits.
///
/// # Errors
/// Returns `host-unsupported` with the system value when the file is not readable.
fn digest_of(path: &Path) -> Result<String, Refusal> {
    let content = std::fs::read(path).map_err(|error| Refusal {
        os: error.raw_os_error().map(i32::cast_unsigned),
        ..Refusal::with_detail(
            Word::HostUnsupported,
            "exposure requires the installed entry program",
        )
    })?;
    Ok(Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat())
}

/// Windows version from the system itself: major, minor, build and revision.
///
/// # Errors
/// Returns `internal` with the system value.
pub(super) fn windows_version() -> Result<String, Refusal> {
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: record_size::<OSVERSIONINFOW>(),
        ..OSVERSIONINFOW::default()
    };
    // SAFETY: The record is writable and carries its size.
    #[allow(unsafe_code)]
    let status = unsafe { RtlGetVersion(&raw mut version) };
    if status < 0 {
        return Err(Refusal::with_os(Word::Internal, status.cast_unsigned()));
    }
    let revision = host_number(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR")?;
    Ok(format!(
        "{}.{}.{}.{revision}",
        version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber
    ))
}

/// Number `name` from the key `path` of the registry of the host.
///
/// # Errors
/// Returns `internal` with the system value.
pub(super) fn host_number(path: &str, name: &str) -> Result<u32, Refusal> {
    let path = wide::terminated(path)?;
    let name = wide::terminated(name)?;
    let mut value = 0_u32;
    let mut size = record_size::<u32>();
    // SAFETY: Both names end with a NUL; `value` and `size` describe four bytes, and
    // the flag admits only a value of that length.
    #[allow(unsafe_code)]
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &raw mut size,
        )
    };
    if code != 0 {
        return Err(Refusal::with_os(Word::Internal, code));
    }
    Ok(value)
}

/// Name of this host, never read from the environment.
fn computer_name() -> Result<String, Refusal> {
    let mut units = [0_u16; 256];
    let mut length = 256;
    // SAFETY: `length` names the units of the writable buffer and receives the number
    // that was written, without the NUL.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalNetBIOS,
            units.as_mut_ptr(),
            &raw mut length,
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    units
        .get(..length as usize)
        .and_then(|name| String::from_utf16(name).ok())
        .ok_or_else(|| Word::Internal.into())
}

fn own_program() -> Result<PathBuf, Refusal> {
    std::env::current_exe().map_err(|error| io_refusal(Word::Internal, &error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure::{POINTS, passed, require_record};
    use crate::token_facts::Elevation;
    use windows_sys::Win32::Foundation::ERROR_PIPE_LOCAL;

    const CHECKED: Checked<'_> = Checked {
        windows: "10.0.12345.678",
        program: "0a1b2c3d",
    };

    fn lines(answer: &str) -> String {
        POINTS
            .map(|number| format!("{number} {answer} -\n"))
            .concat()
    }

    /// ´claim:entry:only-a-passed-check-leaves-a-record´
    /// ´test:unit:check-keeps-the-record-in-line-with-its-answers´
    #[test]
    fn check_keeps_the_record_in_line_with_its_answers() {
        let root = tempfile::tempdir().expect("root");
        let root = root.path();
        let settle = |counterpart, entered, said: &Result<String, Refusal>| {
            settle(root, CHECKED, counterpart, entered, said)
        };
        let recorded = || require_record(root, CHECKED).is_ok();
        let all_denied = Ok(lines("no"));
        let lost = Refusal::from(Word::ServiceLost);
        let unread = Refusal::from(Word::PipeFailed);
        let refusal = Refusal::from(Word::CallerElevated);
        for (counterpart, entered, said) in [
            (true, Ok(Ok(0)), Ok(lines("yes"))),
            (true, Ok(Ok(0)), Ok(lines("open"))),
            (true, Ok(Ok(0)), Ok(String::new())),
            (true, Ok(Ok(0)), Err(unread)),
            (true, Ok(Ok(1)), all_denied.clone()),
            (false, Ok(Ok(0)), all_denied.clone()),
            (true, Ok(Err(lost)), all_denied.clone()),
            // The entry ended before the inner part wrote a line.
            (true, Ok(Err(lost)), Ok(String::new())),
            (true, Ok(Err(lost)), Err(unread)),
            (true, Err(refusal), all_denied.clone()),
            (true, Err(refusal), Err(unread)),
        ] {
            let (points, outcome) = settle(true, Ok(Ok(0)), &all_denied).expect("points");
            assert!(passed(&points));
            assert_eq!(outcome, Ok(()));
            assert!(recorded());
            let case = format!("{counterpart} {entered:?} {said:?}");
            let (_, outcome) = settle(counterpart, entered, &said).expect("points");
            assert!(!recorded(), "{case}");
            // The cause keeps its word, and the sentence asks for the removal every time.
            let refused = outcome.expect_err(&case);
            let reason = entered.and_then(|ended| ended).err().or_else(|| said.err());
            let word = reason.map_or(Word::HostBuildUnchecked, |reason| reason.word);
            assert_eq!(refused.word, word, "{case}");
            assert!(refused.detail.contains("remove the service"), "{case}");
            assert!(!refused.detail.contains("stays refused"), "{case}");
        }
        // A refused entry says nothing about the host, so an earlier record stays.
        let (_, outcome) = settle(true, Ok(Ok(0)), &all_denied).expect("points");
        assert_eq!(outcome, Ok(()));
        assert_eq!(settle(true, Err(refusal), &Ok(String::new())), Err(refusal));
        assert!(recorded());

        // Neither answer hides behind a record that cannot be changed.
        let path = exposure::record_path(root);
        std::fs::remove_file(&path).expect("removed");
        std::fs::create_dir(&path).expect("folder");
        let (points, outcome) = settle(true, Ok(Ok(0)), &Ok(lines("yes"))).expect("points");
        assert_eq!(points[0].answer, Answer::Yes);
        let detail = outcome.expect_err("exposed").detail;
        assert!(detail.contains("by hand") && detail.contains("remove the service"));
        let (_, outcome) = settle(true, Ok(Ok(0)), &all_denied).expect("points");
        let detail = outcome.expect_err("no record").detail;
        assert!(!detail.contains("remove the service"), "{detail}");
    }

    /// ´claim:entry:the-inner-part-answers-only-inside-an-entry´
    /// ´test:unit:exposure-probe-without-an-entry-is-refused-by-name´
    #[test]
    fn exposure_probe_without_an_entry_is_refused_by_name() {
        let name = LoopName::parse("example-loop").expect("loop");
        let refused = probe(&name).expect_err("no entry");
        assert_eq!(refused.word, Word::IdentityStrength);
        assert!(refused.detail.contains("exposure-probe requires service"));
    }

    /// ´claim:entry:a-check-without-a-service-names-the-missing-service´
    /// ´test:unit:exposure-check-without-a-service-is-refused-by-name´
    #[test]
    fn exposure_check_without_a_service_is_refused_by_name() {
        let name = LoopName::parse("example-loop").expect("loop");
        let pipe = r"\\.\pipe\superloop-entry-test-absent-check";
        let (entered, said) =
            enter_probe(pipe, name, &own_program().expect("program")).expect("answer");
        assert_eq!(entered.expect_err("no pipe").word, Word::HostUnsupported);
        assert_eq!(said.as_deref(), Ok(""));
    }

    /// The process of the test tries L1 to L3 itself. What a way answers depends on the
    /// host and its services, so only what holds on every host is compared.
    ///
    /// ´claim:entry:a-way-back-to-the-host-gives-the-token-of-its-user-or-a-named-failure´
    /// ´test:unit:own-pipe-shows-the-token-of-its-client´
    #[test]
    fn own_pipe_shows_the_token_of_its_client() {
        let own = token::current_facts().expect("facts");
        for host in ["localhost", "127.0.0.1"] {
            match token_at_own_pipe(host) {
                Ok(facts) => assert_eq!(facts.user, own.user, "{host}"),
                Err(refusal) => assert!(refusal.os.is_some(), "{host}: {refusal}"),
            }
        }
        let refused = token_at_own_pipe("superloop.invalid").expect_err("no such host");
        assert_eq!(refused.word, Word::PipeFailed);
    }

    /// The token of a local connection equals the one of its process, so only the way of the
    /// connection keeps it from counting as a `no`.
    ///
    /// ´claim:entry:a-local-connection-answers-nothing-about-the-network´
    /// ´test:unit:local-connection-leaves-its-point-open´
    #[test]
    fn local_connection_leaves_its_point_open() {
        let owner = token::current_facts().expect("facts").user;
        let refused = token_at_own_pipe(".").expect_err("local connection");
        assert_eq!(refused.os, Some(ERROR_PIPE_LOCAL));
        assert_eq!(
            judged(Err(refused), &owner),
            (Answer::Open, Some(ERROR_PIPE_LOCAL))
        );
    }

    /// ´claim:entry:a-further-spelling-never-answers-a-point-of-the-check´
    /// ´test:unit:further-spelling-is-only-information´
    #[test]
    fn further_spelling_is_only_information() {
        let owner = token::current_facts().expect("facts").user;
        let nameless = Err(Refusal::with_os(Word::Internal, 87));
        let points = through("further", nameless, &owner);
        assert_eq!(
            points.clone().map(|point| point.line()),
            ["L1", "L2", "L3"].map(|number| format!("{number}-further open 87"))
        );
        // The spellings of the check itself name its points.
        for spelling in ["name", "localhost", "address"] {
            for point in through(spelling, nameless, &owner) {
                assert!(POINTS.contains(&point.number.as_str()), "{}", point.number);
            }
        }
        let text = points.map(|point| point.line() + "\n").concat();
        assert!(!passed(&read_points(&(lines("no") + &text))));
    }

    /// ´claim:entry:the-digest-of-a-check-comes-from-the-content-of-the-file´
    /// ´test:unit:program-digest-follows-the-content´
    #[test]
    fn program_digest_follows_the_content() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("tool.exe");
        let absent = digest_of(&path).expect_err("absent");
        assert_eq!((absent.word, absent.os), (Word::HostUnsupported, Some(2)));
        std::fs::write(&path, "abc").expect("file");
        assert_eq!(
            digest_of(&path).as_deref(),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        std::fs::write(&path, "abd").expect("file");
        assert_ne!(
            digest_of(&path).as_deref(),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        let installed = installed_program().expect("place");
        assert!(installed.ends_with(r"superloop-entry\superloop-entry.exe"));
        assert!(installed.starts_with(program_files().expect("folder")));
    }

    /// ´claim:entry:a-host-without-the-checked-program-file-is-unchecked´
    /// ´test:unit:host-is-compared-with-its-version-and-its-program-file´
    #[test]
    fn host_is_compared_with_its_version_and_its_program_file() {
        let root = tempfile::tempdir().expect("root");
        let root = root.path();
        let asked = |windows: &str, program| {
            let host = Host {
                windows: windows.to_owned(),
                program,
            };
            host.checked()
                .and_then(|checked| require_record(root, checked))
        };
        let program = || Ok(CHECKED.program.to_owned());
        let refused = |answer: Result<(), Refusal>| answer.expect_err("refusal").word;
        assert_eq!(
            refused(asked(CHECKED.windows, program())),
            Word::HostBuildUnchecked
        );
        exposure::write_record(root, CHECKED).expect("record");
        assert_eq!(asked(CHECKED.windows, program()), Ok(()));
        for answer in [
            asked("10.0.12345.679", program()),
            asked(CHECKED.windows, Ok("0a1b2c3e".to_owned())),
        ] {
            assert_eq!(refused(answer), Word::HostBuildUnchecked);
        }
        // Without the file the record counts for nothing, and the system value stays.
        let absent = Err(Refusal::with_os(Word::HostUnsupported, 2));
        let refusal = asked(CHECKED.windows, absent).expect_err("no program file");
        assert_eq!(
            (refusal.word, refusal.os),
            (Word::HostBuildUnchecked, Some(2))
        );

        let host = Host::running().expect("host");
        assert_eq!(Ok(host.windows), windows_version());
        let installed = installed_program().expect("place");
        assert_eq!(host.program, digest_of(&installed));
    }

    /// ´claim:entry:a-way-that-does-not-work-is-never-a-denial´
    /// ´test:unit:unknown-host-leaves-its-points-open´
    #[test]
    fn unknown_host_leaves_its_points_open() {
        for attempt in [service_creation, administrative_shares] {
            assert_eq!(attempt("superloop.invalid").0, Answer::Open);
        }
    }

    /// Whether a way works depends on the services of the host. Where it gives the
    /// greater right to this process, the lesser one must open too, else no entry on
    /// any host could get a `no` there.
    ///
    /// ´claim:entry:the-lesser-right-opens-wherever-the-greater-one-does´
    /// ´test:unit:lesser-right-opens-beside-a-listing´
    #[test]
    fn lesser_right_opens_beside_a_listing() {
        let name = computer_name().expect("name");
        for host in [name.as_str(), "localhost", "127.0.0.1"] {
            for attempt in [service_creation, administrative_shares] {
                let (answer, os) = attempt(host);
                assert!(answer != Answer::Yes || os.is_none(), "{answer:?} {os:?}");
            }
        }
    }

    /// ´claim:entry:the-check-only-opens-lists-and-closes´
    /// ´test:unit:exposure-attempts-create-nothing´
    #[test]
    fn exposure_attempts_create_nothing() {
        let folder = tempfile::tempdir().expect("folder");
        std::fs::write(folder.path().join("kept.txt"), "kept").expect("file");
        list(folder.path()).expect("listing");
        let absent = folder.path().join("absent");
        assert_eq!(list(&absent).expect_err("absent").os, Some(3));
        let names: Vec<_> = std::fs::read_dir(folder.path())
            .expect("names")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["kept.txt"]);
        // The rights of L2 are values of the call, so only the source shows that no
        // creating call follows the opening one.
        let (source, _tests) = include_str!("exposure.rs")
            .split_once("mod tests {")
            .expect("source");
        for call in [
            "CreateService",
            "fs::write",
            "File::create",
            ".create",
            "create_dir",
            "remove_",
            "SC_MANAGER_ALL",
        ] {
            let found = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .filter(|line| line.contains(call))
                .filter(|line| !line.contains("create_through_broker"))
                .count();
            assert_eq!(found, 0, "{call}");
        }
    }

    /// The first line of the script fails when a module of the system is missing there.
    ///
    /// ´claim:entry:the-powershell-of-the-system-runs-only-code-of-the-system´
    /// ´test:unit:powershell-comes-from-the-system-folder-with-its-own-modules´
    #[test]
    fn powershell_comes_from_the_system_folder_with_its_own_modules() {
        let root = PathBuf::from(start::system_root().expect("system folder"));
        let program = powershell_program().expect("program");
        assert!(program.is_absolute() && program.is_file());
        let home = program.parent().expect("folder");
        assert!(home.starts_with(root.join("System32")));

        // Cargo sets this name for every test, so its absence shows the fresh environment.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let said = powershell(
            "'Invoke-CimMethod', 'Get-LocalUser' | \
             ForEach-Object { (Get-Command $_ -ErrorAction Stop).Module.ModuleBase }; \
             $env:PSModulePath; \"[$env:CARGO_MANIFEST_DIR]\"; $env:SUPERLOOP_ENTRY_PROBE; \
             (Get-CimInstance Win32_Process -Filter \"ProcessId=$PID\").Name",
            (BROKER_COMMAND, "a value; 'quoted'"),
        )
        .expect("answer");
        let lines: Vec<_> = said.lines().collect();
        let [cim, accounts, modules, foreign, value, answer] = lines[..] else {
            panic!("{said}");
        };
        for folder in [cim, accounts, modules] {
            let folder = folder.to_lowercase();
            let home = home.join("Modules").to_str().expect("text").to_lowercase();
            assert!(folder.starts_with(&home), "{folder}");
            assert!(!folder.contains(';'), "{folder}");
        }
        assert_eq!((foreign, value), ("[]", "a value; 'quoted'"));
        // The management service answers in this environment, as L4 needs it.
        assert_eq!(answer, "powershell.exe");
    }

    /// ´claim:entry:the-number-of-an-ended-process-gives-no-answer´
    /// ´test:unit:broker-process-must-run-the-expected-program´
    #[test]
    fn broker_process_must_run_the_expected_program() {
        let own = own_program().expect("program");
        let number = std::process::id();
        assert_eq!(process_token(number, &own), token::current_facts());
        let refused = process_token(number, Path::new(r"C:\example\tool.exe"));
        assert_eq!(
            refused.expect_err("another program").word,
            Word::CallerProcessMismatch
        );
    }

    /// ´claim:entry:the-elevated-half-of-an-ordinary-token-is-found-but-cannot-act´
    /// ´test:unit:linked-token-of-an-ordinary-process-is-read´
    #[test]
    fn linked_token_of_an_ordinary_process_is_read() {
        let own = token::current_facts().expect("facts");
        let linked = linked_token().expect("answer");
        match own.elevation {
            Elevation::Default => assert_eq!(linked, None),
            Elevation::Full => assert!(linked.is_some()),
            Elevation::Limited => {
                let (token, acts) = linked.expect("elevated half");
                assert!(is_powerful(&token));
                assert!(!acts);
            }
        }
    }

    /// ´claim:entry:the-checked-version-names-build-and-revision´
    /// ´test:unit:windows-version-has-four-numbers´
    #[test]
    fn windows_version_has_four_numbers() {
        let version = windows_version().expect("version");
        let numbers: Result<Vec<u32>, _> = version.split('.').map(str::parse).collect();
        assert_eq!(numbers.expect("numbers").len(), 4, "{version}");
        assert!(host_number(r"SOFTWARE\Example\Absent", "UBR").is_err());
        let name = computer_name().expect("name");
        assert!(!name.is_empty() && !name.contains(['\\', '\0']));
    }
}
