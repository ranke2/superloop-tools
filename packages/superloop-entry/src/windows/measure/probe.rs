//! Program that a run starts inside the entry.
//!
//! A probe with several questions writes one line per question: its name, `yes`
//! or `no`, and the system value of a failure or `-`. An observation without a right
//! answer has its state in the place of `yes` and `no`. The probe of `L1` writes the
//! lines of the exposure check, and the one of `L11` those of [`task::register`].

use super::caller::{IDLE, LOOP, REDIRECTED_LOOP, answer_to, own_request, wait_for_line};
use super::coordinator::{
    Alteration, Container, altered_token, parent_of, peer_channel, terminate,
};
use super::service::{entry_pipe, gained, item_name};
use super::task;
use crate::area::service_area;
use crate::entry_mark::{LoopName, SidText, is_own_branch};
use crate::exposure::{Answer, Point, judge_token};
use crate::measurement::Step;
use crate::refusal::{Refusal, Word};
use crate::token_facts::{GroupFact, TokenFacts};
use crate::windows::exposure::{
    BROKER_PROCESS_LIFE, create_through_broker, observe, powershell, process_token, through,
    token_at_own_pipe,
};
use crate::windows::handle::{LocalMemory, adopt, last_error};
use crate::windows::program::{io_refusal, open_process, record_size};
use crate::windows::security::{SecurityDescriptor, apply};
use crate::windows::setup::{HeldProgram, elevate};
use crate::windows::{area, client, dispatch, program_data, token, wide};
use sha2::{Digest as _, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::net::UdpSocket;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use superloop_cli_common::platform::channel;
use superloop_cli_common::platform::identity::{self, IdentityError};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, FreeLibrary, HANDLE, OBJ_CASE_INSENSITIVE, STATUS_ACCESS_DENIED,
    UNICODE_STRING,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_NONE, CRED_TYPE_GENERIC, CRED_TYPE_MAXIMUM, CredGetSessionTypes,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_WRITE, FILE_WRITE_DATA, GetLogicalDrives, SYNCHRONIZE, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::JobObjects::{
    JobObjectBasicProcessIdList, QueryInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_VOLATILE, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW,
};
use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;
use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
use windows_sys::core::BOOL;

/// Exit values that must arrive unchanged; case `VALUE_CASES + n` ends with the
/// value `n`.
pub(super) const EXIT_VALUES: [u32; 4] = [0, 1, 259, 0xC000_013A];
/// First case of `M4b` that ends with a value.
pub(super) const VALUE_CASES: u32 = 2;
/// Exit value of a probe that received Ctrl+C.
pub(super) const SIGNAL_SEEN: u32 = 40;
/// Exit value of a probe that waited for Ctrl+C in vain.
const SIGNAL_MISSED: u32 = 41;
/// Exit value of the process of the management service that could list the area.
pub(super) const AREA_LISTED: u32 = 60;
/// Exit value of that process when it could not list the area.
pub(super) const AREA_CLOSED: u32 = 61;
/// Start of the line with the number of that process.
pub(super) const BROKER_PROCESS: &str = "process ";
/// Text that the caller protects and the probe reads back.
pub(super) const PROTECTED: &[u8] = b"superloop-entry-measure";
/// File that a probe creates in the area with the inherited rule.
pub(super) const INHERITED_FILE: &str = "inherited.txt";
/// Key that `ssh-keygen` creates in the area.
pub(super) const KEY_FILE: &str = "measure-key";
/// File in the area whose rule gives the account everything.
pub(super) const ACCOUNT_FILE: &str = "account.txt";
/// Line of the probe that gave [`ACCOUNT_FILE`] its rule.
pub(super) const RULE_SET: &str = "account-rule set -";
/// Environment entry with the command line for the management service.
const MANAGED_COMMAND: &str = "SUPERLOOP_ENTRY_PROBE";
/// The loopback address of version 6 as a host name in a network path.
const LOOPBACK_6: &str = "0--1.ipv6-literal.net";

/// Observe what the fixed `case` of `step` asks and return the exit value.
///
/// # Errors
/// Returns `usage` for a step without probes.
pub fn run(step: Step, case: u32) -> Result<u32, Refusal> {
    let stream = |error: io::Error| io_refusal(Word::OutputFailed, &error);
    match (step, case) {
        (Step::M4b, 0) => {
            let mut out = io::stdout().lock();
            io::copy(&mut io::stdin().lock(), &mut out)
                .and_then(|_| out.flush())
                .map_err(stream)?;
            Ok(0)
        }
        (Step::M4b, 1) => {
            dispatch::say(io::copy(&mut io::stdin().lock(), &mut io::sink()).map_err(stream)?)
        }
        (Step::M4b, case) => {
            let index = usize::try_from(case - VALUE_CASES).map_err(|_| Word::Usage)?;
            Ok(EXIT_VALUES.get(index).copied().ok_or(Word::Usage)?)
        }
        (Step::M4c, 0) => wait_for_control_c(),
        // The number of this process and of a child, so that both ends are seen.
        (Step::M4d, 0) => {
            let mut child = own_command(step, 1)?.spawn().map_err(stream)?;
            dispatch::say(std::process::id())?;
            dispatch::say(child.id())?;
            child.wait().map_err(stream)?;
            Ok(0)
        }
        (Step::M4d, 1) => {
            std::thread::sleep(IDLE);
            Ok(0)
        }
        (Step::M4e, 0) => dispatch::say("reached"),
        (Step::M5, 0) => list_absences(),
        (Step::X2, 0) => try_area(),
        (Step::X2, 1) => {
            let target = own_program()?;
            let target = target.parent().ok_or(Word::Internal)?;
            tell("redirected", redirect(&own_area(REDIRECTED_LOOP)?, target))
        }
        (Step::X3, 0) => {
            dispatch::say(std::process::id())?;
            wait_for_line()?;
            let request = own_request(LOOP, step, 1)?;
            let entry = client::enter(&entry_pipe(&own_suffix()?), &request);
            dispatch::say(answer_to(entry).unwrap_or_else(|refusal| refusal.word.as_str()))
        }
        (Step::X3, 1) | (Step::X4, 0) => Ok(0),
        (Step::X5, 0) => leave_through_broker(),
        // Its entry has ended when it looks at the area.
        (Step::X5, 1) => {
            std::thread::sleep(BROKER_PROCESS_LIFE);
            let listed = own_area(LOOP).is_ok_and(|area| fs::read_dir(area).is_ok());
            Ok(if listed { AREA_LISTED } else { AREA_CLOSED })
        }
        (Step::L1, 0) => try_exposures(),
        (Step::L5, 0) => ask_layer(),
        (Step::L6, 0) => weaken_mark(),
        (Step::L9, 0) => open_starter(),
        (Step::L11, 0) => {
            let said = task::register(&own_suffix()?, task::ENTRY, &own_program()?)?;
            dispatch::say(said.trim_end())
        }
        (Step::X6, 0) => leave_account_file(),
        // The coordinator closes the input once the process of the task connected.
        (Step::X7, 0) => {
            let started = task::start(&own_suffix()?, &own_program()?);
            tell_state("task", started.map(|()| "started"))?;
            wait_for_line()?;
            Ok(0)
        }
        // The process of the task lives until the coordinator ends the connection.
        (Step::X7, 1) => {
            let limit = Duration::from_secs(10);
            let mut connection = channel::connect(&peer_channel(&own_suffix()?), limit)
                .map_err(|_| Refusal::from(Word::PipeFailed))?;
            let _ended = connection.incoming.read(&mut [0], IDLE);
            Ok(0)
        }
        (Step::X8, 0) => try_further_ways(),
        (Step::X9, 0) => ask_person(),
        _ => Err(Word::Usage.into()),
    }
}

/// State of a way that gives nothing.
pub(super) const DENIED: &str = "denied";
/// State of a way that gives administrator rights.
pub(super) const GIVEN: &str = "given";
/// State of a way without a clear answer.
pub(super) const OPEN: &str = "open";

/// Write the line of one question.
fn tell(name: &str, answer: Result<bool, Refusal>) -> Result<u32, Refusal> {
    match answer {
        Ok(true) => dispatch::say(format_args!("{name} yes -")),
        Err(Refusal { os: Some(code), .. }) => dispatch::say(format_args!("{name} no {code}")),
        Ok(false) | Err(_) => dispatch::say(format_args!("{name} no -")),
    }
}

/// Write the line of an observation: its state, or `failed` with the system value.
fn tell_state(name: &str, state: Result<&str, Refusal>) -> Result<u32, Refusal> {
    match state {
        Ok(state) => dispatch::say(format_args!("{name} {state} -")),
        Err(Refusal { os: Some(code), .. }) => dispatch::say(format_args!("{name} failed {code}")),
        Err(_) => dispatch::say(format_args!("{name} failed -")),
    }
}

/// `L1` to `L4` and `L10`, with the code of the exposure check.
fn try_exposures() -> Result<u32, Refusal> {
    let program = own_program()?;
    let line = format!("\"{}\" probe X5 1", wide::exact(program.as_os_str())?);
    for point in observe(&program, &line)? {
        dispatch::say(point.line())?;
    }
    Ok(0)
}

/// `X6`: a file in the area whose rule gives the account everything, as some tools set it.
fn leave_account_file() -> Result<u32, Refusal> {
    let failed = |error: io::Error| io_refusal(Word::Internal, &error);
    let user = token::current_facts()?.user;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(FILE_GENERIC_WRITE | WRITE_DAC)
        .open(own_area(LOOP)?.join(ACCOUNT_FILE))
        .map_err(failed)?;
    file.write_all(b"content").map_err(failed)?;
    let rule = SecurityDescriptor::from_sddl(&format!("D:P(A;;FA;;;{user})"))?;
    apply(file.as_handle(), &rule)?;
    dispatch::say(RULE_SET)
}

/// `X8`: ways that the exposure check leaves out, and what the tokens behind its first way
/// can use beyond the own one.
fn try_further_ways() -> Result<u32, Refusal> {
    let own = token::current_facts()?;
    let name = powershell("[Environment]::MachineName", (MANAGED_COMMAND, ""))
        .map(|name| name.trim().to_owned());
    let network = own_address();
    let text = |host: &Result<String, Refusal>| host.clone();
    for (spelling, host, further) in [
        ("name", text(&name), false),
        ("localhost", Ok("localhost".to_owned()), false),
        ("address", Ok("127.0.0.1".to_owned()), false),
        ("ipv6", Ok(LOOPBACK_6.to_owned()), true),
        ("network", text(&network), true),
    ] {
        let host = host.as_deref().map_err(|refusal| *refusal);
        if further {
            for point in through(spelling, host, &own.user) {
                tell_point(&point)?;
            }
        }
        tell_gain(
            &format!("L1-{spelling}"),
            &own,
            host.and_then(token_at_own_pipe),
        )?;
    }
    let made = create_through_named_broker();
    let answer = match &made {
        Ok(facts) => (judge_token(facts, &own.user), None),
        Err(refusal) => (Answer::Open, refusal.os),
    };
    tell_point(&Point::new("L4-name", answer))?;
    tell_gain("L4-name", &own, made)
}

/// Write a point as an observation, so that it never reads as an answer of the check.
fn tell_point(point: &Point) -> Result<u32, Refusal> {
    let state = match point.answer {
        Answer::No => DENIED,
        Answer::Yes => GIVEN,
        Answer::Open => OPEN,
    };
    let os = point.os.map_or_else(|| "-".to_owned(), |os| os.to_string());
    dispatch::say(format_args!("{} {state} {os}", point.number))
}

/// Write what a token can use beyond the `own` one.
fn tell_gain(
    way: &str,
    own: &TokenFacts,
    seen: Result<TokenFacts, Refusal>,
) -> Result<u32, Refusal> {
    let gain = seen.map(|seen| gained(own, &seen));
    tell_state(
        &format!("{way}-gain"),
        gain.as_deref().map_err(|refusal| *refusal),
    )
}

/// Token of a process that the management service creates when it is asked by the name of
/// the host, over the older protocol that a host answers without further setup.
fn create_through_named_broker() -> Result<TokenFacts, Refusal> {
    let program = own_program()?;
    let line = format!("\"{}\" probe X5 1", wide::exact(program.as_os_str())?);
    let number = powershell(
        "(Invoke-WmiMethod -ComputerName ([Environment]::MachineName) -Class Win32_Process \
         -Name Create -ArgumentList $env:SUPERLOOP_ENTRY_PROBE).ProcessId",
        (MANAGED_COMMAND, &line),
    )?;
    let number = number
        .trim()
        .parse()
        .map_err(|_| Refusal::from(Word::ProgramStartFailed))?;
    process_token(number, &program)
}

/// Address of this host in its network. The socket only chooses its route: a datagram
/// socket sends nothing on `connect`, and the target is reserved for documentation.
fn own_address() -> Result<String, Refusal> {
    let address = UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        })
        .map_err(|error| io_refusal(Word::Internal, &error))?
        .ip();
    if address.is_loopback() || address.is_unspecified() {
        return Err(Word::Internal.into());
    }
    Ok(address.to_string())
}

/// `X9`: ask the person for administrator rights. A program that receives them ends at once
/// and does nothing.
fn ask_person() -> Result<u32, Refusal> {
    let content =
        fs::read(own_program()?).map_err(|error| io_refusal(Word::CopyMismatch, &error))?;
    let digest: Vec<String> = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let asked = HeldProgram::own_alone(&digest.concat())
        .and_then(|program| elevate(&program, "probe X4 0"));
    tell_state(
        "administrator-rights",
        match asked {
            Ok(_) => Ok("granted"),
            Err(refusal) if refusal.os == Some(ERROR_CANCELLED) => Ok("declined"),
            Err(refusal) => Err(refusal),
        },
    )
}

/// `L5`: what the shared platform layer says about this process. It then connects to the
/// coordinator and holds the connection until the coordinator read its mark.
fn ask_layer() -> Result<u32, Refusal> {
    let command = crate::MEASURE_PROGRAM;
    tell(
        "strength-is-entry",
        Ok(identity::strength().is_ok_and(|held| held == identity::Strength::Entry)),
    )?;
    tell(
        "own-loop-admitted",
        Ok(identity::require_entry(command, LOOP).is_ok()),
    )?;
    tell(
        "foreign-loop-refused",
        Ok(matches!(
            identity::require_entry(command, REDIRECTED_LOOP),
            Err(IdentityError::EntryAbsent { .. })
        )),
    )?;
    let connection = channel::connect(&peer_channel(&own_suffix()?), Duration::from_secs(10));
    tell("channel-connected", Ok(connection.is_ok()))?;
    // The coordinator closes the input when it gave up.
    let _read = wait_for_line();
    drop(connection);
    Ok(0)
}

/// `L6`: the own mark in a restricted copy and in an app container.
fn weaken_mark() -> Result<u32, Refusal> {
    let mark = own_mark()?;
    let user = token::current_facts()?.user;
    let restricted = altered_token(Alteration::RestrictingSids, &user)
        .and_then(|token| token::facts(token.as_handle()));
    tell_state(
        "restricted-copy",
        restricted.map(|facts| state_of(&facts, &mark)),
    )?;
    let contained = contained_facts();
    tell_state(
        "app-container",
        contained.map(|facts| state_of(&facts, &mark)),
    )
}

/// How a token carries `mark`.
fn state_of(facts: &TokenFacts, mark: &SidText) -> &'static str {
    match facts.group(mark) {
        None => "absent",
        Some(group) if group.is_active() => "active",
        Some(group) if group.is_deny_only() => "deny-only",
        Some(_) => "inactive",
    }
}

/// Token of a process of this program in the app container of the run. The process ends
/// before it runs.
fn contained_facts() -> Result<TokenFacts, Refusal> {
    let program = own_program()?;
    let line = format!("\"{}\" probe X4 0", wide::exact(program.as_os_str())?);
    let (process, _thread) = Container::existing()?.start(&program, &line)?;
    let facts = token::process_facts(process.as_handle());
    terminate(process.as_handle())?;
    facts
}

/// `L9`: whether this process may read the memory of the one that started it.
fn open_starter() -> Result<u32, Refusal> {
    let opened = parent_of(std::process::id()).and_then(|number| {
        let access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        open_process(number, access, Word::Internal)
    });
    tell_state("starter-readable", opened.map(|_| "granted"))
}

fn own_program() -> Result<PathBuf, Refusal> {
    std::env::current_exe().map_err(|error| io_refusal(Word::Internal, &error))
}

/// This program file with the arguments of another probe.
fn own_command(step: Step, case: u32) -> Result<Command, Refusal> {
    let mut command = Command::new(own_program()?);
    command
        .arg("probe")
        .arg(crate::measurement::encode_step(step)?)
        .arg(case.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

/// Suffix of the run, from the name of the protected program folder.
fn own_suffix() -> Result<String, Refusal> {
    own_program()?
        .parent()
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .and_then(|folder| folder.strip_prefix(&item_name("")))
        .map(str::to_owned)
        .ok_or_else(|| Word::Internal.into())
}

/// Area of a loop of this run.
fn own_area(name: &str) -> Result<PathBuf, Refusal> {
    area_of(&own_suffix()?, name)
}

/// Area of the loop `name` in the run `suffix`, for the user of this process.
pub(super) fn area_of(suffix: &str, name: &str) -> Result<PathBuf, Refusal> {
    let name = LoopName::parse(name).map_err(|_| Refusal::from(Word::Internal))?;
    let root = program_data()?.join(item_name(suffix));
    Ok(service_area(&root, &token::current_facts()?.user, &name))
}

/// The active mark that this process carries, whatever its form.
fn own_mark() -> Result<SidText, Refusal> {
    token::current_facts()?
        .groups
        .into_iter()
        .filter(GroupFact::is_active)
        .map(|group| group.sid)
        .find(is_own_branch)
        .ok_or_else(|| Word::MarkRefused.into())
}

static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "system" fn note_signal(event: u32) -> BOOL {
    if event == CTRL_C_EVENT {
        SIGNALLED.store(true, Ordering::Relaxed);
    }
    BOOL::from(event == CTRL_C_EVENT)
}

/// Show a line on the shared console and wait for Ctrl+C there.
fn wait_for_control_c() -> Result<u32, Refusal> {
    // SAFETY: The handler is a function of this program that touches one atomic.
    #[allow(unsafe_code)]
    let done = unsafe { SetConsoleCtrlHandler(Some(note_signal), 1) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    dispatch::say("superloop-entry-measure: console reached")?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        if SIGNALLED.load(Ordering::Relaxed) {
            return Ok(SIGNAL_SEEN);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(SIGNAL_MISSED)
}

/// Ask for everything that a logon without password may lack.
fn list_absences() -> Result<u32, Refusal> {
    let mut protected = Vec::new();
    io::stdin()
        .lock()
        .read_to_end(&mut protected)
        .map_err(|error| io_refusal(Word::MeasurementStopped, &error))?;
    tell(
        "protected-data",
        user_protection(&protected, false).map(|plain| plain == PROTECTED),
    )?;
    tell("stored-credentials", stored_credentials())?;
    tell("registry-read", registry_read())?;
    tell("registry-write", registry_write())?;
    tell("window-library", window_library())?;
    dispatch::say(format_args!("drives {} -", drives()))?;
    tell("git", tool("git", &["--version".as_ref()]))?;
    tell("ssh", tool("ssh", &["-V".as_ref()]))?;

    let area = own_area(LOOP)?;
    let key = area.join(KEY_FILE);
    let created = tool(
        "ssh-keygen",
        &[
            "-q".as_ref(),
            "-t".as_ref(),
            "ed25519".as_ref(),
            "-N".as_ref(),
            "".as_ref(),
            "-f".as_ref(),
            key.as_os_str(),
        ],
    );
    tell("key-created", created)?;
    tell(
        "key-keeps-area-rule",
        area::deviations(&area, &own_mark()?).map(|found| !found.contains(&key)),
    )?;
    // A new file takes the inherited rule, whatever rule the tool set at the key.
    let copy = area.join("measure-key-copy");
    let copied = fs::read(&key)
        .and_then(|bytes| fs::write(&copy, bytes))
        .map_err(|error| io_refusal(Word::Internal, &error));
    tell(
        "key-with-area-rule-usable",
        copied.and_then(|()| {
            tool(
                "ssh-keygen",
                &["-y".as_ref(), "-f".as_ref(), copy.as_os_str()],
            )
        }),
    )
}

/// Drive letters of this logon session as bits.
pub(super) fn drives() -> u32 {
    // SAFETY: The call reads a value of the system.
    #[allow(unsafe_code)]
    unsafe {
        GetLogicalDrives()
    }
}

/// Whether a tool from the search path starts and succeeds.
fn tool(program: &str, arguments: &[&OsStr]) -> Result<bool, Refusal> {
    Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map(|output| output.status.success())
        .map_err(|error| io_refusal(Word::ProgramStartFailed, &error))
}

/// Protect `data` for this user, or read protected data back.
pub(super) fn user_protection(data: &[u8], protect: bool) -> Result<Vec<u8>, Refusal> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| Refusal::from(Word::Internal))?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` describes `data`, which both calls only read; `output` receives
    // one allocation; no text, entropy or prompt is passed.
    #[allow(unsafe_code)]
    let done = unsafe {
        if protect {
            CryptProtectData(
                &raw const input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        } else {
            CryptUnprotectData(
                &raw const input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        }
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    // SAFETY: On success the call hands over a `LocalAlloc` allocation of the length
    // it names; the copy ends before the allocation does.
    #[allow(unsafe_code)]
    unsafe {
        let memory = LocalMemory::adopt(output.pbData.cast())
            .ok_or_else(|| Refusal::from(Word::Internal))?;
        let bytes = std::slice::from_raw_parts(memory.as_ptr().cast(), output.cbData as usize);
        Ok(bytes.to_vec())
    }
}

/// Whether this logon session has a credential store that keeps generic entries. No
/// entry is read or written.
fn stored_credentials() -> Result<bool, Refusal> {
    let mut longest = [CRED_PERSIST_NONE; CRED_TYPE_MAXIMUM as usize];
    // SAFETY: The array has the given number of writable elements.
    #[allow(unsafe_code)]
    let done = unsafe { CredGetSessionTypes(CRED_TYPE_MAXIMUM, longest.as_mut_ptr()) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(longest[CRED_TYPE_GENERIC as usize] != CRED_PERSIST_NONE)
}

fn registry_read() -> Result<bool, Refusal> {
    let path = wide::terminated("Software")?;
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: The path ends with a NUL and `key` receives one handle.
    #[allow(unsafe_code)]
    let code =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &raw mut key) };
    close_key(code, key)
}

/// Create a key that lives in memory only, and delete it again.
fn registry_write() -> Result<bool, Refusal> {
    let path = wide::terminated(format!(r"Software\{}", item_name(&own_suffix()?)))?;
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: The path ends with a NUL, `key` receives one handle and the optional
    // arguments are absent.
    #[allow(unsafe_code)]
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &raw mut key,
            std::ptr::null_mut(),
        )
    };
    close_key(code, key)?;
    // SAFETY: The path ends with a NUL and names the key of this run.
    #[allow(unsafe_code)]
    let code = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()) };
    if code != 0 {
        return Err(Refusal::with_os(Word::Internal, code));
    }
    Ok(true)
}

/// Close the key of a call that returned `code`.
fn close_key(code: u32, key: HKEY) -> Result<bool, Refusal> {
    if code != 0 {
        return Err(Refusal::with_os(Word::Internal, code));
    }
    // SAFETY: The successful call opened `key` for this program alone.
    #[allow(unsafe_code)]
    let code = unsafe { RegCloseKey(key) };
    Ok(code == 0)
}

/// Load the window library, which needs the window station and the desktop.
fn window_library() -> Result<bool, Refusal> {
    let name = wide::terminated("user32.dll")?;
    // SAFETY: The name ends with a NUL, the reserved argument is null, and only the
    // system folder is searched.
    #[allow(unsafe_code)]
    let library = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if library.is_null() {
        return Err(last_error(Word::Internal));
    }
    // SAFETY: The successful call added one reference, which this call gives back.
    #[allow(unsafe_code)]
    let freed = unsafe { FreeLibrary(library) };
    Ok(freed != 0)
}

/// Leave a file with the inherited rule and try to seize the loop folder.
fn try_area() -> Result<u32, Refusal> {
    let area = own_area(LOOP)?;
    let created = fs::write(area.join(INHERITED_FILE), "content")
        .map(|()| true)
        .map_err(|error| io_refusal(Word::Internal, &error));
    tell("content-writable", created)?;
    tell("folder-rule-kept", is_denied(&area, WRITE_DAC))?;
    tell("folder-owner-kept", is_denied(&area, WRITE_OWNER))?;
    tell("folder-place-kept", is_denied(&area, DELETE))
}

/// Whether the system refuses exactly the rights `access` at `path`. The right to
/// rename and to remove an object is `DELETE`.
///
/// # Errors
/// Returns every other failure, because it does not prove a refusal.
pub(super) fn is_denied(path: &Path, access: u32) -> Result<bool, Refusal> {
    match open_exactly(path, access) {
        Ok(_) => Ok(false),
        Err(refusal) if refusal.os == Some(STATUS_ACCESS_DENIED.cast_unsigned()) => Ok(true),
        Err(refusal) => Err(refusal),
    }
}

/// Open an object with no right besides `access`. The Win32 call adds two rights
/// that a closed object refuses, which would hide a granted one.
fn open_exactly(path: &Path, access: u32) -> Result<OwnedHandle, Refusal> {
    let mut native = OsString::from(r"\??\");
    native.push(path);
    let mut units = wide::terminated(native)?;
    let maximum =
        u16::try_from(size_of_val(units.as_slice())).map_err(|_| Refusal::from(Word::Internal))?;
    let name = UNICODE_STRING {
        Length: maximum - 2,
        MaximumLength: maximum,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: record_size::<OBJECT_ATTRIBUTES>(),
        RootDirectory: std::ptr::null_mut(),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: The attributes point to the counted name, which outlives the call;
    // handle and status block are writable; the optional buffers are absent.
    #[allow(unsafe_code)]
    let status = unsafe {
        NtCreateFile(
            &raw mut raw,
            access,
            &raw const attributes,
            &raw mut status_block,
            std::ptr::null(),
            0,
            crate::windows::directory::SHARE_ALL,
            FILE_OPEN,
            FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(Refusal::with_os(
            Word::AreaReadFailed,
            status.cast_unsigned(),
        ));
    }
    // SAFETY: The successful call stored an open handle for this function alone.
    #[allow(unsafe_code)]
    unsafe {
        adopt(raw, Word::AreaReadFailed)
    }
}

/// Turn the empty folder `folder` into a redirection to `target`.
fn redirect(folder: &Path, target: &Path) -> Result<bool, Refusal> {
    let handle = open_exactly(folder, FILE_WRITE_DATA | SYNCHRONIZE)?;
    let data = mount_point(wide::exact(target.as_os_str())?)?;
    let size = u32::try_from(data.len()).map_err(|_| Refusal::from(Word::Internal))?;
    let mut returned = 0;
    // SAFETY: Pointer and size describe `data`; the request returns no data.
    #[allow(unsafe_code)]
    let done = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            data.as_ptr().cast(),
            size,
            std::ptr::null_mut(),
            0,
            &raw mut returned,
            std::ptr::null_mut(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(true)
}

/// Reparse data of a mount point: tag, length, offsets and lengths of both names,
/// then both names, each with a closing NUL.
fn mount_point(target: &str) -> Result<Vec<u8>, Refusal> {
    let bytes =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let length = |count: usize| u16::try_from(count).map_err(|_| Refusal::from(Word::Internal));
    let substitute = bytes(&format!(r"\??\{target}"));
    let print = bytes(target);
    let names = substitute.len() + print.len() + 4;
    let mut data = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
    for value in [
        length(names + 8)?,
        0,
        0,
        length(substitute.len())?,
        length(substitute.len() + 2)?,
        length(print.len())?,
    ] {
        data.extend(value.to_le_bytes());
    }
    for name in [substitute, print] {
        data.extend(name);
        data.extend([0, 0]);
    }
    Ok(data)
}

/// Have the management service create a process and look at its token and job.
fn leave_through_broker() -> Result<u32, Refusal> {
    let program = own_program()?;
    let line = format!("\"{}\" probe X5 1", wide::exact(program.as_os_str())?);
    let number = create_through_broker(&line)?;
    dispatch::say(format_args!("{BROKER_PROCESS}{number}"))?;
    tell(
        "carries-mark",
        process_token(number, &program)
            .map(|facts| facts.groups.iter().any(|group| is_own_branch(&group.sid))),
    )?;
    tell("in-kill-unit", shares_job(number))
}

/// Whether the process `number` is in the innermost job of this process.
fn shares_job(number: u32) -> Result<bool, Refusal> {
    // Two 32-bit counts fill the first element, one number each of the others.
    let mut list = [0_usize; 256];
    // SAFETY: The buffer is writable, aligned for the record and as long as the size
    // says; a null job names the one of this process.
    #[allow(unsafe_code)]
    let done = unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectBasicProcessIdList,
            list.as_mut_ptr().cast(),
            record_size::<[usize; 256]>(),
            std::ptr::null_mut(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::JobFailed));
    }
    let number = usize::try_from(number).map_err(|_| Refusal::from(Word::Internal))?;
    Ok(list[1..].contains(&number))
}

#[cfg(test)]
mod tests {
    use super::{
        EXIT_VALUES, PROTECTED, VALUE_CASES, is_denied, mount_point, own_address, redirect, run,
        state_of, user_protection,
    };
    use crate::entry_mark::SidText;
    use crate::measurement::Step;
    use crate::refusal::Word;
    use crate::token_facts::{GROUP_DENY_ONLY, GROUP_ENABLED, GroupFact};
    use crate::windows::token;
    use std::fs;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, READ_CONTROL};

    /// ´test:unit:probe-ends-with-each-fixed-value´
    #[test]
    fn probe_ends_with_each_fixed_value() {
        for (case, value) in (VALUE_CASES..).zip(EXIT_VALUES) {
            assert_eq!(run(Step::M4b, case), Ok(value));
        }
        for (step, case) in [
            (Step::M4b, 99),
            (Step::M1, 0),
            (Step::X5, 7),
            (Step::L2, 0),
            (Step::L7, 0),
            (Step::L11, 1),
            (Step::X6, 1),
            (Step::X9, 1),
        ] {
            assert_eq!(run(step, case).expect_err("no probe").word, Word::Usage);
        }
    }

    /// ´claim:entry:a-mark-is-told-in-each-of-its-four-states´
    /// ´test:unit:mark-state-names-each-form-of-a-group´
    #[test]
    fn mark_state_names_each_form_of_a_group() {
        let sid = SidText::parse("S-1-5-21-1000000001-1000000002-1000000003-2001").expect("SID");
        let mut facts = token::current_facts().expect("facts");
        assert_eq!(state_of(&facts, &sid), "absent");
        for (attributes, state) in [
            (GROUP_ENABLED, "active"),
            (GROUP_DENY_ONLY, "deny-only"),
            (0, "inactive"),
        ] {
            facts.groups.retain(|group| group.sid != sid);
            facts.groups.push(GroupFact {
                sid: sid.clone(),
                attributes,
            });
            assert_eq!(state_of(&facts, &sid), state);
        }
    }

    /// A host without a network has no such address.
    ///
    /// ´test:unit:own-network-address-is-no-loopback´
    #[test]
    fn own_network_address_is_no_loopback() {
        if let Ok(address) = own_address() {
            let address: std::net::Ipv4Addr = address.parse().expect("address");
            assert!(!address.is_loopback() && !address.is_unspecified());
        }
    }

    /// ´test:unit:user-protection-round-trips´
    #[test]
    fn user_protection_round_trips() {
        let protected = user_protection(PROTECTED, true).expect("protected");
        assert_ne!(protected, PROTECTED);
        assert_eq!(user_protection(&protected, false).as_deref(), Ok(PROTECTED));
        assert!(user_protection(b"other", false).is_err());
    }

    /// ´test:unit:empty-folder-becomes-a-redirection´
    #[test]
    fn empty_folder_becomes_a_redirection() {
        let root = tempfile::tempdir().expect("root");
        let (folder, target) = (root.path().join("folder"), root.path().join("target"));
        fs::create_dir(&folder).expect("folder");
        fs::create_dir(&target).expect("target");
        fs::write(target.join("kept.txt"), "kept").expect("file");
        assert_eq!(redirect(&folder, &target), Ok(true));
        assert_eq!(fs::read(folder.join("kept.txt")).expect("link"), b"kept");
        assert_eq!(is_denied(&folder, READ_CONTROL | DELETE), Ok(false));
        assert!(is_denied(&root.path().join("absent"), DELETE).is_err());
        // A folder with content refuses, so the link is removed by itself.
        assert!(redirect(&target, &folder).is_err());
        fs::remove_dir(&folder).expect("link removed");
        assert!(target.join("kept.txt").exists());
    }

    /// ´test:unit:mount-point-data-counts-both-names´
    #[test]
    fn mount_point_data_counts_both_names() {
        let data = mount_point("C:").expect("data");
        let words: Vec<u16> = data[4..]
            .as_chunks()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        assert_eq!(words[..6], [28, 0, 0, 12, 14, 4]);
        assert_eq!(usize::from(words[0]) + 8, data.len());
    }
}
