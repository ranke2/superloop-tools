//! Ordinary process that leads a run and writes the report.
//!
//! It is the attested caller itself, because an elevated process could not tell
//! whether the entered program is like an ordinary one. It never writes with
//! administrator rights and gives the elevated helper one message only. It protects a
//! test value before the first logon of the run and leaves it beside the report.

use super::caller::{
    self, AT_PIPE, BY_RULE, CONTAINED, IDLE, LOOP, OPENER, OTHERWISE, PIPE_RULE, REDIRECTED_LOOP,
    answer_to, failure_of, keeps_out,
};
use super::host::{CLEAN_SUFFIX, REMAINING, REMOVED, SETUP};
use super::probe::{
    self, ACCOUNT_FILE, AREA_CLOSED, AREA_LISTED, BROKER_PROCESS, DENIED, EXIT_VALUES, GIVEN,
    INHERITED_FILE, KEY_FILE, OPEN, PROTECTED, RULE_SET, SIGNAL_SEEN, VALUE_CASES, area_of,
    is_denied,
};
use super::service::{
    CONSEQUENCE, TOKEN_ROW, entry_pipe, item_name, order_pipe, process_stamp, program_file,
};
use super::task;
use crate::entry_mark::{HelperName, LoopName, SidText};
use crate::exposure::{Answer, Point, is_powerful, read_points, require_counterpart};
use crate::measurement::{
    self, Finding, Outcome, REQUIRED, Report, Step, TokenRow, encode_step, parse_findings,
};
use crate::refusal::{Refusal, Word};
use crate::token_facts::{ADMINISTRATORS, GROUP_DENY_ONLY, TokenFacts, admit_caller};
use crate::windows::client::{self, handle_source, system};
use crate::windows::exposure::{
    BROKER_PROCESS_LIFE, host_number, linked_token, powershell, windows_version,
};
use crate::windows::handle::{adopt, last_error};
use crate::windows::pipe::{Connection, Server, connect_attested};
use crate::windows::program::{image_of, io_refusal, open_process, record_size, this_process};
use crate::windows::security::SecurityDescriptor;
use crate::windows::setup::{HeldProgram, elevate, meet_helper, process_number, repeated};
use crate::windows::sid::Sid;
use crate::windows::{dispatch, random_digits, start, token, wide};
use crate::wire::{self, Reply, Request, StreamSource};
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, PipeReader, PipeWriter, Read, Write};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};
use superloop_cli_common::platform::channel::{self, ChannelError, Listener};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_PIPE_LOCAL, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DuplicateTokenEx, FreeSid, GetSecurityDescriptorDacl,
    ImpersonateLoggedOnUser, LUA_TOKEN, PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_INFORMATION_CLASS,
    TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_QUERY, TokenDefaultDacl, TokenImpersonation,
    TokenIntegrityLevel, TokenOwner,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_LIST_DIRECTORY, FILE_READ_DATA, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ResumeThread,
    STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

/// Order of a run. A required step `M` or `X` without its `yes` ends it, a step `L` never.
///
/// `L7` ends the service, so no step that needs it follows. `L8` is answered after the
/// last message of the helper.
const STEPS: [Step; 29] = [
    Step::X1,
    Step::M1,
    Step::M2,
    Step::M3,
    Step::M4a,
    Step::M4b,
    Step::M4c,
    Step::M4d,
    Step::M4e,
    Step::M5,
    Step::X2,
    Step::X3,
    Step::X4,
    Step::X5,
    Step::L1,
    Step::L2,
    Step::L3,
    Step::L4,
    Step::L10,
    Step::L11,
    Step::L5,
    Step::L6,
    Step::L9,
    Step::X6,
    Step::X7,
    Step::X8,
    Step::X9,
    Step::L7,
    Step::L8,
];
/// Longest wait for one step that the service carries out alone.
const STEP_LIMIT: Duration = Duration::from_secs(120);
/// Longest wait for the helper to set up or to remove everything.
const HELPER_LIMIT: Duration = Duration::from_secs(180);
/// Longest time in which an entered tree must end with its caller or stage.
const END_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait for a caller of this run.
const CALLER_LIMIT: Duration = Duration::from_secs(90);
/// Longest wait for logon sessions and handles to return to their number.
const SETTLE_LIMIT: Duration = Duration::from_secs(30);
/// Longest time in which the removal of the app container profile is repeated.
const PROFILE_LIMIT: Duration = Duration::from_secs(5);
/// Pause between two attempts to remove the profile.
const PROFILE_PAUSE: Duration = Duration::from_millis(500);
/// Longest wait for the connection of a probe.
const PEER_LIMIT: Duration = Duration::from_secs(15);
/// Bytes that travel in both directions.
const ECHO_BYTES: usize = 1 << 20;
/// Entries one after the other and at once.
const SERIAL_ENTRIES: usize = 20;
/// See [`SERIAL_ENTRIES`].
const PARALLEL_ENTRIES: usize = 8;

/// Lead one run and write the report and its JSON twin.
///
/// The elevated helper is started once and is the only question to the person, unless
/// `ask_elevation` orders the step `X9` with a question from inside the entry.
///
/// # Errors
/// Returns the word that ended the run, `tree-remove-failed` when items remain or may
/// remain, or `measurement-stopped` after a complete report with a negative required
/// answer. A program file without the expected content, or with other items beside it,
/// is refused before the question and before anything is written.
pub fn run(report: &Path, expect: &str, ask_elevation: bool) -> Result<(), Refusal> {
    let caller = token::current_facts()?;
    if caller.elevated {
        return Err(Word::CallerElevated.into());
    }
    let program = HeldProgram::own_alone(expect)?;
    // The files exist before the question, so a finished run cannot lose its report and
    // the test value is older than every logon of the run.
    let mut files = ReportFiles::create(report, program.path())?;
    let mut lead = Lead::new(caller, expect)?;
    lead.ask_elevation = ask_elevation;
    lead.describe_host();
    let ended = lead.with_helper(program, expect);
    lead.finish(ended, &mut files, |line| dispatch::say(line).map(drop))
}

/// Line for the person about items that a run leaves or may leave.
fn remaining_line(report: &Report) -> Option<String> {
    (!report.remaining.is_empty()).then(|| {
        format!(
            "remaining items, run clean: {}",
            report.remaining.join("; ")
        )
    })
}

/// Outcome of a run whose report is written.
fn conclude(ended: Result<(), Refusal>, report: &Report) -> Result<(), Refusal> {
    ended?;
    if !report.remaining.is_empty() {
        return Err(Refusal::with_detail(
            Word::TreeRemoveFailed,
            "items of this run remain or are in an unknown state; run clean",
        ));
    }
    if measurement::result_sentence(&report.findings).starts_with("not usable") {
        return Err(Word::MeasurementStopped.into());
    }
    Ok(())
}

/// Remove what an interrupted run left and name everything else.
///
/// # Errors
/// Returns the word of the failed removal, or the refusal of the program file as
/// [`run`] does, before the question.
pub fn clean(expect: &str) -> Result<(), Refusal> {
    let program = HeldProgram::own_alone(expect)?;
    let user = token::current_facts()?.user;
    let dropped = drop_container();
    if let Err(refusal) = dropped {
        dispatch::say(format_args!("{REMAINING}: {}: {refusal}", container_item()))?;
    }
    let mut remaining = dropped.is_err();
    let (channel, server) = helper_pipe(&user, &random_digits::<4>()?)?;
    let helper = elevate(&program, &format!("host {channel} {CLEAN_SUFFIX} {expect}"))?;
    let (_helper, connection) = meet_helper(helper, server, program, HELPER_LIMIT)?;
    for _ in 0..2 {
        for finding in
            parse_findings(&connection.read_message(wire::MESSAGE_MAX, Some(HELPER_LIMIT))?)?
        {
            for note in &finding.notes {
                dispatch::say(format_args!("{}: {note}", finding.number))?;
            }
            remaining |= finding.number == REMAINING && !finding.notes.is_empty();
            if finding.outcome == Outcome::No && finding.number != REMAINING {
                remaining = true;
            }
        }
    }
    if remaining {
        return Err(Refusal::with_detail(
            Word::TreeRemoveFailed,
            "items of an earlier run remain",
        ));
    }
    Ok(())
}

/// Say whether the user can still read the test value that a run left in `file`. A
/// damage can stay hidden until the next logon, so this asks again after one.
///
/// # Errors
/// Returns `area-read-failed` for an unreadable file, or `measurement-stopped` with the
/// system value when the value cannot be read back.
pub fn check_value(file: &Path) -> Result<(), Refusal> {
    if !is_value_readable(file)? {
        return Err(Refusal::with_detail(
            Word::MeasurementStopped,
            "the file holds another value than the test value of a run",
        ));
    }
    dispatch::say("the test value is readable").map(drop)
}

/// Whether `file` gives the test value back to this user.
fn is_value_readable(file: &Path) -> Result<bool, Refusal> {
    let protected = fs::read(file).map_err(|error| io_refusal(Word::AreaReadFailed, &error))?;
    probe::user_protection(&protected, false)
        .map(|plain| plain == PROTECTED)
        .map_err(|refusal| Refusal {
            os: refusal.os,
            ..Refusal::with_detail(
                Word::MeasurementStopped,
                "the user protection does not give the test value back",
            )
        })
}

/// Both report files and the protected test value, created anew so that no earlier
/// report is lost.
struct ReportFiles {
    markdown: File,
    json: File,
    value: PathBuf,
}

impl ReportFiles {
    /// Create the files, not beside the `program` file, which must lie alone.
    fn create(path: &Path, program: &Path) -> Result<Self, Refusal> {
        let folder = |file: &Path| {
            let file = std::path::absolute(file).ok()?;
            fs::canonicalize(file.parent()?).ok()
        };
        // A folder that cannot be resolved takes no file either.
        let own = folder(path);
        if own.is_some() && own == folder(program) {
            return Err(Refusal::with_detail(
                Word::ReportFailed,
                "the report needs another folder than the program file",
            ));
        }
        let twin = path.with_extension("json");
        let value = path.with_extension(VALUE_EXTENSION);
        if twin == path || value == path {
            return Err(Refusal::with_detail(
                Word::ReportFailed,
                "the report needs a name that does not end in .json or .value",
            ));
        }
        let failed = |error: io::Error| io_refusal(Word::ReportFailed, &error);
        let protected = probe::user_protection(PROTECTED, true)?;
        let files = Self {
            markdown: File::create_new(path).map_err(failed)?,
            json: File::create_new(&twin).map_err(failed)?,
            value,
        };
        File::create_new(&files.value)
            .and_then(|mut file| file.write_all(&protected))
            .map_err(failed)?;
        Ok(files)
    }

    fn write(&mut self, report: &Report) -> Result<(), Refusal> {
        let markdown = measurement::render_markdown(report)?;
        let json = measurement::render_json(report)?;
        self.markdown
            .write_all(markdown.as_bytes())
            .and_then(|()| self.json.write_all(json.as_bytes()))
            .map_err(|error| io_refusal(Word::ReportFailed, &error))
    }
}

/// Ending of the file with the protected test value beside the report.
const VALUE_EXTENSION: &str = "value";

/// State of one run.
struct Lead {
    suffix: String,
    program: PathBuf,
    caller: TokenFacts,
    report: Report,
    /// Whether the helper told what became of the items of this run.
    settled: bool,
    /// Whether the person agreed to a question from inside the entry.
    ask_elevation: bool,
}

impl Lead {
    /// Begin a run of the program file with the compared `digest`.
    fn new(caller: TokenFacts, digest: &str) -> Result<Self, Refusal> {
        let suffix = random_digits::<4>()?;
        Ok(Self {
            program: program_file(&suffix)?,
            suffix,
            caller,
            report: Report {
                host: windows_version()?,
                program: env!("CARGO_PKG_VERSION").to_owned(),
                commit: option_env!("SUPERLOOP_TOOLS_COMMIT")
                    .unwrap_or("unrecorded")
                    .to_owned(),
                digest: digest.to_owned(),
                findings: Vec::new(),
                token: Vec::new(),
                removed: Vec::new(),
                remaining: Vec::new(),
                kept: vec![format!(
                    "protected test value beside the report, with the ending .{VALUE_EXTENSION}; read it again after the next logon or restart"
                )],
                consequences: Vec::new(),
            },
            settled: false,
            ask_elevation: false,
        })
    }

    fn push(&mut self, finding: Finding) {
        self.report.findings.push(finding);
    }

    /// Sort findings of another part into the places of the report.
    fn absorb(&mut self, findings: Vec<Finding>) {
        for mut finding in findings {
            match finding.number.as_str() {
                TOKEN_ROW => {
                    let mut values = finding.notes.drain(..);
                    let mut value = || values.next().unwrap_or_default();
                    let (caller, fresh, result) = (value(), value(), value());
                    drop(values);
                    self.report.token.push(TokenRow {
                        role: finding.question,
                        caller,
                        fresh,
                        result,
                    });
                }
                CONSEQUENCE => self.report.consequences.extend(finding.notes),
                REMOVED => {
                    // The helper deleted what this program could not.
                    self.report.remaining.retain(|left| {
                        !(finding.notes.iter()).any(|item| left.starts_with(&format!("{item}: ")))
                    });
                    self.report.removed.extend(finding.notes);
                }
                REMAINING => {
                    self.settled = true;
                    self.report.remaining.extend(finding.notes);
                }
                _ => self.push(finding),
            }
        }
    }

    /// Answer one question; `true` when the assumption holds.
    fn answer(
        &mut self,
        number: &str,
        question: &str,
        body: impl FnOnce(&mut Vec<String>) -> Result<bool, Refusal>,
    ) -> bool {
        let start = Instant::now();
        let mut notes = Vec::new();
        let answer = body(&mut notes);
        let mut finding = match &answer {
            Ok(true) => finding(number, question, Outcome::Yes),
            Ok(false) => finding(number, question, Outcome::No),
            Err(refusal) => failure(number, question, refusal),
        };
        finding.notes.splice(0..0, notes);
        finding.duration = start.elapsed();
        self.push(finding);
        answer == Ok(true)
    }

    /// Turn the lines of a probe into findings below `step`; `true` when every
    /// answer is `yes` and at least one arrived.
    fn absorb_lines(&mut self, step: &str, text: &str) -> bool {
        let mut holds = !text.trim().is_empty();
        for line in text.lines() {
            let mut words = line.split_ascii_whitespace();
            let (Some(name), Some(answer), Some(os), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                self.push(finding(
                    &format!("{step}-lines"),
                    "Is every line of the probe readable?",
                    Outcome::No,
                ));
                holds = false;
                continue;
            };
            let outcome = match answer {
                "yes" => Outcome::Yes,
                "no" => Outcome::No,
                _ => Outcome::Information,
            };
            holds &= outcome == Outcome::Yes;
            let mut found = finding(
                &format!("{step}-{name}"),
                &format!("Observed inside the entry: {}?", name.replace('-', " ")),
                outcome,
            );
            if outcome == Outcome::Information {
                found.notes.push(answer.to_owned());
            }
            found.os = os.parse().ok();
            let state = [
                (DENIED, Answer::No),
                (GIVEN, Answer::Yes),
                (OPEN, Answer::Open),
            ]
            .into_iter()
            .find(|(state, _)| *state == answer);
            if let Some((_, answer)) = state {
                let said = explanation(&Point::new(name, (answer, found.os)));
                found.notes.extend(said.map(str::to_owned));
            }
            self.push(found);
        }
        holds
    }

    /// `M0`: the situation before the run, without names and SIDs.
    fn describe_host(&mut self) {
        let mut found = finding("M0", "What is the situation?", Outcome::Information);
        let administrators = self
            .caller
            .groups
            .iter()
            .find(|group| group.sid.as_str() == ADMINISTRATORS);
        found.notes = vec![
            format!("integrity: {:#x}", self.caller.integrity),
            format!("elevation: {:?}", self.caller.elevation),
            format!("privileges: {}", self.caller.privileges.len()),
            format!(
                "administrators: {}",
                match administrators {
                    None => "absent",
                    Some(group) if group.attributes & GROUP_DENY_ONLY != 0 => "deny only",
                    Some(_) => "active",
                }
            ),
            format!(
                "account source: {}",
                powershell(
                    "(Get-LocalUser -SID $env:SUPERLOOP_ENTRY_OWNER).PrincipalSource",
                    ("SUPERLOOP_ENTRY_OWNER", self.caller.user.as_str()),
                )
                .map_or_else(
                    |refusal| refusal.word.to_string(),
                    |text| text.trim().to_owned()
                )
            ),
        ];
        for name in [
            "EnableLUA",
            "ConsentPromptBehaviorAdmin",
            "TypeOfAdminApprovalMode",
        ] {
            let value = host_number(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                name,
            )
            .map_or_else(|refusal| refusal.to_string(), |value| value.to_string());
            found.notes.push(format!("{name}: {value}"));
        }
        self.push(found);
    }

    /// Run all steps between setup and removal by the elevated helper.
    fn with_helper(&mut self, program: HeldProgram, expect: &str) -> Result<(), Refusal> {
        let (channel, server) = helper_pipe(&self.caller.user, &self.suffix)?;
        let helper = elevate(
            &program,
            &format!("host {channel} {} {expect}", self.suffix),
        )?;
        self.lead_helper(meet_helper(helper, server, program, HELPER_LIMIT))
    }

    /// Lead the run from the start of the helper on. From there on the helper may
    /// create items, whatever this process sees of it.
    fn lead_helper(
        &mut self,
        met: Result<(OwnedHandle, Connection), Refusal>,
    ) -> Result<(), Refusal> {
        let ended = met
            .and_then(|(helper, connection)| self.follow_helper(helper.as_handle(), &connection));
        self.name_unsettled_items();
        ended
    }

    /// Complete and write the report of a run that `ended`, tell the person about
    /// remaining items through `say`, and return the outcome of the run.
    fn finish(
        &mut self,
        ended: Result<(), Refusal>,
        files: &mut ReportFiles,
        say: impl FnOnce(String) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        if let Err(refusal) = &ended {
            self.push(failure("run", "Did the run reach its end?", refusal));
        }
        self.check_protection(&files.value);
        self.mark_unreached();
        // The line comes first, so a report that cannot be written does not hide it.
        let told = remaining_line(&self.report).map_or(Ok(()), say);
        files.write(&self.report)?;
        conclude(ended, &self.report)?;
        told
    }

    /// `L8`: the value that the caller protected before the first logon of the run. Without
    /// such a logon there is nothing to compare, and the step stays unreached.
    fn check_protection(&mut self, value: &Path) {
        if is_affirmed(&self.report.findings, "M1") {
            self.answer(
                "L8",
                "Can the caller still read the value that it protected before the run?",
                |_| is_value_readable(value),
            );
        }
    }

    /// Without the last message of the helper nobody knows what became of the items.
    fn name_unsettled_items(&mut self) {
        if !self.settled {
            let name = item_name(&self.suffix);
            self.report.remaining.extend(
                [
                    "scheduled tasks",
                    "service",
                    "data folder",
                    "program folder",
                ]
                .map(|kind| format!("{kind} {name}: state unknown, run clean")),
            );
        }
    }

    fn follow_helper(
        &mut self,
        helper: BorrowedHandle<'_>,
        connection: &Connection,
    ) -> Result<(), Refusal> {
        let read = || {
            connection
                .read_message(wire::MESSAGE_MAX, Some(HELPER_LIMIT))
                .and_then(|bytes| parse_findings(&bytes))
        };
        self.absorb(read()?);
        let measured = if is_affirmed(&self.report.findings, SETUP) {
            self.measure(helper)
        } else {
            Ok(())
        };
        // A helper that already ended with an error sends its removal all the same.
        let finished = connection.write_message(
            encode_step(Step::Finish)?.as_bytes(),
            Duration::from_secs(5),
        );
        self.absorb(read()?);
        measured?;
        // A failed setup ends the helper before it reads anything.
        if is_affirmed(&self.report.findings, SETUP) {
            finished?;
        }
        Ok(())
    }

    /// Ask the steps in their order until one [`ends_run`].
    fn measure(&mut self, helper: BorrowedHandle<'_>) -> Result<(), Refusal> {
        let orders = connect_attested(
            &order_pipe(&self.suffix),
            &system()?,
            Duration::from_secs(10),
        )?;
        for step in STEPS {
            let number = encode_step(step)?;
            match step {
                Step::M4b => self.pass_streams(),
                Step::M4c => self.share_console(&orders),
                Step::M4d => self.end_trees(&orders),
                Step::M4e => self.start_below_caller(),
                Step::M5 => self.list_absences(),
                Step::X2 => self.try_area(),
                Step::X3 => {
                    // The elevated helper is a wrong caller too. It tries by itself
                    // and reports `X3-elevated` with its last message.
                    self.answer(
                        "X3-elevated-known",
                        "Is the helper known to the service?",
                        |_| admit(&orders, process_number(helper)?).map(|()| true),
                    );
                    self.try_wrong_callers(&orders);
                }
                Step::X4 => self.count_costs(&orders),
                Step::X5 => self.leave_unit(),
                Step::L1 => self.try_exposures(),
                // The probe of `L1` answered these, and `L8` waits for the end.
                Step::L2 | Step::L3 | Step::L4 | Step::L10 | Step::L8 => {}
                Step::L5 => self.ask_layer(),
                Step::L6 => self.weaken_mark(),
                Step::L9 => self.open_starter(),
                Step::L11 => self.try_tasks(),
                Step::X6 => self.read_account_file(),
                Step::X7 => self.start_by_task(),
                Step::X8 => {
                    let entered = self.enter_for_lines(step, 0, &[]);
                    self.note_information("X8", entered);
                }
                Step::X9 => self.ask_person(),
                Step::L7 => self.break_service(&orders),
                _ => match ask(&orders, step) {
                    Ok(findings) => self.absorb(findings),
                    Err(refusal) => {
                        self.push(failure(&number, "Did the service answer?", &refusal));
                    }
                },
            }
            if ends_run(&number, &self.report.findings) {
                break;
            }
        }
        Ok(())
    }

    /// Name every step that has no finding, so that no gap stays silent. A part alone,
    /// such as a counterpart of the helper, does not answer a required step.
    fn mark_unreached(&mut self) {
        for step in STEPS {
            let Ok(number) = encode_step(step) else {
                continue;
            };
            let part = format!("{number}-");
            let required = REQUIRED.contains(&number.as_str());
            let known = self.report.findings.iter().any(|finding| {
                finding.number == number || (!required && finding.number.starts_with(&part))
            });
            if !known {
                self.push(finding(
                    &number,
                    "Was the step reached?",
                    Outcome::NotReached,
                ));
            }
        }
        let tried = |number: &str| {
            self.report
                .findings
                .iter()
                .any(|finding| finding.number == number)
        };
        if tried("X3") && !tried("X3-elevated") {
            self.push(finding(
                "X3-elevated",
                "Is an elevated caller refused?",
                Outcome::NotReached,
            ));
        }
    }

    /// Enter the fixed probe with both pipes in the hands of `talk`, and return
    /// its exit value and what `talk` returned.
    fn enter<T: Send>(
        &self,
        step: Step,
        case: u32,
        talk: impl FnOnce(PipeWriter, PipeReader) -> io::Result<T> + Send,
    ) -> Result<(u32, T), Refusal> {
        let failed = |error: io::Error| io_refusal(Word::PipeFailed, &error);
        let (stdin, input) = io::pipe().map_err(failed)?;
        let (output, stdout) = io::pipe().map_err(failed)?;
        let mut request = caller::request(&self.program, LOOP, step, case)?;
        request.streams.stdin = handle_source(stdin.as_raw_handle())?;
        request.streams.stdout = handle_source(stdout.as_raw_handle())?;
        let pipe = entry_pipe(&self.suffix);
        std::thread::scope(|scope| {
            let talk = scope.spawn(move || talk(input, output));
            let code = client::enter(&pipe, &request);
            // Only now does the reader see the end of the output.
            drop((stdin, stdout));
            let said = talk.join().map_err(|_| Refusal::from(Word::Internal))?;
            Ok((code?, said.map_err(failed)?))
        })
    }

    /// Enter a probe that answers with lines.
    fn enter_for_lines(
        &self,
        step: Step,
        case: u32,
        input: &[u8],
    ) -> Result<(u32, String), Refusal> {
        self.enter(step, case, |mut writer, mut reader| {
            writer.write_all(input)?;
            drop(writer);
            let mut text = String::new();
            reader.read_to_string(&mut text)?;
            Ok(text)
        })
    }

    /// Enter a probe that answers with its exit value alone.
    fn enter_silently(&self, step: Step, case: u32) -> Result<u32, Refusal> {
        client::enter(
            &entry_pipe(&self.suffix),
            &caller::request(&self.program, LOOP, step, case)?,
        )
    }

    /// `M4b`, after the areas of the run exist.
    fn pass_streams(&mut self) {
        let pipe = entry_pipe(&self.suffix);
        let mut holds = self.answer("M4b-area", "Are both areas created?", |_| {
            for name in [LOOP, REDIRECTED_LOOP] {
                let name = LoopName::parse(name).map_err(|_| Refusal::from(Word::Internal))?;
                if client::create_area(&pipe, &name)? != Reply::Created {
                    return Ok(false);
                }
            }
            Ok(true)
        });
        let echoed = self.echo();
        holds &= self.answer("M4b-pipes", "Do pipes carry 1 MiB both ways?", |_| echoed);
        let counted = self.count_file();
        holds &= self.answer("M4b-file", "Does a file arrive as input?", |_| counted);
        for (case, value) in (VALUE_CASES..).zip(EXIT_VALUES) {
            let ended = self.enter_silently(Step::M4b, case);
            holds &= self.answer(
                &format!("M4b-value-{value:#x}"),
                "Does the exit value arrive unchanged?",
                |notes| {
                    let ended = ended?;
                    notes.push(format!("arrived: {ended:#x}"));
                    Ok(ended == value)
                },
            );
        }
        let helped = self.enter_as_helper();
        holds &= self.answer(
            "M4b-helper",
            "Does an entry with a helper mark run?",
            |_| helped,
        );
        self.answer("M4b", "Do streams and exit values pass?", |_| Ok(holds));
    }

    fn echo(&self) -> Result<bool, Refusal> {
        let sent: Vec<u8> = (0_u8..=250).cycle().take(ECHO_BYTES).collect();
        let (code, received) = self.enter(Step::M4b, 0, |mut writer, mut reader| {
            std::thread::scope(|scope| {
                let writing = scope.spawn(|| {
                    let written = writer.write_all(&sent);
                    drop(writer);
                    written
                });
                let mut received = Vec::new();
                reader.read_to_end(&mut received)?;
                writing
                    .join()
                    .map_err(|_| io::Error::other("the writer ended early"))??;
                Ok(received)
            })
        })?;
        Ok(code == 0 && received == sent)
    }

    fn count_file(&self) -> Result<bool, Refusal> {
        let failed = |error: io::Error| io_refusal(Word::PipeFailed, &error);
        let file = File::open(&self.program).map_err(failed)?;
        let length = file.metadata().map_err(failed)?.len();
        let (mut output, stdout) = io::pipe().map_err(failed)?;
        let mut request = caller::request(&self.program, LOOP, Step::M4b, 1)?;
        request.streams.stdin = handle_source(file.as_raw_handle())?;
        request.streams.stdout = handle_source(stdout.as_raw_handle())?;
        // One short line fits the pipe, so nothing has to read during the entry.
        let code = client::enter(&entry_pipe(&self.suffix), &request);
        drop(stdout);
        let mut text = String::new();
        output.read_to_string(&mut text).map_err(failed)?;
        Ok(code? == 0 && text.trim() == length.to_string())
    }

    fn enter_as_helper(&self) -> Result<bool, Refusal> {
        let mut request = caller::request(&self.program, LOOP, Step::M4b, VALUE_CASES)?;
        let helper = HelperName::parse("measure").map_err(|_| Refusal::from(Word::Internal))?;
        request.helper = Some(helper);
        client::enter(&entry_pipe(&self.suffix), &request).map(|code| code == 0)
    }

    /// `M4c`: a caller with a console of its own, so this one stays untouched.
    fn share_console(&mut self, orders: &Connection) {
        let ended = self
            .start_caller(orders, Step::M4c, 0, CREATE_NEW_CONSOLE)
            .and_then(|caller| caller.wait(CALLER_LIMIT));
        let holds = self.answer(
            "M4c",
            "Does the program share the console and receive Ctrl+C there, while stage and caller survive?",
            |notes| {
                let value = ended?;
                notes.push(value.map_or_else(
                    || "caller did not end".to_owned(),
                    |value| format!("caller ended with {value:#x}"),
                ));
                Ok(value == Some(SIGNAL_SEEN))
            },
        );
        self.report.consequences.push(
            if holds {
                "console: attaching to the console of the caller works"
            } else {
                "console: attaching to the console of the caller does not work as planned; entries need redirected streams"
            }
            .to_owned(),
        );
    }

    /// `M4d`: end the caller, then the stage, and look at the entered processes.
    fn end_trees(&mut self, orders: &Connection) {
        let mut holds = true;
        let mut carried_out = true;
        for (number, question, first) in [
            (
                "M4d-caller",
                "Does the tree end with its caller?",
                First::Caller,
            ),
            (
                "M4d-stage",
                "Does the tree end with its stage?",
                First::Stage,
            ),
        ] {
            let ended = self.end_tree(orders, first);
            if let Err(refusal) = &ended
                && refusal.word == Word::StageNotAttested
            {
                self.push(not_carried_out(number, question, refusal));
                carried_out = false;
                continue;
            }
            holds &= self.answer(number, question, |_| ended);
            holds &= self.answer(
                &format!("{number}-service"),
                "Does the service see every entered tree gone?",
                |notes| are_trees_gone(orders, notes),
            );
        }
        self.close_trees(holds, carried_out);
    }

    /// Verdict of `M4d`. A case that was not carried out leaves it open.
    fn close_trees(&mut self, holds: bool, carried_out: bool) {
        let question = "Does the entered tree end in every case?";
        if holds && !carried_out {
            self.push(finding("M4d", question, Outcome::NotReached));
        } else {
            self.answer("M4d", question, |_| Ok(holds));
        }
    }

    /// Whether both entered processes end after the end of the process `first`. The
    /// refusal `stage-not-attested` says that no process was ended for it.
    fn end_tree(&self, orders: &Connection, first: First) -> Result<bool, Refusal> {
        let start = Instant::now();
        let mut caller = self.start_caller(orders, Step::M4d, 0, CREATE_NO_WINDOW)?;
        let mut number = || -> Result<u32, Refusal> {
            caller
                .line()?
                .parse()
                .map_err(|_| Word::MeasurementStopped.into())
        };
        let entered = [number()?, number()?];
        // Held handles keep the numbers from being reused.
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let processes = [
            open_process(entered[0], access, Word::Internal)?,
            open_process(entered[1], access, Word::Internal)?,
        ];
        match first {
            First::Caller => caller.end(),
            First::Stage => {
                let stage = attested_parent(processes[0].as_handle(), &self.program)?;
                terminate(stage.as_handle())?;
            }
            First::Service if !has_broken_off(&ask(orders, Step::L7))? => return Ok(false),
            First::Service => {}
        }
        let end = Instant::now();
        for process in &processes {
            let left = END_LIMIT.saturating_sub(end.elapsed());
            if !wait_for(process.as_handle(), left)? {
                return Ok(false);
            }
        }
        require_early_end(start.elapsed())?;
        // The caller must notice the end as well.
        Ok(first == First::Caller || caller.wait(END_LIMIT)?.is_some())
    }

    /// `L7`: the service ends itself hard while an entry runs.
    fn break_service(&mut self, orders: &Connection) {
        let ended = self.end_tree(orders, First::Service);
        self.answer(
            "L7",
            "Does the entered tree end when the service breaks off?",
            |_| ended,
        );
    }

    /// `M4e`: the candidate with the caller as parent; information only.
    fn start_below_caller(&mut self) {
        let mut found = finding(
            "M4e",
            "What happens with the caller as parent process?",
            Outcome::Information,
        );
        match self.enter_for_lines(Step::M4e, 0, &[]) {
            Ok((code, text)) => {
                found.notes.push(format!("ended with {code:#x}"));
                let arrived = text.trim() == "reached";
                found.notes.push(format!("output arrived: {arrived}"));
            }
            Err(refusal) => {
                found.notes.push(refusal.to_string());
                found.os = refusal.os;
            }
        }
        self.push(found);
    }

    /// `M5`: what the entered program lacks.
    fn list_absences(&mut self) {
        let listed = probe::user_protection(PROTECTED, true)
            .and_then(|protected| self.enter_for_lines(Step::M5, 0, &protected));
        match listed {
            Ok((code, text)) => {
                let first = self.report.findings.len();
                self.absorb_lines("M5", &text);
                let missing: Vec<String> = self.report.findings[first..]
                    .iter()
                    .filter(|finding| finding.outcome == Outcome::No)
                    .map(|finding| format!("inside the entry: no {}", &finding.number[3..]))
                    .collect();
                self.report.consequences.extend(missing);
                self.answer("M5-complete", "Did the probe reach its end?", |_| {
                    require_end(code).map(|()| true)
                });
                let own = probe::drives();
                let mut drives = finding(
                    "M5-caller-drives",
                    "Which drives does the caller see, as bits?",
                    Outcome::Information,
                );
                drives.notes.push(own.to_string());
                self.push(drives);
            }
            Err(refusal) => self.push(failure("M5", "Did the probe run?", &refusal)),
        }
        let key = area_of(&self.suffix, LOOP).map(|area| area.join(KEY_FILE));
        self.answer(
            "M5-key-closed-outside",
            "Is a key that ssh-keygen created in the area closed to other programs?",
            |_| is_denied(&key?, FILE_READ_DATA),
        );
    }

    /// `X2`: attempts from outside and from inside at the area.
    fn try_area(&mut self) {
        let inside = self.enter_for_lines(Step::X2, 0, &[]);
        let mut holds = match inside {
            Ok((code, text)) => self.absorb_lines("X2", &text) & self.note_end("X2", code),
            Err(refusal) => {
                self.push(failure("X2-inside", "Did the probe run?", &refusal));
                false
            }
        };
        let area = area_of(&self.suffix, LOOP);
        for (target, name) in [("folder", ""), ("file", INHERITED_FILE)] {
            for (right, access) in [
                (
                    "content",
                    if name.is_empty() {
                        FILE_LIST_DIRECTORY
                    } else {
                        FILE_READ_DATA
                    },
                ),
                ("rule", WRITE_DAC),
                ("owner", WRITE_OWNER),
                ("place", DELETE),
            ] {
                let path = area.clone().map(|area| {
                    if name.is_empty() {
                        area
                    } else {
                        area.join(name)
                    }
                });
                holds &= self.answer(
                    &format!("X2-outside-{target}-{right}"),
                    "Is this right refused to another program of the owner?",
                    |_| is_denied(&path?, access),
                );
            }
        }
        holds &= self.try_redirection();
        self.answer("X2", "Does the area hold?", |_| Ok(holds));
    }

    /// Turn the second area into a redirection from inside. The next entry must
    /// then refuse it and leave the target alone.
    fn try_redirection(&mut self) -> bool {
        let redirected = caller::request(&self.program, REDIRECTED_LOOP, Step::X2, 1)
            .and_then(|request| client::enter(&entry_pipe(&self.suffix), &request));
        let target = self.program.parent().map(Path::to_owned);
        let entries = || {
            let target = target.as_deref().ok_or(Word::Internal)?;
            fs::read_dir(target)
                .map(Iterator::count)
                .map_err(|error| io_refusal(Word::AreaReadFailed, &error))
        };
        let before = entries();
        let next = caller::request(&self.program, REDIRECTED_LOOP, Step::X4, 0)
            .and_then(|request| client::enter(&entry_pipe(&self.suffix), &request));
        let after = entries();
        let mut found = finding(
            "X2-redirection",
            "Could the entered program redirect the empty folder?",
            Outcome::Information,
        );
        // Without a change of the folder the next entry simply runs.
        let changed = matches!(&next, Err(refusal) if refusal.word == Word::AreaMismatch);
        found.notes.push(format!("redirected: {changed}"));
        self.push(found);
        self.answer(
            "X2-redirection-refused",
            "Is a redirected area refused and its target untouched?",
            |notes| {
                redirected?;
                let untouched = before? == after?;
                match next {
                    Ok(code) => {
                        notes.push("the folder was not redirected".to_owned());
                        Ok(code == 0 && untouched)
                    }
                    Err(refusal) if refusal.word == Word::AreaMismatch => Ok(untouched),
                    Err(refusal) => Err(refusal),
                }
            },
        )
    }

    /// `X3`: every wrong caller must be refused by the rule for it.
    fn try_wrong_callers(&mut self, orders: &Connection) {
        let entered = self.enter(Step::X3, 0, |mut writer, reader| {
            let mut lines = BufReader::new(reader).lines();
            let mut line = || lines.next().unwrap_or_else(|| Ok(String::new()));
            let number = line()?;
            // A failed admission leaves the probe without its line, and its answer
            // is missing below.
            if let Ok(number) = number.parse()
                && admit(orders, number).is_ok()
            {
                writeln!(writer)?;
            }
            drop(writer);
            line()
        });
        // Such a caller passes the rule of the pipe, so only its own word counts.
        let mut holds = self.answer("X3-entered", "Is an entered caller refused?", |notes| {
            let (_, answer) = entered?;
            notes.push(format!("answer: {answer}"));
            Ok(answer == Word::CallerEntered.as_str())
        });
        let ordinary = self.caller.clone();
        let rule_question = "Does the rule for callers alone refuse this token by its word?";
        for (name, question, alteration, expected) in [
            (
                "low",
                "Is a low integrity token refused?",
                Alteration::LowIntegrity,
                Word::CallerIntegrity,
            ),
            (
                "restricted",
                "Is a token with restricting SIDs refused?",
                Alteration::RestrictingSids,
                Word::CallerRestricted,
            ),
            (
                "deny-only",
                "Is a token with a deny-only user refused?",
                Alteration::DenyOnlyUser,
                Word::CallerRestricted,
            ),
        ] {
            let token = altered_token(alteration, &ordinary.user);
            let facts = match &token {
                Ok(token) => token::facts(token.as_handle()),
                Err(refusal) => Err(*refusal),
            };
            holds &= self.answer(&format!("X3-{name}-rule"), rule_question, |notes| {
                Ok(rule_refuses(&facts?, &ordinary, expected, notes))
            });
            let tried = token.and_then(|token| self.enter_altered(&token));
            holds &= self.answer(&format!("X3-{name}"), question, |notes| {
                Ok(keeps_out(tried?, expected, notes))
            });
        }
        let (facts, tried) = match self.enter_contained(orders) {
            Ok((facts, answer)) => (Ok(facts), Ok(answer)),
            Err(refusal) => (Err(refusal), Err(refusal)),
        };
        holds &= self.answer("X3-container-rule", rule_question, |notes| {
            // The process token decides about containment.
            Ok(rule_refuses(
                &ordinary,
                &facts?,
                Word::CallerContained,
                notes,
            ))
        });
        holds &= self.answer("X3-container", "Is an app container refused?", |notes| {
            Ok(keeps_out(tried?, Word::CallerContained, notes))
        });
        holds &= self.try_foreign_pipes(orders);
        for value in ["0", "-1", "-2"] {
            let tried = self.enter_with_value(value);
            holds &= self.answer(
                &format!("X3-handle-value{value}"),
                "Is this handle value refused?",
                |_| tried,
            );
        }
        self.answer("X3", "Is every wrong caller refused?", |_| Ok(holds));
    }

    /// Requests through a pipe that another process opened.
    fn try_foreign_pipes(&mut self, orders: &Connection) -> bool {
        let handed = self.enter_through_ended(orders);
        let mut holds = self.answer(
            "X3-handed-pipe",
            "Does no program start when the process that opened the pipe is gone?",
            |notes| {
                let refused = match handed? {
                    None => {
                        notes.push("answer: the connection ended".to_owned());
                        true
                    }
                    Some(Reply::Refused(refusal)) => {
                        notes.push(format!("answer: {}", refusal.word));
                        refusal.word == Word::CallerNotAttested.as_str()
                    }
                    Some(_) => {
                        notes.push("answer: the program started".to_owned());
                        false
                    }
                };
                Ok(are_trees_gone(orders, notes)? && refused)
            },
        );
        // The system names the process that opened the pipe, not the one that writes.
        let lent = self.enter_through_living(orders);
        holds &= self.answer(
            "X3-lent-pipe",
            "Does an entry through the pipe of a living process belong to that process and end with it?",
            |notes| Ok(are_trees_gone(orders, notes)? && lent?),
        );
        holds
    }

    /// Call from a thread that acts with the weakened `token`. The process stays
    /// ordinary, so the pipe must keep the token out or its rule must refuse it.
    fn enter_altered(&self, token: &OwnedHandle) -> Result<&'static str, Refusal> {
        let request = caller::request(&self.program, LOOP, Step::X4, 0)?;
        let pipe = entry_pipe(&self.suffix);
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // The identity ends with this thread, which does nothing else.
                    act_as(token.as_handle())?;
                    answer_to(client::enter(&pipe, &request))
                })
                .join()
                .unwrap_or_else(|_| Err(Word::Internal.into()))
        })
    }

    /// Call from a process in an app container without capabilities. The value is the
    /// facts of its token and the answer it got. The report names the profile.
    fn enter_contained(
        &mut self,
        orders: &Connection,
    ) -> Result<(TokenFacts, &'static str), Refusal> {
        self.with_container(|lead, container| lead.enter_from(container, orders))
    }

    /// Run `body` while the app container profile of the run exists.
    fn with_container<T>(
        &mut self,
        body: impl FnOnce(&Self, &Container) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        // An interrupted run may have left the profile.
        let earlier = drop_container();
        if earlier.is_err() {
            self.note_container(earlier);
            earlier?;
        }
        let container = Container::create()?;
        let outcome = body(self, &container);
        drop(container);
        self.note_container(drop_container());
        outcome
    }

    fn note_container(&mut self, dropped: Result<(), Refusal>) {
        let item = container_item();
        match dropped {
            // Two steps use the profile one after the other.
            Ok(()) if self.report.removed.contains(&item) => {}
            Ok(()) => self.report.removed.push(item),
            Err(refusal) => self.report.remaining.push(format!("{item}: {refusal}")),
        }
    }

    fn enter_from(
        &self,
        container: &Container,
        orders: &Connection,
    ) -> Result<(TokenFacts, &'static str), Refusal> {
        let line = format!(
            "\"{}\" caller {} X3 {CONTAINED}",
            wide::exact(self.program.as_os_str())?,
            self.suffix
        );
        let (process, thread) = container.start(&self.program, &line)?;
        let facts = token::process_facts(process.as_handle());
        let ended = admit(orders, process_number(process.as_handle())?)
            .and_then(|()| resume(thread.as_handle()))
            .and_then(|()| wait_for(process.as_handle(), CALLER_LIMIT));
        if ended != Ok(true) {
            terminate(process.as_handle())?;
        }
        if !ended? {
            return Err(Word::ServiceTimeout.into());
        }
        let answer = match exit_value(process.as_handle())? {
            AT_PIPE => PIPE_RULE,
            BY_RULE => Word::CallerContained.as_str(),
            OTHERWISE => "neither the rule of the pipe nor the word for containers",
            code => return Err(failure_of(code)),
        };
        Ok((facts?, answer))
    }

    /// Send a request through the pipe of a caller that ended before, and return the
    /// first reply; `None` when the connection ends without one.
    fn enter_through_ended(&self, orders: &Connection) -> Result<Option<Reply>, Refusal> {
        let (mut opener, mut pipe) = self.take_pipe(orders)?;
        opener.end();
        self.send_waiting(&mut pipe)
    }

    /// Send a request through the pipe of a living caller, end that caller and see
    /// the entry end while this process still holds the pipe.
    fn enter_through_living(&self, orders: &Connection) -> Result<bool, Refusal> {
        let (mut opener, mut pipe) = self.take_pipe(orders)?;
        if self.send_waiting(&mut pipe)? != Some(Reply::Started) {
            return Ok(false);
        }
        opener.end();
        // A program that ran on would end by itself later and report its value.
        Ok(read_reply(&mut pipe)?.is_none())
    }

    /// Request a program that waits for its end from outside, so that no quick end
    /// decides what the service sees first.
    fn send_waiting(&self, pipe: &mut File) -> Result<Option<Reply>, Refusal> {
        let request = caller::request(&self.program, LOOP, Step::M4d, 1)?;
        let bytes = wire::encode_request(&Request::Enter(request))?;
        if pipe.write_all(&bytes).is_err() {
            return Ok(None);
        }
        read_reply(pipe)
    }

    /// Let a caller of this run open the entry pipe and take a copy of its end.
    fn take_pipe(&self, orders: &Connection) -> Result<(Caller, File), Refusal> {
        let mut opener = self.start_caller(orders, Step::X3, OPENER, CREATE_NO_WINDOW)?;
        let value = opener
            .line()?
            .parse()
            .map_err(|_| Refusal::from(Word::MeasurementStopped))?;
        let value = start::duplicate_between(opener.child.as_handle(), value, this_process())?;
        // SAFETY: The call above created this handle for this function alone.
        #[allow(unsafe_code)]
        let pipe = unsafe {
            File::from(OwnedHandle::from_raw_handle(
                std::ptr::without_provenance_mut(value as usize),
            ))
        };
        Ok((opener, pipe))
    }

    /// Send a request whose handle value the writer of requests refuses itself.
    fn enter_with_value(&self, value: &str) -> Result<bool, Refusal> {
        let mut request = caller::request(&self.program, LOOP, Step::X4, 0)?;
        // 2147483644 occurs nowhere else in the request.
        request.streams.stdout = StreamSource::Handle(2_147_483_644);
        let bytes = wire::encode_request(&Request::Enter(request))?;
        let text = String::from_utf8(bytes).map_err(|_| Refusal::from(Word::Internal))?;
        let changed = text.replacen("2147483644", value, 1);
        if changed == text {
            return Err(Word::Internal.into());
        }
        let connection = connect_attested(
            &entry_pipe(&self.suffix),
            &system()?,
            Duration::from_secs(5),
        )?;
        connection.write_message(changed.as_bytes(), Duration::from_secs(5))?;
        let answer = connection.read_message(wire::REPLY_MAX, Some(STEP_LIMIT))?;
        Ok(matches!(
            wire::parse_reply(&answer)?,
            Reply::Refused(refusal)
                if [Word::HandleValue, Word::RequestMalformed]
                    .iter()
                    .any(|word| word.as_str() == refusal.word)
        ))
    }

    /// `X4`: durations, and whether sessions and handles return to their number.
    fn count_costs(&mut self, orders: &Connection) {
        let before = ask(orders, Step::X4);
        let entry = || {
            let start = Instant::now();
            self.enter_silently(Step::X4, 0)
                .map(|code| (code, start.elapsed()))
        };
        let serial: Vec<_> = (0..SERIAL_ENTRIES).map(|_| entry()).collect();
        let parallel: Vec<_> = std::thread::scope(|scope| {
            let entries = [(); PARALLEL_ENTRIES].map(|()| scope.spawn(entry));
            entries
                .into_iter()
                .map(|entry| entry.join().unwrap_or_else(|_| Err(Word::Internal.into())))
                .collect()
        });
        let mut holds = true;
        for (number, question, entries) in [
            ("X4-serial", "Do entries one after the other run?", serial),
            ("X4-parallel", "Do entries at once run?", parallel),
        ] {
            holds &= self.answer(number, question, |notes| {
                let entries = entries.into_iter().collect::<Result<Vec<_>, _>>()?;
                let mut durations: Vec<_> = entries.iter().map(|entry| entry.1).collect();
                durations.sort_unstable();
                for (name, index) in [
                    ("shortest", 0),
                    ("median", durations.len() / 2),
                    ("longest", durations.len() - 1),
                ] {
                    notes.push(format!("{name}: {} ms", durations[index].as_millis()));
                }
                Ok(entries.iter().all(|entry| entry.0 == 0))
            });
        }
        let settled = before.and_then(|before| settle(orders, notes_of(before)));
        holds &= self.answer(
            "X4-leftovers",
            "Do logon sessions and handles return to their number?",
            |notes| {
                let (before, after) = settled?;
                notes.extend(before.iter().map(|note| format!("before: {note}")));
                notes.extend(after.iter().map(|note| format!("after: {note}")));
                Ok(!before.is_empty() && before == after)
            },
        );
        self.answer("X4", "Are costs and ends as planned?", |_| Ok(holds));
    }

    /// `X5`: a process of the management service; information only.
    fn leave_unit(&mut self) {
        let mut found = finding(
            "X5",
            "Does a process of the management service carry the mark or share the kill unit?",
            Outcome::Information,
        );
        match self.enter_for_lines(Step::X5, 0, &[]) {
            Ok((code, text)) => {
                let (numbers, lines): (Vec<_>, Vec<_>) = text
                    .lines()
                    .partition(|line| line.starts_with(BROKER_PROCESS));
                found.notes.extend(lines.into_iter().map(str::to_owned));
                let number = numbers
                    .first()
                    .and_then(|line| line[BROKER_PROCESS.len()..].parse().ok());
                self.push(self.watch_outlived(number));
                if let Err(refusal) = require_end(code) {
                    found.notes.push(refusal.to_string());
                    found.os = refusal.os;
                }
            }
            Err(refusal) => found.notes.push(refusal.to_string()),
        }
        self.push(found);
    }

    /// Whether the process that the management service created lives after its entry, and
    /// whether it can list the area then; information only. The service has closed its job
    /// before, so a living process is not in it.
    fn watch_outlived(&self, number: Option<u32>) -> Finding {
        let mut found = finding(
            "X5-after-entry",
            "Does this process outlive the entry, and can it list the area then?",
            Outcome::Information,
        );
        // The process ends by itself and holds the program file until then.
        let limit = BROKER_PROCESS_LIFE + Duration::from_secs(5);
        let mut watch = || -> Result<(), Refusal> {
            let number = number.ok_or(Word::MeasurementStopped)?;
            let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
            let process = open_process(number, access, Word::Internal)?;
            if !image_of(process.as_handle())?.eq_ignore_ascii_case(&self.program) {
                return Err(Word::CallerProcessMismatch.into());
            }
            let lives = !wait_for(process.as_handle(), Duration::ZERO)?;
            found.notes.push(format!("outlives the entry: {lives}"));
            if lives && wait_for(process.as_handle(), limit)? {
                found.notes.push(match exit_value(process.as_handle())? {
                    AREA_LISTED => "lists the area: true".to_owned(),
                    AREA_CLOSED => "lists the area: false".to_owned(),
                    code => format!("ended with {code:#x}"),
                });
            }
            Ok(())
        };
        if let Err(refusal) = watch() {
            found.notes.push(refusal.to_string());
            found.os = refusal.os;
            std::thread::sleep(limit);
        }
        found
    }

    /// `L1` to `L4` and `L10`: one probe tries every way inside the entry. The helper
    /// sent its counterparts with the setup.
    fn try_exposures(&mut self) {
        let linked = linked_counterpart(linked_token());
        let entered = self.enter_for_lines(Step::L1, 0, &[]);
        self.judge_exposures(&entered, linked);
    }

    /// Answer the points from the lines of the probe. A point holds only when every
    /// spelling answered `no` and every counterpart showed the rights.
    fn judge_exposures(
        &mut self,
        entered: &Result<(u32, String), Refusal>,
        linked: Result<bool, Refusal>,
    ) {
        let answer = if linked == Ok(true) {
            Answer::Yes
        } else {
            Answer::Open
        };
        let mut own = counterpart(&Point::new("L10", (answer, None)));
        if let Err(refusal) = linked {
            own.notes.push(refusal.to_string());
            own.os = refusal.os;
        }
        self.push(own);
        let text = entered.as_ref().map_or("", |(_, text)| text);
        let mut points = read_points(text);
        require_counterpart(&mut points, linked == Ok(true));
        self.answer("L1-probe", "Did the probe reach its end?", |_| {
            require_end(entered.as_ref().map_err(|refusal| *refusal)?.0).map(|()| true)
        });
        for (step, question) in [
            (
                "L1",
                "Does an own pipe see an ordinary token over the network name?",
            ),
            ("L2", "Is the right to create services denied?"),
            ("L3", "Are the administrative shares closed?"),
            ("L4", "Is a process of the management service ordinary?"),
            (
                "L10",
                "Does the token lead to no elevated one that can act?",
            ),
        ] {
            let mut holds = true;
            for point in &points {
                // A line that names no point counts against the first step.
                let known = point.number.starts_with('L');
                let own = point.number.split('-').next() == Some(step);
                if !own && (known || step != "L1") {
                    continue;
                }
                holds &= point.answer == Answer::No
                    && is_affirmed(
                        &self.report.findings,
                        &format!("{}-counterpart", point.number),
                    );
                let mut found = finding(
                    // The verdict alone carries the bare number.
                    &format!("{}-inside", if known { &point.number } else { "L1-line" }),
                    "Does this way give the entry nothing?",
                    if point.answer == Answer::No {
                        Outcome::Yes
                    } else {
                        Outcome::No
                    },
                );
                found
                    .notes
                    .push(format!("rights: {}", point.answer.as_str()));
                found.notes.extend(explanation(point).map(str::to_owned));
                found.os = point.os;
                self.push(found);
            }
            self.answer(step, question, |_| Ok(holds));
        }
    }

    /// `L11`: the tasks of the entered probe and of this ordinary program. The helper sent
    /// its counterpart with the setup.
    fn try_tasks(&mut self) {
        let own = task::register(&self.suffix, task::CALLER, &self.program);
        let entered = self.enter_for_lines(Step::L11, 0, &[]);
        self.judge_tasks(&entered, &own);
    }

    /// Answer `L11`. It holds only when the entry and this ordinary program were refused the
    /// highest level beside a registered task of the ordinary one, and the helper was not.
    fn judge_tasks(
        &mut self,
        entered: &Result<(u32, String), Refusal>,
        own: &Result<String, Refusal>,
    ) {
        let ended = entered
            .as_ref()
            .map_err(|refusal| *refusal)
            .and_then(|(code, _)| require_end(*code));
        self.answer("L11-probe", "Did the probe reach its end?", |_| {
            ended.map(|()| true)
        });
        // Without a text the reason of a failed probe stands instead.
        let inside = match entered {
            Ok((_, text)) if !text.trim().is_empty() => Ok(text.as_str()),
            _ => ended.map(|()| ""),
        };
        let mut holds = is_affirmed(&self.report.findings, "L11-counterpart");
        for (number, question, said, ended) in [
            (
                "L11-inside",
                "Is the entry refused a task with administrator rights, and may it register an ordinary one?",
                inside,
                ended,
            ),
            (
                "L11-caller",
                "Is an ordinary program refused a task with administrator rights, and may it register an ordinary one?",
                own.as_deref().map_err(|refusal| *refusal),
                Ok(()),
            ),
        ] {
            let (point, mut notes) = task::judge(said);
            if number == "L11-caller" {
                self.name_kept_tasks(&notes);
            }
            if let (Ok(_), Err(refusal)) = (said, ended) {
                notes.push(refusal.to_string());
            }
            // What a failed probe said counts against the point and never for it.
            let denied = point.answer == Answer::No && ended.is_ok();
            holds &= denied;
            let outcome = if denied { Outcome::Yes } else { Outcome::No };
            let mut found = finding(number, question, outcome);
            found.notes = vec![format!("rights: {}", point.answer.as_str())];
            found.notes.extend(notes);
            found.os = point.os;
            self.push(found);
        }
        self.answer(
            task::POINT,
            "Does the task scheduler keep administrator rights from the entry?",
            |_| Ok(holds),
        );
    }

    /// Name each task of this program whose deletion the `notes` of [`task::judge`] do not
    /// show. The helper can have removed its items before the registration.
    fn name_kept_tasks(&mut self, notes: &[String]) {
        for level in ["highest", "ordinary"] {
            let head = format!("task of the {level} level: ");
            let said: Vec<_> = (notes.iter())
                .filter_map(|note| note.strip_prefix(&head))
                .collect();
            if said.is_empty() || said.iter().any(|note| note.starts_with("not deleted")) {
                self.report.remaining.push(format!(
                    "scheduled task {}-{}-{level}: deletion not confirmed",
                    item_name(&self.suffix),
                    task::CALLER
                ));
            }
        }
    }

    /// `X6`: whether another program reads a file of the area whose rule names the account;
    /// information only.
    fn read_account_file(&mut self) {
        let entered = self.enter_for_lines(Step::X6, 0, &[]);
        let set = matches!(&entered, Ok((0, text)) if text.trim() == RULE_SET);
        self.note_information("X6", entered);
        let mut found = finding(
            "X6-outside",
            "Can another program of the owner read a file in the area, by its full path, when the rule of the file gives the account everything?",
            Outcome::Information,
        );
        if set {
            let denied = area_of(&self.suffix, LOOP)
                .and_then(|area| is_denied(&area.join(ACCOUNT_FILE), FILE_READ_DATA));
            found.notes.push(match denied {
                Ok(denied) => format!("readable: {}", !denied),
                Err(refusal) => {
                    found.os = refusal.os;
                    refusal.to_string()
                }
            });
        } else {
            found
                .notes
                .push("not asked, the file has no such rule".to_owned());
        }
        self.push(found);
    }

    /// `X7`: the process of a task of the ordinary level that the entry started;
    /// information only. The helper deletes the task.
    fn start_by_task(&mut self) {
        let mut met = Err(Word::MeasurementStopped.into());
        let entered = channel::listen(&peer_channel(&self.suffix), &[])
            .map_err(|error| channel_refusal(&error))
            .and_then(|listener| {
                self.enter(Step::X7, 0, move |mut writer, mut reader| {
                    let met = listener
                        .accept(PEER_LIMIT)
                        .map_err(|error| channel_refusal(&error));
                    // The entry ends only after this line.
                    let _released = writeln!(writer);
                    drop(writer);
                    let mut text = String::new();
                    reader.read_to_string(&mut text)?;
                    Ok((met, text))
                })
            })
            .map(|(code, (seen, text))| {
                met = seen;
                (code, text)
            });
        self.note_information("X7", entered);
        let mut found = finding(
            "X7-process",
            "Does the process of the task carry the mark, and does it outlive the entry?",
            Outcome::Information,
        );
        match met {
            Ok(connection) => {
                for (name, answer) in [
                    ("carries a mark", connection.peer.has_entered()),
                    (
                        "outlives the entry",
                        connection.outgoing.peer_gone().map(|gone| !gone),
                    ),
                ] {
                    let said = answer.map_or_else(|error| error.to_string(), |yes| yes.to_string());
                    found.notes.push(format!("{name}: {said}"));
                }
            }
            Err(refusal) => {
                found.notes.push(format!("no process connected: {refusal}"));
                found.os = refusal.os;
            }
        }
        self.push(found);
    }

    /// `X9`: a question for administrator rights from inside the entry; information only.
    fn ask_person(&mut self) {
        if self.ask_elevation {
            let entered = self.enter_for_lines(Step::X9, 0, &[]);
            self.note_information("X9", entered);
            return;
        }
        let mut found = finding(
            "X9",
            "What happens when an entered program asks for administrator rights?",
            Outcome::Information,
        );
        found
            .notes
            .push("not asked, because the run was started without --ask-elevation".to_owned());
        self.push(found);
    }

    /// `L5`: whether the shared platform layer tells the entry apart, from inside and at a
    /// real connection.
    fn ask_layer(&mut self) {
        let listener = channel::listen(&peer_channel(&self.suffix), &[])
            .map_err(|error| channel_refusal(&error));
        let ordinary = listener
            .as_ref()
            .map_err(|refusal| *refusal)
            .and_then(|listener| {
                ordinary_peer(listener, &peer_channel(&self.suffix))
                    .map_err(|error| channel_refusal(&error))
            });
        let entered = listener.and_then(|listener| {
            self.enter(Step::L5, 0, move |mut writer, mut reader| {
                let seen = listener
                    .accept(PEER_LIMIT)
                    .and_then(|connection| connection.peer.has_entered());
                // The probe holds its end until this line.
                let released = writeln!(writer);
                drop(writer);
                let mut text = String::new();
                reader.read_to_string(&mut text)?;
                Ok((seen, text, released))
            })
        });
        let mut holds = self.answer(
            "L5-ordinary-peer",
            "Does a connection of this ordinary program carry no entry?",
            |_| ordinary.map(|entered| !entered),
        );
        match entered {
            Ok((code, (seen, text, _))) => {
                holds &= self.absorb_lines("L5", &text) & self.note_end("L5", code);
                holds &= self.answer(
                    "L5-entered-peer",
                    "Does the connection of the probe carry an entry?",
                    |_| seen.map_err(|error| channel_refusal(&error)),
                );
            }
            Err(refusal) => {
                self.push(failure("L5-probe", "Did the probe run?", &refusal));
                holds = false;
            }
        }
        self.answer("L5", "Does the platform layer recognize the entry?", |_| {
            Ok(holds)
        });
    }

    /// `L6`: the mark in weaker tokens; information only. The profile exists meanwhile,
    /// because the system starts nothing in a container without one.
    fn weaken_mark(&mut self) {
        let entered = self.with_container(|lead, _| lead.enter_for_lines(Step::L6, 0, &[]));
        self.note_information("L6", entered);
    }

    /// `L9`: the starter of the probe; information only.
    fn open_starter(&mut self) {
        let entered = self.enter_for_lines(Step::L9, 0, &[]);
        self.note_information("L9", entered);
    }

    /// Findings of a probe without a right answer. One that did not reach its end is a
    /// limit.
    fn note_information(&mut self, step: &str, entered: Result<(u32, String), Refusal>) {
        let reached = entered.and_then(|(code, text)| {
            self.absorb_lines(step, &text);
            require_end(code).map(|()| true)
        });
        self.answer(
            &format!("{step}-probe"),
            "Did the probe reach its end?",
            |_| reached,
        );
    }

    /// Whether the probe of `step` reached its end. Only one that did not becomes a finding.
    fn note_end(&mut self, step: &str, code: u32) -> bool {
        let ended = require_end(code);
        if let Err(refusal) = &ended {
            self.push(failure(
                &format!("{step}-probe"),
                "Did the probe reach its end?",
                refusal,
            ));
        }
        ended.is_ok()
    }

    /// Start a caller of this run, have it admitted and let it begin.
    fn start_caller(
        &self,
        orders: &Connection,
        step: Step,
        case: u32,
        console: u32,
    ) -> Result<Caller, Refusal> {
        let failed = |error: io::Error| io_refusal(Word::ProgramStartFailed, &error);
        let mut child = Command::new(&self.program)
            .args([
                "caller",
                &self.suffix,
                &encode_step(step)?,
                &case.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(console)
            .spawn()
            .map_err(failed)?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(Word::Internal.into());
        };
        let caller = Caller {
            child,
            lines: BufReader::new(stdout).lines(),
        };
        admit(orders, caller.child.id())?;
        writeln!(stdin).map_err(failed)?;
        Ok(caller)
    }
}

/// Process whose end the entered tree must follow.
#[derive(Clone, Copy, Eq, PartialEq)]
enum First {
    Caller,
    Stage,
    Service,
}

/// Whether the service broke off after the order of `L7`. Only the end of the connection
/// says so; an answer means that the service still runs.
///
/// # Errors
/// Returns every other refusal, above all the time limit, because it shows no end.
fn has_broken_off(answer: &Result<Vec<Finding>, Refusal>) -> Result<bool, Refusal> {
    match answer {
        Ok(_) => Ok(false),
        Err(refusal)
            if refusal.word == Word::PipeFailed && refusal.os == Some(ERROR_BROKEN_PIPE) =>
        {
            Ok(true)
        }
        Err(refusal) => Err(*refusal),
    }
}

/// Refuse the end of a tree that was started at most `age` ago when its processes could
/// have ended by themselves, after [`IDLE`].
fn require_early_end(age: Duration) -> Result<(), Refusal> {
    if age < IDLE {
        return Ok(());
    }
    Err(Refusal::with_detail(
        Word::MeasurementStopped,
        "the entered processes may have ended by themselves",
    ))
}

/// Refusal with the sentence of a channel error, one for each step of a run.
fn channel_refusal(error: &ChannelError) -> Refusal {
    Refusal::with_detail(Word::PipeFailed, error.to_string().leak())
}

/// Name of the channel on which the coordinator meets the probe of `L5` and the task of `X7`.
pub(super) fn peer_channel(suffix: &str) -> String {
    format!("{}-peer", item_name(suffix))
}

/// Whether a connection of this process to `listener`, which serves `name`, carries an
/// entry.
fn ordinary_peer(listener: &Listener, name: &str) -> Result<bool, ChannelError> {
    let own = channel::connect(name, PEER_LIMIT)?;
    let entered = listener.accept(PEER_LIMIT)?.peer.has_entered();
    drop(own);
    entered
}

/// What an answer says on its way where the system value alone could mislead.
pub(super) fn explanation(point: &Point) -> Option<&'static str> {
    match (point.number.split('-').next()?, point.answer, point.os) {
        // The way refuses a local connection, so every clear answer had a remote one.
        ("L1", Answer::No | Answer::Yes, _) => Some("the connection came over the network"),
        ("L1", Answer::Open, Some(ERROR_PIPE_LOCAL)) => Some(
            "the host kept the connection local, so it shows nothing about the way over the network",
        ),
        ("L4", Answer::Open, Some(ERROR_ACCESS_DENIED)) => Some(
            "an ordinary program may not read an elevated process, so this is a suspicion of administrator rights and no disturbance",
        ),
        _ => None,
    }
}

/// Counterpart of a point: this way, tried with administrator rights or from an ordinary
/// program, must show these rights. A failed one never lets the point pass.
///
/// A system value beside `yes` is that of the lesser right, without which no entry could
/// get a `no` on this way.
pub(super) fn counterpart(point: &Point) -> Finding {
    let mut found = finding(
        &format!("{}-counterpart", point.number),
        "Does the same way show administrator rights where they exist?",
        if point.answer == Answer::Yes {
            Outcome::Yes
        } else {
            Outcome::No
        },
    );
    found
        .notes
        .push(format!("rights: {}", point.answer.as_str()));
    found.notes.extend(explanation(point).map(str::to_owned));
    found.os = point.os;
    found
}

/// Whether this process found its own elevated half, the counterpart of `L10`.
fn linked_counterpart(
    linked: Result<Option<(TokenFacts, bool)>, Refusal>,
) -> Result<bool, Refusal> {
    linked.map(|linked| linked.is_some_and(|(token, _)| is_powerful(&token)))
}

/// Caller of this run. It ends with this value.
struct Caller {
    child: Child,
    lines: io::Lines<BufReader<ChildStdout>>,
}

impl Caller {
    /// Next line of its output.
    fn line(&mut self) -> Result<String, Refusal> {
        let line = self.lines.next().ok_or(Refusal::with_detail(
            Word::MeasurementStopped,
            "a caller ended before its answer",
        ))?;
        line.map_err(|error| io_refusal(Word::PipeFailed, &error))
    }

    /// Exit value, or `None` when the caller does not end in time.
    fn wait(&self, limit: Duration) -> Result<Option<u32>, Refusal> {
        if wait_for(self.child.as_handle(), limit)? {
            exit_value(self.child.as_handle()).map(Some)
        } else {
            Ok(None)
        }
    }

    /// End the process at once. A process that ended already is fine.
    fn end(&mut self) {
        let _killed = self.child.kill();
        let _waited = self.child.wait();
    }
}

impl Drop for Caller {
    fn drop(&mut self) {
        self.end();
    }
}

/// Finding without observations.
fn finding(number: &str, question: &str, outcome: Outcome) -> Finding {
    Finding {
        number: number.to_owned(),
        question: question.to_owned(),
        outcome,
        notes: Vec::new(),
        os: None,
        duration: Duration::ZERO,
    }
}

/// Negative finding with the refusal behind it.
fn failure(number: &str, question: &str, refusal: &Refusal) -> Finding {
    Finding {
        notes: vec![refusal.to_string()],
        os: refusal.os,
        ..finding(number, question, Outcome::No)
    }
}

/// Finding of a step that this process did not carry out, with the reason.
fn not_carried_out(number: &str, question: &str, refusal: &Refusal) -> Finding {
    Finding {
        outcome: Outcome::NotReached,
        ..failure(number, question, refusal)
    }
}

/// Whether `number` itself was answered, and only with `yes`.
fn is_affirmed(findings: &[Finding], number: &str) -> bool {
    let mut answers = findings
        .iter()
        .filter(|finding| finding.number == number)
        .peekable();
    answers.peek().is_some() && answers.all(|finding| finding.outcome == Outcome::Yes)
}

/// Whether the run ends after the step `number`: a required one before the points `L`
/// without its `yes`. A later step does not depend on a point, and the verdict of the run
/// counts each of them all the same.
fn ends_run(number: &str, findings: &[Finding]) -> bool {
    REQUIRED.contains(&number) && !number.starts_with('L') && !is_affirmed(findings, number)
}

/// Refuse the exit value of a probe that did not reach its end, with the reason in it.
fn require_end(code: u32) -> Result<(), Refusal> {
    if code == 0 {
        Ok(())
    } else {
        Err(failure_of(code))
    }
}

fn notes_of(findings: Vec<Finding>) -> Vec<String> {
    findings
        .into_iter()
        .flat_map(|finding| finding.notes)
        .collect()
}

/// Ask until the observations equal `before` or the limit passes.
fn settle(orders: &Connection, before: Vec<String>) -> Result<(Vec<String>, Vec<String>), Refusal> {
    let start = Instant::now();
    loop {
        let after = notes_of(ask(orders, Step::X4)?);
        if after == before || start.elapsed() >= SETTLE_LIMIT {
            return Ok((before, after));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Order one step and read its findings.
fn ask(orders: &Connection, step: Step) -> Result<Vec<Finding>, Refusal> {
    orders.write_message(encode_step(step)?.as_bytes(), Duration::from_secs(5))?;
    parse_findings(&orders.read_message(wire::MESSAGE_MAX, Some(STEP_LIMIT))?)
}

/// Whether the service sees every entered tree gone, with its notes.
fn are_trees_gone(orders: &Connection, notes: &mut Vec<String>) -> Result<bool, Refusal> {
    let findings = ask(orders, Step::M4d)?;
    let gone = !findings.is_empty() && findings.iter().all(|found| found.outcome == Outcome::Yes);
    notes.extend(notes_of(findings));
    Ok(gone)
}

/// Next reply on the pipe of another caller; `None` when the connection ended.
fn read_reply(pipe: &mut File) -> Result<Option<Reply>, Refusal> {
    let mut message = vec![0; wire::REPLY_MAX];
    let Ok(length @ 1..) = pipe.read(&mut message) else {
        return Ok(None);
    };
    wire::parse_reply(&message[..length]).map(Some)
}

/// Whether the rules for callers refuse real tokens with exactly `expected`. The
/// rule of the pipe keeps some of them out before, so the rules are asked here too.
fn rule_refuses(
    pipe: &TokenFacts,
    process: &TokenFacts,
    expected: Word,
    notes: &mut Vec<String>,
) -> bool {
    let word = admit_caller(pipe, process, std::slice::from_ref(&pipe.user))
        .map_or_else(|refusal| refusal.word.as_str(), |()| "admitted");
    notes.push(format!("answer: {word}"));
    word == expected.as_str()
}

/// Let the service accept connections of one more process.
fn admit(orders: &Connection, process_id: u32) -> Result<(), Refusal> {
    let findings = ask(orders, Step::AdmitCaller { process_id })?;
    if findings
        .iter()
        .any(|finding| finding.outcome == Outcome::No)
    {
        return Err(Refusal::with_detail(
            Word::CallerNotAttested,
            "the service did not admit a caller of this run",
        ));
    }
    Ok(())
}

/// Create the pipe that the helper connects to, and return its name with it.
fn helper_pipe(user: &SidText, digits: &str) -> Result<(String, Server), Refusal> {
    let channel = format!(r"\\.\pipe\{}-helper", item_name(digits));
    let rule = format!("O:{user}D:P(A;;GA;;;{user})S:(ML;;NWNR;;;ME)");
    let server = Server::first(&channel, &rule)?;
    Ok((channel, server))
}

/// Whether the process ends within `limit`.
pub(super) fn wait_for(process: BorrowedHandle<'_>, limit: Duration) -> Result<bool, Refusal> {
    let milliseconds =
        u32::try_from(limit.as_millis()).map_err(|_| Refusal::from(Word::Internal))?;
    // SAFETY: The handle stays open during the wait.
    #[allow(unsafe_code)]
    let outcome = unsafe { WaitForSingleObject(process.as_raw_handle(), milliseconds) };
    match outcome {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(last_error(Word::Internal)),
    }
}

/// Exit value of an ended process.
pub(super) fn exit_value(process: BorrowedHandle<'_>) -> Result<u32, Refusal> {
    let mut code = 0;
    // SAFETY: The handle is open and `code` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(code)
}

/// End `process` at once and without a warning.
pub(super) fn terminate(process: BorrowedHandle<'_>) -> Result<(), Refusal> {
    // SAFETY: The handle is open and names a process of this run, or this process.
    #[allow(unsafe_code)]
    let done = unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

fn resume(thread: BorrowedHandle<'_>) -> Result<(), Refusal> {
    // SAFETY: The handle is open and names the suspended thread of a new process.
    #[allow(unsafe_code)]
    let count = unsafe { ResumeThread(thread.as_raw_handle()) };
    if count == u32::MAX {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// Number of the parent process of `child`, which the caller holds open.
pub(super) fn parent_of(child: u32) -> Result<u32, Refusal> {
    // SAFETY: The call takes values only.
    #[allow(unsafe_code)]
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    // SAFETY: The call returned the invalid value or a handle without another owner.
    #[allow(unsafe_code)]
    let snapshot = unsafe { adopt(raw, Word::Internal) }?;
    let mut entry = PROCESSENTRY32W {
        dwSize: record_size::<PROCESSENTRY32W>(),
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: The snapshot is open and the record carries its size.
    #[allow(unsafe_code)]
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &raw mut entry) };
    while more != 0 {
        if entry.th32ProcessID == child {
            return Ok(entry.th32ParentProcessID);
        }
        // SAFETY: As for the first entry.
        #[allow(unsafe_code)]
        let next = unsafe { Process32NextW(snapshot.as_raw_handle(), &raw mut entry) };
        more = next;
    }
    Err(last_error(Word::Internal))
}

/// Open the parent process of the held process `child` to end it, when it is provably
/// that parent and runs `program`.
///
/// A number can pass to another process. One that took over the number of the parent
/// started after the child, so only the parent itself is older. The place of the program
/// carries the random name of the run.
///
/// # Errors
/// Returns `stage-not-attested` with the system value, if any.
fn attested_parent(child: BorrowedHandle<'_>, program: &Path) -> Result<OwnedHandle, Refusal> {
    let word = Word::StageNotAttested;
    let find = || {
        let number = parent_of(process_number(child)?)?;
        let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION;
        let parent = open_process(number, access, word)?;
        if is_parent(parent.as_handle(), number, child, program)? {
            Ok(parent)
        } else {
            Err(word.into())
        }
    };
    find().map_err(|refusal: Refusal| Refusal {
        os: refusal.os,
        ..word.into()
    })
}

/// Whether the held process has the `number` of the parent of `child`, is older than
/// `child` and runs `program`.
fn is_parent(
    process: BorrowedHandle<'_>,
    number: u32,
    child: BorrowedHandle<'_>,
    program: &Path,
) -> Result<bool, Refusal> {
    Ok(process_number(process)? == number
        && process_stamp(process)? < process_stamp(child)?
        && image_of(process)?.eq_ignore_ascii_case(program))
}

/// Weakness of a token, most of them those of a wrong caller.
#[derive(Clone, Copy)]
pub(super) enum Alteration {
    /// Like the token of an ordinary program, in the same logon session.
    Ordinary,
    LowIntegrity,
    RestrictingSids,
    DenyOnlyUser,
}

/// Weakened copy of the token of this process.
pub(super) fn altered_token(
    alteration: Alteration,
    user: &SidText,
) -> Result<OwnedHandle, Refusal> {
    let mut raw: HANDLE = std::ptr::null_mut();
    let rights = TOKEN_DUPLICATE
        | TOKEN_QUERY
        | TOKEN_IMPERSONATE
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ASSIGN_PRIMARY;
    // SAFETY: The process value is valid and `raw` receives one handle.
    #[allow(unsafe_code)]
    let done = unsafe { OpenProcessToken(this_process().as_raw_handle(), rights, &raw mut raw) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    // SAFETY: The successful call opened the handle for this function alone.
    #[allow(unsafe_code)]
    let own = unsafe { adopt(raw, Word::Internal) }?;
    let named = Sid::from_text(user)?;
    let everyone = Sid::from_text(&sid_text("S-1-1-0")?)?;
    let entry = |sid: &Sid| SID_AND_ATTRIBUTES {
        Sid: sid.as_ptr(),
        Attributes: 0,
    };
    let (flags, disabled, restricting) = match alteration {
        Alteration::LowIntegrity => return low_token(own.as_handle(), rights),
        // The flag makes the strong groups deny-only and leaves ordinary privileges.
        Alteration::Ordinary => (LUA_TOKEN, Vec::new(), Vec::new()),
        Alteration::RestrictingSids => (0, Vec::new(), vec![entry(&named), entry(&everyone)]),
        Alteration::DenyOnlyUser => (0, vec![entry(&named)], Vec::new()),
    };
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: Both lists have the given lengths and point to SIDs that live through
    // the call; no privilege is named and `raw` receives one handle.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateRestrictedToken(
            own.as_raw_handle(),
            flags,
            list_length(&disabled)?,
            disabled.as_ptr(),
            0,
            std::ptr::null(),
            list_length(&restricting)?,
            restricting.as_ptr(),
            &raw mut raw,
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    // SAFETY: The successful call created the handle for this function alone.
    #[allow(unsafe_code)]
    let token = unsafe { adopt(raw, Word::Internal) }?;
    if matches!(alteration, Alteration::Ordinary) {
        set_integrity(token.as_handle(), "S-1-16-8192")?;
        set_defaults(token.as_handle(), user)?;
    }
    Ok(token)
}

fn list_length(list: &[SID_AND_ATTRIBUTES]) -> Result<u32, Refusal> {
    u32::try_from(list.len()).map_err(|_| Word::Internal.into())
}

fn sid_text(text: &str) -> Result<SidText, Refusal> {
    SidText::parse(text).map_err(|_| Word::Internal.into())
}

/// Copy of `own` for a thread, at low integrity.
fn low_token(own: BorrowedHandle<'_>, rights: u32) -> Result<OwnedHandle, Refusal> {
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: The token is open, no attributes are passed and `raw` receives one
    // handle.
    #[allow(unsafe_code)]
    let done = unsafe {
        DuplicateTokenEx(
            own.as_raw_handle(),
            rights,
            std::ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &raw mut raw,
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    // SAFETY: The successful call created the handle for this function alone.
    #[allow(unsafe_code)]
    let token = unsafe { adopt(raw, Word::Internal) }?;
    set_integrity(token.as_handle(), "S-1-16-4096")?;
    Ok(token)
}

/// Lower the integrity level of `token` to the one with the SID `level`.
fn set_integrity(token: BorrowedHandle<'_>, level: &str) -> Result<(), Refusal> {
    let level = Sid::from_text(&sid_text(level)?)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: level.as_ptr(),
            Attributes: SE_GROUP_INTEGRITY.cast_unsigned(),
        },
    };
    // SAFETY: The record matches the class and its SID lives through the call.
    #[allow(unsafe_code)]
    unsafe {
        set_value(token, TokenIntegrityLevel, &label)
    }
}

/// Give what a process with `token` creates to `user`. The defaults of an elevated token
/// name the administrators, and its ordinary copy could not open its own objects then.
fn set_defaults(token: BorrowedHandle<'_>, user: &SidText) -> Result<(), Refusal> {
    let rule = SecurityDescriptor::from_sddl(&format!("D:(A;;GA;;;{user})(A;;GA;;;SY)"))?;
    let user = Sid::from_text(user)?;
    let (mut present, mut defaulted) = (0, 0);
    let mut list = std::ptr::null_mut();
    // SAFETY: The descriptor is valid and each of the three places receives one value.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetSecurityDescriptorDacl(
            rule.as_ptr(),
            &raw mut present,
            &raw mut list,
            &raw mut defaulted,
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    // An absent list would admit everyone.
    if present == 0 || list.is_null() {
        return Err(Word::Internal.into());
    }
    let owner = TOKEN_OWNER {
        Owner: user.as_ptr(),
    };
    let access = TOKEN_DEFAULT_DACL { DefaultDacl: list };
    // SAFETY: Each record matches its class; the SID and the list, which lies in `rule`,
    // live through the calls.
    #[allow(unsafe_code)]
    unsafe {
        set_value(token, TokenOwner, &owner)?;
        set_value(token, TokenDefaultDacl, &access)
    }
}

/// Set one value of a token.
///
/// # Safety
/// `T` is the structure of `class`, and its pointers lead to live, valid data.
#[allow(unsafe_code)]
unsafe fn set_value<T>(
    token: BorrowedHandle<'_>,
    class: TOKEN_INFORMATION_CLASS,
    value: &T,
) -> Result<(), Refusal> {
    // SAFETY: Pointer and size describe `value`; the caller names its class.
    let done = unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::from_ref(value).cast(),
            record_size::<T>(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// Let this thread act with `token`.
fn act_as(token: BorrowedHandle<'_>) -> Result<(), Refusal> {
    // SAFETY: The token is open; the call changes the identity of this thread only.
    #[allow(unsafe_code)]
    let done = unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) };
    if done == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(())
}

/// Name of the app container profile of a run.
const CONTAINER: &str = crate::MEASURE_PROGRAM;

/// The profile as an item of the report.
fn container_item() -> String {
    format!("app container profile {CONTAINER}")
}

/// Remove the profile. It exists only while a run tries a contained caller, and an
/// absent one counts as removed. The system asks for a further attempt after a failure.
///
/// # Errors
/// Returns `container-remove-failed` with the system value.
fn drop_container() -> Result<(), Refusal> {
    let word = Word::ContainerRemoveFailed;
    let limit = Instant::now() + PROFILE_LIMIT;
    repeated(limit, PROFILE_PAUSE, word, || delete_container(word))
}

fn delete_container(word: Word) -> Result<(), Refusal> {
    let name = wide::terminated(CONTAINER)?;
    // SAFETY: The name ends with a NUL and outlives the call.
    #[allow(unsafe_code)]
    let result = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if result < 0 {
        return Err(Refusal::with_os(word, result.cast_unsigned()));
    }
    Ok(())
}

/// App container profile of a run. [`drop_container`] removes the profile; a drop frees
/// the SID only.
pub(super) struct Container(PSID);

impl Container {
    fn create() -> Result<Self, Refusal> {
        let name = wide::terminated(CONTAINER)?;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: The texts end with a NUL, no capability is named and `sid` receives
        // one allocation.
        #[allow(unsafe_code)]
        let result = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                std::ptr::null(),
                0,
                &raw mut sid,
            )
        };
        if result < 0 {
            return Err(Refusal::with_os(Word::Internal, result.cast_unsigned()));
        }
        Ok(Self(sid))
    }

    /// The container whose profile the coordinator created before.
    pub(super) fn existing() -> Result<Self, Refusal> {
        let name = wide::terminated(CONTAINER)?;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: The name ends with a NUL and `sid` receives one allocation.
        #[allow(unsafe_code)]
        let result =
            unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid) };
        if result < 0 {
            return Err(Refusal::with_os(Word::Internal, result.cast_unsigned()));
        }
        Ok(Self(sid))
    }

    /// Create the suspended process `line` in the container. It inherits nothing.
    pub(super) fn start(
        &self,
        program: &Path,
        line: &str,
    ) -> Result<(OwnedHandle, OwnedHandle), Refusal> {
        let word = Word::ProgramStartFailed;
        let program = wide::terminated(program)?;
        let mut line = wide::terminated(line)?;
        let capabilities = SECURITY_CAPABILITIES {
            AppContainerSid: self.0,
            ..SECURITY_CAPABILITIES::default()
        };
        let mut bytes = 0;
        // SAFETY: A null list asks for the size only, which `bytes` receives. The
        // failure of this call is its documented answer.
        #[allow(unsafe_code)]
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &raw mut bytes);
        }
        if bytes == 0 {
            return Err(last_error(word));
        }
        let mut buffer = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
        let list = buffer.as_mut_ptr().cast::<c_void>();
        // SAFETY: The aligned buffer has at least the size that the system named.
        #[allow(unsafe_code)]
        let done = unsafe { InitializeProcThreadAttributeList(list, 1, 0, &raw mut bytes) };
        if done == 0 {
            return Err(last_error(word));
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = record_size::<STARTUPINFOEXW>();
        startup.lpAttributeList = list;
        let mut created = PROCESS_INFORMATION::default();
        // SAFETY: The list is initialized and its one value lives until its deletion;
        // the texts end with a NUL and the line is writable; the startup record has
        // the extended form its size and flag name.
        #[allow(unsafe_code)]
        let done = unsafe {
            let set = UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw const capabilities).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if set == 0 {
                0
            } else {
                CreateProcessW(
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                    std::ptr::null(),
                    std::ptr::null(),
                    (&raw const startup).cast(),
                    &raw mut created,
                )
            }
        };
        let failure = (done == 0).then(|| last_error(word));
        // SAFETY: The list was initialized above and is not used afterwards.
        #[allow(unsafe_code)]
        unsafe {
            DeleteProcThreadAttributeList(list);
        }
        if let Some(refusal) = failure {
            return Err(refusal);
        }
        // SAFETY: The successful call filled the record for this function alone.
        #[allow(unsafe_code)]
        unsafe {
            Ok((
                adopt(created.hProcess, word)?,
                adopt(created.hThread, word)?,
            ))
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: The creating call allocated the SID and nothing else frees it.
        #[allow(unsafe_code)]
        unsafe {
            FreeSid(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::caller::{failure_of, failure_value};
    use super::{Alteration, Lead, ReportFiles, altered_token, attested_parent, finding};
    use super::{
        Answer, Point, check_value, counterpart, ordinary_peer, peer_channel, rule_refuses,
    };
    use super::{
        IDLE, ask, ends_run, explanation, has_broken_off, linked_counterpart, require_early_end,
    };
    use super::{helper_pipe, image_of, is_affirmed, is_parent, not_carried_out, parent_of};
    use crate::exposure::POINTS;
    use crate::measurement::{Finding, Outcome, REQUIRED, Step, encode_findings, result_sentence};
    use crate::refusal::{Refusal, Word};
    use crate::windows::measure::host::{REMAINING, REMOVED, SETUP, is_ordinary};
    use crate::windows::measure::probe::user_protection;
    use crate::windows::measure::service::{CONSEQUENCE, TOKEN_ROW};
    use crate::windows::pipe::connect_attested;
    use crate::windows::program::this_process;
    use crate::windows::token;
    use std::os::windows::io::AsHandle;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use superloop_cli_common::platform::channel;

    /// The rules meet real weakened tokens here, without the pipe before them.
    ///
    /// ´test:unit:weakened-tokens-fail-at-their-own-rule´
    #[test]
    fn weakened_tokens_fail_at_their_own_rule() {
        let ordinary = token::current_facts().expect("facts");
        for (alteration, expected) in [
            (Alteration::LowIntegrity, Word::CallerIntegrity),
            (Alteration::RestrictingSids, Word::CallerRestricted),
            (Alteration::DenyOnlyUser, Word::CallerRestricted),
        ] {
            let token = altered_token(alteration, &ordinary.user).expect("token");
            let facts = token::facts(token.as_handle()).expect("facts");
            // The rule about elevation comes before both others.
            let expected = if facts.is_elevated() {
                Word::CallerElevated
            } else {
                expected
            };
            assert!(rule_refuses(&facts, &ordinary, expected, &mut Vec::new()));
        }
    }

    /// ´test:unit:ordinary-copy-has-no-administrator-rights´
    #[test]
    fn ordinary_copy_has_no_administrator_rights() {
        let own = token::current_facts().expect("facts");
        let copy = altered_token(Alteration::Ordinary, &own.user).expect("token");
        let copy = token::facts(copy.as_handle()).expect("facts");
        assert!(is_ordinary(&copy));
        assert_eq!((&copy.user, &copy.owner), (&own.user, &own.user));
        assert_eq!(copy.logon_session, own.logon_session);
        assert_eq!(copy.default_access.map(|list| list.len()), Some(2));
    }

    fn lead() -> Lead {
        Lead::new(token::current_facts().expect("facts"), &"0".repeat(64)).expect("run")
    }

    /// ´test:unit:unreached-steps-are-named´
    #[test]
    fn unreached_steps_are_named() {
        let mut lead = lead();
        lead.push(finding("M1", "?", Outcome::Yes));
        lead.push(finding("X3", "?", Outcome::Yes));
        lead.mark_unreached();
        let findings = &lead.report.findings;
        assert!(is_affirmed(findings, "M1"));
        assert!(
            REQUIRED
                .iter()
                .filter(|number| !["M1", "X3"].contains(number))
                .all(|number| findings
                    .iter()
                    .any(|finding| finding.number == *number
                        && finding.outcome == Outcome::NotReached))
        );
        let elevated = findings
            .iter()
            .find(|finding| finding.number == "X3-elevated")
            .expect("named gap");
        assert_eq!(elevated.outcome, Outcome::NotReached);
        assert!(!is_affirmed(findings, "M9"));
    }

    /// ´test:unit:probe-lines-become-findings´
    #[test]
    fn probe_lines_become_findings() {
        let mut lead = lead();
        assert!(lead.absorb_lines("X2", "folder-rule-kept yes -\n"));
        assert!(!lead.absorb_lines("X2", "folder-owner-kept no 5\n"));
        assert!(!lead.absorb_lines("X2", ""));
        assert!(!lead.absorb_lines("X2", "broken\n"));
        let last = &lead.report.findings[1];
        assert_eq!(
            (last.number.as_str(), last.os),
            ("X2-folder-owner-kept", Some(5))
        );
        lead.absorb_lines("M5", "drives 12 -\n");
        assert_eq!(lead.report.findings[3].notes, ["12"]);
    }

    /// ´test:unit:findings-find-their-place-in-the-report´
    #[test]
    fn findings_find_their_place_in_the_report() {
        let mut lead = lead();
        let mut row = finding(TOKEN_ROW, "administrators", Outcome::Information);
        row.notes = ["deny only", "active", "deny only"]
            .map(String::from)
            .into();
        let mut consequence = finding(CONSEQUENCE, "", Outcome::Information);
        consequence.notes.push("mark form K1".to_owned());
        lead.absorb(vec![row, consequence, finding("M2", "?", Outcome::Yes)]);
        assert_eq!(lead.report.token[0].fresh, "active");
        assert_eq!(lead.report.consequences, ["mark form K1"]);
        assert_eq!(lead.report.findings.len(), 1);
    }

    /// ´test:unit:report-never-replaces-a-file´
    #[test]
    fn report_never_replaces_a_file() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("report.md");
        let program = Path::new(r"C:\example\tool.exe");
        let mut files = ReportFiles::create(&path, program).expect("files");
        files.write(&lead().report).expect("report");
        drop(files);
        assert!(std::fs::read(path.with_extension("json")).is_ok_and(|json| !json.is_empty()));
        let other = ["other.json", "other.value"].map(|name| folder.path().join(name));
        for path in other.into_iter().chain([path]) {
            let refused = ReportFiles::create(&path, program).err().expect("refusal");
            assert_eq!(refused.word, Word::ReportFailed);
        }
        // A report beside the program file would keep `clean` from starting.
        let path = folder.path().join("beside.md");
        let refused = ReportFiles::create(&path, &folder.path().join("tool.exe"));
        assert_eq!(refused.err().expect("refusal").word, Word::ReportFailed);
        assert!(!path.exists());
    }

    /// ´claim:entry:the-test-value-stays-readable-beside-the-report´
    /// ´test:unit:kept-value-is-read-back-only-as-it-was-protected´
    #[test]
    fn kept_value_is_read_back_only_as_it_was_protected() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("report.md");
        let files = ReportFiles::create(&path, Path::new(r"C:\example\tool.exe")).expect("files");
        assert_eq!(files.value, path.with_extension("value"));
        assert_eq!(check_value(&files.value), Ok(()));
        let answer = |logged_on: Option<Outcome>, value: &Path| {
            let mut lead = lead();
            if let Some(outcome) = logged_on {
                lead.push(finding("M1", "?", outcome));
            }
            lead.check_protection(value);
            lead.mark_unreached();
            assert!(lead.report.kept[0].contains(".value"));
            let found = lead.report.findings.into_iter();
            let mut found = found.filter(|finding| finding.number == "L8");
            found.next().expect("answer").outcome
        };
        assert_eq!(answer(Some(Outcome::Yes), &files.value), Outcome::Yes);
        for logged_on in [None, Some(Outcome::No)] {
            assert_eq!(answer(logged_on, &files.value), Outcome::NotReached);
        }
        let mut bytes = std::fs::read(&files.value).expect("value");
        *bytes.last_mut().expect("byte") ^= 1;
        std::fs::write(&files.value, bytes).expect("damage");
        assert_eq!(answer(Some(Outcome::Yes), &files.value), Outcome::No);
        let refused = check_value(&files.value).expect_err("damaged");
        assert_eq!(refused.word, Word::MeasurementStopped);
        std::fs::write(
            &files.value,
            user_protection(b"other", true).expect("value"),
        )
        .expect("file");
        assert_eq!(answer(Some(Outcome::Yes), &files.value), Outcome::No);
        assert!(check_value(&files.value).is_err());
        assert!(check_value(&folder.path().join("absent")).is_err());
    }

    /// Lines of the probe with `answer` at the point `changed` and `no` at the others.
    fn exposure_lines(changed: &str, answer: &str) -> String {
        POINTS
            .map(|number| {
                let answer = if number == changed { answer } else { "no" };
                format!("{number} {answer} 5\n")
            })
            .concat()
    }

    /// Verdicts of L1 to L4 and L10 for these lines and counterparts of the helper.
    fn exposure_verdicts(lines: &str, missing: &str, answer: Answer, linked: bool) -> Vec<String> {
        let mut lead = lead();
        for number in POINTS.into_iter().filter(|number| *number != "L10") {
            let answer = if number == missing {
                answer
            } else {
                Answer::Yes
            };
            lead.push(counterpart(&Point::new(number, (answer, None))));
        }
        lead.judge_exposures(&Ok((0, lines.to_owned())), Ok(linked));
        let findings = &lead.report.findings;
        ["L1", "L2", "L3", "L4", "L10"]
            .into_iter()
            .filter(|step| !is_affirmed(findings, step))
            .map(str::to_owned)
            .collect()
    }

    /// ´claim:entry:a-point-passes-only-with-every-no-and-every-counterpart´
    /// ´test:unit:exposure-points-need-their-counterparts´
    #[test]
    fn exposure_points_need_their_counterparts() {
        let whole = exposure_lines("", "no");
        let none = Vec::<String>::new();
        assert_eq!(exposure_verdicts(&whole, "", Answer::Yes, true), none);
        for number in POINTS {
            let step = number.split('-').next().expect("step");
            for answer in ["yes", "open"] {
                let lines = exposure_lines(number, answer);
                assert_eq!(exposure_verdicts(&lines, "", Answer::Yes, true), [step]);
            }
            let absent = whole.replace(&format!("{number} no 5\n"), "");
            assert_eq!(exposure_verdicts(&absent, "", Answer::Yes, true), [step]);
            if number != "L10" {
                for answer in [Answer::No, Answer::Open] {
                    assert_eq!(exposure_verdicts(&whole, number, answer, true), [step]);
                }
            }
        }
        assert_eq!(exposure_verdicts(&whole, "", Answer::Yes, false), ["L10"]);
        let foreign = format!("{whole}other no 5\n");
        assert_eq!(exposure_verdicts(&foreign, "", Answer::Yes, true), ["L1"]);
        // Without the helper or the probe nothing passes.
        let all = ["L1", "L2", "L3", "L4", "L10"];
        for entered in [Ok((0, whole)), Err(Word::PipeFailed.into())] {
            let mut lead = lead();
            let failed = entered.is_err();
            lead.judge_exposures(&entered, Ok(true));
            let findings = &lead.report.findings;
            let passed: Vec<_> = all
                .iter()
                .filter(|step| is_affirmed(findings, step))
                .collect();
            assert_eq!(passed.len(), usize::from(!failed), "{passed:?}");
        }
    }

    /// Lines of a script, with the outcome of the highest and of the ordinary level.
    fn task_lines(highest: &str, ordinary: &str) -> String {
        format!("highest {highest}\nordinary {ordinary}\n")
    }

    /// The answers are invented; no test asks the scheduler. The values stand for a denial,
    /// after which nothing was there to delete, and for a denied deletion.
    ///
    /// ´claim:entry:a-task-passes-only-when-the-helper-alone-gets-the-highest-level´
    /// ´test:unit:task-point-needs-the-entry-the-caller-and-the-helper´
    #[test]
    fn task_point_needs_the_entry_the_caller_and_the_helper() {
        const REFUSED: &str = "-2147024891 -2147024894";
        const STAYS: &str = "0 -2147024891";
        let refused = || Ok(task_lines(REFUSED, "0 0"));
        let allowed = || Ok(task_lines("0 0", "0 0"));
        let without_lesser = || Ok(task_lines(REFUSED, REFUSED));
        let failed = || Err(Refusal::from(Word::ProgramStartFailed));
        for (case, inside, caller, helper, negative) in [
            ("expected", refused(), refused(), allowed(), None),
            (
                "entry may",
                allowed(),
                refused(),
                allowed(),
                Some("L11-inside"),
            ),
            (
                "caller may",
                refused(),
                allowed(),
                allowed(),
                Some("L11-caller"),
            ),
            (
                "helper may not",
                refused(),
                refused(),
                refused(),
                Some("L11-counterpart"),
            ),
            (
                "no lesser right in the entry",
                without_lesser(),
                refused(),
                allowed(),
                Some("L11-inside"),
            ),
            (
                "no lesser right at the caller",
                refused(),
                without_lesser(),
                allowed(),
                Some("L11-caller"),
            ),
            (
                "the deletion fails",
                Ok(task_lines(REFUSED, STAYS)),
                refused(),
                allowed(),
                Some("L11-inside"),
            ),
            (
                "no answer inside",
                failed(),
                refused(),
                allowed(),
                Some("L11-inside"),
            ),
            (
                "no answer outside",
                refused(),
                failed(),
                allowed(),
                Some("L11-caller"),
            ),
            (
                "no answer of the helper",
                refused(),
                refused(),
                failed(),
                Some("L11-counterpart"),
            ),
        ] {
            let mut lead = lead();
            for number in REQUIRED.into_iter().filter(|number| *number != "L11") {
                lead.push(finding(number, "?", Outcome::Yes));
            }
            let said = helper.as_deref().map_err(|refusal| *refusal);
            lead.push(counterpart(&super::task::judge(said).0));
            lead.judge_tasks(&inside.map(|text| (0, text)), &caller);
            let findings = &lead.report.findings;
            assert_eq!(is_affirmed(findings, "L11"), negative.is_none(), "{case}");
            assert_eq!(
                result_sentence(findings) == "not usable: L11",
                negative.is_some(),
                "{case}"
            );
            if let Some(number) = negative {
                assert!(!is_affirmed(findings, number), "{case}");
            }
        }
        // Without the message of the helper the point stays open too.
        let mut lead = lead();
        lead.judge_tasks(&refused().map(|text| (0, text)), &refused());
        assert!(!is_affirmed(&lead.report.findings, "L11"));
    }

    /// ´claim:entry:a-point-without-its-yes-lets-the-run-go-on-and-rules-it-out´
    /// ´test:unit:only-a-required-step-before-the-points-ends-the-run´
    #[test]
    fn only_a_required_step_before_the_points_ends_the_run() {
        let before = ["M1", "M2", "M3", "M4a", "M4d", "X2", "X3"];
        let points = ["L1", "L2", "L3", "L4", "L10", "L11", "L7", "L8"];
        assert_eq!([&before[..], &points].concat(), REQUIRED);
        for number in REQUIRED {
            let ends = before.contains(&number);
            assert_eq!(ends_run(number, &[]), ends, "{number}");
            // A part does not answer the step.
            let part = finding(&format!("{number}-part"), "?", Outcome::Yes);
            assert_eq!(ends_run(number, &[part]), ends, "{number}");
            for outcome in [Outcome::No, Outcome::NotReached] {
                let found = [finding(number, "?", outcome)];
                assert_eq!(ends_run(number, &found), ends, "{number}");
            }
            assert!(!ends_run(number, &[finding(number, "?", Outcome::Yes)]));
        }
        for number in ["X1", "M4b", "M5", "X4", "X8", "L5"] {
            assert!(!ends_run(number, &[finding(number, "?", Outcome::No)]));
        }
        let findings = REQUIRED.map(|number| {
            let outcome = if number == "L1" {
                Outcome::No
            } else {
                Outcome::Yes
            };
            finding(number, "?", outcome)
        });
        assert_eq!(result_sentence(&findings), "not usable: L1");
    }

    /// The exit value is that of a probe with `program-start-failed` and the system value 5.
    ///
    /// ´claim:entry:a-failed-probe-names-its-reason-and-answers-nothing´
    /// ´test:unit:failed-probe-names-its-reason-at-every-step´
    #[test]
    fn failed_probe_names_its_reason_at_every_step() {
        let refusal = Refusal::with_os(Word::ProgramStartFailed, 5);
        let failed = || Ok((failure_value(&refusal), String::new()));
        let own = Ok(task_lines("-2147024891 -2147024894", "0 0"));
        let mut lead = lead();
        lead.push(counterpart(&Point::new("L11", (Answer::Yes, None))));
        lead.judge_tasks(&failed(), &own);
        lead.judge_exposures(&failed(), Ok(true));
        lead.note_information("X8", failed());
        let findings = &lead.report.findings;
        for number in ["L11-probe", "L11-inside", "L1-probe", "X8-probe"] {
            let mut found = findings.iter().filter(|finding| finding.number == number);
            let found = found.next().expect(number);
            assert_eq!((found.outcome, found.os), (Outcome::No, Some(5)));
            let said = found.notes.concat();
            assert!(said.contains("program-start-failed"), "{said}");
            assert!(!said.contains("not readable"), "{said}");
        }
        for number in ["L1", "L2", "L3", "L4", "L10", "L11"] {
            assert!(!is_affirmed(findings, number), "{number}");
        }
        assert!(is_affirmed(findings, "L11-caller"));
        assert_eq!(lead.report.remaining, Vec::<String>::new());
    }

    /// The probe wrote its lines, and its tree did not end in order.
    ///
    /// ´claim:entry:a-failed-probe-can-show-a-way-and-never-rule-one-out´
    /// ´test:unit:text-of-a-failed-task-probe-counts-only-against-the-point´
    #[test]
    fn text_of_a_failed_task_probe_counts_only_against_the_point() {
        const REFUSED: &str = "-2147024891 -2147024894";
        for (highest, code, rights, passes) in [
            ("0 0", 2, "rights: yes", false),
            (REFUSED, 2, "rights: no", false),
            (REFUSED, 0, "rights: no", true),
        ] {
            let mut lead = lead();
            lead.push(counterpart(&Point::new("L11", (Answer::Yes, None))));
            let entered = Ok((code, task_lines(highest, "0 0")));
            lead.judge_tasks(&entered, &Ok(task_lines(REFUSED, "0 0")));
            let findings = &lead.report.findings;
            let mut inside = findings.iter();
            let inside = inside
                .find(|finding| finding.number == "L11-inside")
                .expect("finding");
            assert_eq!(inside.notes[0], rights);
            let reason = failure_of(code).to_string();
            assert_eq!(inside.notes.contains(&reason), code != 0);
            for number in ["L11-inside", "L11"] {
                assert_eq!(is_affirmed(findings, number), passes, "{number} {rights}");
            }
        }
    }

    /// ´test:unit:only-a-failed-end-of-a-probe-becomes-a-finding´
    #[test]
    fn only_a_failed_end_of_a_probe_becomes_a_finding() {
        let mut lead = lead();
        assert!(lead.note_end("X2", 0));
        assert_eq!(lead.report.findings.len(), 0);
        let refusal = Refusal::with_os(Word::AreaReadFailed, 5);
        assert!(!lead.note_end("X2", failure_value(&refusal)));
        let [found] = &lead.report.findings[..] else {
            panic!("one finding");
        };
        assert_eq!((found.number.as_str(), found.os), ("X2-probe", Some(5)));
        assert_eq!(found.outcome, Outcome::No);
        assert!(found.notes.concat().contains("area-read-failed"));
    }

    /// A point with such a task never passes, so the item fails no usable run. `clean` finds
    /// a task by a name that [`task::suffix_of`] reads.
    ///
    /// ´claim:entry:a-task-that-its-own-program-did-not-delete-is-a-remaining-item´
    /// ´test:unit:task-that-the-coordinator-keeps-remains-until-the-helper-deletes-it´
    #[test]
    fn task_that_the_coordinator_keeps_remains_until_the_helper_deletes_it() {
        const REFUSED: &str = "-2147024891 -2147024894";
        const STAYS: &str = "0 -2147024891";
        for (own, levels) in [
            (Ok(task_lines(REFUSED, "0 0")), &[][..]),
            (Ok(task_lines(REFUSED, STAYS)), &["ordinary"]),
            (Ok(task_lines(STAYS, "0 0")), &["highest"]),
            (Ok(String::new()), &["highest", "ordinary"]),
            (
                Err(Word::ProgramStartFailed.into()),
                &["highest", "ordinary"],
            ),
        ] {
            let mut lead = lead();
            lead.push(counterpart(&Point::new("L11", (Answer::Yes, None))));
            lead.judge_tasks(&Ok((0, task_lines(REFUSED, "0 0"))), &own);
            assert_eq!(is_affirmed(&lead.report.findings, "L11"), levels.is_empty());
            let names: Vec<_> = levels
                .iter()
                .map(|level| format!("{}-caller-{level}", super::item_name(&lead.suffix)))
                .collect();
            assert_eq!(lead.report.remaining.len(), names.len());
            for (left, name) in lead.report.remaining.iter().zip(&names) {
                assert!(left.starts_with(&format!("scheduled task {name}: ")));
                assert_eq!(super::task::suffix_of(name), Some(lead.suffix.as_str()));
            }
            // Only the task that the helper names as removed goes from the list.
            let mut removed = finding(REMOVED, "?", Outcome::Information);
            removed
                .notes
                .push("scheduled task of another run".to_owned());
            lead.absorb(vec![removed.clone()]);
            assert_eq!(lead.report.remaining.len(), names.len());
            removed.notes = names
                .iter()
                .take(1)
                .map(|name| format!("scheduled task {name}"))
                .collect();
            lead.absorb(vec![removed]);
            assert_eq!(lead.report.remaining.len(), names.len().saturating_sub(1));
        }
    }

    /// ´claim:entry:a-closed-process-of-the-management-service-is-a-suspicion´
    /// ´test:unit:report-explains-misleading-system-values´
    #[test]
    fn report_explains_misleading_system_values() {
        let said = |number: &str, answer, os| {
            explanation(&Point::new(number, (answer, os))).unwrap_or_default()
        };
        assert!(said("L4", Answer::Open, Some(5)).contains("suspicion"));
        assert!(said("L1-address", Answer::Open, Some(229)).contains("local"));
        for answer in [Answer::No, Answer::Yes] {
            assert!(said("L1-address", answer, None).contains("over the network"));
        }
        for (number, answer, os) in [
            ("L4", Answer::No, None),
            ("L4", Answer::Open, Some(6)),
            ("L1-address", Answer::Open, None),
            ("L2-name", Answer::Open, Some(5)),
            ("L10", Answer::No, None),
        ] {
            assert_eq!(said(number, answer, os), "", "{number}");
        }
        let mut lead = lead();
        let lines = exposure_lines("L4", "open");
        lead.judge_exposures(&Ok((0, lines)), Ok(true));
        let findings = lead.report.findings.iter();
        let mut found = findings.filter(|finding| finding.number == "L4-inside");
        assert!(found.next().expect("point").notes[1].contains("suspicion"));
        // A further way says the same and never answers a point.
        let mut lead = self::lead();
        lead.absorb_lines(
            "X8",
            "L4-name open 5\nL1-ipv6 given -\nL1-ipv6-gain none -\n",
        );
        let findings = &lead.report.findings;
        assert!(
            findings
                .iter()
                .all(|found| found.outcome == Outcome::Information)
        );
        assert!(findings[0].notes[1].contains("suspicion"));
        assert_eq!(findings[2].notes, ["none"]);
    }

    /// ´claim:entry:nobody-is-asked-for-administrator-rights-from-inside-without-a-request´
    /// ´test:unit:unrequested-question-is-named-and-not-asked´
    #[test]
    fn unrequested_question_is_named_and_not_asked() {
        let mut lead = lead();
        lead.ask_person();
        let [found] = &lead.report.findings[..] else {
            panic!("one finding");
        };
        assert_eq!(
            (found.number.as_str(), found.outcome),
            ("X9", Outcome::Information)
        );
        assert!(found.notes[0].contains("--ask-elevation"));
    }

    /// ´claim:entry:an-unread-linked-token-names-its-reason´
    /// ´test:unit:failed-linked-counterpart-keeps-its-system-value´
    #[test]
    fn failed_linked_counterpart_keeps_its_system_value() {
        let mut lead = lead();
        let refusal = Refusal::with_os(Word::CallerNotAttested, 5);
        let lines = exposure_lines("", "no");
        lead.judge_exposures(&Ok((0, lines)), linked_counterpart(Err(refusal)));
        let found = &lead.report.findings[0];
        assert_eq!(
            (found.number.as_str(), found.outcome, found.os),
            ("L10-counterpart", Outcome::No, Some(5))
        );
        assert!(found.notes.contains(&refusal.to_string()));
        assert!(!is_affirmed(&lead.report.findings, "L10"));
        assert_eq!(linked_counterpart(Ok(None)), Ok(false));
    }

    /// ´claim:entry:only-an-ended-connection-shows-the-end-of-the-service´
    /// ´test:unit:service-end-is-told-from-an-answer-and-a-time-limit´
    #[test]
    fn service_end_is_told_from_an_answer_and_a_time_limit() {
        let answer = vec![finding("L7", "?", Outcome::No)];
        assert_eq!(has_broken_off(&Ok(answer)), Ok(false));
        for other in [
            Word::RequestTimeout.into(),
            Word::RequestMalformed.into(),
            Refusal::with_os(Word::PipeFailed, 5),
        ] {
            assert_eq!(has_broken_off(&Err(other)), Err(other));
        }

        // The other side takes the order and ends without an answer.
        let user = token::current_facts().expect("facts").user;
        let digits = crate::windows::random_digits::<4>().expect("digits");
        let (channel, server) = helper_pipe(&user, &digits).expect("pipe");
        let limit = Duration::from_secs(10);
        let ended = std::thread::scope(|scope| {
            scope.spawn(|| {
                let service = connect_attested(&channel, &user, limit).expect("client");
                let order = service.read_message(64, Some(limit)).expect("order");
                assert_eq!(order, b"L7");
            });
            ask(&server.accept(Some(limit)).expect("connection"), Step::L7)
        });
        assert_eq!(has_broken_off(&ended), Ok(true));
    }

    /// ´claim:entry:a-process-that-ended-by-itself-shows-no-ended-tree´
    /// ´test:unit:late-end-of-a-tree-is-no-evidence´
    #[test]
    fn late_end_of_a_tree_is_no_evidence() {
        assert_eq!(require_early_end(Duration::from_secs(20)), Ok(()));
        for age in [IDLE, IDLE * 2] {
            let refused = require_early_end(age).expect_err("late end");
            assert_eq!(refused.word, Word::MeasurementStopped);
        }
    }

    /// ´claim:entry:a-counterpart-alone-does-not-answer-its-point´
    /// ´test:unit:counterpart-without-a-probe-leaves-the-point-unreached´
    #[test]
    fn counterpart_without_a_probe_leaves_the_point_unreached() {
        let mut lead = lead();
        lead.push(counterpart(&Point::new("L4", (Answer::Yes, Some(5)))));
        assert_eq!(lead.report.findings[0].os, Some(5));
        lead.mark_unreached();
        for number in [
            "L1", "L2", "L3", "L4", "L10", "L11", "L7", "L8", "L5", "L6", "L9", "X6", "X7", "X8",
            "X9",
        ] {
            let mut found = lead.report.findings.iter();
            let found = found
                .find(|finding| finding.number == number)
                .expect(number);
            assert_eq!(found.outcome, Outcome::NotReached, "{number}");
        }
    }

    /// ´claim:entry:an-ordinary-connection-carries-no-entry´
    /// ´test:unit:ordinary-peer-has-not-entered´
    #[test]
    fn ordinary_peer_has_not_entered() {
        let name = peer_channel(&crate::windows::random_digits::<4>().expect("digits"));
        let listener = channel::listen(&name, &[]).expect("channel");
        assert!(!ordinary_peer(&listener, &name).expect("connection"));
    }

    /// Lead a run up to the answers of a helper that sends `messages` and ends.
    fn led_by(messages: &[Vec<Finding>]) -> (Lead, Result<(), Refusal>) {
        let mut lead = lead();
        let user = lead.caller.user.clone();
        let (channel, server) = helper_pipe(&user, &lead.suffix).expect("pipe");
        let limit = Duration::from_secs(10);
        let ended = std::thread::scope(|scope| {
            scope.spawn(|| {
                let helper = connect_attested(&channel, &user, limit).expect("client");
                for findings in messages {
                    let bytes = encode_findings(findings).expect("message");
                    helper.write_message(&bytes, limit).expect("sent");
                }
            });
            let connection = server.accept(Some(limit)).expect("connection");
            let helper = this_process().try_clone_to_owned().expect("handle");
            lead.lead_helper(Ok((helper, connection)))
        });
        (lead, ended)
    }

    /// Finish a run as `run` does. Returns its outcome, the lines for the person and
    /// the written report.
    fn finished(
        lead: &mut Lead,
        ended: Result<(), Refusal>,
    ) -> (Result<(), Refusal>, Vec<String>, String) {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("report.md");
        let program = Path::new(r"C:\example\tool.exe");
        let mut files = ReportFiles::create(&path, program).expect("files");
        let mut lines = Vec::new();
        let outcome = lead.finish(ended, &mut files, |line| {
            lines.push(line);
            Ok(())
        });
        drop(files);
        let report = std::fs::read_to_string(&path).expect("report");
        (outcome, lines, report)
    }

    /// The setup fails in every case, so no step runs.
    ///
    /// ´claim:entry:a-missing-last-message-leaves-every-item-unknown´
    /// ´test:unit:silent-helper-leaves-three-unknown-items´
    #[test]
    fn silent_helper_leaves_three_unknown_items() {
        let setup = vec![finding(SETUP, "?", Outcome::No)];
        let mut unmet = lead();
        let refusal = Refusal::from(Word::CallerProcessMismatch);
        assert_eq!(unmet.lead_helper(Err(refusal)), Err(refusal));
        for (mut lead, ended) in [
            (unmet, Err(refusal)),
            led_by(&[]),
            led_by(std::slice::from_ref(&setup)),
        ] {
            assert!(ended.is_err());
            let name = super::item_name(&lead.suffix);
            let unknown = [
                "scheduled tasks",
                "service",
                "data folder",
                "program folder",
            ]
            .map(|kind| format!("{kind} {name}: state unknown, run clean"));
            assert_eq!(lead.report.remaining, unknown);
            let (outcome, lines, report) = finished(&mut lead, ended);
            assert_eq!(outcome, ended);
            assert_eq!(lines.len(), 1);
            for item in &unknown {
                assert!(lines[0].contains(item) && report.contains(item), "{item}");
            }
        }
        let settled = [REMOVED, REMAINING].map(|number| finding(number, "?", Outcome::Information));
        let (mut lead, ended) = led_by(&[setup, settled.into()]);
        assert_eq!(ended, Ok(()));
        assert_eq!(lead.report.remaining, Vec::<String>::new());
        assert_eq!(finished(&mut lead, ended).1, Vec::<String>::new());
    }

    /// ´claim:entry:a-run-with-remaining-items-ends-with-a-failure´
    /// ´test:unit:remaining-items-fail-an-affirmed-run´
    #[test]
    fn remaining_items_fail_an_affirmed_run() {
        let mut lead = lead();
        let refused = finished(&mut lead, Ok(())).0.expect_err("no answers");
        assert_eq!(refused.word, Word::MeasurementStopped);
        let mut lead = self::lead();
        for number in REQUIRED.into_iter().chain(["X3-elevated"]) {
            lead.push(finding(number, "?", Outcome::Yes));
        }
        assert_eq!(finished(&mut lead, Ok(())).0, Ok(()));
        let mut remaining = finding(REMAINING, "?", Outcome::Information);
        remaining.notes.push("service example".to_owned());
        lead.absorb(vec![remaining]);
        let (outcome, lines, report) = finished(&mut lead, Ok(()));
        assert_eq!(
            outcome.expect_err("remaining item").word,
            Word::TreeRemoveFailed
        );
        assert_eq!(lines, ["remaining items, run clean: service example"]);
        assert!(report.contains("service example"));
    }

    /// ´claim:entry:a-stage-that-is-not-attested-leaves-its-step-open´
    /// ´test:unit:step-that-was-not-carried-out-is-not-answered´
    #[test]
    fn step_that_was_not_carried_out_is_not_answered() {
        let refusal = Word::StageNotAttested.into();
        let part = not_carried_out("M4d-stage", "?", &refusal);
        assert_eq!(part.outcome, Outcome::NotReached);
        assert_eq!(part.notes, [refusal.to_string()]);
        for (holds, carried_out, outcome) in [
            (true, true, Outcome::Yes),
            (true, false, Outcome::NotReached),
            (false, true, Outcome::No),
            (false, false, Outcome::No),
        ] {
            let mut lead = lead();
            for number in REQUIRED.into_iter().filter(|number| *number != "M4d") {
                lead.push(finding(number, "?", Outcome::Yes));
            }
            lead.close_trees(holds, carried_out);
            let findings = &lead.report.findings;
            let verdict = findings.last().expect("verdict");
            assert_eq!((verdict.number.as_str(), verdict.outcome), ("M4d", outcome));
            let blocked = result_sentence(findings) == "not usable: M4d";
            assert_eq!(blocked, outcome != Outcome::Yes);
        }
    }

    /// ´claim:entry:the-outcome-of-the-profile-removal-is-reported´
    /// ´test:unit:profile-outcome-is-an-item-of-the-report´
    #[test]
    fn profile_outcome_is_an_item_of_the_report() {
        let mut lead = lead();
        lead.note_container(Ok(()));
        lead.note_container(Err(Word::ContainerRemoveFailed.into()));
        let item = "app container profile superloop-entry-measure";
        assert_eq!(lead.report.removed, [item]);
        assert_eq!(lead.report.remaining.len(), 1);
        assert!(lead.report.remaining[0].starts_with(item));
        assert!(lead.report.remaining[0].contains("container-remove-failed"));
    }

    /// Only an attested parent is opened with the right to end it.
    ///
    /// ´claim:entry:only-the-older-parent-with-the-expected-program-is-ended´
    /// ´test:unit:parent-of-a-child-is-this-process´
    #[test]
    fn parent_of_a_child_is_this_process() {
        let mut child = Command::new("cmd.exe")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("child");
        assert_eq!(parent_of(child.id()), Ok(std::process::id()));
        // This process is the older parent and runs its own file, but no other one.
        let own = image_of(this_process()).expect("program file");
        assert!(attested_parent(child.as_handle(), Path::new(&own)).is_ok());
        let foreign = attested_parent(child.as_handle(), Path::new(r"C:\example\tool.exe"));
        let refused = foreign.expect_err("another program");
        assert_eq!(refused.word, Word::StageNotAttested);
        // A process that took over a number is younger, whatever it runs.
        let number = child.id();
        let program = image_of(child.as_handle()).expect("program file");
        let program = Path::new(&program);
        let younger = is_parent(child.as_handle(), number, this_process(), program);
        assert_eq!(younger, Ok(false));
        let other_number = is_parent(this_process(), number, child.as_handle(), Path::new(&own));
        assert_eq!(other_number, Ok(false));
        drop(child.stdin.take());
        child.wait().expect("end");
    }
}
