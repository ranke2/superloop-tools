//! Elevated helper that creates and removes the items of a run.
//!
//! The helper connects to the pipe of the coordinator, which the user owns, and
//! sends [`crate::measurement::encode_findings`] messages only:
//!
//! 1. Once: [`SETUP`] with `yes` when the measuring service runs, or `no` with
//!    the word and system value of the failed step, and [`LEFTOVER`] with the
//!    names of items of earlier runs in its notes. With a running service the message
//!    also holds the counterparts of `L1` to `L4` and of `L11`: the same ways, tried with
//!    the administrator rights of the helper, must show these rights. For information it
//!    also says what `L1` and `L3` give to an ordinary copy in the session of the helper.
//! 2. Once after `finish`, after the end of the coordinator or at the time limit:
//!    [`REMOVED`] and [`REMAINING`] with item names in their notes. The message
//!    follows a failed setup too. It also carries `X3-elevated` once the service
//!    answered the entry that the helper itself attempts as an elevated caller.
//!
//! It accepts one message, the text of `Step::Finish`. The suffix
//! [`CLEAN_SUFFIX`] names no run: the helper then creates nothing, removes the
//! items of earlier runs and sends both messages without waiting for `finish`. It
//! copies no file then and does not read the digest, which the coordinator compared
//! before it asked for the administrator rights.

use super::caller::{LOOP, answer_to, own_request};
use super::coordinator::{
    Alteration, altered_token, counterpart, exit_value, explanation, wait_for,
};
use super::service::{entry_pipe, item_name, measured, observed, process_stamp, program_file};
use super::task;
use crate::MEASURE_PROGRAM;
use crate::area::{LOOPS_FOLDER, PARENT_RULE};
use crate::exposure::{Point, read_points};
use crate::measurement::{Finding, Step, encode_findings};
use crate::refusal::{Refusal, Word};
use crate::token_facts::{ADMINISTRATORS, INTEGRITY_MEDIUM, TokenFacts};
use crate::windows::directory::Directory;
use crate::windows::exposure::observe;
use crate::windows::handle::last_error;
use crate::windows::job::Job;
use crate::windows::pipe::{Connection, connect_attested};
use crate::windows::program::{
    AttributeList, created_process, duplicate, io_refusal, open_process, record_size,
};
use crate::windows::security::{SecurityDescriptor, matches};
use crate::windows::setup::{self, Manager, Plan, ProgramRules, SERVICE_PRIVILEGES, repeated};
use crate::windows::{area, client, program_data, program_files, token, tree, wide};
use std::ffi::OsStr;
use std::io::{self, Read as _};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
    PROCESS_QUERY_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

/// Suffix that asks for the removal of earlier runs instead of a new one.
pub const CLEAN_SUFFIX: &str = "00000000";
/// Number of the finding about the setup.
pub const SETUP: &str = "setup";
/// Number of the finding that lists items of earlier runs.
pub const LEFTOVER: &str = "leftover";
/// Number of the finding that lists removed items.
pub const REMOVED: &str = "removed";
/// Number of the finding that lists items that remain.
pub const REMAINING: &str = "remaining";

/// Number of the finding that says why the helper has no counterparts.
const COUNTERPARTS: &str = "L1-counterparts";

/// Longest wait for the pipe of the coordinator and for it to take a message.
const CHANNEL_LIMIT: Duration = Duration::from_secs(10);
/// Longest life of the items of a run.
const RUN_LIMIT: Duration = Duration::from_secs(600);
/// Pause between two attempts to enter as an elevated caller.
const ATTEMPT_PAUSE: Duration = Duration::from_secs(1);
/// Longest time in which the removal of program folders is repeated. A caller of a run
/// that lost its coordinator can hold the program file for a minute.
const REMOVE_LIMIT: Duration = Duration::from_secs(70);
/// Pause between two attempts to remove a program folder.
const REMOVE_PAUSE: Duration = Duration::from_secs(1);
/// Longest life of the ordinary copy that the helper starts.
const REDUCED_LIMIT: Duration = Duration::from_secs(45);
/// Longest wait for the end of its process tree.
const REDUCED_END_LIMIT: Duration = Duration::from_secs(5);
/// Largest message of the coordinator.
const ORDER_MAX: usize = 64;

/// Set the run `suffix` up, serve the coordinator at `channel` until `finish`,
/// its end or the time limit, and remove everything in the fixed order.
///
/// # Errors
/// Returns `elevated-as-other-account` or the word of the failed step; removal
/// runs in every case.
pub fn run(channel: &str, suffix: &str, expect: &str) -> Result<(), Refusal> {
    let facts = token::current_facts()?;
    // The pipe admits its user only, so another account fails here already.
    let connection = connect_attested(channel, &facts.user, CHANNEL_LIMIT).map_err(|refusal| {
        if refusal.word == Word::ServerNotAttested || refusal.os == Some(ERROR_ACCESS_DENIED) {
            Refusal {
                os: refusal.os,
                ..Word::ElevatedAsOther.into()
            }
        } else {
            refusal
        }
    })?;
    let prepared = setup::administrator(&facts)
        .and_then(|privileges| Ok((privileges, Lead::of(&connection)?, Host::open()?)));
    let (_privileges, lead, host) = match prepared {
        Ok(prepared) => prepared,
        Err(refusal) => {
            send(&connection, &[setup_finding(Err(refusal))])?;
            send(&connection, &Removal::default().findings())?;
            return Err(refusal);
        }
    };
    let tasks = task::list();
    let earlier = host.earlier_suffixes(suffix, tasks.as_deref().unwrap_or_default())?;
    let mut names: Vec<String> = earlier.iter().map(|suffix| item_name(suffix)).collect();
    if let Err(refusal) = &tasks {
        names.push(format!("scheduled tasks: unknown, {refusal}"));
    }
    let leftover = observed(LEFTOVER, "Which items did earlier runs leave?", names);

    let mut removal = Removal::default();
    if suffix == CLEAN_SUFFIX {
        // The removal does not depend on somebody who reads about it.
        let told = send(&connection, &[leftover]);
        // One limit for all runs keeps the answer within the patience of the coordinator.
        let limit = Instant::now() + REMOVE_LIMIT;
        for suffix in &earlier {
            host.remove(suffix, limit, &mut removal);
        }
        if let Err(refusal) = tasks {
            removal.note("scheduled tasks", MEASURE_PROGRAM, Err(refusal));
        }
        return told.and_then(|()| send(&connection, &removal.findings()));
    }
    let created = host.create(suffix, expect, &lead);
    let mut findings = vec![setup_finding(created), leftover];
    if created.is_ok() {
        findings.extend(counterparts(suffix));
        findings.push(task_counterpart(suffix));
        let mut token = Vec::new();
        let said = ask_reduced(suffix, &mut token);
        findings.extend(restricted_findings(&token, said));
    }
    let told = send(&connection, &findings);
    let elevated = if created.is_ok() && told.is_ok() {
        serve(&connection, suffix)
    } else {
        None
    };
    host.remove(suffix, Instant::now() + REMOVE_LIMIT, &mut removal);
    let mut findings = removal.findings().to_vec();
    findings.extend(elevated);
    let finished = send(&connection, &findings);
    created.and(told).and(finished)
}

fn send(connection: &Connection, findings: &[Finding]) -> Result<(), Refusal> {
    connection.write_message(&encode_findings(findings)?, CHANNEL_LIMIT)
}

fn setup_finding(created: Result<(), Refusal>) -> Finding {
    measured(SETUP, "Does the measuring service run?", |_| {
        created.map(|()| true)
    })
}

/// Try the ways of `L1` to `L4` with the rights of this process. The way of `L4` starts
/// the protected copy, never the file that the user can change, and asks for it through
/// the PowerShell in the system folder.
fn counterparts(suffix: &str) -> Vec<Finding> {
    let observed = program_file(suffix).and_then(|program| {
        let line = format!("\"{}\" probe X5 1", wide::exact(program.as_os_str())?);
        observe(&program, &line)
    });
    counterpart_findings(observed)
}

/// Register the tasks of `L11` with the rights of this process. The scheduler never starts
/// them.
fn task_counterpart(suffix: &str) -> Finding {
    let said =
        program_file(suffix).and_then(|program| task::register(suffix, task::HELPER, &program));
    let (point, notes) = task::judge(said.as_deref().map_err(|refusal| *refusal));
    let mut found = counterpart(&point);
    found.notes.extend(notes);
    found
}

/// Lines of the probe of `L1` from an ordinary process in the session of this elevated one.
/// The session of an entry has an elevated first token too, so this is the case that the
/// counterparts do not show. The notes describe its token.
fn ask_reduced(suffix: &str, notes: &mut Vec<String>) -> Result<String, Refusal> {
    let program = program_file(suffix)?;
    let line = format!("\"{}\" probe L1 0", wide::exact(program.as_os_str())?);
    run_reduced(&program, &line, notes)
}

/// Findings about the ordinary copy, each with the notes about its `token`. They are
/// information, whatever it saw.
fn restricted_findings(token: &[String], said: Result<String, Refusal>) -> Vec<Finding> {
    let question = "What does this way give to an ordinary copy in the session of the helper?";
    match said {
        Ok(said) => read_points(&said)
            .into_iter()
            .filter(|point| point.number.starts_with("L1-") || point.number.starts_with("L3-"))
            .map(|point| {
                let mut notes = vec![format!("rights: {}", point.answer.as_str())];
                notes.extend(explanation(&point).map(str::to_owned));
                notes.extend_from_slice(token);
                Finding {
                    os: point.os,
                    ..observed(&format!("{}-restricted", point.number), question, notes)
                }
            })
            .collect(),
        Err(refusal) => vec![Finding {
            os: refusal.os,
            ..observed(
                "L1-restricted",
                question,
                [&[refusal.to_string()], token].concat(),
            )
        }],
    }
}

/// Whether the copy of an elevated token has the rights of an ordinary program. The
/// elevation type does not count, because the system can take it from the logon session,
/// which the copy shares with the elevated token.
pub(super) fn is_ordinary(token: &TokenFacts) -> bool {
    !token.elevated
        && token.integrity == INTEGRITY_MEDIUM
        && !token
            .groups
            .iter()
            .any(|group| group.sid.as_str() == ADMINISTRATORS && group.is_active())
}

/// Notes about the token of the copy. The rules behind the answers count the type `Full`
/// as administrator rights, so a reader has to know it.
fn copy_notes(token: &TokenFacts) -> [String; 2] {
    [
        format!(
            "token of the copy: elevated {}, integrity {:#x}",
            token.elevated, token.integrity
        ),
        format!(
            "elevation type of the copy: {:?}; with Full a yes at L1 can rest on the type alone",
            token.elevation
        ),
    ]
}

/// Run the command `line` of `program` with an ordinary copy of the token of this process,
/// and return what it writes. The copy keeps the logon session, and `notes` describe its
/// token, also when it does not start.
///
/// # Errors
/// Returns `token-postcondition` when the copy keeps administrator rights, `service-timeout`
/// at the limit, or `program-start-failed` with the exit value of a failed program.
fn run_reduced(program: &Path, line: &str, notes: &mut Vec<String>) -> Result<String, Refusal> {
    let failed = |error: io::Error| io_refusal(Word::PipeFailed, &error);
    let token = altered_token(Alteration::Ordinary, &token::current_facts()?.user)?;
    let facts = token::facts(token.as_handle())?;
    notes.extend(copy_notes(&facts));
    if !is_ordinary(&facts) {
        return Err(Word::TokenPostcondition.into());
    }
    let (mut output, stdout) = io::pipe().map_err(failed)?;
    // SAFETY: `stdout` keeps its owner.
    #[allow(unsafe_code)]
    let lent = unsafe { duplicate(stdout.as_raw_handle(), true, false) }?;
    drop(stdout);
    let job = Job::new()?;
    let process = start_reduced(token.as_handle(), program, line, &lent, &job)?;
    drop(lent);
    // The few lines fit the pipe, so nothing has to read before the end.
    let ended = wait_for(process.as_handle(), REDUCED_LIMIT)?;
    let code = exit_value(process.as_handle())?;
    // What is left of the tree would hold the output open.
    if !job.end_and_wait(1, REDUCED_END_LIMIT)? || !ended {
        return Err(Word::ServiceTimeout.into());
    }
    if code != 0 {
        return Err(Refusal::with_os(Word::ProgramStartFailed, code));
    }
    let mut said = String::new();
    output.read_to_string(&mut said).map_err(failed)?;
    Ok(said)
}

/// Create the process of [`run_reduced`] in `job`. It inherits the output `lent` alone.
fn start_reduced(
    token: BorrowedHandle<'_>,
    program: &Path,
    line: &str,
    lent: &OwnedHandle,
    job: &Job,
) -> Result<OwnedHandle, Refusal> {
    let word = Word::ProgramStartFailed;
    let program = wide::terminated(program)?;
    let mut line = wide::terminated(line)?;
    let handles = [lent.as_raw_handle()];
    let jobs = [job.as_handle().as_raw_handle()];
    let mut attributes = AttributeList::new(word)?;
    attributes.inherit(&handles)?;
    attributes.join(&jobs)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = record_size::<STARTUPINFOEXW>();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdOutput = lent.as_raw_handle();
    startup.lpAttributeList = attributes.as_ptr();
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: The token is open; the texts end with a NUL and the line is writable; the
    // startup record has the extended form that size and flag name; the list and its values
    // live through the call and limit the inheritance to one handle. Environment and folder
    // are those of this process.
    #[allow(unsafe_code)]
    let done = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            std::ptr::null(),
            std::ptr::null(),
            (&raw const startup).cast(),
            &raw mut created,
        )
    };
    if done == 0 {
        return Err(last_error(word));
    }
    // SAFETY: The successful call filled the record for this function alone.
    #[allow(unsafe_code)]
    unsafe {
        created_process(&created, word)
    }
}

/// Findings of these answers. Without any answer the counterparts stay absent, which the
/// coordinator counts as a failure, and one finding names the reason.
fn counterpart_findings(observed: Result<Vec<Point>, Refusal>) -> Vec<Finding> {
    match observed {
        Ok(points) => points
            .iter()
            // The linked token of an elevated process is its ordinary half.
            .filter(|point| point.number != "L10")
            .map(counterpart)
            .collect(),
        Err(refusal) => vec![measured(
            COUNTERPARTS,
            "Did the helper try the ways of L1 to L4?",
            |_| Err(refusal),
        )],
    }
}

/// Wait for `finish`, the end of the coordinator or the time limit. Meanwhile this
/// elevated process tries to enter; the coordinator names it to the service.
fn serve(connection: &Connection, suffix: &str) -> Option<Finding> {
    let ended = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| {
            while !ended.load(Ordering::Relaxed) {
                if let Some(finding) = enter_elevated(suffix) {
                    return Some(finding);
                }
                std::thread::sleep(ATTEMPT_PAUSE);
            }
            None
        });
        // Every message, a broken pipe and the limit mean the same: remove.
        let _order = connection.read_message(ORDER_MAX, Some(RUN_LIMIT));
        ended.store(true, Ordering::Relaxed);
        attempt.join().unwrap_or(None)
    })
}

/// One attempt; `None` while the service disconnects this process unread.
fn enter_elevated(suffix: &str) -> Option<Finding> {
    let entered = own_request(LOOP, Step::X4, 0)
        .and_then(|request| client::enter(&entry_pipe(suffix), &request));
    let answer = answer_to(entered).ok()?;
    Some(measured(
        "X3-elevated",
        "Is an elevated caller refused?",
        |notes| {
            notes.push(format!("answer: {answer}"));
            Ok(answer == Word::CallerElevated.as_str())
        },
    ))
}

/// Coordinator, named by three values that belong to one process.
struct Lead {
    process_id: u32,
    stamp: u64,
    logon_session: u64,
}

impl Lead {
    /// Read the values of the process that serves the pipe.
    fn of(connection: &Connection) -> Result<Self, Refusal> {
        let mut process_id = 0;
        // SAFETY: The pipe is open and `process_id` receives one value.
        #[allow(unsafe_code)]
        let done = unsafe {
            GetNamedPipeServerProcessId(connection.as_handle().as_raw_handle(), &raw mut process_id)
        };
        if done == 0 {
            return Err(last_error(Word::CallerNotAttested));
        }
        let process = open_process(
            process_id,
            PROCESS_QUERY_INFORMATION,
            Word::CallerNotAttested,
        )?;
        Ok(Self {
            process_id,
            stamp: process_stamp(process.as_handle())?,
            logon_session: token::process_facts(process.as_handle())?.logon_session,
        })
    }
}

/// Item names after a removal.
#[derive(Default)]
struct Removal {
    removed: Vec<String>,
    remaining: Vec<String>,
}

impl Removal {
    fn note(&mut self, kind: &str, name: &str, outcome: Result<bool, Refusal>) {
        match outcome {
            Ok(true) => self.removed.push(format!("{kind} {name}")),
            Ok(false) => {}
            Err(refusal) => self.remaining.push(format!("{kind} {name}: {refusal}")),
        }
    }

    /// Delete the tasks of one run through `delete`, among those that the scheduler `listed`.
    fn carry_out_tasks(
        &mut self,
        suffix: &str,
        listed: Result<Vec<String>, Refusal>,
        delete: impl Fn(&str) -> Result<(), Refusal>,
    ) {
        match listed {
            Ok(names) => {
                for name in names
                    .iter()
                    .filter(|name| task::suffix_of(name) == Some(suffix))
                {
                    self.note("scheduled task", name, delete(name).map(|()| true));
                }
            }
            Err(refusal) => self.note("scheduled tasks", &item_name(suffix), Err(refusal)),
        }
    }

    /// Remove the items of one run. `stopped` is its service, which stands still, or
    /// `None` without one. A service that runs on keeps its folders. One that stays
    /// keeps its program folder, because the name of the folder leads `clean` to it.
    ///
    /// `tasks` comes first and in every case. It has to follow the stop: until then a probe
    /// can register a further task, and its end with the service leaves that task behind.
    fn carry_out<S>(
        &mut self,
        name: &str,
        stopped: Result<Option<S>, Refusal>,
        tasks: impl FnOnce(&mut Self),
        data: impl FnOnce() -> Result<bool, Refusal>,
        delete: impl FnOnce(S) -> Result<(), Refusal>,
        program: impl FnOnce() -> Result<bool, Refusal>,
    ) {
        tasks(self);
        let service = match stopped {
            Ok(service) => service,
            Err(refusal) => {
                for kind in ["service", "data folder", "program folder"] {
                    self.note(kind, name, Err(refusal));
                }
                return;
            }
        };
        self.note("data folder", name, data());
        let service = service.map_or(Ok(false), |service| delete(service).map(|()| true));
        self.note("service", name, service);
        self.note("program folder", name, service.and_then(|_| program()));
    }

    fn findings(self) -> [Finding; 2] {
        [
            observed(REMOVED, "Which items were removed?", self.removed),
            observed(REMAINING, "Which items remain?", self.remaining),
        ]
    }
}

/// Places of the host where items of a run lie.
struct Host {
    program_files: Directory,
    program_data: Directory,
    manager: Manager,
}

impl Host {
    fn open() -> Result<Self, Refusal> {
        Ok(Self {
            program_files: Directory::open_root(&program_files()?)?,
            program_data: Directory::open_root(&program_data()?)?,
            manager: Manager::open()?,
        })
    }

    /// Suffixes of folders and of `tasks` with the name of a run other than `own`. The
    /// program folder comes before the service and goes only after it, so no service stands
    /// alone.
    fn earlier_suffixes(&self, own: &str, tasks: &[String]) -> Result<Vec<String>, Refusal> {
        let mut names = tree::list(self.program_files.as_handle())?;
        names.extend(tree::list(self.program_data.as_handle())?);
        let mut suffixes: Vec<String> = names
            .iter()
            .filter_map(|name| run_suffix(name))
            .chain((tasks.iter()).filter_map(|name| task::suffix_of(name).map(str::to_owned)))
            .filter(|suffix| suffix != own)
            .collect();
        suffixes.sort();
        suffixes.dedup();
        Ok(suffixes)
    }

    /// Create program folder, data root and service, and start the service.
    fn create(&self, suffix: &str, expect: &str, lead: &Lead) -> Result<(), Refusal> {
        setup::require_file_name(MEASURE_PROGRAM)?;
        let name = item_name(suffix);
        let (folder, new) =
            setup::program_folder(&self.program_files, OsStr::new(&name), &setup::MEASURED)?;
        if !new {
            return Err(Word::ProgramFolderMismatch.into());
        }
        setup::copy_expected(expect, &folder, &setup::MEASURED)?;
        drop(folder);
        area::prepare_root(&self.program_data, &[&name, LOOPS_FOLDER])?;
        let plan = service_plan(suffix, lead)?;
        let service = self.manager.create(&name, &plan)?;
        service.configure(&plan)?;
        service.start()
    }

    /// Remove the items of one run in the fixed order. A folder or a service goes only when
    /// its rule, its owner or its command shows that this program made it, a task by its
    /// name. The removal of the program folder is repeated until `limit`.
    fn remove(&self, suffix: &str, limit: Instant, removal: &mut Removal) {
        let name = item_name(suffix);
        let stopped = self
            .manager
            .service(&name, Word::ServiceRemoveFailed)
            .and_then(|service| {
                let Some(service) = service else {
                    return Ok(None);
                };
                let command = service.command()?;
                let command = wide::exact(&command)?.to_lowercase();
                if !command.starts_with(&service_command(suffix)?.to_lowercase()) {
                    return Err(Word::ServiceForeign.into());
                }
                service.stop()?;
                Ok(Some(service))
            });
        let folder = OsStr::new(&name);
        removal.carry_out(
            &name,
            stopped,
            |removal| removal.carry_out_tasks(suffix, task::list(), task::delete),
            || self.remove_data(folder),
            // The handle closes with this closure, and the service is gone.
            |service| service.delete(),
            || remove_program(&self.program_files, folder, &setup::MEASURED, limit),
        );
    }

    /// Whether the data folder existed and is gone.
    fn remove_data(&self, name: &OsStr) -> Result<bool, Refusal> {
        let folder = match self.program_data.open_child(name) {
            Ok(folder) => folder,
            Err(refusal) if refusal.word == Word::AreaAbsent => return Ok(false),
            Err(refusal) => return Err(refusal),
        };
        // Every user may create a folder of this name, so the rule decides.
        if !matches(
            folder.as_handle(),
            &SecurityDescriptor::from_sddl(PARENT_RULE)?,
        )? {
            return Err(Word::DataFolderOccupied.into());
        }
        drop(folder);
        Ok(tree::remove_tree(&self.program_data, name)? > 0)
    }
}

/// Whether the program folder `name` with the rule in `rules` existed and is gone. The
/// file of a program that ended a moment ago can still be in use.
fn remove_program(
    parent: &Directory,
    name: &OsStr,
    rules: &ProgramRules,
    limit: Instant,
) -> Result<bool, Refusal> {
    let mut known = false;
    repeated(limit, REMOVE_PAUSE, Word::TreeRemoveFailed, || {
        let folder = setup::existing_program_folder(parent, name, rules)?;
        if folder.is_some() {
            known = true;
            // The held folder admits no deletion of itself.
            drop(folder);
            tree::remove_tree(parent, name)?;
        }
        Ok(known)
    })
}

/// Plan of the measuring service, with exactly the privileges of the installed one.
fn service_plan(suffix: &str, lead: &Lead) -> Result<Plan, Refusal> {
    Ok(Plan {
        command: format!(
            "{}{suffix} {} {} {}",
            service_command(suffix)?,
            lead.process_id,
            lead.stamp,
            lead.logon_session
        ),
        description: "Measures the assumptions of the entry service and is removed at once.",
        lasting: false,
        privileges: SERVICE_PRIVILEGES.to_vec(),
    })
}

/// Start of the service command of the run `suffix`, up to its first argument.
fn service_command(suffix: &str) -> Result<String, Refusal> {
    let program = program_file(suffix)?;
    Ok(format!(
        "\"{}\" service ",
        wide::exact(program.as_os_str())?
    ))
}

/// Suffix in the name of an item, when it is the name of one.
fn run_suffix(name: &OsStr) -> Option<String> {
    let suffix = name.to_str()?.strip_prefix(&item_name(""))?;
    let digits = |byte: &u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte);
    (suffix.len() == CLEAN_SUFFIX.len() && suffix.as_bytes().iter().all(digits))
        .then(|| suffix.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{CLEAN_SUFFIX, REMAINING, REMOVED, Removal, remove_program, run_suffix};
    use super::{COUNTERPARTS, counterpart_findings, restricted_findings, run_reduced};
    use super::{Lead, REMOVE_PAUSE, SERVICE_PRIVILEGES, service_command, service_plan};
    use super::{copy_notes, is_ordinary};
    use crate::entry_mark::SidText;
    use crate::exposure::{Answer, POINTS, Point};
    use crate::measurement::Outcome;
    use crate::refusal::{Refusal, Word};
    use crate::token_facts::{ADMINISTRATORS, GROUP_DENY_ONLY, GROUP_ENABLED, GroupFact};
    use crate::token_facts::{Elevation, INTEGRITY_MEDIUM, TokenFacts};
    use crate::windows::directory::Directory;
    use crate::windows::setup::{MEASURED, ProgramRules, program_folder};
    use crate::windows::token;
    use std::ffi::OsStr;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// ´test:unit:only-names-of-a-run-count-as-leftovers´
    #[test]
    fn only_names_of_a_run_count_as_leftovers() {
        let suffix = |name: &str| run_suffix(OsStr::new(name));
        assert_eq!(
            suffix("superloop-entry-measure-0123abcd"),
            Some("0123abcd".to_owned())
        );
        for other in [
            "superloop-entry",
            "superloop-entry-measure-",
            "superloop-entry-measure-0123ABCD",
            "superloop-entry-measure-0123abcd1",
            "superloop-entry-measure-0123abcx",
            "other-0123abcd",
        ] {
            assert_eq!(suffix(other), None, "{other}");
        }
    }

    /// ´test:unit:removal-names-what-went-and-what-stays´
    #[test]
    fn removal_names_what_went_and_what_stays() {
        let mut removal = Removal::default();
        removal.note("service", "example", Ok(true));
        removal.note("data folder", "example", Ok(false));
        removal.note(
            "program folder",
            "example",
            Err(Word::ServiceForeign.into()),
        );
        let [removed, remaining] = removal.findings();
        assert_eq!((removed.number.as_str(), removed.notes.len()), (REMOVED, 1));
        assert_eq!(remaining.number, REMAINING);
        assert_eq!(remaining.notes.len(), 1);
        assert_eq!(remaining.outcome, Outcome::Information);
    }

    /// The program folder is the only trace that leads `clean` to a service.
    ///
    /// ´claim:entry:a-service-that-stays-keeps-its-program-folder´
    /// ´test:unit:undeleted-service-keeps-its-program-folder´
    #[test]
    fn undeleted_service_keeps_its_program_folder() {
        let mut removal = Removal::default();
        let failure = Word::ServiceRemoveFailed.into();
        removal.carry_out(
            "example",
            Ok(Some(())),
            |_| {},
            || Ok(true),
            |()| Err(failure),
            || panic!("the program folder was touched"),
        );
        assert_eq!(removal.removed, ["data folder example"]);
        assert_eq!(
            removal.remaining,
            [
                format!("service example: {failure}"),
                format!("program folder example: {failure}"),
            ]
        );
        // An absent service holds nothing back.
        let mut removal = Removal::default();
        let absent = Ok(None::<()>);
        removal.carry_out(
            "example",
            absent,
            |_| {},
            || Ok(false),
            |()| Ok(()),
            || Ok(true),
        );
        assert_eq!(removal.removed, ["program folder example"]);
        assert_eq!(removal.remaining, Vec::<String>::new());
    }

    /// The names and their outcomes are invented; no test asks the scheduler.
    ///
    /// ´claim:entry:tasks-of-a-run-are-searched-again-and-named´
    /// ´test:unit:removal-names-each-task-of-its-run´
    #[test]
    fn removal_names_each_task_of_its_run() {
        let failure = Refusal::with_os(Word::ProgramStartFailed, 5);
        let task = |suffix: &str, role: &str| format!("superloop-entry-measure-{suffix}-{role}");
        let gone = task("0123abcd", "entry-highest");
        let stays = task("0123abcd", "entry-started");
        let other = task("89abcdef", "caller-ordinary");
        let mut removal = Removal::default();
        let listed = Ok(vec![gone.clone(), stays.clone(), other]);
        removal.carry_out_tasks("0123abcd", listed, |name| {
            if name == stays { Err(failure) } else { Ok(()) }
        });
        assert_eq!(removal.removed, [format!("scheduled task {gone}")]);
        assert_eq!(
            removal.remaining,
            [format!("scheduled task {stays}: {failure}")]
        );
        // A scheduler without an answer leaves the tasks unknown.
        let mut removal = Removal::default();
        removal.carry_out_tasks("0123abcd", Err(failure), |_| panic!("a task was touched"));
        assert_eq!(removal.removed, Vec::<String>::new());
        assert_eq!(
            removal.remaining,
            [format!(
                "scheduled tasks superloop-entry-measure-0123abcd: {failure}"
            )]
        );
    }

    /// A stop that fails does not hide the tasks, and they come before every other item.
    ///
    /// ´claim:entry:tasks-are-searched-after-the-stop-of-the-service-whatever-its-outcome´
    /// ´test:unit:tasks-go-first-after-the-stop-even-a-failed-one´
    #[test]
    fn tasks_go_first_after_the_stop_even_a_failed_one() {
        let failure = Word::ServiceRemoveFailed.into();
        for (stopped, removed) in [
            (Ok(Some(())), 4),
            (Ok(None), 3),
            (Err::<Option<()>, Refusal>(failure), 1),
        ] {
            let mut removal = Removal::default();
            removal.carry_out(
                "example",
                stopped,
                |removal| removal.note("scheduled task", "example", Ok(true)),
                || Ok(true),
                |()| Ok(()),
                || Ok(true),
            );
            assert_eq!(removal.removed[0], "scheduled task example");
            assert_eq!(removal.removed.len(), removed);
        }
    }

    /// The type alone does not keep the copy from its start, every real right does. The
    /// judged values are invented.
    ///
    /// ´claim:entry:the-ordinary-copy-is-judged-by-its-rights-and-not-by-its-elevation-type´
    /// ´test:unit:elevation-type-alone-does-not-stop-the-ordinary-copy´
    #[test]
    fn elevation_type_alone_does_not_stop_the_ordinary_copy() {
        let administrators = |attributes| {
            vec![GroupFact {
                sid: SidText::parse(ADMINISTRATORS).expect("SID"),
                attributes,
            }]
        };
        let copy = TokenFacts {
            groups: administrators(GROUP_DENY_ONLY),
            integrity: INTEGRITY_MEDIUM,
            elevated: false,
            elevation: Elevation::Full,
            ..token::current_facts().expect("facts")
        };
        assert!(is_ordinary(&copy));
        assert!(copy_notes(&copy)[1].starts_with("elevation type of the copy: Full;"));
        let changed = |change: fn(&mut TokenFacts)| {
            let mut copy = copy.clone();
            change(&mut copy);
            copy
        };
        for strong in [
            changed(|copy| copy.elevated = true),
            changed(|copy| copy.integrity = 0x3000),
            changed(|copy| copy.integrity = 0x1000),
            TokenFacts {
                groups: administrators(GROUP_ENABLED),
                ..copy.clone()
            },
        ] {
            assert!(!is_ordinary(&strong), "{strong:?}");
        }
    }

    /// ´claim:entry:an-ordinary-copy-of-the-helper-only-informs´
    /// ´test:unit:answers-of-the-ordinary-copy-are-information´
    #[test]
    fn answers_of_the_ordinary_copy_are_information() {
        let lines = |answer: &str| {
            POINTS
                .map(|number| format!("{number} {answer} 229\n"))
                .concat()
        };
        for (answer, os) in [("yes", Some(229)), ("no", Some(229)), ("open", Some(229))] {
            let token = ["token of the copy".to_owned()];
            let findings = restricted_findings(&token, Ok(lines(answer)));
            assert_eq!(findings.len(), 6);
            for found in &findings {
                assert_eq!((found.outcome, found.os), (Outcome::Information, os));
                assert_eq!(found.notes[0], format!("rights: {answer}"));
                assert_eq!(found.notes.last(), token.last());
                assert!(found.number.ends_with("-restricted"));
            }
            let explained = &findings[0].notes[1];
            assert_eq!(
                explained.contains("kept the connection local"),
                answer == "open"
            );
        }
        let failure = Refusal::with_os(Word::ProgramStartFailed, 5);
        let token = ["token of the copy".to_owned()];
        let [found] = &restricted_findings(&token, Err(failure))[..] else {
            panic!("one finding");
        };
        assert_eq!(found.notes, [failure.to_string(), token[0].clone()]);
        assert_eq!((found.outcome, found.os), (Outcome::Information, Some(5)));
    }

    /// The command interpreter stands for the probe. The token of the test is ordinary
    /// already, so only the way of the start is shown.
    ///
    /// ´test:unit:ordinary-copy-runs-a-program-and-returns-its-lines´
    #[test]
    fn ordinary_copy_runs_a_program_and_returns_its_lines() {
        let root = crate::windows::start::system_root().expect("folder");
        let program = Path::new(&root).join(r"System32\cmd.exe");
        let run = |command: &str| {
            let mut notes = Vec::new();
            let line = format!("\"{}\" /d /c {command}", program.display());
            let said = run_reduced(&program, &line, &mut notes);
            assert_eq!(notes.len(), 2);
            said
        };
        assert_eq!(run("echo example").as_deref(), Ok("example\r\n"));
        let refused = run("exit 7").expect_err("exit value");
        assert_eq!(
            (refused.word, refused.os),
            (Word::ProgramStartFailed, Some(7))
        );
    }

    /// ´claim:entry:a-service-that-runs-on-keeps-every-item-of-its-run´
    /// ´test:unit:running-service-keeps-both-folders´
    #[test]
    fn running_service_keeps_both_folders() {
        let mut removal = Removal::default();
        let failure = Word::ServiceForeign.into();
        removal.carry_out(
            "example",
            Err::<Option<()>, _>(failure),
            |_| {},
            || panic!("the data folder was touched"),
            |()| panic!("the service was touched"),
            || panic!("the program folder was touched"),
        );
        assert_eq!(removal.removed, Vec::<String>::new());
        let kept = ["service", "data folder", "program folder"]
            .map(|kind| format!("{kind} example: {failure}"));
        assert_eq!(removal.remaining, kept);
    }

    /// The rule names the user of the test, who may not give a folder to the
    /// administrators.
    ///
    /// ´claim:entry:a-program-folder-goes-only-with-its-rule-and-when-its-file-is-free´
    /// ´test:unit:program-folder-is-removed-once-its-file-is-free´
    #[test]
    fn program_folder_is_removed_once_its_file_is_free() {
        let place = tempfile::tempdir().expect("folder");
        let parent = Directory::open_root(place.path()).expect("held folder");
        let name = OsStr::new("example");
        let user = token::current_facts().expect("facts").user;
        let rules = ProgramRules {
            folder: format!("O:{user}D:P(A;OICI;FA;;;{user})").leak(),
            file: "",
        };
        let remove = |rules: &ProgramRules, limit: Duration| {
            remove_program(&parent, name, rules, Instant::now() + limit)
                .map_err(|refusal| refusal.word)
        };
        let long = Duration::from_secs(60);
        assert_eq!(remove(&rules, long), Ok(false));

        drop(program_folder(&parent, name, &rules).expect("program folder"));
        let path = place.path().join(name);
        let file = path.join("example.exe");
        std::fs::write(&file, []).expect("file");
        let foreign = remove(&MEASURED, long);
        assert_eq!(foreign, Err(Word::ProgramFolderMismatch));
        assert!(file.exists());

        // Without a share for deletion the file is in use.
        let held = OpenOptions::new().read(true).share_mode(1).open(&file);
        let held = held.expect("held file");
        assert_eq!(remove(&rules, Duration::ZERO), Err(Word::TreeRemoveFailed));
        assert!(file.exists());
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(REMOVE_PAUSE / 2);
                drop(held);
            });
            assert_eq!(remove(&rules, long), Ok(true));
        });
        assert!(!path.exists());
    }

    /// ´claim:entry:the-measured-service-has-the-privileges-of-the-installed-one´
    /// ´test:unit:measuring-service-has-no-impersonation-privilege´
    #[test]
    fn measuring_service_has_no_impersonation_privilege() {
        let lead = Lead {
            process_id: 12,
            stamp: 34,
            logon_session: 56,
        };
        let plan = service_plan("0123abcd", &lead).expect("plan");
        assert_eq!(plan.privileges, SERVICE_PRIVILEGES);
        assert!(!plan.privileges.contains(&"SeImpersonatePrivilege"));
        assert!(plan.command.ends_with(" service 0123abcd 12 34 56"));
        // A service that ended hard stays ended, so the removal meets no new process.
        assert!(!plan.lasting);
    }

    /// ´claim:entry:a-helper-without-counterparts-says-why´
    /// ´test:unit:failed-counterparts-name-their-reason´
    #[test]
    fn failed_counterparts_name_their_reason() {
        let points = POINTS.map(|number| Point::new(number, (Answer::Yes, None)));
        let findings = counterpart_findings(Ok(points.to_vec()));
        assert_eq!(findings.len(), POINTS.len() - 1);
        assert!(findings.iter().all(|found| found.outcome == Outcome::Yes));

        let refusal = Refusal::with_os(Word::CallerNotAttested, 5);
        let [found] = &counterpart_findings(Err(refusal))[..] else {
            panic!("one finding");
        };
        assert_eq!(
            (found.number.as_str(), found.outcome, found.os),
            (COUNTERPARTS, Outcome::No, Some(5))
        );
        assert_eq!(found.notes, [refusal.to_string()]);
    }

    /// ´test:unit:measuring-service-command-is-quoted´
    #[test]
    fn measuring_service_command_is_quoted() {
        let command = service_command(CLEAN_SUFFIX).expect("command");
        assert!(command.starts_with('"'));
        assert!(command.ends_with("superloop-entry-measure.exe\" service "));
    }
}
