//! Installation and removal of the service, both with administrator rights.
//!
//! From an ordinary window a command checks and holds its own program file, starts it
//! again with administrator rights and shows what that part answers through a pipe. The
//! window of the elevated part is hidden, so nothing is told there.

use super::accounts;
use super::area;
use super::client;
use super::directory::Directory;
use super::exposure;
use super::handle::{adopt, last_error};
use super::pipe::{Connection, Server, connect_attested};
use super::program::{io_refusal, open_process, record_size};
use super::security::{SecurityDescriptor, matches};
use super::service::{exit_code, wait_any};
use super::token;
use super::tree::{self, Privileges};
use super::wide;
use crate::PROGRAM;
use crate::area::{LOOPS_FOLDER, OWNERS_MAX, PROGRAM_FOLDER_RULE};
use crate::command_line::parameters;
use crate::configuration::{self, CONFIGURATION_MAX, Configuration};
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use crate::token_facts::TokenFacts;
use crate::wire::{Members, REPLY_MAX, WireRefusal};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SHARING_VIOLATION,
    STATUS_SHARING_VIOLATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_SHARE_READ, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, QueryServiceStatusEx, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Threading::GetProcessId;
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};

/// Rules of a program folder and of its files, which equal what the folder passes on.
#[derive(Clone, Copy)]
pub(super) struct ProgramRules {
    pub(super) folder: &'static str,
    pub(super) file: &'static str,
}

/// Rules of the installed program.
const INSTALLED: ProgramRules = ProgramRules {
    folder: PROGRAM_FOLDER_RULE,
    file: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)",
};
/// Rules of the measuring program. App packages may read and run it too, or the
/// contained caller of a run could not start.
pub(super) const MEASURED: ProgramRules = ProgramRules {
    folder: "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AC)",
    file: "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;AC)",
};
/// Privileges that the service keeps. Impersonation is absent on purpose, because an
/// identification token answers every question about a caller.
pub(super) const SERVICE_PRIVILEGES: [&str; 4] = [
    "SeTcbPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeChangeNotifyPrivilege",
];
/// Longest wait for a started service.
const START_LIMIT: Duration = Duration::from_secs(10);
/// Longest wait for the end of a stopped service and its process.
const STOP_LIMIT: Duration = Duration::from_secs(30);
/// Pause between two looks at the service.
const POLL: Duration = Duration::from_millis(100);
/// Longest time from the consent of the person until the elevated part is connected.
const MEET_LIMIT: Duration = Duration::from_secs(60);
/// Sentence for an elevated part that ended before it connected, and so changed nothing.
const ENDED_EARLY: &str = "the elevated part ended before it was connected and changed nothing; the value is its exit value";
/// Longest wait of the elevated part for the pipe and for the end of its message.
const CHANNEL_LIMIT: Duration = Duration::from_secs(10);
/// Message that lets the connected elevated part begin.
const BEGIN: &[u8] = b"begin";
/// Longest time in which the change of a file name is repeated while a program holds it.
const RENAME_LIMIT: Duration = Duration::from_secs(15);
/// Pause between two attempts to change a file name.
const RENAME_PAUSE: Duration = Duration::from_millis(250);

/// Install or update the service. An ordinary process compares and holds its program
/// file, asks the person once for administrator rights and returns the outcome of the
/// elevated part, which `channel` names.
///
/// # Errors
/// Returns the word of the failed step, wherever it failed. A program file without the
/// expected content, or with other items beside it, is refused before the question.
pub fn install(expect: &str, owner: Option<&str>, channel: Option<&str>) -> Result<(), Refusal> {
    let facts = token::current_facts()?;
    if channel.is_some() || facts.elevated {
        return with_rights(&facts, channel, |lines| {
            install_here(&facts, expect, owner, lines)
        });
    }
    let program = HeldProgram::own_alone(expect)?;
    require_file_name(PROGRAM)?;
    require_signed_in(&facts)?;
    let owner = owner_name(&facts, owner)?;
    ask(
        &facts,
        program,
        &["setup", "--expect", expect, "--owner", &owner],
    )
}

/// The installation itself. A failed step takes back what this run made.
fn install_here(
    facts: &TokenFacts,
    expect: &str,
    owner: Option<&str>,
    lines: &mut Vec<String>,
) -> Result<(), Refusal> {
    let _privileges = administrator(facts)?;
    let program = HeldProgram::own_alone(expect)?;
    let program_files = Directory::open_root(&super::program_files()?)?;
    let program_data = Directory::open_root(&super::program_data()?)?;
    let owner = owner_name(facts, owner)?;
    require_file_name(PROGRAM)?;
    let windows = exposure::windows_version()?;
    let mut run = Installation {
        program_files,
        program_data,
        rules: INSTALLED,
        host: ThisHost::open(Word::ServiceCreateFailed)?,
        made: Vec::new(),
    };
    match run.carry_out(program, expect, &owner, &windows) {
        Ok(aside) => {
            lines.push(
                "the entry service runs; next, in an ordinary window: superloop-entry status"
                    .to_owned(),
            );
            let left = aside.and_then(|aside| discard(&aside, remove_at_next_start));
            lines.extend(left.map(str::to_owned));
            Ok(())
        }
        Err(refusal) => {
            let left = run.take_back();
            if !left.is_empty() {
                lines.push(format!(
                    "this run failed and could not take back: {}",
                    left.join(", ")
                ));
            }
            Err(refusal)
        }
    }
}

/// Carry out `work` in this elevated process and tell its lines and its outcome: to the
/// ordinary part at `channel`, or here when the person started the command elevated.
/// Without a connection to `channel` nothing is carried out.
fn with_rights(
    facts: &TokenFacts,
    channel: Option<&str>,
    work: impl FnOnce(&mut Vec<String>) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    if let Some(channel) = channel {
        return answer(channel, &signed_in_user(facts.session)?, work);
    }
    let mut lines = Vec::new();
    let outcome = work(&mut lines);
    let told = lines.iter().try_for_each(|line| say(line));
    outcome.and(told)
}

/// Connect to the pipe of `caller`, wait until it knows this process, carry out `work` and
/// send what came of it.
fn answer(
    channel: &str,
    caller: &SidText,
    work: impl FnOnce(&mut Vec<String>) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let connection = connect_attested(channel, caller, CHANNEL_LIMIT)?;
    if connection.read_message(BEGIN.len(), Some(CHANNEL_LIMIT))? != BEGIN {
        return Err(Word::RequestMalformed.into());
    }
    let mut lines = Vec::new();
    let outcome = work(&mut lines);
    let refusal = outcome.err().map(|refusal| {
        let refusal = WireRefusal::from(refusal);
        serde_json::json!({"word": refusal.word, "detail": refusal.detail, "os": refusal.os})
    });
    let message = serde_json::json!({"lines": lines, "refusal": refusal}).to_string();
    let told = connection.write_message(message.as_bytes(), CHANNEL_LIMIT);
    outcome.and(told)
}

/// Read what the elevated part sent, tell its lines through `say` and return its outcome.
fn outcome_of(
    connection: &Connection,
    say: impl FnMut(&String) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    // Every step of the other part has its own limit, and its end breaks the pipe.
    let bytes = connection
        .read_message(REPLY_MAX, None)
        .map_err(|refusal| Refusal {
            detail: "the elevated part ended without an answer; what it changed is unknown",
            os: refusal.os,
            ..Word::OutputFailed.into()
        })?;
    let word = Word::RequestMalformed;
    let mut members = Members::parse(&bytes, REPLY_MAX, word)?;
    let lines = members.texts("lines")?;
    let refusal = members.take("refusal")?;
    members.finish()?;
    let outcome = if refusal.is_null() {
        Ok(())
    } else {
        let mut members = Members::of(refusal, word)?;
        let refusal = WireRefusal {
            word: members.text("word")?,
            detail: members.text("detail")?,
            os: members.number_or_null("os")?,
        };
        members.finish()?;
        Err(client::received(&refusal))
    };
    let told = lines.iter().try_for_each(say);
    outcome.and(told)
}

/// Start the held `program` with administrator rights for the command `words` and return
/// the outcome of that part. The name of the pipe joins the words, and nothing begins before
/// the connected process proves to be the started one.
fn ask(facts: &TokenFacts, program: HeldProgram, words: &[&str]) -> Result<(), Refusal> {
    let (channel, server) = answer_pipe(&facts.user)?;
    let words: Vec<String> = [words, &["--answer", &channel]]
        .concat()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let helper = elevate(&program, &parameters(&words))?;
    let (_helper, connection) =
        meet_helper(helper, server, program, MEET_LIMIT).map_err(unreached)?;
    connection
        .write_message(BEGIN, CHANNEL_LIMIT)
        .map_err(unreached)?;
    outcome_of(&connection, |line| say(line))
}

/// Same refusal for a part that never was allowed to begin.
fn unreached(refusal: Refusal) -> Refusal {
    if refusal.detail == ENDED_EARLY {
        return refusal;
    }
    Refusal {
        detail: "the elevated part was not reached and changed nothing",
        ..refusal
    }
}

/// Create the pipe for the elevated part and return its name with it. Its rule admits an
/// administrator besides the user, because another account may give the consent.
fn answer_pipe(user: &SidText) -> Result<(String, Server), Refusal> {
    let channel = format!(
        r"\\.\pipe\{PROGRAM}-answer-{}",
        super::random_digits::<16>()?
    );
    let rule = format!("O:{user}D:P(A;;GA;;;{user})(A;;0x120183;;;BA)S:(ML;;NWNR;;;ME)");
    let server = Server::first(&channel, &rule)?;
    Ok((channel, server))
}

/// Rights that setup, removal and the measuring helper need. The backup privileges
/// stay enabled while the returned value lives.
///
/// # Errors
/// Returns `setup-not-elevated` when the token lacks them.
pub(super) fn administrator(facts: &TokenFacts) -> Result<Privileges, Refusal> {
    if !facts.elevated {
        return Err(Word::NotElevated.into());
    }
    let privileges = Privileges::for_trees()?;
    if !privileges.complete {
        return Err(Word::NotElevated.into());
    }
    Ok(privileges)
}

/// What installation and removal need of the host besides the program folder. A test
/// plays it, because a service and a folder of the system need administrator rights.
trait Host {
    /// The checked and held loops folder; `None` when it is absent.
    fn loops(&self) -> Result<Option<Directory>, Refusal>;
    /// Create one folder of the data below `parent`, or confirm the existing one. The
    /// flag says whether it is new.
    fn data_folder(&self, parent: &Directory, name: &str) -> Result<(Directory, bool), Refusal>;
    /// Whether the service exists.
    fn exists(&self) -> bool;
    /// Create the service. It does not start with the host.
    fn create(&mut self) -> Result<(), Refusal>;
    /// Set the service up. It does not start with the host afterwards.
    fn configure(&self) -> Result<(), Refusal>;
    /// Start type of the service.
    fn start_type(&self) -> Result<u32, Refusal>;
    /// Set the start type alone.
    fn set_start_type(&self, start_type: u32) -> Result<(), Refusal>;
    /// Start the service and wait until it runs.
    fn start(&self) -> Result<(), Refusal>;
    /// Stop the service and wait for its end; `false` when it did not run.
    fn stop(&self) -> Result<bool, Refusal>;
    /// Delete the service; an absent one is no failure.
    fn delete(&mut self) -> Result<(), Refusal>;
}

/// The installed service and the data folder of this host.
struct ThisHost {
    manager: Manager,
    service: Option<Service>,
    plan: Plan,
}

impl ThisHost {
    /// Open the service where it exists. A service that runs another command is refused.
    fn open(word: Word) -> Result<Self, Refusal> {
        let plan = main_plan()?;
        let manager = Manager::open()?;
        let service = manager.service(PROGRAM, word)?;
        if let Some(service) = &service
            && !service.runs(&plan.command)?
        {
            return Err(Word::ServiceForeign.into());
        }
        Ok(Self {
            manager,
            service,
            plan,
        })
    }

    fn service(&self) -> Result<&Service, Refusal> {
        self.service.as_ref().ok_or_else(|| Word::Internal.into())
    }
}

impl Host for ThisHost {
    fn loops(&self) -> Result<Option<Directory>, Refusal> {
        match area::check_root(&super::program_data()?.join(PROGRAM)) {
            Ok(loops) => Ok(Some(loops)),
            Err(refusal) if refusal.word == Word::AreaAbsent => Ok(None),
            Err(refusal) => Err(refusal),
        }
    }

    fn data_folder(&self, parent: &Directory, name: &str) -> Result<(Directory, bool), Refusal> {
        area::prepare_root(parent, &[name])
    }

    fn exists(&self) -> bool {
        self.service.is_some()
    }

    fn create(&mut self) -> Result<(), Refusal> {
        self.service = Some(self.manager.create(PROGRAM, &self.plan)?);
        Ok(())
    }

    fn configure(&self) -> Result<(), Refusal> {
        self.service()?.configure(&self.plan)
    }

    fn start_type(&self) -> Result<u32, Refusal> {
        self.service()?.start_type()
    }

    fn set_start_type(&self, start_type: u32) -> Result<(), Refusal> {
        self.service()?.set_start_type(start_type)
    }

    fn start(&self) -> Result<(), Refusal> {
        self.service()?.start()
    }

    fn stop(&self) -> Result<bool, Refusal> {
        self.service.as_ref().map_or(Ok(false), Service::stop)
    }

    fn delete(&mut self) -> Result<(), Refusal> {
        if let Some(service) = &self.service {
            service.delete()?;
        }
        // The service is gone when its last handle closes.
        self.service = None;
        Ok(())
    }
}

/// One change of this run, for the way back.
enum Made {
    /// The earlier service was asked to stop.
    Stopped,
    ProgramFolder,
    /// The program file is new or about to be. The earlier one lies at `aside`.
    ProgramFile {
        file: PathBuf,
        aside: Option<PathBuf>,
    },
    /// The configuration was written; the value is the earlier one.
    Configuration(Option<Configuration>),
    DataRoot,
    Loops,
    Service,
    /// An existing service is about to be set up; the value is its earlier start type.
    StartType(u32),
    /// The service was asked to start.
    Started,
}

impl Made {
    /// What stays when the way back fails here.
    const fn left(&self) -> &'static str {
        match self {
            Self::Stopped => "the start of the earlier service",
            Self::ProgramFolder => "the program folder",
            Self::ProgramFile { aside: None, .. } => "the program file",
            Self::ProgramFile { .. } => {
                "the program file, whose earlier version lies beside the program folder"
            }
            Self::Configuration(_) => "the configuration",
            Self::DataRoot => "the data folder",
            Self::Loops => "the loops folder",
            Self::Service => "the service",
            Self::StartType(_) => "the start type of the service",
            Self::Started => "the started service",
        }
    }
}

/// What the look at an earlier installation found.
struct Found {
    /// Whether there is a program file.
    installed: bool,
    /// Configuration of the earlier installation.
    earlier: Option<Configuration>,
    /// Configuration that this run leaves.
    configuration: Configuration,
}

/// One run of the installation with everything it holds.
struct Installation<H> {
    program_files: Directory,
    program_data: Directory,
    rules: ProgramRules,
    host: H,
    made: Vec<Made>,
}

impl<H: Host> Installation<H> {
    /// Look at everything that could refuse this run, and change nothing.
    fn look(&self, file: &OsStr, owner: &str, windows: &str) -> Result<Found, Refusal> {
        let folder =
            existing_program_folder(&self.program_files, OsStr::new(PROGRAM), &self.rules)?;
        let (installed, earlier) = match &folder {
            Some(folder) => (
                has_movable(folder, file, Instant::now() + RENAME_LIMIT)?,
                read_configuration(&folder.path()?)?,
            ),
            None => (false, None),
        };
        let mut configuration = enroll(earlier.clone(), owner)?;
        configuration.windows = Some(windows.to_owned());
        configuration::encode(&configuration)?;
        self.host.loops()?;
        Ok(Found {
            installed,
            earlier,
            configuration,
        })
    }

    /// Every step in its order. The held `program` was compared with `expect` before, and
    /// everything readable is checked first, so a run that cannot succeed does not stop a
    /// running service. Returns the place of the earlier program file.
    fn carry_out(
        &mut self,
        program: HeldProgram,
        expect: &str,
        owner: &str,
        windows: &str,
    ) -> Result<Option<PathBuf>, Refusal> {
        let name = program.path().file_name().ok_or(Word::Internal)?.to_owned();
        let found = self.look(&name, owner, windows)?;
        let start_type = if self.host.exists() {
            Some(self.host.start_type()?)
        } else {
            None
        };

        let stopped = self.host.stop();
        // A stop that is not confirmed can still come to its end.
        if stopped != Ok(false) {
            self.made.push(Made::Stopped);
        }
        stopped?;
        self.made.extend(start_type.map(Made::StartType));

        let (folder, new) = program_folder(&self.program_files, OsStr::new(PROGRAM), &self.rules)?;
        if new {
            self.made.push(Made::ProgramFolder);
        }
        let file = folder.path()?.join(&name);
        let mut earlier_file = None;
        if found.installed {
            let aside = move_aside(&self.program_files, &file).map_err(occupied)?;
            earlier_file = Some(aside.clone());
            self.made.push(Made::ProgramFile {
                file,
                aside: Some(aside),
            });
            program.copy_into(expect, &folder, &self.rules)?;
        } else {
            program.copy_into(expect, &folder, &self.rules)?;
            self.made.push(Made::ProgramFile { file, aside: None });
        }

        if found.earlier.as_ref() != Some(&found.configuration) {
            write_configuration(&folder, &found.configuration, &self.rules)?;
            self.made.push(Made::Configuration(found.earlier));
        }
        drop(folder);

        let (root, new) = self.host.data_folder(&self.program_data, PROGRAM)?;
        if new {
            self.made.push(Made::DataRoot);
        }
        let (_loops, new) = self.host.data_folder(&root, LOOPS_FOLDER)?;
        if new {
            self.made.push(Made::Loops);
        }

        if start_type.is_none() {
            self.host.create()?;
            self.made.push(Made::Service);
        }
        // shortcut: a failed update keeps the new description, privileges and restart of the
        // service, restore them once two versions differ there.
        self.host.configure()?;
        self.made.push(Made::Started);
        self.host.start()?;
        // A run that breaks off before leaves no service that starts with the host.
        self.host.set_start_type(SERVICE_AUTO_START)?;
        Ok(earlier_file)
    }

    /// Undo in the opposite order and return what could not be undone. The refusal of the
    /// failed step stays the answer.
    fn take_back(mut self) -> Vec<&'static str> {
        let made = std::mem::take(&mut self.made);
        let mut left = Vec::new();
        let mut mixed = false;
        for made in made.iter().rev() {
            // A mix of two versions does not serve again, neither now nor with the host. The
            // earlier start type still holds when the run failed before it set up the service.
            let undone = match made {
                Made::StartType(_) if mixed => {
                    let set = self.host.set_start_type(SERVICE_DEMAND_START);
                    left.push(if set.is_ok() {
                        "the start type of the service, which does not start with the host"
                    } else {
                        "the start type of the service, which can still start with the host"
                    });
                    continue;
                }
                Made::Stopped if mixed => false,
                made => self.undo(made).is_ok(),
            };
            if !undone {
                mixed |= matches!(made, Made::ProgramFile { .. } | Made::Configuration(_));
                left.push(made.left());
            }
        }
        left
    }

    fn undo(&mut self, made: &Made) -> Result<(), Refusal> {
        let root = OsStr::new(PROGRAM);
        match made {
            Made::Started => self.host.stop().map(drop),
            Made::StartType(earlier) => self.host.set_start_type(*earlier),
            Made::Service => self.host.delete(),
            // Only empty folders go: an area could exist since the start.
            Made::Loops => self
                .program_data
                .open_child(root)
                .and_then(|folder| tree::remove_single(&folder, OsStr::new(LOOPS_FOLDER))),
            Made::DataRoot => tree::remove_single(&self.program_data, root),
            Made::Configuration(earlier) => {
                let folder = self.program_files.open_child(root)?;
                earlier.as_ref().map_or_else(
                    || tree::remove_single(&folder, OsStr::new(configuration::FILE_NAME)),
                    |earlier| write_configuration(&folder, earlier, &self.rules),
                )
            }
            Made::ProgramFile { file, aside } => aside.as_ref().map_or_else(
                || {
                    std::fs::remove_file(file)
                        .map_err(|error| io_refusal(Word::TreeRemoveFailed, &error))
                },
                |aside| {
                    let limit = Instant::now() + RENAME_LIMIT;
                    rename(aside, file, Word::CopyMismatch, limit)
                },
            ),
            Made::ProgramFolder => tree::remove_tree(&self.program_files, root).map(drop),
            // The earlier service serves again. One that did not confirm its stop ends first.
            Made::Stopped => {
                let _stopped = self.host.stop();
                self.host.start()
            }
        }
    }
}

/// Whether `folder` has the program file `name`. One that a program keeps from being
/// renamed is refused at `limit`. The look changes nothing.
fn has_movable(folder: &Directory, name: &OsStr, limit: Instant) -> Result<bool, Refusal> {
    repeated(
        limit,
        RENAME_PAUSE,
        Word::CopyMismatch,
        || match tree::open_child(folder.as_handle(), name, DELETE, true) {
            Ok(_) => Ok(true),
            Err(refusal) if tree::is_absent(&refusal) => Ok(false),
            Err(refusal) => Err(occupied(refusal)),
        },
    )
}

/// Refusal for an installed program file that cannot be moved.
fn occupied(refusal: Refusal) -> Refusal {
    let in_use = [
        ERROR_SHARING_VIOLATION,
        STATUS_SHARING_VIOLATION.cast_unsigned(),
    ];
    let detail = if refusal.os.is_some_and(|code| in_use.contains(&code)) {
        "the installed program file is in use; end the program that holds it and repeat setup"
    } else {
        "the installed program file could not be moved aside"
    };
    Refusal {
        os: refusal.os,
        ..Refusal::with_detail(Word::CopyMismatch, detail)
    }
}

/// Delete the earlier program file at `aside`. An entry of another strength may still run
/// from it; then `later` notes it for the next start of the host. Returns the line for a
/// file that stays, because the new installation holds either way.
fn discard(aside: &Path, later: impl FnOnce(&Path) -> Result<(), Refusal>) -> Option<&'static str> {
    if std::fs::remove_file(aside).is_ok() {
        return None;
    }
    Some(if later(aside).is_ok() {
        "the earlier program file is still in use and goes at the next start of the host"
    } else {
        "the earlier program file could not be deleted and stays beside the program folder"
    })
}

/// Refuse a process of another account than the one signed in at its session. The elevated
/// part finds its way back by that account.
fn require_signed_in(facts: &TokenFacts) -> Result<(), Refusal> {
    if signed_in_user(facts.session)? == facts.user {
        return Ok(());
    }
    Err(Refusal::with_detail(
        Word::OwnerNotLocal,
        "this process does not belong to the signed-in user; start the command from an elevated window",
    ))
}

/// Account to enroll: the named one, or the user of the token when it is the one
/// signed in at this session.
fn owner_name(facts: &TokenFacts, owner: Option<&str>) -> Result<String, Refusal> {
    let sid = if let Some(name) = owner {
        accounts::local_user(name)?
    } else {
        let signed_in = signed_in_user(facts.session)?;
        if signed_in != facts.user {
            return Err(Refusal::with_detail(
                Word::OwnerNotLocal,
                "the administrator is not the signed-in user; name the owner with --owner",
            ));
        }
        signed_in
    };
    accounts::user_name(&sid)
}

/// Local account that is signed in at the terminal session.
fn signed_in_user(session: u32) -> Result<SidText, Refusal> {
    let mut text = std::ptr::null_mut();
    let mut bytes = 0;
    // SAFETY: Both outputs are writable; the server value names this host.
    #[allow(unsafe_code)]
    let done = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            WTSUserName,
            &raw mut text,
            &raw mut bytes,
        )
    };
    if done == 0 || text.is_null() {
        return Err(last_error(Word::OwnerNotLocal));
    }
    // SAFETY: The successful call returned a string with a closing NUL.
    #[allow(unsafe_code)]
    let name = unsafe { wide::from_pointer(text) };
    // SAFETY: The call handed the memory over, and nothing uses it any more.
    #[allow(unsafe_code)]
    unsafe {
        WTSFreeMemory(text.cast());
    }
    accounts::local_user(wide::exact(&name)?)
}

/// Create the protected program folder, or confirm the existing one. The flag says
/// whether it is new.
///
/// # Errors
/// Returns `program-folder-mismatch`.
pub(super) fn program_folder(
    program_files: &Directory,
    name: &OsStr,
    rules: &ProgramRules,
) -> Result<(Directory, bool), Refusal> {
    let word = |refusal: Refusal| Refusal {
        os: refusal.os,
        ..Word::ProgramFolderMismatch.into()
    };
    let rule = SecurityDescriptor::from_sddl(rules.folder)?;
    let (folder, new) = match program_files.create_child(name, &rule).map_err(word)? {
        Some(folder) => (folder, true),
        None => (program_files.open_child(name).map_err(word)?, false),
    };
    if !matches(folder.as_handle(), &rule).map_err(word)? {
        return Err(Word::ProgramFolderMismatch.into());
    }
    Ok((folder, new))
}

/// Open an existing program folder with its exact rule; `None` when it is absent.
///
/// # Errors
/// Returns `program-folder-mismatch`.
pub(super) fn existing_program_folder(
    program_files: &Directory,
    name: &OsStr,
    rules: &ProgramRules,
) -> Result<Option<Directory>, Refusal> {
    match program_files.open_child(name) {
        Ok(folder) => {
            let rule = SecurityDescriptor::from_sddl(rules.folder)?;
            if matches(folder.as_handle(), &rule)? {
                Ok(Some(folder))
            } else {
                Err(Word::ProgramFolderMismatch.into())
            }
        }
        Err(refusal) if refusal.word == Word::AreaAbsent => Ok(None),
        Err(refusal) => Err(Refusal {
            os: refusal.os,
            ..Word::ProgramFolderMismatch.into()
        }),
    }
}

/// Read the configuration in the folder `folder`; `None` when there is none.
///
/// # Errors
/// Returns `configuration-failed`.
pub(super) fn read_configuration(folder: &Path) -> Result<Option<Configuration>, Refusal> {
    let failed = |error: io::Error| io_refusal(Word::ConfigurationFailed, &error);
    let file = match File::open(folder.join(configuration::FILE_NAME)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    let mut bytes = Vec::new();
    // One byte more than admitted lets the reader refuse a longer file.
    file.take(CONFIGURATION_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    configuration::parse(&bytes).map(Some)
}

/// Add `owner` to the enrolled accounts. Account names ignore case.
fn enroll(earlier: Option<Configuration>, owner: &str) -> Result<Configuration, Refusal> {
    let mut configuration = earlier.unwrap_or(Configuration {
        owners: Vec::new(),
        windows: None,
    });
    let known = configuration
        .owners
        .iter()
        .any(|name| name.to_lowercase() == owner.to_lowercase());
    if !known {
        if configuration.owners.len() >= OWNERS_MAX {
            return Err(Refusal::with_detail(
                Word::ConfigurationFailed,
                "the largest number of owners is enrolled",
            ));
        }
        configuration.owners.push(owner.to_owned());
    }
    Ok(configuration)
}

fn write_configuration(
    folder: &Directory,
    configuration: &Configuration,
    rules: &ProgramRules,
) -> Result<(), Refusal> {
    let bytes = configuration::encode(configuration)?;
    place(
        folder,
        OsStr::new(configuration::FILE_NAME),
        rules,
        &mut bytes.as_slice(),
        Word::ConfigurationFailed,
        |_| Ok(()),
    )
}

/// Refuse a program file whose name is not `stem` with `.exe`, because the service
/// command names the copy.
///
/// # Errors
/// Returns `copy-mismatch`.
pub(super) fn require_file_name(stem: &str) -> Result<(), Refusal> {
    let file = std::env::current_exe().map_err(|error| io_refusal(Word::CopyMismatch, &error))?;
    let expected = format!("{stem}.exe");
    if file
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(&expected))
    {
        return Ok(());
    }
    Err(Refusal::with_detail(
        Word::CopyMismatch,
        "the program file does not have its own name",
    ))
}

/// Program file whose content was compared. While the value lives, nobody can write,
/// rename or delete the file.
#[derive(Debug)]
pub(super) struct HeldProgram {
    path: PathBuf,
    file: File,
}

impl HeldProgram {
    /// Hold this program file when its SHA-256 is `expect`.
    ///
    /// # Errors
    /// Returns `copy-mismatch` with the system value, if any.
    fn own(expect: &str) -> Result<Self, Refusal> {
        let path =
            std::env::current_exe().map_err(|error| io_refusal(Word::CopyMismatch, &error))?;
        Self::open(path, expect)
    }

    /// As [`Self::own`], and only when nothing else lies in the folder of the file.
    /// A file beside it could redirect the libraries of an elevated start.
    ///
    /// # Errors
    /// Returns `copy-mismatch`, `program-not-alone`, or the refusal of a folder that
    /// is reached through a redirection or is not on a local NTFS volume.
    pub(super) fn own_alone(expect: &str) -> Result<Self, Refusal> {
        let held = Self::own(expect)?;
        held.require_alone()?;
        Ok(held)
    }

    /// Hold this program file when it is the installed one. Only administrators can write
    /// it, so its place and its rules stand for the digest.
    ///
    /// # Errors
    /// Returns `program-folder-mismatch` for every other file.
    fn installed() -> Result<Self, Refusal> {
        let path =
            std::env::current_exe().map_err(|error| io_refusal(Word::CopyMismatch, &error))?;
        let program_files = Directory::open_root(&super::program_files()?)?;
        Self::open_installed(path, &program_files, &INSTALLED)
    }

    fn open_installed(
        path: PathBuf,
        program_files: &Directory,
        rules: &ProgramRules,
    ) -> Result<Self, Refusal> {
        let other = Refusal::with_detail(
            Word::ProgramFolderMismatch,
            "an ordinary window removes the service only through the installed program file; start that one, or use an elevated window",
        );
        let folder =
            existing_program_folder(program_files, OsStr::new(PROGRAM), rules)?.ok_or(other)?;
        let own = Directory::open_root(path.parent().ok_or(Word::Internal)?)?;
        let file_name = format!("{PROGRAM}.exe");
        if own.path()? != folder.path()?
            || !path
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(&file_name))
        {
            return Err(other);
        }
        let held = Self::hold(path)?;
        let rule = SecurityDescriptor::from_sddl(rules.file)?;
        if matches(held.file.as_handle(), &rule)? {
            Ok(held)
        } else {
            Err(Word::ProgramFolderMismatch.into())
        }
    }

    fn open(path: PathBuf, expect: &str) -> Result<Self, Refusal> {
        let mut held = Self::hold(path)?;
        require_digest(&mut held.file, expect)?;
        Ok(held)
    }

    fn hold(path: PathBuf) -> Result<Self, Refusal> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .map_err(|error| io_refusal(Word::CopyMismatch, &error))?;
        Ok(Self { path, file })
    }

    /// Copy the held file into `folder`. The copy must have the SHA-256 `expect` too.
    ///
    /// # Errors
    /// Returns `copy-mismatch` with the system value, if any.
    fn copy_into(
        self,
        expect: &str,
        folder: &Directory,
        rules: &ProgramRules,
    ) -> Result<(), Refusal> {
        let failed = |error: io::Error| io_refusal(Word::CopyMismatch, &error);
        let Self {
            path,
            file: mut source,
        } = self;
        source.rewind().map_err(failed)?;
        let name = path.file_name().ok_or(Word::CopyMismatch)?;
        // A view that was mapped before could still change the source, so the finished
        // copy decides.
        place(
            folder,
            name,
            rules,
            &mut source,
            Word::CopyMismatch,
            |copy| {
                copy.rewind().map_err(failed)?;
                require_digest(copy, expect)
            },
        )
    }

    fn require_alone(&self) -> Result<(), Refusal> {
        let own = self.path.file_name().ok_or(Word::Internal)?;
        let folder = Directory::open_root(self.path.parent().ok_or(Word::Internal)?)?;
        let mut others = tree::list(folder.as_handle())?;
        others.retain(|name| !name.eq_ignore_ascii_case(own));
        if others.is_empty() {
            return Ok(());
        }
        let redirects = |name: &OsString| {
            Path::new(name).extension().is_some_and(|extension| {
                ["local", "manifest"]
                    .iter()
                    .any(|known| extension.eq_ignore_ascii_case(known))
            })
        };
        Err(if others.iter().any(redirects) {
            Refusal::with_detail(
                Word::ProgramNotAlone,
                "a .local or .manifest item beside the program file can redirect its libraries; put the file alone into a new empty folder",
            )
        } else {
            Word::ProgramNotAlone.into()
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

/// Copy this program file into `folder` when its SHA-256 is `expect`.
///
/// Digest and copy use one handle that admits no writer.
///
/// # Errors
/// Returns `copy-mismatch` with the system value, if any.
pub(super) fn copy_expected(
    expect: &str,
    folder: &Directory,
    rules: &ProgramRules,
) -> Result<(), Refusal> {
    HeldProgram::own(expect)?.copy_into(expect, folder, rules)
}

/// Wait for the connection of the elevated helper. The program file is held until then,
/// so the file that the person admitted is the one that was compared.
///
/// # Errors
/// Returns `pipe-failed` with the exit value of a helper that ends without a connection,
/// `request-timeout` at the limit, or `caller-process-mismatch` for another client.
pub(super) fn meet_helper(
    helper: Option<OwnedHandle>,
    server: Server,
    program: HeldProgram,
    limit: Duration,
) -> Result<(OwnedHandle, Connection), Refusal> {
    let helper = helper.ok_or(Refusal::with_detail(
        Word::Internal,
        "the system named no process for the elevated helper",
    ))?;
    let process = helper.as_handle();
    let connection = server.accept_until(Some(process), Some(limit));
    drop(program);
    let connection = connection.map_err(|refusal| {
        if refusal.word == Word::RequestTimeout
            && matches!(wait_any(&[process], Some(Duration::ZERO)), Ok(Some(_)))
        {
            Refusal {
                os: exit_code(process).ok(),
                ..Refusal::with_detail(Word::PipeFailed, ENDED_EARLY)
            }
        } else {
            refusal
        }
    })?;
    // Another program of the user may know the pipe name.
    if client_number(&connection)? != process_number(helper.as_handle())? {
        return Err(Word::CallerProcessMismatch.into());
    }
    Ok((helper, connection))
}

/// Start the held program file with administrator rights. The person is asked once. A
/// refusal means that no helper runs; `None` is a helper without a handle.
pub(super) fn elevate(
    program: &HeldProgram,
    arguments: &str,
) -> Result<Option<OwnedHandle>, Refusal> {
    let folder = wide::terminated(program.path().parent().ok_or(Word::Internal)?)?;
    let program = wide::terminated(program.path())?;
    let arguments = wide::terminated(arguments)?;
    let verb = wide::terminated("runas")?;
    let mut request = SHELLEXECUTEINFOW {
        cbSize: record_size::<SHELLEXECUTEINFOW>(),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: program.as_ptr(),
        lpParameters: arguments.as_ptr(),
        lpDirectory: folder.as_ptr(),
        // 0 hides the window of the helper, which shows nothing.
        nShow: 0,
        ..SHELLEXECUTEINFOW::default()
    };
    // SAFETY: The record has its size, and every text ends with a NUL and outlives
    // the call; the other members are zero.
    #[allow(unsafe_code)]
    let done = unsafe { ShellExecuteExW(&raw mut request) };
    if done == 0 {
        return Err(Refusal {
            detail: "the administrator rights were not granted",
            ..last_error(Word::NotElevated)
        });
    }
    // SAFETY: The mask asks for a process handle that this function owns.
    #[allow(unsafe_code)]
    let helper = unsafe { adopt(request.hProcess, Word::NotElevated) };
    Ok(helper.ok())
}

/// Number of the process that opened the pipe, for a comparison with a held one.
fn client_number(connection: &Connection) -> Result<u32, Refusal> {
    let mut number = 0;
    // SAFETY: The pipe is open and `number` receives one value.
    #[allow(unsafe_code)]
    let done = unsafe {
        GetNamedPipeClientProcessId(connection.as_handle().as_raw_handle(), &raw mut number)
    };
    if done == 0 {
        return Err(last_error(Word::CallerNotAttested));
    }
    Ok(number)
}

pub(super) fn process_number(process: BorrowedHandle<'_>) -> Result<u32, Refusal> {
    // SAFETY: The handle is open; the call returns a value.
    #[allow(unsafe_code)]
    let number = unsafe { GetProcessId(process.as_raw_handle()) };
    if number == 0 {
        return Err(last_error(Word::Internal));
    }
    Ok(number)
}

/// Repeat `attempt` while it is refused with `word`, until `limit`. There is always one
/// attempt, and the last refusal is the answer.
pub(super) fn repeated<T>(
    limit: Instant,
    pause: Duration,
    word: Word,
    mut attempt: impl FnMut() -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    loop {
        match attempt() {
            Err(refusal) if refusal.word == word && Instant::now() < limit => {
                std::thread::sleep(pause);
            }
            outcome => return outcome,
        }
    }
}

/// Refuse content whose SHA-256 is not `expect`.
fn require_digest(file: &mut dyn Read, expect: &str) -> Result<(), Refusal> {
    let mut sum = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| io_refusal(Word::CopyMismatch, &error))?;
        if count == 0 {
            break;
        }
        sum.update(&buffer[..count]);
    }
    let found: Vec<String> = sum
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if found.concat() == expect {
        Ok(())
    } else {
        Err(Word::CopyMismatch.into())
    }
}

/// Write a file under a new name with its finished rule, `check` it at the same
/// handle and give it its `name`, replacing an earlier file.
fn place(
    folder: &Directory,
    name: &OsStr,
    rules: &ProgramRules,
    source: &mut dyn Read,
    word: Word,
    check: impl FnOnce(&mut File) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let rule = SecurityDescriptor::from_sddl(rules.file)?;
    let draft = format!("{}.new", super::random_digits::<8>()?);
    let mut file = folder
        .create_file(OsStr::new(&draft), &rule)
        .map_err(|refusal| Refusal {
            os: refusal.os,
            ..word.into()
        })?;
    let finished = io::copy(source, &mut file)
        .and_then(|_| file.sync_all())
        .map_err(|error| io_refusal(word, &error))
        .and_then(|()| check(&mut file))
        .and_then(|()| {
            if matches(file.as_handle(), &rule)? {
                Ok(())
            } else {
                Err(word.into())
            }
        });
    drop(file);
    let place = folder.path()?;
    let outcome = finished.and_then(|()| {
        rename(
            &place.join(&draft),
            &place.join(name),
            word,
            Instant::now() + RENAME_LIMIT,
        )
    });
    if outcome.is_err() {
        // The first failure is the answer; a leftover draft is inert.
        let _removed = std::fs::remove_file(place.join(&draft));
    }
    outcome
}

/// Give a file its `new` name, replacing an earlier file, and repeat that until `limit`
/// while a program holds one of them.
fn rename(old: &Path, new: &Path, word: Word, limit: Instant) -> Result<(), Refusal> {
    repeated(limit, RENAME_PAUSE, word, || {
        std::fs::rename(old, new).map_err(|error| io_refusal(word, &error))
    })
}

/// Remove the service and its program folder. Areas stay unless their number is
/// confirmed by `areas`.
///
/// An ordinary process must run from the installed program file; it
/// asks once for administrator rights and returns the outcome of the elevated part, which
/// `channel` names.
///
/// # Errors
/// Returns `confirmation-mismatch` before anything is deleted, `program-folder-mismatch`
/// before the question for another program file, or the word of the failed step.
pub fn remove(areas: Option<u32>, channel: Option<&str>) -> Result<(), Refusal> {
    let facts = token::current_facts()?;
    if channel.is_some() || facts.elevated {
        return with_rights(&facts, channel, |lines| remove_here(&facts, areas, lines));
    }
    let program = HeldProgram::installed()?;
    require_signed_in(&facts)?;
    let count = areas.map(|count| count.to_string());
    let mut words = vec!["remove"];
    if let Some(count) = &count {
        words.extend(["--with-areas", "--confirm", count]);
    }
    ask(&facts, program, &words)
}

/// The removal itself.
fn remove_here(
    facts: &TokenFacts,
    areas: Option<u32>,
    lines: &mut Vec<String>,
) -> Result<(), Refusal> {
    let _privileges = administrator(facts)?;
    let program_files = Directory::open_root(&super::program_files()?)?;
    let program_data = Directory::open_root(&super::program_data()?)?;
    let host = ThisHost::open(Word::ServiceRemoveFailed)?;
    take_away(
        host,
        &program_files,
        &program_data,
        &INSTALLED,
        areas,
        lines,
    )
}

/// Every step of the removal in its order. The areas go first, so that the service and its
/// program are still there when an area cannot be deleted.
fn take_away(
    mut host: impl Host,
    program_files: &Directory,
    program_data: &Directory,
    rules: &ProgramRules,
    areas: Option<u32>,
    lines: &mut Vec<String>,
) -> Result<(), Refusal> {
    let folder = existing_program_folder(program_files, OsStr::new(PROGRAM), rules)?;
    require_confirmed(areas, &count_areas(&host), lines)?;

    let stopped = host.stop()?;
    // An area could appear until the service ended.
    let found = count_areas(&host);
    let outcome = require_confirmed(areas, &found, lines).and_then(|()| {
        if areas.is_none() {
            return Ok(());
        }
        remove_areas(&host, program_data, lines)
    });
    if let Err(refusal) = outcome {
        if stopped && host.start().is_err() {
            lines.push("the entry service is still installed but did not start again".to_owned());
        }
        return Err(refusal);
    }
    host.delete()?;
    let later = match folder {
        Some(folder) => remove_program_folder(program_files, folder)?,
        None => false,
    };
    if later {
        lines.push("the running program file goes at the next start of the host".to_owned());
    }
    if areas.is_some() {
        lines.push("the entry service is removed".to_owned());
        return Ok(());
    }
    match found {
        Ok(number) => {
            lines.push(format!(
                "the entry service is removed; private areas that stay: {number}"
            ));
            Ok(())
        }
        Err(refusal) => {
            lines.push("the entry service is removed; the data folder stays unread".to_owned());
            Err(refusal)
        }
    }
}

/// Delete the data folder with every area and tell what came of it.
fn remove_areas(
    host: &impl Host,
    program_data: &Directory,
    lines: &mut Vec<String>,
) -> Result<(), Refusal> {
    let removed = tree::remove_tree(program_data, OsStr::new(PROGRAM));
    lines.push(match (&removed, count_areas(host)) {
        (Ok(_), _) => "the private areas are removed".to_owned(),
        (Err(_), Ok(number)) => format!(
            "the private areas are removed only in part and the entry service stays; end the programs that use them and confirm the areas that are left: {number}"
        ),
        (Err(_), Err(_)) => {
            "the private areas are removed only in part and the entry service stays".to_owned()
        }
    });
    removed.map(drop)
}

/// Number of loops below the checked data root; an absent root holds none.
fn count_areas(host: &impl Host) -> Result<usize, Refusal> {
    host.loops()?.map_or(Ok(0), |loops| area::count(&loops))
}

/// Admit a deletion only for the number that was found, and name that one otherwise.
fn require_confirmed(
    areas: Option<u32>,
    found: &Result<usize, Refusal>,
    lines: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some(confirmed) = areas else {
        return Ok(());
    };
    match found {
        Ok(number) if u32::try_from(*number) == Ok(confirmed) => Ok(()),
        Ok(number) => {
            lines.push(format!(
                "nothing is deleted; private areas that were found: {number}"
            ));
            Err(Word::ConfirmationMismatch.into())
        }
        Err(refusal) => Err(*refusal),
    }
}

/// Delete the program folder. `true` says that this process runs from it, so its file
/// waits under another name for the next start of the host.
fn remove_program_folder(program_files: &Directory, folder: Directory) -> Result<bool, Refusal> {
    let failed = |error: io::Error| io_refusal(Word::TreeRemoveFailed, &error);
    let running = std::env::current_exe().map_err(failed)?;
    let place = folder.path()?;
    let own = running.parent().ok_or(Word::Internal)?;
    if Directory::open_root(own)?.path()? != place {
        // The held folder admits no deletion of itself.
        drop(folder);
        tree::remove_tree(program_files, OsStr::new(PROGRAM))?;
        return Ok(false);
    }
    let file = running.file_name().ok_or(Word::Internal)?;
    for name in tree::list(folder.as_handle())? {
        if !name.eq_ignore_ascii_case(file) {
            tree::remove_tree(&folder, &name)?;
        }
    }
    let aside = move_aside(program_files, &place.join(file))?;
    remove_at_next_start(&aside)?;
    // The held folder and a current folder admit no deletion.
    drop(folder);
    let _left = super::program_files().map(std::env::set_current_dir);
    if tree::remove_single(program_files, OsStr::new(PROGRAM)).is_err() {
        // Another program stands in the empty folder. An installation until the next start
        // uses it again, and a folder with content stays then.
        remove_at_next_start(&place)?;
    }
    Ok(true)
}

/// Move a program file that may run out of its folder and return its new place. No later
/// installation uses that name, so the pending deletion never meets a new program file.
fn move_aside(program_files: &Directory, file: &Path) -> Result<PathBuf, Refusal> {
    let name = format!("{PROGRAM}-removed-{}.exe", super::random_digits::<8>()?);
    let aside = program_files.path()?.join(name);
    let limit = Instant::now() + RENAME_LIMIT;
    rename(file, &aside, Word::TreeRemoveFailed, limit)?;
    Ok(aside)
}

fn remove_at_next_start(path: &Path) -> Result<(), Refusal> {
    let path = wide::terminated(path)?;
    // SAFETY: The path ends with a NUL; no new name means deletion.
    #[allow(unsafe_code)]
    let done = unsafe { MoveFileExW(path.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if done == 0 {
        return Err(last_error(Word::TreeRemoveFailed));
    }
    Ok(())
}

/// Write one line for the person.
fn say(text: &str) -> Result<(), Refusal> {
    let mut out = io::stdout().lock();
    writeln!(out, "{PROGRAM}: {text}")
        .and_then(|()| out.flush())
        .map_err(|error| io_refusal(Word::OutputFailed, &error))
}

/// How a service of this package is set up. Every one runs as the local system in a
/// process of its own.
pub(super) struct Plan {
    /// Quoted program file and its arguments.
    pub(super) command: String,
    /// Sentence that the service manager shows.
    pub(super) description: &'static str,
    /// Whether the service starts again after a crash.
    pub(super) lasting: bool,
    /// Privileges that the process keeps.
    pub(super) privileges: Vec<&'static str>,
}

/// Plan of the installed service.
fn main_plan() -> Result<Plan, Refusal> {
    let file = super::program_files()?
        .join(PROGRAM)
        .join(format!("{PROGRAM}.exe"));
    Ok(Plan {
        command: format!("\"{}\" service", wide::exact(file.as_os_str())?),
        description: "Starts programs of enrolled owners with the group mark of one loop.",
        lasting: true,
        privileges: SERVICE_PRIVILEGES.to_vec(),
    })
}

/// Handle of the service manager or of one service; it closes on drop.
pub(super) struct ServiceHandle(pub(super) SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: This value is the only owner of the open handle.
        #[allow(unsafe_code)]
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

/// Connection to the service manager of this host.
pub(super) struct Manager(ServiceHandle);

impl Manager {
    /// Connect with the right to create services.
    ///
    /// # Errors
    /// Returns `service-create-failed` with the system value.
    pub(super) fn open() -> Result<Self, Refusal> {
        // SAFETY: Null names mean this host and its active database.
        #[allow(unsafe_code)]
        let raw = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
        };
        if raw.is_null() {
            return Err(last_error(Word::ServiceCreateFailed));
        }
        Ok(Self(ServiceHandle(raw)))
    }

    /// Open the service `name`; `None` when there is none.
    ///
    /// # Errors
    /// Returns `word` with the system value.
    pub(super) fn service(&self, name: &str, word: Word) -> Result<Option<Service>, Refusal> {
        let name = wide::terminated(name)?;
        // SAFETY: The manager is open and the name ends with a NUL.
        #[allow(unsafe_code)]
        let raw = unsafe { OpenServiceW(self.0.0, name.as_ptr(), SERVICE_RIGHTS) };
        if !raw.is_null() {
            return Ok(Some(Service(ServiceHandle(raw))));
        }
        let refusal = last_error(word);
        if refusal.os == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
            return Ok(None);
        }
        Err(refusal)
    }

    /// Create the service `name`. The caller configures it before the start. It does not
    /// start with the host.
    ///
    /// # Errors
    /// Returns `service-create-failed` with the system value.
    pub(super) fn create(&self, name: &str, plan: &Plan) -> Result<Service, Refusal> {
        let name = wide::terminated(name)?;
        let command = wide::terminated(&plan.command)?;
        // SAFETY: The manager is open, the texts end with a NUL, and the absent
        // values mean no group, no tag, no dependency and the local system account.
        #[allow(unsafe_code)]
        let raw = unsafe {
            CreateServiceW(
                self.0.0,
                name.as_ptr(),
                name.as_ptr(),
                SERVICE_RIGHTS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if raw.is_null() {
            return Err(last_error(Word::ServiceCreateFailed));
        }
        Ok(Service(ServiceHandle(raw)))
    }
}

/// Rights that setup and removal use at a service.
const SERVICE_RIGHTS: u32 = SERVICE_QUERY_CONFIG
    | SERVICE_QUERY_STATUS
    | SERVICE_CHANGE_CONFIG
    | SERVICE_START
    | SERVICE_STOP
    | DELETE;

/// What a stop does next in a state of the service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Halt {
    /// Nothing runs.
    Done,
    /// The service takes no control now and moves on by itself.
    Wait,
    /// The service takes the control to stop.
    Ask,
}

impl Halt {
    const fn of(state: SERVICE_STATUS_CURRENT_STATE) -> Self {
        match state {
            SERVICE_STOPPED => Self::Done,
            SERVICE_START_PENDING | SERVICE_STOP_PENDING => Self::Wait,
            _ => Self::Ask,
        }
    }
}

/// One open service.
pub(super) struct Service(ServiceHandle);

impl Service {
    /// Whether the service runs exactly `command`.
    ///
    /// # Errors
    /// Returns `service-foreign` with the system value.
    fn runs(&self, command: &str) -> Result<bool, Refusal> {
        Ok(self.command()?.eq_ignore_ascii_case(command))
    }

    /// Command that the service runs.
    ///
    /// # Errors
    /// Returns `service-foreign` with the system value.
    pub(super) fn command(&self) -> Result<OsString, Refusal> {
        self.configured(Word::ServiceForeign, |record| {
            let text = record.lpBinaryPathName;
            if text.is_null() {
                return None;
            }
            // SAFETY: The text ends with a NUL and lies in the buffer of the record.
            #[allow(unsafe_code)]
            Some(unsafe { wide::from_pointer(text) })
        })?
        .ok_or_else(|| Word::ServiceForeign.into())
    }

    /// Start type of the service.
    ///
    /// # Errors
    /// Returns `service-create-failed` with the system value.
    fn start_type(&self) -> Result<u32, Refusal> {
        self.configured(Word::ServiceCreateFailed, |record| record.dwStartType)
    }

    /// Read a part of the configuration. The texts of the record are valid only in `read`.
    fn configured<T>(
        &self,
        word: Word,
        read: impl FnOnce(&QUERY_SERVICE_CONFIGW) -> T,
    ) -> Result<T, Refusal> {
        let mut needed = 0;
        // SAFETY: Without a buffer the call reports the size only.
        #[allow(unsafe_code)]
        let sized =
            unsafe { QueryServiceConfigW(self.0.0, std::ptr::null_mut(), 0, &raw mut needed) };
        let refusal = last_error(word);
        if sized != 0 || refusal.os != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(refusal);
        }
        let mut buffer = vec![0_u64; needed.div_ceil(8) as usize];
        let record = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: The buffer is aligned and has the size that the system named.
        #[allow(unsafe_code)]
        let done = unsafe { QueryServiceConfigW(self.0.0, record, needed, &raw mut needed) };
        if done == 0 {
            return Err(last_error(word));
        }
        // SAFETY: The successful call filled the record in the buffer, which outlives `read`.
        #[allow(unsafe_code)]
        let record = unsafe { &*record };
        Ok(read(record))
    }

    /// Set the start type and leave everything else as it is.
    ///
    /// # Errors
    /// Returns `service-create-failed` with the system value.
    fn set_start_type(&self, start_type: u32) -> Result<(), Refusal> {
        // SAFETY: The service is open, and absent values leave their setting as it is.
        #[allow(unsafe_code)]
        let done = unsafe {
            ChangeServiceConfigW(
                self.0.0,
                SERVICE_NO_CHANGE,
                start_type,
                SERVICE_NO_CHANGE,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if done == 0 {
            return Err(last_error(Word::ServiceCreateFailed));
        }
        Ok(())
    }

    /// Set program, description, privileges and restart by `plan`. The service does not
    /// start with the host afterwards.
    ///
    /// # Errors
    /// Returns `service-create-failed` with the system value.
    pub(super) fn configure(&self, plan: &Plan) -> Result<(), Refusal> {
        let command = wide::terminated(&plan.command)?;
        let account = wide::terminated("LocalSystem")?;
        // SAFETY: The service is open, the texts end with a NUL, and absent values
        // leave their setting as it is.
        #[allow(unsafe_code)]
        let done = unsafe {
            ChangeServiceConfigW(
                self.0.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                account.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if done == 0 {
            return Err(last_error(Word::ServiceCreateFailed));
        }
        let mut description = wide::terminated(plan.description)?;
        self.set(
            SERVICE_CONFIG_DESCRIPTION,
            &SERVICE_DESCRIPTIONW {
                lpDescription: description.as_mut_ptr(),
            },
        )?;
        let mut privileges = privilege_list(&plan.privileges)?;
        self.set(
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            &SERVICE_REQUIRED_PRIVILEGES_INFOW {
                pmszRequiredPrivileges: privileges.as_mut_ptr(),
            },
        )?;
        if !plan.lasting {
            return Ok(());
        }
        let mut restart = SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        };
        self.set(
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &SERVICE_FAILURE_ACTIONSW {
                dwResetPeriod: 24 * 60 * 60,
                lpRebootMsg: std::ptr::null_mut(),
                lpCommand: std::ptr::null_mut(),
                cActions: 1,
                lpsaActions: &raw mut restart,
            },
        )
    }

    /// Set one optional part. `level` and the type of `value` belong together.
    fn set<T>(&self, level: u32, value: &T) -> Result<(), Refusal> {
        // SAFETY: The service is open; every caller passes the record of its level,
        // whose pointers outlive the call.
        #[allow(unsafe_code)]
        let done =
            unsafe { ChangeServiceConfig2W(self.0.0, level, std::ptr::from_ref(value).cast()) };
        if done == 0 {
            return Err(last_error(Word::ServiceCreateFailed));
        }
        Ok(())
    }

    /// Start the service and wait until it runs.
    ///
    /// # Errors
    /// Returns `service-start-failed` with the system value or the value that the
    /// service ended with.
    pub(super) fn start(&self) -> Result<(), Refusal> {
        // SAFETY: The service is open and takes no arguments.
        #[allow(unsafe_code)]
        let done = unsafe { StartServiceW(self.0.0, 0, std::ptr::null()) };
        if done == 0 {
            return Err(last_error(Word::ServiceStartFailed));
        }
        let start = Instant::now();
        loop {
            let status = self.status(Word::ServiceStartFailed)?;
            match status.dwCurrentState {
                SERVICE_RUNNING => return Ok(()),
                SERVICE_STOPPED => {
                    let code = match status.dwServiceSpecificExitCode {
                        0 => status.dwWin32ExitCode,
                        specific => specific,
                    };
                    return Err(Refusal::with_os(Word::ServiceStartFailed, code));
                }
                _ if start.elapsed() >= START_LIMIT => {
                    return Err(Word::ServiceStartFailed.into());
                }
                _ => std::thread::sleep(POLL),
            }
        }
    }

    /// Stop the service and wait for the end of its process. A service that stops in order
    /// confirms the end of every entry first. One that breaks off ends them too, but nobody
    /// waits for them, and they can hold the program file and their folders for a moment.
    /// `false` when it did not run.
    ///
    /// # Errors
    /// Returns `service-remove-failed` with the system value.
    pub(super) fn stop(&self) -> Result<bool, Refusal> {
        let start = Instant::now();
        let mut process = None;
        let mut asked = false;
        let mut ran = false;
        let mut failure = Refusal::from(Word::ServiceRemoveFailed);
        loop {
            let status = self.status(Word::ServiceRemoveFailed)?;
            let halt = Halt::of(status.dwCurrentState);
            if halt == Halt::Done {
                break;
            }
            ran = true;
            // The process and the state may change between two calls. The next look at
            // the state decides, so a failure counts only at the limit.
            if process.is_none() && status.dwProcessId != 0 {
                process = open_process(status.dwProcessId, SYNCHRONIZE, Word::ServiceRemoveFailed)
                    .map_err(|refusal| failure = refusal)
                    .ok();
            }
            if halt == Halt::Ask && !asked {
                asked = self
                    .ask_to_stop()
                    .map_err(|refusal| failure = refusal)
                    .is_ok();
            }
            if start.elapsed() >= STOP_LIMIT {
                return Err(failure);
            }
            std::thread::sleep(POLL);
        }
        // The program file stays in use until the process is gone.
        if let Some(process) = process
            && wait_any(&[process.as_handle()], Some(STOP_LIMIT))?.is_none()
        {
            return Err(Word::ServiceRemoveFailed.into());
        }
        Ok(ran)
    }

    fn ask_to_stop(&self) -> Result<(), Refusal> {
        let mut answer = SERVICE_STATUS::default();
        // SAFETY: The service is open and the record is writable.
        #[allow(unsafe_code)]
        let done = unsafe { ControlService(self.0.0, SERVICE_CONTROL_STOP, &raw mut answer) };
        if done == 0 {
            return Err(last_error(Word::ServiceRemoveFailed));
        }
        Ok(())
    }

    /// Delete the service. It is gone when its last handle closes.
    ///
    /// # Errors
    /// Returns `service-remove-failed` with the system value.
    pub(super) fn delete(&self) -> Result<(), Refusal> {
        // SAFETY: The service is open.
        #[allow(unsafe_code)]
        let done = unsafe { DeleteService(self.0.0) };
        if done == 0 {
            return Err(last_error(Word::ServiceRemoveFailed));
        }
        Ok(())
    }

    fn status(&self, word: Word) -> Result<SERVICE_STATUS_PROCESS, Refusal> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: The level fills the writable record of the given size.
        #[allow(unsafe_code)]
        let done = unsafe {
            QueryServiceStatusEx(
                self.0.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                record_size::<SERVICE_STATUS_PROCESS>(),
                &raw mut needed,
            )
        };
        if done == 0 {
            return Err(last_error(word));
        }
        Ok(status)
    }
}

/// List of texts, each with its NUL, with one more NUL at the end.
fn privilege_list(names: &[&str]) -> Result<Vec<u16>, Refusal> {
    let mut list = Vec::new();
    for name in names {
        list.extend(wide::terminated(name)?);
    }
    list.push(0);
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::{BEGIN, ProgramRules, answer, answer_pipe, meet_helper, outcome_of, unreached};
    use super::{ENDED_EARLY, Halt, HeldProgram, INSTALLED, copy_expected, require_digest};
    use super::{Host, Installation, Made, discard, has_movable, program_folder, take_away};
    use super::{RENAME_PAUSE, move_aside, rename, repeated};
    use super::{enroll, main_plan, privilege_list, read_configuration, require_confirmed};
    use crate::area::{LOOPS_FOLDER, OWNERS_MAX};
    use crate::configuration::{Configuration, FILE_NAME};
    use crate::refusal::{Refusal, Word};
    use crate::windows::directory::Directory;
    use crate::windows::pipe::connect_attested;
    use crate::windows::program::this_process;
    use crate::windows::{accounts, token, tree};
    use std::cell::{Cell, RefCell};
    use std::ffi::OsStr;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Services::{
        SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING,
        SERVICE_STOPPED,
    };

    /// ´test:unit:stop-asks-only-a-service-that-takes-the-control´
    #[test]
    fn stop_asks_only_a_service_that_takes_the_control() {
        for (state, halt) in [
            (SERVICE_STOPPED, Halt::Done),
            (SERVICE_STOP_PENDING, Halt::Wait),
            (SERVICE_START_PENDING, Halt::Wait),
            (SERVICE_RUNNING, Halt::Ask),
            (SERVICE_PAUSED, Halt::Ask),
        ] {
            assert_eq!(Halt::of(state), halt, "{state}");
        }
    }

    /// Meet an elevated part, played by a thread, that carries out `work`. Returns the
    /// lines for the person, the outcome here and the outcome there.
    fn met(
        work: impl FnOnce(&mut Vec<String>) -> Result<(), Refusal> + Send,
    ) -> (Vec<String>, Result<(), Refusal>, Result<(), Refusal>) {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("example.exe");
        std::fs::write(&path, []).expect("file");
        let program = HeldProgram::open(path, EMPTY).expect("held file");
        let user = token::current_facts().expect("facts").user;
        let (channel, server) = answer_pipe(&user).expect("pipe");
        let limit = Duration::from_secs(10);
        std::thread::scope(|scope| {
            let part = scope.spawn(|| answer(&channel, &user, work));
            let helper = this_process().try_clone_to_owned().expect("handle");
            let (_helper, connection) =
                meet_helper(Some(helper), server, program, limit).expect("connection");
            connection.write_message(BEGIN, limit).expect("begin");
            let mut lines = Vec::new();
            let outcome = outcome_of(&connection, |line| {
                lines.push(line.clone());
                Ok(())
            });
            (lines, outcome, part.join().expect("part"))
        })
    }

    /// ´claim:entry:the-refusal-of-the-elevated-part-reaches-the-ordinary-window´
    /// ´test:unit:elevated-part-answers-with-its-lines-and-its-refusal´
    #[test]
    fn elevated_part_answers_with_its_lines_and_its_refusal() {
        let done = met(|lines| {
            lines.push("a \"line\"".to_owned());
            Ok(())
        });
        assert_eq!(done, (vec!["a \"line\"".to_owned()], Ok(()), Ok(())));
        let own = Refusal::with_detail(Word::OwnerNotLocal, "a sentence of its own");
        for refusal in [Refusal::with_os(Word::ServiceStartFailed, 1069), own] {
            let failed = met(|lines| {
                lines.push("one".to_owned());
                Err(refusal)
            });
            assert_eq!(failed, (vec!["one".to_owned()], Err(refusal), Err(refusal)));
        }
    }

    /// ´claim:entry:an-elevated-part-changes-nothing-before-it-may-begin´
    /// ´test:unit:elevated-part-waits-for-its-ordinary-part´
    #[test]
    fn elevated_part_waits_for_its_ordinary_part() {
        let user = token::current_facts().expect("facts").user;
        let limit = Duration::from_secs(10);
        for first in [None, Some(b"other".as_slice())] {
            let (channel, server) = answer_pipe(&user).expect("pipe");
            std::thread::scope(|scope| {
                let part = scope.spawn(|| answer(&channel, &user, |_| panic!("the work began")));
                let connection = server.accept(Some(limit)).expect("connection");
                if let Some(message) = first {
                    connection.write_message(message, limit).expect("message");
                }
                drop(connection);
                assert!(part.join().expect("part").is_err());
            });
        }
        // Without a pipe there is nobody who waits for the answer.
        let absent = answer(r"\\.\pipe\superloop-entry-answer-absent", &user, |_| {
            panic!("the work began")
        });
        assert!(absent.is_err());
        let refused = unreached(Word::RequestTimeout.into());
        assert_eq!(refused.word, Word::RequestTimeout);
        assert!(refused.detail.contains("changed nothing"));
    }

    /// ´claim:entry:the-end-of-an-elevated-part-before-its-connection-ends-the-wait´
    /// ´test:unit:elevated-part-that-ends-early-is-named-at-once´
    #[test]
    fn elevated_part_that_ends_early_is_named_at_once() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("example.exe");
        std::fs::write(&path, []).expect("file");
        let user = token::current_facts().expect("facts").user;
        let limit = Duration::from_secs(600);
        let meet = |connected: bool| {
            let program = HeldProgram::open(path.clone(), EMPTY).expect("held file");
            let (channel, server) = answer_pipe(&user).expect("pipe");
            let _client =
                connected.then(|| connect_attested(&channel, &user, limit).expect("other client"));
            let part = Command::new("cmd.exe")
                .args(["/d", "/c", "exit 7"])
                .spawn()
                .expect("command interpreter");
            meet_helper(Some(part.into()), server, program, limit)
                .map(drop)
                .map_err(unreached)
        };
        let start = Instant::now();
        let refused = meet(false).expect_err("ended part");
        assert!(start.elapsed() < limit / 2);
        assert_eq!((refused.word, refused.os), (Word::PipeFailed, Some(7)));
        assert_eq!(refused.detail, ENDED_EARLY);
        // A connection that exists is judged by its process, whatever ended.
        let refused = meet(true).expect_err("other client");
        assert_eq!(refused.word, Word::CallerProcessMismatch);
    }

    /// A part that lives on without a connection meets the limit.
    ///
    /// ´test:unit:silent-elevated-part-meets-the-limit´
    #[test]
    fn silent_elevated_part_meets_the_limit() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("example.exe");
        std::fs::write(&path, []).expect("file");
        let program = HeldProgram::open(path, EMPTY).expect("held file");
        let user = token::current_facts().expect("facts").user;
        let (_channel, server) = answer_pipe(&user).expect("pipe");
        let part = this_process().try_clone_to_owned().expect("handle");
        let limit = Duration::from_millis(50);
        let refused = meet_helper(Some(part), server, program, limit).expect_err("limit");
        assert_eq!(refused.word, Word::RequestTimeout);
    }

    /// ´claim:entry:a-missing-answer-is-no-success´
    /// ´test:unit:silent-elevated-part-leaves-an-unknown-state´
    #[test]
    fn silent_elevated_part_leaves_an_unknown_state() {
        let user = token::current_facts().expect("facts").user;
        let limit = Duration::from_secs(10);
        for (message, word) in [
            (None, Word::OutputFailed),
            (Some("{}"), Word::RequestMalformed),
            (Some(r#"{"lines":[]}"#), Word::RequestMalformed),
            (Some(r#"{"lines":[],"refusal":{}}"#), Word::RequestMalformed),
            (
                Some(r#"{"lines":[],"refusal":{"word":"unknown","detail":"","os":null}}"#),
                Word::RequestMalformed,
            ),
        ] {
            let (channel, server) = answer_pipe(&user).expect("pipe");
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let part = connect_attested(&channel, &user, limit).expect("client");
                    if let Some(message) = message {
                        part.write_message(message.as_bytes(), limit).expect("sent");
                    }
                });
                let connection = server.accept(Some(limit)).expect("connection");
                let refused = outcome_of(&connection, |_| Ok(())).expect_err("no outcome");
                assert_eq!(refused.word, word, "{message:?}");
            });
        }
    }

    /// The rules name the user of the test, who may not give a folder to the
    /// administrators.
    ///
    /// ´claim:entry:only-the-installed-program-file-asks-for-a-removal-without-a-digest´
    /// ´test:unit:removal-starts-only-from-the-installed-program-file´
    #[test]
    fn removal_starts_only_from_the_installed_program_file() {
        let refused = HeldProgram::installed().expect_err("program of the test");
        assert_eq!(refused.word, Word::ProgramFolderMismatch);

        let place = tempfile::tempdir().expect("folder");
        let parent = Directory::open_root(place.path()).expect("held folder");
        let user = token::current_facts().expect("facts").user;
        let rules = ProgramRules {
            folder: format!("O:{user}D:P(A;OICI;FA;;;{user})").leak(),
            file: format!("O:{user}D:P(A;;FA;;;{user})").leak(),
        };
        let open = |path: &Path, rules: &ProgramRules| {
            HeldProgram::open_installed(path.to_owned(), &parent, rules)
                .map_err(|refusal| refusal.word)
        };
        let mismatch = Some(Word::ProgramFolderMismatch);
        let name = OsStr::new("superloop-entry");
        let path = place.path().join(name).join("superloop-entry.exe");
        assert_eq!(open(&path, &rules).err(), mismatch, "no folder");
        let (folder, _) = super::program_folder(&parent, name, &rules).expect("program folder");
        super::place(
            &folder,
            OsStr::new("superloop-entry.exe"),
            &rules,
            &mut [].as_slice(),
            Word::CopyMismatch,
            |_| Ok(()),
        )
        .expect("program file");
        let held = open(&path, &rules).expect("installed file");
        assert!(std::fs::write(&path, "x").is_err());
        drop(held);

        let beside = place.path().join("superloop-entry.exe");
        std::fs::write(&beside, []).expect("other place");
        assert_eq!(open(&beside, &rules).err(), mismatch);
        let other = place.path().join(name).join("other.exe");
        std::fs::write(&other, []).expect("other name");
        assert_eq!(open(&other, &rules).err(), mismatch);
        assert_eq!(open(&path, &INSTALLED).err(), mismatch, "folder rule");
        let loose = ProgramRules {
            file: INSTALLED.file,
            ..rules
        };
        assert_eq!(open(&path, &loose).err(), mismatch, "file rule");
    }

    const AUTO: u32 = super::SERVICE_AUTO_START;
    const DEMAND: u32 = super::SERVICE_DEMAND_START;
    /// Windows version of a run.
    const WINDOWS: &str = "10.0.12345.678";
    /// Configuration of an installation that named no Windows version.
    const OLD: &str = r#"{"owners":["example"],"v":1}"#;

    /// Host whose service exists only here. The one step `fails` refuses once.
    struct Played {
        data: std::path::PathBuf,
        rules: ProgramRules,
        exists: bool,
        running: Cell<bool>,
        start_type: Cell<u32>,
        fails: Cell<&'static str>,
        steps: RefCell<Vec<&'static str>>,
    }

    impl Played {
        fn step(&self, name: &'static str) -> Result<(), Refusal> {
            self.steps.borrow_mut().push(name);
            if self.fails.get() == name {
                self.fails.set("");
                return Err(Refusal::with_os(Word::Internal, 5));
            }
            Ok(())
        }
    }

    impl Host for &mut Played {
        fn loops(&self) -> Result<Option<Directory>, Refusal> {
            let place = self.data.join("superloop-entry").join(LOOPS_FOLDER);
            match Directory::open_root(&place) {
                Err(refusal) if refusal.word == Word::AreaAbsent => Ok(None),
                loops => loops.map(Some),
            }
        }
        fn data_folder(
            &self,
            parent: &Directory,
            name: &str,
        ) -> Result<(Directory, bool), Refusal> {
            self.step(if name == LOOPS_FOLDER {
                "loops"
            } else {
                "root"
            })?;
            program_folder(parent, OsStr::new(name), &self.rules)
        }
        fn exists(&self) -> bool {
            self.exists
        }
        fn create(&mut self) -> Result<(), Refusal> {
            self.step("create")?;
            self.exists = true;
            self.start_type.set(DEMAND);
            Ok(())
        }
        fn configure(&self) -> Result<(), Refusal> {
            self.start_type.set(DEMAND);
            self.step("configure")
        }
        fn start_type(&self) -> Result<u32, Refusal> {
            Ok(self.start_type.get())
        }
        fn set_start_type(&self, start_type: u32) -> Result<(), Refusal> {
            self.step("start type")?;
            self.start_type.set(start_type);
            Ok(())
        }
        fn start(&self) -> Result<(), Refusal> {
            // A start that fails can leave a process behind.
            self.running.set(true);
            self.step("start")
        }
        fn stop(&self) -> Result<bool, Refusal> {
            self.step("stop")?;
            Ok(self.running.replace(false))
        }
        fn delete(&mut self) -> Result<(), Refusal> {
            self.step("delete")?;
            self.exists = false;
            Ok(())
        }
    }

    /// Folders of a host in a folder that goes with the value.
    struct Place {
        folder: tempfile::TempDir,
        host: Played,
    }

    impl Place {
        /// A host without the service. The rules name the user of the test, who may not
        /// give a folder to the administrators or to the system.
        fn empty() -> Self {
            let folder = tempfile::tempdir().expect("folder");
            for name in ["programs", "data", "download"] {
                std::fs::create_dir(folder.path().join(name)).expect("folder");
            }
            std::fs::write(folder.path().join("download/superloop-entry.exe"), []).expect("file");
            let user = token::current_facts().expect("facts").user;
            let host = Played {
                data: folder.path().join("data"),
                rules: ProgramRules {
                    folder: format!("O:{user}D:P(A;OICI;FA;;;{user})").leak(),
                    file: format!("O:{user}D:P(A;;FA;;;{user})").leak(),
                },
                exists: false,
                running: Cell::new(false),
                start_type: Cell::new(DEMAND),
                fails: Cell::new(""),
                steps: RefCell::default(),
            };
            Self { folder, host }
        }

        /// A host with a running earlier service, whose program file is a copy of `source`.
        fn installed(source: &Path) -> Self {
            let mut place = Self::empty();
            let folder = place.programs();
            program_folder(&folder, OsStr::new("superloop-entry"), &place.host.rules)
                .expect("program folder");
            std::fs::copy(source, place.program()).expect("earlier program");
            std::fs::write(place.configuration(), OLD).expect("earlier configuration");
            place.host.exists = true;
            place.host.running.set(true);
            place.host.start_type.set(AUTO);
            place
        }

        fn programs(&self) -> Directory {
            Directory::open_root(&self.folder.path().join("programs")).expect("held folder")
        }
        fn data(&self) -> Directory {
            Directory::open_root(&self.host.data).expect("held folder")
        }
        fn program(&self) -> std::path::PathBuf {
            let file = "programs/superloop-entry/superloop-entry.exe";
            self.folder.path().join(file)
        }
        fn configuration(&self) -> std::path::PathBuf {
            self.program().with_file_name(FILE_NAME)
        }

        /// Install an empty program file, which has the digest [`EMPTY`], and take a failed
        /// run back. Returns the place of the earlier file, or the refusal and what stays.
        fn install(
            &mut self,
            expect: &str,
        ) -> Result<Option<std::path::PathBuf>, (Refusal, Vec<&'static str>)> {
            let file = self.folder.path().join("download/superloop-entry.exe");
            let program = HeldProgram::open(file, EMPTY).expect("held file");
            let mut run = Installation {
                program_files: self.programs(),
                program_data: self.data(),
                rules: self.host.rules,
                host: &mut self.host,
                made: Vec::new(),
            };
            run.carry_out(program, expect, "example", WINDOWS)
                .map_err(|refusal| (refusal, run.take_back()))
        }

        /// Remove the installation and return the outcome and the lines.
        fn remove(&mut self, areas: Option<u32>) -> (Result<(), Word>, Vec<String>) {
            let (programs, data) = (self.programs(), self.data());
            let rules = self.host.rules;
            let mut lines = Vec::new();
            let outcome = take_away(&mut self.host, &programs, &data, &rules, areas, &mut lines);
            (outcome.map_err(|refusal| refusal.word), lines)
        }

        /// Assert that the earlier service serves again from its own files.
        fn assert_earlier(&self, content: &[u8], case: &str) {
            assert_eq!(
                std::fs::read(self.program()).expect(case),
                content,
                "{case}"
            );
            let configuration = std::fs::read_to_string(self.configuration()).expect(case);
            assert_eq!(configuration, OLD, "{case}");
            assert_eq!(
                names(&self.folder.path().join("programs")).len(),
                1,
                "{case}"
            );
            assert_eq!(
                names(self.program().parent().expect(case)).len(),
                2,
                "{case}"
            );
            assert_eq!(names(&self.host.data), [""; 0], "{case}");
            assert!(self.host.exists && self.host.running.get(), "{case}");
            assert_eq!(self.host.start_type.get(), AUTO, "{case}");
        }
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(folder)
            .expect("folder")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("name")
            })
            .collect();
        names.sort();
        names
    }

    fn interpreter() -> std::path::PathBuf {
        let root = std::env::var("SystemRoot").expect("system folder");
        Path::new(&root).join(r"System32\cmd.exe")
    }

    /// Program that runs until its input closes.
    fn running(file: &Path) -> std::process::Child {
        Command::new(file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("running program")
    }

    /// ´claim:entry:a-service-starts-with-the-host-only-after-it-started-once´
    /// ´test:unit:installation-names-the-windows-version-and-ends-with-the-start-type´
    #[test]
    fn installation_names_the_windows_version_and_ends_with_the_start_type() {
        let mut place = Place::empty();
        assert_eq!(place.install(EMPTY), Ok(None));
        assert_eq!(std::fs::read(place.program()).expect("program"), b"");
        let folder = place.configuration();
        let read = read_configuration(folder.parent().expect("folder")).expect("configuration");
        let read = read.expect("present");
        assert_eq!(read.owners, ["example"]);
        assert!(read.releases(WINDOWS));
        assert_eq!(
            names(&place.host.data.join("superloop-entry")),
            [LOOPS_FOLDER]
        );
        let steps = place.host.steps.take();
        assert_eq!(steps[steps.len() - 2..], ["start", "start type"]);
        assert_eq!(place.host.start_type.get(), AUTO);
    }

    /// ´claim:entry:a-failed-first-installation-leaves-nothing´
    /// ´test:unit:failed-first-installation-leaves-nothing´
    #[test]
    fn failed_first_installation_leaves_nothing() {
        for step in [
            "root",
            "loops",
            "create",
            "configure",
            "start",
            "start type",
        ] {
            let mut place = Place::empty();
            place.host.fails.set(step);
            let (refusal, left) = place.install(EMPTY).expect_err(step);
            assert_eq!((refusal.os, left), (Some(5), Vec::new()), "{step}");
            assert_eq!(
                names(&place.folder.path().join("programs")),
                [""; 0],
                "{step}"
            );
            assert_eq!(names(&place.host.data), [""; 0], "{step}");
            assert!(!place.host.exists && !place.host.running.get(), "{step}");
        }
    }

    /// ´claim:entry:a-failed-update-leaves-the-earlier-service-as-it-was´
    /// ´test:unit:failed-update-brings-the-earlier-service-back´
    #[test]
    fn failed_update_brings_the_earlier_service_back() {
        let source = tempfile::NamedTempFile::new().expect("source");
        std::fs::write(source.path(), "old").expect("content");
        for step in ["stop", "root", "loops", "configure", "start", "start type"] {
            let mut place = Place::installed(source.path());
            place.host.fails.set(step);
            let (refusal, left) = place.install(EMPTY).expect_err(step);
            assert_eq!((refusal.os, left), (Some(5), Vec::new()), "{step}");
            place.assert_earlier(b"old", step);
        }
        // The finished copy has another digest than the one that was asked for.
        let mut place = Place::installed(source.path());
        let (refusal, left) = place.install("other").expect_err("copy");
        assert_eq!((refusal.word, left), (Word::CopyMismatch, Vec::new()));
        place.assert_earlier(b"old", "copy");
        // The configuration can be read but not replaced.
        let mut place = Place::installed(source.path());
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(place.configuration())
            .expect("held configuration");
        let (refusal, left) = place.install(EMPTY).expect_err("configuration");
        assert_eq!(
            (refusal.word, left),
            (Word::ConfigurationFailed, Vec::new())
        );
        drop(held);
        place.assert_earlier(b"old", "configuration");
    }

    /// ´claim:entry:what-a-failed-installation-leaves-is-named´
    /// ´test:unit:way-back-names-what-stays´
    #[test]
    fn way_back_names_what_stays() {
        let mut place = Place::empty();
        place.host.fails.set("start type");
        let loops = place.host.data.join("superloop-entry").join(LOOPS_FOLDER);
        let file = place.folder.path().join("download/superloop-entry.exe");
        let program = HeldProgram::open(file, EMPTY).expect("held file");
        let mut run = Installation {
            program_files: place.programs(),
            program_data: place.data(),
            rules: place.host.rules,
            host: &mut place.host,
            made: Vec::new(),
        };
        run.carry_out(program, EMPTY, "example", WINDOWS)
            .expect_err("start type");
        // An area appeared while the service ran, and the service cannot be deleted.
        std::fs::create_dir(loops.join("owner")).expect("area");
        run.host.fails.set("delete");
        let left = run.take_back();
        assert_eq!(left, ["the service", "the loops folder", "the data folder"]);
        assert!(loops.join("owner").is_dir());
    }

    /// ´claim:entry:a-mix-of-two-versions-does-not-serve´
    /// ´test:unit:service-stays-stopped-without-its-earlier-program-file´
    #[test]
    fn service_stays_stopped_without_its_earlier_program_file() {
        // `step` ends the run after or before the service is set up; `then` fails on the way back.
        let run_case = |step: &'static str, then: &'static str| {
            let source = tempfile::NamedTempFile::new().expect("source");
            let mut place = Place::installed(source.path());
            let file = place.folder.path().join("download/superloop-entry.exe");
            let program = HeldProgram::open(file, EMPTY).expect("held file");
            let mut run = Installation {
                program_files: place.programs(),
                program_data: place.data(),
                rules: place.host.rules,
                host: &mut place.host,
                made: Vec::new(),
            };
            run.host.fails.set(step);
            run.carry_out(program, EMPTY, "example", WINDOWS)
                .expect_err(step);
            let aside = run.made.iter().find_map(|made| match made {
                Made::ProgramFile { aside, .. } => aside.clone(),
                _ => None,
            });
            std::fs::remove_file(aside.expect("earlier file")).expect("lost file");
            run.host.steps.take();
            run.host.fails.set(then);
            let left = run.take_back();
            assert_eq!(left.len(), 3, "{step}: {left:?}");
            assert!(left[0].starts_with("the program file"), "{step}");
            assert_eq!(left[2], "the start of the earlier service", "{step}");
            assert!(!place.host.running.get(), "{step}");
            (
                left[1],
                place.host.steps.take(),
                place.host.start_type.get(),
            )
        };
        // Each case waits for the whole limit of the renaming.
        std::thread::scope(|scope| {
            let late = scope.spawn(|| run_case("start type", ""));
            let early = scope.spawn(|| run_case("root", ""));
            let refused = scope.spawn(|| run_case("root", "start type"));
            let down = "the start type of the service, which does not start with the host";
            let open = "the start type of the service, which can still start with the host";
            assert_eq!(
                late.join().expect("late"),
                (down, vec!["stop", "start type"], DEMAND)
            );
            assert_eq!(
                early.join().expect("early"),
                (down, vec!["start type"], DEMAND)
            );
            assert_eq!(
                refused.join().expect("refused"),
                (open, vec!["start type"], AUTO)
            );
        });
    }

    /// ´claim:entry:an-update-that-cannot-succeed-stops-no-service´
    /// ´test:unit:update-is-checked-before-the-service-stops´
    #[test]
    fn update_is_checked_before_the_service_stops() {
        let source = tempfile::NamedTempFile::new().expect("source");
        let break_by = |change: &dyn Fn(&mut Place)| {
            let mut place = Place::installed(source.path());
            change(&mut place);
            let (refusal, left) = place.install(EMPTY).expect_err("refusal");
            assert_eq!(left, [""; 0]);
            assert_eq!(place.host.steps.take(), [""; 0]);
            assert!(place.host.running.get() && place.program().exists());
            refusal.word
        };
        let word = break_by(&|place| std::fs::write(place.configuration(), "{}").expect("file"));
        assert_eq!(word, Word::ConfigurationFailed);
        let word = break_by(&|place| place.host.rules = INSTALLED);
        assert_eq!(word, Word::ProgramFolderMismatch);
        let word = break_by(&|place| {
            let root = place.host.data.join("superloop-entry");
            std::fs::create_dir(&root).expect("data folder");
            std::fs::write(root.join(LOOPS_FOLDER), []).expect("no folder");
        });
        assert_eq!(word, Word::Internal);
        // The look waits its whole limit for a held program file.
        let held = std::cell::Cell::new(None);
        let word = break_by(&|place| {
            let mut options = OpenOptions::new();
            let file = options.read(true).share_mode(1).open(place.program());
            held.set(Some(file.expect("held file")));
        });
        assert_eq!(word, Word::CopyMismatch);
    }

    /// ´claim:entry:a-held-program-file-refuses-an-update-by-name´
    /// ´test:unit:held-program-file-is-named-before-an-update´
    #[test]
    fn held_program_file_is_named_before_an_update() {
        let place = tempfile::tempdir().expect("folder");
        let folder = Directory::open_root(place.path()).expect("held folder");
        let name = OsStr::new("example.exe");
        assert_eq!(has_movable(&folder, name, Instant::now()), Ok(false));
        let path = place.path().join(name);
        std::fs::write(&path, "old").expect("file");
        assert_eq!(has_movable(&folder, name, Instant::now()), Ok(true));
        let held = OpenOptions::new().read(true).share_mode(1).open(&path);
        let held = held.expect("held file");
        let refused = has_movable(&folder, name, Instant::now()).expect_err("in use");
        assert_eq!(refused.word, Word::CopyMismatch);
        assert!(refused.detail.contains("in use"));
        drop(held);
        assert_eq!(std::fs::read(&path).expect("file"), b"old");
    }

    /// An entry of the lock or owner strength runs from the installed file and is no
    /// process of the service.
    ///
    /// ´claim:entry:an-update-succeeds-while-an-entry-runs-from-the-program-file´
    /// ´test:unit:running-earlier-program-file-is-set-aside´
    #[test]
    fn running_earlier_program_file_is_set_aside() {
        let content = std::fs::read(interpreter()).expect("content");
        let mut place = Place::installed(&interpreter());
        let mut entry = running(&place.program());
        place.host.fails.set("start");
        let (_, left) = place.install(EMPTY).expect_err("start");
        assert_eq!(left, [""; 0]);
        place.assert_earlier(&content, "running file");
        assert_eq!(entry.try_wait().expect("state"), None);

        let aside = place.install(EMPTY).expect("update").expect("earlier file");
        assert_eq!(std::fs::read(place.program()).expect("new file"), b"");
        assert_eq!(std::fs::read(&aside).expect("earlier file"), content);
        assert_eq!(entry.try_wait().expect("state"), None);

        // Whether the host deletes the file of a running program is its own matter.
        let line = discard(&aside, |path| {
            assert_eq!(path, aside);
            Ok(())
        });
        assert_eq!(line.is_some(), aside.exists());
        drop(entry.stdin.take());
        entry.wait().expect("end");

        std::fs::write(&aside, []).expect("free file");
        let line = discard(&aside, |_| panic!("the file is free"));
        assert!(line.is_none() && !aside.exists());
        let refused = |_: &Path| Err(Word::TreeRemoveFailed.into());
        let line = discard(&aside, refused).expect("line");
        assert!(line.contains("could not be deleted"));
    }

    /// ´claim:entry:areas-go-before-the-service-that-guards-them´
    /// ´test:unit:removal-deletes-the-areas-before-the-service´
    #[test]
    fn removal_deletes_the_areas_before_the_service() {
        let source = tempfile::NamedTempFile::new().expect("source");
        let with_areas = || {
            let place = Place::installed(source.path());
            let owner = place.host.data.join("superloop-entry/loops/owner");
            for name in ["one", "two"] {
                std::fs::create_dir_all(owner.join(name)).expect("area");
                std::fs::write(owner.join(name).join("file"), "x").expect("file");
            }
            (place, owner)
        };

        let (mut place, owner) = with_areas();
        let (outcome, lines) = place.remove(Some(1));
        assert_eq!(outcome, Err(Word::ConfirmationMismatch));
        assert!(lines.concat().ends_with("found: 2"), "{lines:?}");
        assert_eq!(place.host.steps.take(), [""; 0]);
        assert!(owner.join("one/file").exists());

        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(owner.join("one/file"))
            .expect("held file");
        let (outcome, lines) = place.remove(Some(2));
        assert_eq!(outcome, Err(Word::TreeRemoveFailed));
        assert!(lines.concat().ends_with("left: 1"), "{lines:?}");
        assert_eq!(place.host.steps.take(), ["stop", "start"]);
        assert!(place.host.exists && place.program().exists());
        assert!(place.configuration().exists());
        drop(held);

        // The areas are gone when the service is deleted; the program goes after it.
        place.host.fails.set("delete");
        let (outcome, _) = place.remove(Some(1));
        assert_eq!(outcome, Err(Word::Internal));
        assert_eq!(names(&place.host.data), [""; 0]);
        assert!(place.program().exists());
        assert_eq!(place.remove(Some(0)).0, Ok(()));
        assert!(!place.host.exists);
        assert_eq!(names(&place.folder.path().join("programs")), [""; 0]);

        let (mut place, owner) = with_areas();
        let (outcome, lines) = place.remove(None);
        assert_eq!(outcome, Ok(()));
        assert!(lines.concat().ends_with("stay: 2"), "{lines:?}");
        assert!(owner.join("two/file").exists());
    }

    /// ´claim:entry:a-program-file-that-is-in-use-is-replaced-once-it-is-free´
    /// ´test:unit:occupied-program-file-is-replaced-once-it-is-free´
    #[test]
    fn occupied_program_file_is_replaced_once_it_is_free() {
        let folder = tempfile::tempdir().expect("folder");
        let [old, new] = ["example.new", "example.exe"].map(|name| folder.path().join(name));
        std::fs::write(&old, "new").expect("draft");
        std::fs::write(&new, "old").expect("earlier file");
        // Without a share for deletion the file is in use.
        let held = OpenOptions::new().read(true).share_mode(1).open(&new);
        let held = held.expect("held file");
        let word = Word::CopyMismatch;
        let refused = rename(&old, &new, word, Instant::now()).expect_err("file in use");
        assert_eq!(refused.word, word);
        assert_eq!(std::fs::read(&new).expect("earlier file"), b"old");
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(RENAME_PAUSE / 2);
                drop(held);
            });
            let limit = Instant::now() + Duration::from_secs(60);
            assert_eq!(rename(&old, &new, word, limit), Ok(()));
        });
        assert_eq!(std::fs::read(&new).expect("new file"), b"new");
        assert!(!old.exists());
    }

    /// ´claim:entry:a-removal-from-the-installed-file-spares-a-later-installation´
    /// ´test:unit:running-program-file-leaves-its-folder´
    #[test]
    fn running_program_file_leaves_its_folder() {
        let place = tempfile::tempdir().expect("folder");
        let parent = Directory::open_root(place.path()).expect("held folder");
        let folder = place.path().join("superloop-entry");
        std::fs::create_dir(&folder).expect("program folder");
        let file = folder.join("superloop-entry.exe");
        std::fs::copy(interpreter(), &file).expect("copy");
        let mut running = running(&file);
        let aside = move_aside(&parent, &file).expect("moved file");
        assert_eq!(aside.parent(), Some(parent.path().expect("path").as_path()));
        assert!(aside.exists() && !file.exists());
        assert_eq!(running.try_wait().expect("state"), None);
        tree::remove_single(&parent, OsStr::new("superloop-entry")).expect("empty folder");
        assert!(!folder.exists());
        drop(running.stdin.take());
        running.wait().expect("end");
    }

    /// A linked account has its own form of name. The elevated part reads the name that the
    /// ordinary one found.
    ///
    /// ´test:unit:name-of-the-user-leads-back-to-the-same-account´
    #[test]
    fn name_of_the_user_leads_back_to_the_same_account() {
        let user = token::current_facts().expect("facts").user;
        match accounts::user_name(&user) {
            Ok(name) => assert_eq!(accounts::local_user(&name), Ok(user)),
            // An account of a domain cannot be enrolled at all.
            Err(refusal) => assert_eq!(refusal.word, Word::OwnerNotLocal),
        }
    }

    /// Digest of an empty file.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// The holder reads through the same handle that keeps everyone else out.
    ///
    /// ´claim:entry:a-compared-program-file-cannot-change-while-it-is-held´
    /// ´test:unit:held-program-file-has-the-expected-content-and-stays´
    #[test]
    fn held_program_file_has_the_expected_content_and_stays() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("example.exe");
        std::fs::write(&path, []).expect("file");
        let held = HeldProgram::open(path.clone(), EMPTY).expect("expected content");
        assert_eq!(held.path(), path);
        assert!(std::fs::write(&path, "x").is_err());
        assert!(std::fs::rename(&path, folder.path().join("other.exe")).is_err());
        assert!(std::fs::remove_file(&path).is_err());
        assert!(std::fs::read(&path).is_ok());
        drop(held);
        std::fs::write(&path, "x").expect("released file");
        let refused = HeldProgram::open(path, EMPTY).expect_err("another content");
        assert_eq!(refused.word, Word::CopyMismatch);
    }

    /// ´claim:entry:nothing-lies-beside-a-program-file-that-starts-elevated´
    /// ´test:unit:program-file-beside-other-items-is-refused´
    #[test]
    fn program_file_beside_other_items_is_refused() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("example.exe");
        std::fs::write(&path, []).expect("file");
        let held = HeldProgram::open(path, EMPTY).expect("expected content");
        assert_eq!(held.require_alone(), Ok(()));
        for (name, redirects) in [
            ("example.exe.local", true),
            ("Example.EXE.Manifest", true),
            ("version.dll", false),
        ] {
            let beside = folder.path().join(name);
            for is_folder in [false, true] {
                if is_folder {
                    std::fs::create_dir(&beside).expect("folder beside");
                } else {
                    std::fs::write(&beside, []).expect("file beside");
                }
                let refused = held.require_alone().expect_err("other item");
                assert_eq!(refused.word, Word::ProgramNotAlone, "{name}");
                assert_eq!(refused.detail.contains(".local"), redirects, "{name}");
                if is_folder {
                    std::fs::remove_dir(&beside).expect("folder removed");
                } else {
                    std::fs::remove_file(&beside).expect("file removed");
                }
            }
        }
        assert_eq!(held.require_alone(), Ok(()));
    }

    /// ´test:unit:setup-copies-only-the-expected-content´
    #[test]
    fn setup_copies_only_the_expected_content() {
        let empty = EMPTY;
        assert_eq!(require_digest(&mut [].as_slice(), empty), Ok(()));
        assert!(require_digest(&mut b"x".as_slice(), empty).is_err());
        let folder = tempfile::tempdir().expect("folder");
        let held = Directory::open_root(folder.path()).expect("held folder");
        let refused = copy_expected(empty, &held, &INSTALLED).expect_err("another digest");
        assert_eq!(refused.word, Word::CopyMismatch);
        let names = std::fs::read_dir(folder.path()).expect("names");
        assert_eq!(names.count(), 0);
    }

    /// ´claim:entry:a-removal-is-repeated-for-its-own-word-and-a-bounded-time´
    /// ´test:unit:removal-is-repeated-within-its-limit´
    #[test]
    fn removal_is_repeated_within_its_limit() {
        let word = Word::TreeRemoveFailed;
        let run = |limit: Duration, refusals: usize, refused: Word| {
            let mut attempts = 0;
            let outcome = repeated(Instant::now() + limit, Duration::ZERO, word, || {
                attempts += 1;
                if attempts > refusals {
                    Ok(())
                } else {
                    Err(Refusal::from(refused))
                }
            });
            (outcome.map_err(|refusal| refusal.word), attempts)
        };
        let long = Duration::from_secs(60);
        assert_eq!(run(long, 2, word), (Ok(()), 3));
        assert_eq!(run(Duration::ZERO, 2, word), (Err(word), 1));
        let foreign = Word::ProgramFolderMismatch;
        assert_eq!(run(long, 2, foreign), (Err(foreign), 1));
    }

    /// ´test:unit:enrolled-owners-stay-and-have-a-limit´
    #[test]
    fn enrolled_owners_stay_and_have_a_limit() {
        let one = enroll(None, "example").expect("first");
        assert_eq!(one.owners, ["example"]);
        let same = enroll(Some(one.clone()), "EXAMPLE").expect("known");
        assert_eq!(same, one);
        let two = enroll(Some(one), "second").expect("second");
        assert_eq!(two.owners, ["example", "second"]);
        let full = Configuration {
            owners: (0..OWNERS_MAX)
                .map(|index| format!("owner-{index}"))
                .collect(),
            windows: None,
        };
        assert!(enroll(Some(full.clone()), "owner-0").is_ok());
        let refused = enroll(Some(full), "more").expect_err("full");
        assert_eq!(refused.word, Word::ConfigurationFailed);
    }

    /// ´test:unit:configuration-file-is-absent-valid-or-refused´
    #[test]
    fn configuration_file_is_absent_valid_or_refused() {
        let folder = tempfile::tempdir().expect("folder");
        assert_eq!(read_configuration(folder.path()), Ok(None));
        let file = folder.path().join(FILE_NAME);
        std::fs::write(&file, r#"{"v":1,"owners":["example"]}"#).expect("file");
        let read = read_configuration(folder.path()).expect("valid");
        assert_eq!(read.expect("present").owners, ["example"]);
        std::fs::write(&file, "{}").expect("file");
        let refused = read_configuration(folder.path()).expect_err("invalid");
        assert_eq!(refused.word, Word::ConfigurationFailed);
    }

    /// ´test:unit:area-removal-needs-the-exact-number´
    #[test]
    fn area_removal_needs_the_exact_number() {
        let ask = |areas, found: Result<usize, Refusal>| {
            let mut lines = Vec::new();
            let outcome = require_confirmed(areas, &found, &mut lines);
            (outcome.map_err(|refusal| refusal.word), lines.concat())
        };
        let unread = Err(Refusal::from(Word::AreaReadFailed));
        for admitted in [(Some(2), Ok(2)), (None, Ok(2)), (None, unread)] {
            assert_eq!(ask(admitted.0, admitted.1), (Ok(()), String::new()));
        }
        let (outcome, line) = ask(Some(1), Ok(2));
        assert_eq!(outcome, Err(Word::ConfirmationMismatch));
        assert!(line.ends_with("found: 2"), "{line}");
        let refused = (Err(Word::AreaReadFailed), String::new());
        assert_eq!(ask(Some(0), unread), refused);
    }

    /// ´test:unit:service-command-is-quoted-and-privileges-are-closed´
    #[test]
    fn service_command_is_quoted_and_privileges_are_closed() {
        let plan = main_plan().expect("plan");
        assert!(plan.command.starts_with('"'));
        assert!(
            plan.command
                .ends_with(r#"\superloop-entry\superloop-entry.exe" service"#)
        );
        assert!(!plan.privileges.contains(&"SeImpersonatePrivilege"));
        assert_eq!(
            privilege_list(&["a", "b"]).expect("list"),
            [97, 0, 98, 0, 0]
        );
    }
}
