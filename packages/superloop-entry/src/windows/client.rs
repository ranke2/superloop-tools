//! Caller side of the service strength.

use super::program::{self, io_refusal};
use super::{exposure, installed_pipe, pipe, wide};
use crate::command_line::command_line;
use crate::entry_mark::{LoopName, SidText};
use crate::refusal::{Refusal, Word};
use crate::token_facts::SYSTEM;
use crate::wire::{self, EnterRequest, Launch, Reply, Request, StreamSource, Streams, WireRefusal};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Duration;
use windows_sys::Win32::System::Console::GetConsoleMode;

/// Longest wait for a free pipe instance.
const CONNECT_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait until the service took the request.
const SEND_LIMIT: Duration = Duration::from_secs(5);
/// Longest wait for the first answer.
const ANSWER_LIMIT: Duration = Duration::from_secs(60);
/// Extensions of a program that starts without an interpreter.
const EXTENSIONS: [&str; 2] = ["exe", "com"];
/// Its value is a handle of the caller, which names nothing in the program.
const STOP_EVENT: &str = "SUPERLOOP_STOP_EVENT";

/// How an entry went. The outer refusal came before any start: no service was reached,
/// or its first answer refused. The inner result covers everything after that, also a
/// first answer that is missing or out of order, because the program may have run.
pub(super) type Entered = Result<Result<u32, Refusal>, Refusal>;

/// Send `request` to the attested service and wait for the end of the program and of
/// every process that the service saw in its tree.
///
/// The main program refuses the service strength before this step. The installed service is
/// asked only on a Windows version on which the exposure check passed with the installed
/// program file, and this is the one place of that rule. A measuring service has another pipe
/// and is asked without a record, because its run answers the same points.
///
/// # Errors
/// Returns `host-build-unchecked` before anything is sent, the refusal of the service,
/// `service-timeout` before the start, or `service-lost` after it. A refusal after the
/// start says that the program ended with 0 and the end of its tree is not confirmed.
pub fn enter(pipe: &str, request: &EnterRequest) -> Result<u32, Refusal> {
    require_check(pipe, exposure::require_checked_host)?;
    enter_at(pipe, &system()?, request)?
}

/// The entry of the exposure check itself, the only one that needs no passed check.
///
/// # Errors
/// As [`enter`], without `host-build-unchecked`; [`Entered`] tells which refusals came
/// before a start.
pub(super) fn enter_for_check(pipe: &str, request: &EnterRequest) -> Entered {
    enter_at(pipe, &system()?, request)
}

/// Apply `checked` to the pipe of the installed service, whose name has no case.
fn require_check(pipe: &str, checked: impl FnOnce() -> Result<(), Refusal>) -> Result<(), Refusal> {
    if pipe.eq_ignore_ascii_case(&installed_pipe()) {
        return checked();
    }
    Ok(())
}

/// The entry at a pipe that `server` must own.
fn enter_at(pipe: &str, server: &SidText, request: &EnterRequest) -> Entered {
    let bytes = wire::encode_request(&Request::Enter(request.clone()))?;
    let connection = connect(pipe, server, "enter requires the entry service")?;
    // From here on Ctrl+C belongs to the entered program on the shared console.
    program::swallow_console_signals()?;
    match ask(&connection, &bytes) {
        Ok(Reply::Started) => Ok(await_end(&connection)),
        Ok(Reply::Refused(refusal)) => Err(received(&refusal)),
        Ok(Reply::Exited { .. } | Reply::Created | Reply::Exists) => Ok(Err(out_of_order())),
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// Wait for the last answer about a started program.
fn await_end(connection: &pipe::Connection) -> Result<u32, Refusal> {
    let end = connection
        .read_message(wire::REPLY_MAX, None)
        .map_err(|refusal| Refusal {
            os: refusal.os,
            ..Word::ServiceLost.into()
        })?;
    match wire::parse_reply(&end) {
        Ok(Reply::Exited { code }) => Ok(code),
        Ok(Reply::Refused(refusal)) => Err(received(&refusal)),
        _ => Err(Word::ServiceLost.into()),
    }
}

/// Ask the attested service to create the private area of `name`.
///
/// # Errors
/// Returns the refusal of the service or of the connection.
pub fn create_area(pipe: &str, name: &LoopName) -> Result<Reply, Refusal> {
    let bytes = wire::encode_request(&Request::CreateArea(name.clone()))?;
    let connection = connect(pipe, &system()?, "area create requires the entry service")?;
    match ask(&connection, &bytes)? {
        reply @ (Reply::Created | Reply::Exists) => Ok(reply),
        Reply::Refused(refusal) => Err(received(&refusal)),
        Reply::Started | Reply::Exited { .. } => Err(out_of_order()),
    }
}

/// SID that owns the pipe of the installed service.
pub(super) fn system() -> Result<SidText, Refusal> {
    SidText::parse(SYSTEM).map_err(|_| Word::Internal.into())
}

/// Connect, and say what `requires` the service when no pipe exists.
fn connect(
    pipe: &str,
    server: &SidText,
    requires: &'static str,
) -> Result<pipe::Connection, Refusal> {
    pipe::connect_attested(pipe, server, CONNECT_LIMIT).map_err(|refusal| {
        if refusal.word == Word::HostUnsupported {
            Refusal::with_detail(Word::HostUnsupported, requires)
        } else {
            refusal
        }
    })
}

/// Send one request and read the first answer.
fn ask(connection: &pipe::Connection, bytes: &[u8]) -> Result<Reply, Refusal> {
    let answer = connection
        .write_message(bytes, SEND_LIMIT)
        .and_then(|()| connection.read_message(wire::REPLY_MAX, Some(ANSWER_LIMIT)))
        .map_err(|refusal| {
            if refusal.word == Word::RequestTimeout {
                Word::ServiceTimeout.into()
            } else {
                refusal
            }
        })?;
    wire::parse_reply(&answer)
}

const fn out_of_order() -> Refusal {
    Refusal::with_detail(
        Word::RequestMalformed,
        "the service answered outside the order of the protocol",
    )
}

/// The refusal of the attested service, or of the elevated part of a command, with its own
/// sentence.
pub(super) fn received(refusal: &WireRefusal) -> Refusal {
    let word = Word::ALL
        .iter()
        .copied()
        .find(|word| word.as_str() == refusal.word);
    let Some(word) = word else {
        return Refusal::with_detail(
            Word::RequestMalformed,
            "the service refused with an unknown word",
        );
    };
    Refusal {
        word,
        // One short sentence per request; the process ends after reporting it.
        detail: refusal.detail.clone().leak(),
        os: refusal.os,
    }
}

/// Resolve the program and take folder and environment of this process.
///
/// A bare name is searched in `PATH` with `.exe` and `.com`, never in the current
/// folder. Entries whose name starts with `=` and `SUPERLOOP_STOP_EVENT` are left
/// out. An absolute program is not probed, because it may lie in the area.
///
/// # Errors
/// Returns `program-rejected`, `command-line`, `environment-rejected`,
/// `directory-rejected`, or `name-not-representable` for a value that UTF-8
/// cannot carry.
pub fn launch_of_caller(program: &OsStr, arguments: &[OsString]) -> Result<Launch, Refusal> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    let directory =
        std::env::current_dir().map_err(|error| io_refusal(Word::DirectoryRejected, &error))?;
    let launch = Launch {
        program: resolve(program, &search)?,
        arguments: arguments
            .iter()
            .map(|argument| wide::exact(argument).map(str::to_owned))
            .collect::<Result<_, _>>()?,
        directory: wide::exact(directory.as_os_str())?.to_owned(),
        environment: carried_environment(std::env::vars_os())?,
    };
    command_line(&launch.program, &launch.arguments)?;
    // The writer of a request holds the limits, so every strength refuses alike.
    // Loop and streams are placeholders and leave no trace.
    wire::encode_request(&Request::Enter(EnterRequest {
        name: LoopName::parse("limits").map_err(|_| Refusal::from(Word::Internal))?,
        helper: None,
        launch: launch.clone(),
        console: false,
        streams: Streams {
            stdin: StreamSource::Null,
            stdout: StreamSource::Null,
            stderr: StreamSource::Null,
        },
    }))?;
    Ok(launch)
}

/// Absolute path of `program`, with `search` in the form of `PATH`.
fn resolve(program: &OsStr, search: &OsStr) -> Result<String, Refusal> {
    let text = wide::exact(program)?;
    if text.is_empty() {
        return Err(Word::ProgramRejected.into());
    }
    let path = if text.contains(['\\', '/', ':']) {
        std::path::absolute(text).map_err(|error| io_refusal(Word::ProgramRejected, &error))?
    } else {
        search_program(text, search)?
    };
    if !on_drive(&path) || !has_extension(&path, EXTENSIONS) {
        return Err(Word::ProgramRejected.into());
    }
    wide::exact(path.as_os_str()).map(str::to_owned)
}

fn search_program(name: &str, search: &OsStr) -> Result<PathBuf, Refusal> {
    if has_extension(Path::new(name), ["cmd", "bat"]) {
        return Err(Word::ProgramRejected.into());
    }
    let files: Vec<String> = if has_extension(Path::new(name), EXTENSIONS) {
        vec![name.to_owned()]
    } else {
        EXTENSIONS
            .iter()
            .map(|extension| format!("{name}.{extension}"))
            .collect()
    };
    // A relative entry would search below the current folder.
    for folder in std::env::split_paths(search).filter(|folder| on_drive(folder)) {
        for file in &files {
            let path = folder.join(file);
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    Err(Refusal::with_detail(
        Word::ProgramRejected,
        "no .exe or .com file of this name is in the search path",
    ))
}

fn has_extension(path: &Path, known: [&str; 2]) -> bool {
    path.extension()
        .is_some_and(|found| known.iter().any(|known| found.eq_ignore_ascii_case(known)))
}

/// Whether `path` is absolute on a drive letter.
fn on_drive(path: &Path) -> bool {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    path.is_absolute() && matches!(prefix.kind(), Prefix::Disk(_))
}

/// The environment without entries that belong to this process alone.
pub(super) fn carried_environment(
    pairs: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Vec<(String, String)>, Refusal> {
    pairs
        .filter(|(name, _)| {
            name.as_encoded_bytes().first() != Some(&b'=') && !name.eq_ignore_ascii_case(STOP_EVENT)
        })
        .map(|(name, value)| {
            Ok((
                wide::exact(&name)?.to_owned(),
                wide::exact(&value)?.to_owned(),
            ))
        })
        .collect()
}

/// Classify the standard streams of this process; `true` when one is a console.
///
/// # Errors
/// Returns `handle-value` for a stream whose value a request cannot carry.
pub fn streams_of_caller() -> Result<(Streams, bool), Refusal> {
    let streams = Streams {
        stdin: source_of(io::stdin().as_raw_handle())?,
        stdout: source_of(io::stdout().as_raw_handle())?,
        stderr: source_of(io::stderr().as_raw_handle())?,
    };
    let console = [streams.stdin, streams.stdout, streams.stderr].contains(&StreamSource::Console);
    Ok((streams, console))
}

/// Kind of one standard handle; the standard library reports none as null.
fn source_of(handle: RawHandle) -> Result<StreamSource, Refusal> {
    if handle.is_null() {
        return Ok(StreamSource::Null);
    }
    if is_console(handle) {
        return Ok(StreamSource::Console);
    }
    handle_source(handle)
}

/// A handle of this process as a stream of a request.
pub(super) fn handle_source(handle: RawHandle) -> Result<StreamSource, Refusal> {
    u32::try_from(handle.addr())
        .ok()
        .filter(|value| value.cast_signed() > 0 && value % 4 == 0)
        .map(StreamSource::Handle)
        .ok_or_else(|| Word::HandleValue.into())
}

fn is_console(handle: RawHandle) -> bool {
    let mut mode = 0;
    // SAFETY: `mode` receives one value; any handle value is admitted, and one
    // that names no console fails the call.
    #[allow(unsafe_code)]
    let done = unsafe { GetConsoleMode(handle, &raw mut mode) };
    done != 0
}

#[cfg(test)]
mod tests {
    use super::{
        Entered, carried_environment, enter, enter_at, handle_source, require_check, resolve,
    };
    use crate::entry_mark::{LoopName, SidText};
    use crate::refusal::{Refusal, Word};
    use crate::windows::pipe::Server;
    use crate::windows::program::{ProgramStreams, spawn};
    use crate::windows::{Endpoint, random_digits, token};
    use crate::wire::{
        self, EnterRequest, Launch, Reply, Request, StreamSource, Streams, WireRefusal,
    };
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::time::Duration;

    /// Tells the child of the test without a data folder what it is.
    const CHILD: &str = "SUPERLOOP_ENTRY_TEST_NO_DATA_FOLDER";

    fn request() -> EnterRequest {
        EnterRequest {
            name: LoopName::parse("example-loop").expect("loop"),
            helper: None,
            launch: Launch {
                program: r"C:\example\tool.exe".to_owned(),
                arguments: Vec::new(),
                directory: r"C:\example".to_owned(),
                environment: Vec::new(),
            },
            console: false,
            streams: Streams {
                stdin: StreamSource::Null,
                stdout: StreamSource::Null,
                stderr: StreamSource::Null,
            },
        }
    }

    /// Pipe of this user, its name and its owner.
    fn own_pipe() -> (Server, String, SidText) {
        let user = token::current_facts().expect("facts").user;
        let digits = random_digits::<8>().expect("random");
        let name = format!(r"\\.\pipe\superloop-entry-test-{digits}");
        let rule = format!("O:{user}D:P(A;;GA;;;{user})");
        (Server::first(&name, &rule).expect("pipe"), name, user)
    }

    /// Enter at a server that gives `replies` and then hangs up.
    fn enter_with(replies: Vec<Reply>) -> Entered {
        let (server, name, user) = own_pipe();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let limit = Duration::from_secs(10);
                let connection = server.accept(Some(limit)).expect("client");
                let bytes = connection
                    .read_message(wire::MESSAGE_MAX, Some(limit))
                    .expect("request");
                assert_eq!(
                    wire::parse_request(&bytes).expect("valid"),
                    Request::Enter(request())
                );
                for reply in replies {
                    let bytes = wire::encode_reply(&reply).expect("reply");
                    connection.write_message(&bytes, limit).expect("sent");
                }
                // The client reads what is left before the pipe goes away.
                let _end = connection.read_message(1, Some(Duration::from_secs(1)));
            });
            enter_at(&name, &user, &request())
        })
    }

    /// ´test:unit:entry-returns-the-full-exit-value´
    #[test]
    fn entry_returns_the_full_exit_value() {
        let code = 0xC000_013A;
        assert_eq!(
            enter_with(vec![Reply::Started, Reply::Exited { code }]),
            Ok(Ok(code))
        );
    }

    /// Only a refusal as the first answer shows that nothing was started.
    ///
    /// ´claim:entry:a-refusal-before-the-start-is-told-from-every-later-failure´
    /// ´test:unit:entry-names-a-refusal-and-a-lost-service´
    #[test]
    fn entry_names_a_refusal_and_a_lost_service() {
        let refusal = Refusal::with_os(Word::AreaAbsent, 2);
        assert_eq!(
            enter_with(vec![Reply::Refused(refusal.into())]),
            Err(refusal)
        );
        let unended = Refusal::from(Word::JobFailed);
        assert_eq!(
            enter_with(vec![Reply::Started, Reply::Refused(unended.into())]),
            Ok(Err(unended))
        );
        let unknown = WireRefusal {
            word: "unheard-of".to_owned(),
            detail: String::new(),
            os: None,
        };
        assert!(enter_with(vec![Reply::Refused(unknown)]).is_err());
        let lost = enter_with(vec![Reply::Started]).expect("started");
        assert_eq!(lost.expect_err("no end").word, Word::ServiceLost);
        for replies in [vec![Reply::Created], Vec::new()] {
            assert!(enter_with(replies).expect("no refusal").is_err());
        }
    }

    /// ´test:unit:entry-refuses-a-pipe-of-another-owner´
    #[test]
    fn entry_refuses_a_pipe_of_another_owner() {
        let (_server, name, _user) = own_pipe();
        let refused = enter(&name, &request()).expect_err("not the system");
        assert_eq!(refused.word, Word::ServerNotAttested);
        let absent = enter(r"\\.\pipe\superloop-entry-test-absent", &request());
        let absent = absent.expect_err("no pipe");
        assert_eq!(absent.word, Word::HostUnsupported);
        assert_eq!(absent.detail, "enter requires the entry service");
    }

    /// The rule is tried without the installed service, which a host may have.
    ///
    /// ´claim:entry:the-installed-service-is-entered-only-on-a-checked-windows-version´
    /// ´test:unit:unchecked-host-refuses-only-the-installed-service´
    #[test]
    fn unchecked_host_refuses_only_the_installed_service() {
        let refusal = Refusal::from(Word::HostBuildUnchecked);
        let installed = Endpoint::installed().expect("endpoint").pipe;
        for pipe in [installed.clone(), installed.to_uppercase()] {
            assert_eq!(require_check(&pipe, || Err(refusal)), Err(refusal));
            assert_eq!(require_check(&pipe, || Ok(())), Ok(()));
        }
        let measuring = format!("{installed}-measure-0123abcd");
        let unasked = || panic!("a measuring service needs no record");
        assert_eq!(require_check(&measuring, unasked), Ok(()));
    }

    /// The child of this test runs the same test with a system drive that holds no shared
    /// data folder. A caller in an app container cannot rely on that folder either, and
    /// only the pipe may answer it.
    ///
    /// ´test:unit:entry-asks-for-no-folder-before-the-pipe´
    #[test]
    fn entry_asks_for_no_folder_before_the_pipe() {
        if std::env::var_os(CHILD).is_some() {
            let absent = Endpoint::installed().expect_err("no data folder");
            assert_eq!(absent.word, Word::Internal);
            let refused = enter(r"\\.\pipe\superloop-entry-measure-0123abcd", &request());
            assert_eq!(refused.expect_err("no pipe").word, Word::HostUnsupported);
            return;
        }
        let folder = tempfile::tempdir().expect("folder");
        let place = folder.path().to_str().expect("text").to_owned();
        let output = folder.path().join("output");
        let streams = ProgramStreams {
            stdin: None,
            stdout: Some(std::fs::File::create(&output).expect("file").into()),
            stderr: None,
        };
        let program = std::env::current_exe().expect("test program");
        let launch = Launch {
            program: program.to_str().expect("text").to_owned(),
            arguments: [
                "windows::client::tests::entry_asks_for_no_folder_before_the_pipe",
                "--exact",
            ]
            .map(str::to_owned)
            .to_vec(),
            directory: place.clone(),
            environment: vec![
                (
                    "SystemRoot".to_owned(),
                    std::env::var("SystemRoot").expect("system folder"),
                ),
                ("SystemDrive".to_owned(), place),
                (CHILD.to_owned(), "1".to_owned()),
            ],
        };
        let child = spawn(&launch, streams, None).expect("start");
        let code = child.wait(Some(Duration::from_secs(60))).expect("wait");
        let output = std::fs::read_to_string(&output).expect("output");
        assert!(output.contains("running 1 test"), "{output}");
        assert_eq!(code, Some(0), "{output}");
    }

    /// ´test:unit:program-search-stays-in-the-search-path´
    #[test]
    fn program_search_stays_in_the_search_path() {
        let folder = tempfile::tempdir().expect("folder");
        std::fs::write(folder.path().join("sample.exe"), []).expect("file");
        std::fs::write(folder.path().join("script.cmd"), []).expect("file");
        let search =
            std::env::join_paths([OsStr::new("."), folder.path().as_os_str()]).expect("search");
        let found = resolve(OsStr::new("sample"), &search).expect("found");
        assert_eq!(OsStr::new(&found), folder.path().join("sample.exe"));
        assert!(resolve(OsStr::new("sample.exe"), &search).is_ok());
        for program in [
            "",
            "script",
            "script.cmd",
            r"C:\a\b.bat",
            r"\\host\share\a.exe",
        ] {
            let refused = resolve(OsStr::new(program), &search).expect_err(program);
            assert_eq!(refused.word, Word::ProgramRejected, "{program}");
        }
        assert!(resolve(OsStr::new("sample"), OsStr::new(".")).is_err());
        assert_eq!(
            resolve(OsStr::new(r"C:\absent\tool.exe"), &search).as_deref(),
            Ok(r"C:\absent\tool.exe")
        );
    }

    /// ´test:unit:environment-is-carried-exactly-or-refused´
    #[test]
    fn environment_is_carried_exactly_or_refused() {
        let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        let carried = carried_environment(
            [
                pair("=C:", r"C:\example"),
                pair("superloop_stop_event", "412"),
                pair("KEY", "a=b"),
            ]
            .into_iter(),
        );
        assert_eq!(carried, Ok(vec![("KEY".to_owned(), "a=b".to_owned())]));
        let half = (OsString::from("KEY"), OsString::from_wide(&[0xd83d]));
        let refused = carried_environment(std::iter::once(half)).expect_err("half pair");
        assert_eq!(refused.word, Word::NameNotRepresentable);
    }

    /// ´test:unit:stream-values-of-the-system-are-refused´
    #[test]
    fn stream_values_of_the_system_are_refused() {
        let source = |value: usize| handle_source(std::ptr::without_provenance_mut(value));
        assert_eq!(source(412), Ok(StreamSource::Handle(412)));
        for refused in [0, 6, 0x8000_0000, usize::MAX, usize::MAX - 1] {
            assert!(source(refused).is_err(), "{refused:#x}");
        }
    }
}
