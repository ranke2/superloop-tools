//! Message pipes with a fixed rule, limits and attestation of both ends.

use super::handle::{adopt, last_error};
use super::program::open_process;
use super::security::{self, SecurityDescriptor};
use super::service::wait_any;
use super::wide;
use crate::entry_mark::SidText;
use crate::refusal::{Refusal, Word};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
    ERROR_MORE_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_SEM_TIMEOUT, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResultEx, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    PIPE_ACCEPT_REMOTE_CLIENTS, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, SetNamedPipeHandleState,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, INFINITE, OpenThreadToken, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE,
};
use windows_sys::core::BOOL;

/// Buffer that the system is asked for in each direction.
const BUFFER: u32 = 64 * 1024;
/// Rights of a client: read and write data and attributes, read the rule, wait.
/// The right to create an instance (`0x4`) is absent and the pipe rule refuses it.
const CLIENT_ACCESS: u32 = 0x0012_0183;
/// Start of every local pipe name.
const LOCAL_PIPES: &str = r"\\.\pipe\";

/// Free pipe instance that waits for one connection.
#[derive(Debug)]
pub struct Server {
    handle: OwnedHandle,
    name: String,
    sddl: String,
}

impl Server {
    /// Create the first instance of `name`: duplex, messages, overlapped, not
    /// inheritable, without remote clients.
    ///
    /// # Errors
    /// Returns `pipe-occupied` when the name exists, else `pipe-failed`.
    pub fn first(name: &str, sddl: &str) -> Result<Self, Refusal> {
        Self::instance(
            name,
            sddl,
            FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
        )
        .map_err(|refusal| match refusal.os {
            Some(ERROR_ACCESS_DENIED | ERROR_ALREADY_EXISTS | ERROR_PIPE_BUSY) => Refusal {
                os: refusal.os,
                ..Word::PipeOccupied.into()
            },
            _ => refusal,
        })
    }

    /// Create a further instance with the same name and rule, before the present
    /// one is used up.
    ///
    /// # Errors
    /// Returns `pipe-failed` with the system value.
    pub fn next(&self) -> Result<Self, Refusal> {
        Self::instance(&self.name, &self.sddl, 0, PIPE_REJECT_REMOTE_CLIENTS)
    }

    /// Create a pipe that also admits a client over the network, for the one question
    /// which token this host gives to a connection with itself. `sddl` keeps every other
    /// user out.
    ///
    /// # Errors
    /// Returns `pipe-failed` with the system value.
    pub(super) fn for_loopback(name: &str, sddl: &str) -> Result<Self, Refusal> {
        Self::instance(
            name,
            sddl,
            FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_ACCEPT_REMOTE_CLIENTS,
        )
    }

    /// Wait for a client; `None` waits without limit.
    ///
    /// # Errors
    /// Returns `request-timeout` at the limit, else `pipe-failed`.
    pub fn accept(self, limit: Option<Duration>) -> Result<Connection, Refusal> {
        self.accept_until(None, limit)
    }

    /// As [`Self::accept`], but the wait ends with `process` too. A client that connected
    /// before that end still counts.
    ///
    /// # Errors
    /// Returns `request-timeout` at the limit or at the end of `process`, else
    /// `pipe-failed`.
    pub(super) fn accept_until(
        self,
        process: Option<BorrowedHandle<'_>>,
        limit: Option<Duration>,
    ) -> Result<Connection, Refusal> {
        let pipe = self.handle.as_raw_handle();
        let connected = complete_until(self.handle.as_handle(), process, limit, |operation| {
            // SAFETY: The pipe is open and overlapped, and `complete` keeps the
            // operation alive until it ended.
            #[allow(unsafe_code)]
            unsafe {
                ConnectNamedPipe(pipe, operation)
            }
        });
        match connected {
            // A client may connect between creation and this call.
            Ok(_) | Err(ERROR_PIPE_CONNECTED) => Ok(Connection {
                handle: self.handle,
            }),
            Err(code) => Err(transfer_refusal(code)),
        }
    }

    fn instance(name: &str, sddl: &str, first: u32, clients: u32) -> Result<Self, Refusal> {
        let units = local_name(name)?;
        let descriptor = SecurityDescriptor::from_sddl(sddl)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
                .map_err(|_| Refusal::from(Word::Internal))?,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: `units` is NUL-terminated, and `attributes` with its descriptor
        // outlives the call.
        #[allow(unsafe_code)]
        let raw = unsafe {
            CreateNamedPipeW(
                units.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | clients,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &raw const attributes,
            )
        };
        // SAFETY: The call returned the invalid value or an open handle without
        // another owner.
        #[allow(unsafe_code)]
        let handle = unsafe { adopt(raw, Word::PipeFailed) }?;
        Ok(Self {
            handle,
            name: name.to_owned(),
            sddl: sddl.to_owned(),
        })
    }
}

/// Connected end of a pipe. Dropping it disconnects. What was already written
/// stays readable at the other end, so a last reply is not lost.
#[derive(Debug)]
pub struct Connection {
    handle: OwnedHandle,
}

impl AsHandle for Connection {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }
}

impl Connection {
    /// Read exactly one message of 1 to `maximum` bytes.
    ///
    /// # Errors
    /// Returns `request-timeout`, `request-too-large`, `request-malformed` for an
    /// empty message, or `pipe-failed`.
    pub fn read_message(
        &self,
        maximum: usize,
        limit: Option<Duration>,
    ) -> Result<Vec<u8>, Refusal> {
        let size = u32::try_from(maximum).map_err(|_| Refusal::from(Word::Internal))?;
        let mut message = vec![0_u8; maximum];
        let start = message.as_mut_ptr();
        let pipe = self.handle.as_raw_handle();
        let count = complete(self.handle.as_handle(), limit, |operation| {
            // SAFETY: `start` addresses `size` writable bytes. `complete` returns
            // only after the operation ended, and `message` outlives it.
            #[allow(unsafe_code)]
            unsafe {
                ReadFile(pipe, start, size, std::ptr::null_mut(), operation)
            }
        })
        .map_err(transfer_refusal)?;
        if count == 0 {
            return Err(Word::RequestMalformed.into());
        }
        message.truncate(count as usize);
        Ok(message)
    }

    /// Write one message.
    ///
    /// # Errors
    /// Returns `request-timeout` or `pipe-failed`.
    pub fn write_message(&self, bytes: &[u8], limit: Duration) -> Result<(), Refusal> {
        let size = u32::try_from(bytes.len()).map_err(|_| Refusal::from(Word::PipeFailed))?;
        let pipe = self.handle.as_raw_handle();
        let count = complete(self.handle.as_handle(), Some(limit), |operation| {
            // SAFETY: Pointer and size describe `bytes`, which outlives the
            // operation because `complete` returns only after its end.
            #[allow(unsafe_code)]
            unsafe {
                WriteFile(pipe, bytes.as_ptr(), size, std::ptr::null_mut(), operation)
            }
        })
        .map_err(transfer_refusal)?;
        if count == size {
            Ok(())
        } else {
            Err(Word::PipeFailed.into())
        }
    }

    /// Token of the client, opened under a checked impersonation.
    ///
    /// The process aborts when the thread cannot return to its own identity.
    ///
    /// # Errors
    /// Returns `caller-not-attested` with the system value.
    pub fn client_token(&self) -> Result<OwnedHandle, Refusal> {
        let impersonation = Impersonation::of_client(self.handle.as_handle())?;
        let token = thread_token();
        drop(impersonation);
        token
    }

    /// Process number of the client and that process, opened to duplicate
    /// handles, to query and to wait. The number is an address and no evidence.
    ///
    /// # Errors
    /// Returns `caller-not-attested` with the system value.
    pub fn client_process(&self) -> Result<(u32, OwnedHandle), Refusal> {
        let mut number = 0;
        // SAFETY: The pipe is open and `number` receives one value.
        #[allow(unsafe_code)]
        let done =
            unsafe { GetNamedPipeClientProcessId(self.handle.as_raw_handle(), &raw mut number) };
        if done == 0 {
            return Err(last_error(Word::CallerNotAttested));
        }
        let access = PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE;
        let process = open_process(number, access, Word::CallerNotAttested)?;
        Ok((number, process))
    }
}

/// Connect to `name` and check that `server` owns the pipe before anything is
/// sent. The server receives an identification token only.
///
/// # Errors
/// Returns `host-unsupported` when no pipe of the name exists,
/// `server-not-attested` for another owner, `busy` when no instance is free
/// within `limit`, else `pipe-failed`.
pub fn connect_attested(
    name: &str,
    server: &SidText,
    limit: Duration,
) -> Result<Connection, Refusal> {
    let handle = open_client(name, limit)?;
    let owner = security::owner_of(handle.as_handle()).map_err(|refusal| Refusal {
        os: refusal.os,
        ..Word::ServerNotAttested.into()
    })?;
    if owner != *server {
        return Err(Word::ServerNotAttested.into());
    }
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: The pipe is open, `mode` is one value and the other settings stay.
    #[allow(unsafe_code)]
    let done = unsafe {
        SetNamedPipeHandleState(
            handle.as_raw_handle(),
            &raw const mode,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if done == 0 {
        return Err(last_error(Word::PipeFailed));
    }
    Ok(Connection { handle })
}

/// Units of a name on this host. A remote or ordinary path is no pipe here.
fn local_name(name: &str) -> Result<Vec<u16>, Refusal> {
    if name.starts_with(LOCAL_PIPES) {
        wide::terminated(name)
    } else {
        Err(Word::PipeFailed.into())
    }
}

/// Open the client end, waiting for a free instance up to `limit`.
fn open_client(name: &str, limit: Duration) -> Result<OwnedHandle, Refusal> {
    let units = local_name(name)?;
    let start = Instant::now();
    loop {
        // SAFETY: `units` is NUL-terminated; no attributes and no template are
        // passed, so the handle is not inheritable.
        #[allow(unsafe_code)]
        let raw = unsafe {
            CreateFileW(
                units.as_ptr(),
                CLIENT_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: The call returned the invalid value or an open handle without
        // another owner.
        #[allow(unsafe_code)]
        let refusal = match unsafe { adopt(raw, Word::PipeFailed) } {
            Ok(handle) => return Ok(handle),
            Err(refusal) => refusal,
        };
        match refusal.os {
            Some(ERROR_PIPE_BUSY) => {}
            Some(ERROR_FILE_NOT_FOUND) => {
                return Err(Refusal {
                    detail: "the command requires the entry service",
                    os: refusal.os,
                    ..Word::HostUnsupported.into()
                });
            }
            _ => return Err(refusal),
        }
        let rest = limit.saturating_sub(start.elapsed());
        if rest.is_zero() {
            return Err(Word::Busy.into());
        }
        wait_for_instance(&units, rest)?;
    }
}

/// Wait until an instance is free, vanished or `limit` passed. The next attempt to
/// open tells which.
fn wait_for_instance(name: &[u16], limit: Duration) -> Result<(), Refusal> {
    // SAFETY: `name` is NUL-terminated.
    #[allow(unsafe_code)]
    let done = unsafe { WaitNamedPipeW(name.as_ptr(), milliseconds(Some(limit))) };
    if done != 0 {
        return Ok(());
    }
    let refusal = last_error(Word::PipeFailed);
    match refusal.os {
        Some(ERROR_SEM_TIMEOUT | ERROR_FILE_NOT_FOUND) => Ok(()),
        _ => Err(refusal),
    }
}

/// Limit for a system call: at least 1, because 0 has a meaning of its own, and
/// the value without end only for `None`.
fn milliseconds(limit: Option<Duration>) -> u32 {
    limit.map_or(INFINITE, |limit| {
        u32::try_from(limit.as_millis())
            .unwrap_or(INFINITE)
            .clamp(1, INFINITE - 1)
    })
}

/// Refusal for the system value of an ended transfer.
fn transfer_refusal(code: u32) -> Refusal {
    match code {
        WAIT_TIMEOUT => Word::RequestTimeout.into(),
        ERROR_MORE_DATA => Word::RequestTooLarge.into(),
        _ => Refusal::with_os(Word::PipeFailed, code),
    }
}

/// System value of the last failed call.
fn last_code() -> u32 {
    last_error(Word::PipeFailed).os.unwrap_or_default()
}

/// Start an overlapped operation and wait for its end. Return the transferred
/// bytes, or the system value, `WAIT_TIMEOUT` at the limit.
///
/// The operation has ended on every return, so its buffers are free again.
fn complete(
    file: BorrowedHandle<'_>,
    limit: Option<Duration>,
    start: impl FnOnce(*mut OVERLAPPED) -> BOOL,
) -> Result<u32, u32> {
    complete_until(file, None, limit, start)
}

/// As [`complete`]; the end of `process` counts as the limit.
fn complete_until(
    file: BorrowedHandle<'_>,
    process: Option<BorrowedHandle<'_>>,
    mut limit: Option<Duration>,
    start: impl FnOnce(*mut OVERLAPPED) -> BOOL,
) -> Result<u32, u32> {
    let event = event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    let operation = &raw mut overlapped;
    if start(operation) == 0 {
        let code = last_code();
        if code != ERROR_IO_PENDING {
            return Err(code);
        }
    }
    // The operation still runs, so a failed wait must not return here; its own limit holds.
    if let Some(process) = process
        && wait_any(&[event.as_handle(), process], limit).is_ok()
    {
        limit = Some(Duration::ZERO);
    }
    let file = file.as_raw_handle();
    // SAFETY: `operation` was started on `file` and is alive.
    #[allow(unsafe_code)]
    let ended = unsafe { result_within(file, operation, milliseconds(limit)) };
    let Err(code) = ended else {
        return ended;
    };
    // SAFETY: As above. The second wait has no limit, so the system no longer uses
    // the operation or its buffers afterwards. An operation that ended before
    // keeps its result.
    #[allow(unsafe_code)]
    let ended = unsafe {
        CancelIoEx(file, operation);
        result_within(file, operation, INFINITE)
    };
    match ended {
        Err(ERROR_OPERATION_ABORTED) if code == WAIT_TIMEOUT => Err(WAIT_TIMEOUT),
        ended => ended,
    }
}

/// Wait for the end of `operation` and return its bytes or its system value.
///
/// # Safety
/// `operation` was started on the open `file` and is alive.
#[allow(unsafe_code)]
unsafe fn result_within(
    file: HANDLE,
    operation: *mut OVERLAPPED,
    milliseconds: u32,
) -> Result<u32, u32> {
    let mut count = 0;
    // SAFETY: The caller names a started, live operation; `count` receives one
    // value.
    let done = unsafe { GetOverlappedResultEx(file, operation, &raw mut count, milliseconds, 0) };
    if done == 0 {
        Err(last_code())
    } else {
        Ok(count)
    }
}

/// Manual event without name that is not inheritable.
fn event() -> Result<OwnedHandle, u32> {
    // SAFETY: No attributes and no name are passed.
    #[allow(unsafe_code)]
    let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    // SAFETY: The call returned null or an open handle without another owner.
    #[allow(unsafe_code)]
    unsafe { adopt(raw, Word::PipeFailed) }.map_err(|refusal| refusal.os.unwrap_or_default())
}

/// This thread acts as the client of a pipe until drop.
struct Impersonation;

impl Impersonation {
    fn of_client(pipe: BorrowedHandle<'_>) -> Result<Self, Refusal> {
        // SAFETY: The pipe is open. After a failure the thread keeps its identity.
        #[allow(unsafe_code)]
        let done = unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) };
        if done == 0 {
            return Err(last_error(Word::CallerNotAttested));
        }
        Ok(Self)
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: The call changes the identity of this thread only.
        #[allow(unsafe_code)]
        let done = unsafe { RevertToSelf() };
        if done == 0 {
            // Every later step would run as the client.
            std::process::abort();
        }
    }
}

/// Token that this thread acts with, opened with the rights of the process.
fn thread_token() -> Result<OwnedHandle, Refusal> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: The pseudo handle of this thread is valid and `token` receives one
    // handle.
    #[allow(unsafe_code)]
    let done = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) };
    if done == 0 {
        return Err(last_error(Word::CallerNotAttested));
    }
    // SAFETY: On success the call hands over an open handle without another owner.
    #[allow(unsafe_code)]
    unsafe {
        adopt(token, Word::CallerNotAttested)
    }
}

#[cfg(test)]
mod tests {
    use super::{Connection, Server, connect_attested, milliseconds};
    use crate::PROGRAM;
    use crate::entry_mark::SidText;
    use crate::refusal::Word;
    use crate::token_facts::{SYSTEM, TokenKind};
    use crate::windows::random_digits;
    use crate::windows::token::{current_facts, facts, process_facts};
    use std::os::windows::io::AsHandle;
    use std::time::Duration;
    use windows_sys::Win32::System::Threading::INFINITE;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(10);

    /// Unused pipe name with a rule for this user, who also owns the pipe.
    fn endpoint() -> (String, String, SidText) {
        let user = current_facts().expect("facts").user;
        let digits = random_digits::<16>().expect("random");
        let name = format!(r"\\.\pipe\{PROGRAM}-test-{digits}");
        (name, format!("O:{user}D:P(A;;GA;;;{user})"), user)
    }

    /// Both ends of one connection: server, then client.
    fn connected() -> (Connection, Connection) {
        let (name, sddl, user) = endpoint();
        let server = Server::first(&name, &sddl).expect("server");
        let client = connect_attested(&name, &user, LONG).expect("client");
        (server.accept(Some(LONG)).expect("connection"), client)
    }

    /// ´test:unit:message-limits-refuse-by-name´
    #[test]
    fn message_limits_refuse_by_name() {
        let (server, client) = connected();
        client.write_message(b"request", LONG).expect("write");
        assert_eq!(
            server.read_message(7, Some(LONG)).expect("read"),
            b"request"
        );
        let refusal = server.read_message(7, Some(SHORT)).expect_err("silence");
        assert_eq!(refusal.word, Word::RequestTimeout);
        client.write_message(b"", LONG).expect("write");
        let refusal = server.read_message(7, Some(LONG)).expect_err("empty");
        assert_eq!(refusal.word, Word::RequestMalformed);
        client.write_message(b"too long", LONG).expect("write");
        let refusal = server.read_message(7, Some(LONG)).expect_err("too long");
        assert_eq!(refusal.word, Word::RequestTooLarge);
    }

    /// ´test:unit:last-reply-survives-the-end-of-the-server´
    #[test]
    fn last_reply_survives_the_end_of_the_server() {
        let (server, client) = connected();
        server.write_message(b"reply", LONG).expect("write");
        drop(server);
        assert_eq!(client.read_message(16, Some(LONG)).expect("read"), b"reply");
        let refusal = client.read_message(16, Some(LONG)).expect_err("end");
        assert_eq!(refusal.word, Word::PipeFailed);
    }

    /// The client end grants identification only, and both tokens agree.
    /// ´test:unit:pipe-attests-its-client´
    #[test]
    fn pipe_attests_its_client() {
        let (server, client) = connected();
        client.write_message(b"request", LONG).expect("write");
        server.read_message(16, Some(LONG)).expect("read");
        let token = server.client_token().expect("token");
        let pipe = facts(token.as_handle()).expect("pipe facts");
        let (number, process) = server.client_process().expect("process");
        let process = process_facts(process.as_handle()).expect("process facts");
        assert_eq!(number, std::process::id());
        assert_eq!(pipe.kind, TokenKind::Impersonation);
        assert_eq!(pipe.user, process.user);
        assert_eq!(pipe.logon_session, process.logon_session);
        assert_eq!(pipe.session, process.session);
        assert_eq!(pipe.integrity, process.integrity);
        assert_eq!(pipe.privileges, process.privileges);
        assert_eq!(pipe.groups, process.groups);
    }

    /// ´test:unit:pipe-of-another-owner-is-not-attested´
    #[test]
    fn pipe_of_another_owner_is_not_attested() {
        let (name, sddl, _) = endpoint();
        let _server = Server::first(&name, &sddl).expect("server");
        let system = SidText::parse(SYSTEM).expect("SID");
        let refusal = connect_attested(&name, &system, LONG).expect_err("foreign owner");
        assert_eq!(refusal.word, Word::ServerNotAttested);
    }

    /// ´test:unit:occupied-absent-and-busy-pipes-are-told-apart´
    #[test]
    fn occupied_absent_and_busy_pipes_are_told_apart() {
        let (name, sddl, user) = endpoint();
        let refusal = connect_attested(&name, &user, SHORT).expect_err("absent");
        assert_eq!(refusal.word, Word::HostUnsupported);
        let server = Server::first(&name, &sddl).expect("server");
        let refusal = Server::first(&name, &sddl).expect_err("second first");
        assert_eq!(refusal.word, Word::PipeOccupied);
        let _client = connect_attested(&name, &user, LONG).expect("client");
        let refusal = connect_attested(&name, &user, SHORT).expect_err("busy");
        assert_eq!(refusal.word, Word::Busy);
        let next = server.next().expect("next");
        let _second = connect_attested(&name, &user, LONG).expect("second client");
        next.accept(Some(LONG)).expect("connection");
        let idle = server.next().expect("idle");
        let refusal = idle.accept(Some(SHORT)).expect_err("no client");
        assert_eq!(refusal.word, Word::RequestTimeout);
        let refusal = Server::first("example", &sddl).expect_err("no pipe name");
        assert_eq!(refusal.word, Word::PipeFailed);
    }

    /// A client that keeps its end open does not hold the name of an ended server, so a
    /// service that starts again finds it free.
    ///
    /// ´test:unit:open-client-end-leaves-the-name-free´
    #[test]
    fn open_client_end_leaves_the_name_free() {
        let (name, sddl, user) = endpoint();
        let server = Server::first(&name, &sddl).expect("server");
        let _client = connect_attested(&name, &user, LONG).expect("client");
        drop(server.accept(Some(LONG)).expect("connection"));
        Server::first(&name, &sddl).expect("free name");
    }

    /// ´test:unit:system-limits-avoid-their-special-values´
    #[test]
    fn system_limits_avoid_their_special_values() {
        assert_eq!(milliseconds(None), INFINITE);
        assert_eq!(milliseconds(Some(Duration::ZERO)), 1);
        assert_eq!(milliseconds(Some(LONG)), 10_000);
        assert_eq!(milliseconds(Some(Duration::MAX)), INFINITE - 1);
    }
}
