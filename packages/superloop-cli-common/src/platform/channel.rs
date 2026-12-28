//! Local channels whose peer the kernel attests.
//!
//! One channel name stands for two named pipes, each used in one direction and both
//! bound to the same attested peer. Closing [`Outgoing`] ends the peer's input while
//! the other direction stays open, as a half-closed Unix socket does.
//!
//! The access rule admits the owner's account in every logon session, and every
//! listed client. A container carries the owner's account as its user, so callers
//! tell containers apart by [`TokenIdentity::container`]. A listed client can
//! delay the connections of others by opening one direction, but no byte reaches
//! a process that was not attested for both directions.

use std::cell::RefCell;
use std::error::Error;
use std::io;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, OwnedHandle};
use std::time::Duration;

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_PIPE_CLOSING_STATE, FILE_PIPE_CONNECTED_STATE, FILE_PIPE_DISCONNECTED_STATE,
    FILE_PIPE_LOCAL_INFORMATION, FilePipeLocalInformation, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND,
    READ_CONTROL, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, IO_STATUS_BLOCK, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenThreadToken, WaitForSingleObject,
};
use windows_sys::core::BOOL;

use super::clock::awake_clock;
use super::entry_mark::{ISSUED_FORM, MarkForm};
use super::ffi::{
    SecurityDescriptor, check, create_event, detail, own_handle, record_size, wait_millis, wide,
};
use super::identity::{
    EntryMarks, IdentityError, Principal, TokenIdentity, entry_marks, issued, process_token,
};
use super::process::{ProcessStamp, ProcessState, open_process, process_identity};
use super::unit::{Unit, UnitError};
use super::{NameRefusal, SystemError, validate_component};

/// Longest pipe path that Windows accepts, in UTF-16 units.
const PIPE_PATH_MAX_UNITS: usize = 256;

/// Bytes that one direction holds before a write waits for the reader.
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// Most bytes that one read asks for. The host subtracts a waiting read from the
/// space that it reports to the writer; half of the buffer leaves the writer the rest.
const READ_MAX_BYTES: usize = PIPE_BUFFER_BYTES as usize / 2;

/// Time that a client has between opening its first and its second direction.
const PAIRING_LIMIT: Duration = Duration::from_secs(1);

/// What a client may do on the pipe that carries its bytes to the server. The
/// generic write right would include `FILE_CREATE_PIPE_INSTANCE`, with which a
/// client could serve the name itself.
const CLIENT_SENDS: u32 = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// What a client may do on the pipe that carries the server's bytes.
const CLIENT_RECEIVES: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// Why a channel operation gave no stream or no bytes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChannelError {
    /// Another process already serves the name.
    #[error("the channel name is already served")]
    AlreadyServed,
    /// No process serves the name.
    #[error("no process serves the channel name")]
    Absent,
    /// The channel's access rule excludes the caller.
    #[error("the channel denies this process")]
    Denied,
    #[error("the operation exceeded {0:?}")]
    Timeout(Duration),
    /// The kernel supplied no usable identity, or both pipes do not lead to the
    /// same process. The connection is closed.
    #[error("peer-not-attested: {0}")]
    PeerNotAttested(String),
    /// The peer ended the connection before the operation was complete.
    #[error("the peer closed the channel")]
    Closed,
    /// The channel takes no byte before the peer reads. The direction stays usable.
    #[error("the channel is full")]
    Full,
    #[error(transparent)]
    NameRefused(#[from] NameRefusal),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    System(#[from] SystemError),
}

/// The process at the other end, as the kernel describes it.
///
/// For a client, user, container and groups come from the connection's own token.
/// The process does not: the kernel recorded the identifier when the pipe was opened,
/// and a client can pass its end to another process and exit, after which the
/// identifier can belong to a new process of the same user and container. So
/// `process_id`, `stamp` and [`Peer::in_unit`] can name a process that did not
/// connect. Admission rests on [`TokenIdentity::container`], with one profile for
/// each run where runs must be told apart.
///
/// The open process handle keeps the identifier from being reused from the
/// attestation on, while the value lives.
#[derive(Debug)]
pub struct Peer {
    pub token: TokenIdentity,
    pub process_id: u32,
    pub stamp: ProcessStamp,
    process: OwnedHandle,
    /// The entry marks of a client's connection. A server shows no token there.
    marks: Option<EntryMarks>,
}

impl Peer {
    /// Whether the peer's process belongs to a unit. Job membership replaces the walk
    /// up the parent chain, which Windows does not keep reliably. The answer narrows an
    /// admission by container and does not replace it, for the reason named at [`Peer`].
    ///
    /// # Errors
    /// The errors of [`Unit::contains`].
    pub fn in_unit(&self, unit: &Unit) -> Result<bool, UnitError> {
        unit.contains(self.process.as_handle())
    }

    /// Whether the client carries any mark of the entry service's branch.
    ///
    /// A mark counts in every state, also when it is switched off or only refuses, so
    /// such a client never passes as the owner. `true` names no loop and does not say
    /// that the entry is in force.
    ///
    /// The marks come from the connection's own token, and the attestation refuses a
    /// client whose process carries other marks. The answer holds for the process that
    /// opened the connection. Another process of the same account can take over an open
    /// pipe end; only a container protects against that.
    ///
    /// Measured on Windows 11 build 26300: a group that only refuses appears as such in the
    /// token of a connection at the identification level. Whether one that is switched off
    /// appears is unmeasured, because an ordinary token has no group that can be switched
    /// off; if the host left it out, the attestation would refuse the client.
    ///
    /// # Errors
    /// `PeerNotAttested` for the peer of [`connect`], because a server shows no token of
    /// its own at the connection; `Identity` with `RoleUnavailable` when no form of the
    /// mark is registered, never `false`.
    pub fn has_entered(&self) -> Result<bool, ChannelError> {
        entered(self.marks.as_ref(), ISSUED_FORM)
    }
}

/// Answer [`Peer::has_entered`] for a registered form.
fn entered(marks: Option<&EntryMarks>, form: Option<MarkForm>) -> Result<bool, ChannelError> {
    let marks = marks.ok_or_else(|| not_attested("a server shows no token at a connection"))?;
    issued(form)?;
    Ok(!marks.is_empty())
}

/// The receiving direction.
#[derive(Debug)]
pub struct Incoming {
    pipe: OwnedHandle,
}

impl Incoming {
    /// Read up to the buffer's length, and at most 32 KiB in one call. Zero means
    /// that the peer closed its [`Outgoing`] after all earlier bytes were read, or that
    /// `buffer` is empty.
    ///
    /// # Errors
    /// `Timeout` when no byte arrives in time, without losing bytes that arrive
    /// later; `Closed` when the server refused this connection; `System`.
    pub fn read(&mut self, buffer: &mut [u8], limit: Duration) -> Result<usize, ChannelError> {
        const OPERATION: &str = "channel::read";
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer.len().min(READ_MAX_BYTES);
        let buffer = &mut buffer[..length];
        let deadline = Deadline::begin(limit)?;
        loop {
            let read = overlapped(
                OPERATION,
                &self.pipe,
                deadline.remaining()?,
                |pipe, state| start_read(pipe, buffer, state),
            );
            match read {
                // A write of no bytes completes a read without ending the stream.
                Ok(Some(0)) if !deadline.remaining()?.is_zero() => {}
                Ok(Some(0) | None) => return Err(ChannelError::Timeout(limit)),
                Ok(Some(count)) => return Ok(count as usize),
                Err(error) if error.code() == Some(ERROR_BROKEN_PIPE) => return Ok(0),
                Err(error) => return Err(ended_or_system(error)),
            }
        }
    }
}

/// The sending direction. Dropping it ends the peer's input; bytes that were
/// written stay readable.
#[derive(Debug)]
pub struct Outgoing {
    pipe: OwnedHandle,
    /// A write ended part-way, so later bytes would follow a gap.
    failed: bool,
}

impl Outgoing {
    /// Write all bytes.
    ///
    /// # Errors
    /// `Closed`, `Timeout` or `System`. The number of bytes that the peer received
    /// is then unknown, and every later write returns `Closed`. Dropping the value
    /// still gives the peer an ordinary end of input, so a protocol that must tell a
    /// complete message from a broken one carries its own length or end mark.
    pub fn write_all(&mut self, bytes: &[u8], limit: Duration) -> Result<(), ChannelError> {
        if self.failed {
            return Err(ChannelError::Closed);
        }
        self.failed = true;
        write_until(&self.pipe, bytes, limit)?;
        self.failed = false;
        Ok(())
    }

    /// Hand over as many leading bytes as the channel takes at once, and return their
    /// number. The call never waits for the peer. The bytes are then in the channel; the
    /// number does not say that the peer read them. No bytes always give `Ok(0)`, which
    /// says nothing about the peer.
    ///
    /// The space comes from the host's report on the pipe. A peer that waits with a read
    /// of the whole buffer makes an empty channel look full; [`Incoming::read`] asks
    /// for less and leaves space.
    ///
    /// Measured on Windows 11 build 26300: the report is readable at the sending ends of a
    /// client and of a server, a waiting read lowers the reported space by its own size, and
    /// a write of the reported space ends at once.
    ///
    /// # Errors
    /// `Full` when the channel takes no byte, without any effect on the direction;
    /// `Closed` when the peer's end is closed or refused, or after a write that ended
    /// part-way; `System`. A write that hangs in spite of the reported space is
    /// withdrawn. It returns `Closed` and uses up the direction, because the number of
    /// bytes that the channel took is unknown.
    pub fn try_write(&mut self, bytes: &[u8]) -> Result<usize, ChannelError> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(ChannelError::Closed);
        }
        let report = pipe_report("channel::try_write", &self.pipe).map_err(ended_or_system)?;
        // A closed peer never frees space, so its state goes before the space.
        if is_closing("channel::try_write", report.NamedPipeState)? {
            return Err(ChannelError::Closed);
        }
        let space = bytes.len().min(report.WriteQuotaAvailable as usize);
        if space == 0 {
            return Err(ChannelError::Full);
        }
        self.write_at_once(&bytes[..space])
    }

    /// Write without waiting. Bytes that do not fit use up the direction.
    fn write_at_once(&mut self, bytes: &[u8]) -> Result<usize, ChannelError> {
        self.failed = true;
        let written = overlapped(
            "channel::try_write",
            &self.pipe,
            Duration::ZERO,
            |pipe, state| start_write(pipe, bytes, state),
        )
        .map_err(ended_or_system)?
        .ok_or(ChannelError::Closed)?;
        self.failed = false;
        Ok(written as usize)
    }

    /// Whether the peer closed its receiving end of this direction completely, so that
    /// nobody can read a further byte. A peer that only stopped sending gives `false`.
    /// The end stays open while any process holds a handle to it. No byte is moved.
    ///
    /// Measured on Windows 11 build 26300 at the sending ends of a client and of a server:
    /// the state changes with the close, also while unread bytes are left.
    ///
    /// # Errors
    /// `Closed` when the server refused this connection; `System` for every other state
    /// and when the state cannot be read. Neither counts as presence.
    pub fn peer_gone(&self) -> Result<bool, ChannelError> {
        const OPERATION: &str = "channel::peer_gone";
        let report = pipe_report(OPERATION, &self.pipe).map_err(ended_or_system)?;
        is_closing(OPERATION, report.NamedPipeState)
    }
}

/// Both directions and the attested peer.
#[derive(Debug)]
pub struct Connection {
    pub incoming: Incoming,
    pub outgoing: Outgoing,
    pub peer: Peer,
}

/// How one of the two pipes is created.
#[derive(Debug)]
struct Direction {
    path: Vec<u16>,
    /// The access rule as SDDL text.
    rule: String,
    open_mode: u32,
}

/// The server's ends of one instance of both pipes.
#[derive(Debug)]
struct Ends {
    to_server: OwnedHandle,
    to_client: OwnedHandle,
}

/// A server of one channel name, and the only one unless a process of the owner's
/// account adds another.
///
/// The access rule keeps listed clients and other accounts from serving the name. It
/// gives the owner's account everything, so any process of that account outside a
/// container can add an instance and receive clients in this server's place.
///
/// One thread at a time accepts: the type is `Send` but not `Sync`.
#[derive(Debug)]
pub struct Listener {
    name: String,
    clients: Vec<Principal>,
    to_server: Direction,
    to_client: Direction,
    /// The free instances. A successor exists before they are handed out, so the
    /// name is served without a gap.
    waiting: RefCell<Ends>,
}

impl Listener {
    /// Wait for one client and attest it before any of its bytes are returned.
    ///
    /// The client's token is read at identification level, and the server's own
    /// identity is restored on every path. A failed attestation or restoration is
    /// an error and never the server's own identity. The client's process must be
    /// readable and carry the same user and container as its connection, because
    /// the process decides [`Peer::in_unit`]; an elevated client of an ordinary
    /// server can fail this check.
    ///
    /// A client that opened one direction has one second for the other, also
    /// beyond `limit`.
    ///
    /// # Errors
    /// `Timeout`, `PeerNotAttested` or `System`. The listener stays usable after
    /// the first two.
    pub fn accept(&self, limit: Duration) -> Result<Connection, ChannelError> {
        let mut waiting = self.waiting.borrow_mut();
        // A client that already closed its sending direction may have left bytes.
        if wait_client(&waiting.to_server, limit)? == Arrival::Pending {
            return Err(ChannelError::Timeout(limit));
        }
        let paired = wait_client(&waiting.to_client, PAIRING_LIMIT)? == Arrival::Connected;
        // The successor appears only now: with it open earlier, two clients could
        // each take one direction of both pairs.
        let successor = create_ends("channel::accept", &self.to_server, &self.to_client, false)?;
        let taken = std::mem::replace(&mut *waiting, successor);
        drop(waiting);
        let attested = if paired {
            attest_client(&taken)
        } else {
            Err(not_attested("the client opened one direction only"))
        };
        match attested {
            Ok(peer) => Ok(Connection {
                incoming: Incoming {
                    pipe: taken.to_server,
                },
                outgoing: Outgoing {
                    pipe: taken.to_client,
                    failed: false,
                },
                peer,
            }),
            Err(error) => {
                // The client then reads a refusal, not an end of input. Closing the
                // handles ends the connection even where this call fails.
                disconnect(&taken.to_server).ok();
                disconnect(&taken.to_client).ok();
                Err(error)
            }
        }
    }

    /// The name that this listener serves.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The principals that can connect besides the owner.
    #[must_use]
    pub fn clients(&self) -> &[Principal] {
        &self.clients
    }
}

/// Serve a name for the owner and the listed clients.
///
/// The name follows [`super::validate_component`] and lives in a host-wide,
/// case-insensitive namespace, so callers include loop and run in it. Listed clients
/// can read and write but cannot create a pipe instance; processes of the owner's
/// account can, as [`Listener`] states. Remote clients are refused.
/// The two pipe paths limit the name to 237 UTF-16 units.
///
/// # Errors
/// `AlreadyServed` when any process holds the first instance; `NameRefused`;
/// `System`.
pub fn listen(name: &str, clients: &[Principal]) -> Result<Listener, ChannelError> {
    const OPERATION: &str = "channel::listen";
    let [server_path, client_path] = pipe_paths(name)?;
    let owner = Principal::current()?;
    let to_server = Direction {
        path: wide(OPERATION, server_path)?,
        rule: access_rule(OPERATION, &owner, clients, CLIENT_SENDS)?,
        open_mode: PIPE_ACCESS_INBOUND,
    };
    let to_client = Direction {
        path: wide(OPERATION, client_path)?,
        rule: access_rule(OPERATION, &owner, clients, CLIENT_RECEIVES)?,
        // The server never reads here. Its report on free space needs the right to read
        // attributes, which the outbound mode does not give; the host then denies the
        // report. The rule gives listed clients no right to write.
        open_mode: PIPE_ACCESS_DUPLEX,
    };
    let ends = create_ends(OPERATION, &to_server, &to_client, true).map_err(|error| {
        // The host reports a taken first instance as a denial, like a missing right.
        let taken = error.code() == Some(ERROR_ACCESS_DENIED)
            && (is_served(&to_server.path) || is_served(&to_client.path));
        if taken {
            ChannelError::AlreadyServed
        } else {
            error.into()
        }
    })?;
    Ok(Listener {
        name: name.to_owned(),
        clients: clients.to_vec(),
        to_server,
        to_client,
        waiting: RefCell::new(ends),
    })
}

/// Connect to the server of a name.
///
/// The client allows identification only, so a false server cannot act for it. The
/// returned peer is the server; the caller compares it with the principal that it
/// expects before sending anything. The server's process must be readable, and its
/// user must own both pipes, so a service under another account is not attested.
///
/// Another process of the server's account can serve the same name and passes this
/// attestation. A client that knows its server from a run record compares
/// [`Peer::process_id`] and [`Peer::stamp`] with it.
///
/// The call can return before the server accepts. A server that then refuses the
/// client shows as `Closed` at the first read or write.
///
/// # Errors
/// `Absent`, `Denied`, `Timeout` when every instance stays taken,
/// `PeerNotAttested`, `NameRefused` or `System`.
pub fn connect(name: &str, limit: Duration) -> Result<Connection, ChannelError> {
    const OPERATION: &str = "channel::connect";
    let [to_server, to_client] = pipe_paths(name)?;
    let deadline = Deadline::begin(limit)?;
    let open = |path: String, access| -> Result<OwnedHandle, ChannelError> {
        let path = wide(OPERATION, path)?;
        open_end(&path, access, SECURITY_IDENTIFICATION, &deadline)
    };
    // The server frees the receiving direction only for the holder of the sending
    // one, so this order keeps two clients apart.
    let outgoing = open(to_server, CLIENT_SENDS)?;
    let incoming = open(to_client, CLIENT_RECEIVES)?;
    let peer = attest_server(&outgoing, &incoming)?;
    Ok(Connection {
        incoming: Incoming { pipe: incoming },
        outgoing: Outgoing {
            pipe: outgoing,
            failed: false,
        },
        peer,
    })
}

/// A time limit over several steps, which does not run while the host sleeps.
struct Deadline {
    start: Duration,
    limit: Duration,
}

impl Deadline {
    fn begin(limit: Duration) -> Result<Self, SystemError> {
        let start = awake_clock()?;
        Ok(Self { start, limit })
    }

    fn remaining(&self) -> Result<Duration, SystemError> {
        let elapsed = awake_clock()?.saturating_sub(self.start);
        Ok(self.limit.saturating_sub(elapsed))
    }
}

/// State of a server's pipe end after waiting for a client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Arrival {
    Connected,
    /// A client connected and closed its end again. Its bytes stay readable.
    Closed,
    Pending,
}

/// The paths of the pipe to the server and the pipe to the client.
fn pipe_paths(name: &str) -> Result<[String; 2], NameRefusal> {
    validate_component(name.as_ref())?;
    let paths = ["to-server", "to-client"].map(|end| format!(r"\\.\pipe\{name}.{end}"));
    if paths
        .iter()
        .any(|path| path.encode_utf16().count() > PIPE_PATH_MAX_UNITS)
    {
        return Err(NameRefusal::TooLong);
    }
    Ok(paths)
}

/// The protected rule of one pipe: everything for the owner, `client_rights` for
/// each client, and nothing for anyone else.
fn access_rule(
    operation: &'static str,
    owner: &Principal,
    clients: &[Principal],
    client_rights: u32,
) -> Result<String, SystemError> {
    let owner = owner.sid().to_text(operation)?;
    let clients = clients
        .iter()
        .map(|client| {
            let client = client.sid().to_text(operation)?;
            Ok(format!("(A;;{client_rights:#x};;;{client})"))
        })
        .collect::<Result<String, SystemError>>()?;
    Ok(format!("O:{owner}D:P(A;;FA;;;{owner}){clients}"))
}

/// Create one instance of both pipes. The pipe to the server comes last because
/// clients open it first.
fn create_ends(
    operation: &'static str,
    to_server: &Direction,
    to_client: &Direction,
    first: bool,
) -> Result<Ends, SystemError> {
    let to_client = create_instance(operation, to_client, first)?;
    let to_server = create_instance(operation, to_server, first)?;
    Ok(Ends {
        to_server,
        to_client,
    })
}

/// Create one pipe instance. With `first`, the call fails if any process already
/// has an instance of the name.
#[allow(unsafe_code)]
fn create_instance(
    operation: &'static str,
    direction: &Direction,
    first: bool,
) -> Result<OwnedHandle, SystemError> {
    let descriptor = SecurityDescriptor::from_sddl(operation, &direction.rule)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: record_size::<SECURITY_ATTRIBUTES>(),
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    // SAFETY: the path is terminated, and the attributes and their descriptor
    // outlive the call.
    let pipe = unsafe {
        CreateNamedPipeW(
            direction.path.as_ptr(),
            direction.open_mode | FILE_FLAG_OVERLAPPED | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &raw const attributes,
        )
    };
    // SAFETY: the call returned a new handle or its failure value.
    unsafe { own_handle(operation, pipe) }
}

/// Whether some process has an instance of the pipe.
fn is_served(path: &[u16]) -> bool {
    !wait_instance(path, Duration::ZERO)
        .is_err_and(|error| error.code() == Some(ERROR_FILE_NOT_FOUND))
}

/// Wait until an instance of a pipe is free. `path` is terminated.
#[allow(unsafe_code)]
fn wait_instance(path: &[u16], limit: Duration) -> Result<(), SystemError> {
    // SAFETY: the path is terminated. Zero would select the server's default time.
    check("channel::wait_instance", unsafe {
        WaitNamedPipeW(path.as_ptr(), wait_millis(limit).max(1))
    })
}

/// Open the client's end of one pipe, waiting for a free instance.
fn open_end(
    path: &[u16],
    access: u32,
    level: u32,
    deadline: &Deadline,
) -> Result<OwnedHandle, ChannelError> {
    loop {
        match open_instance(path, access, level) {
            Ok(pipe) => return Ok(pipe),
            Err(error) => match error.code() {
                Some(ERROR_FILE_NOT_FOUND) => return Err(ChannelError::Absent),
                Some(ERROR_ACCESS_DENIED) => return Err(ChannelError::Denied),
                Some(ERROR_PIPE_BUSY) => {}
                _ => return Err(error.into()),
            },
        }
        let remaining = deadline.remaining()?;
        if remaining.is_zero() {
            return Err(ChannelError::Timeout(deadline.limit));
        }
        if let Err(error) = wait_instance(path, remaining) {
            return Err(match error.code() {
                Some(ERROR_SEM_TIMEOUT) => ChannelError::Timeout(deadline.limit),
                Some(ERROR_FILE_NOT_FOUND) => ChannelError::Absent,
                _ => error.into(),
            });
        }
    }
}

/// Open the client's end of a free instance. `level` bounds what the server can do
/// with the client's identity.
#[allow(unsafe_code)]
fn open_instance(path: &[u16], access: u32, level: u32) -> Result<OwnedHandle, SystemError> {
    // SAFETY: the path is terminated; the optional pointers are null.
    let pipe = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | level,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: the call returned a new handle or its failure value.
    unsafe { own_handle("channel::connect", pipe) }
}

/// Run one overlapped operation and wait for its end. `None` means that the limit
/// passed and the operation was withdrawn before it moved a byte or completed.
///
/// `start` begins the operation with the given state. Whatever it passes to the
/// system stays borrowed until this function returns, and the function returns only
/// after the system has released the state.
#[allow(unsafe_code)]
fn overlapped(
    operation: &'static str,
    pipe: &OwnedHandle,
    limit: Duration,
    start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL,
) -> Result<Option<u32>, SystemError> {
    let pipe = pipe.as_raw_handle();
    let event = create_event(operation)?;
    let mut state = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    let state = &raw mut state;
    let mut failure = None;
    if start(pipe, state) == 0 {
        let error = SystemError::last(operation);
        if error.code() != Some(ERROR_IO_PENDING) {
            return Err(error);
        }
        // SAFETY: the event is open for the whole function.
        let waited = unsafe { WaitForSingleObject(event.as_raw_handle(), wait_millis(limit)) };
        if waited != WAIT_OBJECT_0 {
            if waited != WAIT_TIMEOUT {
                failure = Some(SystemError::last(operation));
            }
            // SAFETY: the state belongs to an operation that was started on this pipe.
            let cancelled = check(operation, unsafe { CancelIoEx(pipe, state) });
            // An operation that completed in the meantime is not found.
            failure = failure.or_else(|| {
                cancelled
                    .err()
                    .filter(|error| error.code() != Some(ERROR_NOT_FOUND))
            });
        }
    }
    let mut moved = 0;
    // SAFETY: the operation was started with this state; waiting for its end keeps
    // the state and the caller's buffer alive as long as the system uses them.
    let ended = check(operation, unsafe {
        GetOverlappedResult(pipe, state, &raw mut moved, 1)
    });
    match ended {
        Ok(()) => Ok(Some(moved)),
        Err(error) if error.code() == Some(ERROR_OPERATION_ABORTED) => {
            failure.map_or(Ok(None), Err)
        }
        Err(error) => Err(error),
    }
}

/// Begin a read. Only [`overlapped`] calls it, which keeps the buffer borrowed.
#[allow(unsafe_code)]
fn start_read(pipe: HANDLE, buffer: &mut [u8], state: *mut OVERLAPPED) -> BOOL {
    let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: the buffer holds at least `length` bytes, and it and the state live
    // until the operation has ended.
    unsafe {
        ReadFile(
            pipe,
            buffer.as_mut_ptr(),
            length,
            std::ptr::null_mut(),
            state,
        )
    }
}

/// Begin a write. Only [`overlapped`] calls it, which keeps the bytes borrowed.
#[allow(unsafe_code)]
fn start_write(pipe: HANDLE, bytes: &[u8], state: *mut OVERLAPPED) -> BOOL {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    // SAFETY: the slice holds at least `length` bytes, and it and the state live
    // until the operation has ended.
    unsafe { WriteFile(pipe, bytes.as_ptr(), length, std::ptr::null_mut(), state) }
}

fn write_until(pipe: &OwnedHandle, bytes: &[u8], limit: Duration) -> Result<(), ChannelError> {
    let deadline = Deadline::begin(limit)?;
    let mut rest = bytes;
    while !rest.is_empty() {
        let written = overlapped(
            "channel::write_all",
            pipe,
            deadline.remaining()?,
            |pipe, state| start_write(pipe, rest, state),
        )
        .map_err(ended_or_system)?
        .ok_or(ChannelError::Timeout(limit))?;
        rest = &rest[written as usize..];
    }
    Ok(())
}

/// Read what the host reports about one pipe end. The handle needs the right to read
/// attributes.
#[allow(unsafe_code)]
fn pipe_report(
    operation: &'static str,
    pipe: &OwnedHandle,
) -> Result<FILE_PIPE_LOCAL_INFORMATION, SystemError> {
    let mut report = FILE_PIPE_LOCAL_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the class fills one record of the given size, and both locations are
    // writable. The call has no asynchronous form: also for an overlapped handle it
    // returns only after the host has finished with them.
    let status = unsafe {
        NtQueryInformationFile(
            pipe.as_raw_handle(),
            &raw mut status_block,
            (&raw mut report).cast(),
            record_size::<FILE_PIPE_LOCAL_INFORMATION>(),
            FilePipeLocalInformation,
        )
    };
    if status < 0 {
        return Err(SystemError::from_ntstatus(operation, status));
    }
    Ok(report)
}

/// Whether the other end of a connected pipe is closed.
fn is_closing(operation: &'static str, state: u32) -> Result<bool, ChannelError> {
    match state {
        FILE_PIPE_CLOSING_STATE => Ok(true),
        FILE_PIPE_CONNECTED_STATE => Ok(false),
        FILE_PIPE_DISCONNECTED_STATE => Err(ChannelError::Closed),
        _ => Err(SystemError::new(
            operation,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the host reported a pipe state that a connection does not have",
            ),
        )
        .into()),
    }
}

/// Separate an ended connection from a failed host.
fn ended_or_system(error: SystemError) -> ChannelError {
    match error.code() {
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) => ChannelError::Closed,
        _ => error.into(),
    }
}

/// Wait for a client on a free instance, or report the client that it has.
#[allow(unsafe_code)]
fn wait_client(pipe: &OwnedHandle, limit: Duration) -> Result<Arrival, SystemError> {
    let connected = overlapped("channel::accept", pipe, limit, |pipe, state| {
        // SAFETY: the pipe is open for overlapped use, and the state lives until the
        // operation has ended.
        unsafe { ConnectNamedPipe(pipe, state) }
    });
    match connected {
        Ok(Some(_)) => Ok(Arrival::Connected),
        Ok(None) => Ok(Arrival::Pending),
        Err(error) => match error.code() {
            Some(ERROR_PIPE_CONNECTED) => Ok(Arrival::Connected),
            Some(ERROR_NO_DATA) => Ok(Arrival::Closed),
            _ => Err(error),
        },
    }
}

/// End a refused connection and discard its bytes.
#[allow(unsafe_code)]
fn disconnect(pipe: &OwnedHandle) -> Result<(), SystemError> {
    // SAFETY: the handle is the open server end of a pipe.
    check("channel::accept", unsafe {
        DisconnectNamedPipe(pipe.as_raw_handle())
    })
}

/// The identities and the entry marks of one token.
#[derive(Debug, Eq, PartialEq)]
struct Carried {
    token: TokenIdentity,
    marks: EntryMarks,
}

impl Carried {
    fn by(token: &OwnedHandle) -> Result<Self, ChannelError> {
        Ok(Self {
            token: TokenIdentity::of_token(token.as_handle())
                .map_err(|error| unreadable(&error))?,
            marks: entry_marks(token.as_handle()).map_err(|error| unreadable(&error))?,
        })
    }
}

/// Require that both connections and the process show one client.
///
/// A client can open its ends so that the host leaves out what is switched off. The
/// process still shows such a mark, and the difference is refused.
fn one_client(
    to_server: &Carried,
    to_client: &Carried,
    process: &Carried,
) -> Result<(), ChannelError> {
    if to_server != to_client {
        return Err(not_attested("the directions carry two identities"));
    }
    if process.token.user != to_server.token.user
        || process.token.container != to_server.token.container
    {
        return Err(not_attested("the process and its connection differ"));
    }
    if process.marks != to_server.marks {
        return Err(not_attested(
            "the process and its connection carry different entry marks",
        ));
    }
    Ok(())
}

/// Attest the client that holds both directions.
fn attest_client(ends: &Ends) -> Result<Peer, ChannelError> {
    let process_id = client_process(&ends.to_server).map_err(|error| unreadable(&error))?;
    if client_process(&ends.to_client).map_err(|error| unreadable(&error))? != process_id {
        return Err(not_attested("two processes hold the directions"));
    }
    let client = client_identity(&ends.to_server)?;
    let to_client = client_identity(&ends.to_client)?;
    let (process, stamp, carried) = open_peer(process_id)?;
    one_client(&client, &to_client, &carried)?;
    // A client that is gone left its identifier free for reuse. The converse does not
    // hold: another process can keep the end open, so this narrows the case and does
    // not exclude it. [`Peer`] states what a caller can rely on.
    if wait_client(&ends.to_client, Duration::ZERO)? != Arrival::Connected {
        return Err(not_attested("the client ended the connection"));
    }
    Ok(Peer {
        token: client.token,
        process_id,
        stamp,
        process,
        marks: Some(client.marks),
    })
}

/// Attest the server that holds both directions.
fn attest_server(outgoing: &OwnedHandle, incoming: &OwnedHandle) -> Result<Peer, ChannelError> {
    let process_id = server_process(outgoing).map_err(|error| unreadable(&error))?;
    if server_process(incoming).map_err(|error| unreadable(&error))? != process_id {
        return Err(not_attested("two processes serve the directions"));
    }
    let (process, stamp, Carried { token, .. }) = open_peer(process_id)?;
    for pipe in [outgoing, incoming] {
        let owner = Principal::owner_of(pipe.as_handle()).map_err(|error| unreadable(&error))?;
        if owner != token.user {
            return Err(not_attested("another account owns the pipe"));
        }
    }
    peek(incoming).map_err(|error| unreadable(&error))?;
    Ok(Peer {
        token,
        process_id,
        stamp,
        process,
        marks: None,
    })
}

/// Hold a process and read what identifies it.
fn open_peer(process_id: u32) -> Result<(OwnedHandle, ProcessStamp, Carried), ChannelError> {
    const OPERATION: &str = "channel::attest";
    let process = open_process(OPERATION, process_id).map_err(|error| unreadable(&error))?;
    let token =
        process_token(OPERATION, process.as_handle()).map_err(|error| unreadable(&error))?;
    let carried = Carried::by(&token)?;
    // The held process keeps its identifier, so this second open reaches it.
    let stamp = match process_identity(process_id) {
        ProcessState::Live(stamp) => stamp,
        ProcessState::Dead => return Err(not_attested("the process has ended")),
        ProcessState::Unknown(reason) => return Err(not_attested(&reason)),
    };
    Ok((process, stamp, carried))
}

fn not_attested(reason: &str) -> ChannelError {
    ChannelError::PeerNotAttested(reason.to_owned())
}

/// Report an identity that the host did not supply, with its cause.
fn unreadable(error: &dyn Error) -> ChannelError {
    ChannelError::PeerNotAttested(detail(error))
}

/// Read the identity that the kernel recorded for a pipe's client.
fn client_identity(pipe: &OwnedHandle) -> Result<Carried, ChannelError> {
    let token = client_token(pipe).map_err(|error| unreadable(&error))?;
    Carried::by(&token)
}

/// Take the client's token on a thread of its own.
///
/// Only that thread ever carries the client's identity. If restoring the server's
/// identity fails, the thread ends and no other code runs under the client's.
fn client_token(pipe: &OwnedHandle) -> Result<OwnedHandle, SystemError> {
    const OPERATION: &str = "channel::attest";
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .spawn_scoped(scope, || {
                impersonate(OPERATION, pipe)?;
                let token = thread_token(OPERATION);
                revert(OPERATION)?;
                token
            })
            .map_err(|error| SystemError::new(OPERATION, error))?
            .join()
            .unwrap_or_else(|_| {
                Err(SystemError::new(
                    OPERATION,
                    io::Error::other("the attesting thread failed"),
                ))
            })
    })
}

/// Give the calling thread the identity of a pipe's client.
#[allow(unsafe_code)]
fn impersonate(operation: &'static str, pipe: &OwnedHandle) -> Result<(), SystemError> {
    // SAFETY: the handle is the open server end of a pipe.
    check(operation, unsafe {
        ImpersonateNamedPipeClient(pipe.as_raw_handle())
    })
}

/// Return the calling thread to the process's own identity.
#[allow(unsafe_code)]
fn revert(operation: &'static str) -> Result<(), SystemError> {
    // SAFETY: the call takes no argument and affects this thread only.
    check(operation, unsafe { RevertToSelf() })
}

/// Open the calling thread's token with the process's own rights. A client at the
/// anonymous level has no token that opens.
#[allow(unsafe_code)]
fn thread_token(operation: &'static str) -> Result<OwnedHandle, SystemError> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the pseudo handle needs no release, and the output is writable.
    check(operation, unsafe {
        OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token)
    })?;
    // SAFETY: the successful call opened the token for this caller.
    unsafe { own_handle(operation, token) }
}

#[allow(unsafe_code)]
fn client_process(pipe: &OwnedHandle) -> Result<u32, SystemError> {
    let mut process_id = 0;
    // SAFETY: the handle is an open pipe end, and the output is writable.
    check("channel::attest", unsafe {
        GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut process_id)
    })?;
    Ok(process_id)
}

#[allow(unsafe_code)]
fn server_process(pipe: &OwnedHandle) -> Result<u32, SystemError> {
    let mut process_id = 0;
    // SAFETY: the handle is an open pipe end, and the output is writable.
    check("channel::attest", unsafe {
        GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut process_id)
    })?;
    Ok(process_id)
}

/// Fail if the other end of a readable pipe is closed and no byte is left.
#[allow(unsafe_code)]
fn peek(pipe: &OwnedHandle) -> Result<(), SystemError> {
    // SAFETY: the handle is an open pipe end; every output is optional and null.
    check("channel::attest", unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Arrival, CLIENT_RECEIVES, CLIENT_SENDS, Carried, ChannelError, Connection, Deadline,
        Direction, ERROR_ACCESS_DENIED, FILE_PIPE_CLOSING_STATE, FILE_PIPE_CONNECTED_STATE,
        FILE_PIPE_DISCONNECTED_STATE, ISSUED_FORM, Incoming, MarkForm, Outgoing, PIPE_BUFFER_BYTES,
        READ_MAX_BYTES, access_rule, check, client_token, connect, create_instance, disconnect,
        entered, is_closing, listen, one_client, open_end, overlapped, own_handle, pipe_paths,
        pipe_report, start_read, start_write, wait_client, wide,
    };
    use crate::platform::NameRefusal;
    use crate::platform::entry_mark::loop_mark;
    use crate::platform::ffi::Sid;
    use crate::platform::identity::{
        EntryMarks, IdentityError, Principal, TokenGroup, TokenIdentity, token_groups,
    };
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _, OwnedHandle};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, ImpersonateLoggedOnUser, SID_AND_ATTRIBUTES, TOKEN_DUPLICATE,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_CREATE_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
        SECURITY_ANONYMOUS, SECURITY_IDENTIFICATION,
    };

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(20);

    /// A name that no other test and no parallel run uses.
    fn unique(label: &str) -> String {
        format!("superloop-test-{}-{label}", std::process::id())
    }

    fn invented(account: u32) -> Principal {
        let text = format!("S-1-5-21-1-2-3-{account}");
        Principal::from_sid(Sid::from_text("probe", &text).expect("invented identity"))
    }

    /// Switches of a group that is mandatory, on by default and on.
    const ON: u32 = 0x7;
    const OFF: u32 = 0;
    const DENY_ONLY: u32 = 0x10;

    /// The client's and the server's side of one new connection.
    fn connected(label: &str) -> (Connection, Connection) {
        let name = unique(label);
        let listener = listen(&name, &[]).expect("server");
        let client = connect(&name, LONG).expect("client");
        let server = listener.accept(LONG).expect("accepted");
        (client, server)
    }

    /// Write until the channel takes nothing more, and return what it took.
    fn fill(outgoing: &mut Outgoing) -> Vec<u8> {
        let large = (0..=250).cycle().take(100 * 1024).collect::<Vec<u8>>();
        let mut taken = Vec::new();
        loop {
            match outgoing.try_write(&large) {
                Ok(count) => {
                    assert!((1..large.len()).contains(&count), "{count}");
                    taken.extend_from_slice(&large[..count]);
                }
                Err(ChannelError::Full) => return taken,
                Err(error) => panic!("{error}"),
            }
        }
    }

    fn read_exactly(incoming: &mut Incoming, count: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        while bytes.len() < count {
            let mut part = vec![0; count - bytes.len()];
            let read = incoming.read(&mut part, LONG).expect("bytes");
            assert!(read > 0, "the stream ended early");
            bytes.extend_from_slice(&part[..read]);
        }
        bytes
    }

    /// The free space that the host reports once a read waits at the other end.
    fn space_beside_a_waiting_read(outgoing: &Outgoing) -> u32 {
        let start = Instant::now();
        loop {
            let report = pipe_report("probe", &outgoing.pipe).expect("report");
            let space = report.WriteQuotaAvailable;
            if space < PIPE_BUFFER_BYTES || start.elapsed() > Duration::from_secs(2) {
                return space;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn carried(account: u32, marks: &[(&str, u32)]) -> Carried {
        let groups = marks
            .iter()
            .map(|(loop_name, attributes)| {
                let owner = "S-1-5-21-1-2-3-1001";
                let mark = loop_mark(MarkForm::K1, owner, loop_name).expect("mark");
                TokenGroup {
                    principal: Principal::from_sid(Sid::from_text("probe", &mark).expect("mark")),
                    attributes: *attributes,
                }
            })
            .collect::<Vec<_>>();
        Carried {
            token: TokenIdentity {
                user: invented(account),
                container: None,
                groups: Vec::new(),
            },
            marks: EntryMarks::among("probe", &groups).expect("marks"),
        }
    }

    /// The switches of one group in a token, or none if the token does not list it.
    fn switches(token: &OwnedHandle, group: &Principal) -> Option<u32> {
        token_groups("probe", token.as_handle())
            .expect("groups")
            .into_iter()
            .find(|listed| listed.principal == *group)
            .map(|listed| listed.attributes)
    }

    /// Give the calling thread a copy of the process's token in which `group` only
    /// refuses. The thread keeps it until it ends.
    #[allow(unsafe_code)]
    fn only_refuse(group: &Sid) {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = std::ptr::null_mut();
        // SAFETY: the pseudo handle needs no release, and the output is writable.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &raw mut token,
            )
        };
        check("probe", opened).expect("own token");
        // SAFETY: the successful call opened the token for this caller.
        let token = unsafe { own_handle("probe", token) }.expect("own token");
        let disabled = SID_AND_ATTRIBUTES {
            Sid: group.as_psid(),
            Attributes: 0,
        };
        let mut copy = std::ptr::null_mut();
        // SAFETY: the list has the one element that the count names, the absent lists
        // have none, and the output is writable.
        let copied = unsafe {
            CreateRestrictedToken(
                token.as_raw_handle(),
                0,
                1,
                &raw const disabled,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &raw mut copy,
            )
        };
        check("probe", copied).expect("copy");
        // SAFETY: the successful call created the token for this caller.
        let copy = unsafe { own_handle("probe", copy) }.expect("copy");
        // SAFETY: the token is open and affects the calling thread only.
        check("probe", unsafe {
            ImpersonateLoggedOnUser(copy.as_raw_handle())
        })
        .expect("thread identity");
    }

    /// ´test:unit:channel-names-stay-one-local-pipe-component´
    #[test]
    fn channel_names_stay_one_local_pipe_component() {
        assert_eq!(
            pipe_paths("loop-run").expect("ordinary name"),
            [
                r"\\.\pipe\loop-run.to-server",
                r"\\.\pipe\loop-run.to-client"
            ]
        );
        assert_eq!(
            pipe_paths(r"..\host\pipe\x"),
            Err(NameRefusal::Character('\\'))
        );
        assert!(pipe_paths(&"a".repeat(237)).is_ok());
        assert_eq!(pipe_paths(&"a".repeat(238)), Err(NameRefusal::TooLong));
    }

    /// ´test:unit:channel-rule-withholds-instance-creation-from-clients´
    #[test]
    fn channel_rule_withholds_instance_creation_from_clients() {
        for rights in [CLIENT_SENDS, CLIENT_RECEIVES] {
            assert_eq!(rights & FILE_CREATE_PIPE_INSTANCE, 0);
        }
        let rule = access_rule("probe", &invented(1001), &[invented(1002)], CLIENT_SENDS);
        assert_eq!(
            rule.expect("rule text"),
            "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;S-1-5-21-1-2-3-1001)\
             (A;;0x120082;;;S-1-5-21-1-2-3-1002)"
        );
    }

    /// ´test:unit:channel-name-has-one-server-at-a-time´
    #[test]
    fn channel_name_has_one_server_at_a_time() {
        let name = unique("single");
        assert!(matches!(connect(&name, SHORT), Err(ChannelError::Absent)));
        let listener = listen(&name, &[]).expect("first server");
        assert_eq!(listener.name(), name);
        assert_eq!(listener.clients(), &[]);
        assert!(matches!(
            listen(&name.to_uppercase(), &[]),
            Err(ChannelError::AlreadyServed)
        ));
        drop(listener);
        listen(&name, &[]).expect("the name is free again");
    }

    /// ´test:unit:channel-half-close-leaves-the-reply-direction-open´
    #[test]
    fn channel_half_close_leaves_the_reply_direction_open() {
        let name = unique("half-close");
        let listener = listen(&name, &[]).expect("server");
        let mut client = connect(&name, LONG).expect("client");
        client.outgoing.write_all(b"request", LONG).expect("sent");
        drop(client.outgoing);

        let mut server = listener.accept(LONG).expect("accepted");
        let mut buffer = [0; 32];
        let count = server.incoming.read(&mut buffer, LONG).expect("request");
        assert_eq!(&buffer[..count], b"request");
        assert_eq!(server.incoming.read(&mut buffer, LONG).expect("end"), 0);
        server.outgoing.write_all(b"reply", LONG).expect("reply");
        drop(server.outgoing);
        let count = client.incoming.read(&mut buffer, LONG).expect("reply");
        assert_eq!(&buffer[..count], b"reply");
        assert_eq!(client.incoming.read(&mut buffer, LONG).expect("end"), 0);

        let own = TokenIdentity::current().expect("own identity");
        for peer in [&server.peer, &client.peer] {
            assert_eq!(peer.process_id, std::process::id());
            assert_eq!(peer.token.user, own.user);
            assert_eq!(peer.token.container, own.container);
        }
        assert_eq!(server.peer.stamp, client.peer.stamp);
    }

    /// ´test:unit:channel-timeouts-keep-later-clients-and-bytes´
    #[test]
    fn channel_timeouts_keep_later_clients_and_bytes() {
        let name = unique("timeout");
        let listener = listen(&name, &[]).expect("server");
        assert!(matches!(
            listener.accept(SHORT),
            Err(ChannelError::Timeout(SHORT))
        ));
        let mut client = connect(&name, LONG).expect("client");
        assert!(matches!(
            connect(&name, SHORT),
            Err(ChannelError::Timeout(SHORT))
        ));
        let mut server = listener.accept(LONG).expect("accepted");
        let mut buffer = [0; 8];
        assert!(matches!(
            server.incoming.read(&mut buffer, SHORT),
            Err(ChannelError::Timeout(SHORT))
        ));
        client.outgoing.write_all(b"late", LONG).expect("sent");
        let count = server.incoming.read(&mut buffer, LONG).expect("late bytes");
        assert_eq!(&buffer[..count], b"late");
        connect(&name, LONG).expect("the successor instance is free");
    }

    /// ´test:unit:channel-empty-write-is-no-end-of-input´
    #[test]
    fn channel_empty_write_is_no_end_of_input() {
        let name = unique("empty-write");
        let listener = listen(&name, &[]).expect("server");
        let client = connect(&name, LONG).expect("client");
        let mut server = listener.accept(LONG).expect("accepted");
        overlapped("probe", &client.outgoing.pipe, LONG, |pipe, state| {
            start_write(pipe, &[], state)
        })
        .expect("empty write");
        assert!(matches!(
            server.incoming.read(&mut [0; 8], SHORT),
            Err(ChannelError::Timeout(SHORT))
        ));
    }

    /// ´test:unit:channel-interrupted-write-ends-the-direction´
    #[test]
    fn channel_interrupted_write_ends_the_direction() {
        let name = unique("write-timeout");
        let listener = listen(&name, &[]).expect("server");
        let mut client = connect(&name, LONG).expect("client");
        let server = listener.accept(LONG).expect("accepted");
        let large = vec![7; 4 * 1024 * 1024];
        assert!(matches!(
            client.outgoing.write_all(&large, SHORT),
            Err(ChannelError::Timeout(SHORT))
        ));
        assert!(matches!(
            client.outgoing.write_all(b"after the gap", LONG),
            Err(ChannelError::Closed)
        ));
        drop(server);
    }

    /// ´test:unit:channel-refuses-half-a-pair-and-stays-usable´
    #[test]
    fn channel_refuses_half_a_pair_and_stays_usable() {
        let name = unique("half-pair");
        let listener = listen(&name, &[]).expect("server");
        let [to_server, _] = pipe_paths(&name).expect("paths");
        let path = wide("probe", to_server).expect("path");
        let deadline = Deadline::begin(LONG).expect("clock");
        let half = open_end(&path, CLIENT_SENDS, SECURITY_IDENTIFICATION, &deadline);
        let half = half.expect("one direction");
        assert!(matches!(
            listener.accept(LONG),
            Err(ChannelError::PeerNotAttested(_))
        ));
        drop(half);
        let client = connect(&name, LONG).expect("client");
        listener.accept(LONG).expect("accepted");
        drop(client);
    }

    /// ´test:unit:channel-refuses-clients-that-withhold-their-identity´
    #[test]
    fn channel_refuses_clients_that_withhold_their_identity() {
        let name = unique("anonymous");
        let listener = listen(&name, &[]).expect("server");
        let deadline = Deadline::begin(LONG).expect("clock");
        let [to_server, to_client] = pipe_paths(&name).expect("paths");
        let ends =
            [(to_server, CLIENT_SENDS), (to_client, CLIENT_RECEIVES)].map(|(path, access)| {
                let path = wide("probe", path).expect("path");
                open_end(&path, access, SECURITY_ANONYMOUS, &deadline).expect("open end")
            });
        assert!(matches!(
            listener.accept(LONG),
            Err(ChannelError::PeerNotAttested(_))
        ));
        drop(ends);
    }

    /// ´test:unit:channel-denies-accounts-that-the-rule-omits´
    #[test]
    fn channel_denies_accounts_that_the_rule_omits() {
        let [path, _] = pipe_paths(&unique("denied")).expect("paths");
        let path = wide("probe", path).expect("path");
        let direction = Direction {
            path,
            rule: "D:P(A;;FA;;;S-1-5-21-1-2-3-1001)".to_owned(),
            open_mode: PIPE_ACCESS_INBOUND,
        };
        let pipe = create_instance("probe", &direction, true).expect("foreign pipe");
        let deadline = Deadline::begin(LONG).expect("clock");
        assert!(matches!(
            open_end(
                &direction.path,
                CLIENT_SENDS,
                SECURITY_IDENTIFICATION,
                &deadline
            ),
            Err(ChannelError::Denied)
        ));
        drop(pipe);
    }

    /// Both senders are covered: the end of a client and the end of a server.
    /// ´test:unit:channel-writes-without-waiting-until-it-is-full´
    #[test]
    fn channel_writes_without_waiting_until_it_is_full() {
        let (mut client, mut server) = connected("try-write");
        for (outgoing, incoming) in [
            (&mut client.outgoing, &mut server.incoming),
            (&mut server.outgoing, &mut client.incoming),
        ] {
            let taken = fill(outgoing);
            assert_eq!(outgoing.try_write(&[]).expect("nothing to write"), 0);
            assert!(!outgoing.peer_gone().expect("state of a full channel"));
            assert_eq!(read_exactly(incoming, taken.len()), taken);
            assert_eq!(outgoing.try_write(b"next").expect("space again"), 4);
            assert_eq!(read_exactly(incoming, 4), b"next");
        }
    }

    /// Why `try_write` exists: the complete write stands still at a full channel.
    /// ´test:unit:channel-complete-write-waits-for-the-reader´
    #[test]
    fn channel_complete_write_waits_for_the_reader() {
        let (mut client, mut server) = connected("write-waits");
        let taken = fill(&mut client.outgoing);
        std::thread::scope(|scope| {
            let (signal, started) = std::sync::mpsc::channel();
            let outgoing = &mut client.outgoing;
            let writer = scope.spawn(move || {
                signal.send(()).expect("signal");
                outgoing.write_all(b"rest", LONG)
            });
            started.recv().expect("the writer runs");
            std::thread::sleep(SHORT);
            assert!(!writer.is_finished());
            let received = read_exactly(&mut server.incoming, taken.len() + 4);
            assert_eq!(received[..taken.len()], taken);
            assert_eq!(&received[taken.len()..], b"rest");
            writer.join().expect("writer").expect("written");
        });
    }

    /// Why the pipe to the client is not an outbound one: the host denies the report there.
    /// ´test:unit:channel-outbound-end-reports-no-space´
    #[test]
    fn channel_outbound_end_reports_no_space() {
        let owner = Principal::current().expect("owner");
        let report = |open_mode| {
            let [_, path] = pipe_paths(&unique("outbound")).expect("paths");
            let direction = Direction {
                path: wide("probe", path).expect("path"),
                rule: access_rule("probe", &owner, &[], CLIENT_RECEIVES).expect("rule"),
                open_mode,
            };
            let server = create_instance("probe", &direction, true).expect("server");
            pipe_report("probe", &server).map(drop)
        };
        let denied = report(PIPE_ACCESS_OUTBOUND).expect_err("outbound end");
        assert_eq!(denied.code(), Some(ERROR_ACCESS_DENIED));
        report(PIPE_ACCESS_DUPLEX).expect("end that is open both ways");
    }

    /// The measurement that `Outgoing::try_write` names, and why `Incoming::read` asks
    /// for half of the buffer: a waiting read of all of it hides an empty channel.
    /// ´test:unit:channel-reader-leaves-space-while-it-waits´
    #[test]
    fn channel_reader_leaves_space_while_it_waits() {
        let (mut client, mut server) = connected("waiting-reader");
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut buffer = vec![0; 1024 * 1024];
                server.incoming.read(&mut buffer, LONG)
            });
            let space = space_beside_a_waiting_read(&client.outgoing);
            // Written before the comparison, so that a failure frees the reader.
            let written = client.outgoing.try_write(b"late");
            assert_eq!(reader.join().expect("reader").expect("bytes"), 4);
            assert_eq!(written.expect("space beside the reader"), 4);
            assert_eq!(space as usize, PIPE_BUFFER_BYTES as usize - READ_MAX_BYTES);
        });
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut buffer = vec![0; PIPE_BUFFER_BYTES as usize];
                overlapped("probe", &server.incoming.pipe, LONG, |pipe, state| {
                    start_read(pipe, &mut buffer, state)
                })
            });
            let space = space_beside_a_waiting_read(&client.outgoing);
            let refused = client.outgoing.try_write(b"late");
            client.outgoing.write_all(b"x", LONG).expect("written");
            reader.join().expect("reader").expect("bytes");
            assert_eq!(space, 0);
            assert!(matches!(refused, Err(ChannelError::Full)));
        });
    }

    /// ´test:unit:channel-hanging-write-uses-up-the-direction´
    #[test]
    fn channel_hanging_write_uses_up_the_direction() {
        let (mut client, server) = connected("hanging-write");
        let large = vec![7; 4 * 1024 * 1024];
        assert!(matches!(
            client.outgoing.write_at_once(&large),
            Err(ChannelError::Closed)
        ));
        assert!(matches!(
            client.outgoing.try_write(b"after the gap"),
            Err(ChannelError::Closed)
        ));
        assert_eq!(client.outgoing.try_write(&[]).expect("nothing to write"), 0);
        assert!(!client.outgoing.peer_gone().expect("the peer is present"));
        drop(server);
    }

    /// ´test:unit:channel-tells-a-departed-peer-from-a-silent-one´
    #[test]
    fn channel_tells_a_departed_peer_from_a_silent_one() {
        let (client, mut server) = connected("departed-client");
        drop(client.outgoing);
        assert_eq!(server.incoming.read(&mut [0; 8], LONG).expect("end"), 0);
        assert!(!server.outgoing.peer_gone().expect("a silent client"));
        // A departed peer never frees space, so a full channel reports the departure.
        fill(&mut server.outgoing);
        drop(client.incoming);
        assert!(server.outgoing.peer_gone().expect("a departed client"));
        assert!(matches!(
            server.outgoing.try_write(b"reply"),
            Err(ChannelError::Closed)
        ));

        let (mut client, server) = connected("departed-server");
        drop(server.outgoing);
        assert!(!client.outgoing.peer_gone().expect("a silent server"));
        fill(&mut client.outgoing);
        drop(server.incoming);
        assert!(client.outgoing.peer_gone().expect("a departed server"));
        assert!(matches!(
            client.outgoing.try_write(b"request"),
            Err(ChannelError::Closed)
        ));
    }

    /// ´test:unit:channel-refusal-is-no-ordinary-departure´
    #[test]
    fn channel_refusal_is_no_ordinary_departure() {
        let (mut client, server) = connected("refused");
        disconnect(&server.incoming.pipe).expect("refused");
        assert!(matches!(
            client.outgoing.peer_gone(),
            Err(ChannelError::Closed)
        ));
        assert!(matches!(
            client.outgoing.try_write(b"request"),
            Err(ChannelError::Closed)
        ));
        assert!(matches!(
            is_closing("probe", FILE_PIPE_CLOSING_STATE),
            Ok(true)
        ));
        assert!(matches!(
            is_closing("probe", FILE_PIPE_CONNECTED_STATE),
            Ok(false)
        ));
        assert!(matches!(
            is_closing("probe", FILE_PIPE_DISCONNECTED_STATE),
            Err(ChannelError::Closed)
        ));
        // The listening state and a value that no state has.
        for state in [2, 0] {
            assert!(matches!(
                is_closing("probe", state),
                Err(ChannelError::System(_))
            ));
        }
    }

    /// Every pair differs in its marks only, so a comparison of user and container alone
    /// would attest it.
    /// ´test:unit:channel-refuses-clients-with-differing-entry-marks´
    #[test]
    fn channel_refuses_clients_with_differing_entry_marks() {
        let refused = |to_server: &Carried, to_client: &Carried, process: &Carried| {
            matches!(
                one_client(to_server, to_client, process),
                Err(ChannelError::PeerNotAttested(_))
            )
        };
        let states: [&[(&str, u32)]; 5] = [
            &[],
            &[("alpha", ON)],
            &[("alpha", OFF)],
            &[("alpha", DENY_ONLY)],
            &[("beta", ON)],
        ];
        for (index, state) in states.iter().enumerate() {
            let client = carried(1001, state);
            one_client(&client, &client, &carried(1001, state)).expect("one client");
            assert!(refused(&client, &client, &carried(1002, state)));
            for (_, other) in states.iter().enumerate().filter(|(at, _)| *at != index) {
                let other = carried(1001, other);
                assert_eq!(client.token.user, other.token.user);
                assert_eq!(client.token.container, other.token.container);
                assert!(refused(&client, &client, &other));
                assert!(refused(&client, &other, &client));
            }
        }
    }

    /// ´test:unit:channel-entry-counts-marks-in-every-state´
    #[test]
    fn channel_entry_counts_marks_in_every_state() {
        let none = carried(1001, &[]).marks;
        assert!(matches!(
            entered(Some(&none), Some(MarkForm::K1)),
            Ok(false)
        ));
        for attributes in [ON, OFF, DENY_ONLY] {
            let marks = carried(1001, &[("alpha", attributes)]).marks;
            // The registered form does not decide whether a mark counts.
            for form in [MarkForm::K1, MarkForm::K2, MarkForm::K3] {
                assert!(matches!(entered(Some(&marks), Some(form)), Ok(true)));
            }
            assert!(matches!(
                entered(Some(&marks), None),
                Err(ChannelError::Identity(IdentityError::RoleUnavailable(
                    "loop"
                )))
            ));
        }
        assert!(matches!(
            entered(Some(&none), None),
            Err(ChannelError::Identity(IdentityError::RoleUnavailable(
                "loop"
            )))
        ));
        assert!(matches!(
            entered(None, Some(MarkForm::K1)),
            Err(ChannelError::PeerNotAttested(_))
        ));
    }

    /// The test program runs without an entry, whether or not a form is registered.
    /// ´test:unit:channel-entry-is-answered-for-clients-only´
    #[test]
    fn channel_entry_is_answered_for_clients_only() {
        let (client, server) = connected("entry");
        match server.peer.has_entered() {
            Ok(entered) => assert!(ISSUED_FORM.is_some() && !entered),
            Err(ChannelError::Identity(IdentityError::RoleUnavailable("loop"))) => {
                assert!(ISSUED_FORM.is_none());
            }
            Err(error) => panic!("{error}"),
        }
        assert!(matches!(
            client.peer.has_entered(),
            Err(ChannelError::PeerNotAttested(_))
        ));
    }

    /// The measurement that `Peer::has_entered` names, for a group that only refuses. The
    /// users group stands in for a mark, which no ordinary token carries.
    /// ´test:unit:channel-connection-shows-groups-that-only-refuse´
    #[test]
    fn channel_connection_shows_groups_that_only_refuse() {
        let users = || Sid::from_text("probe", "S-1-5-32-545").expect("users group");
        let listed = Principal::from_sid(users());
        let [path, _] = pipe_paths(&unique("refusing-group")).expect("paths");
        let owner = Principal::current().expect("owner");
        let direction = Direction {
            path: wide("probe", path).expect("path"),
            rule: access_rule("probe", &owner, &[], CLIENT_SENDS).expect("rule"),
            open_mode: PIPE_ACCESS_INBOUND,
        };
        let shown = |refusing: bool| {
            // A new instance listens at once; one that was disconnected does not.
            let server = create_instance("probe", &direction, true).expect("server");
            // The thread's identity ends with the thread.
            let client = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        if refusing {
                            only_refuse(&users());
                        }
                        let deadline = Deadline::begin(LONG).expect("clock");
                        let path = &direction.path;
                        open_end(path, CLIENT_SENDS, SECURITY_IDENTIFICATION, &deadline)
                    })
                    .join()
                    .expect("client thread")
                    .expect("client")
            });
            assert_eq!(
                wait_client(&server, LONG).expect("client"),
                Arrival::Connected
            );
            let token = client_token(&server).expect("connection token");
            drop(client);
            switches(&token, &listed).expect("the group is listed")
        };
        assert_eq!(shown(false) & (ON | DENY_ONLY), ON);
        assert_eq!(shown(true) & (0x4 | DENY_ONLY), DENY_ONLY);
    }
}
