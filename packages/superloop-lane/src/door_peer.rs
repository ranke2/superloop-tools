//! One connection of the door and the peer that the host attests at its other end.
//!
//! Every operation names its time limit; none waits without one. Clones share the
//! connection, so that one thread can read while another writes. One thread at a time
//! uses a direction: a second one can wait beyond its own limit.

use std::io;
#[cfg(unix)]
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(windows)]
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(windows)]
use superloop_cli_common::platform::channel::{ChannelError, Connection, Incoming, Outgoing, Peer};

use crate::held::OwnerId;

/// A connected socket.
#[cfg(unix)]
#[derive(Debug)]
pub struct PeerStream {
    stream: UnixStream,
}

/// The two directions of an attested channel.
#[cfg(windows)]
#[derive(Debug)]
pub struct PeerStream {
    incoming: Arc<Mutex<Incoming>>,
    /// Absent once this end finished sending.
    outgoing: Arc<Mutex<Option<Outgoing>>>,
    peer: Arc<Peer>,
}

#[cfg(unix)]
impl From<UnixStream> for PeerStream {
    fn from(stream: UnixStream) -> Self {
        Self { stream }
    }
}

#[cfg(windows)]
impl From<Connection> for PeerStream {
    fn from(connection: Connection) -> Self {
        Self {
            incoming: Arc::new(Mutex::new(connection.incoming)),
            outgoing: Arc::new(Mutex::new(Some(connection.outgoing))),
            peer: Arc::new(connection.peer),
        }
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "door peer deadline")
}

/// The rest of a time limit. A socket refuses zero as a limit, so the shortest one
/// stands for it.
#[cfg(unix)]
fn time_left(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_micros(1))
}

#[cfg(unix)]
impl PeerStream {
    /// Share the connection with another thread.
    ///
    /// # Errors
    ///
    /// Reports a failed duplication.
    pub fn try_clone(&self) -> io::Result<Self> {
        self.stream.try_clone().map(Self::from)
    }

    /// The user number that the kernel recorded for the peer.
    ///
    /// # Errors
    ///
    /// Reports a socket without peer credentials.
    pub fn peer(&self) -> io::Result<OwnerId> {
        crate::door::peer_uid(&self.stream)
    }

    /// Read what has arrived, at most the buffer's length. Zero means that the peer
    /// finished sending. A limit of zero takes only what is there.
    ///
    /// # Errors
    ///
    /// `TimedOut` when nothing arrives in time; later bytes stay readable.
    pub fn read(&self, buffer: &mut [u8], limit: Duration) -> io::Result<usize> {
        let deadline = Instant::now() + limit;
        loop {
            self.stream.set_read_timeout(Some(time_left(deadline)))?;
            match (&self.stream).read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(timed_out());
                }
                result => return result,
            }
        }
    }

    /// Write all bytes.
    ///
    /// # Errors
    ///
    /// `TimedOut`, or the socket's error. The number of delivered bytes is then
    /// unknown and the connection serves no further message.
    pub fn write_all(&self, mut bytes: &[u8], limit: Duration) -> io::Result<()> {
        let deadline = Instant::now() + limit;
        while !bytes.is_empty() {
            self.stream.set_write_timeout(Some(time_left(deadline)))?;
            match (&self.stream).write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(timed_out());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Hand over as many bytes as the connection takes without waiting.
    ///
    /// # Errors
    ///
    /// `WouldBlock` when it takes none; the socket's error otherwise.
    #[allow(unsafe_code)]
    pub fn try_write(&self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: the live socket and borrowed bytes remain valid for send.
        let sent = unsafe {
            libc::send(
                std::os::fd::AsRawFd::as_raw_fd(&self.stream),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        usize::try_from(sent).map_err(|_| io::Error::last_os_error())
    }

    /// Finish sending. The peer reads all earlier bytes and then the end; the other
    /// direction stays open.
    ///
    /// # Errors
    ///
    /// Reports a failed shutdown.
    pub fn shutdown_write(&self) -> io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Write)
    }

    /// Whether the peer left entirely. A peer that only finished sending did not.
    ///
    /// # Errors
    ///
    /// Reports a failed poll.
    pub fn disconnected(&self) -> io::Result<bool> {
        crate::door::peer_disconnected(&self.stream)
    }
}

/// Keep apart what callers tell apart; everything else is one kind.
#[cfg(windows)]
fn channel_error(error: ChannelError) -> io::Error {
    match error {
        ChannelError::Timeout(_) => timed_out(),
        ChannelError::Full => io::Error::new(io::ErrorKind::WouldBlock, error),
        ChannelError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, error),
        error => crate::held::host_error(error),
    }
}

#[cfg(windows)]
fn unsupported(property: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        crate::host_refusal::refused("door-service", property),
    )
}

#[cfg(windows)]
const PEER_END: &str = "a channel whose own output is open to show the end of its peer";

#[cfg(windows)]
impl PeerStream {
    /// Share the connection with another thread.
    ///
    /// # Errors
    ///
    /// Never fails on Windows.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            incoming: Arc::clone(&self.incoming),
            outgoing: Arc::clone(&self.outgoing),
            peer: Arc::clone(&self.peer),
        })
    }

    /// The identity that the connection's own token proved: the container of a worker,
    /// or the account of a process outside every container. A container acts with its
    /// owner's account and never passes for its owner here.
    ///
    /// A process that entered a loop does pass for its owner: it keeps the account and
    /// carries the loop's marker only as a further group, where Linux gives it a user
    /// number of its own. A caller that admits the owner first refuses such a marker
    /// among the groups of [`PeerStream::attested`].
    ///
    /// # Errors
    ///
    /// Never fails on Windows, because an unattested peer has no connection.
    pub fn peer(&self) -> io::Result<OwnerId> {
        let token = &self.peer.token;
        Ok(token.container.as_ref().unwrap_or(&token.user).clone())
    }

    /// Everything that the host attested about the peer: its whole token, groups
    /// included, and its process within the limits that [`Peer`] names.
    #[must_use]
    pub fn attested(&self) -> &Peer {
        &self.peer
    }

    /// Read what has arrived, at most the buffer's length. Zero means that the peer
    /// finished sending. A limit of zero takes only what is there.
    ///
    /// # Errors
    ///
    /// `TimedOut` when nothing arrives in time; later bytes stay readable.
    pub fn read(&self, buffer: &mut [u8], limit: Duration) -> io::Result<usize> {
        self.incoming
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .read(buffer, limit)
            .map_err(channel_error)
    }

    /// Write all bytes.
    ///
    /// # Errors
    ///
    /// `TimedOut`, or `BrokenPipe` for a closed channel and after the end of sending.
    /// The number of delivered bytes is then unknown, and every later write fails.
    pub fn write_all(&self, bytes: &[u8], limit: Duration) -> io::Result<()> {
        self.outgoing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .write_all(bytes, limit)
            .map_err(channel_error)
    }

    /// Hand over as many leading bytes as the channel takes at once, and return their
    /// number. Never waits, neither for the peer nor for a write in another thread.
    ///
    /// # Errors
    ///
    /// `WouldBlock` without any effect when the channel takes no byte or another thread
    /// writes; `BrokenPipe` for a closed channel and after the end of sending.
    pub fn try_write(&self, bytes: &[u8]) -> io::Result<usize> {
        let mut outgoing = match self.outgoing.try_lock() {
            Ok(outgoing) => outgoing,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(io::ErrorKind::WouldBlock.into()),
        };
        outgoing
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .try_write(bytes)
            .map_err(channel_error)
    }

    /// Finish sending. The peer reads all earlier bytes and then the end; the other
    /// direction stays open. A write in another thread ends first, within its limit.
    ///
    /// # Errors
    ///
    /// Never fails on Windows.
    pub fn shutdown_write(&self) -> io::Result<()> {
        self.outgoing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        Ok(())
    }

    /// Finish sending unless a write in another thread is under way, and never wait for
    /// one. Returns whether sending ended.
    #[must_use]
    pub fn shutdown_idle_write(&self) -> bool {
        let mut outgoing = match self.outgoing.try_lock() {
            Ok(outgoing) => outgoing,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return false,
        };
        outgoing.take();
        true
    }

    /// Whether the peer closed the connection entirely. The end of the peer's input is no
    /// departure. A write in another thread ends first: within its limit, or at once when
    /// the peer leaves.
    ///
    /// # Errors
    ///
    /// `Unsupported` as a named refusal once this side finished sending, because only that
    /// direction shows the peer; the host's error otherwise. Neither counts as presence.
    pub fn disconnected(&self) -> io::Result<bool> {
        self.outgoing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .ok_or_else(|| unsupported(PEER_END))?
            .peer_gone()
            .map_err(channel_error)
    }
}

#[cfg(test)]
mod tests {
    use super::PeerStream;
    use std::io;
    use std::time::Duration;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(20);

    #[cfg(unix)]
    fn pair(_label: &str) -> (PeerStream, PeerStream) {
        let (client, server) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        (client.into(), server.into())
    }

    #[cfg(windows)]
    fn pair(label: &str) -> (PeerStream, PeerStream) {
        use superloop_cli_common::platform::channel::{connect, listen};
        let name = format!("superloop-lane-test-{}-{label}", std::process::id());
        let listener = listen(&name, &[]).expect("listener");
        let client = connect(&name, LONG).expect("client");
        let server = listener.accept(LONG).expect("server");
        (client.into(), server.into())
    }

    fn read(stream: &PeerStream, length: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut buffer = [0; 32];
        while bytes.len() < length {
            let count = stream.read(&mut buffer, LONG).expect("bytes");
            assert_ne!(count, 0, "early end of input");
            bytes.extend_from_slice(&buffer[..count]);
        }
        bytes
    }

    /// ´test:unit:door-peer-half-close-leaves-the-reply-open´
    #[test]
    fn door_peer_half_close_leaves_the_reply_open() {
        let (client, server) = pair("half-close");
        client.write_all(b"request", LONG).expect("request");
        client.shutdown_write().expect("end of request");
        assert_eq!(
            client
                .write_all(b"late", LONG)
                .expect_err("write after the end")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(read(&server, 7), b"request");
        assert_eq!(server.read(&mut [0; 8], LONG).expect("end of input"), 0);
        server.write_all(b"reply", LONG).expect("reply");
        assert_eq!(read(&client, 5), b"reply");
    }

    /// ´test:unit:door-peer-read-deadline-keeps-later-bytes´
    #[test]
    fn door_peer_read_deadline_keeps_later_bytes() {
        let (client, server) = pair("deadline");
        for limit in [Duration::ZERO, SHORT] {
            assert_eq!(
                server
                    .read(&mut [0; 8], limit)
                    .expect_err("silent peer")
                    .kind(),
                io::ErrorKind::TimedOut
            );
        }
        client.write_all(b"late", LONG).expect("late bytes");
        assert_eq!(read(&server, 4), b"late");
    }

    /// Nobody reads, so only the limit can end the write.
    ///
    /// ´test:unit:door-peer-write-deadline-ends-a-blocked-write´
    #[test]
    fn door_peer_write_deadline_ends_a_blocked_write() {
        let (client, _server) = pair("blocked-write");
        assert_eq!(
            client
                .write_all(&vec![7; 4 * 1024 * 1024], SHORT)
                .expect_err("nobody reads")
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// ´test:unit:windows-door-peer-idle-end-never-waits-for-a-write´
    #[cfg(windows)]
    #[test]
    fn windows_door_peer_idle_end_never_waits_for_a_write() {
        let (client, server) = pair("idle-end");
        let writer = client.try_clone().expect("clone");
        std::thread::scope(|scope| {
            let stuck = scope.spawn(move || writer.write_all(&vec![7; 4 * 1024 * 1024], LONG));
            // The first bytes show that the write holds its direction.
            assert_ne!(server.read(&mut [0; 1], LONG).expect("first byte"), 0);
            assert!(!client.shutdown_idle_write());
            drop(server);
            stuck.join().expect("writer").expect_err("departed peer");
        });
        let (client, server) = pair("idle-end-free");
        assert!(client.shutdown_idle_write());
        assert_eq!(server.read(&mut [0; 1], LONG).expect("end of input"), 0);
    }

    /// ´test:unit:door-peer-clones-share-one-connection´
    #[test]
    fn door_peer_clones_share_one_connection() {
        let (client, server) = pair("clones");
        let reader = server.try_clone().expect("clone");
        std::thread::scope(|scope| {
            let request = scope.spawn(|| read(&reader, 7));
            // A reader that waits does not hold up the other direction.
            server.write_all(b"reply", LONG).expect("reply");
            assert_eq!(read(&client, 5), b"reply");
            client.write_all(b"request", LONG).expect("request");
            assert_eq!(request.join().expect("reader"), b"request");
        });
        reader.shutdown_write().expect("end through the clone");
        server
            .write_all(b"late", LONG)
            .expect_err("both stand for one direction");
    }

    /// ´test:unit:door-peer-is-the-attested-account´
    #[test]
    fn door_peer_is_the_attested_account() {
        let (client, server) = pair("identity");
        let owner = crate::held::current_owner().expect("own identity");
        for stream in [&client, &server] {
            assert_eq!(stream.peer().expect("attested peer"), owner);
        }
    }

    /// The groups tell an entered process from its owner, so none may be lost.
    ///
    /// ´test:unit:windows-door-peer-keeps-the-whole-attestation´
    #[cfg(windows)]
    #[test]
    fn windows_door_peer_keeps_the_whole_attestation() {
        use superloop_cli_common::platform::identity::TokenIdentity;
        let (client, server) = pair("attestation");
        let own = TokenIdentity::current().expect("own token");
        own.groups.first().expect("own groups");
        for stream in [&client, &server.try_clone().expect("clone")] {
            let peer = stream.attested();
            assert_eq!(peer.process_id, std::process::id());
            assert_eq!(peer.token.user, own.user);
            assert_eq!(peer.token.container, own.container);
            for group in &own.groups {
                assert!(peer.token.groups.contains(group));
            }
        }
    }

    /// ´test:unit:door-peer-socket-shows-room-and-departure´
    #[test]
    fn door_peer_socket_shows_room_and_departure() {
        let (client, server) = pair("departure");
        assert_eq!(server.try_write(b"part").expect("room"), 4);
        let chunk = vec![7; 64 * 1024];
        let full = loop {
            if let Err(error) = server.try_write(&chunk) {
                break error;
            }
        };
        assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
        client.shutdown_write().expect("end of input");
        assert!(!server.disconnected().expect("half-closed peer"));
        drop(client);
        assert!(server.disconnected().expect("departed peer"));
    }

    /// The reader compares every byte, so a count that differs from what the channel took
    /// would show as a gap or a repetition.
    ///
    /// ´test:unit:windows-door-peer-partial-writes-keep-every-byte´
    #[cfg(windows)]
    #[test]
    fn windows_door_peer_partial_writes_keep_every_byte() {
        let (client, server) = pair("partial");
        let sent = (0..256 * 1024_u32)
            .map(|place| (place % 251) as u8)
            .collect::<Vec<_>>();
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| read(&client, sent.len()));
            let until = std::time::Instant::now() + LONG;
            let mut left = sent.as_slice();
            while !left.is_empty() {
                assert!(std::time::Instant::now() < until, "the channel stays full");
                match server.try_write(left) {
                    Ok(count) => left = &left[count..],
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("{error}"),
                }
            }
            assert!(reader.join().expect("reader") == sent);
        });
    }

    /// ´test:unit:windows-door-peer-partial-write-never-waits-for-another-thread´
    #[cfg(windows)]
    #[test]
    fn windows_door_peer_partial_write_never_waits_for_another_thread() {
        let (client, server) = pair("busy-direction");
        let writer = client.try_clone().expect("clone");
        std::thread::scope(|scope| {
            let stuck = scope.spawn(move || writer.write_all(&vec![7; 4 * 1024 * 1024], LONG));
            assert_ne!(server.read(&mut [0; 1], LONG).expect("first byte"), 0);
            let busy = client.try_write(b"late").expect_err("write under way");
            assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
            drop(server);
            stuck.join().expect("writer").expect_err("departed peer");
        });
        assert!(client.disconnected().expect("departed peer"));
        let closed = client.try_write(b"late").expect_err("departed peer");
        assert_eq!(closed.kind(), io::ErrorKind::BrokenPipe);
    }

    /// The peer is present here. A guessed presence would answer `false`.
    ///
    /// ´test:unit:windows-door-peer-refuses-to-judge-after-its-own-end´
    #[cfg(windows)]
    #[test]
    fn windows_door_peer_refuses_to_judge_after_its_own_end() {
        let (_client, server) = pair("own-end");
        assert!(!server.disconnected().expect("present peer"));
        server.shutdown_write().expect("end of output");
        let error = server.disconnected().expect_err("no direction shows it");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            format!(
                "host-unsupported: door-service requires {}",
                super::PEER_END
            )
        );
        let closed = server.try_write(b"late").expect_err("after the end");
        assert_eq!(closed.kind(), io::ErrorKind::BrokenPipe);
    }
}
