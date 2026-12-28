//! One acceptance anchor and first stop for a request, distinct from cleanup time.

use std::io;
#[cfg(unix)]
use std::os::unix::net::UnixStream as Peer;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::door_peer::PeerStream as Peer;

pub(super) trait Clock: Send + Sync {
    fn now(&self) -> io::Result<Duration>;
}

/// Time since the host's start, sleep included.
struct BootClock;

#[cfg(unix)]
impl Clock for BootClock {
    fn now(&self) -> io::Result<Duration> {
        let value = nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME)
            .map_err(io::Error::other)?;
        Ok(Duration::new(
            u64::try_from(value.tv_sec()).map_err(io::Error::other)?,
            u32::try_from(value.tv_nsec()).map_err(io::Error::other)?,
        ))
    }
}

/// The interrupt time counts standby and hibernation. It advances with the timer tick,
/// so a deadline can be seen one tick late.
#[cfg(windows)]
impl Clock for BootClock {
    fn now(&self) -> io::Result<Duration> {
        superloop_cli_common::platform::clock::clock_with_sleep().map_err(crate::held::host_error)
    }
}

pub(super) struct Start {
    pub(super) awake: Instant,
    boot: Duration,
    clock: Arc<dyn Clock>,
}

impl Start {
    pub(super) fn now() -> io::Result<Self> {
        Self::at(Instant::now())
    }

    // Exercises already supply their acceptance instant. The service captures
    // both clocks at accept, before handing the connection to its thread.
    pub(super) fn at(awake: Instant) -> io::Result<Self> {
        let clock: Arc<dyn Clock> = Arc::new(BootClock);
        let boot = clock.now()?.saturating_sub(awake.elapsed());
        Ok(Self { awake, boot, clock })
    }

    pub(super) fn elapsed(&self) -> io::Result<Duration> {
        Ok(self.clock.now()?.saturating_sub(self.boot))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cause {
    Deadline,
    Disconnect,
    ObservationFailure,
    ChildExit,
    Refusal,
    Transport,
    HandlerFailure,
}

impl Cause {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::Disconnect => "disconnect",
            Self::ObservationFailure => "observation-failure",
            Self::ChildExit => "child-exit",
            Self::Refusal => "refusal",
            Self::Transport => "transport",
            Self::HandlerFailure => "handler-failure",
        }
    }

    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::Deadline => "door-request-deadline",
            Self::Disconnect => "door-disconnect-refusal",
            Self::ObservationFailure => "door-stop-observation-refusal",
            Self::ChildExit => "door-complete",
            Self::Refusal => "door-request-refusal",
            Self::Transport => "door-transport-refusal",
            Self::HandlerFailure => "door-handler-ended",
        }
    }

    pub(super) fn for_reply(reason: &str) -> Self {
        match reason {
            "door-complete" => Self::ChildExit,
            "door-deadline-refusal" | "door-request-deadline" => Self::Deadline,
            "door-disconnect-refusal" => Self::Disconnect,
            "door-stop-observation-refusal" => Self::ObservationFailure,
            "door-transport-refusal" | "door-output-refusal" | "door-compute-io-refusal" => {
                Self::Transport
            }
            "door-handler-ended" => Self::HandlerFailure,
            _ => Self::Refusal,
        }
    }
}

/// All runtime ending causes pass through this cell; later evidence cannot replace one.
#[derive(Default)]
pub(super) struct FirstCause(Mutex<Option<Cause>>);

impl FirstCause {
    pub(super) fn select(&self, cause: Cause) -> Cause {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(cause)
    }

    pub(super) fn get(&self) -> Option<Cause> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether the peer closed the connection entirely.
#[cfg(unix)]
fn departed(peer: &Peer) -> io::Result<bool> {
    super::peer_disconnected(peer)
}

/// Whether the peer closed the connection entirely. Once this side finished sending, the
/// channel does not show it and refuses by name, so the request stops as unobservable.
#[cfg(windows)]
fn departed(peer: &Peer) -> io::Result<bool> {
    peer.disconnected()
}

/// End this side's output and leave the input open.
#[cfg(unix)]
pub(super) fn end_output(peer: &Peer) -> io::Result<()> {
    peer.shutdown(std::net::Shutdown::Write)
}

/// End this side's output and leave the input open. A write in another thread ends
/// first, within its own limit.
#[cfg(windows)]
pub(super) fn end_output(peer: &Peer) -> io::Result<()> {
    peer.shutdown_write()
}

pub(super) struct Lifetime {
    start: Start,
    peer: Peer,
    full_close: bool,
    finished: AtomicBool,
}

impl Lifetime {
    pub(super) fn new(start: Start, peer: &Peer, full_close: bool) -> io::Result<Self> {
        Ok(Self {
            start,
            peer: peer.try_clone()?,
            full_close,
            finished: AtomicBool::new(false),
        })
    }

    pub(super) fn elapsed(&self) -> io::Result<Duration> {
        self.start.elapsed()
    }

    pub(super) fn remaining(&self, base: Instant, credit: Duration) -> io::Result<Duration> {
        let elapsed = self.start.elapsed()?;
        Ok(base
            .saturating_duration_since(self.start.awake)
            .saturating_add(credit)
            .saturating_sub(elapsed))
    }

    pub(super) fn poll(&self, base: Instant, credit: Duration) -> Option<Cause> {
        if self.finished.load(Ordering::Acquire) {
            return None;
        }
        match self.remaining(base, credit) {
            Err(_) => Some(Cause::ObservationFailure),
            Ok(left) if left.is_zero() => Some(Cause::Deadline),
            Ok(_) if self.full_close => match departed(&self.peer) {
                Ok(true) => Some(Cause::Disconnect),
                Ok(false) => None,
                Err(_) => Some(Cause::ObservationFailure),
            },
            Ok(_) => None,
        }
    }

    pub(super) fn finish(&self) {
        self.finished.store(true, Ordering::Release);
    }

    pub(super) fn close_output(&self) {
        let _closed = end_output(&self.peer);
    }

    pub(super) fn finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}

#[cfg(test)]
pub(super) struct TestClock(std::sync::atomic::AtomicU64);

#[cfg(test)]
impl TestClock {
    pub(super) fn advance(&self, millis: u64) {
        self.0.fetch_add(millis, Ordering::SeqCst);
    }
}

#[cfg(test)]
impl Clock for TestClock {
    fn now(&self) -> io::Result<Duration> {
        Ok(Duration::from_millis(self.0.load(Ordering::SeqCst)))
    }
}

#[cfg(test)]
impl Start {
    pub(super) fn controlled(awake: Instant) -> (Self, Arc<TestClock>) {
        let clock = Arc::new(TestClock(std::sync::atomic::AtomicU64::new(0)));
        (
            Self {
                awake,
                boot: Duration::ZERO,
                clock: clock.clone(),
            },
            clock,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;

    /// ´test:unit:door-first-cause-never-replaces-an-observation´
    #[test]
    fn door_first_cause_never_replaces_an_observation() {
        for first in [
            Cause::Deadline,
            Cause::Disconnect,
            Cause::ChildExit,
            Cause::Refusal,
            Cause::Transport,
            Cause::HandlerFailure,
            Cause::ObservationFailure,
        ] {
            let cell = FirstCause::default();
            assert_eq!(cell.select(first), first);
            for later in [
                Cause::Deadline,
                Cause::Disconnect,
                Cause::Transport,
                Cause::HandlerFailure,
            ] {
                assert_eq!(
                    cell.select(later),
                    first,
                    "first {first:?}, later {later:?}"
                );
                assert_eq!(cell.get(), Some(first));
            }
        }
    }

    /// ´test:unit:door-boottime-expiry-keeps-awake-credit-capped´
    #[cfg(unix)]
    #[test]
    fn door_boottime_expiry_keeps_awake_credit_capped() {
        let (peer, server) = UnixStream::pair().expect("pair");
        let awake = Instant::now();
        let (start, clock) = Start::controlled(awake);
        let wait = crate::door::RequestWait::new(&server)
            .expect("wait")
            .with_lifetime(start, true, &server)
            .expect("lifetime");
        let end = awake + Duration::from_secs(30);
        wait.credit(Duration::from_secs(200));
        assert_eq!(wait.elapsed(), Duration::from_secs(120));
        let life = wait.lifetime.as_ref().expect("life");
        clock.advance(149_999);
        assert_eq!(
            life.remaining(end, wait.elapsed()).expect("remaining"),
            Duration::from_millis(1)
        );
        assert_eq!(wait.stop(end), None);
        clock.advance(1);
        assert_eq!(wait.stop(end), Some(Cause::Deadline));
        assert_eq!(wait.cause.get(), Some(Cause::Deadline));
        drop(peer);
        assert_eq!(
            wait.stop(end),
            Some(Cause::Deadline),
            "close cannot replace expiry"
        );
        let (peer, server) = UnixStream::pair().expect("second pair");
        let (start, clock) = Start::controlled(awake);
        let wait = crate::door::RequestWait::new(&server)
            .expect("wait")
            .with_lifetime(start, true, &server)
            .expect("lifetime");
        clock.advance(30_000);
        assert_eq!(wait.stop(end), Some(Cause::Deadline));
        wait.credit(Duration::from_secs(120));
        assert_eq!(
            wait.stop(end),
            Some(Cause::Deadline),
            "late credit cannot revive a stopped request"
        );
        drop(peer);
    }

    /// ´test:unit:door-full-close-excludes-half-close-and-git-lifetimes´
    #[cfg(unix)]
    #[test]
    fn door_full_close_excludes_half_close_and_git_lifetimes() {
        for cancellable in [true, false] {
            let (peer, server) = UnixStream::pair().expect("pair");
            let awake = Instant::now();
            let (start, clock) = Start::controlled(awake);
            let wait = crate::door::RequestWait::new(&server)
                .expect("wait")
                .with_lifetime(start, cancellable, &server)
                .expect("lifetime");
            let end = awake + Duration::from_secs(120);
            peer.shutdown(std::net::Shutdown::Write).expect("input EOF");
            assert_eq!(wait.stop(end), None, "half close is only EOF");
            peer.shutdown(std::net::Shutdown::Both).expect("full close");
            assert_eq!(wait.stop(end), cancellable.then_some(Cause::Disconnect));
            drop(peer);
            clock.advance(120_000);
            assert_eq!(
                wait.stop(end),
                Some(if cancellable {
                    Cause::Disconnect
                } else {
                    Cause::Deadline
                })
            );
        }
    }

    /// ´test:unit:door-final-outcome-detaches-peer-close-from-advisory-work´
    #[cfg(unix)]
    #[test]
    fn door_final_outcome_detaches_peer_close_from_advisory_work() {
        let (peer, server) = UnixStream::pair().expect("pair");
        let awake = Instant::now();
        let (start, clock) = Start::controlled(awake);
        let wait = crate::door::RequestWait::new(&server)
            .expect("wait")
            .with_lifetime(start, true, &server)
            .expect("lifetime");
        wait.write_final(
            &serde_json::json!({"schema":2,"type":"final","reason":"door-complete","status":0}),
            awake + Duration::from_secs(120),
        )
        .expect("sent final");
        drop(peer);
        clock.advance(240_000);
        assert_eq!(
            wait.lifetime
                .as_ref()
                .expect("lifetime")
                .poll(awake + Duration::from_secs(120), Duration::ZERO),
            None
        );
        assert_eq!(wait.stop(awake + Duration::from_secs(120)), None);
        assert_eq!(wait.cause.get(), Some(Cause::ChildExit));
        assert_eq!(wait.ending_snapshot()["final_write"], "succeeded-locally");
    }

    /// The two ends of a channel; the client end keeps the connection open.
    #[cfg(windows)]
    fn pair(label: &str) -> (Peer, Peer) {
        use superloop_cli_common::platform::channel::{connect, listen};
        let limit = Duration::from_secs(20);
        let name = format!("superloop-lane-test-{}-{label}", std::process::id());
        let listener = listen(&name, &[]).expect("listener");
        let client = connect(&name, limit).expect("client");
        let server = listener.accept(limit).expect("server");
        (client.into(), server.into())
    }

    /// The awake time of this test stays far below the budget, so a deadline that
    /// ignored the injected sleep would never pass.
    ///
    /// ´test:unit:windows-door-deadline-counts-sleep´
    #[cfg(windows)]
    #[test]
    fn windows_door_deadline_counts_sleep() {
        let (_client, server) = pair("deadline-sleep");
        let awake = Instant::now();
        let end = awake + Duration::from_secs(3600);
        let (start, clock) = Start::controlled(awake);
        let life = Lifetime::new(start, &server, false).expect("lifetime");
        let credit = Duration::from_secs(120);
        clock.advance(3_719_999);
        assert_eq!(life.poll(end, credit), None);
        assert_eq!(
            life.remaining(end, credit).expect("remaining"),
            Duration::from_millis(1)
        );
        clock.advance(1);
        assert_eq!(life.poll(end, credit), Some(Cause::Deadline));
        life.finish();
        assert_eq!(
            life.poll(end, credit),
            None,
            "a finished request has no stop"
        );
    }

    /// A peer that only finished sending still waits for its answer. One that left stops
    /// the request, except where the request outlives its peer.
    ///
    /// ´test:unit:windows-door-departed-peer-stops-its-request´
    #[cfg(windows)]
    #[test]
    fn windows_door_departed_peer_stops_its_request() {
        let (client, server) = pair("departed-peer");
        let awake = Instant::now();
        let end = awake + Duration::from_secs(3600);
        let life = |full_close| {
            let (start, _clock) = Start::controlled(awake);
            Lifetime::new(start, &server, full_close).expect("lifetime")
        };
        let (watching, detached) = (life(true), life(false));
        client.shutdown_write().expect("end of input");
        assert_eq!(watching.poll(end, Duration::ZERO), None);
        drop(client);
        assert_eq!(watching.poll(end, Duration::ZERO), Some(Cause::Disconnect));
        assert_eq!(detached.poll(end, Duration::ZERO), None);
    }

    /// The peer is present here, but an end that finished sending cannot see it. A guessed
    /// presence would answer with no cause.
    ///
    /// ´test:unit:windows-door-unobservable-peer-stops-its-request´
    #[cfg(windows)]
    #[test]
    fn windows_door_unobservable_peer_stops_its_request() {
        let (client, server) = pair("unobservable-peer");
        let awake = Instant::now();
        let (start, _clock) = Start::controlled(awake);
        let life = Lifetime::new(start, &server, true).expect("lifetime");
        life.close_output();
        assert_eq!(
            life.poll(awake + Duration::from_secs(3600), Duration::ZERO),
            Some(Cause::ObservationFailure)
        );
        assert_eq!(
            client
                .read(&mut [0; 8], Duration::from_secs(20))
                .expect("end of output"),
            0
        );
    }

    /// The bounds differ from the awake clock on a host that slept since its start.
    ///
    /// ´test:unit:windows-door-anchor-reads-the-clock-with-sleep´
    #[cfg(windows)]
    #[test]
    fn windows_door_anchor_reads_the_clock_with_sleep() {
        use superloop_cli_common::platform::clock::clock_with_sleep;
        let before = clock_with_sleep().expect("clock");
        let read = BootClock.now().expect("anchor clock");
        assert!(before <= read && read <= clock_with_sleep().expect("clock"));
        let start = Start::now().expect("anchor");
        std::thread::sleep(Duration::from_millis(100));
        // The lower bound leaves room for one timer tick at each reading.
        assert!(start.elapsed().expect("elapsed") >= Duration::from_millis(50));
    }
}
