//! Frames, waits and refusals of the door over an attested channel.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_cli_common::platform::channel::{connect, listen};
use superloop_cli_common::platform::dir::Dir;

use super::{
    FRAME_LIMIT, MAX_PEERS, Registration, RequestWait, Scope, Socket, admit_peer, frame_read_until,
    frame_write_final, frame_write_until, lifetime, request_frame_read_until, workspace_digests,
    workspace_request, write_all_until,
};
use crate::account::Account;
use crate::pinned::fixtures::{file, folder, private};

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_secs(20);

/// The worker's end and the door's end of one connection.
fn pair(label: &str) -> (Socket, Socket) {
    let name = format!("superloop-lane-door-{}-{label}", std::process::id());
    let listener = listen(&name, &[]).expect("listener");
    let worker = connect(&name, LONG).expect("worker's end");
    let door = listener.accept(LONG).expect("door's end");
    (worker.into(), door.into())
}

fn soon() -> Instant {
    Instant::now() + LONG
}

/// A frame whose body has more bytes than the padding.
fn padded(schema: u64, padding: usize) -> Vec<u8> {
    let body = json!({"schema":schema,"pad":"x".repeat(padding)}).to_string();
    let length = u32::try_from(body.len()).expect("frame length");
    [&length.to_be_bytes(), body.as_bytes()].concat()
}

/// ´test:unit:windows-door-frames-cross-the-channel-and-keep-their-end´
#[test]
fn windows_door_frames_cross_the_channel_and_keep_their_end() {
    let (mut worker, mut door) = pair("frames");
    for value in [json!({"schema":2,"argv":[]}), json!({"type":"stdout"})] {
        frame_write_until(&mut worker, &value, soon()).expect("sent frame");
        assert_eq!(frame_read_until(&mut door, soon()).expect("frame"), value);
    }
    worker
        .write_all(&[0, 0, 0, 9, b'{'], LONG)
        .expect("cut frame");
    worker.shutdown_write().expect("end of input");
    let error = frame_read_until(&mut door, soon()).expect_err("frame without its rest");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

/// The length alone refuses an ordinary frame. A request is judged by its schema, so only
/// the third one may exceed the ordinary limit, and its bytes stay as they came.
///
/// ´test:unit:windows-door-frame-limits-follow-the-schema´
#[test]
fn windows_door_frame_limits_follow_the_schema() {
    for (schema, admitted) in [(2, false), (3, true)] {
        let (worker, mut door) = pair(&format!("limit-{schema}"));
        let frame = padded(schema, FRAME_LIMIT);
        std::thread::scope(|scope| {
            scope.spawn(|| worker.write_all(&frame, LONG).expect("sent request"));
            match request_frame_read_until(&mut door, soon()) {
                Ok((value, bytes)) => {
                    assert!(admitted, "schema {schema}");
                    assert_eq!(value["schema"], schema);
                    assert_eq!(bytes, frame[4..]);
                }
                Err(error) => {
                    assert!(!admitted, "schema {schema}: {error}");
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                }
            }
        });
    }
    let (worker, mut door) = pair("limit-length");
    let length = u32::try_from(FRAME_LIMIT + 1).expect("frame length");
    worker
        .write_all(&length.to_be_bytes(), LONG)
        .expect("length alone");
    let error = frame_read_until(&mut door, soon()).expect_err("excess length");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

/// An expired write sends nothing. Without the look at the clock the channel would take
/// these few bytes at once.
///
/// ´test:unit:windows-door-expired-frames-move-no-byte´
#[test]
fn windows_door_expired_frames_move_no_byte() {
    let (mut worker, mut door) = pair("expired");
    let past = Instant::now();
    let error = write_all_until(&mut door, b"late", past).expect_err("expired write");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let error = frame_read_until(&mut worker, Instant::now() + SHORT).expect_err("silent door");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let value = json!({"type":"stdout"});
    frame_write_until(&mut door, &value, soon()).expect("later frame");
    assert_eq!(frame_read_until(&mut worker, soon()).expect("frame"), value);
}

/// ´test:unit:windows-door-stopped-request-still-delivers-its-final´
#[test]
fn windows_door_stopped_request_still_delivers_its_final() {
    let (mut worker, door) = pair("stopped");
    let awake = Instant::now();
    let end = awake + Duration::from_secs(120);
    let (start, clock) = lifetime::Start::controlled(awake);
    let wait = RequestWait::new(&door)
        .expect("wait")
        .with_lifetime(start, false, &door)
        .expect("lifetime");
    clock.advance(120_000);
    assert_eq!(wait.stop(end), Some(lifetime::Cause::Deadline));
    let mut reply = json!({"schema":2,"type":"final","status":125,
        "reason":"door-request-deadline"});
    wait.report(&mut reply);
    // The peer has nothing to send, so the refusal need not wait for its bytes.
    worker.shutdown_write().expect("end of input");
    wait.write_final(&reply, end).expect("final without a wait");
    assert_eq!(wait.ending_snapshot()["final_write"], "succeeded-locally");
    let frame = frame_read_until(&mut worker, soon()).expect("final frame");
    assert_eq!(frame, reply);
    assert_eq!(frame["stop_cause"], "deadline");
}

/// Nobody reads, so the expired final cannot wait for room. The output then ends, and no
/// later frame can follow the cut one.
///
/// ´test:unit:windows-door-blocked-final-ends-the-output´
#[test]
fn windows_door_blocked_final_ends_the_output() {
    let (worker, mut door) = pair("blocked-final");
    door.write_all(&vec![7; 32 * 1024], LONG)
        .expect("earlier bytes");
    let reply = json!({"type":"final","status":0,"pad":"x".repeat(60_000)});
    let error = frame_write_final(&mut door, &reply, &|| Ok(Duration::ZERO)).expect_err("no room");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let error = frame_write_until(&mut door, &json!({}), soon()).expect_err("ended output");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    let mut buffer = [0; 8192];
    while worker.read(&mut buffer, LONG).expect("bytes or their end") != 0 {}
}

/// ´test:unit:windows-door-excess-final-is-refused-before-its-first-byte´
#[test]
fn windows_door_excess_final_is_refused_before_its_first_byte() {
    let (mut worker, mut door) = pair("excess-final");
    let reply = json!({"type":"final","status":0,"pad":"x".repeat(FRAME_LIMIT)});
    let error = frame_write_final(&mut door, &reply, &|| Ok(LONG)).expect_err("excess frame");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let value = json!({"type":"final","status":0});
    frame_write_final(&mut door, &value, &|| Ok(LONG)).expect("ordinary final");
    assert_eq!(frame_read_until(&mut worker, soon()).expect("frame"), value);
}

/// The input is larger than the channel, so its write ends only because the refusing door
/// takes it.
///
/// ´test:unit:windows-door-refusal-takes-the-input-under-way´
#[test]
fn windows_door_refusal_takes_the_input_under_way() {
    let (mut worker, mut door) = pair("refusal-drain");
    let sender = worker.try_clone().expect("clone");
    let reply = json!({"type":"final","status":125,"reason":"door-request-refusal"});
    std::thread::scope(|scope| {
        let sent = scope.spawn(move || {
            let sent = sender.write_all(&vec![7; 256 * 1024], Duration::from_secs(5));
            sender.shutdown_write().expect("end of input");
            sent
        });
        frame_write_final(&mut door, &reply, &|| Ok(LONG)).expect("refusal");
        sent.join().expect("sender").expect("taken input");
    });
    assert_eq!(frame_read_until(&mut worker, soon()).expect("frame"), reply);
}

/// ´test:unit:windows-door-lock-wait-is-announced-only-before-the-final´
#[test]
fn windows_door_lock_wait_is_announced_only_before_the_final() {
    let (mut worker, door) = pair("lock-wait");
    let wait = RequestWait::new(&door).expect("wait");
    wait.credit(Duration::from_millis(60));
    let frame = frame_read_until(&mut worker, soon()).expect("progress frame");
    assert_eq!(
        frame,
        json!({"schema":2,"type":"request-lock-wait","wait_ms":60})
    );
    let reply = json!({"type":"final","status":0,"reason":"door-complete"});
    wait.write_final(&reply, soon()).expect("final");
    wait.credit(Duration::from_millis(60));
    assert_eq!(wait.elapsed(), Duration::from_millis(120));
    assert_eq!(frame_read_until(&mut worker, soon()).expect("final"), reply);
    drop((wait, door));
    assert_eq!(worker.read(&mut [0; 8], LONG).expect("end of output"), 0);
}

/// ´test:unit:windows-door-capacity-refuses-the-next-peer´
#[test]
fn windows_door_capacity_refuses_the_next_peer() {
    let (mut worker, mut door) = pair("capacity");
    let active = Arc::new(AtomicUsize::new(MAX_PEERS - 1));
    let last = admit_peer(&active, &mut door).expect("last place");
    assert!(admit_peer(&active, &mut door).is_none());
    assert_eq!(active.load(Ordering::Relaxed), MAX_PEERS);
    drop(last);
    assert_eq!(active.load(Ordering::Relaxed), MAX_PEERS - 1);
    let frame: Value = frame_read_until(&mut worker, soon()).expect("refusal");
    assert_eq!(frame["reason"], "door-capacity-refusal");
    assert_eq!(frame["status"], 125);
}

/// The folder has no record and the wire is empty, so any other order would refuse with
/// another word.
///
/// ´test:unit:windows-door-workspace-request-refuses-by-name´
#[test]
fn windows_door_workspace_request_refuses_by_name() {
    let root = tempfile::tempdir().expect("fixture");
    let runs = Dir::open_root(root.path()).expect("held runs root");
    let registration = Registration {
        loop_name: "alpha".into(),
        run: "R".into(),
        worker_uid: 3000,
        loop_uid: 2001,
        scope: Scope::Work,
        mirror_ref: "refs/heads/lane/R".into(),
    };
    let error = workspace_request(&runs, &registration, Account::Owner, "node", b"")
        .err()
        .expect("named refusal");
    assert_eq!(error.status, 2);
    assert_eq!(
        error.line(),
        "host-unsupported: door-service requires a run record that names its worker"
    );
}

/// ´test:unit:windows-door-workspace-digests-read-the-private-tables´
#[test]
fn windows_door_workspace_digests_read_the_private_tables() {
    let root = tempfile::tempdir().expect("fixture");
    let mut place = root.path().to_owned();
    for name in [".config", "loops", "alpha"] {
        place = folder(&place, name, &private());
    }
    file(
        &place,
        "workspace-quick-policy.json",
        &private(),
        br#"{"revision":"one","rules":[]}"#,
    );
    for name in ["alpha", "../alpha"] {
        let error = workspace_digests(root.path(), name).expect_err("absent table or bad name");
        assert_eq!(
            (error.status, error.kind),
            (2, "door-workspace-context-differs"),
            "{name}"
        );
    }
    file(
        &place,
        "workspace-blacklist.json",
        &private(),
        br#"{"revision":"one","entries":[]}"#,
    );
    let printed = workspace_digests(root.path(), "alpha").expect("digests");
    let table: toml::Table = toml::from_str(&printed).expect("printed table");
    for field in ["quick_policy_digest", "blacklist_digest"] {
        let digest = table["workspace_policy"][field].as_str().expect("digest");
        assert_eq!(digest.len(), 64, "{field}");
    }
}
