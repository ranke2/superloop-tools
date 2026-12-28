//! Bounded duplex transport for a peer-selected door registration.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
#[cfg(unix)]
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use execute_command::posix;
#[cfg(unix)]
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
#[cfg(unix)]
use nix::sys::stat::{SFlag, fstat};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(windows)]
use superloop_cli_common::platform::process::{system_directory, windows_directory};

use super::{Registration, Scope, frame_read_until, frame_write_until};
use crate::account::Account;
use crate::door_node::ConfigDirectory;
use crate::error::LaneError;
#[cfg(windows)]
use crate::route_child::{Arrived, RouteChild as Child, RouteCommand as Command, RouteInput};

/// The connection between a worker's stub and the door.
#[cfg(unix)]
type Socket = UnixStream;
/// The connection between a worker's stub and the door.
#[cfg(windows)]
type Socket = crate::door_peer::PeerStream;

/// Where a stub finds its door: the path of a socket.
#[cfg(unix)]
pub type Address = Path;
/// Where a stub finds its door: the name of a channel.
#[cfg(windows)]
pub type Address = str;

#[cfg(test)]
thread_local! { pub(super) static STUB_TEST_BUDGET: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) }; }

#[cfg(all(test, unix))]
thread_local! {
    pub(super) static WORKSPACE_FIXTURE_IDENTITY: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

const CHUNK: usize = 8192;
#[cfg(test)]
type FixtureDeadline = Box<dyn FnOnce() -> Instant + Send>;
#[cfg(test)]
type FixtureWrite = Box<dyn FnOnce(&mut Socket)>;

#[cfg(test)]
thread_local! {
    static INPUT_DEADLINE: std::cell::RefCell<Option<FixtureDeadline>> = const { std::cell::RefCell::new(None) };
    pub(super) static CHECK_DEADLINE: std::cell::RefCell<Option<FixtureDeadline>> = const { std::cell::RefCell::new(None) };
    static STUB_BEFORE_REQUEST_WRITE: std::cell::RefCell<Option<FixtureWrite>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
mod workspace_stub_tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::net::UnixListener;

    fn context_with_shell(path: &Path, shell: &str) {
        let value = json!({"schema":1,"run":"fixture","worker_uid":nix::unistd::Uid::effective().as_raw(),
            "node_alias":"fixture-node","grant_digest":"a".repeat(64),"checkout":"/tmp/checkout","cwd":[],"shell":shell});
        std::fs::write(path, serde_json::to_vec(&value).expect("context encoding"))
            .expect("context fixture");
        STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = Some(path.to_path_buf()));
    }

    fn context(path: &Path) {
        context_with_shell(path, "/bin/sh");
    }

    fn clear_context() {
        STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = None);
    }

    /// ´test:unit:workspace-stub-reads-admission-and-capacity-refusals´
    #[test]
    fn workspace_stub_reads_admission_and_capacity_refusals() {
        let temp = tempfile::tempdir().expect("fixture");
        context(&temp.path().join("context.json"));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let uid = nix::unistd::Uid::effective().as_raw();
            let registration = super::super::Registration {
                loop_name: "fixture".into(),
                run: "R".into(),
                worker_uid: uid,
                loop_uid: uid,
                scope: super::super::Scope::Work,
                mirror_ref: "refs/heads/lane/R".into(),
            };
            for case in 0..3 {
                let (mut peer, _) = listener.accept().expect("stub connection");
                if case == 2 {
                    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(
                        super::super::MAX_PEERS,
                    ));
                    assert!(super::super::admit_peer(&active, &mut peer).is_none());
                    continue;
                }
                let request = super::super::frame_read_until(
                    &mut peer,
                    Instant::now() + Duration::from_secs(5),
                )
                .expect("workspace request");
                assert_eq!(request["schema"], 3);
                let wait = super::super::RequestWait::new(&peer).expect("request wait");
                let deadline = Instant::now() + Duration::from_secs(5);
                if case == 0 {
                    super::super::concurrent_refusal(
                        &wait,
                        None,
                        &registration,
                        uid,
                        Instant::now(),
                        Duration::from_secs(30),
                        deadline,
                        3,
                        Some(super::super::transport::Operation::Compute),
                    )
                    .expect("concurrent reply");
                } else {
                    super::super::stopped_admission_refusal(
                        &wait,
                        &registration,
                        uid,
                        Instant::now(),
                        Duration::ZERO,
                        deadline,
                        super::super::lifetime::Cause::Deadline,
                        3,
                    )
                    .expect("stopped reply");
                }
            }
        });
        let args = [
            OsString::from("fixture-node"),
            OsString::from("/usr/bin/true"),
        ];
        for (reason, case) in [
            ("door-request-concurrent", 0),
            ("door-request-deadline", 1),
            ("door-capacity-refusal", 2),
        ] {
            let reply = stub_call(&path, &args, &[]).expect("typed workspace refusal");
            assert_eq!(
                reply["schema"],
                if case == 2 { 2 } else { 3 },
                "case {case}"
            );
            assert_eq!(reply["reason"], reason, "case {case}");
            assert_eq!(reply["status"], 125, "case {case}");
            if case == 0 {
                assert_eq!(reply["waited_seconds"], 30.0);
                assert_eq!(reply["retry_after_seconds"], 30);
                assert!(reply["admission_window"].is_string());
            }
            if case == 2 {
                assert_eq!(reply["peer_limit"], super::super::MAX_PEERS);
                assert_eq!(
                    reply["retry_after_seconds"],
                    super::super::CAPACITY_RETRY_SECONDS
                );
                assert_eq!(
                    super::super::final_line(&args, &reply).as_deref(),
                    Some(
                        "door-capacity-refusal: peer_limit=16 retry_after=120s; no request was dispatched"
                    )
                );
            }
        }
        server.join().expect("reply server");
        clear_context();
    }

    /// ´test:unit:workspace-stub-reads-capacity-final-after-request-write-breaks´
    #[test]
    fn workspace_stub_reads_capacity_final_after_request_write_breaks() {
        let args = [
            OsString::from("fixture-node"),
            OsString::from("/usr/bin/true"),
        ];
        for capacity in [true, false] {
            let temp = tempfile::tempdir().expect("fixture");
            context(&temp.path().join("context.json"));
            let (path, listener) = socket(&temp);
            let (closed, observed) = std::sync::mpsc::sync_channel(1);
            let server = thread::spawn(move || {
                let (mut peer, _) = listener.accept().expect("stub connection");
                if capacity {
                    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(
                        super::super::MAX_PEERS,
                    ));
                    assert!(super::super::admit_peer(&active, &mut peer).is_none());
                }
                drop(peer);
                closed.send(()).expect("closed peer event");
            });
            STUB_BEFORE_REQUEST_WRITE.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |stream| {
                    observed
                        .recv_timeout(Duration::from_secs(5))
                        .expect("door closed before request write");
                    stream
                        .shutdown(Shutdown::Write)
                        .expect("force a request write failure while retaining the queued final");
                    assert_eq!(
                        std::io::Write::write(stream, b"x")
                            .expect_err("locally closed write half must refuse a write")
                            .kind(),
                        io::ErrorKind::BrokenPipe
                    );
                }));
            });
            let result = stub_call(&path, &args, &[]);
            server.join().expect("fixture server");
            if capacity {
                let reply = result.expect("capacity final survived broken request write");
                assert_eq!(reply["reason"], "door-capacity-refusal");
                assert_eq!(
                    reply["retry_after_seconds"],
                    super::super::CAPACITY_RETRY_SECONDS
                );
                assert_eq!(
                    super::super::final_line(&args, &reply).as_deref(),
                    Some(
                        "door-capacity-refusal: peer_limit=16 retry_after=120s; no request was dispatched"
                    )
                );
            } else {
                assert_eq!(
                    result.expect_err("no final preserves write failure").kind(),
                    io::ErrorKind::BrokenPipe
                );
            }
            clear_context();
        }
    }

    /// ´test:unit:workspace-stub-reads-capacity-final-with-another-peer-holder´
    #[test]
    fn workspace_stub_reads_capacity_final_with_another_peer_holder() {
        let args = [
            OsString::from("fixture-node"),
            OsString::from("/usr/bin/true"),
        ];
        let temp = tempfile::tempdir().expect("fixture");
        context(&temp.path().join("context.json"));
        let (path, listener) = socket(&temp);
        let (closed, observed) = std::sync::mpsc::sync_channel(0);
        let (release, released) = std::sync::mpsc::sync_channel(0);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connection");
            let held = peer.try_clone().expect("second peer holder");
            let active =
                std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(super::super::MAX_PEERS));
            assert!(super::super::admit_peer(&active, &mut peer).is_none());
            drop(peer);
            closed.send(()).expect("first peer holder closed");
            released
                .recv()
                .expect("stub call ended while second holder was live");
            drop(held);
        });
        STUB_BEFORE_REQUEST_WRITE.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |stream| {
                observed
                    .recv_timeout(Duration::from_secs(5))
                    .expect("first peer holder closed");
                assert_eq!(
                    std::io::Write::write(stream, b"x").expect("held peer accepts write"),
                    1
                );
            }));
        });
        let (sent, request_sent) = std::sync::mpsc::sync_channel(1);
        STUB_REQUEST_SENT.with(|slot| *slot.borrow_mut() = Some(sent));
        let reply = stub_call(&path, &args, &[]).expect("capacity final with held peer");
        release.send(()).expect("release second peer holder");
        server.join().expect("fixture server");
        assert!(
            request_sent.try_recv().is_ok(),
            "the request write succeeded while the second holder was live"
        );
        assert_eq!(reply["reason"], "door-capacity-refusal");
        assert_eq!(
            reply["retry_after_seconds"],
            super::super::CAPACITY_RETRY_SECONDS
        );
        clear_context();
    }

    fn socket(temp: &tempfile::TempDir) -> (PathBuf, UnixListener) {
        let path = crate::fixture_exec::fixture_socket_path(temp.path().join("door.sock"));
        let listener = UnixListener::bind(&path).expect("socket fixture");
        (path, listener)
    }

    fn capture_workspace_text(command: &str, shell: &str) -> Value {
        let temp = tempfile::tempdir().expect("fixture");
        context_with_shell(&temp.path().join("context.json"), shell);
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            super::super::frame_write_until(&mut peer,
                &json!({"schema":3,"type":"final","status":125,"reason":"door-request-refusal",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                Instant::now() + Duration::from_secs(5)).expect("reply");
            request
        });
        let args = [OsString::from("fixture-node"), OsString::from(command)];
        stub_call(&path, &args, &[]).expect("schema-three request");
        let request = server.join().expect("fixture server");
        clear_context();
        request
    }

    /// # Panics
    /// Panics only if the fictional socket fixture fails.
    /// ´test:unit:undeclared-stub-keeps-schema-two-bytes´
    #[test]
    fn undeclared_stub_keeps_schema_two_bytes() {
        let temp = tempfile::tempdir().expect("fixture");
        STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = Some(temp.path().join("absent.json")));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            super::super::frame_write_until(&mut peer,
                &json!({"schema":2,"type":"final","status":125,"reason":"door-compute-words-refusal",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                Instant::now() + Duration::from_secs(5)).expect("reply");
            request
        });
        let args = [OsString::from("fixture-node"), OsString::from("cargo test")];
        stub_call(&path, &args, &[]).expect("legacy reply");
        let request = server.join().expect("fixture server");
        assert_eq!(
            request,
            json!({"schema":2,"argv":[[102,105,120,116,117,114,101,45,110,111,100,101],
            [99,97,114,103,111,32,116,101,115,116]],"deadline_ms":super::super::compute::MAX_DEADLINE_MS})
        );
        clear_context();
    }

    /// # Panics
    /// Panics only if the fictional socket or context fixture fails.
    /// ´test:unit:workspace-stub-maps-plain-words-into-argv´
    #[test]
    fn workspace_stub_maps_plain_words_into_argv() {
        let temp = tempfile::tempdir().expect("fixture");
        context(&temp.path().join("context.json"));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            super::super::frame_write_until(&mut peer,
                &json!({"schema":3,"type":"final","status":125,"reason":"door-request-refusal",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                Instant::now() + Duration::from_secs(5)).expect("reply");
            request
        });
        let args = [OsString::from("fixture-node"), OsString::from("cargo test")];
        let reply = stub_call(&path, &args, &[]).expect("schema three final");
        assert_eq!(reply["status"], 125);
        let request = server.join().expect("fixture server");
        assert_eq!(request["schema"], 3);
        assert_eq!(request["execution"]["kind"], "Argv");
        assert_eq!(
            request["execution"]["words"],
            json!([[99, 97, 114, 103, 111], [116, 101, 115, 116]])
        );
        clear_context();
    }

    /// # Panics
    /// Panics only if the fictional socket or context fixture fails.
    /// ´test:unit:workspace-stub-explicit-request-and-waiting-frame´
    #[test]
    fn workspace_stub_explicit_request_and_waiting_frame() {
        let temp = tempfile::tempdir().expect("fixture");
        context(&temp.path().join("context.json"));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            let until = Instant::now() + Duration::from_secs(5);
            super::super::frame_write_until(
                &mut peer,
                &json!({"schema":3,"type":"compute-deadline","registered_deadline_ms":60000,
                    "request_deadline_ms":10000,"remaining_ms":10000,"judgement_wait_ms":5000}),
                until,
            )
            .expect("deadline");
            for _ in 0..2 {
                super::super::frame_write_until(
                    &mut peer,
                    &json!({"schema":3,"type":"waiting","request_id":"req-1","reason":"judgement"}),
                    until,
                )
                .expect("waiting");
            }
            super::super::frame_write_until(&mut peer,
                &json!({"schema":3,"type":"final","status":0,"reason":"door-complete",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}), until)
                .expect("final");
            request
        });
        let explicit = json!({"cwd":["subdir"],"env_additions":[["COLOR","blue"]],
            "execution":{"kind":"Shell","shell":"/bin/sh","text":"printf hi"},"deadline_ms":10000});
        let args = [
            OsString::from("--workspace-json"),
            OsString::from(explicit.to_string()),
        ];
        let mut errors = Vec::new();
        let mut output = Vec::new();
        let reply = stub_call_stream(&path, &args, io::empty(), &mut output, &mut errors)
            .expect("workspace call");
        assert_eq!(reply["status"], 0);
        assert_eq!(errors, b"door-waiting request_id=req-1 reason=judgement\n");
        let request = server.join().expect("fixture server");
        assert_eq!(request["cwd"], json!(["subdir"]));
        assert_eq!(request["execution"]["kind"], "Shell");
        clear_context();
    }

    /// # Panics
    /// Panics only if the fictional socket or context fixture fails.
    /// ´test:unit:workspace-stub-names-an-old-door´
    #[test]
    fn workspace_stub_names_an_old_door() {
        let temp = tempfile::tempdir().expect("fixture");
        context(&temp.path().join("context.json"));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let _request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            super::super::frame_write_until(&mut peer,
                &json!({"schema":2,"type":"final","status":125,"reason":"door-frame-refusal",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                Instant::now() + Duration::from_secs(5)).expect("old door reply");
        });
        let args = [OsString::from("fixture-node"), OsString::from("cargo test")];
        let error = stub_call(&path, &args, &[]).expect_err("old door does not read schema three");
        assert_eq!(
            error.to_string(),
            "door-workspace-unavailable: installed door does not serve schema three; refresh its pinned copy"
        );
        server.join().expect("fixture server");
        clear_context();
    }

    /// # Panics
    /// Panics only if the fictional socket or context fixture fails.
    /// ´test:unit:workspace-stub-reads-replaced-context-on-next-request´
    #[test]
    fn workspace_stub_reads_replaced_context_on_next_request() {
        let temp = tempfile::tempdir().expect("fixture");
        let context_path = temp.path().join("context.json");
        context(&context_path);
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let mut digests = Vec::new();
            for _ in 0..2 {
                let (mut peer, _) = listener.accept().expect("stub connect");
                let request = super::super::frame_read_until(
                    &mut peer,
                    Instant::now() + Duration::from_secs(5),
                )
                .expect("request");
                digests.push(request["grant_digest"].as_str().expect("digest").to_owned());
                super::super::frame_write_until(&mut peer,
                    &json!({"schema":3,"type":"final","status":125,"reason":"door-workspace-context-differs",
                        "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                        "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                    Instant::now() + Duration::from_secs(5)).expect("reply");
            }
            digests
        });
        let args = [OsString::from("fixture-node"), OsString::from("cargo test")];
        stub_call(&path, &args, &[]).expect("first reply");
        let replacement = temp.path().join("replacement.json");
        let value = json!({"schema":1,"run":"fixture","worker_uid":nix::unistd::Uid::effective().as_raw(),
            "node_alias":"fixture-node","grant_digest":"b".repeat(64),"checkout":"/tmp/checkout","cwd":[],"shell":"/bin/sh"});
        std::fs::write(&replacement, serde_json::to_vec(&value).expect("encoding"))
            .expect("replacement");
        std::fs::rename(&replacement, &context_path).expect("atomic publication");
        stub_call(&path, &args, &[]).expect("second reply");
        assert_eq!(
            server.join().expect("fixture server"),
            vec!["a".repeat(64), "b".repeat(64)]
        );
        clear_context();
    }

    /// # Panics
    /// Panics only if the fictional socket fixture fails.
    /// ´test:unit:git-stub-ignores-unrelated-workspace-context´
    #[test]
    fn git_stub_ignores_unrelated_workspace_context() {
        let temp = tempfile::tempdir().expect("fixture");
        let context_path = temp.path().join("context.json");
        std::fs::write(&context_path, b"not workspace JSON").expect("bad context fixture");
        STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = Some(context_path));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            super::super::frame_write_until(&mut peer,
                &json!({"schema":2,"type":"final","status":125,"reason":"door-request-refusal",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                Instant::now() + Duration::from_secs(5)).expect("reply");
            request
        });
        let args = [
            OsString::from("fixture-node"),
            OsString::from("git-receive-pack '/mirror'"),
        ];
        let reply = stub_call(&path, &args, &[]).expect("git reply ignores workspace context");
        assert_eq!(reply["status"], 125);
        assert_eq!(server.join().expect("fixture server")["schema"], 2);
        clear_context();
    }

    /// # Panics
    /// Panics only if the fictional socket fixture fails.
    /// ´test:unit:shape-probe-keeps-schema-two-with-workspace-context´
    #[test]
    fn shape_probe_keeps_schema_two_with_workspace_context() {
        let temp = tempfile::tempdir().expect("fixture");
        let context_path = temp.path().join("context.json");
        std::fs::write(&context_path, b"not workspace JSON").expect("bad context fixture");
        STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = Some(context_path));
        let (path, listener) = socket(&temp);
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("stub connect");
            let request =
                super::super::frame_read_until(&mut peer, Instant::now() + Duration::from_secs(5))
                    .expect("request");
            super::super::frame_write_until(&mut peer,
                &json!({"schema":2,"type":"final","status":125,"reason":"door-request-refusal",
                    "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}),
                Instant::now() + Duration::from_secs(5)).expect("reply");
            request
        });
        let args = [OsString::from("door-shape-probe"), OsString::from("R_2.3")];
        let reply = stub_call(&path, &args, &[]).expect("probe ignores workspace context");
        assert_eq!(reply["status"], 125);
        assert_eq!(server.join().expect("fixture server")["schema"], 2);
        clear_context();
        assert_eq!(
            capture_workspace_text("door-shape-probe R_2.3", "/bin/sh")["schema"],
            3
        );
    }

    /// # Panics
    /// Panics only if a fictional socket fixture fails or the emitted execution differs.
    /// ´test:unit:workspace-stub-spelling-preserves-shell-semantics´
    #[test]
    fn workspace_stub_spelling_preserves_shell_semantics() {
        for (command, kind) in [
            ("cargo test", "Argv"),
            ("make", "Argv"),
            ("cargo test -- 'a b'", "Shell"),
            ("cd sub && COLOR=blue cargo test", "Shell"),
            ("cd sub", "Shell"),
            ("FOO=1 cargo test", "Argv"),
            ("cargo test && cargo fmt", "Shell"),
            ("cargo test | cat", "Shell"),
            ("~worker/bin/tool", "Shell"),
            ("# comment", "Shell"),
            ("cargo foo#bar", "Argv"),
            ("echo hi", "Shell"),
            ("FOO=~worker cargo test", "Shell"),
            ("make PREFIX=~/x install", "Shell"),
            ("make PREFIX=/tmp:~/x install", "Shell"),
            ("FOO+=1 cargo test", "Shell"),
            ("ulimit -a", "Shell"),
            ("else x", "Shell"),
            ("FOO=1", "Shell"),
        ] {
            let request = capture_workspace_text(command, "/bin/sh");
            assert_eq!(request["execution"]["kind"], kind, "{command}");
            if kind == "Shell" {
                assert_eq!(request["execution"]["text"], command, "{command}");
            }
        }
        let assignment = capture_workspace_text("FOO=1 cargo test", "/bin/sh");
        assert_eq!(assignment["env_additions"], json!([["FOO", "1"]]));
        assert_eq!(
            assignment["execution"]["words"],
            json!([[99, 97, 114, 103, 111], [116, 101, 115, 116]])
        );
    }

    /// # Panics
    /// Panics only if a fictional socket fixture fails or the shell choice differs.
    /// ´test:unit:workspace-stub-uses-declared-or-marked-shell´
    #[test]
    fn workspace_stub_uses_declared_or_marked_shell() {
        let command = "printf '%s' hello";
        assert_eq!(
            capture_workspace_text(command, "/usr/bin/bash")["execution"]["shell"],
            "/usr/bin/bash"
        );
        assert_eq!(
            capture_workspace_text(command, "")["execution"]["shell"],
            "/bin/sh"
        );
    }

    /// # Panics
    /// Panics only if the fixed shell oracle and the emitted argv disagree.
    /// ´test:unit:workspace-stub-simple-assignment-matches-shell´
    #[test]
    fn workspace_stub_simple_assignment_matches_shell() {
        use std::os::unix::ffi::OsStringExt as _;
        let temp = tempfile::tempdir().expect("oracle fixture");
        let script = temp.path().join("show");
        crate::fixture_exec::write_executable(
            &script,
            b"#!/bin/sh\nprintf '<%s>|<%s>\\n' \"$FOO\" \"$1\"\n",
        )
        .expect("oracle program");
        let command = format!("FOO=1 {} alpha", script.display());
        let request = capture_workspace_text(&command, "/bin/sh");
        assert_eq!(request["execution"]["kind"], "Argv");
        let words = request["execution"]["words"]
            .as_array()
            .expect("argv words");
        let decoded = words
            .iter()
            .map(|word| {
                OsString::from_vec(
                    word.as_array()
                        .expect("word bytes")
                        .iter()
                        .map(|byte| u8::try_from(byte.as_u64().expect("byte")).expect("byte bound"))
                        .collect(),
                )
            })
            .collect::<Vec<_>>();
        let direct = crate::fixture_exec::output(
            std::process::Command::new(&decoded[0])
                .args(&decoded[1..])
                .env("FOO", "1"),
        )
        .expect("direct oracle");
        let shell = crate::fixture_exec::output(
            std::process::Command::new("/bin/sh").args(["-c", &command]),
        )
        .expect("shell oracle");
        assert_eq!(direct.status, shell.status);
        assert_eq!(direct.stdout, shell.stdout);
        assert_eq!(direct.stderr, shell.stderr);
    }
}

const POST_FINAL_STDIN_WAIT: Duration = Duration::from_millis(500);
const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceContext {
    schema: u8,
    run: String,
    worker_uid: u32,
    node_alias: String,
    grant_digest: String,
    checkout: String,
    cwd: Vec<String>,
    shell: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplicitWorkspace {
    cwd: Vec<String>,
    env_additions: Vec<(String, String)>,
    execution: execute_command::workspace::Execution,
    deadline_ms: u64,
}

#[cfg(test)]
thread_local! {
    pub(super) static STUB_CONTEXT_PATH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    pub(super) static STUB_FIRST_FRAME_OBSERVED: std::cell::RefCell<Option<std::sync::mpsc::SyncSender<()>>> = const { std::cell::RefCell::new(None) };
    pub(super) static STUB_REQUEST_SENT: std::cell::RefCell<Option<std::sync::mpsc::SyncSender<Socket>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(unix)]
fn workspace_context_path() -> PathBuf {
    #[cfg(test)]
    if let Some(path) = STUB_CONTEXT_PATH.with(|slot| slot.borrow().clone()) {
        return path;
    }
    PathBuf::from(format!(
        "/home/worker/.local/door/workspace-{}.json",
        nix::unistd::Uid::effective().as_raw()
    ))
}

/// Read the context that the launch published for this worker.
#[cfg(unix)]
fn workspace_context() -> io::Result<Option<WorkspaceContext>> {
    context_at(
        &workspace_context_path(),
        nix::unistd::Uid::effective().as_raw(),
    )
}

/// Refuse to look for a context. The file is named by the worker's place number, which
/// the worker's token does not carry, and an unfound context must not count as none.
#[cfg(windows)]
fn workspace_context() -> io::Result<Option<WorkspaceContext>> {
    #[cfg(test)]
    if let Some(path) = STUB_CONTEXT_PATH.with(|slot| slot.borrow().clone()) {
        return context_at(&path, windows_tests::PLACE);
    }
    Err(unsupported(crate::host_refusal::refused(
        "door-ssh",
        "a launch that names the worker's workspace context",
    )))
}

/// Read a context and require that it names this worker. The checkout and the shell are
/// paths of the node.
fn context_at(path: &Path, worker: u32) -> io::Result<Option<WorkspaceContext>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "door-workspace-context: context exceeds 4096 bytes; ask the loop to republish it",
        ));
    }
    let context: WorkspaceContext = serde_json::from_slice(&bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "door-workspace-context: context differs; ask the loop to republish it",
        )
    })?;
    if context.schema != 1
        || context.worker_uid != worker
        || !crate::valid_run_name(&context.run)
        || context.node_alias.is_empty()
        || context.node_alias.len() > 80
        || !context
            .node_alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || context.grant_digest.len() != 64
        || !context
            .grant_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !posix::is_absolute(&context.checkout)
        || !context.cwd.is_empty()
        || !(context.shell.is_empty()
            || posix::is_absolute(&context.shell) && !context.shell.contains('\0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "door-workspace-context: context binding differs; ask the loop to republish it",
        ));
    }
    Ok(Some(context))
}

#[cfg(all(test, unix))]
pub fn fixture_workspace_context_run(path: &Path) -> io::Result<Option<String>> {
    STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = Some(path.to_path_buf()));
    let result = workspace_context().map(|context| context.map(|context| context.run));
    STUB_CONTEXT_PATH.with(|slot| *slot.borrow_mut() = None);
    result
}

fn workspace_envelope(
    args: &[OsString],
    context: &WorkspaceContext,
) -> io::Result<execute_command::workspace::Envelope> {
    use execute_command::workspace::Envelope;
    let explicit = args.first().is_some_and(|word| word == "--workspace-json");
    let (cwd, env_additions, execution, deadline_ms) = if explicit {
        if args.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "door-workspace-explicit: use --workspace-json with one JSON object",
            ));
        }
        let request: ExplicitWorkspace = serde_json::from_slice(args[1].as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "door-workspace-explicit: expected cwd, env_additions, execution and deadline_ms JSON"))?;
        (
            request.cwd,
            request.env_additions,
            request.execution,
            request.deadline_ms,
        )
    } else {
        if args.len() != 2 || args[0].as_encoded_bytes() != context.node_alias.as_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "door-workspace-alias: command must name this run's registered node alias",
            ));
        }
        let command = std::str::from_utf8(args[1].as_encoded_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "door-workspace-text: command text must be UTF-8",
            )
        })?;
        let (env_additions, execution) = workspace_execution(command, &context.shell);
        (
            context.cwd.clone(),
            env_additions,
            execution,
            super::compute::MAX_DEADLINE_MS,
        )
    };
    Envelope::decode(json!({"schema":3,"grant_digest":context.grant_digest,
        "cwd":cwd,"execution":execution,"env_additions":env_additions,"deadline_ms":deadline_ms}))
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("door-workspace-envelope: {error}; correct the request"),
        )
    })
}

fn simple_assignment(word: &str) -> Result<Option<(String, String)>, ()> {
    let Some((name, value)) = word.split_once('=') else {
        return Ok(None);
    };
    if name.strip_suffix('+').is_some_and(valid_assignment_name) {
        return Err(());
    }
    if !valid_assignment_name(name) {
        return Ok(None);
    }
    if value.contains('~') {
        return Err(());
    }
    Ok(Some((name.to_owned(), value.to_owned())))
}

fn valid_assignment_name(name: &str) -> bool {
    let mut letters = name.bytes();
    letters
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && letters.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn shell_builtin_or_keyword(word: &str) -> bool {
    matches!(
        word,
        "." | ":"
            | "alias"
            | "break"
            | "bg"
            | "builtin"
            | "case"
            | "cd"
            | "command"
            | "continue"
            | "coproc"
            | "declare"
            | "do"
            | "done"
            | "echo"
            | "elif"
            | "else"
            | "esac"
            | "eval"
            | "exec"
            | "exit"
            | "export"
            | "false"
            | "fi"
            | "for"
            | "fg"
            | "function"
            | "getopts"
            | "hash"
            | "if"
            | "in"
            | "local"
            | "jobs"
            | "kill"
            | "let"
            | "printf"
            | "pwd"
            | "read"
            | "readonly"
            | "return"
            | "select"
            | "set"
            | "shift"
            | "shopt"
            | "source"
            | "test"
            | "then"
            | "time"
            | "times"
            | "trap"
            | "true"
            | "type"
            | "typeset"
            | "ulimit"
            | "umask"
            | "unalias"
            | "unset"
            | "until"
            | "wait"
            | "while"
    )
}

fn workspace_execution(
    command: &str,
    declared_shell: &str,
) -> (Vec<(String, String)>, execute_command::workspace::Execution) {
    use execute_command::workspace::Execution;
    let words = command.split(' ').collect::<Vec<_>>();
    let simple = !command.is_empty()
        && words.len() <= 65
        && words.iter().all(|word| {
            !word.is_empty()
                && word.len() <= 256
                && !word.starts_with(['~', '#'])
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_./:=+,-~^@%#".contains(&byte))
        })
        && !words.iter().any(|word| simple_assignment(word).is_err());
    if simple {
        let mut env_additions = Vec::new();
        let mut command_start = 0;
        let mut safe_assignments = true;
        for word in &words {
            match simple_assignment(word) {
                Ok(Some((name, value))) => {
                    if env_additions.iter().any(|(existing, _)| existing == &name) {
                        safe_assignments = false;
                        break;
                    }
                    env_additions.push((name, value));
                    command_start += 1;
                }
                Ok(None) => break,
                Err(()) => {
                    safe_assignments = false;
                    break;
                }
            }
        }
        if safe_assignments
            && command_start < words.len()
            && !shell_builtin_or_keyword(words[command_start])
        {
            return (
                env_additions,
                Execution::Argv {
                    words: words[command_start..]
                        .iter()
                        .map(|word| word.as_bytes().to_vec())
                        .collect(),
                },
            );
        }
    }
    (
        Vec::new(),
        Execution::Shell {
            shell: if declared_shell.is_empty() {
                "/bin/sh"
            } else {
                declared_shell
            }
            .to_owned(),
            text: command.to_owned(),
        },
    )
}

fn workspace_waiting(
    frame: &Value,
    stderr: &mut impl Write,
    seen: &mut Option<String>,
) -> io::Result<()> {
    let id = frame["request_id"].as_str().filter(|id| {
        !id.is_empty()
            && id.len() <= 160
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b":-_".contains(&byte))
    });
    if frame.as_object().is_none_or(|row| row.len() != 4)
        || frame["schema"] != 3
        || frame["type"] != "waiting"
        || frame["reason"] != "judgement"
        || id.is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "door workspace waiting frame differs",
        ));
    }
    if seen.as_deref() != id {
        writeln!(
            stderr,
            "door-waiting request_id={} reason=judgement",
            id.unwrap_or_default()
        )?;
        stderr.flush()?;
        *seen = id.map(str::to_owned);
    }
    Ok(())
}

fn workspace_client_deadline(frame: &Value) -> io::Result<Instant> {
    let registered = frame["registered_deadline_ms"].as_u64();
    let requested = frame["request_deadline_ms"].as_u64();
    let remaining = frame["remaining_ms"].as_u64();
    let judgement = frame["judgement_wait_ms"].as_u64();
    if frame.as_object().is_none_or(|row| row.len() != 6)
        || frame["schema"] != 3
        || frame["type"] != "compute-deadline"
        || !matches!((registered, requested, remaining, judgement),
            (Some(bound), Some(request), Some(left), Some(wait))
            if bound > 0 && request > 0 && left <= request.min(bound)
                && wait > 0 && wait <= 86_400_000)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "door workspace deadline announcement differs",
        ));
    }
    Ok(Instant::now()
        + Duration::from_millis(remaining.unwrap_or(0) + judgement.unwrap_or(0) + 500))
}
pub const MAX_UPLOAD_OUTPUT_LIMIT: usize = 1024 * 1024 * 1024;
const ROUTE_KEYS: [&str; 6] = [
    "schema",
    "loop",
    "alias",
    "mirror_root",
    "key_path",
    "node_root",
];

pub(super) fn node_root(value: &Value, config: &Path) -> Result<String, LaneError> {
    let registration = config.join("door-compute-registration.json");
    let root = value.get("node_root").ok_or_else(|| {
        LaneError::input(
            "door-compute-root-refusal",
            format!("{}: node_root is absent", registration.display()),
        )
    })?;
    root.as_str()
        .filter(|root| posix::is_absolute(root) && !root.contains('\0'))
        .map(str::to_owned)
        .ok_or_else(|| {
            LaneError::input(
                "door-compute-root-refusal",
                format!(
                    "{}: node_root must be an absolute path: {root}",
                    registration.display()
                ),
            )
        })
}
const REF_NOT_REACHED: u8 = 0;
const REF_ADMITTED: u8 = 1;
const REF_REFUSED: u8 = 2;
const REF_NO_REF: u8 = 3;

const fn ref_check_word(state: u8) -> &'static str {
    match state {
        REF_ADMITTED => "admitted",
        REF_REFUSED => "refused",
        REF_NO_REF => "no-ref",
        _ => "not-reached",
    }
}

pub(super) fn read_owner_leaf(
    directory: &impl ConfigDirectory,
    name: &str,
    owner: Account,
) -> Result<Vec<u8>, LaneError> {
    #[cfg(unix)]
    let absent = nix::errno::Errno::ENOENT;
    #[cfg(windows)]
    let absent = superloop_cli_common::platform::dir::DirError::NotFound;
    directory
        .leaf(name, owner)?
        .ok_or_else(|| LaneError::input("door-compute-registration", absent.to_string()))
}

/// Read an optional protected leaf beneath the caller's held configuration directory.
///
/// # Errors
/// Refuses links, unsafe ownership or mode, oversized content and read failures.
#[cfg(unix)]
pub fn read_owner_leaf_optional(
    directory: &impl AsFd,
    name: &str,
    owner: u32,
) -> Result<Option<Vec<u8>>, LaneError> {
    let fd = match openat2(
        directory,
        Path::new(name),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(error) => {
            return Err(LaneError::input(
                "door-compute-registration",
                error.to_string(),
            ));
        }
    };
    let stat = fstat(&fd)
        .map_err(|error| LaneError::input("door-compute-registration", error.to_string()))?;
    let limit = 65_536_usize;
    if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG
        || stat.st_uid != owner
        || stat.st_mode & 0o7777 != 0o600
        || usize::try_from(stat.st_size)
            .ok()
            .is_none_or(|size| size > limit)
    {
        return Err(LaneError::input(
            "door-compute-registration",
            "owner, mode or size differs",
        ));
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| LaneError::input("door-compute-registration", error.to_string()))?;
    if bytes.len() > limit {
        return Err(LaneError::input(
            "door-compute-registration",
            "route exceeds byte limit",
        ));
    }
    Ok(Some(bytes))
}

/// Whether a directive may carry this quoted value. No path of this host needs quotes.
#[cfg(unix)]
const fn quoted_literal(_directive: &str, _value: &str) -> bool {
    false
}

/// Whether a directive may carry this quoted value: only the known-hosts path, and only
/// in the one spelling that the registration derives for a profile with a space.
#[cfg(windows)]
fn quoted_literal(directive: &str, value: &str) -> bool {
    directive.eq_ignore_ascii_case("userknownhostsfile")
        && value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .and_then(|path| crate::door_node::ssh_literal(Path::new(path)))
            .is_some_and(|literal| literal == value)
}

fn check_ssh_config(bytes: &[u8]) -> Result<(), LaneError> {
    let contents = std::str::from_utf8(bytes)
        .map_err(|_| LaneError::input("door-compute-registration", "SSH config is not UTF-8"))?;
    for line in contents.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let directive = line
            .split(|symbol: char| symbol.is_ascii_whitespace() || symbol == '=')
            .next()
            .unwrap_or_default();
        let value = line[directive.len()..]
            .trim_start_matches([' ', '\t', '='])
            .trim();
        let forbidden_character = if line.contains('\\') {
            Some("backslash")
        } else if line.contains('"') && !quoted_literal(directive, value) {
            Some("quote")
        } else {
            None
        };
        if let Some(character) = forbidden_character {
            return Err(LaneError::input(
                "door-compute-registration",
                format!("SSH config {character} in directive {directive} is forbidden"),
            ));
        }
        let keyword = directive.to_ascii_lowercase();
        let family = if keyword == "match" {
            Some("matching")
        } else if matches!(
            keyword.as_str(),
            "proxycommand"
                | "proxyjump"
                | "localcommand"
                | "permitlocalcommand"
                | "knownhostscommand"
                | "remotecommand"
        ) {
            Some("command")
        } else if keyword == "forwardagent"
            || keyword.starts_with("forwardx11")
            || matches!(
                keyword.as_str(),
                "localforward"
                    | "remoteforward"
                    | "dynamicforward"
                    | "permitremoteopen"
                    | "gatewayports"
                    | "tunnel"
                    | "tunneldevice"
            )
        {
            Some("forwarding")
        } else if matches!(
            keyword.as_str(),
            "forkafterauthentication" | "stdinnull" | "sessiontype"
        ) {
            Some("session-control")
        } else if matches!(
            keyword.as_str(),
            "identityfile"
                | "identityfile2"
                | "certificatefile"
                | "identityagent"
                | "pkcs11provider"
                | "securitykeyprovider"
                | "smartcarddevice"
                | "addkeystoagent"
        ) {
            Some("identity")
        } else if keyword == "include" {
            Some("inclusion")
        } else if keyword.starts_with("control") {
            Some("shared-connection")
        } else {
            None
        };
        if let Some(family) = family {
            return Err(LaneError::input(
                "door-compute-registration",
                format!("SSH config {family} directive {directive} is forbidden"),
            ));
        }
    }
    Ok(())
}

fn ssh_config_digest(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let mut digest = String::with_capacity(64);
    for byte in sha2::Sha256::digest(bytes) {
        let _written = write!(digest, "{byte:02x}");
    }
    digest
}

fn checked_ssh_options(bytes: &[u8], alias: &str) -> Result<Vec<String>, LaneError> {
    check_ssh_config(bytes)?;
    let contents = std::str::from_utf8(bytes)
        .map_err(|_| LaneError::input("door-compute-registration", "SSH config is not UTF-8"))?;
    let mut selected = true;
    let mut options = std::collections::BTreeMap::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(|c: char| c.is_ascii_whitespace() || c == '=')
            .ok_or_else(|| {
                LaneError::input(
                    "door-compute-registration",
                    format!("SSH directive {line} lacks a value"),
                )
            })?;
        let key = key.to_ascii_lowercase();
        let value = value.trim_start_matches([' ', '\t', '=']).trim();
        if value.is_empty()
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
                && !quoted_literal(&key, value)
        {
            return Err(LaneError::input(
                "door-compute-registration",
                format!("SSH directive {key} requires one literal value"),
            ));
        }
        if key == "host" {
            if value != "*"
                && !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(LaneError::input(
                    "door-compute-registration",
                    "SSH Host requires one exact alias or *",
                ));
            }
            selected = value == alias || value == "*";
        } else {
            if !matches!(
                key.as_str(),
                "hostname"
                    | "port"
                    | "user"
                    | "hostkeyalias"
                    | "userknownhostsfile"
                    | "globalknownhostsfile"
                    | "stricthostkeychecking"
                    | "checkhostip"
                    | "updatehostkeys"
                    | "serveraliveinterval"
                    | "serveralivecountmax"
                    | "connecttimeout"
                    | "addressfamily"
                    | "loglevel"
                    | "identitiesonly"
                    | "batchmode"
            ) {
                return Err(LaneError::input(
                    "door-compute-registration",
                    format!("SSH directive {key} is unsupported"),
                ));
            }
            if matches!(key.as_str(), "identitiesonly" | "batchmode")
                && !value.eq_ignore_ascii_case("yes")
            {
                return Err(LaneError::input(
                    "door-compute-registration",
                    format!("SSH directive {key} must be yes"),
                ));
            }
            if selected {
                options.entry(key).or_insert_with(|| value.to_owned());
            }
        }
    }
    Ok(options
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    GitReceive,
    GitUpload,
    GitUploadV2,
    ProbeEcho,
    ProbeStatus,
    ProbeDeadline,
    Compute,
}

impl Operation {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::GitReceive => "git-receive",
            Self::GitUpload => "git-upload",
            Self::GitUploadV2 => "git-upload-v2",
            Self::ProbeEcho => "probe-echo",
            Self::ProbeStatus => "probe-status",
            Self::ProbeDeadline => "probe-deadline",
            Self::Compute => "compute",
        }
    }
}

pub trait Runner: Send + Sync {
    fn upload_output_limit(&self) -> Option<usize> {
        None
    }
    fn spawn_retirement(&self, _run: &str, _loop_name: &str, _seconds: f64) -> io::Result<Child> {
        Err(io::Error::other("node-retirement-runner-refusal"))
    }
    fn spawn(&self, registration: &Registration, operation: Operation) -> io::Result<Child>;
    fn spawn_compute(
        &self,
        _registration: &Registration,
        _words: &[String],
        _seconds: f64,
    ) -> io::Result<Child> {
        Err(io::Error::other("door-compute-runner-refusal"))
    }
    fn compute_words(&self) -> Option<&[String]> {
        None
    }
    fn compute_registered_deadline_ms(&self) -> Option<u64> {
        None
    }
    fn owns_process_group(&self) -> bool {
        false
    }
}

pub(super) struct ComputeRunner<'a> {
    pub(super) inner: &'a dyn Runner,
    pub(super) words: &'a [String],
    pub(super) deadline: Instant,
    pub(super) registered_deadline_ms: u64,
    pub(super) wait: Option<&'a super::RequestWait>,
}

impl Runner for ComputeRunner<'_> {
    fn spawn(&self, registration: &Registration, _operation: Operation) -> io::Result<Child> {
        let seconds = self
            .wait
            .map_or(self.deadline, |wait| wait.deadline(self.deadline))
            .saturating_duration_since(Instant::now())
            .as_secs_f64();
        let child = self
            .inner
            .spawn_compute(registration, self.words, seconds)?;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|time| time.as_nanos().to_string());
        if let Some(wait) = self.wait {
            wait.ending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)["remote"] = json!({"state":"unconfirmed","configured_seconds":seconds.max(0.001),
                    "bound_seconds":compute_timeout(seconds).0 + compute_timeout(seconds).1,
                    "local_spawn_unix_ns":at,"start":"unobserved"});
        }
        Ok(child)
    }
    fn compute_words(&self) -> Option<&[String]> {
        Some(self.words)
    }
    fn compute_registered_deadline_ms(&self) -> Option<u64> {
        Some(self.registered_deadline_ms)
    }
    fn owns_process_group(&self) -> bool {
        self.inner.owns_process_group()
    }
}

type Completion<'a> = dyn Fn(&Value) -> Result<(), LaneError> + 'a;

#[derive(Clone)]
pub(super) struct HostRunner {
    alias: String,
    node: AuthenticatedNode,
    ssh_options: Vec<String>,
    ssh_config_sha256: String,
    mirror_root: String,
    node_root: String,
    key_path: PathBuf,
    /// The key path as the SSH client reads it.
    #[cfg(windows)]
    key_literal: String,
    upload_output_limit: Option<usize>,
    compute_wrapper: Option<String>,
    compute_environment: Option<Value>,
    compute_deadlines: Vec<super::config::ComputeDeadline>,
}

/// The node name obtained only while verifying the protected route registration.
#[derive(Clone)]
pub(super) struct AuthenticatedNode(String);

impl AuthenticatedNode {
    pub(super) fn name(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
pub(super) fn fixture_node(name: &str) -> AuthenticatedNode {
    AuthenticatedNode(name.to_owned())
}

fn parse_compute_wrapper(value: &Value) -> Result<Option<String>, LaneError> {
    value
        .get("compute_wrapper")
        .map(|value| {
            value
                .as_str()
                .filter(|path| {
                    path.starts_with('/')
                        && path.len() <= 256
                        && path
                            .split('/')
                            .skip(1)
                            .all(|part| !part.is_empty() && part != "." && part != "..")
                        && path
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.".contains(&byte))
                })
                .map(str::to_owned)
                .ok_or_else(|| {
                    LaneError::input(
                        "door-compute-registration",
                        "compute_wrapper must be an absolute command path",
                    )
                })
        })
        .transpose()
}

fn parse_compute_environment(value: &Value) -> Result<Option<Value>, LaneError> {
    let Some(environment) = value.get("compute_environment") else {
        return Ok(None);
    };
    let keys = ["RUSTUP_HOME", "PATH", "PUBLIC_PACK_TEST_LINTER"];
    let object = environment
        .as_object()
        .filter(|object| object.len() == keys.len())
        .ok_or_else(|| {
            LaneError::input(
                "door-compute-registration",
                "compute_environment requires RUSTUP_HOME, PATH and PUBLIC_PACK_TEST_LINTER",
            )
        })?;
    for key in keys {
        let text = object
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| {
                !text.is_empty()
                    && text.len() <= 4096
                    && !text.bytes().any(|byte| byte.is_ascii_control())
            })
            .ok_or_else(|| {
                LaneError::input(
                    "door-compute-registration",
                    format!("compute_environment.{key} is absent or invalid"),
                )
            })?;
        let paths: Vec<_> = if key == "PATH" {
            text.split(':').collect()
        } else {
            vec![text]
        };
        if paths.iter().any(|path| {
            !posix::is_absolute(path) || path.split('/').any(|part| part == "." || part == "..")
        }) {
            return Err(LaneError::input(
                "door-compute-registration",
                format!(
                    "compute_environment.{key} requires absolute paths without dotted components"
                ),
            ));
        }
    }
    Ok(Some(environment.clone()))
}

impl HostRunner {
    /// Execute only a request already bound to its allowance and this route.
    /// The serving caller is added in the following W3 cut.
    #[allow(dead_code)]
    pub(super) fn run_workspace(
        &self,
        request: &super::WorkspaceRequest,
        admission: super::workspace_adapter::WorkspaceAdmission<'_>,
        request_id: &str,
        sink: &mut impl super::workspace_adapter::WorkspaceOutputSink,
        stop: super::workspace_adapter::WorkspaceStop<'_>,
        lifetime: Instant,
    ) -> Result<super::workspace_adapter::WorkspaceResult, LaneError> {
        let call = super::workspace_adapter::WorkspaceCall::compose(
            request,
            admission,
            self.authenticated_node(),
            request_id,
        )?;
        #[cfg(all(test, unix))]
        if let Some(identity) = WORKSPACE_FIXTURE_IDENTITY.with(|slot| slot.borrow().clone()) {
            return super::workspace_adapter::tests::run_fixture_command(
                &call, &identity, sink, stop, lifetime,
            );
        }
        let command = self.workspace_command();
        #[cfg(windows)]
        check_client(&command.program)?;
        super::workspace_adapter::run_command(&call, command, sink, stop, lifetime)
    }

    /// Run the installed node entry over this verified host route. Request bytes
    /// travel only in the framed standard input, never in the SSH command.
    pub(super) fn workspace_command(&self) -> Command {
        self.ssh_command(
            &ssh_client(),
            "/usr/local/libexec/superloop/superloop-lane-node-exec",
            false,
            Some(20),
        )
    }

    pub(super) const fn authenticated_node(&self) -> &AuthenticatedNode {
        &self.node
    }

    pub(super) fn with_compute_deadlines(
        mut self,
        forms: &[super::config::ComputeDeadline],
    ) -> Self {
        self.compute_deadlines = forms.to_vec();
        self
    }
    pub(super) fn compute_deadline_ms(&self, args: &[Vec<u8>]) -> u64 {
        self.compute_words(args)
            .ok()
            .and_then(|words| {
                self.compute_deadlines
                    .iter()
                    .find(|form| form.words == words)
            })
            .map_or(super::compute::DEADLINE_MS, |form| form.deadline_ms)
    }

    pub(super) fn compute_words(&self, args: &[Vec<u8>]) -> Result<Vec<String>, &'static str> {
        let words = super::compute::parse(
            args,
            &self.alias,
            self.compute_wrapper
                .as_deref()
                .ok_or("door-compute-wrapper-refusal")?,
        )?;
        self.compute_environment
            .as_ref()
            .ok_or("door-compute-settings-refusal")?;
        Ok(words)
    }
    /// Read the superloop's owner-private routing registration without opening its key.
    ///
    /// # Errors
    ///
    /// Refuses a missing or changed registration before any compute spawn.
    pub(super) fn load(
        directory: &impl ConfigDirectory,
        config: &Path,
        loop_name: &str,
        owner: Account,
    ) -> Result<Self, LaneError> {
        Self::load_with(directory, config, loop_name, owner, || {})
    }

    fn load_with(
        directory: &impl ConfigDirectory,
        config: &Path,
        loop_name: &str,
        owner: Account,
        after_pin: impl FnOnce(),
    ) -> Result<Self, LaneError> {
        let bytes = read_owner_leaf(directory, "door-compute-registration.json", owner)?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|error| LaneError::input("door-compute-registration", error.to_string()))?;
        let node_root = node_root(&value, config)?;
        if value.as_object().is_none_or(|object| {
            object.len()
                != ROUTE_KEYS.len()
                    + usize::from(object.contains_key("git_upload_output_limit_bytes"))
                    + usize::from(object.contains_key("compute_wrapper"))
                    + usize::from(object.contains_key("compute_environment"))
                || ROUTE_KEYS.iter().any(|key| !object.contains_key(*key))
        }) || value["schema"] != 1
            || value["loop"] != loop_name
        {
            return Err(LaneError::input(
                "door-compute-registration",
                "route shape or loop differs",
            ));
        }
        let compute_wrapper = parse_compute_wrapper(&value)?;
        let compute_environment = parse_compute_environment(&value)?;
        let upload_output_limit = value
            .get("git_upload_output_limit_bytes")
            .map(|limit| {
                limit
                    .as_u64()
                    .and_then(|bytes| usize::try_from(bytes).ok())
                    .filter(|bytes| (1..=MAX_UPLOAD_OUTPUT_LIMIT).contains(bytes))
                    .ok_or_else(|| {
                        LaneError::input(
                            "door-compute-registration",
                            "git_upload_output_limit_bytes must be an integer in 1..=1073741824",
                        )
                    })
            })
            .transpose()?;
        let alias = value["alias"]
            .as_str()
            .filter(|word| {
                !word.is_empty()
                    && word.len() <= 80
                    && word
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            .ok_or_else(|| LaneError::input("door-compute-registration", "alias is invalid"))?;
        let mirror_root = value["mirror_root"]
            .as_str()
            .filter(|word| {
                word.starts_with("~/")
                    && word.len() <= 200
                    && word[2..]
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.".contains(&byte))
                    && !word.split('/').any(|part| part == ".." || part == ".")
            })
            .ok_or_else(|| {
                LaneError::input("door-compute-registration", "mirror root is invalid")
            })?;
        let pin = directory.leaf("door-ssh_config", owner)?;
        after_pin();
        let node = AuthenticatedNode(crate::door_node::verify(
            directory,
            config,
            loop_name,
            alias,
            pin.as_deref(),
            owner,
        )?);
        let pin = pin.ok_or_else(|| {
            LaneError::input("door-node-derived-drift", "door-ssh_config is absent")
        })?;
        let ssh_options = checked_ssh_options(&pin, alias)?;
        let ssh_config_sha256 = ssh_config_digest(&pin);
        let key_path = value["key_path"]
            .as_str()
            .map(Path::new)
            .filter(|path| {
                path.is_absolute()
                    && path.parent() == Some(config)
                    && path.file_name() == Some(OsStr::new("door-key"))
            })
            .ok_or_else(|| LaneError::input("door-compute-registration", "key path is invalid"))?;
        Ok(Self {
            alias: alias.to_owned(),
            node,
            ssh_options,
            ssh_config_sha256,
            mirror_root: mirror_root.to_owned(),
            node_root,
            key_path: key_path.to_owned(),
            #[cfg(windows)]
            key_literal: key_literal(key_path)?,
            upload_output_limit,
            compute_wrapper,
            compute_environment,
            compute_deadlines: Vec::new(),
        })
    }

    fn mirror_path(&self, registration: &Registration) -> String {
        format!("{}/{}.git", self.mirror_root, registration.run)
    }

    pub(super) fn probe_route(&self) -> Value {
        json!({"alias":self.alias,"mirror_root":self.mirror_root,
            "key_path":self.key_path,"node_root":self.node_root})
    }

    pub(super) fn retirement_route(&self) -> Value {
        let mut identity = self.probe_route();
        identity["ssh_config_sha256"] = json!(self.ssh_config_sha256);
        identity
    }

    pub(super) fn allowed(
        &self,
        args: &[Vec<u8>],
        registration: &Registration,
    ) -> Option<Operation> {
        if super::compute::candidate(args) {
            return self.compute_words(args).ok().map(|_| Operation::Compute);
        }
        if args.len() == 1 {
            return match args[0].as_slice() {
                b"door-attribution-probe" => Some(Operation::ProbeEcho),
                b"door-attribution-status" => Some(Operation::ProbeStatus),
                b"door-attribution-deadline" => Some(Operation::ProbeDeadline),
                _ => None,
            };
        }
        let words = if args.len() == 4 && args[0] == b"-o" && args[1] == b"SendEnv=GIT_PROTOCOL" {
            &args[2..]
        } else {
            args
        };
        if words.len() != 2 || words[0] != self.alias.as_bytes() {
            return None;
        }
        let mirror = self.mirror_path(registration);
        let receive = format!("git-receive-pack '{mirror}'");
        let upload = format!("git-upload-pack '{mirror}'");
        if words[1] == receive.as_bytes() && args.len() == 2 {
            Some(Operation::GitReceive)
        } else if words[1] == upload.as_bytes() {
            Some(if args.len() == 4 {
                Operation::GitUploadV2
            } else {
                Operation::GitUpload
            })
        } else {
            None
        }
    }
    fn command_for(
        &self,
        program: &Path,
        registration: &Registration,
        operation: Operation,
    ) -> Command {
        let command = match operation {
            Operation::GitReceive => format!("git-receive-pack {}", self.mirror_path(registration)),
            Operation::GitUpload | Operation::GitUploadV2 => {
                format!("git-upload-pack {}", self.mirror_path(registration))
            }
            Operation::ProbeEcho => "/usr/bin/cat".to_owned(),
            Operation::ProbeStatus | Operation::Compute => "/usr/bin/false".to_owned(),
            Operation::ProbeDeadline => "/usr/bin/sleep 2".to_owned(),
        };
        self.ssh_command(program, &command, operation == Operation::GitUploadV2, None)
    }

    /// The key path as the value of an SSH option.
    #[cfg(unix)]
    fn identity_file(&self) -> String {
        self.key_path.display().to_string()
    }

    /// The key path as the value of an SSH option.
    #[cfg(windows)]
    fn identity_file(&self) -> String {
        self.key_literal.clone()
    }

    /// The client's words, which are the same on every host.
    fn ssh_arguments(
        &self,
        command: &str,
        git_v2: bool,
        connect_timeout: Option<u32>,
    ) -> Vec<String> {
        let mut arguments: Vec<String> = [
            "-F",
            "none",
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "GSSAPIAuthentication=no",
            "-o",
            "HostbasedAuthentication=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
        ]
        .map(str::to_owned)
        .into();
        let mut option = |value: String| arguments.extend(["-o".to_owned(), value]);
        option(format!("IdentityFile={}", self.identity_file()));
        if git_v2 {
            option("SendEnv=GIT_PROTOCOL".to_owned());
        }
        if let Some(seconds) = connect_timeout {
            option(format!("ConnectTimeout={seconds}"));
        }
        for pinned in &self.ssh_options {
            option(pinned.clone());
        }
        arguments.extend([self.alias.clone(), command.to_owned()]);
        arguments
    }

    #[cfg(unix)]
    fn ssh_command(
        &self,
        program: &Path,
        command: &str,
        git_v2: bool,
        connect_timeout: Option<u32>,
    ) -> Command {
        let mut child = Command::new(program);
        child
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .args(self.ssh_arguments(command, git_v2, connect_timeout));
        if git_v2 {
            child.env("GIT_PROTOCOL", "version=2");
        }
        child
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        child
    }

    /// The client starts in the system folder and learns no user folder.
    #[cfg(windows)]
    fn ssh_command(
        &self,
        program: &Path,
        command: &str,
        git_v2: bool,
        connect_timeout: Option<u32>,
    ) -> Command {
        let folder = system_folder();
        let mut environment = vec![
            (
                "SystemRoot".into(),
                windows_directory().unwrap_or_default().into(),
            ),
            ("PATH".into(), folder.clone().into()),
        ];
        if git_v2 {
            environment.push(("GIT_PROTOCOL".into(), "version=2".into()));
        }
        Command {
            program: program.to_owned(),
            arguments: self
                .ssh_arguments(command, git_v2, connect_timeout)
                .into_iter()
                .map(Into::into)
                .collect(),
            environment,
            directory: folder,
        }
    }
    pub(super) fn set_retirement_root(&mut self, root: &str) {
        root.clone_into(&mut self.node_root);
    }
    pub(super) fn retirement_command(&self, run: &str, loop_name: &str, seconds: f64) -> Command {
        let quote = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let remote = format!(
            "if test -x /usr/bin/python3 && test -x /usr/bin/timeout; then exec /usr/bin/timeout -k 5 {} /usr/bin/python3 -c {} {} {} {} {}; else echo NODE-RETIREMENT-TOOL-REFUSAL >&2; exit 127; fi",
            (seconds - 15.0).max(0.001),
            quote(super::retirement::NODE_SCRIPT),
            quote(&format!("{}/{run}.git", self.mirror_root)),
            quote(run),
            quote(loop_name),
            quote(&self.node_root),
        );
        // Built-binary fixtures retain the production command and helper while
        // substituting only SSH. Release builds have no transport override.
        #[cfg(debug_assertions)]
        if let Some(program) = std::env::var_os("SUPERLOOP_LANE_TEST_RETIRE_SSH") {
            return self.ssh_command(Path::new(&program), &remote, false, Some(10));
        }
        self.ssh_command(&ssh_client(), &remote, false, Some(10))
    }
    pub(super) fn compute_command(
        &self,
        registration: &Registration,
        words: &[String],
        seconds: f64,
    ) -> io::Result<Command> {
        let quote = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let wrapper = self
            .compute_wrapper
            .as_deref()
            .ok_or_else(|| io::Error::other("door-compute-wrapper-refusal"))?;
        let environment = self
            .compute_environment
            .as_ref()
            .ok_or_else(|| io::Error::other("door-compute-settings-refusal"))?;
        let seconds = seconds.max(0.001);
        let (term, kill) = compute_timeout(seconds);
        let remote = format!(
            "if test -x /usr/bin/python3 && test -x /usr/bin/timeout; then exec /usr/bin/timeout -k {kill} {term} /usr/bin/python3 -c {} {} {} {} {} {} {} {}; else echo DOOR-COMPUTE-TOOL-REFUSAL >&2; exit 127; fi",
            quote(super::compute::NODE_SCRIPT),
            quote(&self.mirror_path(registration)),
            quote(&registration.run),
            quote(&self.node_root),
            seconds,
            quote(&serde_json::to_string(words)?),
            quote(wrapper),
            quote(&environment.to_string())
        );
        Ok(self.ssh_command(&ssh_client(), &remote, false, None))
    }
}

// The outer timeout grants this TERM interval and kill grace. Both the command
// and terminal evidence use these values, so the record cannot drift from argv.
fn compute_timeout(seconds: f64) -> (f64, f64) {
    ((seconds.max(0.001) - 15.0 + 10.0 + 2.0).max(0.001), 10.0)
}

/// Spell the key path as one SSH option value.
#[cfg(windows)]
fn key_literal(path: &Path) -> Result<String, LaneError> {
    crate::door_node::ssh_literal(path).ok_or_else(|| {
        LaneError::input(
            "name-not-representable",
            "key path has no spelling as one SSH option value",
        )
    })
}

/// The host's SSH client.
#[cfg(unix)]
fn ssh_client() -> PathBuf {
    PathBuf::from("/usr/bin/ssh")
}

/// The SSH client that Windows ships. Without a system folder the path is relative, and
/// the check before the start refuses it.
#[cfg(windows)]
fn ssh_client() -> PathBuf {
    system_folder().join("OpenSSH").join("ssh.exe")
}

/// The folder of the host's programs, or an empty path when the host names none.
#[cfg(windows)]
fn system_folder() -> PathBuf {
    system_directory().unwrap_or_default()
}

/// Refuse an absent client and one that others than the host and its owner can replace,
/// because it receives the key.
#[cfg(windows)]
fn check_client(program: &Path) -> Result<(), LaneError> {
    crate::pinned::owner_executable(program, Account::Owner).map_err(|error| {
        crate::host_refusal::refused(
            "door-service",
            &format!("the SSH client of Windows; {}", error.detail),
        )
    })
}

#[cfg(windows)]
fn unsupported(refusal: LaneError) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, refusal)
}

/// Start the client with piped streams.
#[cfg(unix)]
fn start(mut command: Command) -> io::Result<Child> {
    command.spawn()
}

/// Start the checked client with piped streams in a unit of its own.
#[cfg(windows)]
fn start(command: Command) -> io::Result<Child> {
    check_client(&command.program).map_err(unsupported)?;
    Child::spawn(command)
}

impl Runner for HostRunner {
    fn upload_output_limit(&self) -> Option<usize> {
        self.upload_output_limit
    }
    fn spawn_retirement(&self, run: &str, loop_name: &str, seconds: f64) -> io::Result<Child> {
        start(self.retirement_command(run, loop_name, seconds))
    }
    fn spawn_compute(
        &self,
        registration: &Registration,
        words: &[String],
        seconds: f64,
    ) -> io::Result<Child> {
        start(self.compute_command(registration, words, seconds)?)
    }
    fn spawn(&self, registration: &Registration, operation: Operation) -> io::Result<Child> {
        start(self.command_for(&ssh_client(), registration, operation))
    }

    fn owns_process_group(&self) -> bool {
        true
    }
}

pub(super) fn argument_bytes(request: &Value) -> Option<Vec<Vec<u8>>> {
    let args = request["argv"].as_array()?;
    if args.len() > 128 {
        return None;
    }
    args.iter()
        .map(|arg| {
            let bytes = arg.as_array()?;
            if bytes.len() > 4096 {
                return None;
            }
            bytes
                .iter()
                .map(|byte| byte.as_u64().and_then(|value| u8::try_from(value).ok()))
                .collect::<Option<Vec<_>>>()
        })
        .collect()
}

pub(super) fn refusal(
    registration: &Registration,
    peer: u32,
    reason: &str,
    started: Instant,
) -> Value {
    if peer != registration.worker_uid {
        return json!({"schema":2,"type":"final","wall_clock":"monotonic-awake","status":125,"reason":reason,"peer_uid":peer,
            "ref_check":"not-reached","stdin_bytes":0,"stdout_bytes":0,"stderr_bytes":0,
            "queue_state":"no-queue","queue_wall_seconds":null,"compute_exit_status":null,
            "mediation_wall_seconds":started.elapsed().as_secs_f64(),
            "compute_wall_seconds":0.0});
    }
    json!({"schema":2,"type":"final","wall_clock":"monotonic-awake","status":125,"reason":reason,
        "registration":registration.document(),"peer_uid":peer,
        "ref_check":"not-reached","stdin_bytes":0,"stdout_bytes":0,"stderr_bytes":0,
        "queue_state":"no-queue","queue_wall_seconds":null,"compute_exit_status":null,
        "mediation_wall_seconds":started.elapsed().as_secs_f64(),
        "compute_wall_seconds":0.0})
}

/// Counts and the output seal are accessed only with the socket writer held.
pub(super) struct Writer {
    pub(super) stream: Socket,
    pub(super) sealed: bool,
    final_started: bool,
    accounted: bool,
    stdout: usize,
    stderr: usize,
}

impl Writer {
    pub(super) const fn new(stream: Socket) -> Self {
        Self {
            stream,
            sealed: false,
            final_started: false,
            accounted: false,
            stdout: 0,
            stderr: 0,
        }
    }

    fn counts(&self, reply: &mut Value) {
        if self.accounted {
            reply["stdout_bytes"] = json!(self.stdout);
            reply["stderr_bytes"] = json!(self.stderr);
        }
    }

    pub(super) fn final_reply(
        &mut self,
        reply: &Value,
        remaining: &dyn Fn() -> io::Result<Duration>,
    ) -> io::Result<()> {
        if self.final_started {
            return Err(io::Error::other("door final already written"));
        }
        self.sealed = true;
        self.final_started = true;
        let mut reply = reply.clone();
        self.counts(&mut reply);
        super::frame_write_final(&mut self.stream, &reply, remaining)?;
        Ok(())
    }
}

fn send_output(
    writer: &Arc<Mutex<Writer>>,
    kind: &'static str,
    bytes: &[u8],
    count: &AtomicUsize,
    abort: &Abort,
    deadline: Instant,
) -> io::Result<()> {
    let result = with_writer(writer, deadline, |locked| {
        if locked.sealed {
            return Err(io::Error::other("door output sealed"));
        }
        let value = json!({"schema":2,"type":kind,"bytes":bytes});
        let body = serde_json::to_vec(&value)?;
        let mut frame = u32::try_from(body.len())
            .map_err(io::Error::other)?
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&body);
        let mut partial = false;
        if let Err(error) =
            write_output_bytes(&locked.stream, &frame, abort, deadline, &mut partial)
        {
            // A partial frame cannot be followed by a parseable final.
            if partial {
                let _closed = super::lifetime::end_output(&locked.stream);
            }
            locked.sealed = true;
            return Err(error);
        }
        count.fetch_add(bytes.len(), Ordering::Relaxed);
        if kind == "stdout" {
            locked.stdout += bytes.len();
        } else {
            locked.stderr += bytes.len();
        }
        Ok(())
    });
    if result
        .as_ref()
        .is_err_and(|error| error.kind() == io::ErrorKind::TimedOut)
    {
        abort.stop(super::lifetime::Cause::Deadline);
    }
    result
}

/// Hand over as many bytes as the socket takes without waiting.
#[cfg(unix)]
#[allow(unsafe_code)]
fn send_some(stream: &Socket, bytes: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: the live socket and borrowed byte slice remain valid for send.
    let sent = unsafe {
        libc::send(
            stream.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
}

/// Hand over as many bytes as the channel takes without waiting.
#[cfg(windows)]
fn send_some(stream: &Socket, bytes: &[u8]) -> io::Result<usize> {
    stream.try_write(bytes)
}

fn write_output_bytes(
    stream: &Socket,
    mut bytes: &[u8],
    abort: &Abort,
    deadline: Instant,
    partial: &mut bool,
) -> io::Result<()> {
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            abort.stop(super::lifetime::Cause::Deadline);
        }
        if abort.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "door output stopped",
            ));
        }
        let sent = match send_some(stream, bytes) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            result => result?,
        };
        if sent == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "door output closed",
            ));
        }
        *partial = true;
        bytes = &bytes[sent..];
    }
    Ok(())
}

#[cfg(unix)]
fn nonblocking_output(pipe: &impl std::os::fd::AsFd) -> io::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let flags = fcntl(pipe, FcntlArg::F_GETFL).map_err(io::Error::other)?;
    fcntl(
        pipe,
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )
    .map_err(io::Error::other)?;
    Ok(())
}

pub(super) fn write_frame_locked(
    stream: &Arc<Mutex<Writer>>,
    value: &Value,
    deadline: Instant,
) -> io::Result<()> {
    with_writer(stream, deadline, |locked| {
        frame_write_until(&mut locked.stream, value, deadline)
    })
}

fn write_final(
    writer: &Arc<Mutex<Writer>>,
    wait: Option<&super::RequestWait>,
    reply: &Value,
    deadline: Instant,
) -> io::Result<()> {
    wait.map_or_else(
        || {
            with_writer(writer, deadline, |locked| {
                locked.final_reply(reply, &|| {
                    Ok(deadline.saturating_duration_since(Instant::now()))
                })
            })
        },
        |wait| wait.write_final(reply, deadline),
    )
}

pub(super) fn with_writer<T>(
    stream: &Arc<Mutex<Writer>>,
    deadline: Instant,
    action: impl FnOnce(&mut Writer) -> io::Result<T>,
) -> io::Result<T> {
    with_writer_window(
        stream,
        &|| Ok(deadline.saturating_duration_since(Instant::now())),
        action,
    )
}

pub(super) fn with_writer_window<T>(
    stream: &Arc<Mutex<Writer>>,
    remaining: &dyn Fn() -> io::Result<Duration>,
    action: impl FnOnce(&mut Writer) -> io::Result<T>,
) -> io::Result<T> {
    loop {
        match stream.try_lock() {
            Ok(mut locked) => return action(&mut locked),
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("door writer lock poisoned"));
            }
            Err(TryLockError::WouldBlock) if !remaining()?.is_zero() => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "door writer deadline",
                ));
            }
        }
    }
}

struct Abort {
    stopped: AtomicBool,
    cause: Arc<super::lifetime::FirstCause>,
}

impl Abort {
    const fn new(cause: Arc<super::lifetime::FirstCause>) -> Self {
        Self {
            stopped: AtomicBool::new(false),
            cause,
        }
    }
    fn load(&self, ordering: Ordering) -> bool {
        self.stopped.load(ordering)
    }
    fn stop(&self, cause: super::lifetime::Cause) {
        self.cause.select(cause);
        self.stopped.store(true, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
fn output_pump<R: io::Read>(
    mut source: R,
    writer: &Arc<Mutex<Writer>>,
    kind: &'static str,
    total: &Arc<AtomicUsize>,
    stream_count: &Arc<AtomicUsize>,
    abort: &Arc<Abort>,
    deadline: Instant,
    capture: Option<&Mutex<Vec<u8>>>,
    bound: usize,
) -> io::Result<()> {
    let mut buffer = [0_u8; CHUNK];
    loop {
        if Instant::now() >= deadline {
            abort.stop(super::lifetime::Cause::Deadline);
        }
        if abort.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "door output deadline",
            ));
        }
        let count = match source.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            result => result?,
        };
        if count == 0 {
            return Ok(());
        }
        if let Some(capture) = capture {
            let mut bytes = capture
                .lock()
                .map_err(|_| io::Error::other("compute evidence lock"))?;
            if bytes.len() + count <= OUTPUT_LIMIT {
                bytes.extend_from_slice(&buffer[..count]);
            }
        }
        if total
            .fetch_add(count, Ordering::Relaxed)
            .saturating_add(count)
            > bound
        {
            abort.stop(super::lifetime::Cause::Refusal);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "door output exceeds limit",
            ));
        }
        if abort.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "door output stopped",
            ));
        }
        #[cfg(all(test, unix))]
        tests::output_before_write(kind, stream_count);
        if let Err(error) = send_output(
            writer,
            kind,
            &buffer[..count],
            stream_count,
            abort,
            deadline,
        ) {
            abort.stop(
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) {
                    super::lifetime::Cause::Disconnect
                } else {
                    super::lifetime::Cause::Transport
                },
            );
            return Err(error);
        }
    }
}

#[derive(Debug, PartialEq)]
struct RefPacketRefusal {
    reason: &'static str,
    packet: Option<Value>,
}

fn packet_refusal(body: &[u8]) -> RefPacketRefusal {
    let words = body
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    let word_count = words.clone().count().min(65_536);
    let first = words.clone().next().unwrap_or_default();
    let first_word = if first.len() > 64 {
        "[overlong]"
    } else if first.iter().all(u8::is_ascii_graphic) {
        std::str::from_utf8(first).unwrap_or("[non-text]")
    } else {
        "[non-text]"
    };
    RefPacketRefusal {
        reason: "door-changed-ref-refusal",
        packet: Some(json!({"word_count":word_count,"first_word":first_word})),
    }
}

fn checked_ref_packet(data: &[u8], expected: &str) -> Result<Option<bool>, RefPacketRefusal> {
    let invalid = || RefPacketRefusal {
        reason: "door-git-packet-refusal",
        packet: None,
    };
    let mut at = 0;
    let mut commands = false;
    while data.len().saturating_sub(at) >= 4 {
        let size = std::str::from_utf8(&data[at..at + 4])
            .ok()
            .and_then(|word| usize::from_str_radix(word, 16).ok())
            .ok_or_else(invalid)?;
        if size == 0 {
            return Ok(Some(commands));
        }
        if !(4..=65_536).contains(&size) {
            return Err(invalid());
        }
        if data.len().saturating_sub(at) < size {
            return Ok(None);
        }
        let body = &data[at + 4..at + size];
        if body.starts_with(b"shallow ") {
            let oid = body
                .strip_prefix(b"shallow ")
                .and_then(|tail| tail.strip_suffix(b"\n"));
            if commands
                || oid.is_none_or(|oid| {
                    ![40, 64].contains(&oid.len()) || !oid.iter().all(u8::is_ascii_hexdigit)
                })
            {
                return Err(packet_refusal(body));
            }
        } else {
            let command = body.split(|byte| *byte == 0).next().unwrap_or_default();
            let words = command.split(|byte| *byte == b' ').collect::<Vec<_>>();
            if words.len() != 3
                || words[2] != expected.as_bytes()
                || ![40, 64].contains(&words[0].len())
                || words[0].len() != words[1].len()
                || !words[0]
                    .iter()
                    .chain(words[1].iter())
                    .all(u8::is_ascii_hexdigit)
            {
                return Err(packet_refusal(command));
            }
            commands = true;
        }
        at += size;
    }
    Ok(None)
}

fn write_input_until(
    destination: &mut impl Write,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "door input deadline",
            ));
        }
        match destination.write(bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(size) => bytes = &bytes[size..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Read what arrives within the socket's own time limit. The end that a stop gives the
/// socket's input ends the read too.
#[cfg(unix)]
fn receive(
    socket: &mut Socket,
    buffer: &mut [u8],
    _deadline: Instant,
    _stopped: &AtomicBool,
) -> io::Result<usize> {
    socket.read(buffer)
}

/// Read what arrives, and end without bytes at the deadline or once the pump is stopped.
/// The channel has no end that this side could give its input, so the read looks itself.
#[cfg(windows)]
#[allow(clippy::needless_pass_by_ref_mut)] // the Unix sibling reads through it
fn receive(
    socket: &mut Socket,
    buffer: &mut [u8],
    deadline: Instant,
    stopped: &AtomicBool,
) -> io::Result<usize> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stopped.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match socket.read(buffer, left.min(Duration::from_millis(50))) {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            result => return result,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn input_pump(
    mut socket: Socket,
    mut destination: impl Write,
    expected_ref: Option<&str>,
    count: &Arc<AtomicUsize>,
    ref_check: &Arc<AtomicU8>,
    ref_packet: &Arc<Mutex<Option<Value>>>,
    abort: &Arc<Abort>,
    stopped: &Arc<AtomicBool>,
    deadline: Instant,
    hold_compute_route: bool,
) -> Result<(), &'static str> {
    let mut buffer = [0_u8; CHUNK];
    let mut guarded = Vec::new();
    let mut checked = expected_ref.is_none();
    loop {
        if Instant::now() >= deadline {
            abort.stop(super::lifetime::Cause::Deadline);
            return Err("door-deadline-refusal");
        }
        #[cfg(unix)]
        socket
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .map_err(|_| "door-disconnect-refusal")?;
        let read = match receive(&mut socket, &mut buffer, deadline, stopped) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if stopped.load(Ordering::Relaxed) {
                    return Ok(());
                }
                abort.stop(super::lifetime::Cause::Deadline);
                return Err("door-deadline-refusal");
            }
            Err(_) if stopped.load(Ordering::Relaxed) => return Ok(()),
            Err(_) => {
                abort.stop(super::lifetime::Cause::Disconnect);
                return Err("door-disconnect-refusal");
            }
        };
        if read == 0 {
            if stopped.load(Ordering::Relaxed) {
                return Ok(());
            }
            if !checked {
                abort.stop(super::lifetime::Cause::Refusal);
                return Err("door-git-packet-refusal");
            }
            if hold_compute_route {
                // Zero frame ends the command input, while SSH input stays open
                // to report route loss even for a quiet command.
                write_input_until(&mut destination, &0_u32.to_be_bytes(), deadline)
                    .map_err(|_| "door-compute-io-refusal")?;
                while !stopped.load(Ordering::Relaxed) && !abort.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            return Ok(());
        }
        if count
            .fetch_add(read, Ordering::Relaxed)
            .saturating_add(read)
            > super::INPUT_LIMIT
        {
            abort.stop(super::lifetime::Cause::Refusal);
            return Err("door-input-limit-refusal");
        }
        if checked {
            if hold_compute_route {
                let size = u32::try_from(read).map_err(|_| "door-input-limit-refusal")?;
                write_input_until(&mut destination, &size.to_be_bytes(), deadline)
                    .map_err(|_| "door-compute-io-refusal")?;
            }
            write_input_until(&mut destination, &buffer[..read], deadline)
                .map_err(|_| "door-compute-io-refusal")?;
        } else {
            guarded.extend_from_slice(&buffer[..read]);
            if guarded.len() > 65_536 {
                abort.stop(super::lifetime::Cause::Refusal);
                return Err("door-git-packet-refusal");
            }
            match checked_ref_packet(&guarded, expected_ref.unwrap_or_default()) {
                Ok(Some(commands)) => {
                    ref_check.store(
                        if commands { REF_ADMITTED } else { REF_NO_REF },
                        Ordering::Relaxed,
                    );
                    checked = true;
                    write_input_until(&mut destination, &guarded, deadline)
                        .map_err(|_| "door-compute-io-refusal")?;
                    guarded.clear();
                }
                Ok(None) => {}
                Err(refusal) => {
                    if refusal.reason == "door-changed-ref-refusal" {
                        ref_check.store(REF_REFUSED, Ordering::Relaxed);
                    }
                    abort.stop(super::lifetime::Cause::Refusal);
                    *ref_packet.lock().map_err(|_| "door-git-packet-refusal")? = refusal.packet;
                    return Err(refusal.reason);
                }
            }
        }
    }
}

/// End the worker's input for the pump that reads it.
#[cfg(unix)]
fn stop_input(stream: &Socket, stopped: &AtomicBool) {
    stopped.store(true, Ordering::Relaxed);
    let _read_end = stream.shutdown(Shutdown::Read);
}

/// End the worker's input for the pump that reads it, which looks at the mark within
/// 50 milliseconds.
#[cfg(windows)]
fn stop_input(_stream: &Socket, stopped: &AtomicBool) {
    stopped.store(true, Ordering::Relaxed);
}

/// The child's three streams; reading an output never waits.
#[cfg(unix)]
fn take_streams(
    child: &mut Child,
    _deadline: Instant,
) -> io::Result<(ChildStdin, ChildStdout, ChildStderr)> {
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("compute stdin absent"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("compute stdout absent"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("compute stderr absent"))?;
    nonblocking_output(&stdout)?;
    nonblocking_output(&stderr)?;
    Ok((stdin, stdout, stderr))
}

/// The child's three streams; reading an output never waits, and no write of the input
/// waits beyond the deadline.
#[cfg(windows)]
fn take_streams(
    child: &mut Child,
    deadline: Instant,
) -> io::Result<(InputUntil, Arrived, Arrived)> {
    let input = child
        .input
        .take()
        .ok_or_else(|| io::Error::other("compute stdin absent"))?;
    let stdout = child
        .output
        .take()
        .ok_or_else(|| io::Error::other("compute stdout absent"))?;
    let stderr = child
        .diagnostics
        .take()
        .ok_or_else(|| io::Error::other("compute stderr absent"))?;
    let arrived = |stream| Arrived {
        stream,
        limit: Duration::ZERO,
    };
    Ok((
        InputUntil { input, deadline },
        arrived(stdout),
        arrived(stderr),
    ))
}

/// The child's input with one limit for all writes. Dropping it closes the input.
#[cfg(windows)]
struct InputUntil {
    input: RouteInput,
    deadline: Instant,
}

#[cfg(windows)]
impl Write for InputUntil {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        self.input.write_all(bytes, left).map(|()| bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// End the child without waiting for it, with its group when it owns one.
#[cfg(unix)]
fn stop_group(child: &mut Child, owns_group: bool) {
    let pid = i32::try_from(child.id()).unwrap_or(i32::MAX);
    if owns_group {
        let _stopped = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    } else {
        let _stopped = child.kill();
    }
}

/// End the child without waiting for it. Its descendants end too, because a started
/// route is always a unit of its own.
#[cfg(windows)]
#[allow(clippy::needless_pass_by_ref_mut)] // the Unix sibling reaps through it
fn stop_group(child: &mut Child, _owns_group: bool) {
    let _stopped = child.kill_all();
}

/// End the child and return its status.
#[cfg(unix)]
fn end_child(child: &mut Child, owns_group: bool) -> io::Result<ExitStatus> {
    stop_group(child, owns_group);
    child.wait()
}

/// How long the processes of an ended route may take to be gone.
#[cfg(windows)]
const END_CONFIRMATION: Duration = Duration::from_secs(5);

/// End the child with its descendants and return its status once none is left.
///
/// # Errors
///
/// `TimedOut` for a unit whose end is not confirmed; the host's error otherwise.
#[cfg(windows)]
pub(super) fn end_child(child: &mut Child, _owns_group: bool) -> io::Result<ExitStatus> {
    if child.end(END_CONFIRMATION)?
        && let Some(status) = child.try_wait()?
    {
        return Ok(status);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "door route has not ended",
    ))
}

/// The child's own exit code; a signal leaves none.
#[cfg(unix)]
fn exit_code(status: ExitStatus) -> Option<i32> {
    status.code()
}

/// The child's own exit code; the code of a forced end is the door's and no answer.
#[cfg(windows)]
fn exit_code(status: ExitStatus) -> Option<i32> {
    status
        .code()
        .filter(|code| code.cast_unsigned() != crate::route_child::KILLED)
}

fn bounded_join<T>(handle: JoinHandle<T>, deadline: Instant) -> io::Result<Option<T>> {
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(5));
    }
    handle
        .join()
        .map(Some)
        .map_err(|_| io::Error::other("door pump panicked"))
}

fn stop_compute_child(
    child: &mut Child,
    owns_group: bool,
    compute: bool,
    input: &JoinHandle<Result<(), &'static str>>,
    input_stopped: &AtomicBool,
    stream: &Socket,
) -> io::Result<ExitStatus> {
    stop_input(stream, input_stopped);
    if compute && owns_group {
        // First close SSH input: the node watches that pipe even for a silent
        // command. Its TERM/KILL grace is ten seconds; the extra two bound the
        // input pump and route's own exit before local cleanup takes over.
        let input_bound = Instant::now() + Duration::from_millis(100);
        while !input.is_finished() && Instant::now() < input_bound {
            thread::sleep(Duration::from_millis(5));
        }
        let route_bound = Instant::now() + Duration::from_secs(12);
        while Instant::now() < route_bound {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    end_child(child, owns_group)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(super) fn serve_compute(
    stream: &Socket,
    registration: &Registration,
    peer: u32,
    operation: Operation,
    runner: &dyn Runner,
    started: Instant,
    deadline: Instant,
    queue_state: &str,
    queue_wall: Option<f64>,
    would_do: Option<&Value>,
    complete: Option<&Completion<'_>>,
    wait: Option<&super::RequestWait>,
) -> io::Result<Value> {
    let request_base_deadline = deadline;
    let request_deadline_ms = deadline.saturating_duration_since(started).as_millis();
    let deadline = wait.map_or(deadline, |wait| wait.deadline(deadline));
    #[cfg(test)]
    let deadline =
        CHECK_DEADLINE.with(|slot| slot.borrow_mut().take().map_or(deadline, |check| check()));
    let writer = if let Some(wait) = wait {
        Arc::clone(&wait.writer)
    } else {
        Arc::new(Mutex::new(Writer::new(stream.try_clone()?)))
    };
    if registration.scope != Scope::Work {
        let reply = refusal(registration, peer, "door-review-compute-refusal", started);
        write_final(&writer, wait, &reply, request_base_deadline)?;
        return Ok(reply);
    }
    let compute_started = Instant::now();
    let upload = matches!(operation, Operation::GitUpload | Operation::GitUploadV2);
    let registered = upload.then(|| runner.upload_output_limit()).flatten();
    let bound = registered.unwrap_or(OUTPUT_LIMIT);
    if bound == 0 || bound > MAX_UPLOAD_OUTPUT_LIMIT {
        return Err(io::Error::other("door upload output bound is invalid"));
    }
    let registration_state = if !upload {
        "not-applicable"
    } else if registered.is_some() {
        "present"
    } else {
        "absent"
    };
    let stopping = wait.and_then(|wait| wait.stop(request_base_deadline));
    if stopping.is_some()
        || Instant::now() >= deadline
        || (operation == Operation::Compute
            && deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(10))
    {
        let mut reply = refusal(
            registration,
            peer,
            stopping.map_or("door-request-deadline", super::lifetime::Cause::reason),
            started,
        );
        if operation == Operation::Compute {
            reply["compute"] = super::compute::pending(runner.compute_words().unwrap_or_default());
            reply["registered_deadline_ms"] = json!(runner.compute_registered_deadline_ms());
            reply["request_deadline_ms"] = json!(request_deadline_ms);
        }
        reply["queue_state"] = json!(queue_state);
        reply["queue_wall_seconds"] = json!(queue_wall);
        reply["mediation_wall_seconds"] =
            json!((started.elapsed().as_secs_f64() - queue_wall.unwrap_or(0.0)).max(0.0));
        if let Some(complete) = complete {
            complete(&reply).map_err(io::Error::other)?;
        }
        if let Some(wait) = wait {
            wait.report(&mut reply);
        }
        write_final(&writer, wait, &reply, request_base_deadline)?;
        return Ok(reply);
    }
    if upload {
        write_frame_locked(
            &writer,
            &json!({"schema":2,"type":"limits","bound":bound,"registered":registration_state}),
            deadline,
        )?;
    }
    let mut child = runner.spawn(registration, operation)?;
    if let Some(wait) = wait {
        let mut ending = wait
            .ending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ending["local_child"] = json!("spawned");
        if ending["remote"]["local_spawn_unix_ns"].is_null() {
            ending["remote"]["local_spawn_unix_ns"] = json!(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|at| at.as_nanos().to_string())
            );
        }
    }

    #[cfg(all(test, unix))]
    let deadline = tests::SPAWN_DEADLINE.with(|slot| {
        slot.borrow_mut()
            .take()
            .map_or(deadline, |after_spawn| after_spawn())
    });
    let (stdin, stdout, stderr) = take_streams(&mut child, deadline)?;
    with_writer(&writer, deadline, |locked| {
        locked.accounted = true;
        Ok(())
    })?;
    let cause = wait.map_or_else(
        || Arc::new(super::lifetime::FirstCause::default()),
        |wait| Arc::clone(&wait.cause),
    );
    let abort = Arc::new(Abort::new(Arc::clone(&cause)));
    let input_stopped = Arc::new(AtomicBool::new(false));
    let stdin_count = Arc::new(AtomicUsize::new(0));
    let ref_check = Arc::new(AtomicU8::new(REF_NOT_REACHED));
    let ref_packet = Arc::new(Mutex::new(None));
    let stdout_count = Arc::new(AtomicUsize::new(0));
    let stderr_count = Arc::new(AtomicUsize::new(0));
    let output_total = Arc::new(AtomicUsize::new(0));
    let input_socket = stream.try_clone()?;
    let evidence = Arc::new(Mutex::new(Vec::new()));
    let hold_compute_route = operation == Operation::Compute && runner.owns_process_group();
    let input = {
        let count = Arc::clone(&stdin_count);
        let ref_check = Arc::clone(&ref_check);
        let ref_packet = Arc::clone(&ref_packet);
        let abort = Arc::clone(&abort);
        let stopped = Arc::clone(&input_stopped);
        let expected =
            (operation == Operation::GitReceive).then(|| registration.mirror_ref.clone());
        thread::spawn(move || {
            input_pump(
                input_socket,
                stdin,
                expected.as_deref(),
                &count,
                &ref_check,
                &ref_packet,
                &abort,
                &stopped,
                deadline,
                hold_compute_route,
            )
        })
    };
    #[cfg(all(test, unix))]
    let output_hook = tests::OUTPUT_WRITE_HOOK.with(|slot| slot.borrow_mut().take());
    let output = {
        let writer = Arc::clone(&writer);
        let total = Arc::clone(&output_total);
        let count = Arc::clone(&stdout_count);
        let abort = Arc::clone(&abort);
        thread::spawn(move || {
            #[cfg(all(test, unix))]
            tests::OUTPUT_WRITE_HOOK.with(|slot| *slot.borrow_mut() = output_hook);
            output_pump(
                stdout, &writer, "stdout", &total, &count, &abort, deadline, None, bound,
            )
        })
    };
    let errors = {
        let writer = Arc::clone(&writer);
        let total = Arc::clone(&output_total);
        let count = Arc::clone(&stderr_count);
        let abort = Arc::clone(&abort);
        let evidence = Arc::clone(&evidence);
        thread::spawn(move || {
            output_pump(
                stderr,
                &writer,
                "stderr",
                &total,
                &count,
                &abort,
                deadline,
                (operation == Operation::Compute).then_some(evidence.as_ref()),
                bound,
            )
        })
    };
    let mut outcome = "door-complete";
    let status = loop {
        if let Some(stop) = wait.and_then(|wait| wait.stop(request_base_deadline)) {
            outcome = if stop == super::lifetime::Cause::Deadline {
                "door-deadline-refusal"
            } else {
                stop.reason()
            };
            break stop_compute_child(
                &mut child,
                runner.owns_process_group(),
                operation == Operation::Compute,
                &input,
                &input_stopped,
                stream,
            )?;
        }
        if abort.load(Ordering::Relaxed) {
            outcome = "door-transport-refusal";
            break stop_compute_child(
                &mut child,
                runner.owns_process_group(),
                operation == Operation::Compute,
                &input,
                &input_stopped,
                stream,
            )?;
        }
        if Instant::now() >= deadline {
            cause.select(super::lifetime::Cause::Deadline);
            outcome = "door-deadline-refusal";
            break stop_compute_child(
                &mut child,
                runner.owns_process_group(),
                operation == Operation::Compute,
                &input,
                &input_stopped,
                stream,
            )?;
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(5));
    };
    if let Some(wait) = wait {
        let mut ending = wait
            .ending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ending["local_child"] = json!("reaped");
        drop(ending);
    }
    let compute_wall = compute_started.elapsed().as_secs_f64();
    stop_input(stream, &input_stopped);
    if outcome == "door-complete" {
        // The remote command has exited; descendants cannot retain output pipes.
        stop_group(&mut child, runner.owns_process_group());
    }
    while !output.is_finished() || !errors.is_finished() {
        #[cfg(all(test, unix))]
        tests::drain_waiting();
        let stop = wait
            .and_then(|wait| wait.stop(request_base_deadline))
            .or_else(|| (Instant::now() >= deadline).then_some(super::lifetime::Cause::Deadline));
        if let Some(stop) = stop {
            abort.stop(stop);
            outcome = if stop == super::lifetime::Cause::Deadline {
                "door-deadline-refusal"
            } else {
                stop.reason()
            };
        }
        #[cfg(all(test, unix))]
        tests::drain_stopped(stop.is_some());
        thread::sleep(Duration::from_millis(5));
    }
    let output_result = Some(
        output
            .join()
            .map_err(|_| io::Error::other("door output pump panicked"))?,
    );
    let error_result = Some(
        errors
            .join()
            .map_err(|_| io::Error::other("door error pump panicked"))?,
    );
    let input_result = bounded_join(input, Instant::now() + Duration::from_secs(2))?;
    if let Some(Err(reason)) = input_result
        && abort.load(Ordering::Relaxed)
    {
        outcome = reason;
    }
    if (output_result.as_ref().is_none_or(Result::is_err)
        || error_result.as_ref().is_none_or(Result::is_err))
        && outcome == "door-complete"
    {
        outcome = "door-output-refusal";
    }
    if output_result.is_none() || error_result.is_none() {
        abort.stop(super::lifetime::Cause::Transport);
    }
    if output_total.load(Ordering::Relaxed) > bound {
        outcome = "door-output-limit-refusal";
    }
    cause.select(super::lifetime::Cause::for_reply(outcome));
    if let Some(wait) = wait
        && let Some(life) = &wait.lifetime
    {
        life.finish();
    }
    let code = if outcome == "door-complete" {
        exit_code(status).unwrap_or(125)
    } else {
        125
    };
    let total_wall = started.elapsed().as_secs_f64();
    let mut reply = json!({"schema":2,"type":"final","wall_clock":"monotonic-awake","status":code,"reason":outcome,
        "registration":registration.document(),"peer_uid":peer,
        "compute_exit_status":exit_code(status),"queue_state":queue_state,
        "ref_check":if operation == Operation::GitReceive {
            ref_check_word(ref_check.load(Ordering::Relaxed))
        } else { "not-applicable" },
        "stdin_bytes":stdin_count.load(Ordering::Relaxed),
        "stdout_bytes":stdout_count.load(Ordering::Relaxed),
        "bound":bound,"output_bytes":output_total.load(Ordering::Relaxed),"registered":registration_state,
        "stderr_bytes":stderr_count.load(Ordering::Relaxed),
        "queue_wall_seconds":queue_wall,"mediation_wall_seconds":(total_wall - compute_wall - queue_wall.unwrap_or(0.0)).max(0.0),
        "compute_wall_seconds":compute_wall});
    #[cfg(all(test, unix))]
    tests::AFTER_OUTPUT_DRAIN.with(|slot| {
        if let Some(action) = slot.borrow_mut().take() {
            action();
        }
    });
    // Both output pumps have joined: these counts cannot change. The final
    // acquires and seals the shared writer; no separate timed seal is needed.
    if let Some(packet) = ref_packet
        .lock()
        .map_err(|_| io::Error::other("ref packet evidence lock"))?
        .as_ref()
    {
        reply["ref_packet"] = packet.clone();
    }
    if let Some(words) = runner.compute_words() {
        reply["registered_deadline_ms"] = json!(runner.compute_registered_deadline_ms());
        reply["request_deadline_ms"] = json!(request_deadline_ms);
        let bytes = evidence
            .lock()
            .map_err(|_| io::Error::other("compute evidence lock"))?;
        super::compute::finish(&mut reply, words, &bytes);
    }
    if let Some(would_do) = would_do {
        reply["would_do"] = would_do.clone();
    }
    if let Some(complete) = complete
        && let Err(error) = complete(&reply)
    {
        let _logged = writeln!(io::stderr().lock(), "door effect record: {}", error.line());
        reply["reason"] = json!("door-record-incomplete");
        reply["request_record_error"] = json!(error.line());
    }
    if let Some(wait) = wait {
        wait.report(&mut reply);
    }
    write_final(&writer, wait, &reply, request_base_deadline)?;
    Ok(reply)
}

#[cfg(all(test, unix))]
pub(super) fn fixture_expire_after_spawn() {
    tests::SPAWN_DEADLINE.with(|slot| *slot.borrow_mut() = Some(Box::new(Instant::now)));
}

#[cfg(all(test, unix))]
pub(super) fn fixture_after_spawn(action: impl FnOnce() -> Instant + Send + 'static) {
    tests::SPAWN_DEADLINE.with(|slot| *slot.borrow_mut() = Some(Box::new(action)));
}

pub(super) fn compute_deadline_frame(registered: u64, requested: u64, deadline: Instant) -> Value {
    json!({"schema":2,"type":"compute-deadline", "registered_deadline_ms":registered,
        "request_deadline_ms":requested, "remaining_ms":deadline.saturating_duration_since(Instant::now()).as_millis()})
}

fn validate_final(final_reply: &Value, received_out: usize, received_err: usize) -> io::Result<()> {
    if final_reply["status"].as_i64().is_none()
        || final_reply["reason"].as_str().is_none()
        || final_reply["stdout_bytes"] != received_out
        || final_reply["stderr_bytes"] != received_err
        || !(final_reply["mediation_wall_seconds"].is_number()
            || (final_reply["schema"] == 3 && final_reply["mediation_wall_seconds"].is_null()))
        || !(final_reply["compute_wall_seconds"].is_number()
            || (final_reply["schema"] == 3 && final_reply["compute_wall_seconds"].is_null()))
        || !matches!(
            final_reply["queue_state"].as_str(),
            Some("no-queue" | "answered" | "refused" | "deadline")
        )
        || (final_reply["queue_state"] == "no-queue"
            && !final_reply["queue_wall_seconds"].is_null())
        || (final_reply["queue_state"] != "no-queue"
            && final_reply["queue_wall_seconds"]
                .as_f64()
                .is_none_or(|wall| wall < 0.0))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "door final status differs",
        ));
    }
    Ok(())
}

fn early_capacity_final(frame: &Value) -> bool {
    frame["schema"] == 2
        && frame["type"] == "final"
        && frame["status"] == 125
        && frame["reason"] == "door-capacity-refusal"
        && frame["peer_limit"].as_u64().is_some()
        && frame["retry_after_seconds"].as_u64().is_some()
        && validate_final(frame, 0, 0).is_ok()
}

fn compute_client_deadline(frame: &Value) -> io::Result<Instant> {
    let registered = frame["registered_deadline_ms"].as_u64();
    let requested = frame["request_deadline_ms"].as_u64();
    let remaining = frame["remaining_ms"].as_u64();
    if frame.as_object().is_none_or(|row| row.len() != 5)
        || frame["schema"] != 2
        || frame["type"] != "compute-deadline"
        || !matches!((registered, requested, remaining), (Some(bound), Some(request), Some(left))
            if (super::compute::DEADLINE_MS..=super::compute::MAX_DEADLINE_MS).contains(&bound) && request > 0 && request <= bound && left <= request)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "door compute deadline announcement differs",
        ));
    }
    Ok(Instant::now() + Duration::from_millis(remaining.unwrap_or(0) + 500))
}

fn update_wait_credit(frame: &Value, credit: &std::sync::atomic::AtomicU64) -> io::Result<()> {
    let total = frame["wait_ms"]
        .as_u64()
        .filter(|total| {
            frame["schema"] == 2
                && frame["type"] == "request-lock-wait"
                && frame.as_object().is_some_and(|row| row.len() == 3)
                && *total >= credit.load(Ordering::Relaxed)
                && *total <= super::MAX_LOCK_WAIT_CREDIT_MS
        })
        .ok_or_else(|| io::Error::other("door request lock wait frame differs"))?;
    credit.store(total, Ordering::Relaxed);
    Ok(())
}

/// Connect to the door's socket.
#[cfg(unix)]
fn connect(address: &Address) -> io::Result<Socket> {
    UnixStream::connect(address)
}

/// Connect to the door's channel. The server must be a process of the owner's account
/// outside every container and outside every loop. A process that entered a loop keeps
/// the account, and nothing here can tell its marker among the attested groups, so every
/// server is refused by name before it receives a byte.
#[cfg(windows)]
fn connect(address: &Address) -> io::Result<Socket> {
    let stream = connect_account(address)?;
    #[cfg(test)]
    if windows_tests::SERVER_OUTSIDE_LOOPS.with(std::cell::Cell::get) {
        return Ok(stream);
    }
    drop(stream);
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        LaneError::input(
            "identity-strength-insufficient",
            "door-ssh requires a door server that is proven to be outside every loop",
        ),
    ))
}

/// Connect to a channel that a process of the owner's account serves outside every
/// container. The account alone does not exclude a process that entered a loop.
#[cfg(windows)]
fn connect_account(address: &Address) -> io::Result<Socket> {
    use crate::held::{current_owner, host_error};
    let connection =
        superloop_cli_common::platform::channel::connect(address, super::PEER_DEADLINE)
            .map_err(host_error)?;
    let stream = Socket::from(connection);
    if stream.peer()? != current_owner()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "door-channel-server: the channel is not served by the owner",
        ));
    }
    Ok(stream)
}

/// Stream exact stdin while independently draining output and final status.
///
/// # Errors
///
/// Refuses an invalid argument, byte limit, stalled transport or malformed final reply.
#[allow(clippy::too_many_lines)]
pub fn stub_call_stream<R, O, E>(
    socket: &Address,
    args: &[OsString],
    mut input: R,
    mut stdout: O,
    mut stderr: E,
) -> io::Result<Value>
where
    R: Read + Send + 'static,
    O: Write,
    E: Write,
{
    // The request carries text bytes, and an unpaired surrogate has none.
    #[cfg(windows)]
    if args.iter().any(|arg| arg.to_str().is_none()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            LaneError::input("name-not-representable", "door argument is not Unicode"),
        ));
    }
    let explicit = args.first().is_some_and(|word| word == "--workspace-json");
    let compute = args.len() == 2
        && !args[1].as_encoded_bytes().starts_with(b"git-")
        && args[0] != "door-shape-probe";
    let context = if explicit || compute {
        workspace_context()?
    } else {
        None
    };
    let explicit = context.is_some() && explicit;
    let argument_limit = if explicit { 65_536 } else { 4096 };
    if args.len() > 128 || args.iter().any(|arg| arg.len() > argument_limit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "door arguments exceed limit",
        ));
    }
    let workspace = context
        .as_ref()
        .filter(|_| explicit || compute)
        .map(|context| workspace_envelope(args, context))
        .transpose()?;
    let mut stream = connect(socket)?;
    let started = Instant::now();
    let compute_request =
        workspace.is_some() || args.len() == 2 && !args[1].as_encoded_bytes().starts_with(b"git-");
    let deadline_ms = workspace.as_ref().map_or_else(
        || {
            if args.len() == 1 && args[0] == "door-attribution-deadline" {
                100
            } else if args.len() == 2 && !args[1].as_encoded_bytes().starts_with(b"git-") {
                super::compute::MAX_DEADLINE_MS
            } else {
                120_000
            }
        },
        |envelope| envelope.deadline_ms,
    );
    #[cfg(test)]
    let deadline_ms = STUB_TEST_BUDGET
        .with(std::cell::Cell::take)
        .unwrap_or(deadline_ms);
    // The service owns the command deadline; leave a bounded margin for its final frame.
    let mut deadline = started + Duration::from_millis(deadline_ms + 500);
    let words = args
        .iter()
        .map(|arg| arg.as_encoded_bytes().to_vec())
        .collect::<Vec<_>>();
    let request = workspace.as_ref().map_or_else(
        || json!({"schema":2,"argv":words,"deadline_ms":deadline_ms}),
        |envelope| json!(envelope),
    );
    #[cfg(test)]
    STUB_BEFORE_REQUEST_WRITE.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(&mut stream);
        }
    });
    if let Err(write_error) = frame_write_until(&mut stream, &request, deadline) {
        // A full door can send its capacity final and close before this write.
        // Preserve the write failure unless that already queued frame is valid.
        #[cfg(unix)]
        let readable = stream.set_nonblocking(true).is_ok();
        #[cfg(windows)]
        let readable = true;
        if readable
            && let Ok(frame) =
                frame_read_until(&mut stream, Instant::now() + Duration::from_secs(1))
            && early_capacity_final(&frame)
        {
            return Ok(frame);
        }
        return Err(write_error);
    }
    #[cfg(test)]
    STUB_REQUEST_SENT.with(|slot| {
        if let Some(sender) = slot.borrow_mut().take()
            && let Ok(clone) = stream.try_clone()
        {
            let _sent = sender.send(clone);
        }
    });
    let mut preflight_stderr = 0_usize;
    if compute_request {
        loop {
            let frame = frame_read_until(&mut stream, started + super::PEER_DEADLINE)
                .map_err(|error| if workspace.is_some() {
                    io::Error::new(error.kind(), "door-workspace-unavailable: installed door does not serve schema three; refresh its pinned copy")
                } else { error })?;
            #[cfg(test)]
            STUB_FIRST_FRAME_OBSERVED.with(|slot| {
                if let Some(sender) = slot.borrow_mut().take() {
                    let _sent = sender.send(());
                }
            });
            if workspace.is_some() && frame["schema"] != 3 {
                if preflight_stderr == 0 && early_capacity_final(&frame) {
                    return Ok(frame);
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "door-workspace-unavailable: installed door does not serve schema three; refresh its pinned copy",
                ));
            }
            if frame["type"] == "final" && frame["status"] == 125 {
                validate_final(&frame, 0, preflight_stderr)?;
                return Ok(frame);
            }
            if frame["type"] == "stderr" {
                let bytes = frame["bytes"]
                    .as_array()
                    .filter(|bytes| bytes.len() <= CHUNK)
                    .and_then(|bytes| {
                        bytes
                            .iter()
                            .map(|byte| byte.as_u64().and_then(|value| u8::try_from(value).ok()))
                            .collect::<Option<Vec<_>>>()
                    })
                    .ok_or_else(|| io::Error::other("door preflight output frame differs"))?;
                preflight_stderr = preflight_stderr.saturating_add(bytes.len());
                if preflight_stderr > OUTPUT_LIMIT {
                    return Err(io::Error::other("door preflight output limit exceeded"));
                }
                stderr.write_all(&bytes)?;
                stderr.flush()?;
                continue;
            }
            deadline = if workspace.is_some() {
                workspace_client_deadline(&frame)?
            } else {
                compute_client_deadline(&frame)?
            };
            break;
        }
    }
    let wait_credit = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sender_credit = Arc::clone(&wait_credit);
    let mut writer = stream.try_clone()?;
    let input_failure = Arc::new(Mutex::new(None));
    let sender_failure = Arc::clone(&input_failure);
    #[cfg(test)]
    let mut input_deadline = INPUT_DEADLINE.with(|slot| slot.borrow_mut().take());
    let sender = thread::spawn(move || {
        let mut buffer = [0_u8; CHUNK];
        let mut total = 0;
        loop {
            let current_deadline =
                deadline + Duration::from_millis(sender_credit.load(Ordering::Relaxed));
            if Instant::now() >= current_deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "door stdin deadline",
                ));
            }
            let read = if let Ok(read) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| input.read(&mut buffer)))
            {
                match read {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                }
            } else {
                *sender_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some((io::ErrorKind::Other, "door stdin sender panicked"));
                let _closed = super::lifetime::end_output(&writer);
                return Err(io::Error::other("door stdin sender panicked"));
            };
            if read == 0 {
                break;
            }
            total += read;
            if total > super::INPUT_LIMIT {
                *sender_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some((io::ErrorKind::InvalidInput, "door stdin exceeds limit"));
                let _closed = super::lifetime::end_output(&writer);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "door stdin exceeds limit",
                ));
            }
            let deadline = deadline + Duration::from_millis(sender_credit.load(Ordering::Relaxed));
            #[cfg(test)]
            let deadline = input_deadline.take().map_or(deadline, |ready| ready());
            if Instant::now() >= deadline {
                *sender_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some((io::ErrorKind::TimedOut, "door stdin deadline"));
                let _closed = super::lifetime::end_output(&writer);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "door stdin deadline",
                ));
            }
            super::write_all_until(&mut writer, &buffer[..read], deadline)?;
        }
        super::lifetime::end_output(&writer)
    });
    let mut received_out = 0_usize;
    let mut received_err = preflight_stderr;
    let mut bound = OUTPUT_LIMIT;
    let mut announced = false;
    let upload = args
        .last()
        .is_some_and(|arg| arg.as_encoded_bytes().starts_with(b"git-upload-pack '"));
    let mut registered = if upload { "absent" } else { "not-applicable" };
    let mut waiting_id = None::<String>;
    let final_reply = loop {
        let frame = frame_read_until(
            &mut stream,
            deadline
                + Duration::from_millis(wait_credit.load(Ordering::Relaxed))
                + Duration::from_secs(2),
        )?;
        if frame["schema"] != if workspace.is_some() { 3 } else { 2 } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "door response schema differs",
            ));
        }
        match frame["type"].as_str() {
            Some("waiting") if workspace.is_some() => {
                workspace_waiting(&frame, &mut stderr, &mut waiting_id)?;
            }
            Some("request-lock-wait") => {
                update_wait_credit(&frame, &wait_credit)?;
            }
            Some("limits") if upload && !announced && received_out == 0 && received_err == 0 => {
                bound = frame["bound"]
                    .as_u64()
                    .and_then(|bytes| usize::try_from(bytes).ok())
                    .filter(|bytes| (1..=MAX_UPLOAD_OUTPUT_LIMIT).contains(bytes))
                    .ok_or_else(|| io::Error::other("door output bound differs"))?;
                if !matches!(frame["registered"].as_str(), Some("present" | "absent"))
                    || (frame["registered"] == "absent" && bound != OUTPUT_LIMIT)
                {
                    return Err(io::Error::other("door output registration differs"));
                }
                registered = if frame["registered"] == "present" {
                    "present"
                } else {
                    "absent"
                };
                announced = true;
            }
            Some("stdout" | "stderr") => {
                let bytes = frame["bytes"]
                    .as_array()
                    .and_then(|bytes| {
                        (bytes.len() <= CHUNK)
                            .then_some(bytes)?
                            .iter()
                            .map(|byte| byte.as_u64().and_then(|value| u8::try_from(value).ok()))
                            .collect::<Option<Vec<_>>>()
                    })
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "door output frame differs")
                    })?;
                if received_out
                    .saturating_add(received_err)
                    .saturating_add(bytes.len())
                    > bound
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "door-output-limit-refusal bound={bound} output_bytes={} registered={registered}",
                            received_out
                                .saturating_add(received_err)
                                .saturating_add(bytes.len())
                        ),
                    ));
                }
                if frame["type"] == "stdout" {
                    received_out = received_out.saturating_add(bytes.len());
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                } else {
                    received_err = received_err.saturating_add(bytes.len());
                    stderr.write_all(&bytes)?;
                    stderr.flush()?;
                }
            }
            Some("final") => break frame,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "door frame kind differs",
                ));
            }
        }
    };
    validate_final(&final_reply, received_out, received_err)?;
    // A successful final frame gives the sender at most 500 ms to finish.
    // Open local input cannot hold the completed remote command indefinitely.
    #[cfg(unix)]
    let _closed = super::lifetime::end_output(&stream);
    // A write under way holds its direction up to the whole command's deadline. It is
    // left to its thread, which ends once the door closes the channel.
    #[cfg(windows)]
    let _closed = stream.shutdown_idle_write();
    if final_reply["status"] == 0 {
        let wait_until = Instant::now() + POST_FINAL_STDIN_WAIT;
        while !sender.is_finished() && Instant::now() < wait_until {
            thread::sleep(Duration::from_millis(1));
        }
    }
    let observed_failure = input_failure
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((kind, detail)) = observed_failure {
        return Err(io::Error::new(kind, detail));
    }
    if sender.is_finished() {
        match sender.join() {
            Ok(Ok(())) => {}
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(io::Error::other("door stdin sender panicked")),
        }
    }
    Ok(final_reply)
}

pub(super) fn stub_call(socket: &Address, args: &[OsString], input: &[u8]) -> io::Result<Value> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    stub_call_stream(
        socket,
        args,
        io::Cursor::new(input.to_vec()),
        &mut stdout,
        &mut stderr,
    )
}

#[cfg(all(test, unix))]
#[path = "."]
mod tests {
    use crate::door::tests::FixtureServer;
    use std::ffi::OsString;
    use std::fs;
    use std::io;
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::{
        HostRunner, Operation, Runner, checked_ref_packet, compute_client_deadline,
        compute_deadline_frame, read_owner_leaf, stub_call, stub_call_stream,
    };
    use crate::door::tests::{FIXTURE_HANG, FixtureClient, fixture_request};
    use crate::door::{Registration, Scope, frame_write_until, peer_uid, serve_request};
    use crate::requests::{
        Mode,
        modes::{ModeTarget, Rubric},
        store::tests::Fixture,
    };

    type SpawnDeadline = Box<dyn FnOnce() -> Instant + Send>;

    thread_local! {
        pub(super) static SPAWN_DEADLINE: std::cell::RefCell<Option<SpawnDeadline>> = const { std::cell::RefCell::new(None) };
    }

    use serde_json::Value;
    use std::net::Shutdown;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    /// ´test:unit:door-compute-worker-eof-is-framed-before-route-close´
    #[test]
    fn door_compute_worker_eof_is_framed_before_route_close() {
        struct FrameSink(Sender<Vec<u8>>);
        impl io::Write for FrameSink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.send(bytes.to_vec()).expect("frame receiver");
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (mut worker, service) = UnixStream::pair().expect("worker stream");
        let (frames, received) = mpsc::channel();
        let count = Arc::new(AtomicUsize::new(0));
        let ref_check = Arc::new(std::sync::atomic::AtomicU8::new(super::REF_NOT_REACHED));
        let ref_packet = Arc::new(std::sync::Mutex::new(None));
        let abort = Arc::new(super::Abort::new(Arc::new(
            super::super::lifetime::FirstCause::default(),
        )));
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pump = {
            let count = Arc::clone(&count);
            let ref_check = Arc::clone(&ref_check);
            let ref_packet = Arc::clone(&ref_packet);
            let abort = Arc::clone(&abort);
            let stopped = Arc::clone(&stopped);
            thread::spawn(move || {
                super::input_pump(
                    service,
                    FrameSink(frames),
                    None,
                    &count,
                    &ref_check,
                    &ref_packet,
                    &abort,
                    &stopped,
                    Instant::now() + FIXTURE_HANG,
                    true,
                )
            })
        };
        io::Write::write_all(&mut worker, b"abc").expect("worker input");
        worker.shutdown(Shutdown::Write).expect("worker EOF");
        assert_eq!(
            received.recv_timeout(FIXTURE_HANG).expect("size"),
            3_u32.to_be_bytes()
        );
        assert_eq!(received.recv_timeout(FIXTURE_HANG).expect("data"), b"abc");
        assert_eq!(
            received.recv_timeout(FIXTURE_HANG).expect("EOF"),
            0_u32.to_be_bytes()
        );
        stopped.store(true, Ordering::Relaxed);
        assert!(pump.join().expect("input pump").is_ok());
        assert_eq!(count.load(Ordering::Relaxed), 3);
    }

    type DrainHook = Box<dyn FnOnce(bool) + Send>;
    pub(super) type OutputHook = Box<dyn FnOnce(usize) + Send>;
    thread_local! {
        pub(super) static OUTPUT_WRITE_HOOK: std::cell::RefCell<Option<OutputHook>> = const { std::cell::RefCell::new(None) };
        static DRAIN_WAITING: std::cell::RefCell<Option<Box<dyn FnOnce() + Send>>> = const { std::cell::RefCell::new(None) };
        static DRAIN_STOPPED: std::cell::RefCell<Option<DrainHook>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn output_before_write(kind: &str, count: &AtomicUsize) {
        if kind == "stdout" {
            OUTPUT_WRITE_HOOK.with(|slot| {
                if let Some(hook) = slot.borrow_mut().take() {
                    hook(count.load(Ordering::Relaxed));
                }
            });
        }
    }
    pub(super) fn drain_waiting() {
        DRAIN_WAITING.with(|slot| {
            if let Some(hook) = slot.borrow_mut().take() {
                hook();
            }
        });
    }
    pub(super) fn drain_stopped(stopped: bool) {
        DRAIN_STOPPED.with(|slot| {
            if let Some(hook) = slot.borrow_mut().take() {
                hook(stopped);
            }
        });
    }

    thread_local! {
        pub(super) static AFTER_OUTPUT_DRAIN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    /// ´test:unit:door-final-waits-for-prior-writer-without-an-early-seal´
    #[test]
    fn door_final_waits_for_prior_writer_without_an_early_seal() {
        let (mut client, server) = FixtureClient::pair().expect("pair");
        client.shutdown(Shutdown::Write).expect("input ends");
        let registration = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            Scope::Work,
        )
        .expect("registration");
        let (events, observed) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let service = thread::spawn(move || {
            let wait = super::super::RequestWait::new(&server).expect("wait");
            let writer = Arc::clone(&wait.writer);
            let (ready, acquired) = std::sync::mpsc::channel();
            let holder = Arc::new(std::sync::Mutex::new(None));
            let retained = Arc::clone(&holder);
            AFTER_OUTPUT_DRAIN.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    *retained.lock().expect("holder") = Some(thread::spawn(move || {
                        let _writer = writer.lock().expect("prior writer");
                        ready.send(()).expect("writer held");
                        held.recv_timeout(FIXTURE_HANG).expect("release writer");
                    }));
                    acquired
                        .recv_timeout(FIXTURE_HANG)
                        .expect("writer owns lock");
                }));
            });
            let before = events.clone();
            super::super::BEFORE_TERMINAL_WRITE.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    before.send("final").expect("terminal reached");
                }));
            });
            let started = Instant::now();
            let result = super::serve_compute(
                &server,
                &registration,
                3000,
                Operation::ProbeEcho,
                &FakeRunner,
                started,
                started + FIXTURE_HANG,
                "no-queue",
                None,
                None,
                None,
                Some(&wait),
            );
            if result.is_err() {
                events.send("failed").expect("failure observed");
            }
            holder
                .lock()
                .expect("holder")
                .take()
                .expect("thread")
                .join()
                .expect("writer done");
            result
        });
        let event = observed
            .recv_timeout(FIXTURE_HANG)
            .expect("final or failure");
        release.send(()).expect("release writer");
        if event != "final" {
            let result = service.join().expect("service");
            panic!("writer contention failed before final: {result:?}");
        }
        let reply = client.answer();
        assert_eq!(reply["reason"], "door-complete");
        assert_eq!(reply["stdout_bytes"], 6);
        service.join().expect("service").expect("served");
    }

    /// ´test:unit:door-output-final-counts-and-seal-follow-delivery´
    #[test]
    fn door_output_final_counts_and_seal_follow_delivery() {
        ordered_output(false);
    }

    /// ´test:unit:door-output-drain-retains-request-lifetime´
    #[test]
    fn door_output_drain_retains_request_lifetime() {
        ordered_output(true);
    }

    /// ´test:unit:door-output-writer-expiry-preserves-deadline-cause´
    #[test]
    fn door_output_writer_expiry_preserves_deadline_cause() {
        let (server, _peer) = UnixStream::pair().expect("pair");
        let writer = Arc::new(std::sync::Mutex::new(super::Writer::new(server)));
        let held = writer.lock().expect("held writer");
        let cause = Arc::new(crate::door::lifetime::FirstCause::default());
        let abort = super::Abort::new(Arc::clone(&cause));
        let count = AtomicUsize::new(0);
        assert_eq!(
            super::send_output(&writer, "stdout", b"unsent", &count, &abort, Instant::now())
                .expect_err("spent writer deadline")
                .kind(),
            io::ErrorKind::TimedOut
        );
        // The pump's generic I/O fallback cannot replace the observed deadline.
        abort.stop(crate::door::lifetime::Cause::Transport);
        assert_eq!(cause.get(), Some(crate::door::lifetime::Cause::Deadline));
        assert_eq!(count.load(Ordering::Relaxed), 0);
        assert_eq!(held.stdout, 0);
    }

    fn ordered_output_hooks(
        events: &std::sync::mpsc::Sender<(&'static str, usize)>,
        held: std::sync::mpsc::Receiver<()>,
        resume: std::sync::mpsc::Receiver<()>,
        expire: bool,
    ) {
        let tx = events.clone();
        OUTPUT_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |count| {
                tx.send(("held", count)).expect("held event");
                held.recv_timeout(FIXTURE_HANG).expect("release pump");
            }));
        });
        let tx = events.clone();
        DRAIN_WAITING.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                tx.send(("draining", 0))
                    .expect("child exited, pump still held");
                resume.recv_timeout(FIXTURE_HANG).expect("resume drain");
            }));
        });
        let tx = events.clone();
        if expire {
            DRAIN_STOPPED.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |stopped| {
                    tx.send((if stopped { "stopped" } else { "not-stopped" }, 0))
                        .expect("stop observed");
                }));
            });
        }
    }

    fn assert_output_sealed(wait: &crate::door::RequestWait) {
        let count = AtomicUsize::new(0);
        let abort = super::Abort::new(Arc::clone(&wait.cause));
        assert!(
            super::send_output(
                &wait.writer,
                "stdout",
                b"late",
                &count,
                &abort,
                Instant::now() + FIXTURE_HANG
            )
            .is_err(),
            "final seals output"
        );
    }

    fn ordered_output(expire: bool) {
        let (mut client, server) = FixtureClient::pair().expect("pair");
        client.shutdown(Shutdown::Write).expect("input EOF");
        let row = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            Scope::Work,
        )
        .expect("row");
        let started = Instant::now();
        let (start, clock) = crate::door::lifetime::Start::controlled(started);
        let (events, observed) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::sync_channel(1);
        let (go, resume) = std::sync::mpsc::sync_channel(1);
        let service = thread::spawn(move || {
            let wait = crate::door::RequestWait::new(&server)
                .expect("wait")
                .with_lifetime(start, true, &server)
                .expect("life");
            ordered_output_hooks(&events, held, resume, expire);
            let complete = |reply: &Value| {
                events
                    .send((
                        "complete",
                        usize::try_from(reply["stdout_bytes"].as_u64().unwrap_or_default())
                            .expect("delivered count"),
                    ))
                    .expect("complete event");
                Ok(())
            };
            let reply = super::serve_compute(
                &server,
                &row,
                3000,
                Operation::ProbeEcho,
                &FakeRunner,
                started,
                started + FIXTURE_HANG,
                "no-queue",
                None,
                None,
                Some(&complete),
                Some(&wait),
            )
            .expect("serve");
            assert_output_sealed(&wait);
            reply
        });
        let mut seen = Vec::new();
        while seen.len() < 2 {
            let event = observed
                .recv_timeout(FIXTURE_HANG)
                .expect("held and draining events");
            assert_ne!(event.0, "complete", "final cannot precede held output");
            if event.0 == "held" {
                assert_eq!(event.1, 0, "unsent chunk is not delivered");
            }
            seen.push(event.0);
        }
        assert!(seen.contains(&"held") && seen.contains(&"draining"));
        if expire {
            clock.advance(240_000);
        }
        go.send(()).expect("drain continuation");
        if expire {
            assert_eq!(
                observed.recv_timeout(FIXTURE_HANG).expect("typed stop").0,
                "stopped"
            );
        }
        release.send(()).expect("pump continuation");
        let reply = client.answer();
        assert_eq!(reply["stdout_bytes"], if expire { 0 } else { 6 });
        assert_eq!(reply["status"], if expire { 125 } else { 0 });
        assert_eq!(
            reply["stop_cause"],
            if expire { "deadline" } else { "child-exit" }
        );
        assert_eq!(
            observed
                .recv_timeout(FIXTURE_HANG)
                .expect("durable completion"),
            ("complete", if expire { 0 } else { 6 })
        );
        assert_eq!(
            crate::door::tests::as_sent(&service.join().expect("join")),
            reply
        );
        let mut byte = [0];
        assert_eq!(
            std::io::Read::read(client.wire(), &mut byte).expect("EOF after final"),
            0
        );
        #[allow(clippy::print_stderr)] // Captured ordering evidence.
        {
            eprintln!("DELIVERY-FINAL {reply}");
        }
    }

    struct FakeRunner;

    /// ´test:unit:compute-ending-retains-supplied-bound-without-a-remote-anchor´
    #[test]
    fn compute_ending_retains_supplied_bound_without_a_remote_anchor() {
        struct Capture(std::sync::Mutex<Option<f64>>);
        impl Runner for Capture {
            fn spawn(&self, row: &Registration, operation: Operation) -> io::Result<Child> {
                FakeRunner.spawn(row, operation)
            }
            fn spawn_compute(
                &self,
                row: &Registration,
                _: &[String],
                seconds: f64,
            ) -> io::Result<Child> {
                *self.0.lock().expect("capture") = Some(seconds);
                self.spawn(row, Operation::Compute)
            }
        }
        let row = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            Scope::Work,
        )
        .expect("row");
        let (server, _peer) = UnixStream::pair().expect("pair");
        let wait = crate::door::RequestWait::new(&server).expect("wait");
        let inner = Capture(std::sync::Mutex::new(None));
        let words = ["git".to_owned(), "status".to_owned()];
        let runner = super::ComputeRunner {
            inner: &inner,
            words: &words,
            deadline: Instant::now() + FIXTURE_HANG,
            registered_deadline_ms: 120_000,
            wait: Some(&wait),
        };
        let mut child = runner.spawn(&row, Operation::Compute).expect("spawn");
        drop(child.stdin.take());
        assert!(child.wait().expect("reap").success());
        let seconds = inner.0.lock().expect("supplied seconds").expect("captured");
        let ending = wait.ending.lock().expect("ending");
        assert_eq!(
            ending["remote"]["configured_seconds"],
            json!(seconds.max(0.001))
        );
        let host = HostRunner {
            compute_deadlines: Vec::new(),
            alias: "fixture".to_owned(),
            node: super::AuthenticatedNode("fixture-node".to_owned()),
            ssh_options: Vec::new(),
            ssh_config_sha256: String::new(),
            mirror_root: "/mirrors".to_owned(),
            node_root: "/node".to_owned(),
            key_path: PathBuf::from("/key"),
            upload_output_limit: None,
            compute_wrapper: Some("/wrapper".to_owned()),
            compute_environment: Some(json!({})),
        };
        let command = host
            .compute_command(&row, &words, seconds)
            .expect("actual wrapper");
        let remote = command
            .get_args()
            .last()
            .expect("remote command")
            .to_str()
            .expect("text");
        let timeout = remote
            .split("exec /usr/bin/timeout -k ")
            .nth(1)
            .expect("timeout argv");
        let mut argv = timeout.split_whitespace();
        let kill: f64 = argv.next().expect("kill grace").parse().expect("seconds");
        let term: f64 = argv.next().expect("TERM bound").parse().expect("seconds");
        assert_eq!(ending["remote"]["bound_seconds"], json!(term + kill));
        assert_eq!(ending["remote"]["start"], "unobserved");
        assert!(ending["remote"]["local_spawn_unix_ns"].as_str().is_some());
        assert!(ending["remote"].get("ends_by").is_none());
        drop(ending);
    }

    /// ´test:unit:door-lock-credit-is-cumulative-bounded-and-strict´
    #[test]
    fn door_lock_credit_is_cumulative_bounded_and_strict() {
        let credit = std::sync::atomic::AtomicU64::new(0);
        for total in [0, 50, 50, super::super::MAX_LOCK_WAIT_CREDIT_MS] {
            super::update_wait_credit(
                &json!({"schema":2,"type":"request-lock-wait","wait_ms":total}),
                &credit,
            )
            .expect("cumulative credit");
            assert_eq!(credit.load(std::sync::atomic::Ordering::Relaxed), total);
        }
        for frame in [
            json!({"schema":2,"type":"request-lock-wait","wait_ms":1}),
            json!({"schema":2,"type":"request-lock-wait","wait_ms":120_001}),
            json!({"schema":2,"type":"request-lock-wait","wait_ms":"120_000"}),
            json!({"schema":2,"type":"request-lock-wait","wait_ms":120_000,"extra":true}),
            json!({"schema":1,"type":"request-lock-wait","wait_ms":120_000}),
        ] {
            assert_eq!(
                super::update_wait_credit(&frame, &credit)
                    .expect_err("refuse invalid credit")
                    .to_string(),
                "door request lock wait frame differs"
            );
            assert_eq!(
                credit.load(std::sync::atomic::Ordering::Relaxed),
                120_000,
                "refusal changes no deadline"
            );
        }
        let (mut client, service) = FixtureClient::pair().expect("credit stream");
        let wait = super::super::RequestWait::new(&service).expect("wait accounting");
        wait.credit(Duration::from_secs(3600));
        wait.credit(Duration::from_secs(3600));
        assert_eq!(wait.elapsed(), Duration::from_secs(120));
        let frame =
            super::super::frame_read_until(client.wire(), Instant::now() + Duration::from_secs(2))
                .expect("bounded credit frame");
        assert_eq!(
            frame,
            json!({"schema":2,"type":"request-lock-wait","wait_ms":120_000})
        );
        let mut reply = json!({});
        wait.report(&mut reply);
        assert_eq!(reply["request_lock_wait_ms"], 7_200_000);
        assert_eq!(reply["request_lock_wait_credit_ms"], 120_000);
        assert_eq!(reply["request_lock_wait_credit_cap_ms"], 120_000);
    }

    /// ´test:unit:compute-deadline-announcement-keeps-the-remaining-window´
    #[test]
    fn compute_deadline_announcement_keeps_the_remaining_window() {
        let frame = compute_deadline_frame(
            3_600_000,
            3_600_000,
            Instant::now() + Duration::from_millis(10),
        );
        let deadline = compute_client_deadline(&frame).expect("remaining window");
        assert!(deadline <= Instant::now() + Duration::from_millis(510));
        for (key, value) in [
            ("schema", json!(3)),
            ("type", json!("final")),
            ("remaining_ms", json!(3_600_001)),
            ("remaining_ms", json!(-1)),
            ("remaining_ms", json!("10")),
            ("registered_deadline_ms", json!(86_400_001)),
            ("registered_deadline_ms", json!(1000)),
            ("request_deadline_ms", json!(0)),
            ("request_deadline_ms", json!(3_600_001)),
            ("extra", json!(true)),
        ] {
            let mut invalid = frame.clone();
            invalid[key] = value;
            assert!(compute_client_deadline(&invalid).is_err(), "{invalid}");
        }
        for key in [
            "schema",
            "type",
            "remaining_ms",
            "request_deadline_ms",
            "registered_deadline_ms",
        ] {
            let mut missing = frame.clone();
            missing.as_object_mut().expect("frame").remove(key);
            assert!(compute_client_deadline(&missing).is_err(), "{key}");
        }
    }

    /// ´test:unit:door-input-write-retries-interruption-without-extending-deadline´
    #[test]
    fn door_input_write_retries_interruption_without_extending_deadline() {
        struct InterruptedWriter {
            interrupted: bool,
            bytes: Vec<u8>,
        }
        impl io::Write for InterruptedWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                self.bytes.push(bytes[0]);
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = InterruptedWriter {
            interrupted: false,
            bytes: Vec::new(),
        };
        super::write_input_until(
            &mut writer,
            b"payload",
            Instant::now() + super::super::tests::FIXTURE_HANG,
        )
        .expect("retry and partial writes");
        assert_eq!(writer.bytes, b"payload");
        assert_eq!(
            super::write_input_until(&mut writer, b"later", Instant::now())
                .expect_err("deadline unchanged")
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(writer.bytes, b"payload");
    }

    /// ´test:unit:door-ssh-options-select-alias-with-first-value-precedence´
    #[test]
    fn door_ssh_options_select_alias_with_first_value_precedence() {
        let source = b"Host other\nHostName wrong\nHost fixture\nHostName selected\nUser account\nUserKnownHostsFile /keys\nStrictHostKeyChecking yes\nHost *\nHostName default\nPort 22\n";
        let options = super::checked_ssh_options(source, "fixture").expect("selected stanza");
        assert!(options.contains(&"hostname=selected".to_owned()));
        assert!(options.contains(&"port=22".to_owned()));
        assert!(
            !options
                .iter()
                .any(|word| word.contains("wrong") || word.contains("default"))
        );
        for source in [
            "Host fix*\nHostName host\n",
            "Host fixture other\nHostName host\n",
            "Host fixture\nHostname host\nUnknownOption value\n",
        ] {
            assert_eq!(
                super::checked_ssh_options(source.as_bytes(), "fixture")
                    .expect_err("unsupported stanza")
                    .kind,
                "door-compute-registration"
            );
        }
    }

    /// The registered alias may repeat the door's fixed identity-only setting, but cannot weaken it.
    /// ´claim:door:registered-identities-only´
    /// ´test:unit:door-ssh-identities-only-matches-transport´
    #[test]
    fn door_ssh_identities_only_matches_transport() {
        for value in ["yes", "YES"] {
            let source = format!("Host fixture\nIdentitiesOnly {value}\n");
            let options = super::checked_ssh_options(source.as_bytes(), "fixture")
                .expect("fixed identity policy");
            assert!(options.contains(&format!("identitiesonly={value}")));
        }
        for value in ["no", "ask", "yes,no"] {
            let source = format!("Host fixture\nIdentitiesOnly {value}\n");
            let error = super::checked_ssh_options(source.as_bytes(), "fixture")
                .expect_err("conflicting identity policy");
            assert_eq!(error.kind, "door-compute-registration");
            assert!(error.detail.contains("identitiesonly must be yes"));
        }
    }

    /// ´test:unit:door-ssh-value-refusals-name-directive´
    #[test]
    fn door_ssh_value_refusals_name_directive() {
        for (source, detail) in [
            ("HostName", "SSH directive HostName lacks a value"),
            ("Port=", "SSH directive port requires one literal value"),
            (
                "User first second",
                "SSH directive user requires one literal value",
            ),
        ] {
            let error = super::checked_ssh_options(source.as_bytes(), "fixture")
                .expect_err("invalid directive value");
            assert_eq!(error.kind, "door-compute-registration");
            assert_eq!(error.detail, detail);
        }
    }

    /// # Panics
    /// Panics only if a fixed batch policy is rejected or a conflicting value is admitted.
    /// ´test:unit:door-ssh-batch-mode-matches-transport´
    #[test]
    fn door_ssh_batch_mode_matches_transport() {
        for separator in [" ", "="] {
            for value in ["yes", "YES", "no", "ask", "yes,no"] {
                let source = format!("Host *\nBatchMode{separator}{value}\n");
                let result = super::checked_ssh_options(source.as_bytes(), "fixture");
                if value.eq_ignore_ascii_case("yes") {
                    assert!(
                        result
                            .expect("fixed batch policy")
                            .contains(&format!("batchmode={value}"))
                    );
                } else {
                    let error = result.expect_err("conflicting batch policy");
                    assert_eq!(error.kind, "door-compute-registration");
                    assert_eq!(error.detail, "SSH directive batchmode must be yes");
                }
            }
        }
    }

    struct InterruptedInput {
        interrupted: bool,
        bytes: io::Cursor<Vec<u8>>,
    }

    impl io::Read for InterruptedInput {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.bytes.read(buffer)
        }
    }

    /// ´test:unit:door-stub-and-output-pump-retry-interrupted-reads´
    #[test]
    fn door_stub_and_output_pump_retry_interrupted_reads() {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        let source = || InterruptedInput {
            interrupted: false,
            bytes: io::Cursor::new(b"payload".to_vec()),
        };
        let (_temp, socket, server) = fixture_stub(Scope::Work);
        let mut output = Vec::new();
        let reply = stub_call_stream(
            &socket,
            &["door-attribution-probe".into()],
            source(),
            &mut output,
            io::sink(),
        )
        .expect("interrupted input survives");
        server.join().expect("server").expect("request");
        assert_eq!(reply["status"], 0);
        assert_eq!(output, b"READY\npayload");
        let (mut reader, writer) = FixtureClient::pair().expect("pair");
        let total = Arc::new(AtomicUsize::new(0));
        let count = Arc::new(AtomicUsize::new(0));
        let abort = Arc::new(super::Abort::new(Arc::new(
            crate::door::lifetime::FirstCause::default(),
        )));
        let deadline = Instant::now() + Duration::from_secs(5);
        super::output_pump(
            source(),
            &Arc::new(Mutex::new(super::Writer::new(writer.into_wire()))),
            "stdout",
            &total,
            &count,
            &abort,
            deadline,
            None,
            100,
        )
        .expect("interrupted node output survives");
        let frame = super::super::frame_read_until(reader.wire(), deadline).expect("output frame");
        assert_eq!(frame["bytes"], json!(b"payload".to_vec()));
        assert_eq!(count.load(Ordering::Relaxed), 7);
        assert_eq!(total.load(Ordering::Relaxed), 7);
    }

    fn ssh_fixture_output(command: &mut Command) -> io::Result<std::process::Output> {
        crate::fixture_exec::output(command)
    }

    /// ´test:unit:door-ssh-fixture-output-retries-a-held-writer´
    #[test]
    fn door_ssh_fixture_output_retries_a_held_writer() {
        use std::io::Write as _;
        let fixture = tempfile::tempdir().expect("fixture");
        let script = fixture.path().join("ssh");
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&script)
            .expect("script writer");
        writer
            .write_all(b"#!/bin/sh\nexit 0\n")
            .expect("script bytes");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("script mode");
        assert_eq!(
            Command::new(&script)
                .output()
                .expect_err("a plain fixture exec races the open writer")
                .raw_os_error(),
            Some(nix::libc::ETXTBSY)
        );
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            writer.sync_all().expect("script sync");
            drop(writer);
        });
        let output = ssh_fixture_output(&mut Command::new(&script)).expect("retrying SSH fixture");
        release.join().expect("writer release");
        assert!(output.status.success());
    }

    /// ´test:unit:door-stub-keeps-input-failures-over-successful-final-frame´
    #[test]
    fn door_stub_keeps_input_failures_over_successful_final_frame() {
        struct PanicInput(Receiver<()>);
        impl io::Read for PanicInput {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                self.0.recv().map_err(io::Error::other)?;
                panic!("fixture input panic");
            }
        }
        let fixture = tempfile::tempdir().expect("stub socket fixture");
        let socket =
            crate::fixture_exec::fixture_socket_path(fixture.path().join("capability.sock"));
        let listener = UnixListener::bind(&socket).expect("fixture listener");
        let server = thread::spawn(move || {
            let mut peer = FixtureServer::accept(&listener).expect("fixture accept");
            let deadline = Instant::now() + Duration::from_secs(5);
            let _request = fixture_request(&mut peer).expect("stub request");
            io::copy(&mut peer, &mut io::sink()).expect("drain input");
            frame_write_until(&mut peer, &json!({"schema":2,"type":"final",
                "status":0,"reason":"door-complete","ref_check":"not-applicable","stdout_bytes":0,"stderr_bytes":0,
                "queue_state":"no-queue","queue_wall_seconds":null,
                "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}), deadline)
            .expect("success frame");
        });
        let input = io::Cursor::new(vec![7_u8; crate::door::INPUT_LIMIT + 1]);
        let error = stub_call_stream(
            &socket,
            &[OsString::from("door-attribution-probe")],
            input,
            io::sink(),
            io::sink(),
        )
        .expect_err("oversized input must survive success frame");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("door stdin exceeds limit"));
        server.join().expect("fixture server");

        let socket = crate::fixture_exec::fixture_socket_path(fixture.path().join("panic.sock"));
        let listener = UnixListener::bind(&socket).expect("panic fixture listener");
        let (permit, ready) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut peer = FixtureServer::accept(&listener).expect("panic fixture accept");
            let deadline = Instant::now() + Duration::from_secs(5);
            let _request = fixture_request(&mut peer).expect("panic stub request");
            permit.send(()).expect("release panic input");
            io::copy(&mut peer, &mut io::sink()).expect("drain panic input");
            frame_write_until(&mut peer, &json!({"schema":2,"type":"final",
                "status":0,"reason":"door-complete","ref_check":"not-applicable","stdout_bytes":0,"stderr_bytes":0,
                "queue_state":"no-queue","queue_wall_seconds":null,
                "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}), deadline)
            .expect("panic success frame");
        });
        let error = stub_call_stream(
            &socket,
            &[OsString::from("door-attribution-probe")],
            PanicInput(ready),
            io::sink(),
            io::sink(),
        )
        .expect_err("panicked sender must survive success frame");
        assert!(error.to_string().contains("door stdin sender panicked"));
        server.join().expect("panic fixture server");
    }

    /// ´test:unit:door-stub-keeps-input-deadline-over-successful-final-frame´
    #[test]
    fn door_stub_keeps_input_deadline_over_successful_final_frame() {
        struct LateInput(bool);
        impl io::Read for LateInput {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Ok(0);
                }
                buffer[0] = 7;
                Ok(1)
            }
        }
        let fixture = tempfile::tempdir().expect("stub deadline fixture");
        let socket = crate::fixture_exec::fixture_socket_path(fixture.path().join("deadline.sock"));
        let listener = UnixListener::bind(&socket).expect("fixture listener");
        let server = thread::spawn(move || {
            let mut peer = FixtureServer::accept(&listener).expect("fixture accept");
            let deadline = Instant::now() + super::super::tests::FIXTURE_HANG;
            let _request = fixture_request(&mut peer).expect("stub request");
            io::copy(&mut peer, &mut io::sink()).expect("drain input");
            frame_write_until(&mut peer, &json!({"schema":2,"type":"final",
                    "status":0,"reason":"door-complete","ref_check":"not-applicable","stdout_bytes":0,"stderr_bytes":0,
                    "queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}), deadline)
            .expect("success frame");
        });
        super::STUB_TEST_BUDGET.with(|slot| slot.set(Some(120_000)));
        super::INPUT_DEADLINE.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(Instant::now));
        });
        let error = stub_call_stream(
            &socket,
            &[OsString::from("door-attribution-deadline")],
            LateInput(false),
            io::sink(),
            io::sink(),
        )
        .expect_err("late input must survive success frame");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("door stdin deadline"));
        server.join().expect("fixture server");
    }

    /// ´test:unit:door-stub-success-frame-ends-open-or-broken-input´
    #[test]
    fn door_stub_success_frame_ends_open_or_broken_input() {
        struct OpenInput(mpsc::Receiver<()>);
        impl io::Read for OpenInput {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                self.0.recv().map_err(io::Error::other)?;
                Ok(0)
            }
        }
        let fixture = tempfile::tempdir().expect("stub fixture");
        for open in [true, false] {
            let socket = crate::fixture_exec::fixture_socket_path(fixture.path().join(if open {
                "open.sock"
            } else {
                "broken.sock"
            }));
            let listener = UnixListener::bind(&socket).expect("fixture listener");
            let server = thread::spawn(move || {
                let mut peer = FixtureServer::accept(&listener).expect("fixture accept");
                let deadline = Instant::now() + super::super::tests::FIXTURE_HANG;
                let _request = fixture_request(&mut peer).expect("request frame");
                let _closed = peer.shutdown(std::net::Shutdown::Read);
                frame_write_until(&mut peer, &json!({"schema":2,"type":"final",
                    "status":0,"reason":"door-complete","ref_check":"not-applicable","stdout_bytes":0,"stderr_bytes":0,
                    "queue_state":"no-queue","queue_wall_seconds":null,
                    "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}), deadline)
                .expect("success frame");
            });
            let (release, receiver) = mpsc::channel();

            let reply = if open {
                stub_call_stream(
                    &socket,
                    &[OsString::from("door-attribution-probe")],
                    OpenInput(receiver),
                    io::sink(),
                    io::sink(),
                )
            } else {
                stub_call_stream(
                    &socket,
                    &[OsString::from("door-attribution-probe")],
                    io::Cursor::new(vec![7_u8; 2 * 1024 * 1024]),
                    io::sink(),
                    io::sink(),
                )
            }
            .expect("successful final status");
            assert_eq!(reply["status"], 0);
            // The open reader is still parked: returning this final must not
            // depend on its EOF. Release it only after observing the answer.
            let _released = release.send(());
            server.join().expect("fixture server");
        }
    }

    /// ´test:unit:door-route-reader-is-bound-to-held-directory´
    #[test]
    fn door_route_reader_is_bound_to_held_directory() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let fixture = tempfile::tempdir().expect("route fixture");
        let route = fixture.path().join("route.json");
        fs::write(&route, b"fixture").expect("fixture route");
        let mut permissions = fs::metadata(&route).expect("route metadata").permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(&route, permissions).expect("route mode");
        let held = fs::File::open(fixture.path()).expect("held route directory");
        let owner = nix::unistd::Uid::effective().as_raw();
        assert_eq!(
            read_owner_leaf(&held, "route.json", owner).expect("bound read"),
            b"fixture"
        );
        fs::remove_file(&route).expect("replace fixture route");
        symlink(fixture.path().join("elsewhere"), &route).expect("fixture link");
        assert_eq!(
            read_owner_leaf(&held, "route.json", owner)
                .expect_err("link refusal")
                .kind,
            "door-compute-registration"
        );
    }

    /// # Panics
    /// Panics only if fixture setup fails or transport admits unregistered or stale facts.
    /// ´test:unit:door-ssh-command-uses-only-registered-key-and-fixed-environment´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn door_ssh_command_uses_only_registered_key_and_fixed_environment() {
        let fixture = tempfile::tempdir().expect("route fixture");
        let home = fixture.path();
        let config = home.join(".config/loops/alpha");
        for directory in [
            home.to_path_buf(),
            home.join(".config"),
            home.join(".config/loops"),
            config.clone(),
        ] {
            fs::create_dir_all(&directory).expect("fixture directory");
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .expect("private fixture home");
        }
        let key_path = config.join("door-key");
        let route = json!({"schema":1,"loop":"alpha","alias":"fixture",
            "mirror_root":"~/mirrors","node_root":"/srv/loops/loop-a","key_path":key_path,"compute_wrapper":"/opt/fixture/bin/report","compute_environment":json!({"RUSTUP_HOME":"/opt/fixture/rustup","PATH":"/opt/fixture/tools:/opt/fixture/cargo/bin:/usr/bin:/bin","PUBLIC_PACK_TEST_LINTER":"/opt/fixture/tools/superloop-lint"})});
        let registered_config = crate::door_node::fixture(&config);
        for (name, bytes) in [
            (
                "door-compute-registration.json",
                serde_json::to_vec(&route).expect("route"),
            ),
            ("door-ssh_config", registered_config.clone()),
        ] {
            let path = config.join(name);
            fs::write(&path, bytes).expect("fixture route file");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("private route mode");
        }
        let held = fs::File::open(&config).expect("held config");
        let runner = HostRunner::load(
            &held,
            &config,
            "alpha",
            nix::unistd::Uid::effective().as_raw(),
        )
        .expect("registered route");
        assert_eq!(runner.node.name(), "fixture-node");
        assert_eq!(
            runner.workspace_command().get_args().last(),
            Some(std::ffi::OsStr::new(
                "/usr/local/libexec/superloop/superloop-lane-node-exec"
            ))
        );
        assert_eq!(runner.probe_route()["key_path"], route["key_path"]);
        let owner = nix::unistd::Uid::effective().as_raw();
        fs::write(
            config.join("door-ssh_config"),
            b"Host fixture\nHostName stale.invalid\n",
        )
        .expect("stale derivative");
        assert_eq!(
            HostRunner::load(&held, &config, "alpha", owner)
                .err()
                .expect("drift refusal")
                .kind,
            "door-node-derived-drift"
        );
        // Restoring the pathname after the read must not bless the stale pinned bytes.
        let refusal = HostRunner::load_with(&held, &config, "alpha", owner, || {
            fs::write(config.join("replacement"), &registered_config).expect("valid replacement");
            fs::set_permissions(
                config.join("replacement"),
                fs::Permissions::from_mode(0o600),
            )
            .expect("replacement mode");
            fs::rename(config.join("replacement"), config.join("door-ssh_config"))
                .expect("replace after pin");
        })
        .err()
        .expect("pinned drift refusal");
        assert_eq!(refusal.kind, "door-node-derived-drift");
        // Neither the record nor known-hosts may be obtained through a new directory pathname.
        fs::write(config.join("door-known_hosts"), b"stale key\n").expect("stale known hosts");
        let relocated = config.with_file_name("held-alpha");
        let refusal = HostRunner::load_with(&held, &config, "alpha", owner, || {
            fs::rename(&config, &relocated).expect("move held configuration");
            fs::create_dir(&config).expect("replacement directory");
            fs::set_permissions(&config, fs::Permissions::from_mode(0o700))
                .expect("directory mode");
            crate::door_node::fixture(&config);
            fs::write(
                config.join("door-compute-registration.json"),
                serde_json::to_vec(&route).expect("route bytes"),
            )
            .expect("replacement route");
            fs::set_permissions(
                config.join("door-compute-registration.json"),
                fs::Permissions::from_mode(0o600),
            )
            .expect("route mode");
        })
        .err()
        .expect("held directory drift refusal");
        assert_eq!(refusal.kind, "door-node-derived-drift");
        fs::remove_dir_all(&config).expect("remove replacement directory");
        fs::rename(&relocated, &config).expect("restore held configuration");
        crate::door_node::fixture(&config);
        let mut changed_route = route.clone();
        changed_route["alias"] = json!("other");
        HostRunner::load_with(&held, &config, "alpha", owner, || {
            fs::write(
                config.join("door-compute-registration.json"),
                serde_json::to_vec(&changed_route).expect("changed route bytes"),
            )
            .expect("replace route after parse");
        })
        .expect("verify against already parsed route alias");
        fs::write(
            config.join("door-compute-registration.json"),
            serde_json::to_vec(&route).expect("route bytes"),
        )
        .expect("restore route");
        fs::remove_file(config.join("door-node-registration.json")).expect("remove registration");
        fs::write(
            config.join("door-ssh_config"),
            b"Host fixture\nProxyCommand false\n",
        )
        .expect("legacy directive");
        let refusal = HostRunner::load(&held, &config, "alpha", owner)
            .err()
            .expect("legacy refusal before parser");
        assert_eq!(refusal.kind, "door-node-unregistered-files");
        assert!(
            refusal.detail.contains("door-ssh_config")
                && refusal.detail.contains("door-known_hosts")
        );
        crate::door_node::fixture(&config);

        let registration = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            crate::door::Scope::Work,
        )
        .expect("registration");
        let command = runner
            .compute_command(&registration, &["git".to_owned(), "diff".to_owned()], 120.0)
            .expect("compute command");
        let remote = command
            .get_args()
            .last()
            .expect("remote")
            .to_str()
            .expect("UTF-8");
        assert!(remote.ends_with(&format!("'~/mirrors/R.git' 'R' '/srv/loops/loop-a' 120 '[\"git\",\"diff\"]' '/opt/fixture/bin/report' '{}'; else echo DOOR-COMPUTE-TOOL-REFUSAL >&2; exit 127; fi", route["compute_environment"])));

        assert!(!key_path.exists(), "the lane never makes or opens the key");
        for (directive, family) in [
            ("IdentityFile=other", "identity"),
            ("IdentityFile2 other", "identity"),
            ("  certificatefile other", "identity"),
            ("IdentityAgent other", "identity"),
            ("PKCS11Provider other", "identity"),
            ("SecurityKeyProvider other", "identity"),
            ("SmartcardDevice other", "identity"),
            ("AddKeysToAgent yes", "identity"),
            ("ControlMaster yes", "shared-connection"),
            ("ControlPath other", "shared-connection"),
            ("ControlPersist yes", "shared-connection"),
            ("Include other", "inclusion"),
            ("Match exec true", "matching"),
            ("mAtCh=all", "matching"),
            ("ProxyCommand true", "command"),
            ("ProxyJump other", "command"),
            ("LocalCommand true", "command"),
            ("PermitLocalCommand yes", "command"),
            ("KnownHostsCommand true", "command"),
            ("RemoteCommand true", "command"),
            ("ForwardAgent yes", "forwarding"),
            ("ForwardX11 yes", "forwarding"),
            ("ForwardX11Trusted yes", "forwarding"),
            ("ForwardX11Timeout 10", "forwarding"),
            ("LocalForward 1000 localhost:1000", "forwarding"),
            ("RemoteForward 1000 localhost:1000", "forwarding"),
            ("DynamicForward 1000", "forwarding"),
            ("PermitRemoteOpen any", "forwarding"),
            ("GatewayPorts yes", "forwarding"),
            ("Tunnel yes", "forwarding"),
            ("TunnelDevice any:any", "forwarding"),
            ("ForkAfterAuthentication yes", "session-control"),
            ("StdinNull yes", "session-control"),
            ("SessionType none", "session-control"),
        ] {
            let refusal = super::checked_ssh_options(
                format!("Host fixture\n{directive}\n").as_bytes(),
                "fixture",
            )
            .expect_err("forbidden directive refusal");
            assert_eq!(refusal.kind, "door-compute-registration");
            assert_eq!(
                refusal.detail,
                format!(
                    "SSH config {family} directive {} is forbidden",
                    directive
                        .trim_start()
                        .split(['=', ' ', '\t'])
                        .next()
                        .expect("directive")
                )
            );
        }
        for (bytes, detail) in [
            (vec![0xff], "SSH config is not UTF-8"),
            (
                b"Host fixture\nHostName other\\name\n".to_vec(),
                "SSH config backslash in directive HostName is forbidden",
            ),
            (
                b"Host fixture\n\"ProxyCommand\" true\n".to_vec(),
                "SSH config quote in directive \"ProxyCommand\" is forbidden",
            ),
            (
                b"Host fixture\nProxy\"Command\" true\n".to_vec(),
                "SSH config quote in directive Proxy\"Command\" is forbidden",
            ),
            (
                b"Host fixture\n\"Match\" exec true\n".to_vec(),
                "SSH config quote in directive \"Match\" is forbidden",
            ),
        ] {
            let refusal =
                super::checked_ssh_options(&bytes, "fixture").expect_err("invalid config refusal");
            assert_eq!(refusal.kind, "door-compute-registration");
            assert_eq!(refusal.detail, detail);
        }
        fs::write(config.join("door-ssh_config"), &registered_config)
            .expect("restore fixture config");
        // The loaded runner must retain checked bytes even when the owner's
        // configuration pathname is replaced before spawning SSH.
        fs::write(
            config.join("replacement"),
            b"Host fixture\nProxyCommand false\n",
        )
        .expect("replacement config");
        fs::rename(config.join("replacement"), config.join("door-ssh_config"))
            .expect("replace checked pathname");
        let checked_digest = super::ssh_config_digest(&registered_config);
        let replacement_digest = super::ssh_config_digest(
            &fs::read(config.join("door-ssh_config")).expect("replacement bytes"),
        );
        assert_ne!(checked_digest, replacement_digest);
        assert_eq!(
            runner.retirement_route()["ssh_config_sha256"],
            checked_digest
        );
        let script = config.join("fixture-ssh");
        crate::fixture_exec::write_executable(&script, b"#!/usr/bin/python3\nimport json,os,sys\nprint(json.dumps({'args':sys.argv[1:],'env':sorted(os.environ)}))\n")
            .expect("closed and synced fixture executable");
        let registration = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            Scope::Work,
        )
        .expect("fixture registration");
        assert_eq!(
            runner.allowed(
                &[
                    b"-o".to_vec(),
                    b"SendEnv=GIT_PROTOCOL".to_vec(),
                    b"fixture".to_vec(),
                    b"git-upload-pack '~/mirrors/R.git'".to_vec(),
                ],
                &registration,
            ),
            Some(Operation::GitUploadV2)
        );
        let output = ssh_fixture_output(&mut runner.command_for(
            &script,
            &registration,
            Operation::GitUploadV2,
        ))
        .expect("fixture command output");
        assert!(output.status.success());
        let document: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("fixture command json");
        let args = document["args"].as_array().expect("args");
        let words = args
            .iter()
            .map(|word| word.as_str().expect("word"))
            .collect::<Vec<_>>();
        assert_eq!(words[0..2], ["-F", "none"]);
        for option in [
            "hostname=192.0.2.1",
            "user=fixture",
            "port=2222",
            "stricthostkeychecking=yes",
            "globalknownhostsfile=/dev/null",
            "updatehostkeys=no",
            "IdentitiesOnly=yes",
            "PreferredAuthentications=publickey",
            "GSSAPIAuthentication=no",
            "HostbasedAuthentication=no",
            "IdentityAgent=none",
            "ControlMaster=no",
            "ControlPath=none",
            "SendEnv=GIT_PROTOCOL",
        ] {
            assert!(words.contains(&option), "missing {option}");
        }
        assert!(
            words.contains(
                &format!(
                    "userknownhostsfile={}",
                    config.join("door-known_hosts").display()
                )
                .as_str()
            )
        );
        assert!(words.contains(&format!("IdentityFile={}", key_path.display()).as_str()));
        assert_eq!(
            words[words.len() - 2..],
            ["fixture", "git-upload-pack ~/mirrors/R.git"]
        );
        let environment = document["env"].as_array().expect("environment");
        assert!(environment.iter().all(|name| {
            matches!(
                name.as_str(),
                Some("PATH" | "HOME" | "GIT_PROTOCOL" | "LC_CTYPE")
            )
        }));
        assert!(!environment.iter().any(|name| name == "SSH_AUTH_SOCK"));
        assert!(environment.iter().any(|name| name == "GIT_PROTOCOL"));
        let legacy = ssh_fixture_output(&mut runner.command_for(
            &script,
            &registration,
            Operation::GitUpload,
        ))
        .expect("protocol v0 fixture command");
        let legacy_document: serde_json::Value =
            serde_json::from_slice(&legacy.stdout).expect("protocol v0 fixture json");
        assert!(
            !legacy_document["env"]
                .as_array()
                .expect("legacy env")
                .iter()
                .any(|name| name == "GIT_PROTOCOL")
        );
        assert!(
            !legacy_document["args"]
                .as_array()
                .expect("legacy args")
                .iter()
                .any(|word| word == "SendEnv=GIT_PROTOCOL")
        );
        let held_home = fs::File::open(home).expect("held fixture home");
        fs::write(config.join("door-ssh_config"), &registered_config)
            .expect("restore checked config");
        fs::set_permissions(
            config.join("door-ssh_config"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("restore config custody");
        let _private = crate::home::activate_private_home(
            home,
            &held_home,
            nix::unistd::Uid::effective().as_raw(),
        )
        .expect("private namespace mapping");
        let mapped_owner = nix::unistd::Uid::effective().as_raw();
        let private_directory = crate::pinned::open_protected(home, &config, mapped_owner)
            .expect("private route directory");
        assert_eq!(
            HostRunner::load(&private_directory, &config, "alpha", mapped_owner)
                .expect("private route")
                .probe_route()["key_path"],
            route["key_path"]
        );
    }

    impl Runner for FakeRunner {
        fn spawn(&self, _registration: &Registration, operation: Operation) -> io::Result<Child> {
            let script = match operation {
                Operation::ProbeEcho => {
                    "import sys\nsys.stdout.buffer.write(b'READY\\n');sys.stdout.buffer.flush()\nwhile True:\n b=sys.stdin.buffer.read(4096)\n if not b:break\n sys.stdout.buffer.write(b);sys.stdout.buffer.flush()\n"
                }
                Operation::ProbeStatus => "import sys\nsys.stdin.buffer.read();sys.exit(7)\n",
                Operation::ProbeDeadline => "import time\ntime.sleep(2)\n",
                Operation::Compute
                | Operation::GitReceive
                | Operation::GitUpload
                | Operation::GitUploadV2 => "import sys\nsys.stdin.buffer.read()\n",
            };
            Command::new("/usr/bin/python3")
                .args(["-u", "-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        }
    }

    struct LockstepRunner;

    impl Runner for LockstepRunner {
        fn spawn(&self, _registration: &Registration, _operation: Operation) -> io::Result<Child> {
            Command::new("/usr/bin/python3")
                .args([
                    "-u",
                    "-c",
                    "import sys\nsys.stdout.buffer.write(b'0000')\nsys.stdout.buffer.flush()\nif sys.stdin.buffer.readline() != b'go\\n': sys.exit(2)\nsys.stdout.buffer.write(b'done')\nsys.stdout.buffer.flush()\n",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        }
    }

    struct PipeHoldingRunner;

    impl Runner for PipeHoldingRunner {
        fn spawn(&self, _registration: &Registration, _operation: Operation) -> io::Result<Child> {
            use std::os::unix::process::CommandExt as _;
            Command::new("/usr/bin/python3")
                .args([
                    "-c",
                    "import os,sys,signal\nif os.fork(): sys.exit(7)\nsignal.pause()\n",
                ])
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        }

        fn owns_process_group(&self) -> bool {
            true
        }
    }

    /// ´test:unit:door-child-exit-keeps-status-with-open-input-and-descendant-pipe´
    #[test]
    fn door_child_exit_keeps_status_with_open_input_and_descendant_pipe() {
        let (mut client, server) = FixtureClient::pair().expect("fixture peer");
        let registration = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            Scope::Work,
        )
        .expect("fixture registration");
        let started = Instant::now();
        let service = thread::spawn(move || {
            super::serve_compute(
                &server,
                &registration,
                3000,
                Operation::ProbeStatus,
                &PipeHoldingRunner,
                started,
                started + FIXTURE_HANG,
                "no-queue",
                None,
                None,
                None,
                None,
            )
        });
        let reply = client.answer();
        assert_eq!(reply["status"], 7);
        assert_eq!(reply["compute_exit_status"], 7);
        assert_eq!(reply["reason"], "door-complete");
        service
            .join()
            .expect("service join")
            .expect("service result");
    }

    fn fixture_with_runner(
        scope: Scope,
        runner: &'static dyn Runner,
    ) -> (
        Fixture,
        FixtureClient,
        thread::JoinHandle<io::Result<serde_json::Value>>,
    ) {
        let (fixture, socket, server) = fixture_stub_with_runner(scope, runner);
        (
            fixture,
            FixtureClient::connect(socket).expect("connected transport client"),
            server,
        )
    }

    fn fixture_stub_with_runner(
        scope: Scope,
        runner: &'static dyn Runner,
    ) -> (
        Fixture,
        PathBuf,
        thread::JoinHandle<io::Result<serde_json::Value>>,
    ) {
        let temp = Fixture::new();
        temp.set_floor("enforce");
        let store = temp.store();
        for target in [ModeTarget::Loop, ModeTarget::class("ssh").expect("class")] {
            store
                .set_mode(
                    &target,
                    Mode::Enforce,
                    "fixture owner",
                    "fixture first setting",
                    "1",
                    &[],
                )
                .expect("fixture setting");
        }
        let rules = [
            "probe-echo",
            "probe-status",
            "probe-deadline",
            "git-receive",
            "git-upload",
            "git-upload-v2",
        ]
        .map(|operation| {
            json!({"operation":operation,"shape_key":format!("ssh:{operation}"),
                "decision":"allow","reason":"fixture rubric"})
        });
        let rubric = Rubric::decode(
            &json!({"schema":1,"class":"ssh","undecided_reason":"fixture missing rule",
            "rules":rules}),
        )
        .expect("fixture rubric");
        let owner_home = temp.home.clone();
        let socket = crate::fixture_exec::fixture_socket_path(temp.home.join("door.sock"));
        let listener = UnixListener::bind(&socket).expect("fixture socket");
        // The ready hook is thread-local; the serving thread reads it after filing.
        let ready = super::super::REQUEST_READY.with(|slot| slot.borrow_mut().take());
        let spawned = SPAWN_DEADLINE.with(|slot| slot.borrow_mut().take());
        let server = thread::spawn(move || {
            super::super::REQUEST_READY.with(|slot| *slot.borrow_mut() = ready);
            SPAWN_DEADLINE.with(|slot| *slot.borrow_mut() = spawned);
            let mut stream = FixtureServer::accept(&listener)?;
            let started = Instant::now();
            let _socket_peer = peer_uid(&stream)?;
            let peer = 3000;
            let registration = Registration::from_row(
                &json!({"name":"alpha","uid":41001}),
                "alpha",
                "R",
                peer,
                scope,
            )
            .map_err(io::Error::other)?;
            let request = fixture_request(&mut stream)?;
            let route = HostRunner {
                compute_deadlines: Vec::new(),
                alias: "fixture".to_owned(),
                node: super::AuthenticatedNode("fixture-node".to_owned()),
                ssh_options: Vec::new(),
                ssh_config_sha256: String::new(),
                mirror_root: "~/mirrors".to_owned(),
                node_root: "/srv/loops/loop-a".to_owned(),
                key_path: PathBuf::from("~/door-key"),
                upload_output_limit: None,
                compute_wrapper: Some("/opt/fixture/bin/report".to_owned()),
                compute_environment: Some(
                    json!({"RUSTUP_HOME":"/opt/fixture/rustup","PATH":"/opt/fixture/tools:/opt/fixture/cargo/bin:/usr/bin:/bin","PUBLIC_PACK_TEST_LINTER":"/opt/fixture/tools/superloop-lint"}),
                ),
            };
            serve_request(
                &mut stream,
                &registration,
                peer,
                &request,
                Some(&route),
                Some(runner),
                Some(&owner_home),
                Some(&rubric),
                Some(&store),
                started,
            )
            .map(|(reply, _)| reply)
        });
        (temp, socket, server)
    }

    fn fixture_stub(
        scope: Scope,
    ) -> (
        Fixture,
        PathBuf,
        thread::JoinHandle<io::Result<serde_json::Value>>,
    ) {
        fixture_stub_with_runner(scope, &FakeRunner)
    }

    struct GatedInput {
        gate: Receiver<()>,
        bytes: io::Cursor<Vec<u8>>,
        started: bool,
    }

    impl io::Read for GatedInput {
        fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
            if !self.started {
                self.gate
                    .recv_timeout(FIXTURE_HANG)
                    .map_err(io::Error::other)?;
                self.started = true;
            }
            self.bytes.read(target)
        }
    }

    struct GatedOutput {
        bytes: Vec<u8>,
        gate: Option<Sender<()>>,
    }

    impl io::Write for GatedOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            if self.bytes.starts_with(b"READY\n")
                && let Some(gate) = self.gate.take()
            {
                let _sent = gate.send(());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct LockstepInput {
        gate: Receiver<()>,
        bytes: io::Cursor<Vec<u8>>,
        started: bool,
    }

    impl io::Read for LockstepInput {
        fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
            if !self.started {
                self.gate
                    .recv_timeout(FIXTURE_HANG)
                    .map_err(io::Error::other)?;
                self.started = true;
            }
            self.bytes.read(target)
        }
    }

    /// ´test:unit:door-stub-flushes-output-frame-before-stdin-reply´
    #[test]
    fn door_stub_flushes_output_frame_before_stdin_reply() {
        let (_temp, socket, server) = fixture_stub_with_runner(Scope::Work, &LockstepRunner);
        let (read_end, write_end) = nix::unistd::pipe().expect("fixture output pipe");
        let (sender, receiver) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut pipe = fs::File::from(read_end);
            let mut bytes = [0_u8; 4];
            pipe.read_exact(&mut bytes)
                .expect("first output frame before stdin");
            sender.send(()).expect("release fixture stdin");
            let mut tail = [0_u8; 4];
            pipe.read_exact(&mut tail).expect("remaining output frame");
            assert_eq!(&tail, b"done");
            bytes
        });
        let input = LockstepInput {
            gate: receiver,
            bytes: io::Cursor::new(b"go\n".to_vec()),
            started: false,
        };
        let mut output = io::LineWriter::new(fs::File::from(write_end));
        let mut errors = Vec::new();
        let reply = stub_call_stream(
            &socket,
            &[OsString::from("door-attribution-probe")],
            input,
            &mut output,
            &mut errors,
        )
        .expect("lockstep reply after output releases stdin");
        assert_eq!(
            reply["status"], 0,
            "the output frame must release fixture stdin"
        );
        assert_eq!(reply["stdout_bytes"], 8);
        assert_eq!(reader.join().expect("output reader"), *b"0000");
        assert_eq!(errors, Vec::<u8>::new());
        server.join().expect("server join").expect("server reply");
    }

    /// ´test:unit:door-duplex-drains-output-before-stdin-and-preserves-long-bytes´
    #[test]
    fn door_duplex_drains_output_before_stdin_and_preserves_long_bytes() {
        let (_temp, socket, server) = fixture_stub(Scope::Work);
        let (sender, receiver) = mpsc::channel();
        let bytes = (0..1_048_576_u32)
            .map(|index| u8::try_from(index % 251).expect("bounded byte"))
            .collect::<Vec<_>>();
        let input = GatedInput {
            gate: receiver,
            bytes: io::Cursor::new(bytes.clone()),
            started: false,
        };
        let mut output = GatedOutput {
            bytes: Vec::new(),
            gate: Some(sender),
        };
        let mut errors = Vec::new();
        let reply = stub_call_stream(
            &socket,
            &[OsString::from("door-attribution-probe")],
            input,
            &mut output,
            &mut errors,
        )
        .expect("duplex reply");
        assert_eq!(reply["status"], 0);
        assert_eq!(reply["reason"], "door-complete");
        assert_eq!(reply["registration"]["run"], "R");
        assert_eq!(reply["registration"]["mirror_ref"], "refs/heads/lane/R");
        assert_eq!(reply["stdin_bytes"], bytes.len());
        assert_eq!(reply["stdout_bytes"], bytes.len() + 6);
        assert!(
            reply["compute_wall_seconds"]
                .as_f64()
                .is_some_and(|wall| wall > 0.0)
        );
        assert!(reply["mediation_wall_seconds"].is_number());
        assert_eq!(&output.bytes[..6], b"READY\n");
        assert_eq!(&output.bytes[6..], bytes);
        assert_eq!(errors, Vec::<u8>::new());
        let final_on_service = server.join().expect("server join").expect("server reply");
        assert_eq!(final_on_service["status"], reply["status"]);
        assert_eq!(final_on_service["stdin_bytes"], reply["stdin_bytes"]);
        assert_eq!(final_on_service["stdout_bytes"], reply["stdout_bytes"]);
    }

    /// ´test:unit:door-ref-and-authority-refusals-precede-compute-input´
    #[test]
    fn door_ref_and_authority_refusals_precede_compute_input() {
        let old = "0".repeat(40);
        let new = "1".repeat(40);
        let wrong = format!("{old} {new} refs/heads/lane/S\0 report-status\n");
        let mut input = format!("{:04x}", wrong.len() + 4).into_bytes();
        input.extend(wrong.as_bytes());
        input.extend(b"0000");
        assert_eq!(
            checked_ref_packet(&input, "refs/heads/lane/R").map_err(|refusal| refusal.reason),
            Err("door-changed-ref-refusal")
        );
        let (first_fixture, socket, server) = fixture_stub(Scope::Work);
        let args = [
            OsString::from("fixture"),
            OsString::from("git-receive-pack '~/mirrors/R.git'"),
        ];
        let reply = stub_call(&socket, &args, &input).expect("changed ref reply");
        assert_eq!(reply["reason"], "door-changed-ref-refusal");
        assert_eq!(reply["stdin_bytes"], input.len());
        assert_eq!(reply["stdout_bytes"], 0);
        server.join().expect("server join").expect("server reply");
        drop(first_fixture);
        let (_temp, socket, server) = fixture_stub(Scope::Work);
        let args = [
            OsString::from("other"),
            OsString::from("git-upload-pack '~/mirrors/R.git'"),
        ];
        let reply = stub_call(&socket, &args, b"").expect("authority reply");
        assert_eq!(reply["reason"], "door-caller-authority-refusal");
        server.join().expect("server join").expect("server reply");
    }

    include!("ref_check_tests.rs");
    #[path = "route_tests.rs"]
    mod route_tests;

    /// ´test:unit:door-shape-probe-cannot-execute-compute´
    #[test]
    fn door_shape_probe_cannot_execute_compute() {
        let (_temp, socket, server) = fixture_stub(Scope::Work);
        let reply = stub_call(
            &socket,
            &[OsString::from("door-shape-probe"), OsString::from("R")],
            b"",
        )
        .expect("effect-free shape reply");
        assert_eq!(reply["reason"], "door-transport-pending");
        assert_eq!(reply["compute_wall_seconds"], 0.0);
        assert!(reply.get("registration").is_none());
        server.join().expect("server join").expect("server reply");
    }

    /// ´test:unit:door-peer-refusal-omits-sibling-registration´
    #[test]
    fn door_peer_refusal_omits_sibling_registration() {
        let registration = Registration::from_row(
            &json!({"name":"alpha","uid":41001}),
            "alpha",
            "R",
            3000,
            Scope::Work,
        )
        .expect("fixture registration");
        let reply = super::refusal(&registration, 3001, "door-peer-refusal", Instant::now());
        assert_eq!(reply["reason"], "door-peer-refusal");
        assert!(reply.get("registration").is_none());
        assert!(!reply.to_string().contains("refs/heads/lane/R"));
    }

    /// ´test:unit:door-prespawn-deadline-refuses-before-runner´
    #[test]
    fn door_prespawn_deadline_refuses_before_runner() {
        struct UnreachableRunner;
        impl Runner for UnreachableRunner {
            fn spawn(&self, _: &Registration, _: Operation) -> io::Result<Child> {
                panic!("expired pre-spawn request must not invoke runner");
            }
        }
        super::super::REQUEST_READY.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(|_| {
                Instant::now()
                    .checked_sub(
                        Duration::from_millis(super::super::MAX_LOCK_WAIT_CREDIT_MS)
                            + Duration::from_secs(1),
                    )
                    .ok_or_else(|| io::Error::other("fixture expired instant is unrepresentable"))
            }));
        });
        let (_fixture, socket, server) = fixture_with_runner(Scope::Work, &UnreachableRunner);
        let mut client = socket;
        client
            .send(
                &json!({"schema":2,"argv":[b"door-attribution-deadline".to_vec()],
                "deadline_ms":120_000}),
            )
            .expect("pre-spawn request");
        let reply = client.answer();
        assert_eq!(reply["status"], 125);
        assert_eq!(reply["reason"], "door-request-deadline");
        assert_eq!(reply["ref_check"], "not-reached");
        server.join().expect("server join").expect("server reply");
    }

    /// ´test:unit:door-status-deadline-review-and-disconnect-have-typed-outcomes´
    #[test]
    fn door_status_deadline_review_and_disconnect_have_typed_outcomes() {
        struct DeadlineRunner;
        impl Runner for DeadlineRunner {
            fn spawn(&self, _: &Registration, _: Operation) -> io::Result<Child> {
                Command::new("/bin/sleep")
                    .arg("300")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
            }
        }
        let (first_fixture, socket, server) = fixture_stub(Scope::Work);
        let reply = stub_call(&socket, &[OsString::from("door-attribution-status")], b"")
            .expect("status reply");
        assert_eq!(reply["status"], 7);
        assert_eq!(reply["reason"], "door-complete");
        server.join().expect("server join").expect("server reply");
        drop(first_fixture);
        SPAWN_DEADLINE.with(|slot| *slot.borrow_mut() = Some(Box::new(Instant::now)));
        let (second_fixture, socket, server) = fixture_with_runner(Scope::Work, &DeadlineRunner);
        let mut client = socket;
        // Mediation gets the maximum request budget; the test-only hook expires
        // the running child only after spawn, before the pumps copy its deadline.
        client
            .send(&json!({"schema":2,
            "argv":[b"door-attribution-deadline".to_vec()],"deadline_ms":120_000}))
            .expect("deadline request");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("deadline stdin end");
        let reply = client.answer();
        assert_eq!(reply["status"], 125);
        assert_eq!(reply["reason"], "door-deadline-refusal");
        server.join().expect("server join").expect("server reply");
        drop(second_fixture);
        let (third_fixture, socket, server) = fixture_stub(Scope::Review);
        let reply = stub_call(&socket, &[OsString::from("door-attribution-probe")], b"")
            .expect("review reply");
        assert_eq!(reply["reason"], "door-review-compute-refusal");
        server.join().expect("server join").expect("server reply");
        drop(third_fixture);
        let (filed, observed) = mpsc::channel();
        let (release, closed) = mpsc::channel();
        super::super::REQUEST_READY.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |_| {
                filed.send(()).map_err(io::Error::other)?;
                closed
                    .recv_timeout(FIXTURE_HANG)
                    .map_err(io::Error::other)?;
                Ok(Instant::now() + FIXTURE_HANG)
            }));
        });
        let (_temp, mut client, server) = fixture_with_runner(Scope::Work, &FakeRunner);
        client
            .send(
                &json!({"schema":2,"argv":[b"door-attribution-probe".to_vec()],
            "deadline_ms":120_000}),
            )
            .expect("request");
        observed
            .recv_timeout(FIXTURE_HANG)
            .expect("request filed before close");
        drop(client);
        release.send(()).expect("observe full close after filing");
        let ended = server
            .join()
            .expect("server join")
            .expect("observed disconnect completes without a final");
        assert_eq!(ended["reason"], "door-disconnect-refusal");
    }

    /// ´test:unit:workspace-caller-final-reasons-read-before-their-writer´
    #[test]
    fn workspace_caller_final_reasons_read_before_their_writer() {
        for reason in [
            "door-workspace-not-started",
            "door-workspace-incomplete",
            "door-workspace-unknown",
        ] {
            let reply = json!({"schema":2,"type":"final","status":125,"reason":reason,
                "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue",
                "queue_wall_seconds":null,"mediation_wall_seconds":0.0,
                "compute_wall_seconds":0.0});
            super::validate_final(&reply, 0, 0).expect("new reason is readable");
            assert_eq!(
                super::super::final_line(&[], &reply).as_deref(),
                Some(reason)
            );
        }
    }
}

/// What a node path means does not depend on the host that judges it.
#[cfg(test)]
mod node_path_tests {
    use super::{node_root, parse_compute_environment};
    use serde_json::json;
    use std::path::Path;

    /// ´test:unit:node-root-and-compute-environment-are-posix-paths-on-every-host´
    #[test]
    fn node_root_and_compute_environment_are_posix_paths_on_every_host() {
        for (path, admitted) in [
            ("/", true),
            ("/srv/loops/loop-a", true),
            (r"/srv/a\b", true),
            ("srv/loops", false),
            (r"C:\srv\loops", false),
            ("C:/srv/loops", false),
            (r"\\server\share\loops", false),
        ] {
            let root = node_root(&json!({"node_root":path}), Path::new("config"));
            assert_eq!(root.ok().as_deref(), admitted.then_some(path), "{path}");
            let environment = |home: &str, search: &str| {
                parse_compute_environment(&json!({"compute_environment":{
                    "RUSTUP_HOME":home,"PATH":search,
                    "PUBLIC_PACK_TEST_LINTER":"/opt/tools/lint"}}))
            };
            assert_eq!(
                environment(path, "/usr/bin:/bin").is_ok(),
                admitted,
                "{path}"
            );
            assert_eq!(
                environment("/opt/rustup", &format!("/usr/bin:{path}")).is_ok(),
                admitted,
                "{path}"
            );
        }
        parse_compute_environment(&json!({"compute_environment":{"RUSTUP_HOME":"/opt/rustup",
            "PATH":"/usr/bin:/opt/../bin","PUBLIC_PACK_TEST_LINTER":"/opt/tools/lint"}}))
        .expect_err("dotted component");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::account::Account;
    use crate::pinned::fixtures::{file, folder, private, system_program};
    use crate::workspace_node::windows_tests::{LONG, route};
    use std::os::windows::ffi::OsStringExt as _;
    use superloop_cli_common::platform::channel::{Listener, listen};
    use superloop_cli_common::platform::dir::{Access, Dir};

    /// The place number of the fixture's worker.
    pub(super) const PLACE: u32 = 3000;
    const REMOTE_ENTRY: &str = "/usr/local/libexec/superloop/superloop-lane-node-exec";

    thread_local! {
        /// The test's own listener stands for a server whose place outside every loop is
        /// proven.
        pub(super) static SERVER_OUTSIDE_LOOPS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The child side that `route_child` keeps for its own tests: `echo` copies its input
    /// and ends with it, `idle` waits, `tree` leaves the waiting to a descendant.
    fn stand_in(role: &str) -> Child {
        Child::spawn(route(
            "route_child::tests::route_child_role",
            "SUPERLOOP_LANE_ROUTE_ROLE",
            role,
        ))
        .expect("stand-in route")
    }

    fn host() -> HostRunner {
        HostRunner {
            alias: "fixture".into(),
            node: fixture_node("fixture-node"),
            ssh_options: vec!["hostname=192.0.2.1".into(), "port=2222".into()],
            ssh_config_sha256: String::new(),
            mirror_root: "~/mirrors".into(),
            node_root: "/srv/loops/loop-a".into(),
            key_path: r"C:\profiles\first last\door-key".into(),
            key_literal: "\"C:/profiles/first last/door-key\"".into(),
            upload_output_limit: None,
            compute_wrapper: Some("/opt/fixture/bin/report".into()),
            compute_environment: Some(json!({"RUSTUP_HOME":"/opt/fixture/rustup",
                "PATH":"/usr/bin:/bin","PUBLIC_PACK_TEST_LINTER":"/opt/fixture/lint"})),
            compute_deadlines: Vec::new(),
        }
    }

    fn registration() -> Registration {
        Registration {
            loop_name: "alpha".into(),
            run: "R".into(),
            worker_uid: PLACE,
            loop_uid: 2001,
            scope: Scope::Work,
            mirror_ref: "refs/heads/lane/R".into(),
        }
    }

    fn channel(label: &str) -> (String, Listener) {
        let name = format!("superloop-lane-transport-{}-{label}", std::process::id());
        let listener = listen(&name, &[]).expect("listener");
        (name, listener)
    }

    /// The worker's end and the door's end of one connection.
    fn pair(label: &str) -> (Socket, Socket) {
        let (name, listener) = channel(label);
        let worker = connect_account(&name).expect("worker's end");
        (worker, listener.accept(LONG).expect("door's end").into())
    }

    fn abort() -> Arc<Abort> {
        Arc::new(Abort::new(Arc::default()))
    }

    /// Read what a stand-in writes, up to the marker or else to the end of the stream.
    fn read_to(output: &mut Arrived, marker: Option<&str>) {
        output.limit = LONG;
        let mut text = String::new();
        let mut buffer = [0; 512];
        while marker.is_none_or(|marker| !text.contains(marker)) {
            let count = output.read(&mut buffer).expect("stand-in output");
            if count == 0 {
                assert_eq!(marker, None, "ended after {text}");
                return;
            }
            text.push_str(&String::from_utf8_lossy(&buffer[..count]));
        }
    }

    /// Every word is compared, so that neither an option nor its order can get lost on one
    /// host alone.
    ///
    /// ´test:unit:windows-ssh-command-is-the-shipped-client-in-a-closed-environment´
    #[test]
    fn windows_ssh_command_is_the_shipped_client_in_a_closed_environment() {
        let programs = system_directory().expect("system folder");
        let closed = [
            (
                "SystemRoot".into(),
                windows_directory().expect("Windows folder").into(),
            ),
            ("PATH".into(), programs.clone().into()),
        ];
        let command = host().workspace_command();
        assert_eq!(command.program, system_program(r"OpenSSH\ssh.exe"));
        assert!(command.program.is_absolute());
        assert_eq!(command.directory, programs);
        assert_eq!(command.environment, closed);
        assert_eq!(
            command.arguments,
            [
                "-F",
                "none",
                "-o",
                "BatchMode=yes",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "GSSAPIAuthentication=no",
                "-o",
                "HostbasedAuthentication=no",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                "-o",
                "IdentityFile=\"C:/profiles/first last/door-key\"",
                "-o",
                "ConnectTimeout=20",
                "-o",
                "hostname=192.0.2.1",
                "-o",
                "port=2222",
                "fixture",
                REMOTE_ENTRY,
            ]
        );
        let upload = host().command_for(&ssh_client(), &registration(), Operation::GitUploadV2);
        assert_eq!(upload.environment[..2], closed);
        assert_eq!(
            upload.environment[2..],
            [("GIT_PROTOCOL".into(), "version=2".into())]
        );
        assert!(upload.arguments.contains(&"SendEnv=GIT_PROTOCOL".into()));
    }

    /// ´test:unit:windows-node-paths-reach-the-node-without-a-backslash´
    #[test]
    fn windows_node_paths_reach_the_node_without_a_backslash() {
        let remote = |command: Command| {
            let word = command.arguments.last().expect("remote command");
            word.to_str().expect("text").to_owned()
        };
        let upload = host().command_for(&ssh_client(), &registration(), Operation::GitUpload);
        assert_eq!(remote(upload), "git-upload-pack ~/mirrors/R.git");
        let retirement = remote(host().retirement_command("R", "alpha", 120.0));
        assert!(retirement.contains("'~/mirrors/R.git' 'R' 'alpha' '/srv/loops/loop-a';"));
        let compute = remote(
            host()
                .compute_command(&registration(), &["cargo".to_owned()], 120.0)
                .expect("compute command"),
        );
        assert!(compute.contains("'~/mirrors/R.git' 'R' '/srv/loops/loop-a' 120 "));
    }

    /// The host itself would report another error for each of these programs.
    ///
    /// ´test:unit:windows-ssh-client-is-checked-before-it-starts´
    #[test]
    fn windows_ssh_client_is_checked_before_it_starts() {
        let root = tempfile::tempdir().expect("fixture");
        let programs = folder(root.path(), "programs", &private());
        for program in [
            programs.join("ssh.exe"),
            file(&programs, "no-image.exe", &private(), b"text"),
            Path::new("System32").join("OpenSSH").join("ssh.exe"),
        ] {
            let mut command = host().workspace_command();
            command.program = program;
            let error = start(command).expect_err("unusable client");
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            let text = error.to_string();
            assert!(
                text.starts_with(
                    "host-unsupported: door-service requires the SSH client of Windows; "
                ),
                "{text}"
            );
        }
    }

    /// ´test:unit:windows-ssh-options-admit-one-quoted-known-hosts-path´
    #[test]
    fn windows_ssh_options_admit_one_quoted_known_hosts_path() {
        let options = |line: &str| {
            checked_ssh_options(format!("Host fixture\n  {line}\n").as_bytes(), "fixture")
        };
        assert_eq!(
            options("UserKnownHostsFile \"C:/profiles/first last/door-known_hosts\"")
                .expect("derived spelling"),
            ["userknownhostsfile=\"C:/profiles/first last/door-known_hosts\""]
        );
        assert_eq!(
            options("UserKnownHostsFile C:/profiles/owner/door-known_hosts").expect("plain path"),
            ["userknownhostsfile=C:/profiles/owner/door-known_hosts"]
        );
        for line in [
            "UserKnownHostsFile \"C:/profiles/owner/door-known_hosts\"",
            "UserKnownHostsFile C:/profiles/first last/door-known_hosts",
            "UserKnownHostsFile \"C:/first last/one\" \"C:/first last/two\"",
            "UserKnownHostsFile \"C:/first last/%h\"",
            "UserKnownHostsFile \"C:\\first last\\door-known_hosts\"",
            "UserKnownHostsFile \"first last/door-known_hosts\"",
            "GlobalKnownHostsFile \"C:/first last/door-known_hosts\"",
            "HostName \"C:/first last/door-known_hosts\"",
            "ProxyCommand \"C:/first last/door-known_hosts\"",
        ] {
            assert_eq!(
                options(line).expect_err(line).kind,
                "door-compute-registration"
            );
        }
        assert_eq!(
            key_literal(Path::new(r"C:\profiles\first last\door-key")).expect("key path"),
            "\"C:/profiles/first last/door-key\""
        );
        assert_eq!(
            key_literal(Path::new(r"C:\profiles\%d\door-key"))
                .expect_err("expanded by the client")
                .kind,
            "name-not-representable"
        );
    }

    /// The route is complete, so only the unmeasured client value refuses it.
    ///
    /// ´test:unit:windows-route-registration-refuses-at-the-unmeasured-client-value´
    #[test]
    fn windows_route_registration_refuses_at_the_unmeasured_client_value() {
        let root = tempfile::tempdir().expect("fixture");
        let load = |name: &str, node_root: &str| {
            let config = folder(root.path(), name, &private());
            let key = config.join("door-key");
            for (leaf, value) in [
                (
                    "door-compute-registration.json",
                    json!({"schema":1,"loop":"alpha","alias":"fixture",
                        "mirror_root":"~/mirrors","key_path":key,"node_root":node_root}),
                ),
                (
                    "door-node-registration.json",
                    json!({"schema":1,"loop":"alpha","alias":"fixture","node":"fixture-node",
                        "address":"192.0.2.1","port":22,"user":"fixture",
                        "host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
                ),
            ] {
                file(&config, leaf, &private(), value.to_string().as_bytes());
            }
            let held = Dir::open_root_with(&config, Access::Traverse).expect("configuration");
            HostRunner::load(&held, &config, "alpha", Account::Owner)
                .err()
                .expect("refused route")
                .kind
        };
        assert_eq!(load("posix", "/srv/loops"), "unmeasured-combination");
        assert_eq!(load("drive", r"C:\srv\loops"), "door-compute-root-refusal");
        let empty = folder(root.path(), "empty", &private());
        let held = Dir::open_root_with(&empty, Access::Traverse).expect("configuration");
        assert_eq!(
            HostRunner::load(&held, &empty, "alpha", Account::Owner)
                .err()
                .expect("absent route")
                .kind,
            "door-compute-registration"
        );
    }

    /// The worker keeps its connection open. An input that stays open would end the route
    /// by force after twelve seconds and leave no status.
    ///
    /// ´test:unit:windows-compute-route-ends-by-itself-once-its-input-closes´
    #[test]
    fn windows_compute_route_ends_by_itself_once_its_input_closes() {
        let (worker, door) = pair("input-close");
        let mut child = stand_in("echo");
        let deadline = Instant::now() + LONG;
        let (input, mut output, _errors) = take_streams(&mut child, deadline).expect("streams");
        let stopped = Arc::new(AtomicBool::new(false));
        let count = Arc::new(AtomicUsize::new(0));
        let pump = {
            let (socket, stopped) = (door.try_clone().expect("clone"), Arc::clone(&stopped));
            let count = Arc::clone(&count);
            thread::spawn(move || {
                input_pump(
                    socket,
                    input,
                    None,
                    &count,
                    &Arc::new(AtomicU8::new(REF_NOT_REACHED)),
                    &Arc::new(Mutex::new(None)),
                    &abort(),
                    &stopped,
                    deadline,
                    false,
                )
            })
        };
        worker.write_all(b"request-line\n", LONG).expect("request");
        read_to(&mut output, Some("request-line"));
        let status = stop_compute_child(&mut child, true, true, &pump, &stopped, &door)
            .expect("ended route");
        assert_eq!(exit_code(status), Some(0));
        pump.join().expect("pump").expect("stopped input");
        assert_eq!(count.load(Ordering::Relaxed), 13);
    }

    /// The descendant holds the output, so ending the first process alone would leave the
    /// stream open.
    ///
    /// ´test:unit:windows-route-deadline-ends-the-whole-tree´
    #[test]
    fn windows_route_deadline_ends_the_whole_tree() {
        let mut child = stand_in("tree");
        let (_input, mut output, _errors) =
            take_streams(&mut child, Instant::now() + LONG).expect("streams");
        read_to(&mut output, Some("idle-ready"));
        let status = end_child(&mut child, false).expect("confirmed end");
        assert_eq!(exit_code(status), None, "a forced end is no answer");
        assert!(child.is_empty().expect("count"));
        read_to(&mut output, None);
    }

    /// ´test:unit:windows-route-input-has-a-deadline´
    #[test]
    fn windows_route_input_has_a_deadline() {
        let mut child = stand_in("idle");
        let until = Instant::now() + Duration::from_millis(300);
        let (mut input, _output, _errors) = take_streams(&mut child, until).expect("streams");
        assert_eq!(
            input
                .write_all(&vec![7; 4 * 1024 * 1024])
                .expect_err("nobody reads")
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// The SSH client reports its own failure with this status.
    ///
    /// ´test:unit:windows-route-keeps-status-255´
    #[test]
    fn windows_route_keeps_status_255() {
        let mut command = host().workspace_command();
        command.program = system_program("cmd.exe");
        command.arguments = ["/d", "/c", "exit 255"].map(Into::into).into();
        let mut child = Child::spawn(command).expect("stand-in client");
        let until = Instant::now() + LONG;
        let status = loop {
            if let Some(status) = child.try_wait().expect("status") {
                break status;
            }
            assert!(Instant::now() < until, "stand-in still runs");
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(exit_code(status), Some(255));
    }

    struct Counted(AtomicUsize);

    impl Runner for Counted {
        fn spawn(&self, _: &Registration, _: Operation) -> io::Result<Child> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(stand_in("echo"))
        }
    }

    /// The final counts exactly the output frames that the worker read before it.
    ///
    /// ´test:unit:windows-route-output-reaches-the-worker-before-its-final´
    #[test]
    fn windows_route_output_reaches_the_worker_before_its_final() {
        let (mut worker, door) = pair("route-output");
        let runner = Counted(AtomicUsize::new(0));
        let started = Instant::now();
        worker.write_all(b"request-line\n", LONG).expect("request");
        worker.shutdown_write().expect("end of input");
        let reply = serve_compute(
            &door,
            &registration(),
            PLACE,
            Operation::GitUpload,
            &runner,
            started,
            started + LONG,
            "no-queue",
            None,
            None,
            None,
            None,
        )
        .expect("served route");
        assert_eq!(runner.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            (&reply["status"], &reply["reason"]),
            (&json!(0), &json!("door-complete"))
        );
        let until = Instant::now() + LONG;
        let mut next = || frame_read_until(&mut worker, until).expect("frame");
        assert_eq!(next()["type"], "limits");
        let (mut output, mut errors) = (Vec::new(), 0);
        let last = loop {
            let frame = next();
            let bytes = || -> Vec<u8> {
                serde_json::from_value(frame["bytes"].clone()).expect("output bytes")
            };
            match frame["type"].as_str() {
                Some("stdout") => output.extend(bytes()),
                Some("stderr") => errors += bytes().len(),
                _ => break frame,
            }
        };
        assert_eq!(last, reply);
        validate_final(&last, output.len(), errors).expect("delivered output");
        assert!(String::from_utf8_lossy(&output).contains("request-line"));
    }

    /// Starts a silent route, whose worker leaves at that moment.
    struct Left(Mutex<Option<Socket>>);

    impl Runner for Left {
        fn spawn(&self, _: &Registration, _: Operation) -> io::Result<Child> {
            drop(self.0.lock().expect("worker").take());
            Ok(stand_in("idle"))
        }
    }

    /// The route writes nothing, so only the look at the peer can end it before its limit.
    ///
    /// ´test:unit:windows-route-of-a-departed-worker-ends´
    #[test]
    fn windows_route_of_a_departed_worker_ends() {
        let (worker, door) = pair("departed-worker");
        let start = super::super::lifetime::Start::now().expect("clock");
        let started = start.awake;
        let wait = super::super::RequestWait::new(&door)
            .expect("wait")
            .with_lifetime(start, true, &door)
            .expect("lifetime");
        let reply = serve_compute(
            &door,
            &registration(),
            PLACE,
            Operation::Compute,
            &Left(Mutex::new(Some(worker))),
            started,
            started + LONG,
            "no-queue",
            None,
            None,
            None,
            Some(&wait),
        )
        .expect("ended route");
        assert_eq!(reply["reason"], "door-disconnect-refusal");
        assert_eq!(reply["status"], 125);
        assert!(started.elapsed() < LONG);
    }

    /// A context names node paths, which the host's own rule for paths would judge the
    /// other way round.
    ///
    /// ´test:unit:windows-workspace-context-binds-the-place-and-node-paths´
    #[test]
    fn windows_workspace_context_binds_the_place_and_node_paths() {
        let root = tempfile::tempdir().expect("fixture");
        let path = root.path().join(format!("workspace-{PLACE}.json"));
        assert!(context_at(&path, PLACE).expect("absent context").is_none());
        for (place, checkout, shell, admitted) in [
            (PLACE, "/srv/checkout", "/bin/sh", true),
            (PLACE, "/srv/checkout", "", true),
            (PLACE + 1, "/srv/checkout", "/bin/sh", false),
            (PLACE, r"C:\srv\checkout", "/bin/sh", false),
            (PLACE, "/srv/checkout", r"C:\shell.exe", false),
        ] {
            let value = json!({"schema":1,"run":"fixture","worker_uid":place,
                "node_alias":"fixture-node","grant_digest":"a".repeat(64),
                "checkout":checkout,"cwd":[],"shell":shell});
            std::fs::write(&path, value.to_string()).expect("context");
            assert_eq!(
                context_at(&path, PLACE).is_ok(),
                admitted,
                "{place} {checkout} {shell}"
            );
        }
    }

    /// ´test:unit:windows-stub-refuses-by-name-before-it-connects´
    #[test]
    fn windows_stub_refuses_by_name_before_it_connects() {
        let name = format!("superloop-lane-transport-{}-absent", std::process::id());
        let call = |args: &[OsString]| stub_call(&name, args, b"").expect_err("refused call");
        let error = call(&["fixture".into(), "cargo test".into()]);
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "host-unsupported: door-ssh requires a launch that names the worker's workspace context"
        );
        let error = call(&[OsString::from_wide(&[0xD800])]);
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().starts_with("name-not-representable: "));
        let error = call(&["door-attribution-probe".into()]);
        assert!(!error.to_string().contains("host-unsupported"), "{error}");
    }

    fn complete(bytes: usize) -> Value {
        json!({"schema":2,"type":"final","status":0,"reason":"door-complete",
            "stdout_bytes":bytes,"stderr_bytes":0,"queue_state":"no-queue",
            "queue_wall_seconds":null,"mediation_wall_seconds":0.0,
            "compute_wall_seconds":0.0})
    }

    /// The owner's account serves here, which a process that entered a loop also has.
    ///
    /// ´test:unit:windows-stub-refuses-a-server-that-could-be-inside-a-loop´
    #[test]
    fn windows_stub_refuses_a_server_that_could_be_inside_a_loop() {
        let (name, listener) = channel("unproven-server");
        let served = thread::spawn(move || {
            // A stub that has already left can miss its attestation and sent nothing either.
            listener.accept(LONG).map_or(0, |stub| {
                let door = Socket::from(stub);
                door.read(&mut [0; 8], LONG).expect("end of input")
            })
        });
        let error =
            stub_call(&name, &["door-attribution-probe".into()], b"secret").expect_err("refusal");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "identity-strength-insufficient: door-ssh requires a door server that is proven to be outside every loop"
        );
        assert_eq!(served.join().expect("door"), 0, "the server received bytes");
    }

    /// The door answers without reading the input and keeps the channel open.
    ///
    /// ´test:unit:windows-stub-returns-while-its-input-is-stuck´
    #[test]
    fn windows_stub_returns_while_its_input_is_stuck() {
        SERVER_OUTSIDE_LOOPS.with(|slot| slot.set(true));
        let (name, listener) = channel("stuck-input");
        let (release, released) = std::sync::mpsc::channel::<()>();
        let served = thread::spawn(move || {
            let mut door = Socket::from(listener.accept(LONG).expect("stub"));
            let until = Instant::now() + LONG;
            frame_read_until(&mut door, until).expect("request");
            // The stub's sender fills the channel meanwhile and then waits in its write.
            thread::sleep(Duration::from_millis(300));
            frame_write_until(&mut door, &complete(0), until).expect("final");
            let answered = Instant::now();
            let _released = released.recv_timeout(LONG);
            answered
        });
        let reply = stub_call(
            &name,
            &["door-attribution-probe".into()],
            &vec![7; 4 * 1024 * 1024],
        );
        let returned = Instant::now();
        release.send(()).expect("door still holds the channel");
        let answered = served.join().expect("door");
        assert_eq!(reply.expect("reply")["reason"], "door-complete");
        assert!(returned.saturating_duration_since(answered) < Duration::from_secs(5));
    }

    /// ´test:unit:windows-stub-carries-input-and-final-over-the-channel´
    #[test]
    fn windows_stub_carries_input_and_final_over_the_channel() {
        SERVER_OUTSIDE_LOOPS.with(|slot| slot.set(true));
        let (name, listener) = channel("stub");
        let served = thread::spawn(move || {
            let mut door = Socket::from(listener.accept(LONG).expect("stub"));
            let until = Instant::now() + LONG;
            let request = frame_read_until(&mut door, until).expect("request");
            let mut input = Vec::new();
            let mut buffer = [0; 64];
            loop {
                match door.read(&mut buffer, LONG).expect("input") {
                    0 => break,
                    count => input.extend_from_slice(&buffer[..count]),
                }
            }
            let output = json!({"schema":2,"type":"stdout","bytes":input});
            frame_write_until(&mut door, &output, until).expect("output");
            frame_write_until(&mut door, &complete(input.len()), until).expect("final");
            (request, door)
        });
        let mut output = Vec::new();
        let reply = stub_call_stream(
            &name,
            &["door-attribution-probe".into()],
            io::Cursor::new(b"probe".to_vec()),
            &mut output,
            Vec::new(),
        )
        .expect("reply");
        assert_eq!(reply["reason"], "door-complete");
        assert_eq!(output, b"probe");
        let (request, _door) = served.join().expect("door");
        assert_eq!(request["argv"], json!([b"door-attribution-probe".to_vec()]));
    }
}
