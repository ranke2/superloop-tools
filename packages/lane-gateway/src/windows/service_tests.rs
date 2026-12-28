//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`windows_new_state_root_is_private_with_its_content`] |  | — |
//! | [`windows_state_root_open_to_others_is_refused`] |  | — |
//! | [`windows_layout_open_to_others_is_refused`] |  | — |
//! | [`windows_linked_state_root_is_refused`] |  | — |
//! | [`windows_state_inside_the_worktree_is_found_in_any_spelling`] |  | — |
//! | [`windows_worktree_is_compared_as_an_open_directory`] |  | — |
//! | [`windows_every_spelling_names_one_gateway`] |  | — |
//! | [`windows_lane_names_reach_only_their_own_files`] |  | — |
//! | [`windows_state_replacement_waits_for_a_short_holder`] |  | — |
//! | [`windows_state_replacement_ends_at_its_limit`] |  | — |
//! | [`windows_service_lock_excludes_a_second_service`] |  | — |
//! | [`windows_dead_lock_holder_is_reaped_and_a_live_one_kept`] |  | — |
//! | [`windows_migration_copies_before_it_retires`] |  | — |
//! | [`windows_retirement_keeps_an_occupied_recovery`] |  | — |
//! | [`windows_serve_needs_a_stop_path`] |  | — |
//! | [`windows_unreadable_stop_event_is_an_error`] |  | — |
//! | [`windows_console_requests_keep_their_reasons`] |  | — |
//! | [`windows_stop_event_records_a_stopped_heartbeat`] |  | — |
//! | [`windows_hard_end_leaves_a_dead_heartbeat`] |  | — |
//! | [`windows_supervised_child`] |  | — |

use std::ffi::OsString;
use std::fs;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use superloop_cli_common::platform::access::{
    AccessPolicy, create_dir_with, verify_exact, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::console::{ConsoleError, StopReason};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::unit::{
    Limits, Priority, StartRecord, StopRequest, Stream, Unit, UnitError, Wait, spawn,
};

use super::service::{HOLD_LIMIT, holds_state, stop_reason, stop_watch};
use super::{
    admit_state_root, junction, observed_termination_signal, prepare_state_root,
    registration_source, retire_proposal, state_is_inside,
};
use crate::gateway::{Gateway, GatewayError};
use crate::serve::{ServeConfig, heartbeat_liveness, supervise_serve, write_state_json_atomic};
use crate::types::{
    ActionLockReapReason, AuditEvent, ParkedProposal, ServeDeathReason, ServeHeartbeat,
    ServeLiveness, ServeProcessState, ServeStopReason, safe_lane_name,
};

const STATE_ENV: &str = "LANE_GATEWAY_WINDOWS_TEST_STATE";
const PATIENCE: Duration = Duration::from_secs(30);
/// Other programs may read the file, but neither write nor replace it.
const SHARE_READ: u32 = 1;
const STATE_REFUSAL: &str = "host-unsupported: gateway state requires ";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A folder that ends with the test, also when the test fails.
struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "lane-gateway-windows-service-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("fixture folder");
        Self(root)
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    fn gateway(&self) -> Gateway {
        Gateway::new(self.state())
    }

    /// Store a registration without the reachability check of its mirror.
    fn register(&self, lane: &str) {
        let source = registration_source(lane, Path::new(r"C:\worktree"));
        self.gateway().ensure_layout().expect("layout");
        fs::write(
            self.state()
                .join("registrations")
                .join(format!("{lane}.toml")),
            source,
        )
        .expect("registration");
    }

    /// Start [`windows_supervised_child`] and wait for its first heartbeat.
    fn serve(&self) -> (Unit, ServeHeartbeat) {
        let unit = test_child(
            &["--ignored"],
            "windows_supervised_child",
            vec![(STATE_ENV.into(), self.state().into())],
            true,
        );
        for _ in 0..600 {
            if self.heartbeat_path().exists() {
                return (unit, self.heartbeat());
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("the child published no heartbeat");
    }

    fn heartbeat_path(&self) -> PathBuf {
        self.state().join("serve-heartbeat.json")
    }

    fn heartbeat(&self) -> ServeHeartbeat {
        let source = fs::read_to_string(self.heartbeat_path()).expect("heartbeat");
        serde_json::from_str(&source).expect("strict heartbeat")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

/// Run one test of this program as the first process of a unit.
fn test_child(
    options: &[&str],
    test: &str,
    mut environment: Vec<(OsString, OsString)>,
    stop_event: bool,
) -> Unit {
    let (_, module) = module_path!().split_once("::").expect("crate prefix");
    for kept in ["PATH", "SystemRoot", "TEMP"] {
        if let Some(value) = std::env::var_os(kept) {
            environment.push((kept.into(), value));
        }
    }
    let mut arguments = vec![format!("{module}::{test}").into(), "--exact".into()];
    arguments.extend(options.iter().map(OsString::from));
    spawn(StartRecord {
        program: std::env::current_exe().expect("test program"),
        arguments,
        environment,
        directory: std::env::temp_dir(),
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Null,
        stderr: Stream::Null,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event,
        name: None,
    })
    .expect("child")
}

fn me() -> Principal {
    Principal::current().expect("own identity")
}

/// A container identity that the test derives and never creates.
fn stranger() -> Principal {
    Principal::for_role("fixture", Role::Run("one")).expect("derived identity")
}

fn refused_state<T>(result: Result<T, GatewayError>) -> bool {
    result.is_err_and(|error| error.to_string().starts_with(STATE_REFUSAL))
}

/// The root carries exactly the private rule, and a plain file below it admits nobody else.
///
/// ´test:unit:windows-new-state-root-is-private-with-its-content´
#[test]
fn windows_new_state_root_is_private_with_its_content() {
    let fixture = Fixture::new();
    // The missing folder above the root is created too.
    let state = fixture.0.join("above").join("state");
    admit_state_root(&state).expect("an absent root is admitted");
    assert!(!state.parent().expect("parent").exists());

    let root = prepare_state_root(&state).expect("new root");
    let private = AccessPolicy::owner_only(me()).for_subtree();
    verify_exact(root.as_handle(), &private).expect("private rule");
    fs::write(state.join("record"), "kept").expect("plain file");
    let record = root
        .open_file(Path::new("record"), Access::Read)
        .expect("record");
    let trusted = [me(), Principal::administrators().expect("administrators")];
    verify_only_trusted_can_replace(record.as_handle(), &trusted).expect("inherited rule");
    prepare_state_root(&state).expect("existing root");
    admit_state_root(&state).expect("existing root for a reader");
}

/// A root in which another identity may create files is refused before the layout; one that
/// the same identity may only read is admitted. A private root that passes no rule on is
/// refused, because the host would give new files a rule that nobody judged. Each refusal
/// names the property that the root lacks.
///
/// ´test:unit:windows-state-root-open-to-others-is-refused´
#[test]
fn windows_state_root_open_to_others_is_refused() {
    let fixture = Fixture::new();
    let parent = Dir::open_root(&fixture.0).expect("held folder");
    for (name, policy, lacking) in [
        (
            "open",
            AccessPolicy::drop_box(me(), stranger()),
            Some("let only its owner, SYSTEM and administrators change it"),
        ),
        (
            "readable",
            AccessPolicy::owner_and_readers(me(), stranger()).for_subtree(),
            None,
        ),
        (
            "passes-nothing",
            AccessPolicy::owner_only(me()),
            Some("pass on to new files and folders"),
        ),
    ] {
        drop(create_dir_with(&parent, name.as_ref(), &policy).expect("state root"));
        let state = fixture.0.join(name);
        let gateway = Gateway::new(&state);
        for verdict in [admit_state_root(&state), gateway.ensure_layout()] {
            let refusal = verdict.err().map(|error| error.to_string());
            assert_eq!(refusal.is_some(), lacking.is_some(), "{name}: {refusal:?}");
            if let (Some(refusal), Some(lacking)) = (refusal, lacking) {
                assert!(refusal.starts_with(STATE_REFUSAL), "{name}: {refusal}");
                assert!(refusal.contains(lacking), "{name}: {refusal}");
            }
        }
        let laid_out = state.join("registrations").exists();
        assert_eq!(laid_out, lacking.is_none(), "{name}");
    }
}

/// The effective rule of the root is private in every case. Entries that only pass to children
/// are refused at the root and at a folder of the layout, before a child exists that shows
/// them. A folder of the layout can also carry a rule of its own.
///
/// ´test:unit:windows-layout-open-to-others-is-refused´
#[test]
fn windows_layout_open_to_others_is_refused() {
    let fixture = Fixture::new();
    // The identifier names the host's group of all users.
    let pass_on = |folder: &Path, reach: &str| {
        let granted = Command::new("icacls")
            .arg(folder)
            .arg("/grant")
            .arg(format!("*S-1-5-32-545:{reach}(M)"))
            .output()
            .expect("rule command");
        assert!(granted.status.success(), "{granted:?}");
    };
    for (name, reach) in [("folders", "(CI)(IO)"), ("files", "(OI)(IO)")] {
        let state = fixture.0.join(name);
        let gateway = Gateway::new(&state);
        drop(prepare_state_root(&state).expect("private root"));
        pass_on(&state, reach);
        assert!(refused_state(prepare_state_root(&state)), "{name}");
        assert!(refused_state(gateway.ensure_layout()), "{name}");
        assert!(refused_state(admit_state_root(&state)), "{name}");
        assert_eq!(fs::read_dir(&state).expect("listing").count(), 0, "{name}");

        let state = fixture.0.join(format!("inner-{name}"));
        let gateway = Gateway::new(&state);
        gateway.ensure_layout().expect("private layout");
        pass_on(&state.join("locks"), reach);
        drop(prepare_state_root(&state).expect("the root itself stays closed"));
        assert!(refused_state(gateway.ensure_layout()), "inner {name}");
        assert!(refused_state(admit_state_root(&state)), "inner {name}");
    }

    let state = fixture.state();
    let gateway = fixture.gateway();
    gateway.ensure_layout().expect("private layout");
    admit_state_root(&state).expect("private layout for a reader");
    let locks = state.join("locks");
    fs::remove_dir(&locks).expect("empty folder");
    let root = Dir::open_root(&state).expect("held root");
    let open = AccessPolicy::drop_box(me(), stranger());
    drop(create_dir_with(&root, "locks".as_ref(), &open).expect("open folder"));
    drop(root);
    assert!(refused_state(gateway.ensure_layout()));
    assert!(refused_state(admit_state_root(&state)));

    fs::remove_dir(&locks).expect("open folder removed");
    let outside = fixture.0.join("outside");
    fs::create_dir(&outside).expect("outside folder");
    junction(&locks, &outside);
    assert!(refused_state(gateway.ensure_layout()));
    assert!(refused_state(admit_state_root(&state)));
    fs::remove_dir(&locks).expect("junction removed");
}

/// ´test:unit:windows-linked-state-root-is-refused´
#[test]
fn windows_linked_state_root_is_refused() {
    let fixture = Fixture::new();
    let outside = fixture.0.join("outside");
    fs::create_dir(&outside).expect("outside folder");
    junction(&fixture.state(), &outside);
    let gateway = fixture.gateway();
    assert!(refused_state(admit_state_root(gateway.state_dir())));
    assert!(refused_state(gateway.ensure_layout()));
    assert!(refused_state(admit_state_root(
        &gateway.state_dir().join("below")
    )));
    assert_eq!(fs::read_dir(&outside).expect("listing").count(), 0);
    fs::remove_dir(fixture.state()).expect("junction removed");
}

/// ´test:unit:windows-state-inside-the-worktree-is-found-in-any-spelling´
#[test]
fn windows_state_inside_the_worktree_is_found_in_any_spelling() {
    for (state, worktree, inside) in [
        (r"C:\work\lane\state", r"C:\work\lane", true),
        (r"c:\WORK\Lane\state", r"C:\work\lane", true),
        (r"\\?\C:\work\lane\state", r"C:\work\lane", true),
        (r"C:\work\lane\state", r"\\?\c:\work\lane", true),
        (r"C:\work\lane-state", r"C:\work\lane", false),
        (r"D:\work\lane\state", r"C:\work\lane", false),
        (r"C:\work", r"C:\work\lane", false),
    ] {
        assert_eq!(
            state_is_inside(Path::new(state), Path::new(worktree)).expect("comparison"),
            inside,
            "{state} {worktree}"
        );
    }
}

/// The text comparison is left out where the open directories have to decide. A short name
/// is compared only on a drive that keeps short names.
///
/// ´test:unit:windows-worktree-is-compared-as-an-open-directory´
#[test]
fn windows_worktree_is_compared_as_an_open_directory() {
    let fixture = Fixture::new();
    let worktree = fixture.0.join("lane-of-a-worker");
    let inner = worktree.join("inner");
    fs::create_dir_all(&inner).expect("worktree");
    for (state, inside) in [
        (inner.join("absent"), true),
        (worktree.clone(), true),
        (fixture.state(), false),
        (fixture.0.clone(), false),
    ] {
        assert_eq!(
            holds_state(&worktree, &state).expect("comparison"),
            inside,
            "{state:?}"
        );
    }
    assert!(!holds_state(&fixture.0.join("absent"), &inner).expect("absent worktree"));
    let short = fixture.0.join("LANE-O~1");
    if short.exists() {
        assert!(state_is_inside(&short.join("inner"), &worktree).expect("short state"));
        assert!(state_is_inside(&inner, &short).expect("short worktree"));
    }

    let link = fixture.0.join("link");
    junction(&link, &worktree);
    for unseen in [link.as_path(), Path::new(r"\\server\share\lane")] {
        let refusal = state_is_inside(&inner, unseen).expect_err("unseen worktree");
        assert_eq!(
            refusal.to_string(),
            "host-unsupported: register requires a link-free worktree below a folder of a local NTFS drive"
        );
    }
    fs::remove_dir(link).expect("junction removed");
}

/// The first spelling names a root that does not exist before the call.
///
/// ´test:unit:windows-every-spelling-names-one-gateway´
#[test]
fn windows_every_spelling_names_one_gateway() {
    let fixture = Fixture::new();
    let id = |state: &str| {
        Gateway::new(state)
            .common_proposal_id("lane-a", 1)
            .expect("proposal identity")
    };
    let state = fixture.state().to_str().expect("text path").to_owned();
    let expected = id(&state);
    for spelling in [
        state.to_uppercase(),
        state.to_lowercase(),
        state.replace('\\', "/"),
        format!(r"\\?\{state}"),
    ] {
        assert_eq!(id(&spelling), expected, "{spelling}");
    }
    assert_ne!(id(&format!("{state}-other")), expected);
}

/// A device name would make a lane lock that excludes nobody. Another case opens the file
/// of the registered lane and must not pass for it.
///
/// ´test:unit:windows-lane-names-reach-only-their-own-files´
#[test]
fn windows_lane_names_reach_only_their_own_files() {
    for (name, safe) in [
        ("nul", false),
        ("COM1", false),
        ("console", true),
        ("lane-1", true),
    ] {
        assert_eq!(safe_lane_name(name), safe, "{name}");
    }
    let fixture = Fixture::new();
    fixture.register("lane-a");
    let gateway = fixture.gateway();
    assert_eq!(
        gateway.load_registration("lane-a").expect("own name").lane,
        "lane-a"
    );
    assert!(matches!(
        gateway.load_registration("LANE-A"),
        Err(GatewayError::UnregisteredLane)
    ));
    assert!(matches!(
        gateway.deregister("LANE-A"),
        Err(GatewayError::UnregisteredLane)
    ));
    assert_eq!(gateway.registrations().expect("registrations").len(), 1);
}

/// A holder that shares no deletion excludes the replacement for longer than the attempts of one
/// publication take. The replacement outlasts it.
///
/// ´test:unit:windows-state-replacement-waits-for-a-short-holder´
#[test]
fn windows_state_replacement_waits_for_a_short_holder() {
    let fixture = Fixture::new();
    let path = fixture.state().join("record.json");
    write_state_json_atomic(&path, "record", &1).expect("first record");
    let holder = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .open(&path)
        .expect("holder");
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        drop(holder);
    });
    write_state_json_atomic(&path, "record", &2).expect("second record");
    release.join().expect("holder ended");
    assert_eq!(fs::read(&path).expect("record"), b"2\n");
    assert_eq!(fs::read_dir(fixture.state()).expect("listing").count(), 1);
}

/// A holder that stays uses up the wait. The old record stays complete, no sibling is left, and
/// the next replacement succeeds after the release.
///
/// ´test:unit:windows-state-replacement-ends-at-its-limit´
#[test]
fn windows_state_replacement_ends_at_its_limit() {
    let fixture = Fixture::new();
    let path = fixture.state().join("record.json");
    write_state_json_atomic(&path, "record", &1).expect("first record");
    let holder = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .open(&path)
        .expect("holder");
    let started = Instant::now();
    let error = write_state_json_atomic(&path, "record", &2).expect_err("held record");
    // The host's clock of the wait steps more coarsely than this one.
    assert!(started.elapsed() + Duration::from_secs(1) >= HOLD_LIMIT);
    assert!(
        matches!(&error, GatewayError::Io { source, .. }
            if source.to_string().contains("another process holds the object")),
        "{error:?}"
    );
    assert_eq!(fs::read(&path).expect("record"), b"1\n");
    assert_eq!(fs::read_dir(fixture.state()).expect("listing").count(), 1);
    drop(holder);
    write_state_json_atomic(&path, "record", &3).expect("free record");
    assert_eq!(fs::read(&path).expect("record"), b"3\n");
}

/// ´test:unit:windows-service-lock-excludes-a-second-service´
#[test]
fn windows_service_lock_excludes_a_second_service() {
    let fixture = Fixture::new();
    let gateway = fixture.gateway();
    let guard = gateway.service_guard().expect("first service");
    let active = |error: GatewayError| {
        error
            .to_string()
            .contains("gateway service or migration is active")
    };
    assert!(gateway.service_guard().is_err_and(active));
    assert!(gateway.migrate_proposals().is_err_and(active));
    drop(guard);
    drop(gateway.service_guard().expect("successor"));
    assert_eq!(
        gateway.migrate_proposals().expect("free migration")["migrated"],
        0
    );
}

/// The child has ended while its unit still holds the process, so no other process can take
/// its number during the test.
///
/// ´test:unit:windows-dead-lock-holder-is-reaped-and-a-live-one-kept´
#[test]
fn windows_dead_lock_holder_is_reaped_and_a_live_one_kept() {
    let fixture = Fixture::new();
    let gateway = fixture.gateway();
    gateway.ensure_layout().expect("layout");
    let ended = test_child(&["--list"], "none", Vec::new(), false);
    assert_eq!(ended.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
    let locks = fixture.state().join("locks");
    let record = |pid: u32| format!("{pid}\n");
    fs::write(locks.join("dead"), record(ended.process_id())).expect("dead holder");
    fs::write(locks.join("live"), record(std::process::id())).expect("live holder");

    assert!(gateway.try_lock_lane("live").expect("evidence").is_none());
    assert!(matches!(
        gateway.lock_lane("live"),
        Err(GatewayError::LaneBusy { pid: Some(pid), .. }) if pid == std::process::id()
    ));
    drop(gateway.lock_lane("dead").expect("reaped lock"));
    assert!(gateway.audit_records("dead").expect("audit").iter().any(
        |entry| matches!(
            &entry.event,
            AuditEvent::ActionLockReaped { pid: Some(pid), reason: ActionLockReapReason::DeadPid, .. }
                if *pid == ended.process_id()
        )
    ));

    fs::write(locks.join("dead"), record(ended.process_id())).expect("dead holder");
    assert_eq!(
        gateway.reconcile_action_locks().expect("startup"),
        Some(String::from("dead"))
    );
    assert!(!locks.join("dead").exists());
    assert_eq!(
        fs::read_to_string(locks.join("live")).expect("kept lock"),
        record(std::process::id())
    );
}

/// A resolved proposal needs no request helper. The second run finds what an interruption
/// between copy and removal leaves, the third one a source that differs.
///
/// ´test:unit:windows-migration-copies-before-it-retires´
#[test]
fn windows_migration_copies_before_it_retires() {
    let fixture = Fixture::new();
    fixture.register("lane-a");
    let gateway = fixture.gateway();
    let stored = |folder: &str| fixture.state().join(folder).join("lane-a").join("1.json");
    let store = |folder: &str, bytes: &[u8]| {
        let path = stored(folder);
        fs::create_dir_all(path.parent().expect("lane folder")).expect("lane folder");
        fs::write(path, bytes).expect("stored record");
    };
    let proposal = |reason: &str| {
        serde_json::to_vec(&ParkedProposal::new(
            "lane-a",
            1,
            vec!["cargo".into()],
            reason.into(),
            0,
            60,
        ))
        .expect("proposal")
    };
    store(
        "proposal-verdicts",
        br#"{"schema":1,"actor":"orchestrator","verdict":{"seq":1,"decision":"denied","reason":"fixture","wall_millis":0},"resolved_unix_ms":1}"#,
    );
    let body = proposal("first");
    for run in ["first run", "interrupted run"] {
        store("proposals", &body);
        assert_eq!(gateway.migrate_proposals().expect(run)["migrated"], 1);
        assert!(!stored("proposals").exists(), "{run}");
        assert_eq!(
            fs::read(stored("migrated-proposals")).expect("recovery"),
            body,
            "{run}"
        );
    }
    store("proposals", &proposal("second"));
    assert!(
        gateway
            .migrate_proposals()
            .is_err_and(|error| error.to_string().contains("proposal recovery differs"))
    );
    assert!(stored("proposals").exists());
    assert_eq!(
        fs::read(stored("migrated-proposals")).expect("recovery"),
        body
    );
}

/// ´test:unit:windows-retirement-keeps-an-occupied-recovery´
#[test]
fn windows_retirement_keeps_an_occupied_recovery() {
    let fixture = Fixture::new();
    let recovery = fixture.0.join("recovery");
    fs::create_dir(&recovery).expect("recovery folder");
    let (source, target) = (fixture.0.join("1.json"), recovery.join("1.json"));
    fs::write(&source, "new").expect("source");
    fs::write(&target, "old").expect("occupied recovery");
    retire_proposal(&source, &target).expect_err("occupied");
    assert_eq!(fs::read(&source).expect("source"), b"new");
    assert_eq!(fs::read(&target).expect("recovery"), b"old");
    assert_eq!(fs::read_dir(&recovery).expect("listing").count(), 1);

    fs::remove_file(&target).expect("free recovery");
    retire_proposal(&source, &target).expect("retired");
    assert!(!source.exists());
    assert_eq!(fs::read(&target).expect("recovery"), b"new");
}

/// The test takes no console over, because that would change the whole test program. The
/// refusal of the started service has a test of its own beside the built program.
///
/// ´test:unit:windows-serve-needs-a-stop-path´
#[test]
fn windows_serve_needs_a_stop_path() {
    let refused = |console| {
        stop_watch(None, Err(console))
            .expect_err("no stop path")
            .to_string()
    };
    assert_eq!(
        refused(ConsoleError::NoConsole),
        "host-unsupported: serve requires accepted console stop events"
    );
    assert_eq!(
        refused(ConsoleError::AlreadyHeld),
        "gateway install_signal_watch failed"
    );
    assert_eq!(observed_termination_signal().expect("no watch"), None);
}

/// ´test:unit:windows-unreadable-stop-event-is-an-error´
#[test]
fn windows_unreadable_stop_event_is_an_error() {
    assert_eq!(stop_reason(Ok(false), Ok(None)).expect("no request"), None);
    assert_eq!(
        stop_reason(Ok(true), Ok(None)).expect("request"),
        Some(ServeStopReason::SignalTerminate)
    );
    let error = stop_reason(Err(UnitError::Denied), Ok(None)).expect_err("unreadable event");
    assert_eq!(error.to_string(), "gateway read_stop_event failed");
    let error =
        stop_reason(Ok(false), Err(ConsoleError::NoConsole)).expect_err("unreadable console");
    assert_eq!(error.to_string(), "gateway read_console_stop failed");
}

/// ´test:unit:windows-console-requests-keep-their-reasons´
#[test]
fn windows_console_requests_keep_their_reasons() {
    for (signalled, recorded) in [
        (StopReason::Interrupt, ServeStopReason::SignalInterrupt),
        (StopReason::Break, ServeStopReason::SignalTerminate),
        (StopReason::Close, ServeStopReason::SignalHangup),
    ] {
        assert_eq!(
            stop_reason(Ok(false), Ok(Some(signalled))).expect("request"),
            Some(recorded)
        );
    }
}

/// ´test:unit:windows-stop-event-records-a-stopped-heartbeat´
#[test]
fn windows_stop_event_records_a_stopped_heartbeat() {
    let fixture = Fixture::new();
    let (unit, running) = fixture.serve();
    assert_eq!(running.pid, unit.process_id());
    assert_eq!(running.process_state, ServeProcessState::Running);
    assert_eq!(
        heartbeat_liveness(&running, running.heartbeat_unix_ms),
        ServeLiveness::Alive
    );
    assert_eq!(unit.request_stop().expect("stop"), StopRequest::EventSet);
    assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(0));
    let stopped = fixture.heartbeat();
    assert_eq!(stopped.process_state, ServeProcessState::Stopped);
    assert_eq!(stopped.stop_reason, Some(ServeStopReason::SignalTerminate));
    assert_eq!(
        heartbeat_liveness(&stopped, u64::MAX),
        ServeLiveness::Stopped
    );
}

/// ´test:unit:windows-hard-end-leaves-a-dead-heartbeat´
#[test]
fn windows_hard_end_leaves_a_dead_heartbeat() {
    let fixture = Fixture::new();
    let (unit, _running) = fixture.serve();
    unit.kill_all(1).expect("hard end");
    assert_eq!(unit.wait(Some(PATIENCE)).expect("wait"), Wait::Exited(1));
    let left = fixture.heartbeat();
    assert_eq!(left.process_state, ServeProcessState::Running);
    assert_eq!(left.stop_reason, None);
    assert_eq!(
        heartbeat_liveness(&left, left.heartbeat_unix_ms),
        ServeLiveness::Dead(ServeDeathReason::ProcessGone)
    );
}

/// The child's side: supervise a loop that only waits for the stop.
///
/// ´test:unit:windows-supervised-child´
#[test]
#[ignore = "runs as the child of the stop tests"]
fn windows_supervised_child() {
    let Some(state) = std::env::var_os(STATE_ENV) else {
        return;
    };
    let gateway = Gateway::new(state);
    let program = std::env::current_exe().expect("test program");
    let config = ServeConfig::for_gateway(&gateway)
        .with_heartbeat_interval_millis(100)
        .with_runner_prefix(vec![program.to_str().expect("text path").to_owned()]);
    supervise_serve(&gateway, &config, |_publisher| {
        while observed_termination_signal()?.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    })
    .expect("ordinary stop");
}
