//! Cases of the Windows siblings: the capture clock, the delivery cursor, the
//! sharing of the followed log and the end of a run under a waiting follower.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::process::{Child, Command, Stdio};

use serde_json::Value;
use superloop_cli_common::platform::clock::clock_with_sleep;
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::validate_component;

use super::super::{
    MonitorState, missing_property, monitor_awake_age, open_event_source, refusal,
    run_with_messages_wait,
};
use super::{
    Config, DEFAULT_BOUNCE, DEFAULT_CAP, FeedError, PollResult, TestDir, config, document,
    entry_names, parse_monitor, poll, poll_once, sample_state,
};

use crate::pinned::fixtures::junction;

/// `FILE_SHARE_READ` and `FILE_SHARE_WRITE`: the holder excludes deletion.
const SHARE_WITHOUT_DELETION: u32 = 0x1 | 0x2;

/// `ERROR_PRIVILEGE_NOT_HELD`: the account may not create symbolic links.
const PRIVILEGE_NOT_HELD: i32 = 1314;

/// A process that runs until its input closes or it is killed.
fn waiting_process() -> Child {
    Command::new("cmd")
        .args(["/D", "/C", "set", "/P", "line="])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("waiting process")
}

/// A run of this process whose budget has expired and is not delivered.
fn expired_run(label: &str) -> TestDir {
    let directory = TestDir::new(label);
    let pid = std::process::id();
    directory.write(".codex-lane.lock", format!("{pid}\n").as_bytes());
    directory.write(".step-name", b"dispatch\n");
    directory.write(
        format!(".monitor-{pid}-0"),
        b"quiet=1s wall=21s event_size=91 boot=300s awake=20s budget=20s last_growth=20s state=growing expired_wall=21s expired_event_size=91 expired_last_growth=20s expired_quiet=1s expired_state=growing\n",
    );
    directory
}

fn state(directory: &TestDir) -> Value {
    serde_json::from_str(&sample_state(directory.path(), 0)).expect("state JSON")
}

/// The driver records `boot` on the clock that counts sleep. Reading the awake
/// clock instead fails here on a host that has slept since its start.
///
/// # Panics
/// Panics if the age leaves the bounds that the clock of the capture sets.
/// ´test:unit:windows-capture-age-counts-on-the-clock-with-sleep´
#[test]
fn windows_capture_age_counts_on_the_clock_with_sleep() {
    let now = || clock_with_sleep().expect("clock with sleep").as_secs();
    let captured = |boot: u64| -> MonitorState {
        parse_monitor(format!("quiet=7s wall=20s event_size=1 boot={boot}s awake=1s\n").as_bytes())
            .expect("capture")
    };
    let before = now();
    let boot = before.checked_sub(5).expect("a host started seconds ago");
    let age = monitor_awake_age(&captured(boot)).expect("age of the capture");
    assert!((12..=7 + (now() - boot)).contains(&age), "{age}");
    // A capture from a later reading than the reader's own gives no age.
    assert_eq!(monitor_awake_age(&captured(u64::MAX)), None);
}

/// # Panics
/// Panics if a reader loses the old cursor, a sibling is left, or a holder that
/// excludes deletion does not end the delivery as a failure with the old cursor.
/// ´test:unit:windows-budget-cursor-is-replaced-whole-or-not-at-all´
#[test]
fn windows_budget_cursor_is_replaced_whole_or_not_at_all() {
    let directory = expired_run("windows-cursor-replacement");
    let pid = std::process::id();
    let earlier = format!("{pid} earlier 20 21 growing\n");
    let delivered = format!("{pid} dispatch 20 21 growing\n");
    directory.write(".budget-notice", earlier.as_bytes());
    let names = entry_names(directory.path());
    let cursor = directory.path().join(".budget-notice");

    let mut reader = File::open(&cursor).expect("cursor reader");
    assert_eq!(poll(&directory, DEFAULT_CAP).0, Ok(PollResult::Budget));
    let mut seen = String::new();
    reader.read_to_string(&mut seen).expect("held cursor");
    assert_eq!(seen, earlier);
    assert_eq!(directory.read(".budget-notice"), delivered.as_bytes());
    assert_eq!(entry_names(directory.path()), names);
    drop(reader);

    let holder = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_WITHOUT_DELETION)
        .open(&cursor)
        .expect("excluding holder");
    directory.write(".step-name", b"review\n");
    let (result, output) = poll(&directory, DEFAULT_CAP);
    drop(holder);
    assert_eq!(result, Err(FeedError::BudgetNotice));
    assert_eq!(document(&output)["records"][1]["kind"], "budget_expired");
    assert_eq!(directory.read(".budget-notice"), delivered.as_bytes());
    assert_eq!(entry_names(directory.path()), names, "no sibling is left");
    // The record that was not saved is published again.
    assert_eq!(poll(&directory, DEFAULT_CAP).0, Ok(PollResult::Budget));
    assert_eq!(poll(&directory, DEFAULT_CAP).0, Ok(PollResult::Pending));
}

/// # Panics
/// Panics if a junction in the cursor's place is read or replaced, or a run
/// directory that is reached through a junction is not followed.
/// ´test:unit:windows-budget-cursor-link-is-refused-while-the-run-path-resolves´
#[test]
fn windows_budget_cursor_link_is_refused_while_the_run_path_resolves() {
    let directory = expired_run("windows-cursor-link");
    let place = TestDir::new("windows-cursor-link-place");
    let link = directory.path().join(".budget-notice");
    junction(&link, place.path());
    let (result, output) = poll(&directory, DEFAULT_CAP);
    assert_eq!(result, Err(FeedError::BudgetNotice));
    assert!(output.is_empty(), "nothing is published");
    fs::remove_dir(&link).expect("the junction itself is still there");

    let run = place.path().join("run");
    junction(&run, directory.path());
    assert_eq!(refusal(&run), None);
    let linked = Config {
        run_dir: run.clone(),
        ..config(&directory, DEFAULT_CAP)
    };
    assert_eq!(poll_once(&linked, &mut Vec::new()), Ok(PollResult::Budget));
    fs::remove_dir(&run).expect("remove the junction");
    assert!(directory.exists(".budget-notice"));
}

/// The link leads to a cursor that marks the expiry as delivered, so a follower
/// that reads through it stays pending instead of failing.
///
/// # Panics
/// Panics if a symbolic link in the cursor's place is followed or replaced.
/// ´test:unit:windows-symbolic-link-to-a-valid-cursor-is-not-followed´
#[test]
fn windows_symbolic_link_to_a_valid_cursor_is_not_followed() {
    let directory = expired_run("windows-cursor-symlink");
    let place = TestDir::new("windows-cursor-symlink-place");
    let delivered = format!("{} dispatch 20 21 growing\n", std::process::id());
    directory.write(".budget-notice", delivered.as_bytes());
    assert_eq!(poll(&directory, DEFAULT_CAP).0, Ok(PollResult::Pending));

    let link = directory.path().join(".budget-notice");
    let outside = place.path().join("cursor");
    fs::rename(&link, &outside).expect("cursor moved outside");
    if let Err(error) = std::os::windows::fs::symlink_file(&outside, &link) {
        assert_eq!(error.raw_os_error(), Some(PRIVILEGE_NOT_HELD), "{error}");
        std::io::stderr()
            .write_all(
                format!("SKIP windows_symbolic_link_to_a_valid_cursor_is_not_followed: {error}\n")
                    .as_bytes(),
            )
            .expect("named skip is printed");
        return;
    }
    let (result, output) = poll(&directory, DEFAULT_CAP);
    assert_eq!(result, Err(FeedError::BudgetNotice));
    assert!(output.is_empty(), "nothing is published");
    assert!(link.is_symlink());
    assert_eq!(place.read("cursor"), delivered.as_bytes());
}

/// # Panics
/// Panics if the follower's open log stops its writer, a replacement or a
/// removal, or if the open log shows another file's bytes.
/// ´test:unit:windows-open-log-allows-growth-replacement-and-removal´
#[test]
fn windows_open_log_allows_growth_replacement_and_removal() {
    let directory = TestDir::new("windows-log-sharing");
    let log = directory.path().join("events.jsonl");
    directory.write("events.jsonl", b"one\n");
    let mut writer = OpenOptions::new()
        .append(true)
        .open(&log)
        .expect("log writer");
    let (mut source, sampled) = open_event_source(directory.path())
        .expect("event source")
        .expect("present log");
    assert_eq!(sampled.len(), 4);
    writer.write_all(b"two\n").expect("growth under a reader");
    let (_grown, metadata) = open_event_source(directory.path())
        .expect("event source")
        .expect("present log");
    assert_eq!(metadata.len(), 8, "growth shows while the writer is open");

    directory.write("next", b"replacement\n");
    fs::rename(directory.path().join("next"), &log).expect("replacement under a reader");
    let mut seen = String::new();
    source.read_to_string(&mut seen).expect("sampled log");
    assert_eq!(seen, "one\ntwo\n");
    let _reader = open_event_source(directory.path()).expect("event source");
    fs::remove_file(&log).expect("removal under a reader");
}

/// # Panics
/// Panics if a replaced log that is shorter than the accepted offset is served.
/// ´test:unit:windows-shorter-replacement-is-a-continuity-failure´
#[test]
fn windows_shorter_replacement_is_a_continuity_failure() {
    let directory = TestDir::new("windows-log-replacement");
    directory.write("events.jsonl", b"one\ntwo\n");
    assert_eq!(poll(&directory, DEFAULT_CAP).0, Ok(PollResult::Delta));
    directory.write("next", b"new\n");
    fs::rename(
        directory.path().join("next"),
        directory.path().join("events.jsonl"),
    )
    .expect("replacement");
    let (result, output) = poll(&directory, DEFAULT_CAP);
    assert_eq!(result, Err(FeedError::EvidenceContinuity));
    assert_eq!(output, [] as [u8; 0]);
}

/// The held child handle keeps the ended process's record, so an observation that
/// only opens the identifier would report it as alive.
///
/// # Panics
/// Panics if a follower that waits under a fresh log misses the end of its run.
/// ´test:unit:windows-run-end-reaches-a-waiting-follower´
#[test]
fn windows_run_end_reaches_a_waiting_follower() {
    let directory = TestDir::new("windows-run-end");
    let mut driver = waiting_process();
    directory.write(".codex-lane.lock", format!("{}\n", driver.id()).as_bytes());
    directory.write("events.jsonl", b"{\"event\":1}\n");
    assert_eq!(state(&directory)["driver"]["alive"], true);

    let mut config = config(&directory, DEFAULT_CAP);
    config.bounce = DEFAULT_BOUNCE;
    let mut waits = 0;
    let mut output = Vec::new();
    run_with_messages_wait(&config, &mut output, &mut Vec::new(), |_| {
        waits += 1;
        driver.kill().expect("end the driver");
        driver.wait().expect("ended driver");
        directory.write("run-report.txt", b"RUN-REPORT exit=0\n");
    })
    .expect("capture after the end");
    assert_eq!(waits, 1, "the fresh log is held until the report");
    let document = document(&output);
    assert_eq!(document["records"][0]["driver"]["alive"], false);
    assert_eq!(document["records"][1]["kind"], "delta");
    assert_eq!(document["records"][2]["kind"], "finished");
    drop(driver);
}

/// # Panics
/// Panics if storage without link-free opening is not named, or an evidence
/// failure is named as a property of the host.
/// ´test:unit:windows-follow-names-the-storage-a-run-directory-lacks´
#[test]
fn windows_follow_names_the_storage_a_run_directory_lacks() {
    let directory = TestDir::new("windows-storage");
    let root = directory.path().ancestors().last().expect("drive root");
    assert_eq!(
        refusal(root),
        Some("a run directory below the root of a local drive")
    );
    assert_eq!(refusal(directory.path()), None);
    assert_eq!(refusal(&directory.path().join("absent")), None);

    // Listing needs a right that a directory held for traversal lacks.
    let denied = Dir::open_root_with(directory.path(), Access::Traverse)
        .expect("held directory")
        .read_dir()
        .expect_err("listing without its right");
    assert!(matches!(denied, DirError::System(_)), "{denied}");
    let name = validate_component("nul".as_ref()).expect_err("device name");
    for (error, property) in [
        (
            DirError::StorageUnsupported("FAT32".to_owned()),
            Some("a run directory held on local NTFS storage"),
        ),
        (
            DirError::LinkRefused("run".into()),
            Some("a run directory path without unresolved links"),
        ),
        (
            DirError::NameRefused(name),
            Some("a run directory path of names that Windows can represent"),
        ),
        (denied, Some("an accessible run directory")),
        (DirError::NotFound, None),
        (DirError::Busy, None),
    ] {
        assert_eq!(missing_property(&error), property, "{error}");
    }
}
