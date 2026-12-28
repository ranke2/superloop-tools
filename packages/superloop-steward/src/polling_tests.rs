use super::*;
use std::cell::{Cell, RefCell};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;
#[cfg(windows)]
use std::os::windows::process::ExitStatusExt as _;

struct Fixture {
    root: tempfile::TempDir,
    data: RefCell<Vec<u8>>,
    elapsed: Cell<Duration>,
    reads: Cell<usize>,
    lists: Cell<usize>,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("config"), "Host alpha-steward\n").unwrap();
        fs::write(root.path().join("keys"), "fixture host key\n").unwrap();
        Self {
            root,
            data: RefCell::new(b"{\"type\":\"user\",\"message\":\"first\"}\n".to_vec()),
            elapsed: Cell::new(Duration::ZERO),
            reads: Cell::new(0),
            lists: Cell::new(0),
        }
    }

    fn run(&self, watch: bool, advance: bool) -> (u8, String) {
        let result = self.attempt(watch, advance).unwrap();
        assert!(self.reads.get() > 0, "the caller must observe the exporter");
        result
    }

    fn attempt(&self, watch: bool, advance: bool) -> io::Result<(u8, String)> {
        self.elapsed.set(Duration::ZERO);
        self.reads.set(0);
        self.lists.set(0);
        let args = Poll {
            connection: Connection {
                ssh_config: Some(self.root.path().join("config")),
                known_hosts: self.root.path().join("keys"),
                exporter: "exporter".into(),
                server: "alpha".into(),
            },
            advance_cursor: advance,
            state_dir: Some(self.root.path().join("state")),
        };
        let settings = Settings {
            feed: Duration::from_millis(4000),
            total: Duration::from_millis(if watch { 300 } else { 4000 }),
            pause: Duration::from_millis(100),
            timeout: Duration::from_millis(1000),
            chunk: 65536,
            tail: 4096,
        };
        let mut output = Vec::new();
        let status = poll_with(args, watch, &mut output, &settings, self)?;
        Ok((status, String::from_utf8(output).unwrap()))
    }
}

impl transcript::Runtime for Fixture {
    fn elapsed(&self) -> Duration {
        self.elapsed.get()
    }

    fn sleep(&self, duration: Duration) {
        // Advance only after a completed poll. Scheduling the fixture cannot
        // consume the deadline before the event under test is observed.
        assert!(self.reads.get() > 0);
        self.elapsed.set(self.elapsed.get() + duration);
    }

    fn read(
        &self,
        _transport: &ssh::Transport,
        alias: &str,
        command: &str,
        timeout: Duration,
    ) -> io::Result<std::process::Output> {
        assert_eq!(alias, "alpha-steward");
        assert!(timeout > Duration::ZERO && timeout <= Duration::from_millis(1000));
        self.reads.set(self.reads.get() + 1);
        let words: Vec<_> = command.split_whitespace().collect();
        let data = self.data.borrow();
        let stdout = match words[1] {
            "list" => {
                self.lists.set(self.lists.get() + 1);
                format!("project/session.jsonl\t{}\t1:1\t1:1\n", data.len()).into_bytes()
            }
            "read" => {
                assert_eq!(words[2], "'project/session.jsonl'");
                let offset: usize = words[3].parse().unwrap();
                let count: usize = words[4].parse().unwrap();
                data[offset..offset + count].to_vec()
            }
            other => panic!("unexpected exporter operation: {other}"),
        };
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout,
            stderr: Vec::new(),
        })
    }
}

#[cfg(unix)]
fn metadata(path: &std::path::Path) -> Vec<i128> {
    let m = fs::metadata(path).unwrap();
    vec![
        m.ino().into(),
        m.mode().into(),
        m.uid().into(),
        m.gid().into(),
        m.len().into(),
        m.atime().into(),
        m.atime_nsec().into(),
        m.mtime().into(),
        m.mtime_nsec().into(),
        m.ctime().into(),
        m.ctime_nsec().into(),
    ]
}

/// ´test:unit:controlled-clock-preserves-bare-inspection-and-second-caller-cursor´
#[cfg(unix)]
#[test]
fn controlled_clock_preserves_bare_inspection_and_second_caller_cursor() {
    let f = Fixture::new();
    for watch in [false, true] {
        let (status, output) = f.run(watch, false);
        assert_eq!(status, 0, "watch={watch}: {output}");
        assert!(output.contains("first"));
        assert!(!f.root.path().join("state").exists());
    }
    assert_eq!(f.run(false, true).0, 0);
    let path = f.root.path().join("state/cursor-alpha");
    let before = metadata(&path);
    for watch in [false, true] {
        let (status, output) = f.run(watch, false);
        assert_eq!(status, if watch { 2 } else { 0 });
        assert_eq!(metadata(&path), before);
        assert!(output.contains("STEWARD-TRANSCRIPT-DURATION-MS "));
        assert!(!output.contains("first"));
    }
    f.data
        .borrow_mut()
        .extend_from_slice(b"{\"type\":\"user\",\"message\":\"second\"}\npartial");
    let beta = f.root.path().join("state/cursor-beta");
    fs::write(&beta, "unrelated").unwrap();
    let beta_before = metadata(&beta);
    let (status, output) = f.run(false, true);
    assert_eq!(status, 0);
    assert!(output.contains("second"));
    assert!(!output.contains("first") && !output.contains("partial"));
    assert_eq!(metadata(&beta), beta_before);
    assert!(!f.run(false, false).1.contains("second"));
}

/// ´test:unit:controlled-clock-repeats-empty-feeds-before-watch-expiry´
#[cfg(unix)]
#[test]
fn controlled_clock_repeats_empty_feeds_before_watch_expiry() {
    let fixture = Fixture::new();
    assert_eq!(fixture.run(false, true).0, 0);
    let (status, output) = fixture.run(true, false);
    assert_eq!(status, 2);
    assert_eq!(fixture.lists.get(), 3);
    assert_eq!(output, "STEWARD-TRANSCRIPT-DURATION-MS 300 server=alpha\n");
}

/// ´test:unit:windows-controlled-clock-inspects-without-creating-state´
#[cfg(windows)]
#[test]
fn windows_controlled_clock_inspects_without_creating_state() {
    let fixture = Fixture::new();
    for watch in [false, true] {
        let (status, output) = fixture.run(watch, false);
        assert_eq!(status, 0, "watch={watch}: {output}");
        assert!(output.contains("first"));
        assert!(!fixture.root.path().join("state").exists());
    }
}

/// ´test:unit:windows-controlled-clock-repeats-empty-feeds-before-watch-expiry´
#[cfg(windows)]
#[test]
fn windows_controlled_clock_repeats_empty_feeds_before_watch_expiry() {
    let fixture = Fixture::new();
    fixture.data.borrow_mut().clear();
    let (status, output) = fixture.run(true, false);
    assert_eq!(status, 2);
    assert_eq!(fixture.lists.get(), 3);
    assert_eq!(output, "STEWARD-TRANSCRIPT-DURATION-MS 300 server=alpha\n");
}

/// ´test:unit:windows-advancing-callers-acknowledge-each-record-once´
#[cfg(windows)]
#[test]
fn windows_advancing_callers_acknowledge_each_record_once() {
    let fixture = Fixture::new();
    let state = fixture.root.path().join("state");
    let (status, output) = fixture.run(false, true);
    assert_eq!(status, 0);
    assert!(output.contains("first"));
    let mut names: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, [".cursor-alpha.lock", "cursor-alpha"]);

    // A replayed record would end the watch with status 0 after one listing.
    let (status, output) = fixture.run(true, true);
    assert_eq!(status, 2);
    assert_eq!(fixture.lists.get(), 3);
    assert_eq!(output, "STEWARD-TRANSCRIPT-DURATION-MS 300 server=alpha\n");

    fixture
        .data
        .borrow_mut()
        .extend_from_slice(b"{\"type\":\"user\",\"message\":\"second\"}\npartial");
    fs::write(state.join("cursor-beta"), "unrelated").unwrap();
    let (status, output) = fixture.run(false, true);
    assert_eq!(status, 0);
    assert!(output.contains("second"));
    assert!(!output.contains("first") && !output.contains("partial"));
    assert_eq!(fs::read(state.join("cursor-beta")).unwrap(), b"unrelated");
    assert!(!fixture.run(false, true).1.contains("second"));
}

/// ´test:unit:windows-bare-callers-start-at-the-saved-cursor-and-keep-it´
#[cfg(windows)]
#[test]
fn windows_bare_callers_start_at_the_saved_cursor_and_keep_it() {
    let fixture = Fixture::new();
    fixture.run(false, true);
    let state = fixture.root.path().join("state");
    let before = fs::read(state.join("cursor-alpha")).unwrap();
    for watch in [false, true] {
        let (status, output) = fixture.run(watch, false);
        assert_eq!(status, if watch { 2 } else { 0 });
        assert!(!output.contains("first"), "{output}");
    }
    fixture
        .data
        .borrow_mut()
        .extend_from_slice(b"{\"type\":\"user\",\"message\":\"second\"}\n");
    // An unacknowledged record comes again.
    for watch in [false, true, false] {
        let (status, output) = fixture.run(watch, false);
        assert_eq!(status, 0);
        assert!(output.contains("second") && !output.contains("first"));
    }
    assert_eq!(fs::read(state.join("cursor-alpha")).unwrap(), before);
    assert_eq!(fs::read_dir(&state).unwrap().count(), 2);
}
/// ´test:unit:primary-session-paths-follow-posix-text-rules´
#[test]
fn primary_session_paths_follow_posix_text_rules() {
    for path in ["project/session.jsonl", "a/b\\.jsonl", "C:/b.c.jsonl"] {
        assert!(primary(path), "{path}");
    }
    for path in [
        "session.jsonl",
        "project/.jsonl",
        "project/session.json",
        "project/session/nested.jsonl",
        "project\\session.jsonl",
    ] {
        assert!(!primary(path), "{path}");
    }
}
