//! Worker files on a real Windows volume.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`windows_worker_files_are_replaced_whole_under_their_own_rule`] |  | — |
//! | [`windows_worker_rule_names_a_worker_of_another_account`] |  | — |
//! | [`windows_junctions_on_worker_paths_are_refused`] |  | — |
//! | [`windows_symbolic_link_at_a_worker_file_is_refused`] |  | — |
//! | [`windows_wrong_kinds_on_worker_paths_name_their_defect`] |  | — |
//! | [`windows_redirecting_names_never_reach_a_worker_file`] |  | — |
//! | [`windows_worker_read_stops_at_its_limit`] |  | — |
//! | [`windows_exclusively_held_worker_file_is_reported_as_held`] |  | — |
//! | [`windows_result_publication_waits_for_a_short_holder`] |  | — |
//! | [`windows_held_result_is_audited_and_keeps_its_content`] |  | — |
//! | [`windows_missing_worktree_is_absent_and_never_created`] |  | — |

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use superloop_cli_common::platform::access::{Rights, verify_exact};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;

use super::junction;
use super::service::HOLD_LIMIT;
use super::worker_files::{
    ensure_worker_directory, read_worker_regular, rule_for, worker_rule, write_json,
};
use crate::gateway::{Gateway, GatewayError};
use crate::types::{AuditEvent, WorkerFileFailure, WorkerPathClass, WorkerPathDefect};

const REQUEST: &str = ".lane/request.json";
const RESULT: &str = ".lane/result.json";
/// Other programs may read the file, but neither write nor replace it.
const FILE_SHARE_READ: u32 = 1;

/// A worktree beside a directory that no operation may touch.
struct Fixture {
    root: PathBuf,
    worktree: PathBuf,
    outside: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "lane-gateway-worker-files-{name}-{}",
            std::process::id()
        ));
        let fixture = Self {
            worktree: root.join("worktree"),
            outside: root.join("outside"),
            root,
        };
        fs::create_dir_all(&fixture.worktree).expect("worktree");
        fs::create_dir(&fixture.outside).expect("outside directory");
        fs::write(fixture.outside.join("request.json"), b"outside").expect("outside request");
        fs::write(fixture.outside.join("result.json"), b"outside").expect("outside result");
        fixture
    }

    fn path(&self, relative: &str) -> PathBuf {
        // `mklink` reads a slash as the start of a switch.
        self.worktree.join(relative).components().collect()
    }

    fn read(&self, relative: &str) -> Result<Option<Vec<u8>>, GatewayError> {
        read_worker_regular(&self.worktree, relative, 1024, WorkerPathClass::Request)
    }

    fn write(&self, relative: &str, value: &str) -> Result<(), GatewayError> {
        write_json(&self.worktree, relative, WorkerPathClass::Result, &value)
    }

    fn assert_outside_untouched(&self) {
        assert_eq!(names(&self.outside), ["request.json", "result.json"]);
        for name in ["request.json", "result.json"] {
            assert_eq!(
                fs::read(self.outside.join(name)).expect("outside file"),
                b"outside"
            );
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(directory)
        .expect("listing")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.into_string().expect("text name")
        })
        .collect();
    names.sort();
    names
}

/// Require one worker failure of this class and defect.
#[track_caller]
fn assert_refused<T>(
    outcome: Result<T, GatewayError>,
    path_class: WorkerPathClass,
    defect: WorkerPathDefect,
) {
    let Err(GatewayError::WorkerFile(failure)) = outcome.map(drop) else {
        panic!("expected {path_class:?} {defect:?}");
    };
    assert_eq!(failure, WorkerFileFailure { path_class, defect });
}

/// A publication creates, then replaces, one complete file. It carries exactly the worker rule
/// instead of what the directory passes on, and no staged sibling remains.
///
/// ´test:unit:windows-worker-files-are-replaced-whole-under-their-own-rule´
#[test]
fn windows_worker_files_are_replaced_whole_under_their_own_rule() {
    let fixture = Fixture::new("replace");
    assert_eq!(fixture.read(RESULT).expect("absent"), None);
    for _ in 0..2 {
        ensure_worker_directory(&fixture.worktree, ".lane/proposals").expect("directories");
    }
    for value in ["first and longer", "second"] {
        fixture.write(RESULT, value).expect("published");
        assert_eq!(
            fixture.read(RESULT).expect("readable"),
            Some(format!("\"{value}\"\n").into_bytes())
        );
    }
    fixture
        .write(".lane/proposals/1.json", "nested")
        .expect("nested publication");
    assert_eq!(
        names(&fixture.path(".lane")),
        ["proposals".to_owned(), "result.json".to_owned()]
    );
    assert_eq!(names(&fixture.path(".lane/proposals")), ["1.json"]);

    let root = Dir::open_root_with(&fixture.worktree, Access::Traverse).expect("worktree");
    let rule = worker_rule(&root).expect("rule");
    let file = root
        .open_file(Path::new(RESULT), Access::Traverse)
        .expect("result");
    verify_exact(file.as_handle(), &rule).expect("file rule");
    let directory = root
        .open_dir(Path::new(".lane/proposals"), Access::Traverse)
        .expect("proposals");
    verify_exact(directory.as_handle(), &rule.for_subtree()).expect("directory rule");
}

/// A worker of another account is the only further reader; the gateway's own account is
/// listed once.
///
/// ´test:unit:windows-worker-rule-names-a-worker-of-another-account´
#[test]
fn windows_worker_rule_names_a_worker_of_another_account() {
    let gateway = Principal::current().expect("own identity");
    let other = Principal::system().expect("other identity");
    let listed = |worker: &Principal| {
        rule_for(gateway.clone(), worker.clone())
            .entries()
            .iter()
            .map(|entry| (entry.principal.clone(), entry.rights))
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(&gateway), [(gateway.clone(), Rights::Full)]);
    if gateway != other {
        assert_eq!(
            listed(&other),
            [(gateway.clone(), Rights::Full), (other, Rights::Read)]
        );
    }
}

/// A junction at the worktree, a protocol directory or a file name is refused by every
/// operation. The same operations succeed once a real directory stands there.
///
/// ´test:unit:windows-junctions-on-worker-paths-are-refused´
#[test]
fn windows_junctions_on_worker_paths_are_refused() {
    let fixture = Fixture::new("junction");
    let symlink = WorkerPathDefect::Symlink;

    let lane = fixture.path(".lane");
    junction(&lane, &fixture.outside);
    assert_refused(fixture.read(REQUEST), WorkerPathClass::Request, symlink);
    assert_refused(
        fixture.write(RESULT, "escaped"),
        WorkerPathClass::ProtocolDirectory,
        symlink,
    );
    assert_refused(
        ensure_worker_directory(&fixture.worktree, ".lane/proposals"),
        WorkerPathClass::ProtocolDirectory,
        symlink,
    );
    fixture.assert_outside_untouched();
    fs::remove_dir(&lane).expect("junction removed");

    ensure_worker_directory(&fixture.worktree, ".lane").expect("real directory");
    let proposals = fixture.path(".lane/proposals");
    junction(&proposals, &fixture.outside);
    assert_refused(
        fixture.write(".lane/proposals/1.json", "escaped"),
        WorkerPathClass::ProtocolDirectory,
        symlink,
    );
    assert_refused(
        ensure_worker_directory(&fixture.worktree, ".lane/proposals"),
        WorkerPathClass::ProtocolDirectory,
        symlink,
    );
    fs::remove_dir(&proposals).expect("junction removed");

    for relative in [REQUEST, RESULT] {
        junction(&fixture.path(relative), &fixture.outside);
    }
    assert_refused(fixture.read(REQUEST), WorkerPathClass::Request, symlink);
    assert_refused(
        fixture.write(RESULT, "escaped"),
        WorkerPathClass::Result,
        symlink,
    );
    assert_eq!(names(&lane), ["request.json", "result.json"]);
    fixture.assert_outside_untouched();
    for relative in [REQUEST, RESULT] {
        fs::remove_dir(fixture.path(relative)).expect("junction removed");
    }

    let alias = fixture.root.join("alias");
    junction(&alias, &fixture.worktree);
    assert_refused(
        read_worker_regular(&alias, REQUEST, 1024, WorkerPathClass::Request),
        WorkerPathClass::Worktree,
        symlink,
    );
    assert_refused(
        write_json(&alias, RESULT, WorkerPathClass::Result, &"escaped"),
        WorkerPathClass::Worktree,
        symlink,
    );
    assert_refused(
        ensure_worker_directory(&alias, ".lane/proposals"),
        WorkerPathClass::Worktree,
        symlink,
    );
    assert_eq!(names(&lane), [] as [&str; 0]);
    fs::remove_dir(&alias).expect("junction removed");

    ensure_worker_directory(&fixture.worktree, ".lane/proposals").expect("real directories");
    fixture
        .write(".lane/proposals/1.json", "inside")
        .expect("published");
    fixture.write(RESULT, "inside").expect("published");
    fixture.assert_outside_untouched();
}

/// A symbolic link at the final name is refused and neither followed nor replaced.
///
/// ´test:unit:windows-symbolic-link-at-a-worker-file-is-refused´
#[test]
fn windows_symbolic_link_at_a_worker_file_is_refused() {
    let fixture = Fixture::new("symlink");
    ensure_worker_directory(&fixture.worktree, ".lane").expect("directory");
    let link = fixture.path(RESULT);
    if let Err(error) =
        std::os::windows::fs::symlink_file(fixture.outside.join("result.json"), &link)
    {
        std::io::stderr()
            .write_all(
                format!("SKIP windows_symbolic_link_at_a_worker_file_is_refused: {error}\n")
                    .as_bytes(),
            )
            .expect("named skip is printed");
        return;
    }
    let symlink = WorkerPathDefect::Symlink;
    assert_refused(fixture.read(RESULT), WorkerPathClass::Request, symlink);
    assert_refused(
        fixture.write(RESULT, "escaped"),
        WorkerPathClass::Result,
        symlink,
    );
    assert!(link.is_symlink());
    fixture.assert_outside_untouched();

    fs::remove_file(&link).expect("link removed");
    fixture.write(RESULT, "inside").expect("published");
    fixture.assert_outside_untouched();
}

/// A directory at a file name and a file at a directory name are different defects.
///
/// ´test:unit:windows-wrong-kinds-on-worker-paths-name-their-defect´
#[test]
fn windows_wrong_kinds_on_worker_paths_name_their_defect() {
    let fixture = Fixture::new("kinds");
    let lane = fixture.path(".lane");
    fs::write(&lane, b"file").expect("file in place of the directory");
    let wrong = WorkerPathDefect::NotARegularFile;
    assert_refused(fixture.read(REQUEST), WorkerPathClass::Request, wrong);
    assert_refused(
        fixture.write(RESULT, "value"),
        WorkerPathClass::ProtocolDirectory,
        wrong,
    );
    assert_refused(
        ensure_worker_directory(&fixture.worktree, ".lane"),
        WorkerPathClass::ProtocolDirectory,
        wrong,
    );
    assert_eq!(fs::read(&lane).expect("kept file"), b"file");
    fs::remove_file(&lane).expect("file removed");

    ensure_worker_directory(&fixture.worktree, ".lane").expect("directory");
    for relative in [REQUEST, RESULT] {
        fs::create_dir(fixture.path(relative)).expect("directory in place of the file");
    }
    let directory = WorkerPathDefect::Directory;
    assert_refused(fixture.read(REQUEST), WorkerPathClass::Request, directory);
    assert_refused(
        fixture.write(RESULT, "value"),
        WorkerPathClass::Result,
        directory,
    );
    assert_eq!(names(&lane), ["request.json", "result.json"]);
    fs::remove_dir(fixture.path(RESULT)).expect("directory removed");
    fixture.write(RESULT, "value").expect("published");
}

/// A stream suffix and a device name are refused before the host can redirect them.
///
/// ´test:unit:windows-redirecting-names-never-reach-a-worker-file´
#[test]
fn windows_redirecting_names_never_reach_a_worker_file() {
    let fixture = Fixture::new("names");
    ensure_worker_directory(&fixture.worktree, ".lane").expect("directory");
    for name in [
        ".lane/result.json:stream",
        ".lane/NUL",
        ".lane/result.json.",
    ] {
        assert_refused(
            fixture.read(name),
            WorkerPathClass::Request,
            WorkerPathDefect::Unreadable,
        );
        assert_refused(
            fixture.write(name, "value"),
            WorkerPathClass::Result,
            WorkerPathDefect::Unreadable,
        );
    }
    assert_refused(
        ensure_worker_directory(&fixture.worktree, ".lane/../escaped"),
        WorkerPathClass::ProtocolDirectory,
        WorkerPathDefect::WriteFailed,
    );
    assert_eq!(names(&fixture.path(".lane")), [] as [&str; 0]);
    assert_eq!(names(&fixture.worktree), [".lane"]);
    fixture.write(RESULT, "value").expect("published");
}

/// A file at the limit is returned whole, and one more byte refuses it.
///
/// ´test:unit:windows-worker-read-stops-at-its-limit´
#[test]
fn windows_worker_read_stops_at_its_limit() {
    const LIMIT: usize = 1024 * 1024;
    let fixture = Fixture::new("limit");
    fs::create_dir(fixture.path(".lane")).expect("directory");
    let read = || {
        read_worker_regular(
            &fixture.worktree,
            REQUEST,
            LIMIT as u64,
            WorkerPathClass::Request,
        )
    };
    fs::write(fixture.path(REQUEST), vec![b'a'; LIMIT]).expect("request at the limit");
    assert_eq!(
        read().expect("readable").map(|bytes| bytes.len()),
        Some(LIMIT)
    );
    fs::write(fixture.path(REQUEST), vec![b'a'; LIMIT + 1]).expect("oversized request");
    assert_refused(read(), WorkerPathClass::Request, WorkerPathDefect::TooLarge);
}

/// A file that its writer does not share, or whose content it has locked, is held for every
/// path class. It reads normally after the release.
///
/// ´test:unit:windows-exclusively-held-worker-file-is-reported-as-held´
#[test]
fn windows_exclusively_held_worker_file_is_reported_as_held() {
    let fixture = Fixture::new("held-request");
    fs::create_dir(fixture.path(".lane")).expect("directory");
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(fixture.path(REQUEST))
        .expect("exclusive writer");
    writer.write_all(b"{}").expect("content");
    let assert_held = || {
        for path_class in [WorkerPathClass::Request, WorkerPathClass::Result] {
            assert_refused(
                read_worker_regular(&fixture.worktree, REQUEST, 1024, path_class),
                path_class,
                WorkerPathDefect::Held,
            );
        }
    };
    assert_held();
    drop(writer);
    let writer = OpenOptions::new()
        .write(true)
        .open(fixture.path(REQUEST))
        .expect("sharing writer");
    writer.lock().expect("locked content");
    assert_held();
    drop(writer);
    assert_eq!(
        fixture.read(REQUEST).expect("finished"),
        Some(b"{}".to_vec())
    );
}

/// A reader that does not share deletion stays for longer than the attempts of one publication
/// take. The publication outlasts it.
///
/// ´test:unit:windows-result-publication-waits-for-a-short-holder´
#[test]
fn windows_result_publication_waits_for_a_short_holder() {
    let fixture = Fixture::new("short-holder");
    ensure_worker_directory(&fixture.worktree, ".lane").expect("directory");
    fixture.write(RESULT, "old").expect("first result");
    let reader = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(fixture.path(RESULT))
        .expect("reader");
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        drop(reader);
    });
    fixture.write(RESULT, "new").expect("second result");
    release.join().expect("reader ended");
    assert_eq!(
        fs::read(fixture.path(RESULT)).expect("new result"),
        b"\"new\"\n"
    );
    assert_eq!(names(&fixture.path(".lane")), ["result.json"]);
}

/// A reader that does not share deletion uses up the wait and keeps the old result. The gateway
/// records one unpublished result and goes on, and the next publication succeeds after the
/// release.
///
/// ´test:unit:windows-held-result-is-audited-and-keeps-its-content´
#[test]
fn windows_held_result_is_audited_and_keeps_its_content() {
    let fixture = Fixture::new("held-result");
    let gateway = Gateway::new(fixture.root.join("state"));
    let publish = |value| {
        gateway.publish_or_audit_worker_failure("lane-a", Some(7), fixture.write(RESULT, value))
    };
    ensure_worker_directory(&fixture.worktree, ".lane").expect("directory");
    assert!(publish("old").expect("audited publication"));
    let reader = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(fixture.path(RESULT))
        .expect("reader");
    let started = Instant::now();
    assert!(!publish("new").expect("the service goes on"));
    // The host's clock of the wait steps more coarsely than this one.
    assert!(started.elapsed() + Duration::from_secs(1) >= HOLD_LIMIT);
    assert_eq!(
        fs::read(fixture.path(RESULT)).expect("old result"),
        b"\"old\"\n"
    );
    assert_eq!(names(&fixture.path(".lane")), ["result.json"]);
    drop(reader);
    assert!(publish("new").expect("audited publication"));
    assert_eq!(
        fs::read(fixture.path(RESULT)).expect("new result"),
        b"\"new\"\n"
    );

    let records = gateway.audit_records("lane-a").expect("audit");
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].event,
        AuditEvent::WorkerFileRefused {
            lane: "lane-a".to_owned(),
            seq: Some(7),
            path_class: WorkerPathClass::Result,
            defect: WorkerPathDefect::Held,
            unpublishable: true,
        }
    );
}

/// A removed worktree has no request, refuses results and is not created again.
///
/// ´test:unit:windows-missing-worktree-is-absent-and-never-created´
#[test]
fn windows_missing_worktree_is_absent_and_never_created() {
    let fixture = Fixture::new("missing");
    fs::remove_dir(&fixture.worktree).expect("worktree removed");
    assert_eq!(fixture.read(REQUEST).expect("absent"), None);
    let missing = WorkerPathDefect::MissingWorktree;
    assert_refused(
        fixture.write(RESULT, "value"),
        WorkerPathClass::Worktree,
        missing,
    );
    assert_refused(
        ensure_worker_directory(&fixture.worktree, ".lane"),
        WorkerPathClass::Worktree,
        missing,
    );
    assert_eq!(names(&fixture.root), ["outside"]);
    fs::create_dir(&fixture.worktree).expect("worktree");
    ensure_worker_directory(&fixture.worktree, ".lane").expect("directory");
}
