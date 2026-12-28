//! Box existence checks and protected host session lookup.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::path::Path;

#[cfg(unix)]
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
use serde_json::{Value, json};
#[cfg(windows)]
use superloop_cli_common::platform::{
    dir::{Access, DirError, EntryKind, link_count},
    identity::Principal,
};

#[cfg(windows)]
use crate::engine::Engine;
use crate::error::LaneError;
use crate::held::HeldDir;
#[cfg(windows)]
use crate::host_refusal::{detail, refused};
use crate::settings::BoxBackend;

fn refusal(detail: impl std::fmt::Display) -> LaneError {
    LaneError::input("round-thread-files", detail.to_string())
}

#[cfg(unix)]
fn open(
    directory: impl std::os::fd::AsFd,
    name: &Path,
    flags: OFlag,
) -> Result<Option<std::fs::File>, LaneError> {
    match openat2(
        directory,
        name,
        OpenHow::new()
            .flags(flags | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Ok(fd) => Ok(Some(std::fs::File::from(fd))),
        Err(nix::errno::Errno::ENOENT) => Ok(None),
        Err(error) => Err(refusal(error)),
    }
}

pub(super) fn inspect(plan: &crate::plan::Plan, thread: Option<&str>) -> Result<Value, LaneError> {
    let Some(thread) = thread else {
        return Ok(json!({"state":"no-recorded-thread","present":false,
            "vendor_acceptance":"not-checked: existence does not prove vendor acceptance"}));
    };
    let backend = BoxBackend::from_plan(&plan.document)?;
    let home = crate::home::pin_parent(&plan.home, crate::account::caller())?;
    let roots = match backend {
        BoxBackend::Codex => vec![
            ".codex/sessions".to_owned(),
            ".codex/archived_sessions".to_owned(),
        ],
        BoxBackend::Claude => {
            let cwd = work_directory(plan)?;
            let slug: String = cwd
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect();
            vec![format!(".claude/projects/{slug}")]
        }
    };
    let present = scan_roots(&home, plan, backend, &roots, thread)?;
    Ok(
        json!({"state":"checked","present":present,"roots":roots,"entry_bound":4096,
        "vendor_acceptance":"not-checked: existence does not prove vendor acceptance"}),
    )
}

/// The folder in which the vendor program started, which names Claude's sessions.
#[cfg(unix)]
fn work_directory(plan: &crate::plan::Plan) -> Result<String, LaneError> {
    let words = plan.document["runtime_argv"]
        .as_array()
        .ok_or_else(|| refusal("runtime argv absent"))?;
    words
        .windows(2)
        .find(|pair| pair[0] == "--workdir")
        .and_then(|pair| pair[1].as_str())
        .map(str::to_owned)
        .ok_or_else(|| refusal("workdir absent"))
}

/// The folder in which the vendor program started, which names Claude's sessions.
#[cfg(windows)]
fn work_directory(plan: &crate::plan::Plan) -> Result<String, LaneError> {
    match Engine::from_plan(&plan.document)? {
        Engine::Confined(confined) => {
            crate::pinned::path_word(&confined.directory, "round-thread-files")
        }
        Engine::ContainerBox { .. } => {
            Err(refused("session files", "a run that this host confined"))
        }
    }
}

#[cfg(unix)]
fn scan_roots(
    home: &HeldDir,
    plan: &crate::plan::Plan,
    backend: BoxBackend,
    roots: &[String],
    thread: &str,
) -> Result<bool, LaneError> {
    let worker = plan.document["worker_uid"]
        .as_u64()
        .ok_or_else(|| refusal("worker uid absent"))?;
    let mut remaining = 4096;
    let mut present = false;
    for root in roots {
        if let Some(directory) = open(home, Path::new(root), OFlag::O_RDONLY | OFlag::O_DIRECTORY)?
        {
            present |= scan(
                &directory,
                backend,
                thread,
                worker,
                0,
                &mut remaining,
                &mut |_, _| Ok(()),
            )?;
        }
    }
    Ok(present)
}

/// Search the session folders of a run's home.
///
/// The confined worker runs under the owner's account, so its files belong to the owner;
/// another owner's file is no session of this run.
#[cfg(windows)]
fn scan_roots(
    home: &HeldDir,
    _plan: &crate::plan::Plan,
    backend: BoxBackend,
    roots: &[String],
    thread: &str,
) -> Result<bool, LaneError> {
    let worker = crate::held::current_owner().map_err(refusal)?;
    let mut remaining = 4096;
    let mut present = false;
    for root in roots {
        match home.open_dir(Path::new(root), Access::Read) {
            Ok(directory) => {
                present |= scan(
                    &directory,
                    backend,
                    thread,
                    &worker,
                    0,
                    &mut remaining,
                    &mut |_, _| Ok(()),
                )?;
            }
            Err(DirError::NotFound) => {}
            Err(error) => return Err(refusal(detail(&error))),
        }
    }
    Ok(present)
}

#[cfg(windows)]
fn scan(
    directory: &HeldDir,
    backend: BoxBackend,
    thread: &str,
    worker: &Principal,
    depth: usize,
    remaining: &mut usize,
    visit: &mut impl FnMut(&HeldDir, &Path) -> Result<(), LaneError>,
) -> Result<bool, LaneError> {
    let host = |error: &dyn std::error::Error| refusal(detail(error));
    if depth > 5 {
        return Err(refusal("session directory depth exceeds 5"));
    }
    if Principal::owner_of(directory.as_handle()).map_err(|error| host(&error))? != *worker {
        return Err(refusal("session directory owner differs from worker"));
    }
    let mut present = false;
    for entry in directory.read_dir().map_err(|error| host(&error))? {
        let name = entry
            .name
            .to_str()
            .ok_or_else(|| refusal("session entry name is not Unicode"))?;
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| refusal("session entry bound exceeds 4096"))?;
        match (entry.kind, backend) {
            (EntryKind::Directory, BoxBackend::Codex) => {
                let child = directory
                    .open_dir(Path::new(name), Access::Read)
                    .map_err(|error| host(&error))?;
                present |= scan(&child, backend, thread, worker, depth + 1, remaining, visit)?;
            }
            (EntryKind::File, _) if session_file(backend, name, thread) => {
                let file = directory
                    .open_file(Path::new(name), Access::Traverse)
                    .map_err(|error| host(&error))?;
                if Principal::owner_of(file.as_handle()).map_err(|error| host(&error))? != *worker {
                    return Err(refusal("session file owner differs from worker"));
                }
                visit(directory, Path::new(name))?;
                present = true;
            }
            (EntryKind::Directory, BoxBackend::Claude) | (EntryKind::File, _) => {}
            (EntryKind::Link, _) => {
                return Err(refusal(
                    "session entry is neither a regular file nor directory",
                ));
            }
        }
    }
    Ok(present)
}

/// Whether a file name is that of a recorded thread.
fn session_file(backend: BoxBackend, name: &str, thread: &str) -> bool {
    match backend {
        BoxBackend::Codex => {
            name.starts_with("rollout-") && name.ends_with(&format!("-{thread}.jsonl"))
        }
        BoxBackend::Claude => name == format!("{thread}.jsonl"),
    }
}

#[cfg(unix)]
fn scan(
    directory: &std::fs::File,
    backend: BoxBackend,
    thread: &str,
    worker: u64,
    depth: usize,
    remaining: &mut usize,
    visit: &mut impl FnMut(&std::fs::File, &Path) -> Result<(), LaneError>,
) -> Result<bool, LaneError> {
    if depth > 5 {
        return Err(refusal("session directory depth exceeds 5"));
    }
    if u64::from(directory.metadata().map_err(refusal)?.uid()) != worker {
        return Err(refusal("session directory owner differs from worker"));
    }
    let fd = nix::unistd::dup(directory).map_err(refusal)?;
    let mut names = nix::dir::Dir::from_fd(fd).map_err(refusal)?;
    let mut present = false;
    for entry in names.iter() {
        let entry = entry.map_err(refusal)?;
        let name = entry.file_name().to_str().map_err(refusal)?;
        if matches!(name, "." | "..") {
            continue;
        }
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| refusal("session entry bound exceeds 4096"))?;
        let file = open(directory, Path::new(name), OFlag::O_PATH)?
            .ok_or_else(|| refusal("session entry changed during scan"))?;
        let meta = file.metadata().map_err(refusal)?;
        if meta.is_dir() {
            match backend {
                BoxBackend::Codex => {
                    let child = open(&file, Path::new("."), OFlag::O_RDONLY | OFlag::O_DIRECTORY)?
                        .ok_or_else(|| refusal("session directory vanished"))?;
                    present |= scan(&child, backend, thread, worker, depth + 1, remaining, visit)?;
                }
                BoxBackend::Claude => {}
            }
        } else if meta.is_file() {
            let matches = session_file(backend, name, thread);
            if matches && u64::from(meta.uid()) != worker {
                return Err(refusal("session file owner differs from worker"));
            }
            if matches {
                visit(directory, Path::new(name))?;
                present = true;
            }
        } else {
            return Err(refusal(
                "session entry is neither a regular file nor directory",
            ));
        }
    }
    Ok(present)
}

/// Pin one rollout without retaining creator metadata.
#[cfg(unix)]
pub fn rollout(home: &Path, thread: &str) -> Option<std::fs::File> {
    // A busy home had 90 entries in eleven days. Search all dates to cover resumes.
    // Exhausting 4096 entries discards even a match because uniqueness is uncertain.
    let owner = nix::unistd::Uid::effective().as_raw();
    let root = std::fs::File::from(crate::home::pin_parent(home, owner).ok()?);
    let sessions = open(
        &root,
        Path::new("sessions"),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY,
    )
    .ok()??;
    let mut found = None;
    scan(
        &sessions,
        BoxBackend::Codex,
        thread,
        owner.into(),
        0,
        &mut 4096,
        &mut |dir, name| {
            if found.is_some() {
                return Err(refusal("ambiguous rollout"));
            }
            let file = open(dir, name, OFlag::O_RDONLY | OFlag::O_NONBLOCK)?
                .ok_or_else(|| refusal("missing rollout"))?;
            let meta = file.metadata().map_err(refusal)?;
            if !meta.is_file() || meta.uid() != owner || meta.nlink() != 1 {
                return Err(refusal("unsafe rollout"));
            }
            found = Some(file);
            Ok(())
        },
    )
    .ok()?;
    bound_rollout(found?, thread)
}

/// Pin one rollout without retaining creator metadata.
///
/// The bound and the refusals are those of Unix. The handle shares writing and deletion, so
/// a running client keeps its session file.
#[cfg(windows)]
pub fn rollout(home: &Path, thread: &str) -> Option<std::fs::File> {
    let owner = crate::held::current_owner().ok()?;
    let sessions = crate::home::pin_parent(home, crate::account::caller())
        .ok()?
        .open_dir(Path::new("sessions"), Access::Read)
        .ok()?;
    let mut found = None;
    scan(
        &sessions,
        BoxBackend::Codex,
        thread,
        &owner,
        0,
        &mut 4096,
        &mut |directory, name| {
            if found.is_some() {
                return Err(refusal("ambiguous rollout"));
            }
            let file = directory
                .open_file(name, Access::Read)
                .map_err(|error| refusal(detail(&error)))?;
            if Principal::owner_of(file.as_handle()).map_err(|error| refusal(detail(&error)))?
                != owner
                || link_count(file.as_handle()).map_err(|error| refusal(detail(&error)))? != 1
            {
                return Err(refusal("unsafe rollout"));
            }
            found = Some(file);
            Ok(())
        },
    )
    .ok()?;
    bound_rollout(found?, thread)
}

/// Return the file if its first line names the thread as its own session.
fn bound_rollout(file: std::fs::File, thread: &str) -> Option<std::fs::File> {
    use std::io::{BufRead, BufReader, Read};

    #[derive(serde::Deserialize)]
    struct Header {
        r#type: String,
        payload: Identity,
    }
    #[derive(serde::Deserialize)]
    struct Identity {
        id: String,
        session_id: String,
    }
    let mut line = Vec::new();
    BufReader::new((&file).take(65536))
        .read_until(b'\n', &mut line)
        .ok()?;
    if !line.ends_with(b"\n") {
        return None;
    }
    let header: Header = serde_json::from_slice(&line).ok()?;
    (header.r#type == "session_meta"
        && header.payload.id == thread
        && header.payload.session_id == thread)
        .then_some(file)
}

#[cfg(all(test, unix))]
mod tests {
    /// ´test:unit:rollout-requires-one-bound-header´
    #[test]
    fn rollout_requires_one_bound_header() {
        let root = tempfile::tempdir().expect("home");
        let sessions = root.path().join("sessions");
        std::fs::create_dir(&sessions).expect("sessions");
        let path = sessions.join("rollout-a-id.jsonl");
        let header = r#"{"type":"session_meta","payload":{"id":"id","session_id":"id"}}"#;
        std::fs::write(&path, format!("{header}\n")).expect("write");
        assert!(super::rollout(root.path(), "id").is_some());
        std::fs::copy(&path, sessions.join("rollout-b-id.jsonl")).expect("duplicate");
        assert!(super::rollout(root.path(), "id").is_none());
    }
    use super::*;

    fn fixture_plan(home: &Path, backend: &str) -> crate::plan::Plan {
        crate::plan::Plan {
            home: home.to_path_buf(),
            driver_dir: home.join("run"),
            letter: home.join("letter"),
            document: json!({"backend":backend,
                "worker_uid":nix::unistd::Uid::effective().as_raw(),
                "runtime_argv":["podman","--workdir","/home/worker"]}),
        }
    }

    /// Session evidence checks names and custody without reading conversation contents.
    ///
    /// # Panics
    /// Panics if the fixture or existence contract fails.
    /// ´test:unit:failed-round-thread-files-are-existence-only´
    #[test]
    fn failed_round_thread_files_are_existence_only() {
        for (backend, relative) in [
            (
                "codex",
                ".codex/sessions/2026/11/14/rollout-time-thread-1.jsonl",
            ),
            ("claude", ".claude/projects/-home-worker/thread-1.jsonl"),
        ] {
            let root = tempfile::tempdir().expect("fixture");
            let home = root.path();
            let plan = fixture_plan(home, backend);
            assert_eq!(
                inspect(&plan, Some("thread-1")).expect("absent")["present"],
                false
            );
            let leaf = home.join(relative);
            std::fs::create_dir_all(leaf.parent().expect("parent")).expect("parents");
            std::fs::write(&leaf, b"not conversation JSON").expect("synthetic bytes");
            let found = inspect(&plan, Some("thread-1")).expect("exists");
            assert_eq!(found["present"], true);
            assert!(
                found["vendor_acceptance"]
                    .as_str()
                    .expect("limit")
                    .contains("does not prove")
            );
            assert_eq!(
                inspect(&plan, Some("other")).expect("different")["present"],
                false
            );
            assert_eq!(
                inspect(&plan, None).expect("none")["state"],
                "no-recorded-thread"
            );
            std::fs::remove_file(&leaf).expect("remove fixture");
            std::os::unix::fs::symlink(home.join("outside"), &leaf).expect("link");
            assert_eq!(
                inspect(&plan, Some("thread-1")).expect_err("no links").kind,
                "round-thread-files"
            );
        }
    }

    /// A scan cannot return a false absence after exhausting its entry allowance.
    ///
    /// # Panics
    /// Panics if the bounded scan does not refuse.
    /// ´test:unit:failed-round-thread-files-refuse-an-exhausted-bound´
    #[test]
    fn failed_round_thread_files_refuse_an_exhausted_bound() {
        let root = tempfile::tempdir().expect("fixture");
        std::fs::write(root.path().join("one"), b"").expect("entry");
        let file = std::fs::File::open(root.path()).expect("directory");
        let error = scan(
            &file,
            BoxBackend::Codex,
            "thread",
            u64::from(nix::unistd::Uid::effective().as_raw()),
            0,
            &mut 0,
            &mut |_, _| Ok(()),
        )
        .expect_err("bound");
        assert!(error.detail.contains("4096"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::Path;

    use serde_json::json;

    use super::{BoxBackend, inspect, rollout, scan};
    use crate::held::{HeldDir, current_owner};
    use crate::pinned::fixtures::{file, folder, junction, private};
    use crate::plan::Plan;

    fn plan(home: &Path, backend: &str) -> Plan {
        Plan {
            home: home.to_path_buf(),
            driver_dir: home.join("run"),
            letter: home.join("letter"),
            document: json!({"backend":backend}),
        }
    }

    /// ´test:unit:windows-session-files-are-found-by-name-and-links-refused´
    #[test]
    fn windows_session_files_are_found_by_name_and_links_refused() {
        let fixture = tempfile::tempdir().expect("home");
        let home = fixture.path();
        let plan = plan(home, "codex");
        let present = |thread| inspect(&plan, Some(thread)).map(|found| found["present"].clone());
        assert_eq!(present("thread-1").expect("no session folder"), false);
        let rule = private().for_subtree();
        let day = [".codex", "sessions", "2026", "11"]
            .iter()
            .fold(home.to_path_buf(), |parent, name| {
                folder(&parent, name, &rule)
            });
        file(&day, "rollout-time-thread-1.jsonl", &private(), b"");
        assert_eq!(present("thread-1").expect("a session"), true);
        assert_eq!(present("thread-2").expect("another thread"), false);
        junction(&day.join("elsewhere"), home);
        let error = present("thread-1").expect_err("a link");
        assert_eq!((error.status, error.kind), (2, "round-thread-files"));
    }

    /// ´test:unit:windows-session-scan-refuses-an-exhausted-bound-and-depth´
    #[test]
    fn windows_session_scan_refuses_an_exhausted_bound_and_depth() {
        let fixture = tempfile::tempdir().expect("session folder");
        file(fixture.path(), "one", &private(), b"");
        let held = HeldDir::open_root(fixture.path()).expect("held folder");
        let owner = current_owner().expect("own identity");
        let scanned = |depth, mut allowance: usize| {
            scan(
                &held,
                BoxBackend::Codex,
                "thread",
                &owner,
                depth,
                &mut allowance,
                &mut |_, _| Ok(()),
            )
        };
        assert!(!scanned(5, 1).expect("within both bounds"));
        assert!(scanned(5, 0).expect_err("bound").detail.contains("4096"));
        assert!(scanned(6, 1).expect_err("depth").detail.contains("depth"));
    }

    /// ´test:unit:windows-rollout-requires-one-bound-header-and-one-name´
    #[test]
    fn windows_rollout_requires_one_bound_header_and_one_name() {
        let fixture = tempfile::tempdir().expect("home");
        let sessions = folder(fixture.path(), "sessions", &private().for_subtree());
        let header = br#"{"type":"session_meta","payload":{"id":"id","session_id":"id"}}"#;
        let line = [header.as_slice(), b"\n"].concat();
        let path = file(&sessions, "rollout-a-id.jsonl", &private(), &line);
        assert!(rollout(fixture.path(), "id").is_some());
        let second = fixture.path().join("second-name");
        std::fs::hard_link(&path, &second).expect("second name");
        assert!(rollout(fixture.path(), "id").is_none());
        std::fs::remove_file(&second).expect("removed name");
        file(&sessions, "rollout-b-id.jsonl", &private(), &line);
        assert!(rollout(fixture.path(), "id").is_none());
        file(&sessions, "rollout-c-other.jsonl", &private(), &line);
        assert!(rollout(fixture.path(), "other").is_none());
    }

    /// ´test:unit:windows-claude-sessions-need-a-confined-plan´
    #[test]
    fn windows_claude_sessions_need_a_confined_plan() {
        let fixture = tempfile::tempdir().expect("home");
        let mut plan = plan(fixture.path(), "claude");
        plan.document["runtime_argv"] = json!(["podman", "--workdir", "/home/worker"]);
        let error = inspect(&plan, Some("thread-1")).expect_err("a container's plan");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));
    }
}
