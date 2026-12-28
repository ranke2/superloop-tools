//! Publication, link-free opening and the held boundary chain.
//!
//! A path is taken as the caller gives it: links before its last component are
//! resolved, as the Unix opens do. The resolved directory is then held, and the
//! last component is opened, created and replaced below that handle.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use superloop_cli_common::platform::access::{AccessPolicy, verify_only_trusted_can_replace};
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, request_directory_flush, stage,
};
use superloop_cli_common::platform::{SystemError, validate_component};

use super::step::forwarded_signal;
use super::unsupported;
use crate::{
    BRIEF_HOLD_LIMIT, EVENT_START_FILE, ValidatedEventBoundaries, valid_report_path, valid_token,
};

const NTFS_RUN_ROOT: &str = "a run directory held on local NTFS storage";
const RUN_ROOT_BELOW_DRIVE: &str = "a run directory below the root of a local drive";
const RUN_ROOT_OF_DIRECTORIES: &str = "a run directory path without a file in it";
const RUN_ROOT_WITHOUT_LINKS: &str = "a run directory path without unresolved links";
const RUN_ROOT_NAMES: &str = "a run directory path of names that Windows can represent";
const REPORTABLE_RUN_ROOT: &str = "a Unicode run directory path without ASCII white space";
const ACCESSIBLE_RUN_ROOT: &str = "an accessible run directory";

thread_local! {
    /// The wait outside a driver is brief: the reader of a follower waits for its cursor.
    pub(super) static HOLD_LIMIT: Cell<Duration> = const { Cell::new(BRIEF_HOLD_LIMIT) };
}

/// Do some work of this thread in which each replacement waits at most `limit` for the
/// end of a hold on the old file. A stop request to the driver ends the wait.
pub fn within_hold_limit<T>(limit: Duration, work: impl FnOnce() -> T) -> T {
    struct Restore(Duration);
    impl Drop for Restore {
        fn drop(&mut self) {
            HOLD_LIMIT.set(self.0);
        }
    }
    let _restore = Restore(HOLD_LIMIT.replace(limit));
    work()
}

/// The property a run directory path lacks to be one field of the report line.
///
/// An empty path is left to the driver's own check of its run root.
pub fn report_refusal(run_dir: &Path) -> Option<&'static str> {
    (!run_dir.as_os_str().is_empty() && !valid_report_path(run_dir)).then_some(REPORTABLE_RUN_ROOT)
}

/// The path or storage property a run beneath `run_root` lacks.
///
/// Nothing is created: for an absent root the nearest existing ancestor answers.
/// A relative root without one is left to the driver's own check of its run root.
pub fn refusal(run_root: &Path) -> Option<&'static str> {
    if let Some(property) = report_refusal(run_root) {
        return Some(property);
    }
    let resolved = run_root.ancestors().find_map(|ancestor| {
        let missing = run_root.strip_prefix(ancestor).ok()?;
        Some(fs::canonicalize(ancestor).ok()?.join(missing))
    });
    let Some(path) = resolved else {
        return run_root.is_absolute().then_some(ACCESSIBLE_RUN_ROOT);
    };
    // The volume is examined before a component can be missed.
    Dir::open_root_with(&path, Access::Traverse)
        .err()
        .and_then(|error| missing_property(&error))
}

/// The property whose absence made holding the run root fail. An absent
/// directory lacks none.
const fn missing_property(error: &DirError) -> Option<&'static str> {
    match error {
        DirError::NotFound => None,
        DirError::StorageUnsupported(_) => Some(NTFS_RUN_ROOT),
        DirError::PathForm => Some(RUN_ROOT_BELOW_DRIVE),
        DirError::KindMismatch => Some(RUN_ROOT_OF_DIRECTORIES),
        DirError::LinkRefused(_) => Some(RUN_ROOT_WITHOUT_LINKS),
        DirError::NameRefused(_) => Some(RUN_ROOT_NAMES),
        _ => Some(ACCESSIBLE_RUN_ROOT),
    }
}

/// Replace a run file through a new sibling below its held directory.
///
/// The sibling inherits its access rule from the directory, as a new Unix file
/// takes its mode from the umask. The runs root passes no entry on, and the layer's
/// creation by inheritance refuses such a directory, so the sibling is created by path.
/// Readers keep the complete old content. A holder that excludes deletion, or the host
/// that still holds the old file, ends the call as [`io::ErrorKind::ResourceBusy`] after
/// the wait that [`within_hold_limit`] sets. Durability is requested from the host, not
/// confirmed.
pub fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (parent, name) = hold_parent(path, Access::Write)?;
    let staged = staged_name(name);
    let staged = OsStr::new(&staged);
    let place = parent.current_path().map_err(dir_error)?.join(staged);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&place)?;
    // A drive letter can change its target, so content waits for this comparison.
    if let Err(error) = verify_created_below(&parent, staged, &file) {
        drop(file);
        let _ignored = fs::remove_file(&place);
        return Err(error);
    }
    let written = file.write_all(bytes);
    drop(file);
    let result = written
        .and_then(|()| crate::report_publication_barrier(path))
        .and_then(|()| publish_waiting(&parent, staged, OsStr::new(name)).map_err(publish_error));
    if result.is_err() {
        let _ignored = parent.remove(staged, Kind::File);
    }
    result
}

/// Replace a run file as [`replace_file`] does, through a sibling that carries the exact
/// owner-only rule from its first moment, before it holds any content.
pub fn replace_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let owner = Principal::current().map_err(io::Error::other)?;
    let (parent, name) = hold_parent(path, Access::Write)?;
    let staged = staged_name(name);
    let staged = OsStr::new(&staged);
    stage(&parent, staged, bytes, &AccessPolicy::owner_only(owner)).map_err(publish_error)?;
    let result = publish_waiting(&parent, staged, OsStr::new(name)).map_err(publish_error);
    if result.is_err() {
        let _ignored = parent.remove(staged, Kind::File);
    }
    result
}

/// A name for the next sibling of `name` that no other replacement of this driver takes.
fn staged_name(name: &str) -> String {
    let sequence = crate::NEXT_ATOMIC_FILE.fetch_add(1, Ordering::Relaxed);
    format!(".{name}.tmp-{}-{sequence}", std::process::id())
}

/// Give the sibling its final name and repeat that while the old file is held.
///
/// The long limit of a driver applies under its step lock, so the order of the writers
/// stays. The recovery before a resume holds no lock and sets no wait.
fn publish_waiting(parent: &Dir, staged: &OsStr, name: &OsStr) -> Result<(), PublishError> {
    repeat_while_busy(HOLD_LIMIT.get(), || {
        match publish(parent, staged, name, Existing::Replace, true) {
            // A driver that was asked to stop settles its step with what it has.
            Err(busy @ PublishError::Busy { .. }) if forwarded_signal().is_some() => Ok(Err(busy)),
            published => published.map(Ok),
        }
    })?
    .map(drop)
}

/// Refuse a new file that is not the object of this name below the held directory.
fn verify_created_below(parent: &Dir, name: &OsStr, file: &File) -> io::Result<()> {
    let created = dir::identity(file.as_handle()).map_err(system_error)?;
    let found = match parent.open_file(Path::new(name), Access::Traverse) {
        Ok(found) => Some(dir::identity(found.as_handle()).map_err(system_error)?),
        Err(DirError::NotFound) => None,
        Err(error) => return Err(dir_error(error)),
    };
    if found == Some(created) {
        return Ok(());
    }
    Err(io::Error::other(
        "the new file was not created below the held directory",
    ))
}

/// Request that a directory's entries are written through.
///
/// The host does not confirm that they survive a power loss. A host that rejects
/// the request makes this an error.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    request_directory_flush(&hold(path, Access::Write)?)
        .map(drop)
        .map_err(publish_error)
}

/// Open a file for reading without following a link in its last component.
///
/// A directory opens too, without its content, so that the caller names it as not
/// regular like on Unix. Device and stream names are refused.
pub fn open_regular_leaf(path: &Path) -> io::Result<File> {
    let (parent, name) = hold_parent(path, Access::Traverse)?;
    match parent.open_file(Path::new(name), Access::Read) {
        Err(DirError::KindMismatch) => {
            let directory = parent
                .open_dir(Path::new(name), Access::Traverse)
                .map_err(dir_error)?;
            Ok(File::from(directory.as_handle().try_clone_to_owned()?))
        }
        opened => opened.map_err(dir_error),
    }
}

/// Identity, link count and times of the opened file, read from its handle.
///
/// The record names no account. A time before 1970 is recorded as absent.
pub fn opened_file_record(file: &File, metadata: &Metadata) -> serde_json::Value {
    let identity = dir::identity(file.as_handle());
    let links = dir::link_count(file.as_handle());
    let (identity, links) = match (identity, links) {
        (Ok(identity), Ok(links)) => (identity, links),
        (Err(error), _) | (_, Err(error)) => {
            return serde_json::json!({ "identity_error": system_error(error).to_string() });
        }
    };
    let modified = since_epoch(metadata.modified());
    let created = since_epoch(metadata.created());
    serde_json::json!({
        "identity": identity.to_string(), "link_count": links,
        "mtime": modified.map(|time| time.0), "mtime_nsec": modified.map(|time| time.1),
        "created": created.map(|time| time.0), "created_nsec": created.map(|time| time.1),
    })
}

fn since_epoch(time: io::Result<SystemTime>) -> Option<(u64, u32)> {
    let elapsed = time.ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some((elapsed.as_secs(), elapsed.subsec_nanos()))
}

/// Validate archived event boundaries beneath a held step directory without following links.
///
/// `run_dir` is held with [`Access::Traverse`] or more. `owner` is the principal
/// that the loop's files belong to. The host's `SYSTEM` and administrators may
/// also replace an archive, as root can on Unix.
///
/// # Errors
///
/// Refuses a link, a foreign-owned archive or one that others can replace, or a
/// missing, malformed or disagreeing boundary.
pub fn validated_event_boundaries_at(
    run_dir: &Dir,
    event_size: usize,
    owner: &Principal,
) -> io::Result<ValidatedEventBoundaries> {
    let trusted = [
        owner.clone(),
        Principal::system().map_err(io::Error::other)?,
        Principal::administrators().map_err(io::Error::other)?,
    ];
    let current_start = parse_boundary(run_dir, EVENT_START_FILE, event_size)?;
    let steps = match run_dir.open_dir(Path::new("steps"), Access::Read) {
        Ok(steps) => Some(steps),
        Err(DirError::NotFound) => None,
        Err(error) => return Err(labelled("steps", &dir_error(error))),
    };
    let mut archives = Vec::new();
    if let Some(steps) = steps {
        boundary_owner(&steps, "steps", owner, &trusted)?;
        for entry in steps.read_dir().map_err(dir_error)? {
            let name = entry
                .name
                .to_str()
                .filter(|name| valid_token(name))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "context-boundary: invalid step name",
                    )
                })?;
            let label = format!("step {name}");
            let archive = steps
                .open_dir(Path::new(name), Access::Read)
                .map_err(|error| labelled(&label, &dir_error(error)))?;
            boundary_owner(&archive, &label, owner, &trusted)?;
            let end = parse_boundary(&archive, "event-end.txt", event_size)
                .map_err(|error| labelled(&label, &error))?;
            let start = parse_boundary(&archive, "event-start.txt", event_size)
                .map_err(|error| labelled(&label, &error))?;
            archives.push((name.to_owned(), start, end));
        }
    }
    crate::validate_context_archive_chain(None, current_start, archives.clone())?;
    Ok(ValidatedEventBoundaries {
        current_start,
        archives: archives
            .into_iter()
            .map(|(name, start, end)| (name, (start, end)))
            .collect::<BTreeMap<_, _>>(),
    })
}

fn labelled(label: &str, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("context-boundary: {label}: {error}"))
}

/// Refuse a directory of another owner, or one that others could replace or fill.
fn boundary_owner(
    directory: &Dir,
    label: &str,
    owner: &Principal,
    trusted: &[Principal],
) -> io::Result<()> {
    let denied = |cause: String| {
        labelled(
            label,
            &io::Error::new(io::ErrorKind::PermissionDenied, cause),
        )
    };
    let found =
        Principal::owner_of(directory.as_handle()).map_err(|error| denied(error.to_string()))?;
    if found != *owner {
        return Err(denied("not owned by the loop".to_owned()));
    }
    verify_only_trusted_can_replace(directory.as_handle(), trusted)
        .map_err(|error| denied(error.to_string()))
}

fn boundary_text(parent: &Dir, name: &str) -> io::Result<String> {
    let invalid = |cause: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("context-boundary: {name} {cause}"),
        )
    };
    let file = parent
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| match error {
            DirError::KindMismatch => invalid("is not a regular file"),
            other => dir_error(other),
        })?;
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(invalid("exceeds size bound"));
    }
    Ok(text)
}

fn parse_boundary(parent: &Dir, name: &str, event_size: usize) -> io::Result<usize> {
    boundary_text(parent, name)
        .map_err(|error| labelled(name, &error))?
        .strip_suffix('\n')
        .and_then(|text| text.parse::<usize>().ok())
        .filter(|boundary| *boundary <= event_size)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "context-boundary: invalid offset",
            )
        })
}

/// Hold the directory that `path` resolves to. The root of a drive is held only for
/// opening what lies in it.
fn hold(path: &Path, access: Access) -> io::Result<Dir> {
    let path = fs::canonicalize(path)?;
    if access == Access::Traverse && path.parent().is_none() {
        let root = path.to_str().and_then(|root| root.strip_prefix(r"\\?\"));
        return Dir::open_drive_root(Path::new(root.unwrap_or_default())).map_err(dir_error);
    }
    Dir::open_root_with(&path, access).map_err(dir_error)
}

/// Hold the directory of a file and return the file's checked name.
fn hold_parent(path: &Path, access: Access) -> io::Result<(Dir, &str)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let name = validate_component(name)
        .map_err(|refusal| io::Error::new(io::ErrorKind::InvalidInput, refusal))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((hold(parent, access)?, name))
}

/// Keep the kinds that callers branch on, and the host's code where it gave one.
fn dir_error(error: DirError) -> io::Error {
    let kind = match error {
        DirError::NotFound => io::ErrorKind::NotFound,
        DirError::Busy => io::ErrorKind::ResourceBusy,
        DirError::PathForm => {
            return unsupported("a directory below the root of a local drive");
        }
        DirError::StorageUnsupported(_) => {
            return unsupported(&format!("a path on local NTFS storage: {error}"));
        }
        DirError::System(source) => return system_error(source),
        _ => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, error)
}

fn publish_error(error: PublishError) -> io::Error {
    match error {
        PublishError::Busy { .. } => io::Error::new(io::ErrorKind::ResourceBusy, error),
        PublishError::Dir(source) => dir_error(source),
        PublishError::System(source) => system_error(source),
        other => io::Error::other(other),
    }
}

fn system_error(error: SystemError) -> io::Error {
    error.code().map_or_else(
        || io::Error::other(error),
        |code| io::Error::from_raw_os_error(code.cast_signed()),
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read as _};
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::access::{
        AccessError, AccessPolicy, apply, create_dir_with, create_new_inheriting, verify_exact,
    };
    use superloop_cli_common::platform::dir::{Access, Dir, DirError};
    use superloop_cli_common::platform::identity::{Principal, Role};
    use superloop_cli_common::platform::publish::PublishError;

    use super::{
        ACCESSIBLE_RUN_ROOT, NTFS_RUN_ROOT, REPORTABLE_RUN_ROOT, RUN_ROOT_BELOW_DRIVE,
        RUN_ROOT_NAMES, RUN_ROOT_OF_DIRECTORIES, RUN_ROOT_WITHOUT_LINKS, dir_error, hold,
        missing_property, open_regular_leaf, publish_error, refusal, sync_directory,
        validated_event_boundaries_at, verify_created_below, within_hold_limit,
    };
    use crate::tests::outlasting_holds;
    use crate::{
        atomic_write, backend_settings_record, charter_observation, read_step_letter,
        write_observation,
    };

    /// `FILE_SHARE_READ` and `FILE_SHARE_WRITE`: the holder excludes deletion.
    const SHARE_WITHOUT_DELETION: u32 = 0x1 | 0x2;

    /// Bind it before every held directory, whose handle would keep it from removal.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "lane-lifecycle-storage-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).expect("fixture directory");
            Self(root)
        }

        fn names(&self) -> Vec<String> {
            let mut names = fs::read_dir(&self.0)
                .expect("fixture listing")
                .map(|entry| {
                    let name = entry.expect("fixture entry").file_name();
                    name.into_string().expect("fixture name")
                })
                .collect::<Vec<_>>();
            names.sort_unstable();
            names
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove fixture");
        }
    }

    /// Stands for the host's own hold, which no call brings about.
    fn excluding_holder(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .share_mode(SHARE_WITHOUT_DELETION)
            .open(path)
            .expect("excluding holder")
    }

    /// Make a junction, the link kind that needs no privilege.
    fn junction(link: &Path, target: &Path) {
        let made = Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("junction command");
        assert!(made.status.success(), "{made:?}");
    }

    fn owner_only() -> AccessPolicy {
        AccessPolicy::owner_only(Principal::current().expect("current principal"))
    }

    /// A run directory with a `steps` directory that the test's principal owns.
    fn run_with_steps(fixture: &Fixture, current_start: &str) -> (Dir, Dir) {
        fs::write(fixture.0.join(".event-start"), current_start).expect("current start");
        let run = hold(&fixture.0, Access::Write).expect("held run directory");
        let steps = create_dir_with(&run, OsStr::new("steps"), &owner_only()).expect("steps");
        (run, steps)
    }

    /// The archive's own handle is closed on return.
    fn archive(fixture: &Fixture, steps: &Dir, name: &str, start: &str, end: &str) {
        create_dir_with(steps, OsStr::new(name), &owner_only()).expect("archive");
        let archive = fixture.0.join("steps").join(name);
        fs::write(archive.join("event-start.txt"), start).expect("archived start");
        fs::write(archive.join("event-end.txt"), end).expect("archived end");
    }

    fn boundary_refusal(run: &Dir) -> io::Error {
        let owner = Principal::current().expect("current principal");
        validated_event_boundaries_at(run, 100, &owner)
            .err()
            .expect("refused boundary chain")
    }

    /// ´claim:lifecycle:a-windows-replacement-shows-whole-content-or-ends-busy´
    /// ´test:unit:windows-replacement-shows-whole-content-or-ends-busy´
    #[test]
    fn windows_replacement_shows_whole_content_or_ends_busy() {
        let fixture = Fixture::new();
        let path = fixture.0.join(".monitor-1-0");
        atomic_write(&path, b"first").expect("first publication");
        let mut reader = File::open(&path).expect("open reader");
        outlasting_holds(|| atomic_write(&path, b"second, longer"))
            .expect("replacement under a reader");
        let mut seen = String::new();
        reader.read_to_string(&mut seen).expect("held content");
        assert_eq!(seen, "first");
        assert_eq!(fs::read(&path).expect("new content"), b"second, longer");
        drop(reader);

        let holder = excluding_holder(&path);
        for limit in [Duration::ZERO, Duration::from_secs(2)] {
            let began = Instant::now();
            let error = within_hold_limit(limit, || atomic_write(&path, b"third"))
                .expect_err("held final file");
            assert!(began.elapsed() >= limit);
            assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
            assert_eq!(fs::read(&path).expect("kept content"), b"second, longer");
            assert_eq!(fixture.names(), [".monitor-1-0"], "no sibling is left");
        }
        drop(holder);
        outlasting_holds(|| atomic_write(&path, b"third")).expect("replacement after the holder");
    }

    /// The hold outlasts every attempt of one publication.
    /// ´claim:lifecycle:a-windows-replacement-outlasts-a-hold-within-its-limit´
    /// ´test:unit:windows-replacement-waits-for-the-end-of-a-hold´
    #[test]
    fn windows_replacement_waits_for_the_end_of_a_hold() {
        let fixture = Fixture::new();
        let path = fixture.0.join("context.jsonl");
        fs::write(&path, b"old").expect("old content");
        let holder = excluding_holder(&path);
        let waiting = std::thread::spawn({
            let path = path.clone();
            move || within_hold_limit(Duration::from_secs(600), || atomic_write(&path, b"new"))
        });
        std::thread::sleep(Duration::from_secs(4));
        assert!(!waiting.is_finished(), "the replacement waits");
        assert_eq!(fs::read(&path).expect("held content"), b"old");
        drop(holder);
        waiting
            .join()
            .expect("writer")
            .expect("replacement after the hold");
        assert_eq!(fs::read(&path).expect("new content"), b"new");
        assert_eq!(fixture.names(), ["context.jsonl"]);
    }

    /// ´claim:lifecycle:a-windows-hold-limit-ends-with-its-work´
    /// ´test:unit:windows-hold-limit-is-restored-after-its-work´
    #[test]
    fn windows_hold_limit_is_restored_after_its_work() {
        let limit = || super::HOLD_LIMIT.get();
        assert_eq!(limit(), crate::BRIEF_HOLD_LIMIT);
        within_hold_limit(crate::DRIVER_HOLD_LIMIT, || {
            assert_eq!(limit(), crate::DRIVER_HOLD_LIMIT);
            assert_eq!(within_hold_limit(Duration::ZERO, limit), Duration::ZERO);
            assert_eq!(limit(), crate::DRIVER_HOLD_LIMIT);
        });
        assert_eq!(limit(), crate::BRIEF_HOLD_LIMIT);
    }

    /// The runs root carries such a rule. The layer's creation by inheritance refuses it,
    /// so this test fails if the replacement is moved onto that operation.
    /// ´claim:lifecycle:a-windows-replacement-works-below-a-rule-that-passes-nothing-on´
    /// ´test:unit:windows-replacement-needs-no-inherited-rule´
    #[test]
    fn windows_replacement_needs_no_inherited_rule() {
        let fixture = Fixture::new();
        let root = hold(&fixture.0, Access::Write).expect("held fixture");
        let run = create_dir_with(&root, OsStr::new("run"), &owner_only()).expect("run");
        assert!(matches!(
            create_new_inheriting(&run, OsStr::new("probe")),
            Err(AccessError::NothingInherited)
        ));
        let path = fixture.0.join("run").join("brief.txt");
        for content in [b"first", b"later"] {
            outlasting_holds(|| atomic_write(&path, content)).expect("publication");
            assert_eq!(fs::read(&path).expect("content"), content);
        }
    }

    /// The old file carries the rule that its directory passes on, so a replacement that
    /// kept or inherited a rule would fail the comparison.
    /// ´claim:lifecycle:a-private-windows-observation-belongs-to-its-owner-alone´
    /// ´test:unit:windows-private-observation-carries-the-owner-only-rule´
    #[test]
    fn windows_private_observation_carries_the_owner_only_rule() {
        let fixture = Fixture::new();
        let path = fixture.0.join("observation.json");
        fs::write(&path, b"old").expect("shared file");
        let rule = || {
            let file = File::open(&path).expect("observation");
            verify_exact(file.as_handle(), &owner_only())
        };
        assert!(rule().is_err(), "the rule of the directory is another one");
        for content in [b"first", b"later"] {
            outlasting_holds(|| write_observation(&path, content)).expect("publication");
            assert_eq!(fs::read(&path).expect("content"), content);
            rule().expect("owner-only rule");
        }
        let holder = excluding_holder(&path);
        let error = within_hold_limit(Duration::ZERO, || write_observation(&path, b"third"))
            .expect_err("held final file");
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(fs::read(&path).expect("kept content"), b"later");
        assert_eq!(fixture.names(), ["observation.json"], "no sibling is left");
        drop(holder);
    }

    /// ´claim:lifecycle:a-windows-replacement-stays-within-one-plain-name´
    /// ´test:unit:windows-replacement-refuses-streams-devices-and-directories´
    #[test]
    fn windows_replacement_refuses_streams_devices_and_directories() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("brief.txt"), b"kept").expect("existing file");
        fs::create_dir(fixture.0.join("steps")).expect("existing directory");
        for name in ["brief.txt:stream", "nul", "brief.txt.", "steps"] {
            let error = atomic_write(&fixture.0.join(name), b"new").expect_err(name);
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}: {error}");
        }
        let missing = atomic_write(&fixture.0.join("absent").join("brief.txt"), b"new")
            .expect_err("absent directory");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert_eq!(fixture.names(), ["brief.txt", "steps"]);
        assert_eq!(
            fs::read(fixture.0.join("brief.txt")).expect("kept file"),
            b"kept"
        );
    }

    /// ´claim:lifecycle:a-windows-sibling-receives-content-only-below-its-held-directory´
    /// ´test:unit:windows-sibling-created-elsewhere-is-refused´
    #[test]
    fn windows_sibling_created_elsewhere_is_refused() {
        let fixture = Fixture::new();
        let elsewhere = fixture.0.join("elsewhere");
        fs::create_dir(&elsewhere).expect("other directory");
        let created = File::create_new(elsewhere.join("staged")).expect("file elsewhere");
        let name = OsStr::new("staged");
        let held = hold(&fixture.0, Access::Write).expect("held directory");
        let refused = "the new file was not created below the held directory";
        let absent = verify_created_below(&held, name, &created).expect_err("absent name");
        assert_eq!(absent.to_string(), refused);
        let own = File::create_new(fixture.0.join("staged")).expect("file below");
        let other = verify_created_below(&held, name, &created).expect_err("other object");
        assert_eq!(other.to_string(), refused);
        verify_created_below(&held, name, &own).expect("own file");
    }

    /// ´claim:lifecycle:a-windows-storage-refusal-names-the-missing-property´
    /// ´test:unit:windows-storage-refusals-keep-their-kind-and-name´
    #[test]
    fn windows_storage_refusals_keep_their_kind_and_name() {
        let foreign = || DirError::StorageUnsupported("FAT32".to_owned());
        for error in [
            dir_error(foreign()),
            publish_error(PublishError::Dir(foreign())),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            let text = error.to_string();
            assert!(
                text.starts_with(
                    "host-unsupported: lane-lifecycle requires a path on local NTFS storage: "
                ) && text.ends_with("FAT32"),
                "{text}"
            );
        }
        let busy = publish_error(PublishError::Busy { attempts: 10 });
        assert_eq!(busy.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(missing_property(&foreign()), Some(NTFS_RUN_ROOT));
        assert_eq!(missing_property(&DirError::Busy), Some(ACCESSIBLE_RUN_ROOT));
    }

    /// A file in a drive root can be read, but neither replaced there nor run beneath it.
    /// ´claim:lifecycle:a-windows-drive-root-serves-reading-alone´
    /// ´test:unit:windows-drive-root-is-named-as-the-cause´
    #[test]
    fn windows_drive_root_is_named_as_the_cause() {
        let below = fs::canonicalize(std::env::temp_dir()).expect("resolved directory");
        let root = below.ancestors().last().expect("drive root");
        let absent = format!("lane-lifecycle-absent-{}", std::process::id());
        let missing = open_regular_leaf(&root.join(&absent)).expect_err("absent file");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let first = below.components().nth(2).expect("first directory");
        let directory = open_regular_leaf(&root.join(first)).expect("entry of the root");
        assert!(directory.metadata().expect("metadata").is_dir());
        // The root is refused before anything is created in it.
        let error = atomic_write(&root.join(&absent), b"new").expect_err("file in a drive root");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "host-unsupported: lane-lifecycle requires a directory below the root of a local drive"
        );
        assert_eq!(refusal(root), Some(RUN_ROOT_BELOW_DRIVE));
        // Control: a run directory directly below the root can be held.
        assert_eq!(refusal(&root.join(&absent)), None);
    }

    /// ´claim:lifecycle:a-windows-directory-flush-is-requested-from-the-host´
    /// ´test:unit:windows-directory-flush-is-accepted-and-names-a-missing-directory´
    #[test]
    fn windows_directory_flush_is_accepted_and_names_a_missing_directory() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("entry"), b"entry").expect("entry");
        sync_directory(&fixture.0).expect("requested flush");
        let missing = sync_directory(&fixture.0.join("absent")).expect_err("absent directory");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    /// ´claim:lifecycle:a-windows-leaf-link-is-refused-while-its-directory-resolves´
    /// ´test:unit:windows-leaf-open-refuses-links-and-resolves-the-directory´
    #[test]
    fn windows_leaf_open_refuses_links_and_resolves_the_directory() {
        let fixture = Fixture::new();
        let target = fixture.0.join("target");
        fs::create_dir(&target).expect("target directory");
        fs::write(target.join("letter"), b"letter").expect("letter");
        let link = fixture.0.join("link");
        junction(&link, &target);

        // Control: a link before the last component is followed.
        assert_eq!(
            read_step_letter(&link.join("letter")).expect("letter behind the junction"),
            b"letter"
        );
        for error in [
            read_step_letter(&link).expect_err("junction as letter"),
            backend_settings_record(&link).expect_err("junction as evidence"),
        ] {
            assert!(error.to_string().contains("is a link"), "{error}");
        }
        let observed = charter_observation(Some(&link.join("letter")), false, "0", "fresh");
        assert_eq!(observed["state"], "observed");

        // A directory reaches the caller, which names it as not regular.
        let directory = open_regular_leaf(&target).expect("directory leaf");
        assert!(!directory.metadata().expect("metadata").is_file());
        assert_eq!(
            read_step_letter(&target).expect_err("directory").kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            open_regular_leaf(&fixture.0.join("absent"))
                .expect_err("absent leaf")
                .kind(),
            io::ErrorKind::NotFound
        );
        for name in ["nul", "target:stream"] {
            assert_eq!(
                open_regular_leaf(&fixture.0.join(name))
                    .expect_err(name)
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let large = fixture.0.join("large");
        fs::write(&large, vec![b'x'; 1_048_577]).expect("oversized letter");
        assert_eq!(
            read_step_letter(&large).expect_err("oversized").to_string(),
            "expected a regular file of at most 1 MiB"
        );
    }

    /// ´claim:lanelifecycle:a-windows-charter-observation-names-its-opened-file´
    /// ´test:unit:windows-charter-observation-records-identity-cap-and-open-failure´
    #[test]
    fn windows_charter_observation_records_identity_cap_and_open_failure() {
        let fixture = Fixture::new();
        let observe = |path: &Path| charter_observation(Some(path), false, "0.28.0", "fresh");
        let source = fixture.0.join("charter");
        assert_eq!(observe(&source)["state"], "absent_source");
        fs::write(&source, b"charter bytes\n").expect("charter");
        let observed = observe(&source);
        assert_eq!(observed["state"], "observed");
        assert_eq!(observed["byte_length"], 14);
        let opened = observed["opened_file"].as_object().expect("opened file");
        assert_eq!(opened["link_count"], 1);
        assert_eq!(opened["identity"].as_str().expect("identity").len(), 49);
        assert!(opened["mtime"].is_number() && opened["created_nsec"].is_number());
        assert_eq!(opened.len(), 6, "no account is recorded: {opened:?}");
        fs::hard_link(&source, fixture.0.join("second")).expect("second name");
        let linked = observe(&source);
        assert_eq!(linked["opened_file"]["link_count"], 2);
        assert_eq!(linked["opened_file"]["identity"], opened["identity"]);

        let holder = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&source)
            .expect("exclusive holder");
        let held = observe(&source);
        drop(holder);
        assert_eq!(held["state"], "observation_error");
        assert_eq!(held["error_stage"], "open");
        assert_eq!(held["error_kind"], "ResourceBusy");

        let directory = observe(&fixture.0);
        assert_eq!(directory["state"], "non_regular");
        assert_eq!(directory["file_type"], "other");

        fs::write(&source, vec![b'a'; 1_048_577]).expect("large charter");
        let capped = observe(&source);
        assert_eq!(capped["state"], "capped");
        assert_eq!(capped["byte_length_seen"], 1_048_577);
        assert_eq!(capped["file_size"], 1_048_577);
    }

    /// ´claim:lifecycle:a-windows-boundary-chain-is-read-below-its-held-directory´
    /// ´test:unit:windows-boundary-chain-validates-and-names-a-broken-step´
    #[test]
    fn windows_boundary_chain_validates_and_names_a_broken_step() {
        let fixture = Fixture::new();
        let (run, steps) = run_with_steps(&fixture, "20\n");
        archive(&fixture, &steps, "a", "0\n", "10\n");
        archive(&fixture, &steps, "b", "10\n", "20\n");
        let owner = Principal::current().expect("current principal");
        let chain = validated_event_boundaries_at(&run, 100, &owner).expect("complete chain");
        assert_eq!(chain.current_start, 20);
        assert_eq!(chain.archives["a"], (0, 10));
        assert_eq!(chain.archives["b"], (10, 20));

        let end = fixture.0.join("steps").join("a").join("event-end.txt");
        for (content, refusal) in [
            ("5\n", "context-boundary: step a: end 5 != next start 10"),
            (
                "101\n",
                "context-boundary: step a: context-boundary: invalid offset",
            ),
            (
                "10",
                "context-boundary: step a: context-boundary: invalid offset",
            ),
        ] {
            fs::write(&end, content).expect("broken end");
            assert_eq!(boundary_refusal(&run).to_string(), refusal);
        }
        fs::write(&end, "1".repeat(4097)).expect("oversized end");
        assert!(
            boundary_refusal(&run)
                .to_string()
                .contains("exceeds size bound")
        );
        fs::remove_file(&end).expect("remove end");
        assert_eq!(boundary_refusal(&run).kind(), io::ErrorKind::NotFound);
        fs::create_dir(&end).expect("directory as end");
        assert!(
            boundary_refusal(&run)
                .to_string()
                .contains("is not a regular file")
        );
    }

    /// ´claim:lifecycle:a-windows-archive-belongs-to-the-loop-alone´
    /// ´test:unit:windows-boundary-chain-refuses-foreign-and-replaceable-archives´
    #[test]
    fn windows_boundary_chain_refuses_foreign_and_replaceable_archives() {
        let fixture = Fixture::new();
        let (run, steps) = run_with_steps(&fixture, "10\n");
        archive(&fixture, &steps, "a", "0\n", "10\n");
        let owner = Principal::current().expect("current principal");
        validated_event_boundaries_at(&run, 100, &owner).expect("trusted chain");

        let system = Principal::system().expect("system principal");
        let foreign = validated_event_boundaries_at(&run, 100, &system)
            .err()
            .expect("foreign owner");
        assert_eq!(foreign.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            foreign.to_string(),
            "context-boundary: steps: not owned by the loop"
        );

        let workers = Principal::for_role("fixture", Role::Workers).expect("worker principal");
        let archived = steps
            .open_dir(Path::new("a"), Access::Manage)
            .expect("archive rule");
        let shared = AccessPolicy::drop_box(owner.clone(), workers.clone());
        apply(archived.as_handle(), &shared).expect("shared archive");
        let refused = boundary_refusal(&run);
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            refused
                .to_string()
                .starts_with("context-boundary: step a: untrusted-replacer: "),
            "{refused}"
        );
        // Control: reading alone does not make the workers a replacer.
        let readable = AccessPolicy::owner_and_readers(owner.clone(), workers);
        apply(archived.as_handle(), &readable).expect("readable archive");
        validated_event_boundaries_at(&run, 100, &owner).expect("readable chain");
    }

    /// ´claim:lifecycle:a-windows-archive-is-a-plain-directory-with-a-step-name´
    /// ´test:unit:windows-boundary-chain-refuses-links-files-and-invalid-names´
    #[test]
    fn windows_boundary_chain_refuses_links_files_and_invalid_names() {
        let fixture = Fixture::new();
        let (run, steps) = run_with_steps(&fixture, "10\n");
        archive(&fixture, &steps, "a", "0\n", "10\n");
        let elsewhere = fixture.0.join("elsewhere");
        fs::create_dir(&elsewhere).expect("link target");
        fs::write(elsewhere.join("event-start.txt"), "10\n").expect("start behind link");
        fs::write(elsewhere.join("event-end.txt"), "10\n").expect("end behind link");
        // The verbatim form lets the host store a device name as a directory.
        let below = fs::canonicalize(fixture.0.join("steps")).expect("resolved steps");

        let link = fixture.0.join("steps").join("linked");
        junction(&link, &elsewhere);
        let linked = boundary_refusal(&run).to_string();
        assert!(
            linked.starts_with("context-boundary: step linked: ") && linked.contains("is a link"),
            "{linked}"
        );
        fs::remove_dir(&link).expect("remove the junction itself");

        fs::write(below.join("file"), b"").expect("file as archive");
        let file = boundary_refusal(&run).to_string();
        assert!(file.starts_with("context-boundary: step file: "), "{file}");
        fs::remove_file(below.join("file")).expect("remove file");

        for name in ["nul", "two words"] {
            fs::create_dir(below.join(name)).expect(name);
            let refused = boundary_refusal(&run).to_string();
            fs::remove_dir(below.join(name)).expect(name);
            assert_eq!(refused, "context-boundary: invalid step name", "{name}");
        }
        let owner = Principal::current().expect("current principal");
        validated_event_boundaries_at(&run, 100, &owner).expect("chain without the intruders");
    }

    /// ´claim:lifecycle:a-windows-run-root-is-examined-before-it-exists´
    /// ´test:unit:windows-run-root-examination-creates-nothing´
    #[test]
    fn windows_run_root_examination_creates_nothing() {
        let fixture = Fixture::new();
        assert_eq!(refusal(&fixture.0), None);
        assert_eq!(refusal(&fixture.0.join("runs").join("dispatch")), None);
        // The driver's own root check refuses these by name.
        assert_eq!(refusal(Path::new("")), None);
        fs::write(fixture.0.join("file"), b"").expect("file");
        for refused in [
            fixture.0.join("file"),
            fixture.0.join("file").join("dispatch"),
        ] {
            assert_eq!(refusal(&refused), Some(RUN_ROOT_OF_DIRECTORIES));
        }
        assert_eq!(refusal(&fixture.0.join("what?")), Some(RUN_ROOT_NAMES));
        let unpaired = OsString::from_wide(&[0x61, 0xD800]);
        for unreportable in [
            fixture.0.join("two words").join("dispatch"),
            fixture.0.join("two\twords"),
            fixture.0.join(unpaired),
        ] {
            assert_eq!(refusal(&unreportable), Some(REPORTABLE_RUN_ROOT));
        }
        // Control: the report line is split at ASCII white space only.
        assert_eq!(refusal(&fixture.0.join("two\u{a0}words")), None);
        let target = fixture.0.join("target");
        fs::create_dir(&target).expect("link target");
        let link = fixture.0.join("link");
        junction(&link, &target);
        assert_eq!(refusal(&link.join("dispatch")), None);
        fs::remove_dir(&target).expect("remove link target");
        assert_eq!(
            refusal(&link.join("dispatch")),
            Some(RUN_ROOT_WITHOUT_LINKS)
        );
        assert_eq!(fixture.names(), ["file", "link"]);
    }
}
