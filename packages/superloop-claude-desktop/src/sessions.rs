#[cfg(windows)]
use crate::files_windows::replace;
use crate::{Paths, files};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::fs::{FileTimes, Metadata};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use superloop_cli_common::bound_roots::{ProcessObservation, pid_live_in_root};
#[cfg(windows)]
use superloop_cli_common::platform::process::{ProcessState, process_identity};
#[cfg(windows)]
use superloop_cli_common::platform::validate_component;

#[derive(Clone)]
struct Copy {
    path: PathBuf,
    data: Value,
    bytes: Vec<u8>,
    modified: SystemTime,
}

impl Copy {
    fn rank(&self) -> (i64, SystemTime) {
        (timestamp(&self.data), self.modified)
    }
}

fn timestamp(data: &Value) -> i64 {
    data.get("lastActivityAt")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}
fn identity(data: &Value) -> &str {
    data.get("cliSessionId")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn union(stores: &[PathBuf]) -> io::Result<(BTreeMap<String, Copy>, usize)> {
    let mut copies: BTreeMap<String, Vec<Copy>> = BTreeMap::new();
    for store in stores {
        for path in files::sessions(store)? {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| io::Error::other("session filename encoding"))?
                .to_owned();
            let bytes = files::read(&path)?;
            let modified = fs::metadata(&path)?.modified()?;
            let data: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if !data.is_object() {
                return Err(io::Error::other("session must be an object"));
            }
            copies.entry(name).or_default().push(Copy {
                path,
                data,
                bytes,
                modified,
            });
        }
    }
    let mut winners = BTreeMap::new();
    let mut forks = 0;
    for (name, copies) in copies {
        let superseded: BTreeSet<_> = copies
            .iter()
            .flat_map(|copy| {
                copy.data
                    .get("priorCliSessionIds")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
            })
            .collect();
        let heads: Vec<_> = copies
            .iter()
            .filter(|copy| !superseded.contains(identity(&copy.data)))
            .collect();
        let candidates = if heads.is_empty() {
            copies.iter().collect()
        } else {
            heads
        };
        let winner = candidates
            .into_iter()
            .reduce(|first, next| {
                if next.rank() > first.rank() {
                    next
                } else {
                    first
                }
            })
            .ok_or_else(|| io::Error::other("empty session copies"))?;
        forks += copies
            .iter()
            .filter(|copy| {
                superseded.contains(identity(&copy.data))
                    && timestamp(&copy.data) > timestamp(&winner.data)
            })
            .count();
        winners.insert(name, winner.clone());
    }
    Ok((winners, forks))
}

/// Collect the sessions whose registered process is live by its proc record.
#[cfg(unix)]
fn live(paths: &Paths) -> io::Result<BTreeSet<String>> {
    live_with_readers(paths, &files::read, &|path| fs::read(path))
}

#[cfg(unix)]
fn live_with_readers(
    paths: &Paths,
    reader: &impl Fn(&Path) -> io::Result<Vec<u8>>,
    plain_reader: &impl Fn(&Path) -> io::Result<Vec<u8>>,
) -> io::Result<BTreeSet<String>> {
    let mut sessions = BTreeSet::new();
    let mut warned = BTreeSet::new();
    for path in files::list(&paths.registry)? {
        if path.extension().is_none_or(|extension| extension != "json") || !path.is_file() {
            continue;
        }
        let Ok(data) = files::json(&path) else {
            continue;
        };
        if data.get("entrypoint").and_then(Value::as_str) != Some("claude-desktop") {
            continue;
        }
        let Some(pid) = data.get("pid").and_then(Value::as_u64) else {
            continue;
        };
        let Some(session) = data
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let stat = paths.proc_root.join(pid.to_string()).join("stat");
        let observation = i32::try_from(pid).map_or(ProcessObservation::Dead, |valid_pid| {
            pid_live_in_root(
                valid_pid.cast_unsigned(),
                &paths.proc_root,
                &|_| match reader(&stat) {
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        plain_reader(&stat)
                    }
                    result => result,
                },
            )
        });
        let expected = data
            .get("procStart")
            .filter(|value| !value.is_null() && value.as_u64() != Some(0));
        let held = match observation {
            superloop_cli_common::bound_roots::ProcessObservation::Alive { start_ticks } => {
                expected.is_none_or(|expected| {
                    expected.as_u64().map_or_else(
                        || {
                            expected
                                .as_str()
                                .is_some_and(|value| value == start_ticks.to_string())
                        },
                        |value| value == start_ticks,
                    )
                })
            }
            superloop_cli_common::bound_roots::ProcessObservation::Dead => false,
            superloop_cli_common::bound_roots::ProcessObservation::Unknown(cause) => {
                if warned.insert(pid) {
                    let _notice = writeln!(
                        io::stderr().lock(),
                        "session process {pid}: liveness unknown ({cause}); inspect it from an account that can read its process record"
                    );
                }
                true
            }
        };
        if held {
            sessions.insert(session.to_owned());
        }
    }
    Ok(sessions)
}

/// Collect the sessions whose registered process has not provably ended.
///
/// The process evidence is the host's own process list.
#[cfg(windows)]
fn live(paths: &Paths) -> io::Result<BTreeSet<String>> {
    let records = registry_records(&files::list(&paths.registry)?, &files::read)?;
    Ok(held_sessions(&records, &process_identity))
}

/// Read every registry record; only a record that is gone is passed over.
///
/// An unreadable or malformed record is an error: skipping it would release the
/// index of a process that may be live.
#[cfg(windows)]
fn registry_records(
    paths: &[PathBuf],
    reader: &impl Fn(&Path) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<Value>> {
    let mut records = Vec::new();
    for path in paths {
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let bytes = fs::metadata(path)
            .and_then(|metadata| metadata.is_file().then(|| reader(path)).transpose());
        let bytes = match bytes {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            // A process removes its record when it ends.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        records.push(serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::other(format!("malformed process registry record: {error}"))
        })?);
    }
    Ok(records)
}

/// Select the sessions that the host's process list does not release.
///
/// The recorded `procStart` has no measured meaning on Windows, so it never
/// releases an index: a live process holds it even if the number was reused.
#[cfg(windows)]
fn held_sessions(records: &[Value], observe: &impl Fn(u32) -> ProcessState) -> BTreeSet<String> {
    let mut sessions = BTreeSet::new();
    let mut warned = BTreeSet::new();
    for record in records {
        if record.get("entrypoint").and_then(Value::as_str) != Some("claude-desktop") {
            continue;
        }
        let Some(pid) = record.get("pid").and_then(Value::as_u64) else {
            continue;
        };
        let Some(session) = record
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        match u32::try_from(pid).map_or(ProcessState::Dead, observe) {
            ProcessState::Dead => continue,
            ProcessState::Live(_) => {}
            ProcessState::Unknown(cause) => {
                if warned.insert(pid) {
                    let _notice = writeln!(
                        io::stderr().lock(),
                        "session process {pid}: liveness unknown ({cause}); inspect it from an account that can observe it"
                    );
                }
            }
        }
        sessions.insert(session.to_owned());
    }
    sessions
}

struct Change {
    source: PathBuf,
    expected: Vec<u8>,
    destination: PathBuf,
    previous: Option<Vec<u8>>,
    description: String,
}

fn describe(current: Option<&Value>, winner: &Copy) -> String {
    let Some(current) = current else {
        return format!("new {}", timestamp(&winner.data));
    };
    let archived = |data: &Value| {
        data.get("isArchived")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let mut details = Vec::new();
    if archived(current) != archived(&winner.data) {
        details.push(
            if archived(&winner.data) {
                "archived"
            } else {
                "unarchived"
            }
            .to_owned(),
        );
    }
    if identity(current) != identity(&winner.data) {
        details.push(format!(
            "transcript {} -> {}",
            identity(current),
            identity(&winner.data)
        ));
    }
    if timestamp(current) != timestamp(&winner.data) {
        details.push(format!("was {}", timestamp(current)));
    } else if details.is_empty() {
        let modified = match winner.modified.duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_nanos().to_string(),
            Err(error) => format!("-{}", error.duration().as_nanos()),
        };
        details.push(format!(
            "metadata rewritten {modified} ns since 1970-01-01T00:00:00Z"
        ));
    }
    details.join(", ")
}

fn changes(
    stores: &[PathBuf],
    winners: &BTreeMap<String, Copy>,
    live: &BTreeSet<String>,
    check: bool,
) -> io::Result<(Vec<Change>, usize)> {
    let mut changes = Vec::new();
    let mut held = 0;
    for store in stores {
        for (name, winner) in winners {
            let destination = store.join(name);
            if destination == winner.path {
                continue;
            }
            let previous = if destination.exists() {
                Some(files::read(&destination)?)
            } else {
                None
            };
            let current = previous
                .as_deref()
                .map(serde_json::from_slice::<Value>)
                .transpose()
                .map_err(io::Error::other)?;
            if previous.as_ref() == Some(&winner.bytes) {
                continue;
            }
            if let Some(current) = &current
                && winner.rank() <= (timestamp(current), fs::metadata(&destination)?.modified()?)
                && identity(&winner.data) == identity(current)
            {
                continue;
            }
            if !check
                && (live.contains(identity(&winner.data))
                    || current
                        .as_ref()
                        .is_some_and(|current| live.contains(identity(current))))
            {
                held += 1;
                continue;
            }
            changes.push(Change {
                source: winner.path.clone(),
                expected: winner.bytes.clone(),
                destination,
                previous,
                description: describe(current.as_ref(), winner),
            });
        }
    }
    Ok((changes, held))
}

/// Whether the text is one file name; Unix excludes the separator and NUL.
#[cfg(unix)]
fn is_file_name(name: &str) -> bool {
    !name.contains(['/', '\0'])
}

/// Whether the text is one file name; Windows also excludes streams and devices.
#[cfg(windows)]
fn is_file_name(name: &str) -> bool {
    validate_component(name.as_ref()).is_ok()
}

fn transcript_exists(paths: &Paths, id: &str) -> io::Result<bool> {
    let transcript = format!("{id}.jsonl");
    if id.is_empty() || !is_file_name(&transcript) {
        return Ok(false);
    }
    for project in files::list(&paths.projects)? {
        if project.is_dir() && project.join(&transcript).is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn apply(change: &Change) -> io::Result<()> {
    let source = files::read(&change.source)?;
    if source != change.expected {
        return Err(io::Error::other(
            "source session changed before publication",
        ));
    }
    let metadata = fs::metadata(&change.source)?;
    let now = if change.destination.exists() {
        Some(files::read(&change.destination)?)
    } else {
        None
    };
    if now != change.previous {
        return Err(io::Error::other("session changed before publication"));
    }
    replace(&change.destination, &source, &metadata)
}

/// Rename a staged copy over the destination, with the source's mode and times.
#[cfg(unix)]
fn replace(destination: &Path, source: &[u8], metadata: &Metadata) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("session parent"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(source)?;
    staged.as_file().set_permissions(metadata.permissions())?;
    staged.as_file().set_times(
        FileTimes::new()
            .set_accessed(metadata.accessed()?)
            .set_modified(metadata.modified()?),
    )?;
    staged.as_file().sync_all()?;
    staged.persist(destination).map_err(|error| error.error)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Apply,
    DryRun,
    Check,
}

pub fn run(
    paths: &Paths,
    mode: Mode,
    allow_live: bool,
    prefer_successor: bool,
    out: &mut impl io::Write,
) -> io::Result<u8> {
    // A listing holds its folder against renaming, so an open application is refused first.
    #[cfg(windows)]
    files::app_running(&paths.lock)?;
    let stores = files::stores(&paths.sessions)?;
    if stores.len() < 2 {
        writeln!(
            out,
            "CCD_SESSIONS_IN_SYNC stores={} pending=0",
            stores.len()
        )?;
        return Ok(0);
    }
    let (winners, forks) = union(&stores)?;
    let live = live(paths)?;
    let running = files::app_running(&paths.lock)?;
    let (changes, held) = changes(&stores, &winners, &live, mode == Mode::Check)?;
    let mut orphans = 0;
    for winner in winners.values() {
        if !identity(&winner.data).is_empty() && !transcript_exists(paths, identity(&winner.data))?
        {
            orphans += 1;
        }
    }
    writeln!(
        out,
        "stores={} union={} changed={} held={held} forks={forks} orphans={orphans} app_running={running} live={}",
        stores.len(),
        winners.len(),
        changes.len(),
        live.len()
    )?;
    if mode == Mode::Check {
        let pending = changes.len() + held + forks;
        writeln!(
            out,
            "CCD_SESSIONS_{} stores={} union={} pending={pending}",
            if pending == 0 { "IN_SYNC" } else { "DIVERGED" },
            stores.len(),
            winners.len()
        )?;
        return Ok(u8::from(pending != 0));
    }
    if forks > 0 && !prefer_successor {
        writeln!(out, "CCD_SESSIONS_FORK forks={forks}")?;
        return Ok(4);
    }
    for change in &changes {
        writeln!(
            out,
            "{}: {}",
            change.destination.display(),
            change.description
        )?;
    }
    if mode == Mode::DryRun {
        writeln!(out, "CCD_SESSIONS_DRY_RUN")?;
        return Ok(0);
    }
    if running && !allow_live {
        writeln!(out, "CCD_SESSIONS_APP_RUNNING")?;
        return Ok(2);
    }
    if changes.is_empty() {
        writeln!(
            out,
            "CCD_SESSIONS_{} pending={held}",
            if held == 0 { "IN_SYNC" } else { "DIVERGED" }
        )?;
        return Ok(if held == 0 { 0 } else { 3 });
    }
    files::backup(&paths.sessions, "claude-code-sessions-backup")?;
    if !allow_live && files::app_running(&paths.lock)? {
        return Err(io::Error::other("application started before publication"));
    }
    for change in &changes {
        apply(change)?;
    }
    writeln!(
        out,
        "CCD_SESSIONS_MERGED stores={} union={} written={} held={held}",
        stores.len(),
        winners.len(),
        changes.len()
    )?;
    Ok(if held == 0 { 0 } else { 3 })
}

#[cfg(all(test, unix))]
mod process_tests {
    use super::*;

    /// An unreadable live-session process holds its session index back.
    ///
    /// # Panics
    /// Panics only if the fixture or one of the process-evidence verdicts differs.
    /// ´test:unit:session-index-retains-unknown-process´
    #[test]
    fn session_index_retains_unknown_process() {
        let root = tempfile::tempdir().expect("fixture root");
        let registry = root.path().join("registry");
        fs::create_dir(&registry).expect("registry");
        fs::write(
            registry.join("session.json"),
            serde_json::json!({"entrypoint":"claude-desktop","pid":std::process::id(),"sessionId":"held","procStart":73}).to_string(),
        )
        .expect("session record");
        let paths = Paths {
            leveldb: root.path().join("leveldb"),
            lock: root.path().join("lock"),
            sessions: root.path().join("sessions"),
            registry,
            projects: root.path().join("projects"),
            proc_root: root.path().join("proc"),
        };
        let unknown = live_with_readers(
            &paths,
            &|_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            &|_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        )
        .expect("unknown process evidence");
        assert!(unknown.contains("held"));
        let dead = live_with_readers(
            &paths,
            &|_| Err(io::Error::from(io::ErrorKind::NotFound)),
            &|path| fs::read(path),
        )
        .expect("kernel-confirmed absence");
        assert!(!dead.contains("held"));
        let mut fields = vec!["0"; 20];
        fields[0] = "R";
        fields[19] = "73";
        let stat = format!("123 (fixture) {}", fields.join(" ")).into_bytes();
        let present = live_with_readers(&paths, &|_| Ok(stat.clone()), &|path| fs::read(path))
            .expect("present process");
        assert!(present.contains("held"));
        let retried = live_with_readers(
            &paths,
            &|_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            &|_| Ok(stat.clone()),
        )
        .expect("plain read after permission denial");
        assert!(retried.contains("held"));
        let reused_stat = String::from_utf8(stat.clone())
            .expect("ASCII stat")
            .replace(" 73", " 74")
            .into_bytes();
        let reused = live_with_readers(
            &paths,
            &|_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            &|_| Ok(reused_stat.clone()),
        )
        .expect("reused process number");
        assert!(!reused.contains("held"));
        fs::write(paths.registry.join("session.json"), serde_json::json!({"entrypoint":"claude-desktop","pid":i64::from(i32::MAX)+1,"sessionId":"held","procStart":73}).to_string()).expect("impossible process number");
        let impossible = live_with_readers(&paths, &|_| Ok(stat.clone()), &|path| fs::read(path))
            .expect("impossible process number");
        assert!(!impossible.contains("held"));
    }
}

#[cfg(all(test, windows))]
mod windows_process_tests {
    use super::*;
    use std::process::{Command, Stdio};
    use superloop_cli_common::platform::process::ProcessStamp;

    fn record(pid: u64) -> Value {
        serde_json::json!({"entrypoint":"claude-desktop","pid":pid,"sessionId":"held","procStart":73})
    }

    /// ´test:unit:windows-ended-process-alone-releases-its-session-index´
    #[test]
    fn windows_ended_process_alone_releases_its_session_index() {
        let own = record(u64::from(std::process::id()));
        assert!(held_sessions(&[own], &process_identity).contains("held"));

        let mut child = Command::new("cmd")
            .args(["/D", "/C", "exit"])
            .stdin(Stdio::null())
            .spawn()
            .expect("child process");
        child.wait().expect("ended child");
        // The open child handle keeps the number from being reused.
        let ended = record(u64::from(child.id()));
        assert!(held_sessions(&[ended], &process_identity).is_empty());
        drop(child);
    }

    /// ´test:unit:windows-unknown-process-and-differing-start-keep-the-index-held´
    #[test]
    fn windows_unknown_process_and_differing_start_keep_the_index_held() {
        let unknown = |_| ProcessState::Unknown("denied".to_owned());
        assert!(held_sessions(&[record(7)], &unknown).contains("held"));
        let other_start = |_| ProcessState::Live(ProcessStamp::from_raw(74));
        assert!(held_sessions(&[record(7)], &other_start).contains("held"));
    }

    /// ´test:unit:windows-incomplete-registry-view-is-an-error´
    #[test]
    fn windows_incomplete_registry_view_is_an_error() {
        let root = tempfile::tempdir().expect("registry");
        let whole = root.path().join("whole.json");
        let truncated = root.path().join("truncated.json");
        let folder = root.path().join("folder.json");
        let note = root.path().join("note.txt");
        let absent = root.path().join("absent.json");
        fs::write(&whole, record(7).to_string()).expect("whole record");
        fs::write(&truncated, r#"{"entrypoint":"claude-desktop","pid":7"#)
            .expect("truncated record");
        fs::create_dir(&folder).expect("folder");
        fs::write(&note, "note").expect("note");
        let read = |path: &Path| fs::read(path);

        let only_whole = [whole.clone()];
        let others = [whole.clone(), folder, note, absent];
        assert_eq!(
            registry_records(&others, &read).expect("complete view"),
            [record(7)]
        );

        registry_records(&[whole, truncated], &read).expect_err("truncated record");
        // The host refuses to query this name, which is not the answer for an absent file.
        registry_records(&[root.path().join("a?.json")], &read).expect_err("failed query");
        let denied = |_: &Path| Err(io::Error::from(io::ErrorKind::PermissionDenied));
        registry_records(&only_whole, &denied).expect_err("denied read");
        let removed = |_: &Path| Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(
            registry_records(&only_whole, &removed).expect("removed record"),
            Vec::<Value>::new()
        );
    }

    /// ´test:unit:windows-foreign-records-and-impossible-numbers-hold-nothing´
    #[test]
    fn windows_foreign_records_and_impossible_numbers_hold_nothing() {
        let live = |_| ProcessState::Live(ProcessStamp::from_raw(73));
        let mut foreign = record(7);
        foreign["entrypoint"] = Value::from("cli");
        let mut unnamed = record(7);
        unnamed["sessionId"] = Value::from("");
        let impossible = record(u64::from(u32::MAX) + 1);
        assert!(held_sessions(&[foreign, unnamed, impossible], &live).is_empty());
    }

    /// Each refused identity would otherwise address a stream, a device or another folder.
    /// ´test:unit:windows-transcript-identity-is-one-plain-file-name´
    #[test]
    fn windows_transcript_identity_is_one_plain_file_name() {
        assert!(is_file_name("0f3c-session.jsonl"));
        for name in [
            "..\\other.jsonl",
            "a/b.jsonl",
            "file:stream.jsonl",
            "NUL.jsonl",
            "a\0.jsonl",
        ] {
            assert!(!is_file_name(name), "{name:?}");
        }
    }
}
