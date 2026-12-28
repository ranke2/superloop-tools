//! The lock strength: an area that is closed while no entry is open.
//!
//! The state folder of a loop holds the gate, which one process holds for the
//! short steps around an entry, one locked lease per living entry, and the
//! marker `open`, which exists from before the opening until after the closing.
//! A marker without a living lease therefore names an interrupted run.
//!
//! The rule belongs to a file and not to its name. A file that has a further name
//! outside the area keeps the rule it has there, because closing it would take the
//! outer name from its owner too.

use super::directory::Directory;
use super::program::{self, ProgramStreams, io_refusal};
use super::security::{self, SecurityDescriptor};
use super::tree::{self, Object};
use super::{dispatch, random_digits, token};
use crate::PROGRAM;
use crate::area::{self, LOCK_CLOSED_RULE};
use crate::entry_mark::LoopName;
use crate::refusal::{Refusal, Word};
use crate::token_facts::SYSTEM;
use crate::wire::Launch;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_LIST_DIRECTORY, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
};

/// Longest wait for the gate of a loop.
const GATE_LIMIT: Duration = Duration::from_secs(30);
/// Pause between two attempts at the gate.
const GATE_PAUSE: Duration = Duration::from_millis(50);
/// Longest wait until every process of an ended kill unit has ended.
const EMPTY_LIMIT: Duration = Duration::from_secs(10);
/// File whose lock is the gate.
const GATE: &str = "gate.lock";
/// File that exists while the area is open.
const MARKER: &str = "open";

/// Create the closed area of `name` below the user root.
///
/// # Errors
/// Returns `area-create-failed` with the system value.
pub fn create(user_root: &Path, name: &LoopName) -> Result<(), Refusal> {
    create_with(user_root, name, LOCK_CLOSED_RULE)
}

/// Create the area of the owner strength, which stays open to its owner.
pub(super) fn create_unseparated(user_root: &Path, name: &LoopName) -> Result<(), Refusal> {
    let user = token::current_facts()?.user;
    create_with(user_root, name, &area::lock_open_rule(&user))
}

fn create_with(user_root: &Path, name: &LoopName, rule: &str) -> Result<(), Refusal> {
    let user = token::current_facts()?.user;
    // An elevated token could make the administrators group the owner, and the
    // ordinary token of the user could then never open the area.
    let rule = SecurityDescriptor::from_sddl(&format!("O:{user}{rule}"))?;
    let folder = loops_folder(user_root, name)?;
    fs::create_dir_all(&folder).map_err(|error| io_refusal(Word::AreaCreateFailed, &error))?;
    Directory::open_root(&folder)?
        .create_child(OsStr::new(name.as_str()), &rule)?
        .map(drop)
        .ok_or_else(|| {
            Refusal::with_detail(Word::AreaCreateFailed, "the private area already exists")
        })
}

/// Folder that holds the area of `name` and those of its siblings.
fn loops_folder(user_root: &Path, name: &LoopName) -> Result<PathBuf, Refusal> {
    area::lock_area(user_root, name)
        .parent()
        .map(Path::to_owned)
        .ok_or_else(|| Word::Internal.into())
}

/// Open the area, run `launch` in a named kill unit and close the area after the
/// last entry. The value of the program wins over a failure while closing.
///
/// The closing follows the end of every process seen in the unit. When one outlives its
/// forced end by ten seconds, the area is closed all the same and the entry reports
/// `job-failed`: an open area would admit more than the files that process holds.
///
/// # Errors
/// Returns `lock-busy`, `area-absent`, `lock-open-failed`, a word of the start
/// group, or `lock-close-failed` after a program that ended with 0.
pub fn enter(user_root: &Path, name: &LoopName, launch: &Launch) -> Result<u32, Refusal> {
    let area = Area::at(user_root, name)?;
    // Ctrl+C must end the program and not the process that closes the area.
    program::swallow_console_signals()?;
    let (lease, job_name) = area.begin()?;
    let outcome = run(launch, Some(&job_name));
    let closed = area.end(lease);
    match outcome {
        Ok(code) => settled(code, closed),
        Err(refusal) => {
            note(closed);
            Err(refusal)
        }
    }
}

/// Run `launch` in a kill unit of the owner strength, which separates nothing.
pub(super) fn enter_unseparated(
    user_root: &Path,
    name: &LoopName,
    launch: &Launch,
) -> Result<u32, Refusal> {
    require_area(&area::lock_area(user_root, name))?;
    program::swallow_console_signals()?;
    run(launch, None)
}

/// Run the program with the streams of this process until every process seen in its
/// unit has ended.
fn run(launch: &Launch, job_name: Option<&str>) -> Result<u32, Refusal> {
    let program = program::spawn(launch, ProgramStreams::of_this_process()?, job_name)?;
    let (code, ended) = program.finish(EMPTY_LIMIT)?;
    settled(code, ended)
}

/// The value of the program, unless it is 0 and what followed failed.
fn settled(code: u32, after: Result<(), Refusal>) -> Result<u32, Refusal> {
    if code == 0 {
        return after.map(|()| code);
    }
    note(after);
    Ok(code)
}

/// Name a failure that does not decide the exit value.
fn note(outcome: Result<(), Refusal>) {
    if let Err(refusal) = outcome {
        let _status = dispatch::report(&refusal, PROGRAM, false);
    }
}

/// Close every area that an ended entry left open and return their number.
///
/// # Errors
/// Returns `lock-close-failed` when an area remains open.
pub fn sweep(user_root: &Path) -> Result<usize, Refusal> {
    let any = LoopName::parse("any").map_err(|_| Refusal::from(Word::Internal))?;
    let states = area::lock_state(user_root, &any);
    let states = states.parent().ok_or(Word::Internal)?;
    let mut closed = 0;
    let mut failure = None;
    for file_name in names_in(states)? {
        // Another name was never an accepted loop.
        let Some(name) = file_name
            .to_str()
            .and_then(|text| LoopName::parse(text).ok())
        else {
            continue;
        };
        match sweep_loop(user_root, &name) {
            Ok(true) => closed += 1,
            Ok(false) => {}
            Err(refusal) => {
                failure.get_or_insert_with(|| close_failure(refusal));
            }
        }
    }
    failure.map_or(Ok(closed), Err)
}

/// Close the area of `name` when an interrupted entry left it open.
fn sweep_loop(user_root: &Path, name: &LoopName) -> Result<bool, Refusal> {
    let area = match Area::at(user_root, name) {
        Ok(area) => area,
        Err(refusal) if refusal.word == Word::AreaAbsent => return Ok(false),
        Err(refusal) => return Err(refusal),
    };
    let _gate = area.gate()?;
    if area.living()? > 0 || !area.is_marked()? {
        return Ok(false);
    }
    area.close().map(|()| true)
}

/// Lease files of `name` with the job name that each one gives.
pub(super) fn leases(user_root: &Path, name: &LoopName) -> Result<Vec<(PathBuf, String)>, Refusal> {
    let state = area::lock_state(user_root, name);
    Ok(names_in(&state)?
        .into_iter()
        .filter_map(|file| {
            let job_name = area::job_name(name, file.to_str()?)?;
            Some((state.join(&file), job_name))
        })
        .collect())
}

/// Names in a state folder; an absent folder has none.
fn names_in(folder: &Path) -> Result<Vec<OsString>, Refusal> {
    let failed = |error| io_refusal(Word::LockOpenFailed, &error);
    match fs::read_dir(folder) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        entries => entries
            .map_err(failed)?
            .map(|entry| entry.map(|entry| entry.file_name()).map_err(failed))
            .collect(),
    }
}

/// Admit only an existing folder that is no redirection.
fn require_area(path: &Path) -> Result<(), Refusal> {
    match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(found) if found.is_symlink() => Err(Word::PathRedirected.into()),
        Ok(_) => Err(Word::AreaMismatch.into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(Word::AreaAbsent.into()),
        Err(error) => Err(io_refusal(Word::LockOpenFailed, &error)),
    }
}

/// A failure around the end of an entry, under the one word for it.
fn close_failure(refusal: Refusal) -> Refusal {
    if refusal.word == Word::LockCloseFailed {
        return refusal;
    }
    Refusal {
        os: refusal.os,
        ..Word::LockCloseFailed.into()
    }
}

/// Area of one loop with its state folder and both rules.
struct Area {
    user_root: PathBuf,
    name: LoopName,
    /// Held folder above the area; the rule of the area never closes it.
    folder: Directory,
    state: PathBuf,
    open_rule: SecurityDescriptor,
    closed_rule: SecurityDescriptor,
}

impl Area {
    fn at(user_root: &Path, name: &LoopName) -> Result<Self, Refusal> {
        require_area(&area::lock_area(user_root, name))?;
        let folder = Directory::open_root(&loops_folder(user_root, name)?)?;
        let state = area::lock_state(user_root, name);
        fs::create_dir_all(&state).map_err(|error| io_refusal(Word::LockOpenFailed, &error))?;
        let user = token::current_facts()?.user;
        Ok(Self {
            user_root: user_root.to_owned(),
            name: name.clone(),
            folder,
            state,
            open_rule: SecurityDescriptor::from_sddl(&area::lock_open_rule(&user))?,
            closed_rule: SecurityDescriptor::from_sddl(LOCK_CLOSED_RULE)?,
        })
    }

    /// Take the gate; it is free again when the file closes.
    fn gate(&self) -> Result<File, Refusal> {
        let failed = |error| io_refusal(Word::LockOpenFailed, &error);
        let gate = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.state.join(GATE))
            .map_err(failed)?;
        let start = Instant::now();
        loop {
            match gate.try_lock() {
                Ok(()) => return Ok(gate),
                Err(TryLockError::Error(error)) => return Err(failed(error)),
                Err(TryLockError::WouldBlock) if start.elapsed() >= GATE_LIMIT => {
                    return Err(Word::LockBusy.into());
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(GATE_PAUSE),
            }
        }
    }

    /// Remove the leases of ended processes and count the others. The gate is
    /// held, so no new lease is between its creation and its lock.
    fn living(&self) -> Result<usize, Refusal> {
        let failed = |error| io_refusal(Word::LockOpenFailed, &error);
        let mut living = 0;
        for (path, _) in leases(&self.user_root, &self.name)? {
            let lease = File::open(&path).map_err(failed)?;
            match lease.try_lock() {
                Ok(()) => {
                    drop(lease);
                    fs::remove_file(&path).map_err(failed)?;
                }
                Err(TryLockError::WouldBlock) => living += 1,
                Err(TryLockError::Error(error)) => return Err(failed(error)),
            }
        }
        Ok(living)
    }

    fn is_marked(&self) -> Result<bool, Refusal> {
        self.state
            .join(MARKER)
            .try_exists()
            .map_err(|error| io_refusal(Word::LockOpenFailed, &error))
    }

    /// Open the area unless a living entry did, and take a lease.
    fn begin(&self) -> Result<(File, String), Refusal> {
        let _gate = self.gate()?;
        if self.living()? > 0 {
            return self.new_lease();
        }
        if self.is_marked()? {
            self.close()?;
        }
        let begun = File::create(self.state.join(MARKER))
            .map_err(|error| io_refusal(Word::LockOpenFailed, &error))
            .and_then(|_marker| self.open())
            .and_then(|()| self.new_lease());
        if begun.is_err() {
            note(self.close());
        }
        begun
    }

    fn new_lease(&self) -> Result<(File, String), Refusal> {
        let failed = |error| io_refusal(Word::LockOpenFailed, &error);
        let file_name = format!("{}.lease", random_digits::<8>()?);
        let job_name = area::job_name(&self.name, &file_name).ok_or(Word::Internal)?;
        let lease = File::create_new(self.state.join(file_name)).map_err(failed)?;
        lease.try_lock().map_err(|error| failed(error.into()))?;
        Ok((lease, job_name))
    }

    /// Give the lease back and close the area after the last living entry.
    fn end(&self, lease: File) -> Result<(), Refusal> {
        self.gate()
            .and_then(|_gate| {
                drop(lease);
                if self.living()? > 0 {
                    return Ok(());
                }
                self.close()
            })
            .map_err(close_failure)
    }

    fn open(&self) -> Result<(), Refusal> {
        self.set_tree(Change::Open).map_err(|failures| Refusal {
            os: failures.os,
            ..Word::LockOpenFailed.into()
        })
    }

    /// Close every object and remove the marker. Any failure keeps the marker, so
    /// the next entry or sweep tries again.
    fn close(&self) -> Result<(), Refusal> {
        // An interrupted run leaves closed folders above open ones, and a closed
        // folder cannot be listed. A second pass over an opened tree reaches all.
        self.set_tree(Change::Close)
            .or_else(|_| {
                let _partly = self.set_tree(Change::Open);
                self.set_tree(Change::Close)
            })
            .map_err(|failures| Refusal {
                word: Word::LockCloseFailed,
                // At most one such sentence per loop; the process ends after it.
                detail: format!(
                    "the private area could not be closed completely; objects left: {}",
                    failures.count
                )
                .leak(),
                os: failures.os,
            })?;
        fs::remove_file(self.state.join(MARKER))
            .map_err(|error| io_refusal(Word::LockCloseFailed, &error))
    }

    /// Set the rule at the area and at everything below, from the top. The
    /// descent keeps its own stack and enters no reparse point. Files with several
    /// names wait until the descent has seen which of them lie in the area.
    fn set_tree(&self, change: Change) -> Result<(), Failures> {
        let rule = match change {
            Change::Open => &self.open_rule,
            Change::Close => &self.closed_rule,
        };
        let mut failures = Failures { count: 0, os: None };
        let mut fail = |refusal: Refusal| {
            failures.count += 1;
            failures.os = failures.os.or(refusal.os);
        };
        // Each file by its number, with the names that were not seen.
        let mut linked: BTreeMap<u64, (Object, u32)> = BTreeMap::new();
        let mut pending: Vec<(Option<Rc<Object>>, OsString)> =
            vec![(None, self.name.as_str().into())];
        while let Some((folder, name)) = pending.pop() {
            let parent = folder
                .as_ref()
                .map_or_else(|| self.folder.as_handle(), |folder| folder.as_handle());
            match set_object(parent, &name, change, rule) {
                Ok(Visited::Folder(folder)) => match tree::list(folder.as_handle()) {
                    Ok(names) => {
                        let folder = Rc::new(folder);
                        pending.extend(
                            names
                                .into_iter()
                                .map(|name| (Some(Rc::clone(&folder)), name)),
                        );
                    }
                    Err(refusal) => fail(refusal),
                },
                Ok(Visited::Linked {
                    object,
                    file,
                    names,
                }) => {
                    let unseen = &mut linked.entry(file).or_insert((object, names)).1;
                    *unseen = unseen.saturating_sub(1);
                }
                Ok(Visited::Set) => {}
                Err(refusal) => fail(refusal),
            }
        }
        for (object, unseen) in linked.into_values() {
            let set = if unseen == 0 {
                Ok(true)
            } else {
                // A file that this program closed must open again in any case.
                match change {
                    Change::Open => is_closed(object.as_handle()),
                    Change::Close => Ok(false),
                }
            };
            let done = set.and_then(|set| {
                if set {
                    security::apply(object.as_handle(), rule)
                } else {
                    Ok(())
                }
            });
            if let Err(refusal) = done {
                fail(refusal);
            }
        }
        if failures.count == 0 {
            Ok(())
        } else {
            Err(failures)
        }
    }
}

/// Direction of a pass over the tree.
#[derive(Clone, Copy)]
enum Change {
    Open,
    Close,
}

/// Objects that a pass could not change, with the first system value.
struct Failures {
    count: usize,
    os: Option<u32>,
}

/// Object after the visit of a pass.
enum Visited {
    /// The rule is set and nothing lies below.
    Set,
    /// The rule is set at a real folder, open for listing.
    Folder(Object),
    /// Unchanged file with several names.
    Linked {
        object: Object,
        /// Number of the file on its volume.
        file: u64,
        /// Number of its names.
        names: u32,
    },
}

/// Whether the access list admits nobody but the system.
fn is_closed(object: BorrowedHandle<'_>) -> Result<bool, Refusal> {
    Ok(security::access_entries(object)?.is_some_and(|entries| {
        entries
            .iter()
            .all(|entry| entry.sid().is_some_and(|sid| sid.as_str() == SYSTEM))
    }))
}

/// Set `rule` at one object, unless it is a file with several names.
///
/// The handle that carries the rule asks only for what an owner always has at a
/// closed object. Closing takes the listing handle first, because the folder
/// cannot be opened afterwards; the names are read later through that handle, so
/// nothing that appears before the rule is missed.
fn set_object(
    parent: BorrowedHandle<'_>,
    name: &OsStr,
    change: Change,
    rule: &SecurityDescriptor,
) -> Result<Visited, Refusal> {
    let object = tree::open_child(parent, name, READ_CONTROL | WRITE_DAC, false)?;
    if !object.directory {
        let (names, file) = tree::names_of(object.as_handle())?;
        if names > 1 {
            return Ok(Visited::Linked {
                object,
                file,
                names,
            });
        }
    }
    let listing = || {
        if !object.directory || object.reparse_point {
            return Ok(Visited::Set);
        }
        let folder = tree::open_child(parent, name, FILE_LIST_DIRECTORY | SYNCHRONIZE, false)?;
        if !folder.directory || folder.reparse_point {
            return Err(Refusal::from(Word::PathRedirected));
        }
        Ok(Visited::Folder(folder))
    };
    match change {
        Change::Open => {
            security::apply(object.as_handle(), rule)?;
            listing()
        }
        Change::Close => {
            let visited = listing()?;
            security::apply(object.as_handle(), rule)?;
            Ok(visited)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Area, MARKER, create, enter, enter_unseparated, sweep};
    use crate::area::{lock_area, lock_state};
    use crate::entry_mark::LoopName;
    use crate::refusal::Word;
    use crate::strength::Strength;
    use crate::windows::held::held;
    use crate::windows::job::fixtures::DESCENDANTS;
    use crate::wire::Launch;
    use std::ffi::OsStr;
    use std::fs;
    use std::io::ErrorKind;
    use std::path::Path;
    use std::process::Command;

    /// Names the user root to the child of the test for `held`.
    const CHILD_ROOT: &str = "SUPERLOOP_ENTRY_TEST_ROOT";

    fn name() -> LoopName {
        LoopName::parse("example-loop").expect("loop")
    }

    fn system_program(file: &str) -> String {
        let root = std::env::var("SystemRoot").expect("system root");
        format!(r"{root}\System32\{file}")
    }

    fn launch(program: String, arguments: &[&str], directory: &Path) -> Launch {
        Launch {
            program,
            arguments: arguments.iter().map(|&text| text.to_owned()).collect(),
            directory: directory.to_str().expect("path").to_owned(),
            environment: std::env::vars()
                .filter(|(name, _)| !name.starts_with('='))
                .collect(),
        }
    }

    fn command(arguments: &[&str], directory: &Path) -> Launch {
        launch(system_program("cmd.exe"), arguments, directory)
    }

    /// Open the area again, so the temporary folder can be removed.
    fn release(root: &Path) {
        let area = Area::at(root, &name()).expect("area");
        assert!(area.open().is_ok());
    }

    fn is_denied(path: &Path) -> bool {
        fs::read(path).is_err_and(|error| error.kind() == ErrorKind::PermissionDenied)
    }

    /// ´test:unit:area-is-open-only-during-an-entry´
    #[test]
    fn area_is_open_only_during_an_entry() {
        let root = tempfile::tempdir().expect("root");
        let absent = enter(root.path(), &name(), &command(&["/c", "exit"], root.path()));
        assert_eq!(absent.expect_err("no area").word, Word::AreaAbsent);
        create(root.path(), &name()).expect("area");
        assert!(create(root.path(), &name()).is_err());
        let area = lock_area(root.path(), &name());
        assert!(fs::read_dir(&area).is_err());

        let relative = r".var\loops\example-loop\note.txt";
        let write = format!("echo content>{relative}");
        let written = enter(root.path(), &name(), &command(&["/c", &write], root.path()));
        assert_eq!(written, Ok(0));
        assert!(is_denied(&area.join("note.txt")));

        let read = format!("type {relative}>nul && exit 7");
        let read = enter(root.path(), &name(), &command(&["/c", &read], root.path()));
        assert_eq!(read, Ok(7));
        assert!(is_denied(&area.join("note.txt")));
        let state = lock_state(root.path(), &name());
        assert!(!state.join(MARKER).exists());
        assert_eq!(super::leases(root.path(), &name()).expect("state"), []);
        release(root.path());
    }

    /// The descendants that the program leaves work in the folder and hold it until they
    /// have ended.
    ///
    /// ´test:unit:entry-returns-after-the-end-of-what-the-program-left´
    #[test]
    fn entry_returns_after_the_end_of_what_the_program_left() {
        let root = tempfile::tempdir().expect("root");
        create(root.path(), &name()).expect("area");
        let work = root.path().join("work");
        for round in 0..20 {
            fs::create_dir(&work).expect("folder");
            let left = format!("{DESCENDANTS} & exit /b 0");
            let entered = enter(root.path(), &name(), &command(&["/d", "/c", &left], &work));
            assert_eq!(entered, Ok(0));
            fs::remove_dir(&work).unwrap_or_else(|error| panic!("round {round}: {error}"));
        }
        release(root.path());
    }

    /// ´test:unit:failed-start-closes-the-area-again´
    #[test]
    fn failed_start_closes_the_area_again() {
        let root = tempfile::tempdir().expect("root");
        create(root.path(), &name()).expect("area");
        let absent = launch(system_program("absent-program.exe"), &[], root.path());
        assert!(enter(root.path(), &name(), &absent).is_err());
        assert!(fs::read_dir(lock_area(root.path(), &name())).is_err());
        assert!(!lock_state(root.path(), &name()).join(MARKER).exists());
        release(root.path());
    }

    /// ´test:unit:closing-covers-own-rules-and-spares-link-targets´
    #[test]
    fn closing_covers_own_rules_and_spares_link_targets() {
        let root = tempfile::tempdir().expect("root");
        create(root.path(), &name()).expect("area");
        let area = Area::at(root.path(), &name()).expect("area");
        assert!(area.open().is_ok());
        let folder = lock_area(root.path(), &name());
        fs::create_dir_all(folder.join("inner")).expect("folder");
        fs::write(folder.join("inner").join("own.txt"), "own").expect("file");
        let outside = root.path().join("outside");
        fs::create_dir(&outside).expect("outside");
        fs::write(outside.join("kept.txt"), "kept").expect("file");
        let run = |program: &str, arguments: &[&OsStr]| {
            let done = Command::new(system_program(program))
                .args(arguments)
                .output()
                .expect(program);
            assert!(done.status.success(), "{program}");
        };
        // The file keeps explicit copies and inherits nothing any more.
        run(
            "icacls.exe",
            &[
                folder.join("inner").join("own.txt").as_os_str(),
                OsStr::new("/inheritance:d"),
            ],
        );
        run(
            "cmd.exe",
            &[
                OsStr::new("/c"),
                OsStr::new("mklink"),
                OsStr::new("/J"),
                folder.join("link").as_os_str(),
                outside.as_os_str(),
            ],
        );
        fs::write(area.state.join(MARKER), []).expect("marker");
        area.close().expect("closed");
        assert!(is_denied(&folder.join("inner").join("own.txt")));
        assert_eq!(
            fs::read(outside.join("kept.txt")).expect("target"),
            b"kept".as_slice()
        );
        release(root.path());
    }

    /// ´test:unit:file-with-an-outer-name-keeps-its-rule´
    #[test]
    fn file_with_an_outer_name_keeps_its_rule() {
        let root = tempfile::tempdir().expect("root");
        create(root.path(), &name()).expect("area");
        let area = Area::at(root.path(), &name()).expect("area");
        assert!(area.open().is_ok());
        let folder = lock_area(root.path(), &name());
        fs::create_dir(folder.join("inner")).expect("folder");
        let outer = root.path().join("outer.txt");
        fs::write(&outer, "shared").expect("file");
        fs::hard_link(&outer, folder.join("shared.txt")).expect("link");
        let own = [folder.join("own.txt"), folder.join("inner").join("own.txt")];
        fs::write(&own[0], "own").expect("file");
        fs::hard_link(&own[0], &own[1]).expect("link");

        fs::write(area.state.join(MARKER), []).expect("marker");
        area.close().expect("closed");
        assert_eq!(fs::read(&outer).expect("outer name"), b"shared".as_slice());
        assert!(own.iter().all(|path| is_denied(path)));
        assert!(area.open().is_ok());
        assert!(own.iter().all(|path| fs::read(path).is_ok()));

        // A closed file opens again although it has an outer name.
        let closed = Command::new(system_program("icacls.exe"))
            .arg(&outer)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:F"])
            .output()
            .expect("icacls");
        assert!(closed.status.success());
        assert!(is_denied(&outer));
        assert!(area.open().is_ok());
        assert!(fs::read(&outer).is_ok());
    }

    /// ´test:unit:sweep-closes-an-interrupted-entry´
    #[test]
    fn sweep_closes_an_interrupted_entry() {
        let root = tempfile::tempdir().expect("root");
        assert_eq!(sweep(root.path()), Ok(0));
        create(root.path(), &name()).expect("area");
        let area = Area::at(root.path(), &name()).expect("area");
        fs::write(area.state.join(MARKER), []).expect("marker");
        fs::write(area.state.join("0123456789abcdef.lease"), []).expect("lease");
        assert!(area.open().is_ok());
        assert_eq!(sweep(root.path()), Ok(1));
        assert!(fs::read_dir(lock_area(root.path(), &name())).is_err());
        assert_eq!(sweep(root.path()), Ok(0));

        // A living lease keeps the area open.
        let (lease, _) = area.begin().expect("entry");
        assert_eq!(sweep(root.path()), Ok(0));
        assert!(fs::read_dir(lock_area(root.path(), &name())).is_ok());
        area.end(lease).expect("closed");
        assert!(fs::read_dir(lock_area(root.path(), &name())).is_err());
        release(root.path());
    }

    /// ´test:unit:owner-strength-returns-the-value-without-separation´
    #[test]
    fn owner_strength_returns_the_value_without_separation() {
        let root = tempfile::tempdir().expect("root");
        super::create_unseparated(root.path(), &name()).expect("area");
        assert!(fs::read_dir(lock_area(root.path(), &name())).is_ok());
        let code = enter_unseparated(
            root.path(),
            &name(),
            &command(&["/c", "exit 9"], root.path()),
        );
        assert_eq!(code, Ok(9));
    }

    /// The child of this test runs the same test inside the entry.
    ///
    /// ´test:unit:held-follows-the-job-of-the-lease´
    #[test]
    fn held_follows_the_job_of_the_lease() {
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            assert_eq!(held(Path::new(&root), &name()), Ok(Strength::Lock));
            return;
        }
        let root = tempfile::tempdir().expect("root");
        assert_eq!(held(root.path(), &name()), Ok(Strength::Owner));
        create(root.path(), &name()).expect("area");
        let state = lock_state(root.path(), &name());
        fs::create_dir_all(&state).expect("state");
        fs::write(state.join("0123456789abcdef.lease"), []).expect("lease");
        assert_eq!(held(root.path(), &name()), Ok(Strength::Owner));
        let program = std::env::current_exe().expect("test program");
        let mut child = launch(
            program.to_str().expect("path").to_owned(),
            &[
                "windows::lock::tests::held_follows_the_job_of_the_lease",
                "--exact",
            ],
            root.path(),
        );
        child.environment.push((
            CHILD_ROOT.to_owned(),
            root.path().to_str().expect("path").to_owned(),
        ));
        assert_eq!(enter(root.path(), &name(), &child), Ok(0));
        assert_eq!(held(root.path(), &name()), Ok(Strength::Owner));
        release(root.path());
    }
}
