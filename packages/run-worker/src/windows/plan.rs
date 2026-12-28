//! Start plan of a worker and the gate before its start.
//!
//! The planner states the driver call of the Unix launcher as one start record: the
//! program with its arguments, the brief on standard input, the clone as working
//! directory and a complete environment. No shell takes part. The gate compares the
//! finished plan with the launch values again and holds the driver's file until the
//! start returns.
//!
//! The worker's own tree gets no grant. Its rules name the run's identity from the
//! creation on, a grant would not reach files that exist already, and the host refuses
//! an equal entry. Grants cover the files outside the tree, except those that every
//! container reads anyway: the owner cannot extend the rules of installed programs. Two runs
//! hold grants on one such file at once because each has a profile of its own.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::path::{Component, Path, PathBuf};

use superloop_cli_common::platform::access::{self, AccessError, Reach, Rights};
use superloop_cli_common::platform::confine::{
    ConfineError, ConfinedUnit, Confinement, Network, PathGrant, start_confined,
};
use superloop_cli_common::platform::dir::{self, Access, Dir, DirError, link_count};
use superloop_cli_common::platform::identity::{
    self, IdentityError, Principal, Role, Strength, profile_name, require_strength,
};
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream};

use super::layout::Placement;
use super::store::{folded, identity_failure};
use crate::error::WorkerError;

const COMMAND: &str = "worker-run launch";

/// Extensions that a command interpreter below the worker completes.
const EXECUTABLE_EXTENSIONS: &str = ".COM;.EXE;.BAT;.CMD";

/// Variables that name a folder of the worker's home, with the folder's place in it.
const HOME_FOLDERS: [(&str, &str); 11] = [
    ("HOME", ""),
    ("USERPROFILE", ""),
    ("TEMP", ".cache/tmp"),
    ("TMP", ".cache/tmp"),
    ("TMPDIR", ".cache/tmp"),
    ("XDG_RUNTIME_DIR", ".run"),
    ("XDG_CONFIG_HOME", ".config"),
    ("XDG_CACHE_HOME", ".cache"),
    ("XDG_DATA_HOME", ".local/share"),
    ("XDG_STATE_HOME", ".local/state"),
    ("CLAUDE_CONFIG_DIR", ".claude"),
];

/// Variables whose value is text and no place that the worker reaches by it.
const TEXTS: [&str; 6] = [
    "USER",
    "LOGNAME",
    "TERM",
    "LANG",
    "PATHEXT",
    "NoDefaultCurrentDirectoryInExePath",
];

/// The setting whose programs the driver starts.
const BACKENDS: &str = "LANE_BACKEND_ARGV";

/// Variables that carry the execution settings to the driver without a change.
const SETTINGS: [&str; 3] = ["LANE_DRIVER_ARGV", BACKENDS, "LANE_SETTINGS_EVIDENCE"];

/// What one launch knows about its worker. The caller has validated the names.
#[derive(Clone, Debug)]
pub struct WorkerStart<'a> {
    /// Where the prepared tree of the worker lies.
    pub placement: &'a Placement,
    /// The [`super::store::run_name`] of this one run. The access rules of the worker's
    /// tree name the same run. No later run may use the name again.
    pub run: &'a str,
    /// The configured driver program and its fixed arguments, which select one backend by
    /// `--backend NAME`.
    pub driver: &'a [String],
    /// Further files outside the worker's tree that it reads or starts, such as the
    /// selected backend program, the Claude adapter and the worker rubric. A file with
    /// more than one name is refused.
    pub readable: &'a [PathBuf],
    /// Program folders after the system folders of the search path. The worker reaches
    /// only those that the host opens to every container.
    pub tools: &'a [PathBuf],
    /// The host's system folder, whose files every container reads.
    pub system_root: &'a Path,
    /// The execution settings as the driver reads them from its environment.
    pub settings: &'a [(String, String)],
    /// The model the driver runs.
    pub model: &'a str,
    /// The effort the driver runs.
    pub effort: &'a str,
    /// Seconds the driver may run.
    pub budget: u64,
    /// The caller's terminal name.
    pub term: &'a str,
    /// The caller's locale name.
    pub lang: &'a str,
    /// The explicit setting that opens outgoing internet connections to the worker.
    /// Without it the worker has no network.
    pub open_network: bool,
}

impl WorkerStart<'_> {
    /// The profile of this run alone. A lane name serves again after a close, so only its
    /// claim stamp tells its runs apart.
    fn profile(&self) -> Result<String, WorkerError> {
        let Placement {
            loop_name, lane, ..
        } = self.placement;
        let profile = profile_name(loop_name, Role::Run(self.run)).map_err(|error| {
            identity_failure(&format!("worker {loop_name} {}", self.run), &error)
        })?;
        let stamp = self
            .run
            .strip_prefix(lane.as_str())
            .and_then(|rest| rest.strip_prefix('.'));
        if stamp.is_none() {
            return Err(WorkerError::refusal(format!(
                "foreign-profile: the run name {} is not lane {lane} with a claim stamp",
                self.run
            )));
        }
        Ok(profile)
    }

    fn search_folders(&self) -> Vec<PathBuf> {
        let mut folders = vec![
            below(&self.placement.worker_home(), ".local/bin"),
            self.system_root.join("System32"),
            self.system_root.to_owned(),
        ];
        folders.extend_from_slice(self.tools);
        folders
    }

    /// The one file on standard input.
    fn open_brief(&self) -> Result<File, WorkerError> {
        let brief = self.placement.lane_dir().join("brief.md");
        self.open_plain(&brief, Access::Read)
            .map_err(foreign(&brief))
    }

    /// Hold a folder on a local volume without following a link, by the way of its place.
    fn folder(&self, path: &Path) -> Result<Dir, AccessError> {
        self.placement.home.below(path).open(Access::Traverse)
    }

    /// Open the folder of a file, and name the file.
    fn folder_of<'p>(&self, path: &'p Path) -> Result<(Dir, &'p Path), AccessError> {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(DirError::PathForm.into());
        };
        Ok((self.folder(folder)?, Path::new(name)))
    }

    /// Open a file on a local volume without following a link.
    fn open_plain(&self, path: &Path, access: Access) -> Result<File, AccessError> {
        self.placement.home.below(path).open_file(access)
    }
}

/// A composed start that no gate has admitted.
#[derive(Debug)]
pub struct StartPlan {
    /// The driver's start.
    pub record: StartRecord,
    /// The run's profile, network form and grants.
    pub confinement: Confinement,
}

/// A plan that passed [`admit`], with the driver's file held against replacement.
#[derive(Debug)]
pub struct AdmittedStart {
    plan: StartPlan,
    program: File,
}

impl AdmittedStart {
    /// Start the driver confined. The run's profile must exist.
    ///
    /// The caller reads both output pipes until they end, because a full pipe stops the
    /// worker, and ends the unit with [`ConfinedUnit::end`], which withdraws the grants. It
    /// holds the directories that the worker writes until then, as [`super::layout`] states.
    ///
    /// # Errors
    /// The errors of [`start_confined`].
    pub fn start(self) -> Result<ConfinedUnit, ConfineError> {
        let started = start_confined(self.plan.record, &self.plan.confinement);
        drop(self.program);
        started
    }
}

/// Compose the start of one prepared worker. The brief is opened, and the rules of the
/// listed files are read.
///
/// The worker's output goes into pipes, because an inherited stream would hand it an
/// object of the owner.
///
/// # Errors
/// `unpinned-program` for an empty driver setting, `foreign-profile` for a run name that
/// is not the lane with a claim stamp, `foreign-root` for a brief that is absent or
/// reached through a link, `name-not-representable` for a run name or search folder
/// without a host form, and `host-unsupported` for a grant in the loop's area.
pub fn plan(start: &WorkerStart<'_>) -> Result<StartPlan, WorkerError> {
    let program = start
        .driver
        .first()
        .ok_or_else(|| unpinned("the driver setting is empty"))?;
    let network = if start.open_network {
        Network::Open
    } else {
        Network::None
    };
    Ok(StartPlan {
        confinement: Confinement {
            profile: start.profile()?,
            network,
            grants: grants(Path::new(program), start)?,
        },
        record: StartRecord {
            program: program.into(),
            arguments: arguments(start),
            environment: environment(start)?,
            directory: start.placement.clone_dir(),
            inherited: Vec::new(),
            stdin: Stream::Handle(OwnedHandle::from(start.open_brief()?)),
            stdout: Stream::Pipe,
            stderr: Stream::Pipe,
            priority: Priority::BelowNormal,
            limits: Limits::default(),
            stop_event: true,
            name: None,
        },
    })
}

/// The driver's arguments: its fixed ones, then the launch values.
fn arguments(start: &WorkerStart<'_>) -> Vec<OsString> {
    let fixed = start.driver.iter().skip(1).map(OsString::from);
    fixed
        .chain([
            "-C".into(),
            start.placement.clone_dir().into_os_string(),
            "-d".into(),
            start.placement.run_dir().into_os_string(),
            "-s".into(),
            "workspace-write".into(),
            "-m".into(),
            start.model.into(),
            "-e".into(),
            start.effort.into(),
            "-t".into(),
            start.budget.to_string().into(),
            "-n".into(),
            "work".into(),
            "-".into(),
        ])
        .collect()
}

/// The grants that the worker needs: one for each listed file that is not open to every
/// container.
fn grants(program: &Path, start: &WorkerStart<'_>) -> Result<Vec<PathGrant>, WorkerError> {
    let containers = Principal::all_containers()
        .map_err(|error| identity_failure("the group of every container", &error))?;
    // A file that cannot be judged keeps its grant, which the gate judges by its own words.
    let open = |path: &Path| {
        start.open_plain(path, Access::Traverse).is_ok_and(|file| {
            access::grants(
                file.as_handle(),
                Rights::Read,
                std::slice::from_ref(&containers),
            )
            .unwrap_or(false)
        })
    };
    let mut wanted = listed(program, start);
    wanted.retain(|grant| !open(&grant.path));
    // The confined start opens a granted file from its drive down. Its own refusal would come
    // after the start stamp, when the launch can no longer be repeated.
    let closed = |grant: &&PathGrant| start.placement.home.in_area(&grant.path);
    if let Some(grant) = wanted.iter().find(closed) {
        return Err(WorkerError::host_unsupported(
            COMMAND,
            &format!(
                "a grant below the closed folders of the loop's area for {}",
                grant.path.display()
            ),
        ));
    }
    Ok(wanted)
}

/// Reading of each listed file outside the system folder. A second grant for the same file
/// would refuse the start.
fn listed(program: &Path, start: &WorkerStart<'_>) -> Vec<PathGrant> {
    let system = folded(start.system_root);
    let mut seen = Vec::new();
    std::iter::once(program)
        .chain(start.readable.iter().map(PathBuf::as_path))
        .filter(|path| {
            let path = folded(path);
            let wanted = !path.starts_with(&system) && !seen.contains(&path);
            seen.push(path);
            wanted
        })
        .map(|path| PathGrant {
            path: path.to_owned(),
            rights: Rights::Read,
            reach: Reach::Object,
        })
        .collect()
}

/// The complete environment. The launcher's own variables stay out.
fn environment(start: &WorkerStart<'_>) -> Result<Vec<(OsString, OsString)>, WorkerError> {
    let home = start.placement.worker_home();
    let account = format!("{}-{}", start.placement.loop_name, start.placement.lane);
    let path = std::env::join_paths(start.search_folders()).map_err(|error| {
        WorkerError::usage(format!("name-not-representable: search path: {error}"))
    })?;
    let texts = [
        ("USER", account.as_str()),
        ("LOGNAME", &account),
        ("TERM", start.term),
        ("LANG", start.lang),
        ("PATHEXT", EXECUTABLE_EXTENSIONS),
        // A bare name must not start a program out of the clone.
        ("NoDefaultCurrentDirectoryInExePath", "1"),
    ];
    let settings = start
        .settings
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    Ok(HOME_FOLDERS
        .into_iter()
        .map(|(name, place)| (name.into(), below(&home, place).into_os_string()))
        .chain([
            ("SystemRoot".into(), start.system_root.into()),
            ("ComSpec".into(), interpreter(start).into_os_string()),
            ("PATH".into(), path),
        ])
        .chain(
            texts
                .into_iter()
                .chain(settings)
                .map(|(name, value)| (name.into(), value.into())),
        )
        .collect())
}

/// Check a finished plan against the launch values and hold the driver's file.
///
/// The gate compares every field of the record with the launch values. It accepts a
/// launcher that entered this loop, because only the entry separates this loop's workers
/// from another loop.
///
/// # Errors
/// Status 2: `identity-strength-insufficient` for a launcher that did not enter this loop,
/// `unmeasured-combination` for a network that leads through a channel, and
/// `name-not-representable` for a run name without a profile.
///
/// Status 4: `foreign-profile` for the profile of another run; `open-network` for a
/// network that no setting opened; `credential-grant` for a grant that touches the loop's
/// sign-in; `foreign-root` for a place or object outside the worker's tree and the listed
/// files, a listed file with more than one name, or an argument or setting that differs from
/// the launch values; `foreign-unit` for a named unit, other limits or priority, or a
/// missing stop event; `unlisted-variable`; `unpinned-program` for a driver or selected
/// backend that is relative, a batch file, reached through a link, absent, or not the
/// configured or listed file.
pub fn admit(plan: StartPlan, start: &WorkerStart<'_>) -> Result<AdmittedStart, WorkerError> {
    require_entry(COMMAND, &start.placement.loop_name)?;
    check(plan, start)
}

/// Require the entry into one loop from the process that carries out `command`.
///
/// The strength also refuses a token with any mark that is not in force, which the entry
/// into this loop alone does not judge.
pub(super) fn require_entry(command: &str, loop_name: &str) -> Result<(), WorkerError> {
    entry_by(
        command,
        loop_name,
        require_strength,
        identity::require_entry,
    )
}

/// [`require_entry`] with the two questions to the token as parameters.
fn entry_by(
    command: &str,
    loop_name: &str,
    strength: impl Fn(&str, &[Strength]) -> Result<Strength, IdentityError>,
    entry: impl Fn(&str, &str) -> Result<(), IdentityError>,
) -> Result<(), WorkerError> {
    strength(command, &[Strength::Entry])
        .and_then(|_entry| entry(command, loop_name))
        .map_err(|error| identity_failure(command, &error))
}

fn check(plan: StartPlan, start: &WorkerStart<'_>) -> Result<AdmittedStart, WorkerError> {
    let StartPlan {
        record,
        confinement,
    } = &plan;
    if confinement.profile != start.profile()? {
        return Err(WorkerError::refusal(format!(
            "foreign-profile: {} is not the profile of run {}",
            confinement.profile, start.run
        )));
    }
    match &confinement.network {
        Network::None => {}
        Network::Open if start.open_network => {}
        Network::Open => {
            return Err(WorkerError::refusal(
                "open-network: no setting opens the network to this worker",
            ));
        }
        Network::ViaChannel(_) => {
            return Err(WorkerError::usage(
                "unmeasured-combination: a worker network that leads through a channel",
            ));
        }
    }
    let program = hold_program(&record.program, start)?;
    check_backend(start)?;
    if record.arguments != arguments(start) {
        return Err(WorkerError::refusal(
            "foreign-root: the driver's arguments differ from the launch values",
        ));
    }
    // Another process could open a named unit and keep it alive, and without the stop
    // event the worker has no orderly end.
    if record.name.is_some()
        || !record.stop_event
        || record.priority != Priority::BelowNormal
        || record.limits != Limits::default()
    {
        return Err(WorkerError::refusal(
            "foreign-unit: the unit's name, stop event, priority or limits differ from a worker's",
        ));
    }
    let sign_in = sign_in(start)?;
    // A listed file that is open to every container has no grant and is judged all the same.
    let mut readings = listed(&record.program, start);
    readings.retain(|reading| !confinement.grants.contains(reading));
    for grant in confinement.grants.iter().chain(&readings) {
        check_grant(grant, start, sign_in.as_deref())?;
    }
    check_places(record, start)?;
    for (name, value) in &record.environment {
        check_variable(name, value, start)?;
    }
    Ok(AdmittedStart { plan, program })
}

/// The host's own path of the loop's sign-in folder. An absent folder holds nothing.
fn sign_in(start: &WorkerStart<'_>) -> Result<Option<PathBuf>, WorkerError> {
    let logins = start.placement.home.join("shared").join("logins");
    match start
        .folder(&logins)
        .and_then(|held| Ok(held.current_path()?))
    {
        Ok(path) => Ok(Some(folded(&path))),
        Err(AccessError::Dir(DirError::NotFound)) => Ok(None),
        Err(error) => Err(WorkerError::refusal(format!(
            "credential-grant: the sign-in folder {} cannot be compared: {error}",
            logins.display()
        ))),
    }
}

/// Admit reading one listed file. The folder's own path shows a sign-in that another
/// spelling hides. A grant applies to the file under each of its names, so a file with a
/// second name could be a sign-in and is refused.
fn check_grant(
    grant: &PathGrant,
    start: &WorkerStart<'_>,
    sign_in: Option<&Path>,
) -> Result<(), WorkerError> {
    let path = &grant.path;
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(outside(path, "names no file"));
    };
    let folder = start.folder(folder).map_err(foreign(path))?;
    let place = folded(&folder.current_path().map_err(foreign(path))?.join(name));
    if sign_in.is_some_and(|sign_in| place.starts_with(sign_in) || sign_in.starts_with(&place)) {
        return Err(WorkerError::refusal(format!(
            "credential-grant: {} touches the loop's sign-in",
            path.display()
        )));
    }
    let listed = start.readable.contains(path)
        || start
            .driver
            .first()
            .is_some_and(|program| Path::new(program) == path);
    if !listed || grant.rights != Rights::Read || grant.reach != Reach::Object {
        return Err(outside(
            path,
            "is no listed file that the worker only reads",
        ));
    }
    let file = folder
        .open_file(Path::new(name), Access::Read)
        .map_err(foreign(path))?;
    let names = link_count(file.as_handle())
        .map_err(|error| outside(path, &format!("cannot be admitted: {error}")))?;
    if names == 1 {
        Ok(())
    } else {
        Err(outside(path, "has more than one name"))
    }
}

/// Admit the clone as working directory and the brief as the only passed object.
fn check_places(record: &StartRecord, start: &WorkerStart<'_>) -> Result<(), WorkerError> {
    if record.directory != start.placement.clone_dir() {
        return Err(outside(&record.directory, "is not the worker's clone"));
    }
    start
        .folder(&record.directory)
        .map_err(foreign(&record.directory))?;
    let brief = start.open_brief()?;
    let is_brief = match &record.stdin {
        Stream::Handle(input) => {
            let of = |object| {
                dir::identity(object).map_err(|error| {
                    WorkerError::refusal(format!("foreign-root: standard input: {error}"))
                })
            };
            of(input.as_handle())? == of(brief.as_handle())?
        }
        Stream::Null | Stream::Pipe => false,
    };
    if !is_brief {
        return Err(WorkerError::refusal(
            "foreign-root: standard input is not the worker's brief",
        ));
    }
    let owned = |stream: &Stream| matches!(stream, Stream::Handle(_));
    if owned(&record.stdout) || owned(&record.stderr) || !record.inherited.is_empty() {
        return Err(WorkerError::refusal(
            "foreign-root: the start passes an object of the owner",
        ));
    }
    Ok(())
}

/// Admit a listed variable whose places lie in the worker's home or the system folder, or
/// whose value is the unchanged execution setting.
fn check_variable(name: &OsStr, value: &OsStr, start: &WorkerStart<'_>) -> Result<(), WorkerError> {
    let listed = name.to_str().unwrap_or_default();
    if SETTINGS.contains(&listed) {
        let unchanged = start
            .settings
            .iter()
            .any(|(name, setting)| name == listed && value == OsStr::new(setting));
        return if unchanged {
            Ok(())
        } else {
            Err(WorkerError::refusal(format!(
                "foreign-root: {listed} differs from the execution settings"
            )))
        };
    }
    let place = Path::new(value);
    let own = if HOME_FOLDERS.iter().any(|(folder, _)| *folder == listed) {
        place.starts_with(start.placement.worker_home())
            && !place
                .components()
                .any(|component| component == Component::ParentDir)
    } else {
        match listed {
            "SystemRoot" => place == start.system_root,
            "ComSpec" => place == interpreter(start),
            "PATH" => {
                let folders = start.search_folders();
                std::env::split_paths(value).all(|folder| folders.contains(&folder))
            }
            text if TEXTS.contains(&text) => true,
            _ => {
                return Err(WorkerError::refusal(format!(
                    "unlisted-variable: {}",
                    name.display()
                )));
            }
        }
    };
    if own {
        Ok(())
    } else {
        Err(outside(
            place,
            &format!("is no place of the worker for {listed}"),
        ))
    }
}

/// Admit the backend program that the driver's fixed arguments select. The driver starts it
/// by the path in its settings, so the path must name a listed file.
fn check_backend(start: &WorkerStart<'_>) -> Result<(), WorkerError> {
    let selected = start
        .driver
        .windows(2)
        .filter(|pair| pair[0] == "--backend")
        .map(|pair| pair[1].as_str())
        .collect::<Vec<_>>();
    let [backend] = selected[..] else {
        return Err(unpinned("the driver setting does not select one backend"));
    };
    let settings = start
        .settings
        .iter()
        .find(|(name, _)| name == BACKENDS)
        .and_then(|(_, value)| serde_json::from_str::<serde_json::Value>(value).ok())
        .unwrap_or_default();
    let program = settings[backend][0]
        .as_str()
        .map(Path::new)
        .ok_or_else(|| unpinned(&format!("{BACKENDS} names no program for {backend}")))?;
    let refused =
        |reason: &dyn std::fmt::Display| unpinned(&format!("{} {reason}", program.display()));
    if !program.is_absolute() {
        return Err(refused(&"is not absolute"));
    }
    if is_batch(program) {
        return Err(refused(&"needs a command interpreter"));
    }
    if !start.readable.iter().any(|listed| listed == program) {
        return Err(refused(&"is no listed file"));
    }
    start
        .open_plain(program, Access::Read)
        .map(drop)
        .map_err(|error| refused(&format_args!("is no plain file: {error}")))
}

fn is_batch(program: &Path) -> bool {
    program.extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
    })
}

/// Hold the configured driver without sharing writing or deletion.
///
/// The held file also keeps every folder above it in place. The open refuses links and every
/// path off the local volumes. [`Dir::hold_file`] names what the hold does not exclude.
fn hold_program(program: &Path, start: &WorkerStart<'_>) -> Result<File, WorkerError> {
    let refused =
        |reason: &dyn std::fmt::Display| unpinned(&format!("{} {reason}", program.display()));
    if !program.is_absolute() {
        return Err(refused(&"is not absolute"));
    }
    if is_batch(program) {
        return Err(refused(&"needs a command interpreter"));
    }
    if start
        .driver
        .first()
        .is_none_or(|configured| Path::new(configured) != program)
    {
        return Err(refused(&"is not the configured driver"));
    }
    start
        .folder_of(program)
        .and_then(|(folder, name)| Ok(folder.hold_file(name)?))
        .map_err(|error| match error {
            AccessError::Dir(DirError::Busy) => refused(&format_args!("cannot be held: {error}")),
            error => refused(&format_args!("is no plain file: {error}")),
        })
}

fn unpinned(reason: &str) -> WorkerError {
    WorkerError::refusal(format!("unpinned-program: {reason}"))
}

fn outside(path: &Path, reason: &str) -> WorkerError {
    WorkerError::refusal(format!("foreign-root: {} {reason}", path.display()))
}

fn foreign<E: std::fmt::Display>(path: &Path) -> impl Fn(E) -> WorkerError {
    move |error| outside(path, &format!("cannot be admitted: {error}"))
}

fn interpreter(start: &WorkerStart<'_>) -> PathBuf {
    below(start.system_root, "System32/cmd.exe")
}

/// Join a relative layout path with the host's separator throughout.
fn below(folder: &Path, relative: &str) -> PathBuf {
    folder.join(relative).components().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::store::Place;
    use crate::windows::store::tests::junction;
    use superloop_cli_common::platform::access::{AccessEntry, grant, revoke};
    use superloop_cli_common::platform::process::windows_directory;

    /// A loop home with one prepared worker, a sign-in, and the files outside its tree.
    struct Fixture {
        root: PathBuf,
        placement: Placement,
        driver: Vec<String>,
        readable: Vec<PathBuf>,
        tools: Vec<PathBuf>,
        settings: Vec<(String, String)>,
        system_root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("worker-plan-{name}-{}", std::process::id()));
            std::fs::create_dir(&root).expect("fixture root");
            for folder in [
                "home/worker-homes/rw1/clone",
                "home/worker-homes/rw1/home",
                "home/worker-homes/rw2",
                "home/shared/logins",
                "programs",
            ] {
                std::fs::create_dir_all(below(&root, folder)).expect("fixture folder");
            }
            for file in [
                "home/worker-homes/rw1/brief.md",
                "home/worker-homes/rw2/brief.md",
                "home/shared/domain.md",
                "home/shared/logins/session.json",
                "programs/driver.exe",
                "programs/backend.exe",
                "programs/other.exe",
                "programs/driver.cmd",
            ] {
                std::fs::write(below(&root, file), "fixture").expect("fixture file");
            }
            let driver = below(&root, "programs/driver.exe");
            Self {
                placement: Placement {
                    home: root.join("home").into(),
                    loop_name: String::from("alpha"),
                    lane: String::from("rw1"),
                    slot: 3,
                },
                driver: vec![
                    driver.to_str().expect("text path").to_owned(),
                    String::from("driver"),
                    String::from("two words"),
                    String::from("--backend"),
                    String::from("claude"),
                ],
                readable: vec![
                    below(&root, "programs/backend.exe"),
                    below(&root, "home/shared/domain.md"),
                ],
                tools: vec![below(&root, "programs")],
                settings: vec![
                    (
                        String::from(BACKENDS),
                        backends(&below(&root, "programs/backend.exe")),
                    ),
                    (String::from("LANE_DRIVER_ARGV"), String::from("[]")),
                ],
                system_root: windows_directory().expect("system folder"),
                root,
            }
        }

        fn path(&self, relative: &str) -> PathBuf {
            below(&self.root, relative)
        }

        fn start(&self) -> WorkerStart<'_> {
            WorkerStart {
                placement: &self.placement,
                run: "rw1.1700000000000000001",
                driver: &self.driver,
                readable: &self.readable,
                tools: &self.tools,
                system_root: &self.system_root,
                settings: &self.settings,
                model: "example \"model\"",
                effort: "high",
                budget: 60,
                term: "xterm",
                lang: "C.UTF-8",
                open_network: false,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.root));
        }
    }

    fn backends(program: &Path) -> String {
        serde_json::json!({"claude": [program]}).to_string()
    }

    fn reading(path: PathBuf) -> PathGrant {
        PathGrant {
            path,
            rights: Rights::Read,
            reach: Reach::Object,
        }
    }

    fn set(plan: &mut StartPlan, name: &str, value: impl Into<OsString>) {
        plan.record
            .environment
            .retain(|(present, _)| present != name);
        plan.record.environment.push((name.into(), value.into()));
    }

    /// Replace the value after one of the driver's options.
    fn option(plan: &mut StartPlan, name: &str, value: impl Into<OsString>) {
        let arguments = &mut plan.record.arguments;
        let index = arguments.iter().position(|word| word == name);
        arguments[index.expect("option") + 1] = value.into();
    }

    /// The driver call of the Unix launcher becomes one record whose words stay single values.
    ///
    /// ´claim:runworker:a-windows-worker-plan-is-one-exact-driver-record-with-its-file-grants´
    /// ´test:unit:windows-worker-plan-states-the-exact-driver-start´
    #[test]
    fn windows_worker_plan_states_the_exact_driver_start() {
        let fixture = Fixture::new("record");
        let start = fixture.start();
        let StartPlan {
            record,
            confinement,
        } = plan(&start).expect("plan");
        assert_eq!(record.program, fixture.path("programs/driver.exe"));
        let clone = fixture.path("home/worker-homes/rw1/clone");
        let expected = [
            OsStr::new("driver"),
            OsStr::new("two words"),
            OsStr::new("--backend"),
            OsStr::new("claude"),
            OsStr::new("-C"),
            clone.as_os_str(),
            OsStr::new("-d"),
            fixture.path("home/runs/3").as_os_str(),
            OsStr::new("-s"),
            OsStr::new("workspace-write"),
            OsStr::new("-m"),
            OsStr::new("example \"model\""),
            OsStr::new("-e"),
            OsStr::new("high"),
            OsStr::new("-t"),
            OsStr::new("60"),
            OsStr::new("-n"),
            OsStr::new("work"),
            OsStr::new("-"),
        ]
        .map(OsStr::to_owned);
        assert_eq!(record.arguments, expected);
        assert_eq!(record.directory, clone);
        assert!(record.stop_event && record.inherited.is_empty() && record.name.is_none());
        assert_eq!(record.priority, Priority::BelowNormal);
        assert!(matches!(
            (&record.stdin, &record.stdout, &record.stderr),
            (Stream::Handle(_), Stream::Pipe, Stream::Pipe)
        ));
        assert_eq!(
            confinement,
            Confinement {
                profile: String::from("superloop.alpha.run.rw1.1700000000000000001"),
                network: Network::None,
                grants: vec![
                    reading(fixture.path("programs/driver.exe")),
                    reading(fixture.path("programs/backend.exe")),
                    reading(fixture.path("home/shared/domain.md")),
                ],
            }
        );
        let open = WorkerStart {
            open_network: true,
            ..start
        };
        let network = plan(&open).expect("open plan").confinement.network;
        assert_eq!(network, Network::Open);
    }

    /// The environment holds the fixed names and the settings, and nothing of the launcher.
    ///
    /// ´claim:runworker:a-windows-worker-environment-holds-exactly-the-fixed-names-and-the-settings´
    /// ´test:unit:windows-worker-plan-inherits-no-variable´
    #[test]
    fn windows_worker_plan_inherits_no_variable() {
        let fixture = Fixture::new("environment");
        let environment = environment(&fixture.start()).expect("environment");
        let mut names = environment
            .iter()
            .map(|(name, _)| name.to_str().expect("text name"))
            .collect::<Vec<_>>();
        names.sort_unstable();
        let mut expected = [
            "CLAUDE_CONFIG_DIR",
            "ComSpec",
            "HOME",
            "LANE_BACKEND_ARGV",
            "LANE_DRIVER_ARGV",
            "LANG",
            "LOGNAME",
            "NoDefaultCurrentDirectoryInExePath",
            "PATH",
            "PATHEXT",
            "SystemRoot",
            "TEMP",
            "TERM",
            "TMP",
            "TMPDIR",
            "USER",
            "USERPROFILE",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "XDG_STATE_HOME",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);
        let value = |wanted: &str| {
            environment
                .iter()
                .find(|(name, _)| name == wanted)
                .map(|(_, value)| value.clone())
                .expect("variable")
        };
        let worker = fixture.path("home/worker-homes/rw1/home");
        assert_eq!(value("USERPROFILE"), worker);
        assert_eq!(value("TEMP"), below(&worker, ".cache/tmp"));
        assert_eq!(value("CLAUDE_CONFIG_DIR"), worker.join(".claude"));
        assert_eq!(value("USER"), "alpha-rw1");
        assert_eq!(
            std::env::split_paths(&value("PATH")).next(),
            Some(below(&worker, ".local/bin"))
        );
    }

    /// One change to a passing plan selects exactly its refusal word and status.
    ///
    /// ´claim:runworker:each-changed-windows-worker-plan-refuses-by-its-own-word-and-status´
    /// ´test:unit:windows-worker-gate-refuses-each-changed-plan-by-word´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn windows_worker_gate_refuses_each_changed_plan_by_word() {
        type Change = fn(&mut StartPlan, &Fixture);
        let cases: [(&str, u8, Change); 36] = [
            ("foreign-profile", 4, |plan, _| {
                plan.confinement.profile = String::from("superloop.alpha.run.rw1.17");
            }),
            ("foreign-profile", 4, |plan, _| {
                plan.confinement.profile = String::from("superloop.alpha.workers");
            }),
            ("open-network", 4, |plan, _| {
                plan.confinement.network = Network::Open;
            }),
            ("unmeasured-combination", 2, |plan, _| {
                plan.confinement.network = Network::ViaChannel(String::from("proxy"));
            }),
            ("credential-grant", 4, |plan, fixture| {
                let file = fixture.path("home/shared/logins/session.json");
                plan.confinement.grants.push(reading(file));
            }),
            ("credential-grant", 4, |plan, fixture| {
                let file = fixture.path("home/SHARED/Logins/session.json");
                plan.confinement.grants.push(reading(file));
            }),
            ("credential-grant", 4, |plan, fixture| {
                let folder = fixture.path("home/shared");
                plan.confinement.grants.push(reading(folder));
            }),
            ("foreign-root", 4, |plan, fixture| {
                let file = fixture.path("home/worker-homes/rw2/brief.md");
                plan.confinement.grants.push(reading(file));
            }),
            // The worker's own tree carries its rule already.
            ("foreign-root", 4, |plan, fixture| {
                let folder = fixture.path("home/worker-homes/rw1/clone");
                plan.confinement.grants.push(reading(folder));
            }),
            ("foreign-root", 4, |plan, _| {
                plan.confinement.grants[0].rights = Rights::Modify;
            }),
            ("foreign-root", 4, |plan, _| {
                plan.confinement.grants[0].reach = Reach::Subtree;
            }),
            ("foreign-root", 4, |plan, fixture| {
                plan.record.directory = fixture.path("home/worker-homes/rw2");
            }),
            ("foreign-root", 4, |plan, fixture| {
                let brief = File::open(fixture.path("home/worker-homes/rw2/brief.md"));
                plan.record.stdin = Stream::Handle(brief.expect("other brief").into());
            }),
            ("foreign-root", 4, |plan, _| {
                plan.record.stdin = Stream::Null;
            }),
            ("foreign-root", 4, |plan, fixture| {
                let file = File::open(fixture.path("home/shared/domain.md"));
                plan.record.stdout = Stream::Handle(file.expect("owner file").into());
            }),
            ("foreign-root", 4, |plan, fixture| {
                let file = File::open(fixture.path("home/shared/domain.md"));
                plan.record.inherited.push(file.expect("owner file").into());
            }),
            ("foreign-root", 4, |plan, fixture| {
                set(plan, "TEMP", fixture.path("programs"));
            }),
            ("foreign-root", 4, |plan, fixture| {
                let escape = fixture.path("home/worker-homes/rw1/home").join("..");
                set(plan, "HOME", escape);
            }),
            ("foreign-root", 4, |plan, fixture| {
                set(plan, "PATH", fixture.path("home"));
            }),
            ("unlisted-variable", 4, |plan, _| {
                set(plan, "API_TOKEN", "invented");
            }),
            // The start itself owns the stop event's name.
            ("unlisted-variable", 4, |plan, _| {
                set(plan, "SUPERLOOP_STOP_EVENT", "4");
            }),
            ("unpinned-program", 4, |plan, _| {
                plan.record.program = PathBuf::from("driver.exe");
            }),
            ("unpinned-program", 4, |plan, fixture| {
                plan.record.program = fixture.path("programs/driver.cmd");
            }),
            ("unpinned-program", 4, |plan, fixture| {
                plan.record.program = fixture.path("programs/other.exe");
            }),
            ("foreign-root", 4, |plan, fixture| {
                option(plan, "-C", fixture.path("home/worker-homes/rw2/clone"));
            }),
            ("foreign-root", 4, |plan, fixture| {
                option(plan, "-d", fixture.path("home/runs/4"));
            }),
            ("foreign-root", 4, |plan, _| {
                option(plan, "-s", "danger-full-access");
            }),
            ("foreign-root", 4, |plan, _| {
                option(plan, "-m", "other");
            }),
            ("foreign-root", 4, |plan, _| {
                plan.record.arguments.push("extra".into());
            }),
            ("foreign-unit", 4, |plan, _| {
                plan.record.name = Some("alpha".into());
            }),
            ("foreign-unit", 4, |plan, _| {
                plan.record.stop_event = false;
            }),
            ("foreign-unit", 4, |plan, _| {
                plan.record.priority = Priority::Normal;
            }),
            ("foreign-unit", 4, |plan, _| {
                plan.record.limits.processes = Some(1);
            }),
            ("foreign-root", 4, |plan, fixture| {
                let other = fixture.path("programs/other.exe");
                set(plan, BACKENDS, backends(&other));
            }),
            ("foreign-root", 4, |plan, _| {
                set(plan, "LANE_DRIVER_ARGV", "[\"other\"]");
            }),
            // The fixture's settings do not hold this one.
            ("foreign-root", 4, |plan, _| {
                set(plan, "LANE_SETTINGS_EVIDENCE", "{}");
            }),
        ];
        let fixture = Fixture::new("gate");
        let start = fixture.start();
        for (index, (word, status, change)) in cases.into_iter().enumerate() {
            let mut changed = plan(&start).expect("plan");
            change(&mut changed, &fixture);
            let refusal = check(changed, &start).expect_err("changed plan");
            assert!(
                refusal.message().starts_with(&format!("{word}: ")),
                "case {index}: {refusal}"
            );
            assert_eq!(refusal.status(), status, "case {index}: {refusal}");
            check(plan(&start).expect("plan"), &start).expect("unchanged plan");
        }
        let open = WorkerStart {
            open_network: true,
            ..start
        };
        check(plan(&open).expect("open plan"), &open).expect("network opened by a setting");
    }

    /// Settings that name a sign-in, a batch file or an absent driver do not pass either.
    ///
    /// ´claim:runworker:windows-settings-with-a-sign-in-an-unlisted-variable-or-an-unfit-driver-are-refused´
    /// ´test:unit:windows-worker-gate-refuses-unfit-settings´
    #[test]
    fn windows_worker_gate_refuses_unfit_settings() {
        let mut fixture = Fixture::new("settings");
        let refuse = |fixture: &Fixture| {
            let start = fixture.start();
            check(plan(&start).expect("plan"), &start).expect_err("unfit setting")
        };
        let readable = fixture.readable.clone();
        fixture
            .readable
            .push(fixture.path("home/shared/logins/session.json"));
        assert!(refuse(&fixture).message().starts_with("credential-grant: "));
        // A second name of the sign-in's file, outside its folder.
        fixture.readable.clone_from(&readable);
        let second = fixture.path("home/shared/second.json");
        std::fs::hard_link(fixture.path("home/shared/logins/session.json"), &second)
            .expect("second name");
        fixture.readable.push(second);
        let refusal = refuse(&fixture);
        assert!(
            refusal.message().starts_with("foreign-root: ")
                && refusal.message().ends_with("has more than one name"),
            "{refusal}"
        );
        fixture.readable = readable;
        fixture
            .settings
            .push((String::from("GH_TOKEN"), String::from("invented")));
        assert_eq!(refuse(&fixture).message(), "unlisted-variable: GH_TOKEN");
        fixture.settings.pop();
        for program in ["programs/driver.cmd", "programs/absent.exe"] {
            let program = fixture.path(program);
            program
                .to_str()
                .expect("text path")
                .clone_into(&mut fixture.driver[0]);
            let refusal = refuse(&fixture);
            assert!(
                refusal.message().starts_with("unpinned-program: "),
                "{refusal}"
            );
        }
        // The form is refused before anything could reach the network or a device.
        for program in [
            r"\\server.invalid\share\driver.exe",
            r"\\.\pipe\superloop-absent",
        ] {
            program.clone_into(&mut fixture.driver[0]);
            let refusal = refuse(&fixture);
            assert_eq!(
                refusal.message(),
                format!(
                    "unpinned-program: {program} is no plain file: {}",
                    DirError::PathForm
                )
            );
        }
        fixture.driver.clear();
        let refusal = plan(&fixture.start()).expect_err("empty driver");
        assert!(refusal.message().starts_with("unpinned-program: "));
    }

    /// The driver's settings must name one listed program for the selected backend.
    ///
    /// ´claim:runworker:the-windows-worker-gate-requires-one-listed-program-for-the-selected-backend´
    /// ´test:unit:windows-worker-gate-refuses-an-unlisted-backend´
    #[test]
    fn windows_worker_gate_refuses_an_unlisted_backend() {
        let mut fixture = Fixture::new("backend");
        let refuse = |fixture: &Fixture, reason: &str| {
            let start = fixture.start();
            let refusal = check(plan(&start).expect("plan"), &start).expect_err("unfit backend");
            assert!(
                refusal.message().starts_with("unpinned-program: ")
                    && refusal.message().contains(reason),
                "{reason}: {refusal}"
            );
        };
        let batch = fixture.path("programs/driver.cmd");
        let absent = fixture.path("programs/absent.exe");
        let other = fixture.path("programs/other.exe");
        fixture.readable.extend([batch.clone(), absent.clone()]);
        for (setting, reason) in [
            (backends(Path::new("backend.exe")), "is not absolute"),
            (backends(&batch), "needs a command interpreter"),
            (backends(&other), "is no listed file"),
            (backends(&absent), "is no plain file"),
            (String::from("{}"), "names no program for claude"),
            (String::from("no settings"), "names no program for claude"),
        ] {
            fixture.settings[0].1 = setting;
            refuse(&fixture, reason);
        }
        fixture
            .driver
            .extend(["--backend", "codex"].map(String::from));
        refuse(&fixture, "does not select one backend");
        fixture.driver.truncate(3);
        refuse(&fixture, "does not select one backend");
    }

    /// A driver below a junction is refused, although the host would start it.
    ///
    /// ´claim:runworker:a-windows-driver-behind-a-junction-is-refused´
    /// ´test:unit:windows-worker-gate-refuses-a-linked-driver´
    #[test]
    fn windows_worker_gate_refuses_a_linked_driver() {
        let mut fixture = Fixture::new("link");
        let link = fixture.path("linked");
        junction(&link, &fixture.path("programs"));

        let program = link.join("driver.exe");
        assert!(program.is_file());
        program
            .to_str()
            .expect("text path")
            .clone_into(&mut fixture.driver[0]);
        let start = fixture.start();
        let refusal = check(plan(&start).expect("plan"), &start).expect_err("linked driver");
        assert!(
            refusal.message().starts_with("unpinned-program: "),
            "{refusal}"
        );
        std::fs::remove_dir(link).expect("junction removed");
    }

    /// An admitted driver cannot be written or removed until the start returns.
    ///
    /// ´claim:runworker:an-admitted-windows-driver-stays-unchangeable-until-the-start-returns´
    /// ´test:unit:windows-worker-gate-holds-the-driver-until-the-start´
    #[test]
    fn windows_worker_gate_holds_the_driver_until_the_start() {
        let fixture = Fixture::new("hold");
        let start = fixture.start();
        let program = fixture.path("programs/driver.exe");
        let writer = File::options().write(true).open(&program).expect("writer");
        let refusal = check(plan(&start).expect("plan"), &start).expect_err("open writer");
        assert!(
            refusal.message().starts_with("unpinned-program: ")
                && refusal.message().contains(" cannot be held: "),
            "{refusal}"
        );
        drop(writer);
        let admitted = check(plan(&start).expect("plan"), &start).expect("admitted");
        assert!(std::fs::write(&program, "changed").is_err());
        assert!(std::fs::remove_file(&program).is_err());
        assert!(std::fs::rename(fixture.path("programs"), fixture.path("moved")).is_err());
        // The profile was never created, so nothing starts and nothing is granted.
        assert!(matches!(
            admitted.start(),
            Err(ConfineError::ProfileUnavailable(_))
        ));
        std::fs::write(&program, "changed").expect("released driver");
    }

    /// The gate admits no launcher that did not enter the loop, even with a passing plan.
    ///
    /// ´claim:runworker:a-passing-windows-plan-is-not-admitted-without-the-entry-into-its-loop´
    /// ´test:unit:windows-worker-gate-requires-an-entered-launcher´
    #[test]
    fn windows_worker_gate_requires_an_entered_launcher() {
        let fixture = Fixture::new("strength");
        let start = fixture.start();
        check(plan(&start).expect("plan"), &start).expect("passing plan");
        let refusal = admit(plan(&start).expect("plan"), &start).expect_err("no entry");
        assert_eq!(refusal.status(), 2);
        assert!(
            refusal
                .message()
                .starts_with("identity-strength-insufficient: worker-run launch "),
            "{refusal}"
        );
        // A process without any mark is refused by its strength; the mark of this loop is a
        // refusal of its own, with the same word and status.
        let refusal = identity::require_entry(COMMAND, "alpha").expect_err("no mark");
        assert!(
            matches!(refusal, IdentityError::EntryAbsent { .. }),
            "{refusal}"
        );
        for error in [
            IdentityError::EntryAbsent {
                command: String::from(COMMAND),
                loop_name: String::from("alpha"),
            },
            IdentityError::EntryNotInForce,
        ] {
            let refusal = identity_failure(COMMAND, &error);
            assert_eq!(refusal.status(), 2);
            assert!(
                refusal
                    .message()
                    .starts_with("identity-strength-insufficient: "),
                "{refusal}"
            );
        }
    }

    /// A launcher in loop `beta` has the entry strength and is refused for loop `alpha`. The
    /// answers of the platform layer are given, because no test process can carry a mark.
    ///
    /// ´claim:runworker:the-mark-of-another-loop-admits-no-windows-worker-command´
    /// ´test:unit:windows-worker-commands-refuse-the-mark-of-another-loop´
    #[test]
    fn windows_worker_commands_refuse_the_mark_of_another_loop() {
        let entered = |loop_name| {
            entry_by(
                COMMAND,
                loop_name,
                |_, accepted| {
                    assert_eq!(accepted, [Strength::Entry]);
                    Ok(Strength::Entry)
                },
                |command, asked| match asked {
                    "beta" => Ok(()),
                    _ => Err(IdentityError::EntryAbsent {
                        command: command.to_owned(),
                        loop_name: asked.to_owned(),
                    }),
                },
            )
        };
        assert_eq!(entered("beta"), Ok(()));
        let refusal = entered("alpha").expect_err("another loop");
        assert_eq!(refusal.status(), 2);
        let text = refusal.message();
        assert!(
            text.starts_with("identity-strength-insufficient: ") && text.contains("alpha"),
            "{refusal}"
        );
        // A mark that is not in force ends the question before the loop is asked for.
        let refusal = entry_by(
            COMMAND,
            "alpha",
            |_, _| Err(IdentityError::EntryNotInForce),
            |_, _| Ok(()),
        );
        assert_eq!(refusal.expect_err("mark not in force").status(), 2);
    }

    /// A file that needs a grant is refused in an area, also in another spelling, and not
    /// beside it. The folder of this fixture is no area of the entry service, so the plan
    /// without such a file ends at the next open in it.
    ///
    /// ´claim:runworker:a-windows-worker-plan-refuses-a-file-grant-in-the-area-of-its-loop´
    /// ´test:unit:windows-worker-plan-refuses-a-grant-in-the-area´
    #[test]
    fn windows_worker_plan_refuses_a_grant_in_the_area() {
        let mut fixture = Fixture::new("area");
        let mark = Principal::for_role("alpha", Role::Workers).expect("stand-in");
        fixture.placement.home = Place::area(fixture.path("home"), mark);
        for rubric in ["home/shared/domain.md", "HOME/shared/domain.md"] {
            fixture.readable[1] = fixture.path(rubric);
            let refusal = plan(&fixture.start()).expect_err("grant in the area");
            assert_eq!(refusal.status(), 2);
            assert!(
                refusal
                    .message()
                    .starts_with("host-unsupported: worker-run launch requires a grant below "),
                "{refusal}"
            );
        }
        fixture.readable.truncate(1);
        let refusal = plan(&fixture.start()).expect_err("no area");
        assert!(refusal.message().starts_with("foreign-root: "), "{refusal}");
    }

    /// Repeated files and files of the system folder yield no second or foreign grant.
    ///
    /// ´claim:runworker:a-windows-worker-plan-grants-each-file-once-and-none-of-the-system-folder´
    /// ´test:unit:windows-worker-plan-grants-each-file-once´
    #[test]
    fn windows_worker_plan_grants_each_file_once() {
        let mut fixture = Fixture::new("once");
        let expected = plan(&fixture.start()).expect("plan").confinement;
        fixture.readable.extend([
            fixture.path("PROGRAMS/Driver.exe"),
            fixture.path("home/shared/domain.md"),
            below(&fixture.system_root, "system32/cmd.exe"),
        ]);
        let start = fixture.start();
        let planned = plan(&start).expect("plan");
        assert_eq!(planned.confinement, expected);
        check(planned, &start).expect("admitted");
    }

    /// A listed file that every container reads needs no grant, as installed programs whose
    /// rules the owner cannot extend. The gate judges it like any other listed file.
    ///
    /// ´claim:runworker:a-windows-file-that-every-container-reads-gets-no-grant-and-stays-under-the-gate´
    /// ´test:unit:windows-worker-plan-grants-no-file-that-every-container-reads´
    #[test]
    fn windows_worker_plan_grants_no_file_that_every_container_reads() {
        let mut fixture = Fixture::new("open");
        let admit_containers = |path: &Path, rights| {
            let entry = AccessEntry {
                principal: Principal::all_containers().expect("containers"),
                rights,
                reach: Reach::Object,
            };
            let file = Dir::open_root(path.parent().expect("folder"))
                .and_then(|folder| {
                    folder.open_file(Path::new(path.file_name().expect("name")), Access::Manage)
                })
                .expect("managed file");
            let _standing = grant(file.as_handle(), entry).expect("entry");
        };
        let backend = fixture.path("programs/backend.exe");
        let rubric = fixture.path("home/shared/domain.md");
        admit_containers(&backend, Rights::Read);
        let start = fixture.start();
        let planned = plan(&start).expect("plan");
        assert_eq!(
            planned.confinement.grants,
            [
                reading(fixture.path("programs/driver.exe")),
                reading(rubric)
            ]
        );
        check(planned, &start).expect("admitted");

        std::fs::hard_link(&backend, fixture.path("programs/second.exe")).expect("second name");
        let start = fixture.start();
        let refusal = check(plan(&start).expect("plan"), &start).expect_err("second name");
        assert!(
            refusal.message().starts_with("foreign-root: ")
                && refusal.message().ends_with("has more than one name"),
            "{refusal}"
        );
        std::fs::remove_file(fixture.path("programs/second.exe")).expect("one name");

        let session = fixture.path("home/shared/logins/session.json");
        admit_containers(&session, Rights::Read);
        fixture.readable.push(session);
        let start = fixture.start();
        let refusal = check(plan(&start).expect("plan"), &start).expect_err("open sign-in");
        assert!(
            refusal.message().starts_with("credential-grant: "),
            "{refusal}"
        );
    }

    /// Two runs of one lane hold their grants on the same files at once; one run cannot
    /// hold them twice.
    ///
    /// ´claim:runworker:two-windows-runs-hold-separate-grants-on-the-same-files´
    /// ´test:unit:windows-worker-runs-share-files-under-separate-profiles´
    #[test]
    fn windows_worker_runs_share_files_under_separate_profiles() {
        let fixture = Fixture::new("runs");
        let first = fixture.start();
        let second = WorkerStart {
            run: "rw1.1700000000000000002",
            ..first.clone()
        };
        let confinement = |start: &WorkerStart<'_>| plan(start).expect("plan").confinement;
        assert_eq!(confinement(&first).grants, confinement(&second).grants);
        assert_ne!(confinement(&first).profile, confinement(&second).profile);

        for wanted in confinement(&first).grants {
            let folder = Dir::open_root(wanted.path.parent().expect("folder")).expect("held");
            let name = Path::new(wanted.path.file_name().expect("name"));
            let object = folder.open_file(name, Access::Manage).expect("object");
            let place = |start: &WorkerStart<'_>| {
                let run = Role::Run(start.run);
                let entry = AccessEntry {
                    principal: Principal::for_role(&start.placement.loop_name, run).expect("run"),
                    rights: wanted.rights,
                    reach: wanted.reach,
                };
                grant(object.as_handle(), entry)
            };
            let held = [&first, &second].map(|start| place(start).expect("separate grant"));
            assert!(matches!(place(&first), Err(AccessError::EntryPresent)));
            for mark in &held {
                revoke(object.as_handle(), mark).expect("withdrawn");
            }
        }
    }

    /// A run name that is shared, of another lane or without a profile form refuses before anything is opened.
    ///
    /// ´claim:runworker:a-windows-run-name-that-is-foreign-or-not-representable-is-refused´
    /// ´test:unit:windows-worker-plan-refuses-unfit-run-names´
    #[test]
    fn windows_worker_plan_refuses_unfit_run_names() {
        let fixture = Fixture::new("names");
        let long = format!("rw1.{}", "1".repeat(64));
        for (run, word, status) in [
            ("rw1", "foreign-profile: ", 4),
            ("rw2.17", "foreign-profile: ", 4),
            ("rw10.17", "foreign-profile: ", 4),
            ("Rw1.17", "name-not-representable: ", 2),
            (long.as_str(), "name-not-representable: ", 2),
        ] {
            let start = WorkerStart {
                run,
                ..fixture.start()
            };
            let refusal = plan(&start).expect_err("unfit run name");
            assert!(refusal.message().starts_with(word), "{refusal}");
            assert_eq!(refusal.status(), status);
        }
    }
}
