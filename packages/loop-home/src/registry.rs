use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
use std::os::windows::io::AsHandle as _;

#[cfg(windows)]
use superloop_cli_common::platform::access::{AccessError, verify_only_trusted_can_replace};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, DirError, identity};
#[cfg(windows)]
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
#[cfg(windows)]
use superloop_cli_common::platform::trusted::{RefusedAt, hold_trusted, hold_trusted_below};
#[cfg(windows)]
use superloop_cli_common::platform::validate_component;

use crate::LoopError;
use crate::verify::push_json_string;

const NAMESPACE: &str = "org.superloop-tools.loophome.registry";

/// The row key that carries a loop's identity: its uid.
#[cfg(unix)]
const IDENTITY_KEY: &str = "uid";
/// The row key that carries a loop's identity: the form of its separation. An
/// account identifier is never stored; it follows from the loop's name.
#[cfg(windows)]
const IDENTITY_KEY: &str = "boundary";

/// One loop's reserved run of worker UIDs.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerBlock {
    /// Lowest UID of the inclusive run.
    pub base: u32,
    /// Number of UIDs in the run, at least one.
    pub count: u32,
}

#[cfg(unix)]
impl WorkerBlock {
    /// Return the highest UID of the inclusive run.
    ///
    /// # Panics
    ///
    /// Panics only if `base + count` leaves the unsigned 32-bit range, which a
    /// allocation-validated block cannot arrange.
    #[must_use]
    pub const fn top(self) -> u32 {
        self.base + self.count - 1
    }

    /// Report whether one UID belongs to this run.
    #[must_use]
    pub const fn contains(self, uid: u32) -> bool {
        self.base <= uid && uid <= self.top()
    }

    /// Report whether two runs share any UID.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.base <= other.top() && other.base <= self.top()
    }

    /// Iterate the run from its lowest UID to its highest.
    pub fn uids(self) -> impl Iterator<Item = u32> {
        self.base..=self.top()
    }
}

/// What separates a loop's entered processes from the owner's other programs.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    /// The owner's ordinary token: nothing separates the loops from each other.
    Owner,
    /// The owner's ordinary token, and an area that is closed while nobody has entered and the
    /// last entry ended by itself.
    /// During an entry the owner's other programs can read it.
    Lock,
    /// A token with the loop's group marker, which an entry service would issue. That
    /// service is not offered, so every entry refuses.
    EntryService,
}

#[cfg(windows)]
impl Boundary {
    /// Stable registry spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Lock => "lock",
            Self::EntryService => "entry-service",
        }
    }

    /// The separation with this registry spelling.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        [Self::Owner, Self::Lock, Self::EntryService]
            .into_iter()
            .find(|known| known.as_str() == value)
    }
}

/// One validated loop registry record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopRecord {
    /// Registry and passwd name.
    pub name: String,
    /// Subordinate UID and GID used for entry.
    #[cfg(unix)]
    pub uid: u32,
    /// Declared separation of the entered loop.
    #[cfg(windows)]
    pub boundary: Boundary,
    /// Absolute private home.
    pub home: PathBuf,
    /// Absolute launch directory.
    pub launch: PathBuf,
    /// Live session identifier when declared.
    pub session: Option<String>,
    /// Optional least-strict door mode granted by the row; absence means audit.
    pub door_floor: Option<DoorFloor>,
}

/// The row's least-strict admitted door mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorFloor {
    Audit,
    Enforce,
    Allow,
}

impl DoorFloor {
    /// Stable registry spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
            Self::Allow => "allow",
        }
    }
}

impl LoopRecord {
    /// Render the validated registry row as compact key-sorted JSON.
    ///
    /// The identity is `uid`, the last key, on Unix and `boundary`, the first key,
    /// on Windows.
    #[must_use]
    pub fn to_registry_json(&self) -> String {
        self.to_registry_json_with_runs_root(None)
    }

    /// Render the row with a declared durable runs root when the registry carries one.
    ///
    /// The key `runs_root` follows `session` and is the one exception to the key order.
    #[must_use]
    pub fn to_registry_json_with_runs_root(&self, runs_root: Option<&Path>) -> String {
        let mut output = String::from("{");
        #[cfg(windows)]
        let _write = write!(
            &mut output,
            "\"{IDENTITY_KEY}\":\"{}\",",
            self.boundary.as_str()
        );
        if let Some(floor) = self.door_floor {
            output.push_str("\"door_floor\":");
            push_json_string(&mut output, floor.as_str());
            output.push(',');
        }
        output.push_str("\"launch\":");
        push_json_string(&mut output, &self.launch.to_string_lossy());
        output.push_str(",\"name\":");
        push_json_string(&mut output, &self.name);
        output.push_str(",\"session\":");
        if let Some(session) = &self.session {
            push_json_string(&mut output, session);
        } else {
            output.push_str("null");
        }
        if let Some(runs_root) = runs_root {
            output.push_str(",\"runs_root\":");
            push_json_string(&mut output, &runs_root.to_string_lossy());
        }
        #[cfg(unix)]
        let _write = write!(&mut output, ",\"uid\":{}", self.uid);
        output.push('}');
        output
    }
}

#[derive(Clone, Debug)]
struct Row {
    name: String,
    #[cfg(unix)]
    uid: u32,
    #[cfg(windows)]
    boundary: Boundary,
    launch: PathBuf,
    runs_root: Option<PathBuf>,
    session: Option<String>,
    door_floor: Option<DoorFloor>,
}

/// A whole-file validated registry in file order.
#[derive(Clone, Debug)]
pub struct Registry {
    rows: Vec<Row>,
}

/// Why an effective runs root does not identify one registered loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunsRootMatchError {
    Missing,
    Ambiguous,
}

impl Registry {
    /// Match an effective runs root to exactly one registered loop.
    ///
    /// On Windows two spellings of one existing directory match as well, because
    /// letter case and short names do not distinguish directories there. A row whose
    /// directory cannot be compared with the selected one, for example behind a link
    /// or held by another process, makes the match ambiguous there.
    ///
    /// # Errors
    ///
    /// Returns missing or ambiguous when the registry does not identify one row.
    pub fn matching_runs_root(
        &self,
        home: &Path,
        runs_root: &Path,
    ) -> Result<String, RunsRootMatchError> {
        let same_directory = same_directory(runs_root);
        let mut matched = None;
        for row in &self.rows {
            let default = home.join(".var/loops").join(&row.name).join("runs");
            if same_directory(row.runs_root.as_deref().unwrap_or(&default))?
                && matched.replace(&row.name).is_some()
            {
                return Err(RunsRootMatchError::Ambiguous);
            }
        }
        matched.cloned().ok_or(RunsRootMatchError::Missing)
    }

    /// Return a validated row's declared runs root, when present.
    #[must_use]
    pub fn runs_root(&self, name: &str) -> Option<&Path> {
        self.rows
            .iter()
            .find(|row| row.name == name)
            .and_then(|row| row.runs_root.as_deref())
    }

    /// Select a row by name and derive its paths from the caller's home.
    ///
    /// # Errors
    ///
    /// Returns a status-two refusal for a malformed or unknown name.
    pub fn row(&self, name: &str, caller_home: &Path) -> Result<LoopRecord, LoopError> {
        validate_name(name)?;
        self.rows
            .iter()
            .find(|row| row.name == name)
            .map(|row| row.record(caller_home))
            .ok_or_else(|| LoopError::refusal(format!("unknown loop: {name}")))
    }

    /// Derive all rows in file order from the caller's home.
    #[must_use]
    pub fn rows(&self, caller_home: &Path) -> Vec<LoopRecord> {
        self.rows
            .iter()
            .map(|row| row.record(caller_home))
            .collect()
    }
}

impl Row {
    fn record(&self, caller_home: &Path) -> LoopRecord {
        LoopRecord {
            name: self.name.clone(),
            #[cfg(unix)]
            uid: self.uid,
            #[cfg(windows)]
            boundary: self.boundary,
            home: caller_home.join(".var/loops").join(&self.name),
            launch: caller_home.join(&self.launch),
            session: self.session.clone(),
            door_floor: self.door_floor,
        }
    }
}

/// Compare candidate runs roots with the selected one by their path, which always
/// decides.
#[cfg(unix)]
pub(crate) fn same_directory(
    selected: &Path,
) -> impl Fn(&Path) -> Result<bool, RunsRootMatchError> {
    move |candidate| Ok(candidate == selected)
}

/// Compare candidate runs roots with the selected one by their path or, when both
/// directories exist, by the object that the paths reach.
///
/// Only an absent directory counts as a different one. Any other failure to open
/// either side leaves a possible second match and is ambiguous.
#[cfg(windows)]
pub(crate) fn same_directory(
    selected: &Path,
) -> impl Fn(&Path) -> Result<bool, RunsRootMatchError> {
    // An identity is valid only while its directory is held.
    let open = |path: &Path| {
        let directory = match Dir::open_root_with(path, Access::Traverse) {
            Ok(directory) => directory,
            Err(DirError::NotFound) => return Ok(None),
            Err(_) => return Err(RunsRootMatchError::Ambiguous),
        };
        let identity =
            identity(directory.as_handle()).map_err(|_| RunsRootMatchError::Ambiguous)?;
        Ok(Some((directory, identity)))
    };
    let held = open(selected);
    move |candidate| {
        if candidate == selected {
            return Ok(true);
        }
        match &held {
            Ok(None) => Ok(false),
            Ok(Some((_, selected))) => {
                Ok(open(candidate)?.is_some_and(|(_directory, found)| found == *selected))
            }
            Err(error) => open(candidate)?.map_or(Ok(false), |_| Err(*error)),
        }
    }
}

/// Validate exactly the identity production in ``reg:mail:identity-names``.
///
/// Windows also refuses a name of that production that its file system redirects
/// to a device or cannot store, because the name becomes a directory.
///
/// # Errors
///
/// Returns a status-two refusal for a malformed name.
pub fn validate_name(name: &str) -> Result<(), LoopError> {
    if !crate::mail::valid_identity_name(name) {
        return Err(LoopError::refusal(format!("bad loop name: {name}")));
    }
    #[cfg(windows)]
    validate_component(OsStr::new(name))
        .map_err(|refusal| LoopError::refusal(format!("{refusal}: {name}")))?;
    Ok(())
}

/// Resolve the registry override or its default beneath the caller's home.
#[must_use]
pub fn registry_path(env_value: Option<&OsStr>, caller_home: &Path) -> PathBuf {
    env_value.filter(|value| !value.is_empty()).map_or_else(
        || caller_home.join(".config/loops/registry.toml"),
        PathBuf::from,
    )
}

fn malformed() -> LoopError {
    LoopError::refusal("malformed loop registry")
}

fn table<'a>(value: &'a toml::Value, context: &str) -> Result<&'a toml::Table, LoopError> {
    value
        .as_table()
        .ok_or_else(|| LoopError::refusal(format!("malformed {context}")))
}

fn keys(table: &toml::Table, allowed: &[&str], context: &str) -> Result<(), LoopError> {
    if let Some(key) = table.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(LoopError::refusal(format!("unknown {context} key: {key}")));
    }
    Ok(())
}

#[cfg(unix)]
fn integer(value: Option<&toml::Value>) -> Option<u32> {
    value?
        .as_integer()
        .and_then(|number| u32::try_from(number).ok())
}

/// Longest name of a loop whose identity is a mark of the entry service.
#[cfg(windows)]
const MARKED_NAME_MAX: usize = 64;

/// Read the required separation of a row. It has no default, so a registry never
/// claims a separation that nobody chose.
#[cfg(windows)]
fn parse_boundary(row: &toml::Table, name: &str) -> Result<Boundary, LoopError> {
    let value = row
        .get(IDENTITY_KEY)
        .ok_or_else(|| LoopError::refusal(format!("missing boundary for loop: {name}")))?;
    value.as_str().and_then(Boundary::parse).ok_or_else(|| {
        LoopError::refusal(format!(
            "malformed boundary for loop {name}: must be owner, lock or entry-service"
        ))
    })
}

/// Refuse a path that Windows would redirect to a stream, a device or a share.
#[cfg(windows)]
pub(crate) fn check_local_names(path: &str) -> Result<(), String> {
    use std::path::Prefix;

    Path::new(path)
        .components()
        .try_for_each(|component| match component {
            Component::Prefix(prefix)
                if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) =>
            {
                Err("the path is not on a drive".to_owned())
            }
            Component::Normal(name) => validate_component(name)
                .map(drop)
                .map_err(|refusal| refusal.to_string()),
            _ => Ok(()),
        })
}

fn parse_runs_root(value: Option<&toml::Value>, name: &str) -> Result<Option<PathBuf>, LoopError> {
    value
        .map(|value| {
            let path = value.as_str().ok_or_else(|| {
                LoopError::refusal(format!(
                    "malformed runs_root for loop {name}: must be an absolute path string with no . or .. components"
                ))
            })?;
            if path.is_empty()
                || !Path::new(path).is_absolute()
                || path
                    .split(std::path::is_separator)
                    .any(|component| component == "." || component == "..")
            {
                return Err(LoopError::refusal(format!(
                    "invalid runs_root for loop {name}: must be an absolute path with no . or .. components"
                )));
            }
            #[cfg(windows)]
            check_local_names(path).map_err(|reason| {
                LoopError::refusal(format!("invalid runs_root for loop {name}: {reason}"))
            })?;
            Ok(PathBuf::from(path))
        })
        .transpose()
}

#[allow(clippy::too_many_lines)]
fn parse_row(value: &toml::Value, index: usize) -> Result<Row, LoopError> {
    let context = format!("loop row {}", index + 1);
    let row = table(value, &context)?;
    keys(
        row,
        &[
            "name",
            IDENTITY_KEY,
            "launch",
            "runs_root",
            "session",
            "door_floor",
        ],
        "loop row",
    )?;
    let name = row
        .get("name")
        .ok_or_else(|| LoopError::refusal(format!("missing name in {context}")))?
        .as_str()
        .ok_or_else(|| LoopError::refusal(format!("malformed name in {context}")))?;
    validate_name(name)?;
    #[cfg(unix)]
    let uid = match row.get("uid") {
        None => return Err(LoopError::refusal(format!("missing uid for loop: {name}"))),
        Some(value) if value.as_integer().is_none() => {
            return Err(LoopError::refusal(format!(
                "malformed uid for loop: {name}"
            )));
        }
        value => integer(value).unwrap_or(0),
    };
    #[cfg(unix)]
    if !(1000..=65_535).contains(&uid) {
        return Err(LoopError::refusal(format!(
            "uid out of range for loop: {name}"
        )));
    }
    #[cfg(windows)]
    let boundary = parse_boundary(row, name)?;
    #[cfg(windows)]
    if boundary == Boundary::EntryService && name.len() > MARKED_NAME_MAX {
        return Err(LoopError::refusal(format!(
            "name-not-representable: a loop with entry-service has a name of at most {MARKED_NAME_MAX} characters: {name}"
        )));
    }
    let launch = match row.get("launch") {
        None => {
            return Err(LoopError::refusal(format!(
                "missing launch for loop: {name}"
            )));
        }
        Some(value) => value
            .as_str()
            .ok_or_else(|| LoopError::refusal(format!("malformed launch for loop: {name}")))?,
    };
    if launch.is_empty()
        // A root or drive prefix escapes the caller's home even when the host
        // does not call the whole path absolute.
        || !matches!(
            Path::new(launch).components().next(),
            Some(Component::Normal(_))
        )
        || launch
            .split(std::path::is_separator)
            .any(|component| component == "." || component == "..")
    {
        return Err(LoopError::refusal(format!(
            "invalid launch for loop: {name}"
        )));
    }
    #[cfg(windows)]
    check_local_names(launch).map_err(|reason| {
        LoopError::refusal(format!("invalid launch for loop {name}: {reason}"))
    })?;
    let runs_root = parse_runs_root(row.get("runs_root"), name)?;
    let session = row
        .get("session")
        .map(|value| {
            value
                .as_str()
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .ok_or_else(|| LoopError::refusal(format!("malformed session for loop: {name}")))
        })
        .transpose()?;
    let door_floor = row
        .get("door_floor")
        .map(|value| match value.as_str() {
            Some("audit") => Ok(DoorFloor::Audit),
            Some("enforce") => Ok(DoorFloor::Enforce),
            Some("allow") => Ok(DoorFloor::Allow),
            _ => Err(LoopError::refusal(format!(
                "malformed door_floor for loop: {name}"
            ))),
        })
        .transpose()?;
    Ok(Row {
        name: name.to_owned(),
        #[cfg(unix)]
        uid,
        #[cfg(windows)]
        boundary,
        launch: PathBuf::from(launch),
        runs_root,
        session,
        door_floor,
    })
}

/// Parse one bounded registry source after its reader has pinned the file.
pub(crate) fn parse_registry(source: &str) -> Result<Registry, LoopError> {
    let parsed: toml::Value = toml::from_str(source).map_err(|_error| malformed())?;
    let root = table(&parsed, "loop registry")?;
    keys(root, &["namespace", "version", "loops"], "registry")?;
    if root.get("namespace").and_then(toml::Value::as_str) != Some(NAMESPACE) {
        return Err(LoopError::refusal("wrong loop registry namespace"));
    }
    let version = root
        .get("version")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| LoopError::refusal("malformed loop registry version"))?;
    if version.len() != 3
        || version
            .iter()
            .any(|part| part.as_integer().is_none_or(|n| n < 0))
    {
        return Err(LoopError::refusal("malformed loop registry version"));
    }
    if version[0].as_integer() != Some(1) {
        return Err(LoopError::refusal(
            "unsupported loop registry major version",
        ));
    }
    let values = root
        .get("loops")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| LoopError::refusal("malformed loop registry loops"))?;
    let rows: Vec<Row> = values
        .iter()
        .enumerate()
        .map(|(index, value)| parse_row(value, index))
        .collect::<Result<_, _>>()?;
    let mut names = BTreeSet::new();
    #[cfg(unix)]
    let mut uids = BTreeSet::new();
    for row in &rows {
        if !names.insert(&row.name) {
            return Err(LoopError::refusal(format!(
                "duplicate loop name: {}",
                row.name
            )));
        }
        #[cfg(unix)]
        if !uids.insert(row.uid) {
            return Err(LoopError::refusal(format!(
                "duplicate loop uid: {}",
                row.uid
            )));
        }
    }
    Ok(Registry { rows })
}

/// Read a registry through a held, validated file descriptor.
///
/// # Errors
///
/// Refuses an unreadable or oversized source and every malformed row.
pub fn load_registry_from_file(file: &mut fs::File) -> Result<Registry, LoopError> {
    use std::io::Read as _;

    let mut source = String::new();
    file.take(65_537)
        .read_to_string(&mut source)
        .map_err(|_| LoopError::refusal("could not read loop registry descriptor"))?;
    if source.len() > 65_536 {
        return Err(LoopError::refusal("loop registry exceeds byte limit"));
    }
    parse_registry(&source)
}

/// Read and validate the whole TOML registry before selecting any loop.
///
/// # Errors
///
/// Returns a status-two refusal for an unreadable file or any schema or registry-wide violation.
#[cfg(unix)]
pub fn load_registry(path: &Path) -> Result<Registry, LoopError> {
    let source = fs::read_to_string(path).map_err(|_error| {
        LoopError::refusal(format!("could not read loop registry: {}", path.display()))
    })?;
    parse_registry(&source)
}

/// Read and validate the whole TOML registry before selecting any loop.
///
/// The file is reached by the descent of [`hold_trusted_directory`] and must itself be
/// replaceable by the owner, `SYSTEM` or administrators only. The rule that a
/// hand-written file inherits from the profile satisfies this.
/// Setting the owner-only rule on the directory withdraws those inherited entries. The
/// owner is then denied the file until it carries that rule too, and the refusal names
/// the commands that set it.
///
/// # Errors
///
/// Returns a status-two refusal for an unreadable, oversized or replaceable file or
/// any schema or registry-wide violation.
#[cfg(windows)]
pub fn load_registry(path: &Path) -> Result<Registry, LoopError> {
    let unreadable = |reason: String| {
        LoopError::refusal(format!(
            "could not read loop registry: {}: {reason}",
            path.display()
        ))
    };
    let absolute = std::path::absolute(path).map_err(|error| unreadable(error.to_string()))?;
    let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
        return Err(unreadable("the path names no file".to_owned()));
    };
    let trusted = owner_and_host().map_err(|error| unreadable(error.to_string()))?;
    let directory = hold_trusted_directory(parent, &trusted).map_err(|(directory, error)| {
        let remedy = if directory == parent {
            private_remedy(&error)
        } else {
            ""
        };
        unreadable(format!(
            "directory {}: {error}{remedy}",
            directory.display()
        ))
    })?;
    let mut file = directory
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| {
            let error = AccessError::from(error);
            unreadable(format!("{error}{}", private_remedy(&error)))
        })?;
    verify_only_trusted_can_replace(file.as_handle(), &trusted)
        .map_err(|error| unreadable(error.to_string()))?;
    load_registry_from_file(&mut file)
}

/// How an owner gives a directory or file the owner-only rule. The first command drops
/// explicit entries, which the second one alone would keep.
#[cfg(windows)]
pub(crate) const SET_PRIVATE: &str =
    "; run icacls PATH /reset, then icacls PATH /inheritance:r /grant:r USER:F";

/// Host code for a right that the rule of an object does not give.
#[cfg(windows)]
const ACCESS_DENIED: u32 = 5;

/// Whether an error shows that the object lacks the owner-only rule.
///
/// That rule gives the owner every right, so a denied open contradicts it as a differing
/// list does.
#[cfg(windows)]
pub(crate) fn lacks_private_rule(error: &AccessError) -> bool {
    match error {
        AccessError::Mismatch { .. } => true,
        AccessError::Dir(DirError::System(cause)) => cause.code() == Some(ACCESS_DENIED),
        _ => false,
    }
}

/// The commands to add to a refusal of an object that lacks the owner-only rule.
#[cfg(windows)]
pub(crate) fn private_remedy(error: &AccessError) -> &'static str {
    if lacks_private_rule(error) {
        SET_PRIVATE
    } else {
        ""
    }
}

/// Hold a directory after a link-free descent in which nobody outside `trusted` can
/// replace the drive root or a directory below it, the last one included.
///
/// The host's installer owns the root of the system drive and is accepted there alone. A
/// caller that admits it everywhere uses `hold_trusted` of the platform layer.
///
/// # Errors
/// Returns the first directory that cannot be opened or that others can replace,
/// with the reason. A path of the wrong form is returned as a whole.
#[cfg(windows)]
pub(crate) fn hold_trusted_directory(
    path: &Path,
    trusted: &[Principal],
) -> Result<Dir, (PathBuf, AccessError)> {
    let spelled = |depth| path.components().take(depth).collect::<PathBuf>();
    let installer = Principal::installer().map_err(|error| (spelled(2), error.into()))?;
    let at_root = [trusted, &[installer]].concat();
    hold_trusted_below(path, &at_root, trusted, Access::Traverse).map_err(|refused| {
        // The layer names the plain form of a verbatim path, while callers compare the place
        // with the path that they passed.
        let place = if refused.path == path {
            refused.path
        } else {
            spelled(refused.path.components().count())
        };
        (place, refused.error)
    })
}

/// Hold a program after judging who can replace it, the drive root or a directory on
/// the way, reached without a link.
///
/// While the value lives, nobody can write, rename or delete the file, so a caller keeps
/// it until the start by path has returned. `trusted` holds for the drive root as well
/// and therefore names the installer for a program on the system drive.
///
/// # Errors
/// The refusals of [`hold_trusted`], and the file itself when it cannot be opened, a
/// writer has it open or others can replace it.
#[cfg(windows)]
pub(crate) fn hold_trusted_file(
    folder: &Path,
    name: &OsStr,
    trusted: &[Principal],
) -> Result<fs::File, RefusedAt> {
    hold_trusted(folder, trusted, Access::Traverse)?
        .hold_file(Path::new(name))
        .map_err(AccessError::from)
        .and_then(|file| {
            verify_only_trusted_can_replace(file.as_handle(), trusted)?;
            Ok(file)
        })
        .map_err(|error| RefusedAt {
            path: folder.join(name),
            error,
        })
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::Path;

    use superloop_cli_common::platform::access::AccessError;
    use superloop_cli_common::platform::dir::DirError;
    use superloop_cli_common::platform::identity::{
        IdentityError, Principal, Role, owner_and_host,
    };
    use superloop_cli_common::platform::process::windows_directory;

    use super::{
        Access, Boundary, RunsRootMatchError, hold_trusted, hold_trusted_directory, parse_registry,
    };
    use crate::allocations::tests::junction;
    use crate::driver_launch::tests::{Profile, private, with_depositor};

    fn registry(rows: &str) -> String {
        format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{rows}]\n"
        )
    }

    fn row(name: &str, rest: &str) -> String {
        format!("{{ name = '{name}', launch = 'work/{name}', {rest} }}")
    }

    fn refusal(rows: &str) -> String {
        let failure = parse_registry(&registry(rows)).expect_err("invalid registry");
        assert_eq!(failure.status(), 2);
        failure.message().to_owned()
    }

    /// A slash is no separator in a verbatim path. The folder before it would be passed
    /// without a judgement if the name were split.
    ///
    /// ´claim:loophome:windows-trusted-descent-judges-every-folder-of-a-verbatim-path´
    /// ´test:unit:windows-trusted-descent-refuses-a-joined-name´
    #[test]
    fn windows_trusted_descent_refuses_a_joined_name() {
        let profile = Profile::new("verbatim");
        profile.directory("open", &with_depositor());
        profile.directory("open/nested", &private());
        let trusted = owner_and_host().expect("host identities");
        let verbatim = |rest: &str| format!(r"\\?\{}{rest}", profile.0.display());
        hold_trusted_directory(Path::new(&verbatim("")), &trusted).expect("private folder");

        let joined = verbatim(r"\open/nested");
        let (place, error) =
            hold_trusted_directory(Path::new(&joined), &trusted).expect_err("joined name");
        assert_eq!(place, Path::new(&joined));
        assert!(
            matches!(error, AccessError::Dir(DirError::NameRefused(_))),
            "{error}"
        );

        // The refused folder keeps the spelling of the caller.
        let nested = verbatim(r"\open\nested");
        let (place, error) =
            hold_trusted_directory(Path::new(&nested), &trusted).expect_err("foreign writer");
        assert_eq!(place, Path::new(&verbatim(r"\open")));
        assert!(
            matches!(error, AccessError::UntrustedReplacer { .. }),
            "{error}"
        );
    }

    /// The installer owns the root of the system drive and the Windows folder, so the place
    /// of the refusal shows that it is admitted to the root alone.
    ///
    /// ´claim:loophome:windows-trusted-descent-admits-the-installer-to-the-drive-root-alone´
    /// ´test:unit:windows-trusted-descent-refuses-the-installer-below-the-root´
    #[test]
    fn windows_trusted_descent_refuses_the_installer_below_the_root() {
        let system = windows_directory().expect("Windows folder");
        let trusted = owner_and_host().expect("host identities");
        let (place, error) =
            hold_trusted_directory(&system, &trusted).expect_err("installer below the root");
        assert_eq!(place, system);
        assert!(
            matches!(error, AccessError::UntrustedReplacer { .. }),
            "{error}"
        );
        // Control: the installer is the only principal that the refusal rests on.
        let installer = Principal::installer().expect("installer");
        let wider = [trusted.as_slice(), &[installer]].concat();
        hold_trusted(&system, &wider, Access::Traverse).expect("admitted installer");
    }

    /// ´claim:loophome:windows-registry-rows-carry-the-declared-boundary-into-their-json´
    /// ´test:unit:windows-registry-rows-carry-the-declared-boundary´
    #[test]
    fn windows_registry_rows_carry_the_declared_boundary() {
        let source = registry(&format!(
            "{}, {}",
            row("beta", "boundary = 'owner'"),
            row(
                "alpha",
                r"boundary = 'entry-service', session = 'S', door_floor = 'enforce', runs_root = 'D:\runs\alpha'"
            )
        ));
        let registry = parse_registry(&source).expect("valid registry");
        let rows = registry.rows(Path::new(r"D:\fixture"));
        assert_eq!(rows[0].boundary, Boundary::Owner);
        assert_eq!(rows[1].boundary, Boundary::EntryService);
        assert_eq!(
            rows[0].to_registry_json(),
            r#"{"boundary":"owner","launch":"D:\\fixture\\work/beta","name":"beta","session":null}"#
        );
        assert_eq!(
            rows[1].to_registry_json_with_runs_root(registry.runs_root("alpha")),
            r#"{"boundary":"entry-service","door_floor":"enforce","launch":"D:\\fixture\\work/alpha","name":"alpha","session":"S","runs_root":"D:\\runs\\alpha"}"#
        );
    }

    /// ´claim:loophome:windows-registry-requires-one-known-boundary-and-refuses-a-uid´
    /// ´test:unit:windows-registry-requires-a-known-boundary´
    #[test]
    fn windows_registry_requires_a_known_boundary() {
        assert_eq!(
            refusal("{ name = 'alpha', launch = 'work' }"),
            "missing boundary for loop: alpha"
        );
        for value in ["'account'", "'Owner'", "'service'", "''", "1"] {
            assert_eq!(
                refusal(&row("alpha", &format!("boundary = {value}"))),
                "malformed boundary for loop alpha: must be owner, lock or entry-service"
            );
        }
        for rest in ["uid = 41001", "boundary = 'owner', uid = 41001"] {
            assert_eq!(refusal(&row("alpha", rest)), "unknown loop row key: uid");
        }
        let alpha = row("alpha", "boundary = 'owner'");
        assert_eq!(
            refusal(&format!("{alpha}, {alpha}")),
            "duplicate loop name: alpha"
        );
    }

    /// The limit is the platform layer's, so a row that passes never lacks a mark for its
    /// name alone.
    ///
    /// ´claim:loophome:windows-registry-refuses-an-entry-service-name-above-the-length-of-a-mark´
    /// ´test:unit:windows-registry-bounds-the-names-of-service-loops´
    #[test]
    fn windows_registry_bounds_the_names_of_service_loops() {
        let (longest, longer) = ("a".repeat(64), "a".repeat(65));
        for (name, boundary) in [(&longest, "entry-service"), (&longer, "owner")] {
            parse_registry(&registry(&row(name, &format!("boundary = '{boundary}'"))))
                .expect("accepted name");
        }
        assert_eq!(
            refusal(&row(&longer, "boundary = 'entry-service'")),
            format!(
                "name-not-representable: a loop with entry-service has a name of at most 64 characters: {longer}"
            )
        );
        let misnamed = |name: &str| {
            matches!(
                Principal::for_role(name, Role::Loop),
                Err(IdentityError::RoleName)
            )
        };
        assert!(!misnamed(&longest) && misnamed(&longer));
    }

    /// ´claim:loophome:windows-registry-refuses-unstorable-names-and-paths-outside-a-drive´
    /// ´test:unit:windows-registry-refuses-redirected-names´
    #[test]
    fn windows_registry_refuses_redirected_names() {
        for name in ["con", "nul", "aux", "prn", "com1", "lpt9"] {
            assert_eq!(
                refusal(&row(name, "boundary = 'owner'")),
                format!("name-not-representable: the name is reserved for a device: {name}")
            );
        }
        for name in ["com0", "console"] {
            parse_registry(&registry(&row(name, "boundary = 'owner'"))).expect("ordinary name");
        }
        for launch in ["work/a:b", r"work\nul", "work/name."] {
            let message = refusal(&format!(
                "{{ name = 'alpha', launch = '{launch}', boundary = 'owner' }}"
            ));
            assert!(
                message.starts_with("invalid launch for loop alpha: name-not-representable: "),
                "{message}"
            );
        }
        for (runs_root, reason) in [
            (r"D:\runs\a:b", "name-not-representable: "),
            (r"D:\runs\con", "name-not-representable: "),
            (r"\\host\share\runs", "the path is not on a drive"),
            (r"\\?\pipe\runs", "the path is not on a drive"),
            (
                r"\\.\pipe\runs",
                "must be an absolute path with no . or .. components",
            ),
        ] {
            let message = refusal(&row(
                "alpha",
                &format!("boundary = 'owner', runs_root = '{runs_root}'"),
            ));
            assert!(
                message.starts_with(&format!("invalid runs_root for loop alpha: {reason}")),
                "{message}"
            );
        }
    }

    /// ´claim:loophome:windows-runs-roots-match-by-directory-and-by-text-when-absent´
    /// ´test:unit:windows-runs-roots-match-by-directory´
    #[test]
    fn windows_runs_roots_match_by_directory() {
        let home = std::env::temp_dir().join(format!("loop-home-runs-{}", std::process::id()));
        let runs = home.join("Runs");
        std::fs::create_dir_all(&runs).expect("runs root");
        std::fs::create_dir(home.join("other")).expect("other root");
        let declared = |name: &str, path: &Path| {
            row(
                name,
                &format!("boundary = 'owner', runs_root = '{}'", path.display()),
            )
        };
        let alpha = declared("alpha", &runs);
        let one = parse_registry(&registry(&alpha)).expect("one row");
        let two = parse_registry(&registry(&format!(
            "{alpha}, {}",
            declared("beta", &home.join("RUNS"))
        )))
        .expect("two rows");
        let absent = home.join("absent");
        let missing = parse_registry(&registry(&declared("alpha", &absent))).expect("absent root");
        let observed = [
            one.matching_runs_root(&home, &home.join("rUNS")),
            one.matching_runs_root(&home, &home.join("other")),
            two.matching_runs_root(&home, &runs),
            missing.matching_runs_root(&home, &absent),
            missing.matching_runs_root(&home, &home.join("ABSENT")),
        ];
        std::fs::remove_dir_all(&home).expect("fixture removal");
        assert_eq!(
            observed,
            [
                Ok("alpha".to_owned()),
                Err(RunsRootMatchError::Missing),
                Err(RunsRootMatchError::Ambiguous),
                Ok("alpha".to_owned()),
                Err(RunsRootMatchError::Missing),
            ]
        );
    }

    /// ´claim:loophome:windows-runs-root-reached-by-a-link-is-ambiguous-against-its-directory´
    /// ´test:unit:windows-incomparable-runs-roots-are-ambiguous´
    #[test]
    fn windows_incomparable_runs_roots_are_ambiguous() {
        let home = std::env::temp_dir().join(format!("loop-home-links-{}", std::process::id()));
        let (runs, link, absent) = (home.join("runs"), home.join("link"), home.join("absent"));
        std::fs::create_dir_all(&runs).expect("runs root");
        junction(&link, &runs);
        let declared = |name: &str, path: &Path| {
            row(
                name,
                &format!("boundary = 'owner', runs_root = '{}'", path.display()),
            )
        };
        let direct = declared("alpha", &runs);
        let linked = declared("beta", &link);
        let both = parse_registry(&registry(&format!("{direct}, {linked}"))).expect("two rows");
        let direct = parse_registry(&registry(&direct)).expect("direct row");
        let linked = parse_registry(&registry(&linked)).expect("linked row");
        let observed = [
            both.matching_runs_root(&home, &runs),
            both.matching_runs_root(&home, &link),
            direct.matching_runs_root(&home, &link),
            linked.matching_runs_root(&home, &runs),
            linked.matching_runs_root(&home, &link),
            linked.matching_runs_root(&home, &absent),
        ];
        std::fs::remove_dir(&link).expect("link removal");
        std::fs::remove_dir_all(&home).expect("fixture removal");
        assert_eq!(
            observed,
            [
                Err(RunsRootMatchError::Ambiguous),
                Err(RunsRootMatchError::Ambiguous),
                Err(RunsRootMatchError::Ambiguous),
                Err(RunsRootMatchError::Ambiguous),
                Ok("beta".to_owned()),
                Err(RunsRootMatchError::Missing),
            ]
        );
    }
}
