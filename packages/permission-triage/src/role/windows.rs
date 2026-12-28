//! Windows siblings of the registry loader, the held roots and the worker role.
//!
//! Access rules replace modes, the identities of a token replace uids, and a pointer file that
//! names a complete generation replaces the exchange of two directories. Every open descends from
//! the drive root without following a link, whereas Linux refuses a link in the last component of
//! the registry path only.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read as _};
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::path::{Component, Path, PathBuf, Prefix};

use loop_home::registry::Boundary;
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, verify_exact, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Role, TokenIdentity, owner_and_host,
};
use superloop_cli_common::platform::validate_component;

use super::{
    CallerRole, MAX_DIRECTORY_LISTING_BYTES, MAX_ENTRY_BYTES, MAX_REGISTRY_ENTRIES, ReadPhase,
    Registry, RegistryEntry, RegistryError, ResolvedLoop, parse_entry, parse_registry,
    registry_filename, registry_value,
};

/// Name of the loop whose row an estate registry must hold. It takes the place of the estate uid:
/// the files of every loop belong to one account, so no owner tells the loops apart.
pub const ESTATE_LOOP_VARIABLE: &str = "PERMISSION_TRIAGE_ESTATE_LOOP";
/// File in a registry directory whose single line names the live generation.
///
/// A publisher completes a generation, replaces this file last and removes the earlier generation
/// afterwards. A directory without the file holds its rows directly.
pub const GENERATION_POINTER: &str = "generation";
/// Directory in a registry directory that holds the generations.
pub const GENERATIONS_DIRECTORY: &str = "generations";
/// Lock file that stands for a lock on the directory that holds it.
///
/// Windows cannot lock a directory. The assembler takes the file exclusively beside the registry
/// directory, and shared in the owner's configuration directory. Whoever changes an allocation
/// takes the latter exclusively, then [`ALLOCATIONS_LOCK`].
pub const DIRECTORY_LOCK: &str = ".directory.lock";
/// Lock file beside the allocation ledger that stands for a lock on the ledger. A lock on the
/// ledger itself would keep its readers out.
pub const ALLOCATIONS_LOCK: &str = ".allocations.lock";
const MAX_POINTER_BYTES: u64 = 256;

/// A registry, root or identity refusal that only this host produces.
#[derive(Debug)]
#[non_exhaustive]
pub enum HostRefusal {
    /// A row or setting names a uid.
    UidKey(&'static str),
    /// A path is not a plain path on a local drive.
    PathForm(PathBuf),
    /// A path is or can be another spelling of a directory, so a comparison would miss an overlap.
    Alias(PathBuf),
    /// An object is a link, has the wrong kind or lies on unsupported storage.
    Object {
        /// Path as configured.
        path: PathBuf,
        /// Refusal of the held-directory layer.
        source: DirError,
    },
    /// The access rule of an object is not the required one.
    AccessRule {
        /// Path as configured.
        path: PathBuf,
        /// Difference, in roles.
        source: AccessError,
    },
    /// A worker's run root belongs to another account.
    RunRootOwner(PathBuf),
    /// The identities of the calling process could not be read.
    Identity(IdentityError),
    /// The estate loop is not a registrable loop name.
    InvalidEstateLoop,
    /// A registry that others can read was selected without a declared estate loop.
    UndeclaredEstateLoop(PathBuf),
    /// The registry does not hold exactly one row of the declared estate loop.
    EstateLoopMismatch {
        /// Declared loop name.
        declared: String,
        /// Number of rows with that name.
        matches: usize,
    },
    /// The generation pointer is not one line that names a directory.
    PointerForm(PathBuf),
    /// The generation pointer names a generation that does not exist.
    GenerationAbsent(PathBuf),
}

/// The rule that [`HostRefusal::PathForm`] states about a path.
const PLAIN_PATH_RULE: &str =
    "is not a plain path on a local drive: shares, devices, streams and dot components are refused";
/// The rule that [`HostRefusal::Alias`] states about a path.
const LONG_PATH_RULE: &str =
    "is or can be an alias, such as a short 8.3 name, which hides an overlap: use the long path";

impl HostRefusal {
    /// The refusal without the path that it judges, for output that never quotes a setting.
    pub(crate) fn without_path(&self) -> Option<String> {
        match self {
            Self::PathForm(_) => Some(format!("a configured path {PLAIN_PATH_RULE}")),
            Self::Alias(_) => Some(format!("a configured path {LONG_PATH_RULE}")),
            _ => None,
        }
    }
}

impl fmt::Display for HostRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UidKey(key) => {
                write!(
                    formatter,
                    "host-unsupported: {key} requires numeric user identities"
                )
            }
            Self::PathForm(path) => {
                write!(formatter, "path {} {PLAIN_PATH_RULE}", path.display())
            }
            Self::Alias(path) => {
                write!(formatter, "path {} {LONG_PATH_RULE}", path.display())
            }
            Self::Object { path, source } => {
                write!(formatter, "{}: {}", path.display(), reason(source))
            }
            Self::AccessRule { path, source } => {
                write!(formatter, "{}: {}", path.display(), reason(source))
            }
            Self::RunRootOwner(path) => write!(
                formatter,
                "run root {} does not belong to the calling account",
                path.display()
            ),
            Self::Identity(error) => {
                write!(formatter, "caller identity failed: {}", reason(error))
            }
            Self::InvalidEstateLoop => {
                write!(formatter, "{ESTATE_LOOP_VARIABLE} must be a loop name")
            }
            Self::UndeclaredEstateLoop(path) => write!(
                formatter,
                "loop registry is not a private directory: estate registry {} has no declared estate loop",
                path.display()
            ),
            Self::EstateLoopMismatch { declared, matches } => write!(
                formatter,
                "estate registry has {matches} parsed entries with LOOP_NAME={declared}; expected exactly one"
            ),
            Self::PointerForm(path) => write!(
                formatter,
                "generation pointer {} is not one generation name",
                path.display()
            ),
            Self::GenerationAbsent(path) => write!(
                formatter,
                "loop registry generation {} does not exist",
                path.display()
            ),
        }
    }
}

impl Error for HostRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Object { source, .. } => Some(source),
            Self::AccessRule { source, .. } => Some(source),
            Self::Identity(error) => Some(error),
            _ => None,
        }
    }
}

impl From<HostRefusal> for RegistryError {
    fn from(refusal: HostRefusal) -> Self {
        Self::Host(refusal)
    }
}

impl From<IdentityError> for RegistryError {
    fn from(error: IdentityError) -> Self {
        HostRefusal::Identity(error).into()
    }
}

/// The error with the host's reason, which its own text leaves to the source.
pub fn reason(error: &dyn Error) -> String {
    error
        .source()
        .map_or_else(|| error.to_string(), |cause| format!("{error}: {cause}"))
}

/// Carry a held-directory failure in the shared error variants, with the kind that callers test.
pub fn io_error(error: &DirError) -> io::Error {
    let kind = match error {
        DirError::NotFound => io::ErrorKind::NotFound,
        DirError::Busy => io::ErrorKind::ResourceBusy,
        DirError::System(failure) => failure.code().map_or(io::ErrorKind::Other, |code| {
            io::Error::from_raw_os_error(code.cast_signed()).kind()
        }),
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, reason(error))
}

/// Separate a lasting refusal of the object from a failure that a later attempt can overcome.
fn refused(
    path: &Path,
    error: DirError,
    failure: impl FnOnce(io::Error) -> RegistryError,
) -> RegistryError {
    match error {
        DirError::NotFound | DirError::Busy | DirError::System(_) => failure(io_error(&error)),
        source => HostRefusal::Object {
            path: path.to_path_buf(),
            source,
        }
        .into(),
    }
}

fn checked(path: &Path, result: Result<(), AccessError>) -> Result<(), RegistryError> {
    result.map_err(|source| {
        HostRefusal::AccessRule {
            path: path.to_path_buf(),
            source,
        }
        .into()
    })
}

/// The drive root and plain names of a path, without a verbatim prefix and with one separator.
///
/// A share, a device, a drive-relative path, a parent component and a name that Windows would
/// redirect to a stream or a device have no such form.
#[must_use]
pub fn local_path(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return None;
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return None;
    };
    if components.next() != Some(Component::RootDir) {
        return None;
    }
    let drive = char::from(letter.to_ascii_uppercase());
    let mut local = PathBuf::from(format!("{drive}:\\"));
    for component in components {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => local.push(validate_component(name).ok()?),
            _ => return None,
        }
    }
    Some(local)
}

/// The [`local_path`] of a path that also spells no `.` component.
fn dotless_path(path: &Path) -> Option<PathBuf> {
    let dotted = path
        .to_str()?
        .split(['/', '\\'])
        .any(|component| component == ".");
    if dotted { None } else { local_path(path) }
}

/// The one checkout, home or rubric path form of a registry row.
pub(super) fn absolute_path(value: &str) -> Option<PathBuf> {
    dotless_path(Path::new(value))
}

/// A registered state root in its plain form, or as written when it has none. The open refuses the
/// latter.
pub(super) fn registered_root(value: &str) -> PathBuf {
    absolute_path(value).unwrap_or_else(|| PathBuf::from(value))
}

/// The working directory of a request, in the form of the registered paths. A possible alias has
/// none, because it could hide a nested checkout.
pub(super) fn normalized_request_cwd(cwd: &str) -> Option<PathBuf> {
    local_path(Path::new(cwd)).filter(|path| !path.iter().any(is_short_name))
}

/// Whether a name has the form of the short 8.3 names that Windows generates.
///
/// A long name can have the same form. It counts as short, because its spelling does not tell.
fn is_short_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    let (stem, extension) = name.split_once('.').unwrap_or((&name, ""));
    stem.chars().count() <= 8
        && extension.chars().count() <= 3
        && stem.rsplit_once('~').is_some_and(|(_, number)| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Require a path whose spelling an overlap check can compare: a plain local one without a name
/// that can be a short one.
fn require_comparable(path: &Path) -> Result<(), HostRefusal> {
    let local = dotless_path(path).ok_or_else(|| HostRefusal::PathForm(path.to_path_buf()))?;
    if local.iter().any(is_short_name) {
        return Err(HostRefusal::Alias(path.to_path_buf()));
    }
    Ok(())
}

/// Whether a transcript path has the directory that holds in-session subagents, with either
/// separator and in any letter case.
pub(super) fn names_subagent(path: &str) -> bool {
    path.replace('\\', "/")
        .to_ascii_lowercase()
        .contains("/subagents/")
}

/// Compare the leading components of `path` with all of `root`. A verbatim prefix names the same
/// drive as a plain one.
fn leads_to(path: &Path, root: &Path, same: impl Fn(&OsStr, &OsStr) -> bool) -> bool {
    let drive = |component: &Component<'_>| match component {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                Some(letter.to_ascii_uppercase())
            }
            _ => None,
        },
        _ => None,
    };
    let mut names = path.components();
    root.components().all(|expected| {
        names.next().is_some_and(|found| match (expected, found) {
            (Component::Normal(expected), Component::Normal(found)) => same(expected, found),
            (expected, found) => {
                expected == found
                    || (drive(&expected).is_some() && drive(&expected) == drive(&found))
            }
        })
    })
}

/// Whether `path` certainly is `root` or lies below it.
///
/// Only the letter case of ASCII names is ignored. The volume decides about other letters, so
/// their exact spelling is required, and a miss here withholds a role.
#[must_use]
pub fn is_beneath(path: &Path, root: &Path) -> bool {
    leads_to(path, root, |left, right| left.eq_ignore_ascii_case(right))
}

/// Whether `path` can be `root` or lie below it, for checks that refuse an overlap.
///
/// Names that agree after a full upper-case mapping count as one, also where the volume might keep
/// them apart. Aliases are not recognized here: deployment validation refuses paths that can be a
/// short name, and the open of a state root refuses a path that is not the directory's own.
#[must_use]
pub fn may_be_beneath(path: &Path, root: &Path) -> bool {
    let folded = |name: &OsStr| name.to_string_lossy().to_uppercase();
    leads_to(path, root, |left, right| folded(left) == folded(right))
}

/// A loop name is additionally one component that Windows stores under its own name: the shared
/// grammar admits dots and colons, which would name a position or a stream.
pub(super) fn registry_name(value: &str) -> bool {
    registry_value(value) && validate_component(OsStr::new(value)).is_ok()
}

/// The workers of a row, separated by commas. Every worker names a run directory and yields a
/// marker; a repeated or unrepresentable name refuses the row.
pub(super) fn worker_names(loop_name: &str, value: &str) -> Option<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    for name in value.split(',') {
        if !registry_name(name)
            || names.iter().any(|earlier| earlier == name)
            || Principal::for_role(loop_name, Role::Run(name)).is_err()
        {
            return None;
        }
        names.push(name.to_owned());
    }
    Some(names)
}

/// The identities of a token that can be a worker's marker.
pub(super) fn marks(identity: TokenIdentity) -> Vec<Principal> {
    let TokenIdentity {
        user: _,
        container,
        groups,
    } = identity;
    container.into_iter().chain(groups).collect()
}

/// Recognize a worker by the marker of its run.
///
/// `None` leaves the decision to the checkout rule. That rule never decides for a confined caller:
/// one without exactly one registered marker is unknown, and so are a caller that carries only the
/// marker shared by a loop's workers and every caller while a marker cannot be derived.
pub fn worker_role(registry: &Registry, identity: TokenIdentity) -> Option<CallerRole> {
    let mut confined = identity.container.is_some();
    let marks = marks(identity);
    let mut held = Vec::new();
    for entry in &registry.entries {
        let (Ok(workers), Ok(shared)) = (entry.held_workers(&marks), entry.is_shared(&marks))
        else {
            return Some(CallerRole::Unknown);
        };
        confined |= shared;
        held.extend(workers.into_iter().map(|_worker| entry));
    }
    match held.as_slice() {
        [] if confined => Some(CallerRole::Unknown),
        [] => None,
        [entry] => Some(CallerRole::OrchestratorSubagent(ResolvedLoop {
            entry: (*entry).clone(),
            stale_session: false,
            worker: true,
        })),
        _ => Some(CallerRole::Unknown),
    }
}

impl RegistryEntry {
    /// Declared separation of the loop's entered processes.
    ///
    /// Deployment metadata only: a loop could assert it by editing its own entry, so no resolution
    /// rule reads this field.
    #[must_use]
    pub const fn boundary(&self) -> Option<Boundary> {
        self.boundary
    }

    /// Require that every path of this row can be compared with other paths.
    pub(super) fn require_comparable_paths(&self) -> Result<(), HostRefusal> {
        [
            Some(self.checkout()),
            self.state_root(),
            self.home(),
            self.orchestrator_rubric(),
        ]
        .into_iter()
        .flatten()
        .try_for_each(require_comparable)
    }

    /// Worker names copied from the allocations ledger into the deployment snapshot.
    #[must_use]
    pub fn workers(&self) -> &[String] {
        &self.workers
    }

    /// Run directory beneath this loop's registered home of the worker whose marker the caller
    /// carries. A caller with several markers of the loop has none.
    #[must_use]
    pub fn worker_run_root(&self, identity: TokenIdentity) -> Option<PathBuf> {
        let held = self.held_workers(&marks(identity)).ok()?;
        let [worker] = held.as_slice() else {
            return None;
        };
        self.home().map(|home| home.join("runs").join(worker))
    }

    fn held_workers(&self, marks: &[Principal]) -> Result<Vec<&str>, IdentityError> {
        let mut held = Vec::new();
        for worker in &self.workers {
            if marks.contains(&Principal::for_role(&self.name, Role::Run(worker))?) {
                held.push(worker.as_str());
            }
        }
        Ok(held)
    }

    /// Whether the marker that all workers of this loop share is among `marks`.
    fn is_shared(&self, marks: &[Principal]) -> Result<bool, IdentityError> {
        Ok(!self.workers.is_empty()
            && marks.contains(&Principal::for_role(&self.name, Role::Workers)?))
    }
}

impl Registry {
    /// Require that every registered and supplied path can be compared before an overlap is judged.
    pub(super) fn require_comparable_paths(
        &self,
        sources: &[&Path],
        registry_directory: Option<&Path>,
    ) -> Result<(), RegistryError> {
        for entry in &self.entries {
            entry
                .require_comparable_paths()
                .map_err(|refusal| RegistryError::DeploymentEntry {
                    entry: entry.name().to_owned(),
                    detail: refusal.to_string(),
                })?;
        }
        for path in sources.iter().copied().chain(registry_directory) {
            require_comparable(path)?;
        }
        Ok(())
    }

    /// Check what takes the place of the uid rules: the declared boundary, names that stay distinct
    /// as directories, and a deployment identity that is none of the workers.
    pub(super) fn validate_host_identity(
        &self,
        index: usize,
        entry: &RegistryEntry,
        deployment: &[Principal],
    ) -> Result<(), RegistryError> {
        let refuse = |detail: String| RegistryError::DeploymentEntry {
            entry: entry.name().to_owned(),
            detail,
        };
        if let Some(peer) = self
            .entries
            .iter()
            .take(index)
            .find(|peer| peer.name().eq_ignore_ascii_case(entry.name()))
        {
            return Err(refuse(format!(
                "LOOP_NAME names the same loop as registered LOOP_NAME of {}",
                peer.name()
            )));
        }
        match entry.boundary() {
            None => {
                return Err(refuse(
                    "LOOP_BOUNDARY is required by a deployable registration".to_owned(),
                ));
            }
            Some(Boundary::Owner) => {}
            // A lock claims no identity, but closes the home while nobody has entered it.
            Some(Boundary::Lock) => {
                // The layout rules keep roots and rubrics out of a home only when a row names it.
                if entry.home().is_none() {
                    return Err(refuse(
                        "LOOP_BOUNDARY=lock requires LOOP_HOME, the area that the lock closes"
                            .to_owned(),
                    ));
                }
                if !entry.workers().is_empty() {
                    return Err(refuse(
                        "host-unsupported: LOOP_WORKERS with LOOP_BOUNDARY=lock requires run directories outside the lock"
                            .to_owned(),
                    ));
                }
            }
            // A row must not claim a separation that this host cannot prove. That the loop's mark
            // can be named does not show that an entry service issues it.
            Some(Boundary::EntryService) => {
                return Err(refuse(
                    "identity-strength-insufficient: LOOP_BOUNDARY=entry-service requires proof that an entry service issues the loop's mark"
                        .to_owned(),
                ));
            }
        }
        let held = entry
            .held_workers(deployment)
            .and_then(|held| Ok(!held.is_empty() || entry.is_shared(deployment)?))
            .map_err(|error| refuse(reason(&error)))?;
        if held {
            return Err(refuse(
                "LOOP_WORKERS contains the deployment identity".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Read the identities of the calling process from its token.
///
/// # Errors
///
/// Returns the host's error if the token cannot be read.
pub fn effective_uid() -> Result<TokenIdentity, RegistryError> {
    Ok(TokenIdentity::current()?)
}

/// Load a private registry. A declared estate uid is refused, because this host has no uids;
/// [`load_registry_with_estate_loop`] takes the estate's declaration by role.
///
/// # Errors
///
/// Returns [`RegistryError`] for any uid value or a registry that cannot be read safely.
pub fn load_registry_with_estate_uid(
    value: Option<OsString>,
    estate_uid_value: Option<OsString>,
) -> Result<Option<Registry>, RegistryError> {
    estate_uid_value.map_or(Ok(()), |_uid| {
        Err(HostRefusal::UidKey(super::ESTATE_UID_VARIABLE))
    })?;
    load_registry_with_estate_loop(value, None)
}

/// Load a private registry, or an estate registry when the instance declares its loop.
///
/// # Errors
///
/// Returns [`RegistryError`] for an invalid loop name or a registry that cannot be read safely.
pub fn load_registry_with_estate_loop(
    value: Option<OsString>,
    estate_loop_value: Option<OsString>,
) -> Result<Option<Registry>, RegistryError> {
    let declared = estate_loop_value
        .map(|value| {
            value
                .into_string()
                .ok()
                .filter(|name| registry_name(name))
                .ok_or(HostRefusal::InvalidEstateLoop)
        })
        .transpose()?;
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let path = value
        .into_string()
        .map(PathBuf::from)
        .map_err(|_value| RegistryError::PathEncoding)?;
    load_with_listing_hook(&path, declared.as_deref(), &mut |_| {}).map(Some)
}

/// Read a registry up to three times while its generation changes.
fn load_with_listing_hook(
    path: &Path,
    declared: Option<&str>,
    on_phase: &mut impl FnMut(ReadPhase),
) -> Result<Registry, RegistryError> {
    if !path.is_absolute() {
        return Err(RegistryError::PathNotAbsolute(path.to_path_buf()));
    }
    let path = dotless_path(path).ok_or_else(|| HostRefusal::PathForm(path.to_path_buf()))?;
    for _attempt in 0..3 {
        match load_once(&path, declared, on_phase) {
            Err(
                RegistryError::DirectoryRead(_)
                | RegistryError::EntryRead(_)
                | RegistryError::GenerationChanged
                | RegistryError::IncompleteGeneration,
            ) => {}
            result => return result,
        }
    }
    Err(RegistryError::GenerationChanged)
}

/// The access rule that a registry directory selects for itself and everything in it.
enum Form {
    /// Readable by the owner alone.
    Private(AccessPolicy),
    /// Readable by others, replaceable by the trusted identities only.
    Estate([Principal; 3]),
}

impl Form {
    fn verify(&self, path: &Path, object: BorrowedHandle<'_>) -> Result<(), RegistryError> {
        checked(
            path,
            match self {
                Self::Private(policy) => verify_exact(object, policy),
                Self::Estate(trusted) => verify_only_trusted_can_replace(object, trusted),
            },
        )
    }
}

/// Read one complete generation. The held directories keep their names, so a changed pointer is the
/// only sign of a new generation.
fn load_once(
    path: &Path,
    declared: Option<&str>,
    on_phase: &mut impl FnMut(ReadPhase),
) -> Result<Registry, RegistryError> {
    let (directory, form) = open_registry(path, declared)?;
    let pointer = read_pointer(&directory, path, &form)?;
    let generation = pointer
        .as_deref()
        .map(|name| open_generation(&directory, path, name, &form))
        .transpose()?;
    let (rows, rows_path) = generation
        .as_ref()
        .map_or((&directory, path), |(rows, rows_path)| {
            (rows, rows_path.as_path())
        });
    on_phase(ReadPhase::BeforeListing);
    let mut names = rows
        .read_dir()
        .map_err(|error| RegistryError::DirectoryRead(io_error(&error)))?
        .into_iter()
        .map(|entry| entry.name)
        .collect::<Vec<_>>();
    if names.len() > MAX_REGISTRY_ENTRIES
        || names.iter().map(|name| name.len() + 1).sum::<usize>() > MAX_DIRECTORY_LISTING_BYTES
    {
        return Err(RegistryError::TooLarge);
    }
    names.sort();
    on_phase(ReadPhase::AfterListing);
    let mut texts = BTreeMap::new();
    for name in names {
        let Some(name) = name.to_str().filter(|name| registry_filename(name)) else {
            continue;
        };
        let bytes = read_bounded(rows, name, rows_path, &form, MAX_ENTRY_BYTES)
            .map_err(|(path, error)| refused(&path, error, RegistryError::EntryRead))??;
        require_complete_row(&bytes)?;
        texts.insert(name.to_owned(), bytes);
    }
    if read_pointer(&directory, path, &form)? != pointer {
        return Err(RegistryError::GenerationChanged);
    }
    let registry = distinct_registry(&texts)?;
    if let (Form::Estate(_), Some(declared)) = (&form, declared) {
        let matches = registry
            .entries()
            .iter()
            .filter(|entry| entry.name() == declared)
            .count();
        if matches != 1 {
            return Err(HostRefusal::EstateLoopMismatch {
                declared: declared.to_owned(),
                matches,
            }
            .into());
        }
    }
    Ok(registry)
}

/// Build a registry from the files of a planned generation, under the rules that a reader applies to
/// the same files on disk. Files that are no rows are passed over.
///
/// # Errors
///
/// Refuses a row that is too large, incomplete or keyed by a uid, and two rows of one loop.
pub fn registry_from_rows(files: &[(OsString, Vec<u8>)]) -> Result<Registry, RegistryError> {
    let mut texts = BTreeMap::new();
    for (name, bytes) in files {
        let Some(name) = name.to_str().filter(|name| registry_filename(name)) else {
            continue;
        };
        if bytes.len() as u64 > MAX_ENTRY_BYTES {
            return Err(RegistryError::TooLarge);
        }
        require_complete_row(bytes)?;
        texts.insert(name.to_owned(), bytes.clone());
    }
    distinct_registry(&texts)
}

fn require_complete_row(bytes: &[u8]) -> Result<(), RegistryError> {
    if let Some(key) = ["LOOP_UID", "LOOP_WORKER_UIDS"]
        .into_iter()
        .find(|key| names_key(bytes, key))
    {
        return Err(HostRefusal::UidKey(key).into());
    }
    parse_entry(bytes)
        .map(drop)
        .ok_or(RegistryError::IncompleteGeneration)
}

/// Rows whose names differ in letter case alone would share their directories.
fn distinct_registry(texts: &BTreeMap<String, Vec<u8>>) -> Result<Registry, RegistryError> {
    let listing = texts
        .keys()
        .fold(String::new(), |listing, name| listing + name + "\n");
    let registry = parse_registry(listing.as_bytes(), texts);
    let mut names = BTreeSet::new();
    if !registry
        .entries()
        .iter()
        .all(|entry| names.insert(entry.name().to_ascii_lowercase()))
    {
        return Err(RegistryError::IncompleteGeneration);
    }
    Ok(registry)
}

fn names_key(row: &[u8], key: &str) -> bool {
    row.split(|byte| *byte == b'\n').any(|line| {
        line.strip_prefix(key.as_bytes())
            .is_some_and(|rest| rest.starts_with(b"="))
    })
}

/// Hold the registry directory and decide its form from its own access rule.
fn open_registry(path: &Path, declared: Option<&str>) -> Result<(Dir, Form), RegistryError> {
    let directory = Dir::open_root_with(path, Access::Read)
        .map_err(|error| refused(path, error, RegistryError::DirectoryMetadata))?;
    let private = AccessPolicy::owner_only(Principal::current()?);
    let mismatch = match verify_exact(directory.as_handle(), &private) {
        Ok(()) => return Ok((directory, Form::Private(private))),
        Err(AccessError::Mismatch { .. }) => HostRefusal::UndeclaredEstateLoop(path.to_path_buf()),
        Err(source) => HostRefusal::AccessRule {
            path: path.to_path_buf(),
            source,
        },
    };
    if declared.is_none() || matches!(mismatch, HostRefusal::AccessRule { .. }) {
        return Err(mismatch.into());
    }
    let trusted = owner_and_host()?;
    // The held registry keeps the names above it in place during this descent.
    verify_ancestors(path, &trusted)?;
    let form = Form::Estate(trusted);
    form.verify(path, directory.as_handle())?;
    Ok((directory, form))
}

/// Require that only trusted identities can replace a directory above the estate registry.
///
/// The host's installer owns the root of the system drive. It is trusted there and nowhere below,
/// so `hold_trusted`, which knows one set for every directory, would accept more.
fn verify_ancestors(path: &Path, trusted: &[Principal; 3]) -> Result<(), RegistryError> {
    let root_owners = [trusted.as_slice(), &[Principal::installer()?]].concat();
    for ancestor in path.ancestors().skip(1) {
        let (opened, trusted) = if ancestor.parent().is_none() {
            (Dir::open_drive_root(ancestor), root_owners.as_slice())
        } else {
            (
                Dir::open_root_with(ancestor, Access::Traverse),
                trusted.as_slice(),
            )
        };
        let directory = opened.map_err(|error| {
            refused(ancestor, error, |source| {
                RegistryError::EstateComponentRead {
                    path: ancestor.to_path_buf(),
                    source,
                }
            })
        })?;
        checked(
            ancestor,
            verify_only_trusted_can_replace(directory.as_handle(), trusted),
        )?;
    }
    Ok(())
}

/// Read one file of the registry through its held directory, after its access rule is verified.
///
/// The outer error is the failed open or read, the inner one a refusal of the opened file.
#[allow(clippy::type_complexity)] // The two layers keep absence apart from every refusal.
fn read_bounded(
    directory: &Dir,
    name: &str,
    parent: &Path,
    form: &Form,
    limit: u64,
) -> Result<Result<Vec<u8>, RegistryError>, (PathBuf, DirError)> {
    let path = parent.join(name);
    let file = match directory.open_file(Path::new(name), Access::Read) {
        Ok(file) => file,
        Err(error) => return Err((path, error)),
    };
    if let Err(refusal) = form.verify(&path, file.as_handle()) {
        return Ok(Err(refusal));
    }
    let mut bytes = Vec::new();
    Ok(match file.take(limit + 1).read_to_end(&mut bytes) {
        Err(error) => Err(RegistryError::EntryRead(error)),
        Ok(_) if bytes.len() as u64 > limit => Err(RegistryError::TooLarge),
        Ok(_) => Ok(bytes),
    })
}

/// Read the name of the live generation, or `None` for a directory that holds its rows directly.
fn read_pointer(
    directory: &Dir,
    path: &Path,
    form: &Form,
) -> Result<Option<String>, RegistryError> {
    let bytes = match read_bounded(directory, GENERATION_POINTER, path, form, MAX_POINTER_BYTES) {
        Err((_, DirError::NotFound)) => return Ok(None),
        Err((path, error)) => return Err(refused(&path, error, RegistryError::EntryRead)),
        Ok(read) => read?,
    };
    String::from_utf8(bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n').map(str::to_owned))
        .filter(|name| registry_name(name))
        .map(Some)
        .ok_or_else(|| HostRefusal::PointerForm(path.join(GENERATION_POINTER)).into())
}

/// Hold the generation that the pointer names. An absent one is an error and never a reason to read
/// the rows beside the pointer, unless the pointer moved on meanwhile.
fn open_generation(
    directory: &Dir,
    path: &Path,
    name: &str,
    form: &Form,
) -> Result<(Dir, PathBuf), RegistryError> {
    let parent_path = path.join(GENERATIONS_DIRECTORY);
    let generation_path = parent_path.join(name);
    let held = directory
        .open_dir(Path::new(GENERATIONS_DIRECTORY), Access::Traverse)
        .and_then(|parent| {
            let generation = parent.open_dir(Path::new(name), Access::Read)?;
            Ok((parent, generation))
        });
    match held {
        Ok((parent, generation)) => {
            form.verify(&parent_path, parent.as_handle())?;
            form.verify(&generation_path, generation.as_handle())?;
            Ok((generation, generation_path))
        }
        Err(DirError::NotFound) => {
            if read_pointer(directory, path, form)?.as_deref() == Some(name) {
                Err(HostRefusal::GenerationAbsent(generation_path).into())
            } else {
                Err(RegistryError::GenerationChanged)
            }
        }
        Err(error) => Err(refused(
            &generation_path,
            error,
            RegistryError::DirectoryRead,
        )),
    }
}

/// Hold a directory at a plain local path with the named rights, without following a link.
///
/// # Errors
///
/// Rejects paths without a plain local form, missing directories and links.
pub fn open_plain_root(path: &Path, access: Access) -> Result<Dir, RegistryError> {
    let local = dotless_path(path).ok_or_else(|| HostRefusal::PathForm(path.to_path_buf()))?;
    Dir::open_root_with(&local, access)
        .map_err(|error| refused(path, error, RegistryError::DirectoryMetadata))
}

fn open_private_root(path: &Path, access: Access) -> Result<Dir, RegistryError> {
    let directory = open_plain_root(path, access)?;
    let policy = AccessPolicy::owner_only(Principal::current()?);
    checked(path, verify_exact(directory.as_handle(), &policy))?;
    require_own_path(&directory, path)?;
    Ok(directory)
}

/// Require that `path` spells the host's own path of the held directory, in any letter case.
///
/// A short name can have any form and a drive letter can stand for a directory, so the spelling
/// alone does not tell an alias.
///
/// # Errors
///
/// Rejects an alias and a directory whose path the host does not report.
pub fn require_own_path(directory: &Dir, path: &Path) -> Result<(), RegistryError> {
    let current = directory
        .current_path()
        .map_err(|error| refused(path, error, RegistryError::DirectoryMetadata))?;
    if !(may_be_beneath(path, &current) && may_be_beneath(&current, path)) {
        return Err(HostRefusal::Alias(path.to_path_buf()).into());
    }
    Ok(())
}

/// Open an existing state root that is accessible to its owner alone, without following a link.
///
/// # Errors
///
/// Rejects paths without a plain local form, aliases, missing directories, links and any other
/// access rule.
pub fn open_state_root(path: &Path) -> Result<Dir, RegistryError> {
    open_private_root(path, Access::Write)
}

/// Open a state root for reading alone. The access rule is the one that writing requires.
pub fn open_state_root_for_review(path: &Path) -> Result<Dir, RegistryError> {
    open_private_root(path, Access::Read)
}

/// Open an existing run root that others may read, without following a link.
///
/// # Errors
///
/// Rejects paths without a plain local form, missing directories, links, a foreign owner, and a
/// rule that lets anyone replace the directory except its account, the host identities and the
/// caller's own container.
pub fn open_public_root(path: &Path, identity: TokenIdentity) -> Result<Dir, RegistryError> {
    let directory = open_plain_root(path, Access::Traverse)?;
    if Principal::owner_of(directory.as_handle())? != identity.user {
        return Err(HostRefusal::RunRootOwner(path.to_path_buf()).into());
    }
    let trusted = [
        identity.user,
        Principal::system()?,
        Principal::administrators()?,
    ]
    .into_iter()
    .chain(identity.container)
    .collect::<Vec<_>>();
    checked(
        path,
        verify_only_trusted_can_replace(directory.as_handle(), &trusted),
    )?;
    Ok(directory)
}

/// Open a directory for reading with the same link-free descent that registered roots use.
pub fn open_directory_no_follow(path: &Path) -> Result<Dir, RegistryError> {
    open_plain_root(path, Access::Read)
}

#[cfg(test)]
pub mod tests;
