//! Start of a worker under a container identity.
//!
//! The worker runs with an `AppContainer` token inside a kill unit. It reaches
//! what the owner can reach and the profile was granted, plus the system folders
//! that every container reads. Paths are not rewritten. The container protects
//! nothing from the owner's account.
//!
//! The worker gets a windowless console of its own and not the caller's, where it
//! could read the owner's keystrokes. Whether a container can attach to the owner's
//! console by process identifier is unmeasured.

use std::ffi::OsStr;
use std::io;
use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, WinCapabilityInternetClientSid,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;

use super::SystemError;
use super::access::{AccessEntry, AccessError, Grant, Reach, Rights, grant, revoke};
use super::dir::{Access, Dir, open_object};
use super::ffi::{Sid, detail, wide};
use super::identity::{
    IdentityError, PROFILE_NAME_MAX, Principal, Role, Strength, container_sid, profile_name,
    strength, take_container_sid,
};
use super::lock::{FileLock, LockError, LockMode};
use super::unit::{END_LIMIT, ENDED_EXIT_CODE, StartRecord, Unit, UnitError, spawn_with};

/// Folder below the user's root, and the file in it, whose lock orders the changes
/// that confined starts and ends make to access lists.
const GRANT_LOCK_FOLDER: &str = r".local\state\superloop";
const GRANT_LOCK: &str = "grants.lock";

/// Time that a start or an end waits for the changes of others.
const GRANT_LOCK_LIMIT: Duration = Duration::from_secs(30);

/// Why a worker was not started confined. No unconfined start replaces it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfineError {
    #[error("profile-unavailable: {0}")]
    ProfileUnavailable(String),
    /// The profile is not that of a [`Role::Run`]. Entries that one worker leaves
    /// behind would open paths to the next and refuse its grants.
    #[error("host-unsupported: a confined start requires the profile of a single run, not {0:?}")]
    ProfileShared(String),
    /// A path does not exist, is reached through a link, takes no entry, or already
    /// carries an equal one.
    #[error("grant-refused: {path:?}")]
    GrantRefused {
        path: PathBuf,
        #[source]
        source: AccessError,
    },
    /// The grant names [`Rights::Full`]. A worker that can change the rule adds
    /// entries that no withdrawal removes.
    #[error("grant-refused: {0:?} with the right to change its rule")]
    GrantExcessive(PathBuf),
    /// Grants were not shown to be withdrawn. Each named path can remain open to the
    /// profile until its entry is removed. `cause` is the failure that came before the
    /// withdrawal, if there was one.
    #[error("grant-not-withdrawn: {}", stayed_text(stayed, cause.as_deref()))]
    GrantStayed {
        stayed: Vec<StayedGrant>,
        cause: Option<Box<Self>>,
    },
    /// The changes of other starts and ends could not be excluded. No grant was
    /// placed.
    #[error("grant-refused: changes to access lists are not serialized: {0}")]
    Unserialized(#[source] LockError),
    /// The requested form has no measurement on this host.
    #[error("unmeasured-combination: {0}")]
    Unmeasured(String),
    /// The calling process itself runs in a container. Only the owner's token
    /// starts workers.
    #[error("identity-strength-insufficient: a confined start requires the owner's token")]
    StarterConfined,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Unit(#[from] UnitError),
    #[error(transparent)]
    System(#[from] SystemError),
}

/// A granted path whose entry may still be present.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StayedGrant {
    pub path: PathBuf,
    /// Why the withdrawal failed.
    pub reason: String,
}

fn stayed_text(stayed: &[StayedGrant], cause: Option<&ConfineError>) -> String {
    let paths = stayed
        .iter()
        .map(|grant| format!("{} ({})", grant.path.display(), grant.reason))
        .collect::<Vec<_>>()
        .join(", ");
    cause.map_or_else(
        || paths.clone(),
        |cause| format!("{paths}, after: {}", detail(cause)),
    )
}

/// Network form of the worker.
///
/// In every form the host blocks connections to its loopback address, so a proxy on
/// 127.0.0.1 is out of reach. The exemption that Windows offers changes the system
/// and is not used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Network {
    /// No network capability.
    None,
    /// No network capability; one named channel leads to the loop's proxy. The
    /// start refuses this form as unmeasured until a container is shown to reach
    /// the channel.
    ViaChannel(String),
    /// The capability for outgoing internet connections. Private networks stay
    /// closed, because they take a capability of their own.
    Open,
}

/// One path that the profile receives access to for the unit's life.
///
/// The path is absolute and names a file or directory below a drive root. The start
/// holds it, so a granted directory can be neither renamed nor removed meanwhile. The
/// unit can still start a granted program and work in a granted directory. The start
/// accepts [`Rights::Modify`] at most.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathGrant {
    pub path: PathBuf,
    pub rights: Rights,
    pub reach: Reach,
}

/// The worker's identity, network form and granted leaves.
///
/// A profile serves one run. The start refuses every name that is not one of a
/// [`Role::Run`], and the caller never uses a run name again, which no start can
/// check. Only then does the list describe everything that the worker was granted.
///
/// The reason is what a run leaves behind. Objects that were created below a
/// [`Reach::Subtree`] grant keep the inherited entry after an orderly
/// [`ConfinedUnit::end`], and a supervisor that dies before it leaves the grants
/// themselves. A second worker of the same profile would reach all of them, also where
/// its own list does not name them, and no start detects that.
///
/// A start that names a path with an equal entry is refused with
/// [`AccessError::EntryPresent`] inside `GrantRefused`, because the host does not store
/// the entry twice. For a run name that is used again this happens without any failure:
/// the first run creates a directory below its subtree grant and ends, and each later
/// start that names this directory with the same rights and reach is refused. Two
/// workers of one profile cannot hold the same grant at once either. A new run name
/// avoids both; [`super::access::apply`] removes an entry with the object's whole rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Confinement {
    /// A name from [`profile_name`] for a [`Role::Run`].
    pub profile: String,
    pub network: Network,
    pub grants: Vec<PathGrant>,
}

/// A confined unit and the grants that it holds.
///
/// Dropping the value ends the unit as [`Unit`] describes but leaves its grants in place; callers use
/// [`ConfinedUnit::end`], which reports a failed withdrawal.
#[derive(Debug)]
pub struct ConfinedUnit {
    pub unit: Unit,
    /// Each granted path with the handle that received the entry.
    grants: Vec<(PathBuf, OwnedHandle, Grant)>,
}

impl ConfinedUnit {
    /// End every process, wait until each one seen has ended, and withdraw every grant.
    /// [`Unit::end`] names the process that is not seen.
    ///
    /// The withdrawal covers the granted objects. What was created below a
    /// [`Reach::Subtree`] grant keeps the entry that it inherited.
    ///
    /// # Errors
    /// `GrantStayed` with every path whose grant stayed, and with the unit's failure
    /// as its cause if the unit did not end either; `Unit` when only the unit does not
    /// end. All withdrawals are attempted, unless the changes of other starts and ends
    /// cannot be excluded within 30 seconds: then every grant stays and is named,
    /// because an unordered change could reopen a path that another end has closed.
    pub fn end(self) -> Result<(), ConfineError> {
        let Self { unit, grants } = self;
        let ended = end_unit(&unit).map_err(ConfineError::from);
        drop(unit);
        if grants.is_empty() {
            return ended;
        }
        let stayed = match lock_grants() {
            Ok(_held) => withdraw(grants),
            Err(error) => {
                let reason = detail(&error);
                let stay = |(path, _, _)| StayedGrant {
                    path,
                    reason: reason.clone(),
                };
                grants.into_iter().map(stay).collect()
            }
        };
        with_stayed(ended, stayed)
    }
}

/// Create the profile if it is absent and return its principal.
///
/// The profile is per user, needs no administrator, and leaves entries in the
/// user's profile until [`remove_profile`].
///
/// # Errors
/// `ProfileUnavailable` when the host refuses the profile or its name; `System`.
pub fn ensure_profile(profile: &str) -> Result<Principal, ConfineError> {
    const OPERATION: &str = "confine::ensure_profile";
    check_profile_name(profile)?;
    match create_profile(OPERATION, profile) {
        Ok(sid) => Ok(Principal::from_sid(sid)),
        Err(error) if error.code() == Some(ERROR_ALREADY_EXISTS) => {
            Ok(Principal::from_sid(container_sid(OPERATION, profile)?))
        }
        Err(error) => Err(unavailable(&error)),
    }
}

/// Delete the profile and its folder. An absent profile is a success.
///
/// Callers end every unit of the profile first, because an open file in the
/// profile's folder can stop the removal part-way. Access entries that name the
/// profile stay on their objects.
///
/// # Errors
/// `ProfileUnavailable` when the host refuses or the name is no profile name;
/// `System`.
pub fn remove_profile(profile: &str) -> Result<(), ConfineError> {
    check_profile_name(profile)?;
    match delete_profile("confine::remove_profile", profile) {
        Err(error) if !is_absent(&error) => Err(unavailable(&error)),
        _ => Ok(()),
    }
}

/// Place the grants and start the record's program under the profile.
///
/// The profile must exist. Grants that were placed before a failure are withdrawn.
/// The start always uses the record's handle list and a kill unit.
///
/// The caller also grants the program itself, unless it lies in a system folder, and
/// points the record's profile and temporary directories at granted paths: the
/// owner's folders are out of the worker's reach.
///
/// Confined starts and ends of one user change access lists one after another, under a
/// lock below the user's root, which no grant may cover. A caller that changes the rule
/// of a granted path by other means keeps that apart from starts and ends itself, as
/// [`super::access::grant`] asks.
///
/// The worker does not share the caller's console, so a polite stop needs the record's
/// `stop_event`.
///
/// # Errors
/// `ProfileUnavailable`, `ProfileShared`, `GrantExcessive`, `GrantRefused`, `GrantStayed`,
/// `Unserialized`, `Unmeasured`, `StarterConfined`, the errors of [`super::unit::spawn`], or `System`.
pub fn start_confined(
    record: StartRecord,
    confinement: &Confinement,
) -> Result<ConfinedUnit, ConfineError> {
    const OPERATION: &str = "confine::start_confined";
    check_profile_name(&confinement.profile)?;
    if !is_run_profile(&confinement.profile) {
        return Err(ConfineError::ProfileShared(confinement.profile.clone()));
    }
    if let Some(excessive) = confinement
        .grants
        .iter()
        .find(|wanted| wanted.rights == Rights::Full)
    {
        return Err(ConfineError::GrantExcessive(excessive.path.clone()));
    }
    let capability = match &confinement.network {
        Network::None => None,
        Network::ViaChannel(_) => {
            return Err(ConfineError::Unmeasured(
                "a container that reaches a channel of the owner".to_owned(),
            ));
        }
        Network::Open => Some(Sid::well_known(OPERATION, WinCapabilityInternetClientSid)?),
    };
    if strength()? == Strength::Container {
        return Err(ConfineError::StarterConfined);
    }
    let container = container_sid(OPERATION, &confinement.profile)?;
    require_profile(OPERATION, &container)?;

    let principal = Principal::from_sid(container.clone());
    // Held until the return, so that a withdrawal after a failure is ordered too.
    let _held = if confinement.grants.is_empty() {
        None
    } else {
        Some(lock_grants().map_err(ConfineError::Unserialized)?)
    };
    let mut grants = Vec::new();
    for wanted in &confinement.grants {
        match place(wanted, &principal) {
            Ok((object, mark)) => grants.push((wanted.path.clone(), object, mark)),
            Err(source) => {
                let path = wanted.path.clone();
                let mut stayed = withdraw(grants);
                if matches!(source, AccessError::GrantUnsettled { .. }) {
                    stayed.push(StayedGrant {
                        path: path.clone(),
                        reason: detail(&source),
                    });
                }
                return with_stayed(Err(ConfineError::GrantRefused { path, source }), stayed);
            }
        }
    }
    match spawn_contained(record, &container, capability.as_ref()) {
        Ok(unit) => Ok(ConfinedUnit { unit, grants }),
        Err(error) => with_stayed(Err(error.into()), withdraw(grants)),
    }
}

/// Exclude the other confined starts and ends of this user, because a change to an
/// access list is a read and a later write.
fn lock_grants() -> Result<FileLock, LockError> {
    const OPERATION: &str = "confine::lock_grants";
    let home = std::env::home_dir().ok_or_else(|| {
        SystemError::new(OPERATION, io::Error::other("the user has no root folder"))
    })?;
    lock_grants_below(&home.join(GRANT_LOCK_FOLDER), GRANT_LOCK_LIMIT)
}

fn lock_grants_below(folder: &Path, limit: Duration) -> Result<FileLock, LockError> {
    std::fs::create_dir_all(folder)
        .map_err(|error| SystemError::new("confine::lock_grants", error))?;
    let folder = Dir::open_root(folder)?;
    FileLock::acquire(&folder, OsStr::new(GRANT_LOCK), LockMode::Exclusive, limit)
}

/// Start the record with the container's identity and at most one capability.
fn spawn_contained(
    record: StartRecord,
    container: &Sid,
    capability: Option<&Sid>,
) -> Result<Unit, UnitError> {
    let mut capability = capability.map(|sid| SID_AND_ATTRIBUTES {
        Sid: sid.as_psid(),
        Attributes: SE_GROUP_ENABLED.cast_unsigned(),
    });
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: container.as_psid(),
        CapabilityCount: u32::from(capability.is_some()),
        Capabilities: capability
            .as_mut()
            .map_or(std::ptr::null_mut(), std::ptr::from_mut),
        Reserved: 0,
    };
    spawn_with(record, Some(&capabilities))
}

/// Open the granted object without following a link and add the profile's entry.
fn place(wanted: &PathGrant, principal: &Principal) -> Result<(OwnedHandle, Grant), AccessError> {
    let object = open_object(&wanted.path, Access::Manage)?;
    let mark = grant(
        object.as_handle(),
        AccessEntry {
            principal: principal.clone(),
            rights: wanted.rights,
            reach: wanted.reach,
        },
    )?;
    Ok((object, mark))
}

/// Try to withdraw every grant and return all that stayed. The caller holds the lock
/// of [`lock_grants`].
fn withdraw(grants: Vec<(PathBuf, OwnedHandle, Grant)>) -> Vec<StayedGrant> {
    grants
        .into_iter()
        .filter_map(|(path, object, mark)| {
            let error = revoke(object.as_handle(), &mark).err()?;
            let reason = detail(&error);
            Some(StayedGrant { path, reason })
        })
        .collect()
}

/// Report grants that stayed before anything else, and keep an earlier failure as
/// their cause.
fn with_stayed<T>(
    outcome: Result<T, ConfineError>,
    stayed: Vec<StayedGrant>,
) -> Result<T, ConfineError> {
    if stayed.is_empty() {
        return outcome;
    }
    Err(ConfineError::GrantStayed {
        stayed,
        cause: outcome.err().map(Box::new),
    })
}

/// End every process of the unit and wait until each one seen has ended.
fn end_unit(unit: &Unit) -> Result<(), UnitError> {
    if unit.end(ENDED_EXIT_CODE, END_LIMIT)? {
        return Ok(());
    }
    Err(SystemError::new("confine::end", io::ErrorKind::TimedOut.into()).into())
}

/// Accept only the names that Windows documents for profiles.
fn check_profile_name(profile: &str) -> Result<(), ConfineError> {
    let accepted = (1..=PROFILE_NAME_MAX).contains(&profile.len())
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_. ".contains(&byte));
    if accepted {
        Ok(())
    } else {
        Err(ConfineError::ProfileUnavailable(format!(
            "{profile:?} is no profile name"
        )))
    }
}

/// Whether [`profile_name`] gives this name to a run.
fn is_run_profile(profile: &str) -> bool {
    profile
        .strip_prefix("superloop.")
        .and_then(|names| names.split_once(".run."))
        .is_some_and(|(loop_name, run)| {
            profile_name(loop_name, Role::Run(run)).is_ok_and(|name| name == profile)
        })
}

fn unavailable(error: &SystemError) -> ConfineError {
    ConfineError::ProfileUnavailable(detail(error))
}

fn is_absent(error: &SystemError) -> bool {
    matches!(
        error.code(),
        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NOT_FOUND)
    )
}

/// Create the profile without capabilities; each start names its own.
#[allow(unsafe_code)]
fn create_profile(operation: &'static str, profile: &str) -> Result<Sid, SystemError> {
    let name = wide(operation, profile)?;
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: the name is terminated and serves as display name and description; the
    // capability list is empty, and the output is writable.
    let result = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            name.as_ptr(),
            name.as_ptr(),
            std::ptr::null(),
            0,
            &raw mut sid,
        )
    };
    if result < 0 {
        return Err(SystemError::from_hresult(operation, result));
    }
    // SAFETY: the successful call allocated the SID for this caller.
    unsafe { take_container_sid(operation, sid) }
}

#[allow(unsafe_code)]
fn delete_profile(operation: &'static str, profile: &str) -> Result<(), SystemError> {
    let name = wide(operation, profile)?;
    // SAFETY: the name is terminated.
    let result = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if result < 0 {
        Err(SystemError::from_hresult(operation, result))
    } else {
        Ok(())
    }
}

/// Refuse an identity whose profile was not created, because the derivation alone
/// succeeds for every name.
#[allow(unsafe_code)]
fn require_profile(operation: &'static str, container: &Sid) -> Result<(), ConfineError> {
    let text = wide(operation, container.to_text(operation)?)?;
    let mut folder = std::ptr::null_mut();
    // SAFETY: the text is terminated, and the output is writable.
    let result = unsafe { GetAppContainerFolderPath(text.as_ptr(), &raw mut folder) };
    if result < 0 {
        return Err(unavailable(&SystemError::from_hresult(operation, result)));
    }
    // SAFETY: the successful call allocated the path for this caller, and nothing
    // reads it afterwards.
    unsafe { CoTaskMemFree(folder.cast()) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ConfineError, Confinement, GRANT_LOCK, Network, PathGrant, check_profile_name,
        ensure_profile, lock_grants_below, place, remove_profile, start_confined, with_stayed,
        withdraw,
    };
    use crate::platform::access::{Reach, Rights, revoke};
    use crate::platform::identity::{Principal, Role, profile_name};
    use crate::platform::lock::LockError;
    use crate::platform::unit::{
        Limits, Priority, StartRecord, StopRequest, Stream, UnitError, Wait, spawn,
    };
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn system_directory() -> PathBuf {
        let root = std::env::var_os("SystemRoot").expect("system root");
        PathBuf::from(root).join("System32")
    }

    /// A command that creates `target` with a few bytes.
    fn writer(target: &Path) -> StartRecord {
        let system = system_directory();
        let root = system.parent().expect("system root").as_os_str().to_owned();
        StartRecord {
            program: system.join("cmd.exe"),
            arguments: vec![
                "/d".into(),
                "/c".into(),
                format!("echo granted>{}", target.display()).into(),
            ],
            environment: vec![("SystemRoot".into(), root)],
            directory: system,
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        }
    }

    fn confinement(profile: &str, network: Network, grants: Vec<PathGrant>) -> Confinement {
        Confinement {
            profile: profile.to_owned(),
            network,
            grants,
        }
    }

    /// ´test:unit:profile-name-rule-matches-the-documented-characters´
    #[test]
    fn profile_name_rule_matches_the_documented_characters() {
        for name in ["superloop.alpha-run_1", "two words", &"a".repeat(64)] {
            assert!(check_profile_name(name).is_ok(), "{name:?}");
        }
        for name in ["", "a/b", "a\\b", "a\0b", "\u{e4}", &"a".repeat(65)] {
            assert!(
                matches!(
                    check_profile_name(name),
                    Err(ConfineError::ProfileUnavailable(_))
                ),
                "{name:?}"
            );
        }
    }

    /// ´test:unit:confined-start-refuses-a-profile-that-runs-share´
    #[test]
    fn confined_start_refuses_a_profile_that_runs_share() {
        let start = |profile: &str| {
            start_confined(
                writer(Path::new("unused")),
                &confinement(profile, Network::None, Vec::new()),
            )
        };
        let shared = profile_name("alpha", Role::Workers).expect("name");
        for profile in [
            &shared,
            "other",
            "superloop.alpha.run.",
            "superloop.alpha.run.One",
            "superloop.a.b.run.one",
        ] {
            assert!(
                matches!(start(profile), Err(ConfineError::ProfileShared(name)) if name == profile),
                "{profile:?}"
            );
        }
        // A run name with the separator inside passes on to the profile's own check.
        let run = profile_name("alpha", Role::Run("absent.run.two")).expect("name");
        assert!(matches!(
            start(&run),
            Err(ConfineError::ProfileUnavailable(_))
        ));
    }

    /// ´test:unit:confined-start-refuses-the-unmeasured-channel-form´
    #[test]
    fn confined_start_refuses_the_unmeasured_channel_form() {
        let network = Network::ViaChannel("proxy".to_owned());
        let refused = start_confined(
            writer(Path::new("unused")),
            &confinement("superloop.test.run.absent", network, Vec::new()),
        );
        assert!(matches!(refused, Err(ConfineError::Unmeasured(_))));
    }

    /// ´test:unit:confined-start-refuses-the-right-to-change-a-rule´
    #[test]
    fn confined_start_refuses_the_right_to_change_a_rule() {
        let directory = tempfile::tempdir().expect("directory");
        let grant = |rights| PathGrant {
            path: directory.path().to_owned(),
            rights,
            reach: Reach::Object,
        };
        let grants = vec![grant(Rights::Modify), grant(Rights::Full)];
        let refused = start_confined(
            writer(Path::new("unused")),
            &confinement("superloop.test.run.absent", Network::None, grants),
        );
        assert!(matches!(
            refused,
            Err(ConfineError::GrantExcessive(path)) if path == directory.path()
        ));
    }

    /// ´test:unit:grants-that-stay-are-all-named-with-the-earlier-failure´
    #[test]
    fn grants_that_stay_are_all_named_with_the_earlier_failure() {
        let directory = tempfile::tempdir().expect("directory");
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker");
        let paths = ["first", "second", "third"].map(|name| directory.path().join(name));
        let placed = || {
            paths
                .iter()
                .map(|path| {
                    std::fs::write(path, b"").expect("file");
                    let wanted = PathGrant {
                        path: path.clone(),
                        rights: Rights::Read,
                        reach: Reach::Object,
                    };
                    let (object, mark) = place(&wanted, &worker).expect("grant");
                    (path.clone(), object, mark)
                })
                .collect::<Vec<_>>()
        };
        assert!(with_stayed(Ok(()), withdraw(placed())).is_ok());

        for failed in [false, true] {
            let grants = placed();
            // An entry that is gone makes its withdrawal fail.
            for (_, object, mark) in &grants[..2] {
                revoke(object.as_handle(), mark).expect("removed early");
            }
            let outcome = if failed {
                Err(UnitError::Denied.into())
            } else {
                Ok(())
            };
            let error = with_stayed(outcome, withdraw(grants)).expect_err("grants stayed");
            let text = error.to_string();
            let ConfineError::GrantStayed { stayed, cause } = error else {
                panic!("another error: {text}");
            };
            let named = stayed.iter().map(|grant| &grant.path).collect::<Vec<_>>();
            assert_eq!(named, [&paths[0], &paths[1]]);
            assert_eq!(cause.is_some(), failed);
            assert_eq!(text.contains("the host denied the start"), failed, "{text}");
        }
    }

    /// ´test:unit:changes-to-grants-exclude-each-other´
    #[test]
    fn changes_to_grants_exclude_each_other() {
        let root = tempfile::tempdir().expect("directory");
        let folder = root.path().join("state").join("superloop");
        let lock = |limit| lock_grants_below(&folder, limit);
        let first = lock(Duration::ZERO).expect("free lock in a new folder");
        assert!(folder.join(GRANT_LOCK).exists());
        assert!(matches!(
            lock(Duration::from_millis(20)),
            Err(LockError::Timeout(_))
        ));
        drop(first);
        lock(Duration::from_secs(30)).expect("lock after the release");
    }

    /// ´test:unit:confined-start-requires-an-existing-profile´
    #[test]
    fn confined_start_requires_an_existing_profile() {
        let directory = tempfile::tempdir().expect("directory");
        let target = directory.path().join("written");
        let refused = start_confined(
            writer(&target),
            &confinement("superloop.test.run.absent", Network::None, Vec::new()),
        );
        assert!(matches!(refused, Err(ConfineError::ProfileUnavailable(_))));
        assert!(!target.exists());
    }

    /// A grant holds its object while the unit starts. A held right to delete would
    /// exclude the start from both the program and the directory.
    /// ´test:unit:held-grants-leave-program-and-directory-usable´
    #[test]
    fn held_grants_leave_program_and_directory_usable() {
        let directory = tempfile::tempdir().expect("directory");
        let program = directory.path().join("program.exe");
        std::fs::copy(system_directory().join("cmd.exe"), &program).expect("program");
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker");
        let placed = [&program, directory.path()].map(|path| {
            let wanted = PathGrant {
                path: path.to_owned(),
                rights: Rights::Read,
                reach: Reach::Object,
            };
            place(&wanted, &worker).expect("grant")
        });
        assert!(
            std::fs::rename(directory.path(), directory.path().with_extension("moved")).is_err()
        );
        let mut record = writer(&directory.path().join("written"));
        record.program = program;
        record.directory = directory.path().to_owned();
        let unit = spawn(record).expect("start beside held grants");
        let ended = unit.wait(Some(Duration::from_secs(30))).expect("wait");
        assert_eq!(ended, Wait::Exited(0));
        for (object, mark) in placed {
            revoke(object.as_handle(), &mark).expect("withdrawn");
        }
    }

    /// ´test:unit:profile-creation-and-removal-repeat-without-error´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn profile_creation_and_removal_repeat_without_error() {
        let profile = "superloop.test.lifecycle";
        let created = ensure_profile(profile).expect("created");
        assert_eq!(ensure_profile(profile).expect("present"), created);
        remove_profile(profile).expect("removed");
        remove_profile(profile).expect("absent");
    }

    /// ´test:unit:confined-worker-writes-only-where-granted´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn confined_worker_writes_only_where_granted() {
        let profile = "superloop.test.run.grants";
        ensure_profile(profile).expect("profile");
        let directory = tempfile::tempdir().expect("directory");
        let open = directory.path().join("open");
        let closed = directory.path().join("closed");
        let mut written = Vec::new();
        for folder in [&open, &closed] {
            std::fs::create_dir(folder).expect("folder");
        }
        // The last start repeats the first after its grant was withdrawn.
        for (folder, granted) in [(&open, true), (&closed, false), (&open, false)] {
            let target = folder.join(format!("granted-{granted}"));
            let grants = granted.then(|| PathGrant {
                path: folder.clone(),
                rights: Rights::Modify,
                reach: Reach::Subtree,
            });
            let started = start_confined(
                writer(&target),
                &confinement(profile, Network::None, grants.into_iter().collect()),
            )
            .expect("started");
            // The caller's console, if there is one, is not shared.
            assert!(matches!(
                started.unit.request_stop(),
                Ok(StopRequest::NoPath)
            ));
            let ended = started.unit.wait(Some(Duration::from_secs(30)));
            assert!(matches!(ended, Ok(Wait::Exited(_))));
            started.end().expect("ended");
            written.push(target.exists());
        }
        remove_profile(profile).expect("removed");
        assert_eq!(written, [true, false, false]);
    }
}
