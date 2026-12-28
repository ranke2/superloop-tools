#![doc = include_str!("../README.md")]

pub mod account;
#[cfg(windows)]
#[path = "box_entry_windows.rs"]
pub mod box_entry;
pub mod build;
#[cfg(unix)]
pub mod container_entry;
pub mod container_helper;
#[cfg(unix)]
pub mod creation_entry;
#[cfg(unix)]
pub mod credential;
#[cfg(windows)]
#[path = "credential_windows.rs"]
pub mod credential;
#[cfg_attr(
    windows,
    expect(dead_code, reason = "the commands that retire a run are refused")
)]
pub mod door;
pub mod door_node;
pub mod door_peer;
pub mod driver;
#[cfg(windows)]
pub mod engine;
#[cfg(windows)]
pub mod engine_gate;
pub mod error;
#[cfg(unix)]
mod fixture_exec;

#[cfg(test)]
#[path = "../../lane-lifecycle/src/dead_pid.rs"]
mod dead_pid;
pub mod gateway_dispatch;
pub mod held;
#[cfg(unix)]
pub mod home;
#[cfg(windows)]
#[path = "home_windows.rs"]
pub mod home;
pub mod host_refusal;
#[cfg(unix)]
pub mod install;
#[cfg(windows)]
#[path = "install_windows.rs"]
pub mod install;
#[cfg(unix)]
pub mod install_door;
#[cfg(windows)]
#[path = "install_door_windows.rs"]
pub mod install_door;
#[cfg(unix)]
pub mod install_private;
#[cfg_attr(
    windows,
    expect(dead_code, reason = "the rounds that call the rest are refused")
)]
pub mod launch;
#[cfg(unix)]
mod pinned;
#[cfg(windows)]
pub mod pinned;
pub mod placement;
#[cfg(unix)]
pub mod plan;
#[cfg(windows)]
#[path = "plan_windows.rs"]
pub mod plan;
#[cfg(windows)]
mod plan_confined;
pub mod prepare;
#[cfg(windows)]
mod program_start;
pub mod repair;
#[cfg_attr(
    windows,
    expect(
        dead_code,
        reason = "the door service and the request forms that call the rest are refused"
    )
)]
pub mod requests;
pub mod route_child;
pub mod routes;
#[cfg(unix)]
mod runtime_admission;
#[cfg(unix)]
pub mod runtime_entry;
pub mod settings;
pub mod shared_names;
#[cfg(unix)]
pub mod sign_in;
pub mod signin_home;
#[cfg(windows)]
pub mod supervise;
pub mod vendor_net;
#[cfg(unix)]
pub mod waits;
pub mod worker_launch;
pub mod workspace_executor;
pub mod workspace_node;

use std::path::{Path, PathBuf};

use error::LaneError;
use plan::Plan;
use settings::Settings;

#[cfg(unix)]
pub(crate) const FIRST_DISPATCH_PROMPT: &str =
    "Read /home/worker/brief.txt and carry out the work it describes, reporting as the brief asks.";

/// Match the entry's portable run-name grammar.
#[must_use]
pub fn valid_run_name(run: &str) -> bool {
    let bytes = run.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(byte))
}

/// Upper bound for a socket address through a directory descriptor, including
/// the widest possible descriptor number.
#[cfg(unix)]
#[must_use]
pub(crate) fn socket_address_length(name: &str) -> usize {
    format!("/proc/self/fd/{}/{}", i32::MAX, name).len()
}

/// A socket name whose address, checks, metadata changes and removal all use
/// one verified directory descriptor.
#[cfg(unix)]
pub struct SocketSlot {
    directory: std::os::fd::OwnedFd,
    name: std::ffi::OsString,
    address: PathBuf,
}

#[cfg(unix)]
impl SocketSlot {
    /// Reuse a verified directory for another socket name.
    ///
    /// # Errors
    ///
    /// Refuses a failed descriptor duplication or invalid name.
    pub fn beneath(
        directory: &std::os::fd::OwnedFd,
        name: &std::ffi::OsStr,
    ) -> std::io::Result<Self> {
        let copy = nix::unistd::dup(directory)
            .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
        Self::new(copy, name)
    }
    /// Pin a socket directory through the active private anchor, or through
    /// the owner's protected host walk before crossing the namespace.
    ///
    /// # Errors
    ///
    /// Refuses an unsafe parent or invalid socket name.
    pub fn pinned(path: &Path, owner: u32) -> Result<Self, LaneError> {
        let parent = path
            .parent()
            .ok_or_else(|| LaneError::input("socket-path", "socket parent is absent"))?;
        let name = path
            .file_name()
            .ok_or_else(|| LaneError::input("socket-path", "socket name is absent"))?;
        let directory = home::pin_parent(parent, owner)?;
        Self::new(directory, name)
            .map_err(|error| LaneError::input("socket-path", error.to_string()))
    }

    /// Build a short address beneath a directory verified by the caller.
    ///
    /// # Errors
    ///
    /// Refuses an invalid name or an address beyond the Linux socket limit.
    pub fn new(directory: std::os::fd::OwnedFd, name: &std::ffi::OsStr) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;
        if name.as_bytes().is_empty()
            || name.as_bytes().contains(&b'/')
            || name.as_bytes() == b"."
            || name.as_bytes() == b".."
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "socket name is invalid",
            ));
        }
        let address = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        let length = address.as_os_str().as_bytes().len();
        if length > 107 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("socket-path: address length {length} exceeds 107"),
            ));
        }
        Ok(Self {
            directory,
            name: name.to_owned(),
            address,
        })
    }

    /// Descriptor-relative address for bind or connect.
    #[must_use]
    pub fn address(&self) -> &Path {
        &self.address
    }

    /// Descriptor number for the private child handoff.
    #[must_use]
    pub fn directory_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.directory)
    }

    pub(crate) const fn directory(&self) -> &std::os::fd::OwnedFd {
        &self.directory
    }

    /// Metadata of the named entry, without following a link.
    ///
    /// # Errors
    ///
    /// Reports an unreadable directory entry.
    pub fn metadata(&self) -> std::io::Result<Option<nix::sys::stat::FileStat>> {
        use nix::fcntl::AtFlags;
        match nix::sys::stat::fstatat(
            &self.directory,
            self.name.as_os_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => Ok(Some(stat)),
            Err(nix::errno::Errno::ENOENT) => Ok(None),
            Err(error) => Err(std::io::Error::from_raw_os_error(error as i32)),
        }
    }

    /// Remove the named socket from the held directory.
    ///
    /// # Errors
    ///
    /// Reports a failed unlink.
    pub fn remove(&self) -> std::io::Result<()> {
        nix::unistd::unlinkat(
            &self.directory,
            self.name.as_os_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        )
        .map_err(|error| std::io::Error::from_raw_os_error(error as i32))
    }

    /// Finalize ownership and mode relative to the held directory.
    ///
    /// # Errors
    ///
    /// Reports a failed owner or mode update.
    pub fn set_owner_mode(&self, uid: u32, gid: u32, mode: u32) -> std::io::Result<()> {
        use nix::fcntl::AtFlags;
        nix::unistd::fchownat(
            &self.directory,
            self.name.as_os_str(),
            Some(nix::unistd::Uid::from_raw(uid)),
            Some(nix::unistd::Gid::from_raw(gid)),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
        let name = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
            self.name.as_os_str(),
        ))
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        #[allow(unsafe_code)]
        // SAFETY: the descriptor and NUL-terminated name are held for this call.
        let result = unsafe {
            libc::fchmodat(
                std::os::fd::AsRawFd::as_raw_fd(&self.directory),
                name.as_ptr(),
                mode,
                0,
            )
        };
        if result < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Load settings and the entry's registry row to plan one run.
///
/// # Errors
///
/// Refuses an invalid name, unsafe settings path, setting, or registry row.
#[cfg(unix)]
pub fn load_plan(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
) -> Result<(Plan, Settings), LaneError> {
    load_plan_with_door(home, loop_name, run, caller, true)
}

/// Load settings and the entry's registry row to plan one run.
///
/// # Errors
///
/// Refuses an invalid name, unsafe settings path, setting, registry row, an
/// unallocated loop, or a loop with mailboxes, whose mail root no confined worker is
/// granted.
#[cfg(windows)]
pub fn load_plan(home: &Path, loop_name: &str, run: &str) -> Result<(Plan, Settings), LaneError> {
    load_launch_preview_plan(home, loop_name, run, None)
}

/// Load the plan of a launch, whose backend must be open for execution.
#[cfg(windows)]
pub(crate) fn load_launch_plan(
    home: &Path,
    loop_name: &str,
    run: &str,
    requested: Option<settings::BoxBackend>,
) -> Result<(Plan, Settings), LaneError> {
    load_launch_plan_core(home, loop_name, run, requested, true)
}

/// Build a launch candidate without opening runtime admission. Only the
/// read-only forms may use this loader.
#[cfg(windows)]
pub(crate) fn load_launch_preview_plan(
    home: &Path,
    loop_name: &str,
    run: &str,
    requested: Option<settings::BoxBackend>,
) -> Result<(Plan, Settings), LaneError> {
    load_launch_plan_core(home, loop_name, run, requested, false)
}

#[cfg(windows)]
fn load_launch_plan_core(
    home: &Path,
    loop_name: &str,
    run: &str,
    requested: Option<settings::BoxBackend>,
    admitted: bool,
) -> Result<(Plan, Settings), LaneError> {
    let settings = read_plan_settings(home, loop_name, run)?;
    let backend = settings.launch_backend(requested)?;
    if admitted {
        backend.require_runtime()?;
    }
    settings.validate_grant(home, loop_name)?;
    let registry_file = read_plan_registry(home)?;
    let row = registry_file
        .row(loop_name, home)
        .map_err(|error| LaneError::input("registry-row", error.message()))?;
    let registry: serde_json::Value = serde_json::from_str(
        &row.to_registry_json_with_runs_root(registry_file.runs_root(loop_name)),
    )
    .map_err(|error| LaneError::input("registry-row", error.to_string()))?;
    let allocations = loop_home::allocations::allocations_path(home);
    let mailbox = loop_home::allocations::Allocations::read(&allocations)
        .and_then(|allocations| allocations.require(loop_name).map(|own| own.mailbox))
        .map_err(|error| LaneError::input("allocations", error.message()))?;
    if mailbox {
        return Err(host_refusal::refused("plan", "a mail store"));
    }
    install::require_installed(home, loop_name, settings.image_digest.as_deref())?;
    let plan = Plan::build_with_door(
        home,
        loop_name,
        run,
        &settings,
        &registry,
        true,
        Some(backend),
    )?;
    Ok((plan, settings))
}

#[cfg(unix)]
pub(crate) fn load_launch_plan(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    backend: Option<settings::BoxBackend>,
) -> Result<(Plan, Settings), LaneError> {
    load_launch_plan_admitted(
        home,
        loop_name,
        run,
        caller,
        backend,
        &runtime_admission::RuntimeAdmission::Gate,
    )
}

/// Build a launch candidate without opening runtime admission. Only the
/// read-only dry-run branch may use this loader.
#[cfg(unix)]
pub(crate) fn load_launch_preview_plan(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    requested: Option<settings::BoxBackend>,
) -> Result<(Plan, Settings), LaneError> {
    load_launch_plan_core(home, loop_name, run, caller, requested, None)
}

#[cfg(unix)]
pub(crate) fn load_launch_plan_admitted(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    backend: Option<settings::BoxBackend>,
    admission: &crate::runtime_admission::RuntimeAdmission,
) -> Result<(Plan, Settings), LaneError> {
    load_launch_plan_core(home, loop_name, run, caller, backend, Some(admission))
}

#[cfg(unix)]
fn load_launch_plan_core(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    requested: Option<settings::BoxBackend>,
    admission: Option<&crate::runtime_admission::RuntimeAdmission>,
) -> Result<(Plan, Settings), LaneError> {
    let settings = read_plan_settings(home, loop_name, run)?;
    let backend = settings.launch_backend(requested)?;
    if let Some(admission) = admission {
        admission.check(backend)?;
    }
    #[cfg(test)]
    if let Some(admission) = admission {
        admission.scope_names(home, loop_name, run)?;
    }
    let loaded = load_plan_with_settings(home, loop_name, run, caller, true, settings, backend)?;
    #[cfg(test)]
    if let Some(admission) = admission {
        admission.scope_plan(&loaded.0.document)?;
    }
    Ok(loaded)
}

/// Load a protected run's paths without consulting a current door generation.
///
/// # Errors
///
/// Refuses invalid settings, registry fields, or other plan inputs.
#[cfg(unix)]
pub(crate) fn load_plan_for_record(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
) -> Result<(Plan, Settings), LaneError> {
    load_plan_for_record_with_door(home, loop_name, run, caller, false)
}

/// Name the paths of a saved run without asking whether it could start.
///
/// The spelling is that of the plan, because the run's record repeats it as text.
///
/// # Errors
///
/// Refuses invalid settings, registry fields, or an absent runs root.
#[cfg(windows)]
pub(crate) fn load_plan_for_record(
    home: &Path,
    loop_name: &str,
    run: &str,
) -> Result<(Plan, Settings), LaneError> {
    let settings = read_plan_settings(home, loop_name, run)?;
    settings.validate_grant(home, loop_name)?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| LaneError::input("runs-grant", "runs_root is absent"))?;
    let lane = home
        .join(".cache/tmp")
        .join(format!("lane-{loop_name}-{run}"));
    let plan = Plan {
        document: serde_json::json!({"schema":1,"loop":loop_name,"run":run}),
        driver_dir: root.join(run),
        letter: lane.join("brief.txt"),
        home: lane,
    };
    Ok((plan, settings))
}

#[cfg(unix)]
pub(crate) fn load_plan_for_record_with_door(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    include_door: bool,
) -> Result<(Plan, Settings), LaneError> {
    let settings = read_plan_settings(home, loop_name, run)?;
    let registry = read_plan_registry(home).or_else(|error| {
        // With no registry there can be no saved run. Keep the legacy Codex
        // setting refusal ahead of that registry refusal.
        settings.launch_backend(Some(settings::BoxBackend::Codex))?;
        Err(error)
    })?;
    settings.validate_grant(home, loop_name)?;
    let backend = if let Some(root) = registry.runs_root(loop_name) {
        let path = launch::reservation_path(root, run);
        if let Some(record) = launch::read_reservation(&path)? {
            settings::BoxBackend::from_saved_plan(&record["plan"])?
        } else {
            settings::BoxBackend::Codex
        }
    } else {
        settings::BoxBackend::Codex
    };
    let backend = settings.launch_backend(Some(backend))?;
    load_plan_with_settings(
        home,
        loop_name,
        run,
        caller,
        include_door,
        settings,
        backend,
    )
}

#[cfg(unix)]
fn load_plan_with_door(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    include_door: bool,
) -> Result<(Plan, Settings), LaneError> {
    let settings = read_plan_settings(home, loop_name, run)?;
    // Before a reservation exists, select the configured backend without
    // opening production launch admission.
    let backend = settings.launch_backend(None)?;
    load_plan_with_settings(
        home,
        loop_name,
        run,
        caller,
        include_door,
        settings,
        backend,
    )
}

fn read_plan_settings(home: &Path, loop_name: &str, run: &str) -> Result<Settings, LaneError> {
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    if !valid_run_name(run) {
        return Err(LaneError::input("run-name", format!("bad run name: {run}")));
    }
    read_worker_settings(home, loop_name)
}

#[cfg(unix)]
fn read_worker_settings(home: &Path, loop_name: &str) -> Result<Settings, LaneError> {
    let settings_path = home
        .join(".config/loops")
        .join(loop_name)
        .join("workers.toml");
    let settings = if let Some(configuration) = runtime_entry::plan_configuration(home)? {
        configuration.read_settings(loop_name, &settings_path)?
    } else {
        Settings::read(&settings_path)?
    };
    Ok(settings)
}

/// Read the settings of one loop directly; no Windows process holds them for another.
#[cfg(windows)]
fn read_worker_settings(home: &Path, loop_name: &str) -> Result<Settings, LaneError> {
    Settings::read(
        &home
            .join(".config/loops")
            .join(loop_name)
            .join("workers.toml"),
    )
}

#[cfg(windows)]
pub(crate) fn read_plan_registry(home: &Path) -> Result<loop_home::registry::Registry, LaneError> {
    let path = loop_home::registry_path(std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(), home);
    loop_home::load_registry(&path)
        .map_err(|error| LaneError::input("registry-row", error.message()))
}

#[cfg(unix)]
pub(crate) fn read_plan_registry(home: &Path) -> Result<loop_home::registry::Registry, LaneError> {
    if let Some(configuration) = runtime_entry::plan_configuration(home)? {
        return Ok(configuration.registry);
    }
    let path = loop_home::registry_path(std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(), home);
    loop_home::load_registry(&path)
        .map_err(|error| LaneError::input("registry-row", error.message()))
}

#[cfg(unix)]
fn load_plan_with_settings(
    home: &Path,
    loop_name: &str,
    run: &str,
    caller: (u32, u32),
    include_door: bool,
    settings: Settings,
    backend: settings::BoxBackend,
) -> Result<(Plan, Settings), LaneError> {
    settings.validate_grant(home, loop_name)?;
    let registry_file = read_plan_registry(home)?;
    let row = registry_file
        .row(loop_name, home)
        .map_err(|error| LaneError::input("registry-row", error.message()))?;
    let registry: serde_json::Value = serde_json::from_str(
        &row.to_registry_json_with_runs_root(registry_file.runs_root(loop_name)),
    )
    .map_err(|error| LaneError::input("registry-row", error.to_string()))?;
    let allocations = home::read_allocations(home)?;
    let worker_block = allocations
        .require(loop_name)
        .map_err(|error| LaneError::input("allocations", error.message()))?;
    let mut plan = if include_door {
        Plan::build_with_door(
            home,
            loop_name,
            run,
            &settings,
            &registry,
            worker_block,
            caller,
            true,
            Some(backend),
        )?
    } else {
        Plan::build_with_door(
            home,
            loop_name,
            run,
            &settings,
            &registry,
            worker_block,
            caller,
            false,
            Some(backend),
        )?
    };
    // Read-only legacy plans remain inspectable before mail provisioning.
    if allocations.mail_group(loop_name, None).is_ok() {
        let group = allocations
            .mail_group(loop_name, Some(worker_block.base))
            .map_err(|error| LaneError::input("mail-group", error.message()))?;
        plan.select_mail_group(group)?;
        if let Some(service) = allocations.mail_uid() {
            let identity = loop_home::mail::birth::Identity::for_reservation(
                worker_block.base,
                format!("superloop-lane:{run}"),
            );
            plan.select_mailbox(
                &row.home.join("workers").join(&identity.name).join("mail"),
                &identity,
                service,
            )?;
        }
    }
    Ok((plan, settings))
}

/// Read the calling identity's absolute home path.
///
/// # Errors
///
/// Refuses an absent or nonabsolute home.
#[cfg(unix)]
pub fn caller_home() -> Result<PathBuf, LaneError> {
    let home =
        std::env::var_os("HOME").ok_or_else(|| LaneError::input("home", "HOME is absent"))?;
    let path = PathBuf::from(home);
    if !path.is_absolute() {
        return Err(LaneError::input("home", "HOME must be absolute"));
    }
    Ok(path)
}

/// Read the caller's absolute profile directory as the standard library names it;
/// `HOME` is not read.
///
/// # Errors
///
/// Refuses an absent or nonabsolute profile.
#[cfg(windows)]
pub fn caller_home() -> Result<PathBuf, LaneError> {
    absolute_profile(std::env::home_dir())
}

#[cfg(windows)]
fn absolute_profile(profile: Option<PathBuf>) -> Result<PathBuf, LaneError> {
    let path = profile.ok_or_else(|| LaneError::input("home", "profile directory is absent"))?;
    if !path.is_absolute() {
        return Err(LaneError::input(
            "home",
            "profile directory must be absolute",
        ));
    }
    Ok(path)
}

/// The test starts itself once with a foreign absolute `HOME` and once without
/// one; only a named profile may answer.
///
/// # Panics
/// Panics if `HOME` changes the result or the profile is not returned.
/// ´test:unit:windows-caller-home-ignores-the-home-variable´
#[cfg(all(test, windows))]
#[test]
fn windows_caller_home_ignores_the_home_variable() {
    const CHILD: &str = "SUPERLOOP_LANE_CALLER_HOME_CHILD";
    const PROFILE: &str = r"C:\profiles\owner";

    if std::env::var_os(CHILD).is_some() {
        assert_eq!(caller_home().ok(), Some(PathBuf::from(PROFILE)));
        return;
    }
    for home in [Some(r"C:\elsewhere\owner"), None] {
        let mut child =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        child
            .args(["--exact", "windows_caller_home_ignores_the_home_variable"])
            .env(CHILD, "1")
            .env("USERPROFILE", PROFILE)
            .env_remove("HOME");
        if let Some(home) = home {
            child.env("HOME", home);
        }
        let output = child.output().expect("isolated caller home test");
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "HOME {home:?}: {report}");
        assert!(report.contains("1 passed"), "HOME {home:?}: {report}");
    }
}

/// # Panics
/// Panics if a profile without a drive and root is accepted.
/// ´test:unit:windows-caller-home-refuses-an-unusable-profile´
#[cfg(all(test, windows))]
#[test]
fn windows_caller_home_refuses_an_unusable_profile() {
    for profile in [
        None,
        Some(""),
        Some("owner"),
        Some(r"\owner"),
        Some("C:owner"),
    ] {
        let error = absolute_profile(profile.map(PathBuf::from)).expect_err("unusable profile");
        assert_eq!((error.status, error.kind), (2, "home"));
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests;

#[cfg(unix)]
#[cfg(test)]
#[path = "../tests/support/registry_entry.rs"]
mod registry_fixture;
