//! The shared grammar and runs-root grant check for a loop's workers settings.

#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
#[cfg(unix)]
use nix::sys::stat::{FileStat, fstat};
#[cfg(windows)]
use superloop_cli_common::platform::detail;
#[cfg(windows)]
use superloop_cli_common::platform::identity::{Principal, TokenIdentity};

use crate::registry::same_directory;
use crate::{LoopError, LoopRecord};

/// The uid that owns the settings and the programs they name.
#[cfg(unix)]
pub(crate) type SettingsOwner = u32;
/// The identity that owns the settings and the programs they name.
#[cfg(windows)]
pub(crate) type SettingsOwner = Principal;

/// The session owner: the effective uid.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn settings_owner() -> Result<SettingsOwner, LoopError> {
    Ok(nix::unistd::Uid::effective().as_raw())
}

/// The session owner: the user of the calling process's token.
#[cfg(windows)]
pub(crate) fn settings_owner() -> Result<SettingsOwner, LoopError> {
    Principal::current().map_err(|error| refusal("settings-owner", detail(&error)))
}

const RETIRED_SETTINGS: &[(&str, &str)] = &[(
    "driver_bin",
    "set driver_argv = [PATH, \"driver\", \"start\", \"--backend\", \"codex\"]",
)];

fn retired_setting(table: &toml::Table) -> Option<LoopError> {
    RETIRED_SETTINGS.iter().find_map(|(name, replacement)| {
        table.contains_key(*name).then(|| {
            let path = std::env::current_exe()
                .ok()
                .and_then(|entry| {
                    owner_executable(&entry, settings_owner().ok()?).ok()?;
                    let driver = entry
                        .with_file_name(format!("superloop-lane{}", std::env::consts::EXE_SUFFIX));
                    owner_executable(&driver, settings_owner().ok()?).ok()?;
                    driver.to_str().map(str::to_owned)
                })
                .map_or_else(
                    || "PATH".to_owned(),
                    |path| toml::Value::String(path).to_string(),
                );
            refusal(
                "retired-setting",
                format!("{name}; {}", replacement.replace("PATH", &path)),
            )
        })
    })
}

/// Check an executable through held, link-free path components immediately before an owner act.
///
/// # Errors
///
/// Refuses a path whose parent or inode the loop identity could replace.
#[cfg(unix)]
pub fn owner_executable(path: &Path, owner_uid: u32) -> Result<(), LoopError> {
    let stat = checked_file_at(
        path,
        Path::new("/"),
        "owner-program",
        Some(owner_uid),
        |stat| {
            let trusted_owner =
                stat.st_uid == owner_uid || stat.st_uid == 0 || stat.st_uid == 65534;
            let sticky_root =
                (stat.st_uid == 0 || stat.st_uid == 65534) && stat.st_mode & 0o1777 == 0o1777;
            trusted_owner && (stat.st_mode & 0o022 == 0 || sticky_root)
        },
    )?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_mode & 0o111 == 0
        || stat.st_mode & 0o022 != 0
        || !(stat.st_uid == owner_uid || stat.st_uid == 0 || stat.st_uid == 65534)
    {
        return Err(refusal(
            "owner-program",
            format!("{} is not an owner-controlled executable", path.display()),
        ));
    }
    Ok(())
}

/// Check an executable immediately before an owner act.
///
/// The name ends in `.exe`: Windows has no execute permission of its own to ask for,
/// and a batch file would run through a command interpreter. The file, the drive root and
/// every directory between them are reached without a link and replaceable by the owner,
/// administrators, `SYSTEM` and the installer only.
///
/// # Errors
///
/// Refuses another kind of name, a relative or linked path, and a program that someone
/// else could replace.
#[cfg(windows)]
pub fn owner_executable(path: &Path, owner: Principal) -> Result<(), LoopError> {
    hold_owner_executable(path, owner).map(drop)
}

/// Check an executable as [`owner_executable`] does and hold it against writing and
/// replacement. The caller keeps the file until the start has returned.
///
/// # Errors
/// The refusals of [`owner_executable`], and a program that a writer has open.
#[cfg(windows)]
pub(crate) fn hold_owner_executable(
    path: &Path,
    owner: Principal,
) -> Result<std::fs::File, LoopError> {
    if !path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Err(refusal(
            "owner-program",
            format!("{} is not an .exe program", path.display()),
        ));
    }
    let (true, Some(folder), Some(name)) = (path.is_absolute(), path.parent(), path.file_name())
    else {
        return Err(refusal(
            "owner-program",
            format!("{} is not a plain absolute path", path.display()),
        ));
    };
    let mut trusted = crate::planner::trusted()?;
    // The first one is the caller, whose place the named owner takes.
    trusted[0] = owner;
    crate::registry::hold_trusted_file(folder, name, &trusted)
        .map_err(|refused| refusal("owner-program", refused.to_string()))
}

#[cfg(unix)]
fn checked_file_at(
    path: &Path,
    anchor: &Path,
    kind: &'static str,
    owner_uid: Option<u32>,
    parent_safe: impl Fn(&FileStat) -> bool,
) -> Result<FileStat, LoopError> {
    let relative = path.strip_prefix(anchor).map_err(|_| {
        refusal(
            kind,
            owner_uid.map_or_else(
                || format!("{} is outside {}", path.display(), anchor.display()),
                |_| format!("{} is not absolute", path.display()),
            ),
        )
    })?;
    let parts = relative.components().collect::<Vec<_>>();
    if parts.is_empty()
        || parts
            .iter()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(refusal(
            kind,
            format!("{} is not a plain absolute path", path.display()),
        ));
    }
    let mut parent = open(
        anchor,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|error| refusal(kind, error.to_string()))?;
    for (index, part) in parts.iter().enumerate() {
        let stat = fstat(&parent).map_err(|error| refusal(kind, error.to_string()))?;
        if !parent_safe(&stat) {
            let owner_detail =
                owner_uid.map_or_else(String::new, |uid| format!(", owner uid {uid}"));
            return Err(refusal(
                kind,
                format!(
                    "{} has a replaceable parent at component {index}: uid {} mode {:04o}{owner_detail}",
                    path.display(),
                    stat.st_uid,
                    stat.st_mode & 0o7777
                ),
            ));
        }
        let last = index + 1 == parts.len();
        parent = openat2(
            &parent,
            Path::new(part.as_os_str()),
            OpenHow::new()
                .flags(
                    OFlag::O_PATH
                        | OFlag::O_CLOEXEC
                        | if last {
                            OFlag::empty()
                        } else {
                            OFlag::O_DIRECTORY
                        },
                )
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .map_err(|error| refusal(kind, format!("{}: {error}", path.display())))?;
    }
    fstat(&parent).map_err(|error| refusal(kind, error.to_string()))
}

/// Verify one platform file through link-free, nonreplaceable path components.
///
/// # Errors
///
/// Refuses a path with a link, a caller-owned or writable parent, or a file the caller can replace.
#[cfg(unix)]
pub fn platform_file(path: &Path, caller_uid: u32) -> Result<(), LoopError> {
    platform_file_at(path, Path::new("/"), 0, caller_uid)
}

/// Verify the same policy beneath a chosen root and owner for isolated fixtures.
///
/// # Errors
///
/// Refuses a linked, nonregular, writable or differently owned file or parent.
#[cfg(unix)]
pub fn platform_file_at(
    path: &Path,
    anchor: &Path,
    platform_uid: u32,
    caller_uid: u32,
) -> Result<(), LoopError> {
    let stat = checked_file_at(path, anchor, "platform-file", None, |stat| {
        stat.st_uid == platform_uid && stat.st_uid != caller_uid && stat.st_mode & 0o022 == 0
    })?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_uid != platform_uid
        || stat.st_uid == caller_uid
        || stat.st_mode & 0o022 != 0
    {
        return Err(refusal(
            "platform-file",
            format!("{} is not a protected platform file", path.display()),
        ));
    }
    Ok(())
}

/// Verify one platform file on a path that the caller cannot replace.
///
/// The file, the drive root and every directory between them are reached without a link
/// and replaceable by `SYSTEM`, administrators and the host's installer only. The check is
/// directed against the caller, so a token that carries one of these identities in force,
/// as an elevated one does, is refused.
///
/// # Errors
///
/// Refuses such a caller, a relative or linked path, and a file that the caller or
/// another account could replace.
#[cfg(windows)]
pub fn platform_file(path: &Path, caller: &TokenIdentity) -> Result<(), LoopError> {
    let unknown = |error| refusal("platform-file", detail(&error));
    let host = [
        Principal::system().map_err(unknown)?,
        Principal::administrators().map_err(unknown)?,
        Principal::installer().map_err(unknown)?,
    ];
    if std::iter::once(&caller.user)
        .chain(&caller.groups)
        .any(|held| host.contains(held))
    {
        return Err(refusal(
            "platform-file",
            format!("the caller controls {} itself", path.display()),
        ));
    }
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal(
            "platform-file",
            format!("{} is not a plain absolute path", path.display()),
        ));
    };
    crate::registry::hold_trusted_file(folder, name, &host)
        .map(drop)
        .map_err(|refused| refusal("platform-file", refused.to_string()))
}

/// Read the durable runs root from the session owner's trusted workers file.
///
/// The registered loop UID is deliberately not the settings owner. The registry
/// grants the root; this setting selects it without widening that grant.
///
/// # Errors
///
/// Refuses an absent setting, unsafe source, malformed value or registry mismatch.
pub fn read_runs_root(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
) -> Result<PathBuf, LoopError> {
    read_runs_root_for_owner(caller_home, row, granted_root, settings_owner()?)
}

pub(crate) fn read_runs_root_for_owner(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
    owner: SettingsOwner,
) -> Result<PathBuf, LoopError> {
    crate::validate_name(&row.name)?;
    let path = crate::driver_launch::settings_path(caller_home, &row.name);
    let source = crate::driver_launch::read_driver_setting(&path, owner)?;
    let table = validate_workers_settings(&source, &path)?;
    required_runs_root(&table, row, granted_root)
}

pub(crate) fn required_runs_root(
    table: &toml::Table,
    row: &LoopRecord,
    granted_root: Option<&Path>,
) -> Result<PathBuf, LoopError> {
    let root = table
        .get("runs_root")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            refusal(
                "runs_root_required",
                "runs_root is absent from workers settings",
            )
        })?;
    validate_workers_grant(table, row, granted_root)?;
    Ok(PathBuf::from(root))
}

fn refusal(kind: &str, detail: impl AsRef<str>) -> LoopError {
    LoopError::refusal(format!("{kind}: {}", detail.as_ref()))
}

fn absolute(value: &str) -> bool {
    #[cfg(windows)]
    if crate::registry::check_local_names(value).is_err() {
        return false;
    }
    Path::new(value).is_absolute()
        && !value.contains(',')
        && !value.bytes().any(|byte| byte.is_ascii_control())
        && !value
            .split(std::path::is_separator)
            .any(|part| part == "." || part == "..")
}

/// Decode one configured executable vector without shell interpretation.
///
/// # Errors
///
/// Refuses a missing vector, a nonabsolute program, or invalid argument bytes.
pub fn executable_argv(value: Option<&toml::Value>, key: &str) -> Result<Vec<String>, LoopError> {
    let list = value.and_then(toml::Value::as_array).ok_or_else(|| {
        refusal(
            "missing-setting",
            format!("{key} must be a nonempty argument array"),
        )
    })?;
    let words = list
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|word| !word.contains('\0'))
                .map(str::to_owned)
                .ok_or_else(|| {
                    refusal(
                        "bad-setting",
                        format!("{key} must contain strings without NUL"),
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if words.first().is_none_or(|program| !absolute(program)) {
        return Err(refusal(
            "bad-setting",
            format!("{key} must start with an absolute path without dotted components or commas"),
        ));
    }
    Ok(words)
}

/// Executable selectors read from an owner-controlled workers settings file.
#[derive(Clone, Debug)]
pub struct ExecutionSettings {
    /// Exact driver program and fixed arguments.
    pub driver_argv: Vec<String>,
    /// Exact backend program and fixed arguments for each configured backend.
    pub backend_argv: std::collections::BTreeMap<String, Vec<String>>,
    /// The trusted file that supplied these values.
    pub path: PathBuf,
    /// Host source for backend vectors, when separate from the loop settings.
    pub host_settings_path: Option<PathBuf>,
    /// Validated loop runs root, when this settings file supplies one.
    pub runs_root: Option<PathBuf>,
}

impl ExecutionSettings {
    /// Carry selected values across the entry's clean environment boundary.
    #[must_use]
    pub fn environment(&self) -> Vec<String> {
        let mut evidence = serde_json::json!({"path": self.path, "driver_argv": self.driver_argv, "backend_argv": self.backend_argv});
        if let Some(path) = &self.host_settings_path {
            evidence["host_settings_path"] = serde_json::json!(path);
        }
        vec![
            format!("LANE_DRIVER_ARGV={}", serde_json::json!(self.driver_argv)),
            format!("LANE_BACKEND_ARGV={}", serde_json::json!(self.backend_argv)),
            format!("LANE_SETTINGS_EVIDENCE={}", evidence),
        ]
    }
}

/// Read executable selectors through the entry's pinned settings reader.
/// Ordinary entry may carry an empty backend map; a selected backend requires its vector.
///
/// # Errors
///
/// Refuses unsafe settings, a changed runs-root grant, or missing selectors.
pub fn read_execution_settings(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
    backend: Option<&str>,
) -> Result<ExecutionSettings, LoopError> {
    let path = crate::driver_launch::settings_path(caller_home, &row.name);
    let source = crate::driver_launch::read_driver_setting(&path, settings_owner()?)?;
    let table = validate_workers_settings(&source, &path)?;
    validate_workers_grant(&table, row, granted_root)?;
    let driver_argv = executable_argv(table.get("driver_argv"), "driver_argv")?;
    let empty = toml::Table::new();
    let vendors = match table.get("backend_argv").and_then(toml::Value::as_table) {
        Some(vendors) => vendors,
        None if backend.is_none() => &empty,
        None => {
            return Err(refusal(
                "missing-setting",
                "backend_argv is absent from workers settings",
            ));
        }
    };
    if let Some(backend) = backend {
        executable_argv(vendors.get(backend), &format!("backend_argv.{backend}"))?;
    }
    let backend_argv = vendors
        .iter()
        .map(|(name, value)| {
            executable_argv(Some(value), &format!("backend_argv.{name}"))
                .map(|argv| (name.clone(), argv))
        })
        .collect::<Result<_, _>>()?;
    Ok(ExecutionSettings {
        driver_argv,
        backend_argv,
        path,
        host_settings_path: None,
        runs_root: table
            .get("runs_root")
            .and_then(toml::Value::as_str)
            .map(PathBuf::from),
    })
}

/// Read loop driver settings and one complete owner host backend file.
///
/// # Errors
/// Refuses unsafe custody, malformed host grammar, or an absent selected backend.
pub fn read_host_execution_settings(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
    backend: &str,
    explicit_path: Option<&Path>,
) -> Result<ExecutionSettings, LoopError> {
    crate::driver_launch::DriverBackend::parse(backend)?;
    let per_loop = caller_home
        .join(".config/loops")
        .join(&row.name)
        .join("host-workers.toml");
    let path = explicit_path.map_or_else(
        || match std::fs::symlink_metadata(&per_loop) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::driver_launch::host_settings_path(caller_home)
            }
            _ => per_loop,
        },
        Path::to_path_buf,
    );
    let mut settings = read_execution_settings(caller_home, row, granted_root, None)?;
    let owner = settings_owner()?;
    let source = if explicit_path.is_some() {
        crate::driver_launch::read_explicit_host_setting(&path, owner)
    } else {
        crate::driver_launch::read_host_setting(&path, owner)
    }?;
    let table = validate_host_backend_settings(&source, &path)?;
    if !table.contains_key(backend) {
        return Err(refusal(
            "missing-setting",
            format!(
                "backend_argv.{backend} is absent from owner host settings {}",
                path.display()
            ),
        ));
    }
    settings.backend_argv = table;
    settings.host_settings_path = Some(path);
    Ok(settings)
}

fn validate_host_backend_settings(
    source: &str,
    path: &Path,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, LoopError> {
    let value: toml::Value = toml::from_str(source).map_err(|_| {
        refusal(
            "settings-toml",
            format!("{}: malformed TOML", path.display()),
        )
    })?;
    let table = value
        .as_table()
        .ok_or_else(|| refusal("bad-setting", "host settings must be a table"))?;
    if table.len() != 1 || !table.contains_key("backend_argv") {
        return Err(refusal(
            "bad-setting",
            format!(
                "owner host settings {} allow only backend_argv",
                path.display()
            ),
        ));
    }
    let backends = table
        .get("backend_argv")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            refusal(
                "bad-setting",
                format!(
                    "backend_argv must be a table in owner host settings {}",
                    path.display()
                ),
            )
        })?;
    backends
        .iter()
        .map(|(name, value)| {
            if name != "codex" && name != "claude" && name != "agy" {
                return Err(refusal(
                    "bad-setting",
                    format!(
                        "unknown host backend_argv key: {name} in owner host settings {}",
                        path.display()
                    ),
                ));
            }
            executable_argv(Some(value), &format!("backend_argv.{name}"))
                .map_err(|error| {
                    LoopError::refusal(format!(
                        "{} in owner host settings {}",
                        error.message(),
                        path.display()
                    ))
                })
                .map(|argv| (name.clone(), argv))
        })
        .collect()
}

fn positive(table: &toml::Table, key: &str) -> bool {
    table
        .get(key)
        .and_then(toml::Value::as_integer)
        .and_then(|value| u32::try_from(value).ok())
        .is_some_and(|value| value > 0)
}

fn valid_host(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_lowercase()
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        && !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
}

/// Validate the complete settings grammar used by both the entry and the lane.
///
/// # Errors
///
/// Refuses malformed values and names every unknown setting.
#[allow(clippy::too_many_lines)]
pub fn validate_workers_settings(source: &str, path: &Path) -> Result<toml::Table, LoopError> {
    let value: toml::Value = toml::from_str(source).map_err(|_| {
        refusal(
            "settings-toml",
            format!("{}: malformed TOML", path.display()),
        )
    })?;
    let table = value.as_table().ok_or_else(|| {
        refusal(
            "settings-toml",
            format!("{}: expected a table", path.display()),
        )
    })?;
    let allowed = [
        "runs_root",
        "backend_argv",
        "driver_argv",
        "entry_bin",
        "image_digest",
        "template_dir",
        "resources",
        "socket_dir",
        "vendor_hosts",
        "sandbox_mode",
        "retention",
        "attempt_wall_seconds",
        "context_threshold",
        "workspace_policy",
    ];
    if let Some(value) = table.get("workspace_policy") {
        validate_workspace_policy(value)?;
    }
    if let Some(error) = retired_setting(table) {
        return Err(error);
    }
    if let Some(key) = table.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(refusal(
            "unknown-setting",
            format!("{}: {key}", path.display()),
        ));
    }
    for key in ["runs_root", "entry_bin", "template_dir", "socket_dir"] {
        if let Some(value) = table.get(key) {
            let text = value
                .as_str()
                .ok_or_else(|| refusal("bad-setting", format!("{key} must be a string")))?;
            if !absolute(text) {
                return Err(refusal(
                    "bad-setting",
                    format!(
                        "{key} must be an absolute path without dotted components or commas: {text}"
                    ),
                ));
            }
        }
    }
    if let Some(value) = table.get("driver_argv") {
        executable_argv(Some(value), "driver_argv")?;
    }
    if let Some(value) = table.get("image_digest") {
        let text = value
            .as_str()
            .ok_or_else(|| refusal("bad-setting", "image_digest must be a string"))?;
        if text.len() != 71
            || !text.starts_with("sha256:")
            || !text[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refusal(
                "bad-setting",
                "image_digest must be sha256: followed by 64 lowercase hex digits",
            ));
        }
    }
    if let Some(value) = table.get("sandbox_mode")
        && !matches!(
            value.as_str(),
            Some("workspace-write" | "danger-full-access")
        )
    {
        return Err(refusal(
            "bad-setting",
            "sandbox_mode must be workspace-write or danger-full-access",
        ));
    }
    if let Some(value) = table.get("retention")
        && value.as_str() != Some("keep")
    {
        return Err(refusal("retention-policy", "retention must be keep"));
    }
    if let Some(value) = table.get("attempt_wall_seconds")
        && value
            .as_integer()
            .and_then(|seconds| u64::try_from(seconds).ok())
            .is_none_or(|seconds| seconds == 0)
    {
        return Err(refusal(
            "attempt-wall",
            "attempt_wall_seconds must be a positive integer",
        ));
    }
    if let Some(value) = table.get("context_threshold")
        && value
            .as_float()
            .is_none_or(|fraction| !fraction.is_finite() || fraction <= 0.0 || fraction >= 1.0)
    {
        return Err(refusal(
            "context-threshold",
            "context_threshold must be a finite fraction above zero and below one",
        ));
    }
    if let Some(value) = table.get("resources") {
        let resources = value
            .as_table()
            .ok_or_else(|| refusal("bad-setting", "resources must be an inline table"))?;
        if let Some(key) = resources
            .keys()
            .find(|key| !["memory_bytes", "pids_max", "cpu_shares"].contains(&key.as_str()))
        {
            return Err(refusal("unknown-setting", format!("resources.{key}")));
        }
        if resources
            .get("memory_bytes")
            .and_then(toml::Value::as_integer)
            .and_then(|value| u64::try_from(value).ok())
            .is_none_or(|value| value == 0)
        {
            return Err(refusal(
                "bad-setting",
                "missing or invalid resources.memory_bytes",
            ));
        }
        for key in ["pids_max", "cpu_shares"] {
            if !positive(resources, key) {
                return Err(refusal("bad-setting", format!("missing or invalid {key}")));
            }
        }
    }
    for key in ["backend_argv", "vendor_hosts"] {
        let Some(value) = table.get(key) else {
            continue;
        };
        let vendors = value
            .as_table()
            .ok_or_else(|| refusal("bad-setting", format!("{key} must be an inline table")))?;
        for (vendor, values) in vendors {
            if !["codex", "claude"].contains(&vendor.as_str()) {
                return Err(refusal(
                    "bad-setting",
                    format!("{key} has unknown vendor {vendor}"),
                ));
            }
            if key == "backend_argv" {
                executable_argv(Some(values), &format!("backend_argv.{vendor}"))?;
            }
            let list = values.as_array().ok_or_else(|| {
                refusal("bad-setting", format!("{key}.{vendor} must be an array"))
            })?;
            let mut seen = std::collections::BTreeSet::new();
            for (index, item) in list.iter().enumerate() {
                let text = item.as_str().ok_or_else(|| {
                    refusal(
                        "bad-setting",
                        format!("{key}.{vendor} must contain strings"),
                    )
                })?;
                if key == "backend_argv" && index == 0 && !absolute(text) {
                    return Err(refusal(
                        "bad-setting",
                        format!(
                            "{key} must be an absolute path without dotted components or commas: {text}"
                        ),
                    ));
                }
                if key == "vendor_hosts" && (!valid_host(text) || !seen.insert(text)) {
                    return Err(refusal(
                        "bad-setting",
                        format!("{key}.{vendor} has an invalid or repeated hostname: {text}"),
                    ));
                }
            }
            if key == "backend_argv" && list.is_empty() {
                return Err(refusal(
                    "bad-setting",
                    format!("{key}.{vendor} must be nonempty"),
                ));
            }
        }
    }
    Ok(table.clone())
}

/// Refuse settings that widen the registry's runs root.
///
/// On Windows two spellings of one existing directory agree as well, because letter case
/// and short names do not distinguish directories there.
///
/// # Errors
///
/// Refuses a widened root.
pub fn validate_workers_grant(
    table: &toml::Table,
    _row: &LoopRecord,
    runs_root: Option<&Path>,
) -> Result<(), LoopError> {
    if table
        .get("runs_root")
        .and_then(toml::Value::as_str)
        .is_some_and(|root| {
            !runs_root.is_some_and(|granted| same_directory(granted)(Path::new(root)) == Ok(true))
        })
    {
        return Err(refusal(
            "settings-grant",
            "runs_root differs from the registry row",
        ));
    }
    Ok(())
}

/// A loop publishes policy identities, not per-run workspace configuration.
fn validate_workspace_policy(value: &toml::Value) -> Result<(), LoopError> {
    let table = value
        .as_table()
        .filter(|table| table.len() == 2)
        .ok_or_else(|| {
            refusal(
                "bad-setting",
                "workspace_policy requires exactly quick_policy_digest and blacklist_digest",
            )
        })?;
    for key in ["quick_policy_digest", "blacklist_digest"] {
        if table
            .get(key)
            .and_then(toml::Value::as_str)
            .is_none_or(|digest| {
                digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return Err(refusal(
                "bad-setting",
                "workspace_policy requires lowercase SHA-256 digests",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod workspace_policy_tests {
    use super::*;
    /// ´claim:loophome:workspace-policy-reader-requires-both-published-digests´
    /// ´test:unit:workspace-policy-reader-requires-both-published-digests´
    #[test]
    fn workspace_policy_reader_requires_both_published_digests() {
        let source = format!(
            "workspace_policy = {{ quick_policy_digest = {:?}, blacklist_digest = {:?} }}",
            "a".repeat(64),
            "b".repeat(64)
        );
        validate_workers_settings(&source, Path::new("/fixture/workers.toml"))
            .expect("published identities");
        for bad in [
            source.replace(&"a".repeat(64), "short"),
            source.replace("blacklist_digest", "other_digest"),
            source.replace("quick_policy_digest", "extra = 1, quick_policy_digest"),
        ] {
            assert!(validate_workers_settings(&bad, Path::new("/fixture/workers.toml")).is_err());
        }
    }

    /// # Panics
    /// Panics if boxed workers settings admit an Agy backend or vendor host.
    /// ´claim:loophome:boxed-workers-settings-reject-agy-vendor´
    /// ´test:unit:boxed-workers-settings-reject-agy-vendor´
    #[test]
    fn boxed_workers_settings_reject_agy_vendor() {
        for source in [
            "backend_argv = { agy = [\"/usr/bin/agy\"] }",
            "vendor_hosts = { agy = [\"example.invalid\"] }",
        ] {
            let error = validate_workers_settings(source, Path::new("/fixture/workers.toml"))
                .expect_err("boxed Agy must refuse");
            assert!(error.message().contains("unknown vendor agy"));
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::Path;

    use superloop_cli_common::platform::identity::{Principal, TokenIdentity};

    use super::{
        owner_executable, platform_file, settings_owner, validate_workers_grant,
        validate_workers_settings,
    };
    use crate::LoopError;
    use crate::allocations::tests::junction;
    use crate::driver_launch::tests::{Profile, alpha, open_to_a_worker, private, with_depositor};
    use crate::registry::Boundary;

    fn settings(source: &str) -> Result<toml::Table, LoopError> {
        validate_workers_settings(source, Path::new("workers.toml"))
    }

    #[track_caller]
    fn assert_refused(result: Result<(), LoopError>, kind: &str, part: &str) {
        let refusal = result.expect_err(part);
        assert_eq!(refusal.status(), 2);
        assert!(refusal.message().starts_with(kind), "{refusal}");
        assert!(refusal.message().contains(part), "{part}: {refusal}");
    }

    /// ´claim:loophome:windows-settings-accept-plain-drive-paths-only´
    /// ´test:unit:windows-settings-accept-plain-drive-paths-only´
    #[test]
    fn windows_settings_accept_plain_drive_paths_only() {
        for path in [r"D:\runs\alpha", "D:/runs/alpha", r"\\?\D:\runs"] {
            settings(&format!(
                "runs_root = '{path}'\ndriver_argv = ['{path}', '..']\nbackend_argv = {{ codex = ['{path}'] }}"
            ))
            .expect(path);
        }
        for path in [
            "/usr/bin/codex",
            r"\runs",
            r"D:runs",
            r"runs\alpha",
            r"D:\runs\..\other",
            "D:/runs/./alpha",
            r"\\host\share\runs",
            r"\\.\pipe\runs",
            r"D:\runs\a:b",
            r"D:\runs\nul",
            r"D:\runs\a.",
            r"D:\runs\a,b",
        ] {
            for source in [
                format!("runs_root = '{path}'"),
                format!("driver_argv = ['{path}']"),
                format!("backend_argv = {{ codex = ['{path}'] }}"),
            ] {
                let refusal = settings(&source).expect_err(&source);
                assert_eq!(refusal.status(), 2);
                assert!(refusal.message().starts_with("bad-setting: "), "{refusal}");
            }
        }
        let retired = settings(r"driver_bin = 'D:\retired\codex-lane.exe'").expect_err("retired");
        assert!(
            retired
                .message()
                .starts_with("retired-setting: driver_bin; set driver_argv = ["),
            "{retired}"
        );
    }

    /// ´claim:loophome:windows-runs-root-grant-matches-one-directory-and-refuses-a-link-to-it´
    /// ´test:unit:windows-runs-root-grants-compare-directories´
    #[test]
    fn windows_runs_root_grants_compare_directories() {
        let profile = Profile::new("grants");
        let runs = profile.directory("Runs", &private());
        let other = profile.directory("other", &private());
        let link = profile.0.join("link");
        junction(&link, &runs);
        let absent = profile.0.join("absent");
        let agrees = |selected: &Path, granted: Option<&Path>| {
            let table =
                settings(&format!("runs_root = '{}'", selected.display())).expect("settings");
            validate_workers_grant(&table, &alpha(Boundary::Owner), granted).is_ok()
        };
        let observed = [
            agrees(&runs, Some(&runs)),
            agrees(&profile.0.join("rUNS"), Some(&runs)),
            agrees(&absent, Some(&absent)),
            agrees(&other, Some(&runs)),
            agrees(&profile.0.join("ABSENT"), Some(&absent)),
            agrees(&link, Some(&runs)),
            agrees(&runs, None),
        ];
        std::fs::remove_dir(&link).expect("link removal");
        assert_eq!(observed, [true, true, true, false, false, false, false]);
    }

    /// ´claim:loophome:windows-owner-programs-are-exe-files-on-a-trusted-path´
    /// ´test:unit:windows-owner-programs-are-trusted-exe-files´
    #[test]
    fn windows_owner_programs_are_trusted_exe_files() {
        let check = |path: &Path| owner_executable(path, settings_owner().expect("own identity"));
        let refused =
            |path: &Path, part: &str| assert_refused(check(path), "owner-program: ", part);
        let profile = Profile::new("programs");
        let program = profile.file("tool.EXE", &private(), "");
        check(&program).expect("own program");
        let system = crate::planner::system_root().expect("system folder");
        check(&system.join(r"System32\cmd.exe")).expect("host program");

        for name in ["tool.cmd", "tool.bat", "tool"] {
            let script = profile.file(name, &private(), "");
            refused(&script, "is not an .exe program");
        }
        refused(Path::new("tool.exe"), "is not a plain absolute path");
        refused(&profile.0.join("absent.exe"), "no object has this name");
        profile.directory("folder.exe", &private());
        refused(&profile.0.join("folder.exe"), "is a file where");

        profile.directory("open", &with_depositor());
        let planted = profile.file("open/tool.exe", &private(), "");
        refused(&planted, "untrusted-replacer");
        let link = profile.0.join("link");
        junction(&link, &profile.0);
        refused(&link.join("tool.exe"), "is a link");
        std::fs::remove_dir(&link).expect("link removal");
        open_to_a_worker(&program);
        refused(&program, "untrusted-replacer");
    }

    /// The tokens are values here, so the case holds with and without elevation.
    ///
    /// ´claim:loophome:windows-platform-files-belong-to-the-host-and-not-to-their-caller´
    /// ´test:unit:windows-platform-files-are-out-of-the-callers-reach´
    #[test]
    fn windows_platform_files_are_out_of_the_callers_reach() {
        let system = crate::planner::system_root().expect("system folder");
        let program = system.join(r"System32\cmd.exe");
        let mut caller = TokenIdentity::current().expect("own token");
        caller.groups.clear();
        platform_file(&program, &caller).expect("host program");
        let refused = |path: &Path, caller: &TokenIdentity, part: &str| {
            assert_refused(platform_file(path, caller), "platform-file: ", part);
        };
        refused(
            &system.join("absent.exe"),
            &caller,
            "no object has this name",
        );
        let profile = Profile::new("platform");
        let own = profile.file("tool.exe", &private(), "");
        refused(&own, &caller, "untrusted-replacer");
        let administrators = Principal::administrators().expect("administrators");
        caller.groups.push(administrators);
        refused(&program, &caller, "the caller controls");
        caller.groups.clear();
        caller.user = Principal::installer().expect("installer");
        refused(&program, &caller, "the caller controls");
    }
}
