//! One owner registration for a door node and its deterministic SSH derivatives.

use std::fmt::Write as _;
#[cfg(unix)]
use std::os::fd::AsFd;
use std::path::Path;

#[cfg(unix)]
use nix::unistd::Uid;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, DirError};

use crate::account::Account;
#[cfg(unix)]
use crate::install::lock_loop_config;
#[cfg(unix)]
use crate::install_door::publish_node_file;
use crate::{error::LaneError, pinned};

const RECORD: &str = "door-node-registration.json";
const LEAVES: [&str; 2] = ["door-ssh_config", "door-known_hosts"];

/// Lock file of a loop's configuration folder, which itself cannot be locked on Windows.
/// Every Windows program that writes the folder takes the same lock.
#[cfg(windows)]
pub(crate) const CONFIG_LOCK: &str = "loop-config.lock";

/// The value that leaves the SSH client without a global host-key list.
#[cfg(unix)]
const NO_GLOBAL_HOSTS: Option<&str> = Some("/dev/null");
/// The value that leaves the SSH client without a global host-key list. It is not
/// measured for the bundled Windows client, and a value that the client reads as another
/// file would let that file vouch for a host key.
#[cfg(windows)]
const NO_GLOBAL_HOSTS: Option<&str> = None;

fn invalid(detail: impl Into<String>) -> LaneError {
    LaneError::input("door-node-registration", detail)
}

fn read(config: &Path, name: &str) -> Result<Option<Vec<u8>>, LaneError> {
    let owner_home = config
        .ancestors()
        .nth(3)
        .ok_or_else(|| invalid("configuration has no owner home"))?;
    #[cfg(unix)]
    let owner = Uid::effective().as_raw();
    #[cfg(windows)]
    let owner = Account::Owner;
    pinned::read_private_optional(owner_home, &config.join(name), owner, 0o600, 65_536)
}

/// The caller's held configuration directory.
pub(crate) trait ConfigDirectory {
    /// Read an optional owner-private leaf of at most 65,536 bytes.
    fn leaf(&self, name: &str, owner: Account) -> Result<Option<Vec<u8>>, LaneError>;
    /// Whether any object, a link included, has this name.
    fn present(&self, name: &str) -> Result<bool, LaneError>;
}

/// The directory is a descriptor; a leaf has the owner and mode 0600.
#[cfg(unix)]
impl<T: AsFd> ConfigDirectory for T {
    fn leaf(&self, name: &str, owner: Account) -> Result<Option<Vec<u8>>, LaneError> {
        crate::door::read_owner_leaf_optional(self, name, owner)
    }

    fn present(&self, name: &str) -> Result<bool, LaneError> {
        match nix::sys::stat::fstatat(self, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(nix::errno::Errno::ENOENT) => Ok(false),
            Err(error) => Err(invalid(format!("{name}: {error}"))),
        }
    }
}

/// The directory is a handle; a leaf has one name and carries the owner's access rule
/// alone.
#[cfg(windows)]
impl ConfigDirectory for Dir {
    fn leaf(&self, name: &str, owner: Account) -> Result<Option<Vec<u8>>, LaneError> {
        let path = Path::new(name);
        let refusal = |detail| LaneError::input("door-compute-registration", detail);
        match self.open_file(path, Access::Read) {
            Ok(file) => {
                pinned::read_held(file, path, &pinned::private_policy(owner, 0o600)?, 65_536)
                    .map(Some)
                    .map_err(|error| refusal(error.detail))
            }
            Err(DirError::NotFound) => Ok(None),
            Err(error) => Err(refusal(format!(
                "{name}: {}",
                crate::host_refusal::detail(&error)
            ))),
        }
    }

    fn present(&self, name: &str) -> Result<bool, LaneError> {
        crate::held::exists_no_follow(self, name)
            .map_err(|error| invalid(format!("{name}: {error}")))
    }
}

/// Hold a configuration folder that carries the owner's rule alone, and create nothing.
#[cfg(windows)]
pub(crate) fn hold_loop_config(config: &Path) -> Result<crate::held::HeldDir, LaneError> {
    let refusal = |reason: &dyn std::fmt::Display| {
        LaneError::input("install-lock", format!("{}: {reason}", config.display()))
    };
    let (Some(parent), Some(name)) = (config.parent(), config.file_name().and_then(|n| n.to_str()))
    else {
        return Err(refusal(&"path names no folder"));
    };
    let owner = crate::held::current_owner().map_err(|error| refusal(&error))?;
    let parent = pinned::hold_directory(parent, Account::Owner)?;
    crate::held::open_child(&parent, name, &owner).map_err(|error| refusal(&error))
}

/// Lock the loop's configuration against another writer without waiting.
///
/// The folder carries the owner's rule alone. A dry run takes a shared lock; it creates
/// the empty lock file when none exists, and nothing else.
#[cfg(windows)]
pub(crate) fn lock_loop_config(
    config: &Path,
    dry_run: bool,
) -> Result<crate::held::HeldLock, LaneError> {
    use crate::held::{LockError, LockFile, LockMode, current_owner};

    let refusal = |kind, reason: &dyn std::fmt::Display| {
        LaneError::input(kind, format!("{}: {reason}", config.display()))
    };
    let folder = hold_loop_config(config)?;
    let owner = current_owner().map_err(|error| refusal("install-lock", &error))?;
    let mode = if dry_run {
        LockMode::Shared
    } else {
        LockMode::Exclusive
    };
    LockFile::open_or_create(&folder, CONFIG_LOCK, &owner)
        .map_err(LockError::from)
        .and_then(|file| file.try_lock(mode))
        .map_err(|error| match error {
            LockError::Busy => refusal(
                "install-busy",
                &"another prepare, build, install, install-door, repair, launch, record-hosts, rotate, register-door-node, pause, resume or rewrite-launch-reports of this loop holds the configuration",
            ),
            LockError::Failed(_) => refusal("install-lock", &error),
        })
}

/// Replace a node file as a whole by one that carries the owner's rule alone, and read it
/// back. Every folder above it resists replacement by others.
#[cfg(windows)]
fn publish_node_file(config: &Path, name: &str, bytes: &[u8]) -> Result<(), LaneError> {
    let _held = pinned::hold_directory(config, Account::Owner)?;
    crate::build::publish(&config.join(name), bytes)
        .map_err(|error| LaneError::operation("install-door-replace", error.detail))?;
    if read(config, name)?.as_deref() != Some(bytes) {
        return Err(LaneError::operation(
            "install-door-verify",
            "replaced file is absent or differs",
        ));
    }
    Ok(())
}

fn word<'a>(value: &'a Value, key: &str) -> Result<&'a str, LaneError> {
    value[key]
        .as_str()
        .ok_or_else(|| invalid(format!("{RECORD}: {key} is absent or invalid")))
}

fn token(text: &str, extra: &[u8], limit: usize) -> bool {
    !text.is_empty()
        && text.len() <= limit
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn decode_key(encoded: &str) -> Option<Vec<u8>> {
    let unpadded = encoded.trim_end_matches('=');
    let padding = encoded.len() - unpadded.len();
    if padding > 2 || (padding != 0 && encoded.len() % 4 != 0) || unpadded.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::new();
    let mut pending = 0_u32;
    let mut bits = 0;
    for byte in unpadded.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        pending = (pending << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((pending >> bits) & 255).ok()?);
            pending &= (1 << bits) - 1;
        }
    }
    (pending == 0 && (padding == 0 || padding == (4 - unpadded.len() % 4) % 4)).then_some(bytes)
}

fn key_field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, remaining) = bytes.split_at_checked(4)?;
    let length = usize::try_from(u32::from_be_bytes(length.try_into().ok()?)).ok()?;
    let (field, remaining) = remaining.split_at_checked(length)?;
    *bytes = remaining;
    Some(field)
}

fn valid_key(algorithm: &str, encoded: &str) -> bool {
    let Some(decoded) = decode_key(encoded) else {
        return false;
    };
    let mut bytes = decoded.as_slice();
    if key_field(&mut bytes) != Some(algorithm.as_bytes()) {
        return false;
    }
    let valid = match algorithm {
        "ssh-ed25519" => key_field(&mut bytes).is_some_and(|key| key.len() == 32),
        "ssh-rsa" => {
            key_field(&mut bytes).is_some_and(|key| !key.is_empty())
                && key_field(&mut bytes).is_some_and(|key| !key.is_empty())
        }
        _ => algorithm.strip_prefix("ecdsa-sha2-").is_some_and(|curve| {
            key_field(&mut bytes) == Some(curve.as_bytes())
                && key_field(&mut bytes).is_some_and(|point| {
                    point.first() == Some(&4)
                        && point.len()
                            == match curve {
                                "nistp256" => 65,
                                "nistp384" => 97,
                                "nistp521" => 133,
                                _ => 0,
                            }
                })
        }),
    };
    valid && bytes.is_empty()
}

fn validate(value: &Value, loop_name: &str) -> Result<(), LaneError> {
    let keys = [
        "schema", "loop", "alias", "node", "address", "port", "user", "host_key",
    ];
    if value.get("node").is_none() {
        return Err(invalid(format!(
            "{RECORD}: node is absent; run register-door-node with --node"
        )));
    }
    if value.as_object().is_none_or(|object| {
        object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key))
    }) || value["schema"] != 1
        || value["loop"] != loop_name
    {
        return Err(invalid(format!("{RECORD}: schema, loop or fields differ")));
    }
    for (key, extra, limit) in [
        ("alias", b"-".as_slice(), 80),
        ("user", b"-_.".as_slice(), 80),
    ] {
        if !token(word(value, key)?, extra, limit) {
            return Err(invalid(format!("{RECORD}: {key} is invalid")));
        }
    }
    let node = word(value, "node")?;
    if node.is_empty()
        || node.len() > 80
        || !node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(invalid(format!("{RECORD}: node is invalid")));
    }
    let address = word(value, "address")?;
    if address.parse::<std::net::IpAddr>().is_err() && !token(address, b"-.", 253) {
        return Err(invalid(format!("{RECORD}: address is invalid")));
    }
    if !value["port"]
        .as_u64()
        .is_some_and(|port| (1..=65_535).contains(&port))
    {
        return Err(invalid(format!("{RECORD}: port is invalid")));
    }
    let key = word(value, "host_key")?;
    let Some((algorithm, encoded)) = key.split_once(' ') else {
        return Err(invalid(format!("{RECORD}: host_key requires TYPE BASE64")));
    };
    if !matches!(
        algorithm,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
    ) || encoded.is_empty()
        || encoded.len() > 16_384
        || !valid_key(algorithm, encoded)
    {
        return Err(invalid(format!("{RECORD}: host_key is invalid")));
    }
    Ok(())
}

/// Spell the known-hosts path as one literal SSH configuration value.
#[cfg(unix)]
fn ssh_literal(path: &Path) -> Option<String> {
    path.to_str()
        .filter(|path| {
            path.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .map(str::to_owned)
}

/// Spell a path as one literal SSH configuration value: a drive and
/// forward slashes, because the client can read a backslash as an escape.
///
/// A space stands only between double quotes. The client expands percent signs and
/// `${`, so they and every other character are refused, not escaped.
#[cfg(windows)]
pub(crate) fn ssh_literal(path: &Path) -> Option<String> {
    let text = path.to_str()?.replace('\\', "/");
    let (drive, rest) = text.split_once(":/")?;
    let literal = matches!(drive.as_bytes(), [letter] if letter.is_ascii_alphabetic())
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._- ".contains(&byte));
    let quote = if rest.contains(' ') { "\"" } else { "" };
    literal.then(|| format!("{quote}{text}{quote}"))
}

fn no_global_hosts() -> Result<&'static str, LaneError> {
    NO_GLOBAL_HOSTS.ok_or_else(|| {
        LaneError::input(
            "unmeasured-combination",
            "register-door-node requires a measured SSH client value for no global host-key list",
        )
    })
}

fn derive(value: &Value, config: &Path) -> Result<[String; 2], LaneError> {
    derive_with(value, config, no_global_hosts()?)
}

fn derive_with(
    value: &Value,
    config: &Path,
    no_global_hosts: &str,
) -> Result<[String; 2], LaneError> {
    let alias = word(value, "alias")?;
    let address = word(value, "address")?;
    let user = word(value, "user")?;
    let key = word(value, "host_key")?;
    let port = value["port"]
        .as_u64()
        .ok_or_else(|| invalid("port is invalid"))?;
    let known = ssh_literal(&config.join(LEAVES[1]))
        .ok_or_else(|| invalid("known-hosts path is not an absolute SSH literal"))?;
    if !config.is_absolute() {
        return Err(invalid("configuration directory is not absolute"));
    }
    let host = if port == 22 {
        address.to_owned()
    } else {
        format!("[{address}]:{port}")
    };
    Ok([
        format!(
            "# Registered host key: {key}\nHost {alias}\n  HostName {address}\n  Port {port}\n  User {user}\n  UserKnownHostsFile {known}\n  GlobalKnownHostsFile {no_global_hosts}\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n  BatchMode yes\n  ServerAliveInterval 30\n  ServerAliveCountMax 4\n"
        ),
        format!("{host} {key}\n"),
    ])
}

fn check_alias(config: &Path, value: &Value) -> Result<bool, LaneError> {
    check_alias_bytes(read(config, "door-compute-registration.json")?, value)
}

fn check_alias_bytes(bytes: Option<Vec<u8>>, value: &Value) -> Result<bool, LaneError> {
    let Some(bytes) = bytes else {
        return Ok(false);
    };
    let route: Value =
        serde_json::from_slice(&bytes).map_err(|error| invalid(error.to_string()))?;
    if route["alias"] != value["alias"] {
        return Err(LaneError::input(
            "door-node-alias",
            "door-compute-registration.json alias differs from door-node-registration.json",
        ));
    }
    Ok(true)
}

/// A measured transport publication; installation holds the configuration lock.
pub(crate) struct Plan {
    pub(crate) actions: Vec<Value>,
    bytes: [String; 2],
}

impl Plan {
    pub(crate) fn changed(&self) -> u64 {
        self.actions
            .iter()
            .filter(|row| row["action"] != "unchanged")
            .count() as u64
    }

    pub(crate) fn apply(&self, config: &Path) -> Result<(), LaneError> {
        for ((name, bytes), action) in LEAVES.iter().zip(&self.bytes).zip(&self.actions) {
            if action["action"] != "unchanged" {
                publish_node_file(config, name, bytes.as_bytes())?;
            }
        }
        Ok(())
    }
}

fn measured(
    value: &Value,
    config: &Path,
    no_global_hosts: &str,
    mut read: impl FnMut(&str) -> Result<Option<Vec<u8>>, LaneError>,
) -> Result<Plan, LaneError> {
    let bytes = derive_with(value, config, no_global_hosts)?;
    let actions = LEAVES.iter().zip(&bytes).map(|(name, after)| {
        let before = read(name)?;
        let before = before.map(String::from_utf8).transpose().map_err(|_| invalid(format!("{name}: not UTF-8")))?;
        Ok(json!({"path":config.join(name),"before":before,"after":after,
            "action":if before.as_ref() == Some(after) { "unchanged" } else if before.is_some() { "replace" } else { "create" }}))
    }).collect::<Result<Vec<_>, LaneError>>()?;
    Ok(Plan { actions, bytes })
}

fn missing(directory: &impl ConfigDirectory) -> Result<LaneError, LaneError> {
    let mut files = Vec::new();
    for name in LEAVES {
        if directory.present(name)? {
            files.push(name);
        }
    }
    Ok(if files.is_empty() {
        LaneError::input(
            "door-node-missing",
            format!("{RECORD} is absent; register-door-node is required"),
        )
    } else {
        LaneError::input(
            "door-node-unregistered-files",
            format!(
                "{} without {RECORD}; register-door-node is required",
                files.join(", ")
            ),
        )
    })
}

fn registration(bytes: &[u8], loop_name: &str) -> Result<Value, LaneError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|error| invalid(format!("{RECORD}: {error}")))?;
    validate(&value, loop_name)?;
    Ok(value)
}

/// Read the loop's registered route for a launch context, without treating a
/// workspace declaration's node name as authentication of the route.
#[cfg_attr(
    all(windows, not(test)),
    expect(dead_code, reason = "the workspace launch is Unix code")
)]
pub(crate) fn workspace_alias(
    owner_home: &Path,
    loop_name: &str,
    node: &str,
    owner: Account,
) -> Result<String, LaneError> {
    let config = owner_home.join(".config/loops").join(loop_name);
    let directory = crate::pinned::open_protected(owner_home, &config, owner)?;
    let bytes = directory
        .leaf(RECORD, owner)?
        .ok_or_else(|| invalid(format!("{RECORD}: re-register the door node")))?;
    let value = registration(&bytes, loop_name)?;
    check_alias_bytes(
        directory.leaf("door-compute-registration.json", owner)?,
        &value,
    )?;
    if value["node"] != node {
        return Err(invalid("registered node differs from workspace grant"));
    }
    Ok(word(&value, "alias")?.to_owned())
}

/// Measure the registration and derivatives beneath the installer's held directory.
pub(crate) fn plan(
    directory: &impl ConfigDirectory,
    config: &Path,
    loop_name: &str,
    owner: Account,
) -> Result<Option<Plan>, LaneError> {
    let read = |name: &str| directory.leaf(name, owner);
    let Some(bytes) = read(RECORD)? else {
        let refusal = missing(directory)?;
        if refusal.kind == "door-node-unregistered-files"
            || directory.present("door-compute-registration.json")?
        {
            return Err(refusal);
        }
        return Ok(None);
    };
    let value = registration(&bytes, loop_name)?;
    check_alias_bytes(read("door-compute-registration.json")?, &value)?;
    measured(&value, config, no_global_hosts()?, read).map(Some)
}

/// Compare the transport's pinned bytes with facts read beneath its held directory.
pub(crate) fn verify(
    directory: &impl ConfigDirectory,
    config: &Path,
    loop_name: &str,
    alias: &str,
    pin: Option<&[u8]>,
    owner: Account,
) -> Result<String, LaneError> {
    let Some(bytes) = directory.leaf(RECORD, owner)? else {
        return Err(missing(directory)?);
    };
    let value = registration(&bytes, loop_name)?;
    if value["alias"] != alias {
        return Err(LaneError::input(
            "door-node-alias",
            "door-compute-registration.json alias differs from door-node-registration.json",
        ));
    }
    let derived = derive(&value, config)?;
    let known = directory.leaf(LEAVES[1], owner)?;
    if pin != Some(derived[0].as_bytes()) || known.as_deref() != Some(derived[1].as_bytes()) {
        return Err(LaneError::input(
            "door-node-derived-drift",
            "door-ssh_config or door-known_hosts differs from door-node-registration.json; run install-door",
        ));
    }
    Ok(word(&value, "node")?.to_owned())
}

fn arguments(args: &[String]) -> Result<(Value, bool, Option<String>), LaneError> {
    let Some(loop_name) = args.first() else {
        return Err(invalid("register-door-node requires LOOP"));
    };
    loop_home::validate_name(loop_name).map_err(|error| invalid(error.message()))?;
    let mut value = json!({"schema":1,"loop":loop_name});
    let mut dry_run = false;
    let mut digest = None;
    let mut words = args[1..].iter();
    while let Some(flag) = words.next() {
        if flag == "--dry-run" && !dry_run {
            dry_run = true;
            continue;
        }
        let field = match flag.as_str() {
            "--alias" => "alias",
            "--node" => "node",
            "--address" => "address",
            "--port" => "port",
            "--user" => "user",
            "--host-key" => "host_key",
            "--expect-digest" if digest.is_none() => "digest",
            _ => return Err(invalid(format!("unknown or repeated argument {flag}"))),
        };
        let text = words
            .next()
            .ok_or_else(|| invalid(format!("{flag} requires a value")))?;
        if field == "digest" {
            digest = Some(text.clone());
            continue;
        }
        if value.get(field).is_some() {
            return Err(invalid(format!("repeated argument {flag}")));
        }
        value[field] = if field == "port" {
            json!(
                text.parse::<u16>()
                    .map_err(|_| invalid("port is invalid"))?
            )
        } else {
            json!(text)
        };
    }
    if dry_run == digest.is_some() {
        return Err(invalid(
            "select exactly one of --dry-run or --expect-digest HEX",
        ));
    }
    validate(&value, loop_name)?;
    Ok((value, dry_run, digest))
}

/// Register public node facts using a preview bound to the measured prior files.
///
/// # Errors
/// Refuses invalid fields, unsafe files, busy configuration or a stale preview digest. A
/// host whose SSH client value is unmeasured refuses valid fields before it opens a path.
pub fn run(owner_home: &Path, args: &[String]) -> Result<Value, LaneError> {
    let started = std::time::Instant::now();
    let request = arguments(args)?;
    register(owner_home, request, no_global_hosts()?, started)
}

fn register(
    owner_home: &Path,
    (value, dry_run, expected): (Value, bool, Option<String>),
    no_global_hosts: &str,
    started: std::time::Instant,
) -> Result<Value, LaneError> {
    let loop_name = word(&value, "loop")?;
    let config = owner_home.join(".config/loops").join(loop_name);
    let _lock = lock_loop_config(&config, dry_run)?;
    let registry = loop_home::load_registry(&loop_home::registry_path(
        std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(),
        owner_home,
    ))
    .map_err(|error| invalid(error.message()))?;
    registry
        .row(loop_name, owner_home)
        .map_err(|error| invalid(error.message()))?;
    check_alias(&config, &value)?;
    let before = read(&config, RECORD)?;
    let before = before
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| invalid("registration is not UTF-8"))?;
    let after =
        serde_json::to_string_pretty(&value).map_err(|error| invalid(error.to_string()))? + "\n";
    let plan = measured(&value, &config, no_global_hosts, |name| read(&config, name))?;
    let preview = json!({"registration":{"path":config.join(RECORD),"before":before,"after":after},"transport":plan.actions});
    let serialized = serde_json::to_vec(&preview).map_err(|error| invalid(error.to_string()))?;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(&serialized) {
        write!(digest, "{byte:02x}").map_err(|error| invalid(error.to_string()))?;
    }
    let changed = before.as_ref() != Some(&after);
    if !dry_run {
        if expected.as_deref() != Some(&digest) {
            return Err(LaneError::input(
                "door-node-digest",
                "preview changed; repeat register-door-node --dry-run",
            ));
        }
        if changed {
            publish_node_file(&config, RECORD, after.as_bytes())?;
        }
    }
    Ok(
        json!({"schema":1,"command":"register-door-node","loop":loop_name,"dry_run":dry_run,
        "changed":changed,"preview":preview,"preview_sha256":digest,"wall_seconds":started.elapsed().as_secs_f64()}),
    )
}

#[cfg(all(test, unix))]
pub(crate) fn fixture(config: &Path) -> Vec<u8> {
    fixture_for(config, "fixture")
}

#[cfg(all(test, unix))]
pub(crate) fn fixture_for(config: &Path, alias: &str) -> Vec<u8> {
    use std::os::unix::fs::PermissionsExt as _;
    let value = json!({"schema":1,"loop":"alpha","alias":alias,"node":"fixture-node","address":"192.0.2.1","port":2222,"user":"fixture","host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
    let bytes = derive(&value, config).expect("node derivatives");
    for (name, contents) in [
        (RECORD, serde_json::to_vec(&value).expect("node record")),
        (LEAVES[0], bytes[0].as_bytes().to_vec()),
        (LEAVES[1], bytes[1].as_bytes().to_vec()),
    ] {
        let path = config.join(name);
        std::fs::write(&path, contents).expect("fixture file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("fixture mode");
    }
    bytes[0].as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ´test:unit:door-node-derived-config-pins-compute-keepalive´
    #[cfg(unix)]
    #[test]
    fn door_node_derived_config_pins_compute_keepalive() {
        let value = json!({"schema":1,"loop":"alpha","alias":"fixture","node":"fixture-node","address":"192.0.2.1","port":22,"user":"account","host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
        let [config, _] = derive(&value, Path::new("/owner/config")).expect("derived config");
        assert_eq!(config.matches("  ServerAliveInterval 30\n").count(), 1);
        assert_eq!(config.matches("  ServerAliveCountMax 4\n").count(), 1);
    }

    /// # Panics
    /// Panics only if malformed public facts pass registration validation.
    /// ´test:unit:door-node-facts-refuse-injection-and-malformed-keys´
    #[test]
    fn door_node_facts_refuse_injection_and_malformed_keys() {
        let value = json!({"schema":1,"loop":"alpha","alias":"fixture","node":"fixture-node","address":"192.0.2.1","port":22,"user":"account","host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
        validate(&value, "alpha").expect("valid public key");
        for (field, invalid) in [
            ("alias", json!("*")),
            ("node", json!("node\nother")),
            ("address", json!("node\nProxyCommand false")),
            ("user", json!("-option")),
            ("port", json!(0)),
            ("port", json!(65536)),
            ("host_key", json!("ssh-ed25519 AAAA")),
            (
                "host_key",
                json!(
                    "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                ),
            ),
            (
                "host_key",
                json!(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA comment"
                ),
            ),
            ("extra", json!(true)),
        ] {
            let mut changed = value.clone();
            changed[field] = invalid;
            assert_eq!(
                validate(&changed, "alpha").expect_err("invalid field").kind,
                "door-node-registration"
            );
        }
        let mut missing = value;
        missing.as_object_mut().unwrap().remove("node");
        let error = validate(&missing, "alpha").expect_err("node is required");
        assert_eq!(error.kind, "door-node-registration");
        assert!(error.detail.contains("register-door-node"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    use serde_json::{Value, json};
    use superloop_cli_common::platform::dir::{Access, Dir};

    use super::{
        CONFIG_LOCK, ConfigDirectory as _, LEAVES, RECORD, arguments, derive_with,
        lock_loop_config, measured, plan, register, run, ssh_literal, verify, workspace_alias,
    };
    use crate::account::Account;
    use crate::error::LaneError;
    use crate::pinned::fixtures::{file, folder, junction, private, shared};
    use crate::pinned::read_private;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    /// A stand-in for the value that only a measurement can name.
    const EMPTY: &str = "empty-list-fixture";

    fn words(alias: &str, last: &[&str]) -> Vec<String> {
        [
            "alpha",
            "--alias",
            alias,
            "--node",
            "fixture-node",
            "--address",
            "192.0.2.1",
            "--port",
            "2222",
            "--user",
            "fixture",
            "--host-key",
            KEY,
        ]
        .iter()
        .chain(last)
        .map(|word| (*word).to_owned())
        .collect()
    }

    fn call(home: &Path, words: &[String]) -> Result<Value, LaneError> {
        register(home, arguments(words)?, EMPTY, Instant::now())
    }

    fn preview(home: &Path, alias: &str) -> String {
        let report = call(home, &words(alias, &["--dry-run"])).expect("preview");
        report["preview_sha256"]
            .as_str()
            .expect("digest")
            .to_owned()
    }

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().expect("fixture");
        let loops = folder(
            &folder(root.path(), ".config", &private()),
            "loops",
            &private(),
        );
        file(
            &loops,
            "registry.toml",
            &private(),
            b"namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"alpha\", launch = \"src\", boundary = \"owner\" }]\n",
        );
        let config = folder(&loops, "alpha", &private());
        (root, config)
    }

    fn held(config: &Path) -> Dir {
        Dir::open_root_with(config, Access::Traverse).expect("held configuration")
    }

    /// ´test:unit:windows-known-hosts-path-is-one-literal-ssh-value´
    #[test]
    fn windows_known_hosts_path_is_one_literal_ssh_value() {
        let spelled = |path: &str| ssh_literal(Path::new(path));
        for (path, expected) in [
            (r"C:\profiles\owner\known", "C:/profiles/owner/known"),
            (r"d:\profiles/owner\known", "d:/profiles/owner/known"),
            (
                r"C:\profiles\an owner\known",
                "\"C:/profiles/an owner/known\"",
            ),
        ] {
            assert_eq!(spelled(path).as_deref(), Some(expected));
        }
        for path in [
            r"C:\profiles\%h\known",
            r"C:\profiles\${USER}\known",
            "C:\\profiles\\a\"b\\known",
            r"C:\profiles\a'b\known",
            "C:\\profiles\\a\nb\\known",
            "C:\\profiles\\a\tb\\known",
            "C:\\profiles\\a#b\\known",
            "C:\\profiles\\\u{e9}\\known",
            r"C:\profiles\known:stream",
            r"C:profiles\known",
            r"\profiles\known",
            r"profiles\known",
            r"\\server\share\known",
            r"\\?\C:\profiles\known",
        ] {
            assert_eq!(spelled(path), None, "{path:?}");
        }
    }

    /// ´test:unit:windows-door-node-config-names-its-own-host-key-lists´
    #[test]
    fn windows_door_node_config_names_its_own_host_key_lists() {
        let (value, _, _) = arguments(&words("fixture", &["--dry-run"])).expect("facts");
        let config = Path::new(r"C:\profiles\an owner\alpha");
        let [text, known] = derive_with(&value, config, EMPTY).expect("derivatives");
        assert_eq!(
            text,
            format!(
                "# Registered host key: {KEY}\nHost fixture\n  HostName 192.0.2.1\n  Port 2222\n  User fixture\n  UserKnownHostsFile \"C:/profiles/an owner/alpha/door-known_hosts\"\n  GlobalKnownHostsFile {EMPTY}\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n  BatchMode yes\n  ServerAliveInterval 30\n  ServerAliveCountMax 4\n"
            )
        );
        assert_eq!(known, format!("[192.0.2.1]:2222 {KEY}\n"));
        let error = derive_with(&value, Path::new(r"C:\profiles\%h"), EMPTY)
            .expect_err("path that the client expands");
        assert_eq!((error.status, error.kind), (2, "door-node-registration"));
    }

    /// ´test:unit:windows-door-node-registration-refuses-the-unmeasured-client-value´
    #[test]
    fn windows_door_node_registration_refuses_the_unmeasured_client_value() {
        let (root, config) = fixture();
        let zeros = "0".repeat(64);
        for last in [&["--dry-run"][..], &["--expect-digest", &zeros]] {
            let error = run(root.path(), &words("fixture", last)).expect_err("unmeasured value");
            assert_eq!((error.status, error.kind), (2, "unmeasured-combination"));
            assert!(error.detail.starts_with("register-door-node requires "));
        }
        assert_eq!(
            run(root.path(), &words("*", &["--dry-run"]))
                .expect_err("invalid alias")
                .kind,
            "door-node-registration"
        );
        assert_eq!(std::fs::read_dir(&config).expect("listing").count(), 0);
    }

    /// ´test:unit:windows-door-node-registration-binds-the-applied-preview´
    #[test]
    fn windows_door_node_registration_binds_the_applied_preview() {
        let (root, config) = fixture();
        let home = root.path();
        let digest = preview(home, "fixture");
        assert!(!config.join(RECORD).exists());
        assert_eq!(digest, preview(home, "fixture"));
        assert_eq!(
            call(home, &words("other", &["--expect-digest", &digest]))
                .expect_err("digest of other facts")
                .kind,
            "door-node-digest"
        );
        assert!(!config.join(RECORD).exists());

        let applied =
            call(home, &words("fixture", &["--expect-digest", &digest])).expect("registration");
        assert_eq!(applied["changed"], true);
        let record = read_private(home, &config.join(RECORD), Account::Owner, 0o600, 65_536)
            .expect("private registration");
        assert_eq!(
            serde_json::from_slice::<Value>(&record).expect("record")["alias"],
            "fixture"
        );
        let mut names = std::fs::read_dir(&config)
            .expect("listing")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, [RECORD, CONFIG_LOCK]);

        assert_eq!(
            call(home, &words("fixture", &["--expect-digest", &digest]))
                .expect_err("preview of the earlier state")
                .kind,
            "door-node-digest"
        );
        file(
            &config,
            "door-compute-registration.json",
            &private(),
            br#"{"alias":"fixture"}"#,
        );
        assert_eq!(
            call(home, &words("other", &["--dry-run"]))
                .expect_err("alias of another route")
                .kind,
            "door-node-alias"
        );
    }

    /// ´test:unit:windows-door-node-derivatives-replace-any-other-content-once´
    #[test]
    fn windows_door_node_derivatives_replace_any_other_content_once() {
        let (root, config) = fixture();
        let (value, _, _) = arguments(&words("fixture", &["--dry-run"])).expect("facts");
        let known = file(&config, LEAVES[1], &private(), b"192.0.2.9 other");
        let measure = || {
            let directory = held(&config);
            measured(&value, &config, EMPTY, |name| {
                directory.leaf(name, Account::Owner)
            })
            .expect("measured derivatives")
        };
        let first = measure();
        assert_eq!(first.changed(), 2);
        assert_eq!(first.actions[0]["action"], "create");
        assert_eq!(first.actions[1]["action"], "replace");
        first.apply(&config).expect("published derivatives");
        assert_eq!(measure().changed(), 0);
        assert_eq!(
            read_private(root.path(), &known, Account::Owner, 0o600, 65_536)
                .expect("private host keys"),
            format!("[192.0.2.1]:2222 {KEY}\n").as_bytes()
        );
    }

    /// ´test:unit:windows-door-node-registration-refuses-a-busy-or-open-configuration´
    #[test]
    fn windows_door_node_registration_refuses_a_busy_or_open_configuration() {
        let (root, config) = fixture();
        let home = root.path();
        let try_preview = || call(home, &words("fixture", &["--dry-run"]));
        let writer = lock_loop_config(&config, false).expect("writer");
        assert_eq!(try_preview().expect_err("held lock").kind, "install-busy");
        drop(writer);
        let reader = lock_loop_config(&config, true).expect("reader");
        try_preview().expect("second reader");
        assert_eq!(
            lock_loop_config(&config, false)
                .expect_err("writer beside a reader")
                .kind,
            "install-busy"
        );
        drop(reader);

        let loops = config.parent().expect("loops");
        let open = folder(loops, "open", &shared());
        junction(&loops.join("linked"), &config);
        for path in [open, loops.join("linked"), loops.join("absent")] {
            assert_eq!(
                lock_loop_config(&path, true)
                    .expect_err("unusable folder")
                    .kind,
                "install-lock",
                "{path:?}"
            );
        }
        file(&config, RECORD, &shared(), b"{}");
        assert_eq!(
            try_preview().expect_err("readable registration").kind,
            "protected-file"
        );
    }

    /// ´test:unit:windows-door-node-readers-name-an-absent-or-foreign-registration´
    #[test]
    fn windows_door_node_readers_name_an_absent_or_foreign_registration() {
        let (root, config) = fixture();
        let home = root.path();
        let owner = Account::Owner;
        let planned = || plan(&held(&config), &config, "alpha", owner).map(|plan| plan.is_some());
        let verified = || verify(&held(&config), &config, "alpha", "fixture", None, owner);
        assert!(!planned().expect("no door node"));
        assert_eq!(
            verified().expect_err("no registration").kind,
            "door-node-missing"
        );
        junction(&config.join(LEAVES[1]), home);
        for error in [
            planned().expect_err("link without a registration"),
            verified().expect_err("link without a registration"),
        ] {
            assert_eq!(error.kind, "door-node-unregistered-files");
            assert!(error.detail.starts_with(LEAVES[1]), "{error}");
        }

        let digest = preview_after_removal(home, &config);
        call(home, &words("fixture", &["--expect-digest", &digest])).expect("registration");
        let alias = |node| workspace_alias(home, "alpha", node, owner);
        assert_eq!(alias("fixture-node").expect("registered node"), "fixture");
        assert_eq!(
            alias("other-node").expect_err("another node").kind,
            "door-node-registration"
        );
        for error in [
            planned().expect_err("unmeasured value"),
            verified().expect_err("unmeasured value"),
        ] {
            assert_eq!((error.status, error.kind), (2, "unmeasured-combination"));
        }

        std::fs::remove_file(config.join(RECORD)).expect("removed registration");
        file(
            &config,
            RECORD,
            &shared(),
            &serde_json::to_vec(&json!({})).expect("record"),
        );
        assert_eq!(
            alias("fixture-node")
                .expect_err("readable registration")
                .kind,
            "door-compute-registration"
        );
    }

    fn preview_after_removal(home: &Path, config: &Path) -> String {
        std::fs::remove_dir(config.join(LEAVES[1])).expect("removed link");
        preview(home, "fixture")
    }
}
