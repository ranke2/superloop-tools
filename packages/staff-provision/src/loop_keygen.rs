use std::collections::BTreeSet;
#[cfg(windows)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, verify_exact,
};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, identity};
#[cfg(windows)]
use superloop_cli_common::platform::identity::Principal;

use crate::config::{LoopOptions, ssh_option_path};
#[cfg(windows)]
use crate::config::{check_include_path, user_root};
use crate::error::{ProvisionError, publication_error};
use crate::keys::parse_key_text;
#[cfg(unix)]
use crate::runner::failed_command;
use crate::runner::{CommandSpec, Runner, invoke, require_success};

const COORDINATOR_ENV: &str = "LOOP_KEYGEN_COORDINATOR";
const CLIENT_CONFIG_ENV: &str = "LOOP_KEYGEN_CLIENT_CONFIG";
const SSH_RECORDS_ENV: &str = "LOOP_KEYGEN_SSH_RECORDS";
const ROUTES_ENV: &str = "LOOP_KEYGEN_ROUTES";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshRoute {
    pub(crate) alias: String,
    pub(crate) address: String,
    pub(crate) port: String,
    pub(crate) host_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshRecord {
    pub(crate) alias: String,
    pub(crate) user: String,
    pub(crate) identity_file: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoopOutputInput {
    pub(crate) coordinator: String,
    pub(crate) client_config: PathBuf,
    pub(crate) ssh_records: Vec<SshRecord>,
    pub(crate) routes: Vec<SshRoute>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoopPlan {
    paths: [String; 4],
    commands: [CommandSpec; 2],
}

fn loop_paths(options: &LoopOptions) -> Result<[String; 4], ProvisionError> {
    let directory = options
        .directory
        .to_str()
        .ok_or_else(|| ProvisionError::usage("key directory must be UTF-8"))?;
    let master = format!("{directory}/{}_ed25519", options.loop_name);
    let worker = format!("{directory}/{}-codex_ed25519", options.loop_name);
    Ok([
        master.clone(),
        format!("{master}.pub"),
        worker.clone(),
        format!("{worker}.pub"),
    ])
}

pub(crate) fn plan_loop_keygen(
    options: &LoopOptions,
    existing: [bool; 4],
) -> Result<LoopPlan, ProvisionError> {
    let paths = loop_paths(options)?;
    if let Some(path) = paths
        .iter()
        .zip(existing)
        .find_map(|(path, exists)| exists.then_some(path))
    {
        return Err(ProvisionError::refusal(
            "path_exists",
            format!("refusing to overwrite existing key path: {path}"),
        ));
    }
    let commands = [
        CommandSpec::local(
            "generate-loop-master-key",
            vec![
                String::from("ssh-keygen"),
                String::from("-t"),
                String::from("ed25519"),
                String::from("-N"),
                String::new(),
                String::from("-C"),
                format!("{}@workstation", options.loop_name),
                String::from("-f"),
                paths[0].clone(),
            ],
            Vec::new(),
            true,
        ),
        CommandSpec::local(
            "generate-codex-worker-key",
            vec![
                String::from("ssh-keygen"),
                String::from("-t"),
                String::from("ed25519"),
                String::from("-N"),
                String::new(),
                String::from("-C"),
                format!("{}-codex@workstation", options.loop_name),
                String::from("-f"),
                paths[2].clone(),
            ],
            Vec::new(),
            true,
        ),
    ];
    Ok(LoopPlan { paths, commands })
}

/// The key directory between creation and reading; the Unix commands reach it by path.
#[cfg(unix)]
struct KeyDirectory;

/// The key directory, held from before the first write until the public keys are read.
#[cfg(windows)]
type KeyDirectory = Dir;

/// Report whether a name is taken, through `test -e` and `test -L`.
#[cfg(unix)]
fn probe_local_path<R: Runner, W: io::Write>(
    path: &str,
    runner: &mut R,
    output: &mut W,
) -> Result<bool, ProvisionError> {
    for flag in ["-e", "-L"] {
        let command = CommandSpec::local(
            format!("probe-key-path-{flag}-{path}"),
            vec![String::from("test"), flag.to_owned(), path.to_owned()],
            Vec::new(),
            false,
        );
        let result = invoke("account keygen", runner, &command, output)?;
        if result.status == 0 {
            return Ok(true);
        }
        if result.status != 1 {
            return Err(failed_command(&command, &result));
        }
    }
    Ok(false)
}

/// Report whether a name is taken, without following a link: a dangling link
/// counts as present, and any failure other than absence is an error.
#[cfg(windows)]
fn probe_local_path<R: Runner, W: io::Write>(
    path: &str,
    _runner: &mut R,
    _output: &mut W,
) -> Result<bool, ProvisionError> {
    match std::fs::symlink_metadata(path) {
        Ok(_metadata) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ProvisionError::runtime(
            "command_failure",
            format!("probe-key-path-{path}: {error}"),
        )),
    }
}

/// Read a generated public key through `cat`.
#[cfg(unix)]
fn read_public_key<R: Runner, W: io::Write>(
    _directory: &KeyDirectory,
    label: &str,
    path: &str,
    runner: &mut R,
    output: &mut W,
) -> Result<Vec<u8>, ProvisionError> {
    let command = CommandSpec::local(
        label,
        vec![String::from("cat"), path.to_owned()],
        Vec::new(),
        false,
    );
    let result = require_success(
        &command,
        invoke("account keygen", runner, &command, output)?,
    )?;
    Ok(result.stdout)
}

/// Read a generated public key from the held directory, without following a link.
#[cfg(windows)]
fn read_public_key<R: Runner, W: io::Write>(
    directory: &KeyDirectory,
    label: &str,
    path: &str,
    _runner: &mut R,
    _output: &mut W,
) -> Result<Vec<u8>, ProvisionError> {
    let path = Path::new(path);
    let mut file = directory
        .open_file(Path::new(file_name(path)?), Access::Read)
        .map_err(|error| directory_failure(path, &error))?;
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut file, &mut bytes).map_err(|error| {
        ProvisionError::runtime(
            "command_failure",
            format!("{label}: {}: {error}", path.display()),
        )
    })?;
    Ok(bytes)
}

fn write_verbatim<W: io::Write>(output: &mut W, text: &[u8]) -> Result<(), ProvisionError> {
    output.write_all(text).map_err(publication_error)?;
    if !text.ends_with(b"\n") {
        output.write_all(b"\n").map_err(publication_error)?;
    }
    Ok(())
}

fn required_environment_string<F>(get: &mut F, name: &'static str) -> Result<String, ProvisionError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    get(name)
        .ok_or_else(|| ProvisionError::usage(format!("{name} is required")))?
        .into_string()
        .map_err(|_value| ProvisionError::usage(format!("{name} must be UTF-8")))
}

fn parse_ssh_records(text: &str) -> Result<Vec<SshRecord>, ProvisionError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.lines()
        .enumerate()
        .map(|(index, line)| {
            let mut fields = line.split('\t');
            let alias = fields.next().unwrap_or_default();
            let user = fields.next();
            let identity_file = fields.next();
            if alias.is_empty()
                || user.is_none_or(str::is_empty)
                || identity_file.is_none_or(str::is_empty)
                || fields.next().is_some()
            {
                return Err(ProvisionError::usage(format!(
                    "{SSH_RECORDS_ENV} line {} must contain exactly alias, user, and identity_file separated by tabs",
                    index + 1
                )));
            }
            Ok(SshRecord {
                alias: alias.to_owned(),
                user: user.unwrap_or_default().to_owned(),
                identity_file: PathBuf::from(identity_file.unwrap_or_default()),
            })
        })
        .collect()
}

pub(crate) fn output_input_from_environment<F>(
    mut get: F,
) -> Result<LoopOutputInput, ProvisionError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let coordinator = required_environment_string(&mut get, COORDINATOR_ENV)?;
    let client_config = PathBuf::from(required_environment_string(&mut get, CLIENT_CONFIG_ENV)?);
    let ssh_records = parse_ssh_records(&required_environment_string(&mut get, SSH_RECORDS_ENV)?)?;
    let routes = parse_routes(&required_environment_string(&mut get, ROUTES_ENV)?)?;
    let input = LoopOutputInput {
        coordinator,
        client_config,
        ssh_records,
        routes,
    };
    validate_output_input(&input)?;
    Ok(input)
}

fn parse_routes(text: &str) -> Result<Vec<SshRoute>, ProvisionError> {
    text.lines()
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<_> = line.split('\t').collect();
            if !(3..=4).contains(&fields.len()) || fields[..3].contains(&"") {
                return Err(ProvisionError::usage(format!(
                    "{ROUTES_ENV} line {} must contain alias, address, port, and an optional public host key separated by tabs",
                    index + 1
                )));
            }
            let route = SshRoute {
                alias: fields[0].to_owned(),
                address: fields[1].to_owned(),
                port: fields[2].to_owned(),
                host_key: fields.get(3).filter(|key| !key.is_empty()).map(|key| (*key).to_owned()),
            };
            validate_route(&route)?;
            Ok(route)
        })
        .collect()
}

fn route_error(alias: &str, reason: &str) -> ProvisionError {
    ProvisionError::usage(format!("SSH route {alias}: {reason}"))
}

fn validate_route(route: &SshRoute) -> Result<(), ProvisionError> {
    validate_alias_only("route alias", &route.alias)?;
    let address = &route.address;
    let hostname = address.len() <= 253
        && !address
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && address
            .strip_suffix('.')
            .unwrap_or(address)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .as_bytes()
                        .last()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
    if address.parse::<IpAddr>().is_err() && !hostname {
        return Err(route_error(
            &route.alias,
            "address must be an IP address or hostname",
        ));
    }
    if !route
        .port
        .parse::<u16>()
        .is_ok_and(|port| port != 0 && port.to_string() == route.port)
    {
        return Err(route_error(
            &route.alias,
            "port must be a canonical decimal from 1 to 65535",
        ));
    }
    if let Some(key) = &route.host_key {
        let fields: Vec<_> = key.split_ascii_whitespace().collect();
        if !(2..=3).contains(&fields.len())
            || key.bytes().any(|byte| byte.is_ascii_control())
            || !matches!(
                fields[0],
                "ssh-ed25519"
                    | "ssh-rsa"
                    | "ecdsa-sha2-nistp256"
                    | "ecdsa-sha2-nistp384"
                    | "ecdsa-sha2-nistp521"
                    | "sk-ssh-ed25519@openssh.com"
                    | "sk-ecdsa-sha2-nistp256@openssh.com"
            )
        {
            return Err(route_error(
                &route.alias,
                "host key must have two or three fields with a known algorithm",
            ));
        }
        crate::keys::validate_key_line(&format!("SSH route {} host key", route.alias), 1, key)?;
    }
    Ok(())
}

fn routes_path(input: &LoopOutputInput) -> PathBuf {
    input.client_config.with_file_name("known_hosts.routes")
}

/// Whether the client configuration occupies the routes file's name.
#[cfg(unix)]
fn client_config_is_routes_file(input: &LoopOutputInput) -> bool {
    routes_path(input) == input.client_config
}

/// Whether the client configuration occupies the routes file's name. Windows
/// ignores case and trailing dots and spaces in a file name.
#[cfg(windows)]
fn client_config_is_routes_file(input: &LoopOutputInput) -> bool {
    input.client_config.file_name().is_some_and(|name| {
        name.to_string_lossy()
            .trim_end_matches(['.', ' '])
            .eq_ignore_ascii_case("known_hosts.routes")
    })
}

fn render_known_hosts(input: &LoopOutputInput) -> String {
    let mut rendered = String::new();
    for route in &input.routes {
        if let Some(key) = &route.host_key {
            let mut fields = key.split_ascii_whitespace();
            let host = if route.port == "22" {
                route.address.clone()
            } else {
                format!("[{}]:{}", route.address, route.port)
            };
            writeln!(
                &mut rendered,
                "{host} {} {}",
                fields.next().unwrap_or_default(),
                fields.next().unwrap_or_default()
            )
            .expect("writing to a String cannot fail");
        }
    }
    rendered
}

fn validate_line_value(label: &str, value: &str) -> Result<(), ProvisionError> {
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| matches!(byte, b'\0' | b'\n' | b'\r'))
    {
        return Err(ProvisionError::usage(format!(
            "{label} must be a non-empty single-line value"
        )));
    }
    Ok(())
}

fn validate_alias_only(label: &str, value: &str) -> Result<(), ProvisionError> {
    let looks_like_endpoint = value.parse::<IpAddr>().is_ok()
        || value.parse::<SocketAddr>().is_ok()
        || value.contains(':');
    if looks_like_endpoint {
        return Err(ProvisionError::refusal(
            "alias_only_addressing",
            format!(
                "SSH record {label} must be an alias, not an address or port-bearing value: {value}"
            ),
        ));
    }
    if value.is_empty()
        || value.starts_with('-')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ProvisionError::refusal(
            "alias_only_addressing",
            format!("SSH record {label} is not a valid alias token: {value}"),
        ));
    }
    Ok(())
}

fn path_text<'a>(label: &str, path: &'a Path) -> Result<&'a str, ProvisionError> {
    let value = path
        .to_str()
        .ok_or_else(|| ProvisionError::usage(format!("{label} must be UTF-8")))?;
    validate_line_value(label, value)?;
    Ok(value)
}

/// Spell a path for the rendered configuration, or refuse the command.
fn configuration_path(path: &Path) -> Result<String, ProvisionError> {
    ssh_option_path(path)
        .map_err(|property| ProvisionError::host_unsupported("account keygen", property))
}

fn validate_output_input(input: &LoopOutputInput) -> Result<(), ProvisionError> {
    validate_line_value("coordinator", &input.coordinator)?;
    path_text("client config", &input.client_config)?;
    #[cfg(windows)]
    check_include_path(&input.client_config)
        .map_err(|property| ProvisionError::host_unsupported("account keygen", property))?;
    let mut aliases = BTreeSet::new();
    for record in &input.ssh_records {
        validate_alias_only("alias", &record.alias)?;
        validate_alias_only("user", &record.user)?;
        path_text("identity file", &record.identity_file)?;
        configuration_path(&record.identity_file)?;
        if !aliases.insert(record.alias.as_str()) {
            return Err(route_error(&record.alias, "duplicate SSH record alias"));
        }
        if input
            .routes
            .iter()
            .filter(|route| route.alias == record.alias)
            .count()
            != 1
        {
            return Err(route_error(&record.alias, "expected exactly one route"));
        }
    }
    for route in &input.routes {
        validate_route(route)?;
        if !aliases.contains(route.alias.as_str()) {
            return Err(route_error(&route.alias, "no matching SSH record"));
        }
    }
    if input.routes.iter().any(|route| route.host_key.is_some()) {
        path_text("routes file", &routes_path(input))?;
        if client_config_is_routes_file(input) {
            return Err(ProvisionError::usage(
                "client config must differ from known_hosts.routes",
            ));
        }
    }
    Ok(())
}

pub(crate) fn render_request_and_ssh(
    input: &LoopOutputInput,
    loop_name: &str,
    master: &str,
    worker: &str,
) -> Result<String, ProvisionError> {
    validate_output_input(input)?;
    let client_config = configuration_path(&input.client_config)?;
    let mut rendered = String::new();
    writeln!(
        &mut rendered,
        "--- provisioning request for {} ---\nTo: {}\nloop: {loop_name}\nrequested account: {loop_name}\nloop master public key: {master}\nCodex worker public key: {worker}\n--- end provisioning request ---\nInclude {client_config}",
        input.coordinator, input.coordinator
    )
    .expect("writing to a String cannot fail");
    for record in &input.ssh_records {
        let route = input
            .routes
            .iter()
            .find(|route| route.alias == record.alias)
            .ok_or_else(|| route_error(&record.alias, "missing route"))?;
        let identity_file = configuration_path(&record.identity_file)?;
        writeln!(
            &mut rendered,
            "\nHost {}\n    HostName {}\n    Port {}\n    User {}\n    IdentityFile {identity_file}\n    IdentitiesOnly yes",
            record.alias, route.address, route.port, record.user
        )
        .expect("writing to a String cannot fail");
        if route.host_key.is_some() {
            writeln!(
                &mut rendered,
                "    UserKnownHostsFile {}\n    StrictHostKeyChecking yes",
                configuration_path(&routes_path(input))?
            )
            .expect("writing to a String cannot fail");
        } else {
            writeln!(
                &mut rendered,
                "    StrictHostKeyChecking accept-new\n# Note: SSH route {} is unpinned",
                record.alias
            )
            .expect("writing to a String cannot fail");
        }
    }
    Ok(rendered)
}

/// Class a failed open below a key or routes directory.
#[cfg(windows)]
fn directory_failure(path: &Path, error: &DirError) -> ProvisionError {
    let detail = format!("{}: {error}", path.display());
    match error {
        DirError::AlreadyExists => ProvisionError::refusal(
            "path_exists",
            format!("refusing to overwrite existing path: {}", path.display()),
        ),
        DirError::LinkRefused(_) | DirError::KindMismatch => {
            ProvisionError::refusal("unsafe_path", detail)
        }
        DirError::NameRefused(_) => ProvisionError::usage(detail),
        DirError::PathForm | DirError::StorageUnsupported(_) => ProvisionError::host_unsupported(
            "account keygen",
            &format!("an NTFS directory below a local drive: {detail}"),
        ),
        _ => ProvisionError::runtime("command_failure", detail),
    }
}

/// Class a failed creation under the owner-only rule.
#[cfg(windows)]
fn creation_failure(path: &Path, error: &AccessError) -> ProvisionError {
    match error {
        AccessError::Dir(error) => directory_failure(path, error),
        AccessError::Mismatch { .. } => ProvisionError::host_unsupported(
            "account keygen",
            &format!(
                "owner-only access at file creation: {}: {error}",
                path.display()
            ),
        ),
        _ => ProvisionError::runtime("command_failure", format!("{}: {error}", path.display())),
    }
}

/// Class a failed creation and remove the empty object that a refused rule leaves,
/// because its name would refuse the next attempt.
#[cfg(windows)]
fn withdraw_creation(
    parent: &Dir,
    name: &OsStr,
    kind: Kind,
    path: &Path,
    error: &AccessError,
) -> ProvisionError {
    let mut failure = creation_failure(path, error);
    if matches!(error, AccessError::Mismatch { .. })
        && let Err(kept) = parent.remove(name, kind)
        && !matches!(kept, DirError::NotFound)
    {
        write!(&mut failure.detail, "; the empty object remains: {kept}")
            .expect("writing to a String cannot fail");
    }
    failure
}

/// The rule of modes 0600 and 0700: the calling user alone.
#[cfg(windows)]
fn owner_only(path: &Path) -> Result<AccessPolicy, ProvisionError> {
    Principal::current()
        .map(AccessPolicy::owner_only)
        .map_err(|error| creation_failure(path, &error.into()))
}

#[cfg(windows)]
fn file_name(path: &Path) -> Result<&OsStr, ProvisionError> {
    path.file_name()
        .ok_or_else(|| directory_failure(path, &DirError::PathForm))
}

/// Hold the directory of a file, without following links, and name the file in it.
#[cfg(windows)]
fn hold_parent(path: &Path) -> Result<(Dir, OsString), ProvisionError> {
    let absolute = std::path::absolute(path)
        .map_err(|error| ProvisionError::usage(format!("{}: {error}", path.display())))?;
    let name = file_name(&absolute)?.to_owned();
    let parent = absolute.parent().unwrap_or(&absolute);
    let directory = Dir::open_root(parent).map_err(|error| directory_failure(parent, &error))?;
    Ok((directory, name))
}

/// Check every host requirement of key generation, then hold the key directory.
///
/// The generator and the directory of the routes file are checked first: a missing
/// key directory can be created here, and a refused command must leave nothing.
#[cfg(windows)]
fn prepare_generation<R: Runner>(
    directory: &Path,
    user_root: Option<&Path>,
    routes: Option<&str>,
    runner: &R,
) -> Result<KeyDirectory, ProvisionError> {
    runner
        .require_program("ssh-keygen")
        .map_err(|property| ProvisionError::host_unsupported("account keygen", property))?;
    if let Some(routes) = routes {
        hold_parent(Path::new(routes))?;
    }
    prepare_key_directory(directory, user_root)
}

/// Hold the key directory.
///
/// `ssh-keygen` creates a missing `.ssh` of the user, but no other directory. The
/// keys are prepared before it runs, so that directory is created here instead, and
/// its rule passes to the files that other programs create in it later.
#[cfg(windows)]
fn prepare_key_directory(
    directory: &Path,
    user_root: Option<&Path>,
) -> Result<KeyDirectory, ProvisionError> {
    let absolute = std::path::absolute(directory)
        .map_err(|error| ProvisionError::usage(format!("{}: {error}", directory.display())))?;
    match Dir::open_root(&absolute) {
        Ok(held) => Ok(held),
        Err(DirError::NotFound) if user_root.is_some_and(|root| absolute == root.join(".ssh")) => {
            let (parent, name) = hold_parent(&absolute)?;
            create_dir_with(&parent, &name, &owner_only(&absolute)?.for_subtree()).map_err(
                |error| withdraw_creation(&parent, &name, Kind::Directory, &absolute, &error),
            )
        }
        Err(error) => Err(directory_failure(&absolute, &error)),
    }
}

/// Write the pinned routes file once, through a shell with `umask` and noclobber.
#[cfg(unix)]
fn write_pinned_routes<R: Runner, W: io::Write>(
    path: &str,
    known_hosts: String,
    runner: &mut R,
    output: &mut W,
) -> Result<(), ProvisionError> {
    let command = CommandSpec::local(
        "write-pinned-routes",
        vec![
            "sh".into(),
            "-c".into(),
            "umask 077; set -C; cat > \"$1\"".into(),
            "write-pinned-routes".into(),
            path.into(),
        ],
        known_hosts.into_bytes(),
        true,
    );
    require_success(
        &command,
        invoke("account keygen", runner, &command, output)?,
    )?;
    Ok(())
}

/// Write the pinned routes file once, created exclusively under the owner-only rule.
#[cfg(windows)]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the Unix sibling passes the text to its command"
)]
fn write_pinned_routes<R: Runner, W: io::Write>(
    path: &str,
    known_hosts: String,
    _runner: &mut R,
    _output: &mut W,
) -> Result<(), ProvisionError> {
    let path = Path::new(path);
    let (directory, name) = hold_parent(path)?;
    let mut file = create_new_with(&directory, &name, &owner_only(path)?)
        .map_err(|error| withdraw_creation(&directory, &name, Kind::File, path, &error))?;
    io::Write::write_all(&mut file, known_hosts.as_bytes()).map_err(|error| {
        ProvisionError::runtime(
            "command_failure",
            format!("write-pinned-routes: {}: {error}", path.display()),
        )
    })
}

/// Generate one key pair; `ssh-keygen` creates the private key with mode 0600.
#[cfg(unix)]
fn generate_key<R: Runner, W: io::Write>(
    _directory: &KeyDirectory,
    command: &CommandSpec,
    _path: &str,
    runner: &mut R,
    output: &mut W,
) -> Result<(), ProvisionError> {
    let result = invoke("account keygen", runner, command, output)?;
    require_success(command, result)?;
    Ok(())
}

/// Generate one key pair into a private file that exists before the key does.
///
/// The empty file is created exclusively under the owner-only rule, and
/// `ssh-keygen` is told to overwrite it. It is expected to keep the file and its
/// rule, which is unmeasured for the bundled program and verified below: a program
/// that replaced the file or changed the rule is refused, and the file stays for
/// inspection, because it can hold a key.
#[cfg(windows)]
fn generate_key<R: Runner, W: io::Write>(
    directory: &KeyDirectory,
    command: &CommandSpec,
    path: &str,
    runner: &mut R,
    output: &mut W,
) -> Result<(), ProvisionError> {
    let path = Path::new(path);
    let failure = |detail: &str| {
        ProvisionError::runtime(
            "command_failure",
            format!("{}: {}: {detail}", command.label, path.display()),
        )
    };
    let name = file_name(path)?;
    let open = || {
        directory
            .open_file(Path::new(name), Access::Traverse)
            .map_err(|error| directory_failure(path, &error))
    };
    let rule = owner_only(path)?;
    let created = create_new_with(directory, name, &rule)
        .map_err(|error| withdraw_creation(directory, name, Kind::File, path, &error))?;
    // This handle carries no content right, so it cannot exclude the writer.
    let held = open()?;
    drop(created);

    let request = CommandSpec {
        input: b"y\n".to_vec(),
        ..command.clone()
    };
    let result = invoke("account keygen", runner, &request, output)
        .and_then(|result| require_success(&request, result));
    let in_place = open().is_ok_and(|found| {
        matches!(
            (identity(found.as_handle()), identity(held.as_handle())),
            (Ok(found), Ok(held)) if found == held
        )
    });
    let empty = in_place
        && held
            .metadata()
            .map_err(|error| failure(&error.to_string()))?
            .len()
            == 0;
    if empty {
        // An empty file holds no key, and its name would refuse the next attempt.
        let removed = directory.remove(name, Kind::File);
        result?;
        removed.map_err(|error| directory_failure(path, &error))?;
        return Err(failure("ssh-keygen wrote no key into the prepared file"));
    }
    result?;
    if !in_place {
        return Err(failure(
            "ssh-keygen replaced the prepared file; inspect and remove the key files",
        ));
    }
    verify_exact(held.as_handle(), &rule)
        .map_err(|error| failure(&format!("{error}; inspect and remove the key files")))
}

pub(crate) fn run_loop_keygen<R: Runner, W: io::Write>(
    options: &LoopOptions,
    runner: &mut R,
    output: &mut W,
) -> Result<(), ProvisionError> {
    let output_input = output_input_from_environment(|name| std::env::var_os(name))?;
    run_loop_keygen_with_input(options, &output_input, runner, output)
}

pub(crate) fn run_loop_keygen_with_input<R: Runner, W: io::Write>(
    options: &LoopOptions,
    output_input: &LoopOutputInput,
    runner: &mut R,
    output: &mut W,
) -> Result<(), ProvisionError> {
    validate_output_input(output_input)?;
    let paths = loop_paths(options)?;
    let mut existing = [false; 4];
    for (present, path) in existing.iter_mut().zip(&paths) {
        *present = probe_local_path(path, runner, output)?;
        if *present {
            break;
        }
    }
    let plan = plan_loop_keygen(options, existing)?;
    let known_hosts = render_known_hosts(output_input);
    let known_hosts_path = routes_path(output_input);
    let routes = if known_hosts.is_empty() {
        None
    } else {
        let path = path_text("routes file", &known_hosts_path)?;
        if probe_local_path(path, runner, output)? {
            return Err(ProvisionError::refusal(
                "path_exists",
                format!("refusing to overwrite existing routes file: {path}"),
            ));
        }
        Some(path)
    };
    #[cfg(unix)]
    let directory = KeyDirectory;
    #[cfg(windows)]
    let directory = prepare_generation(
        &options.directory,
        user_root().ok().as_deref(),
        routes,
        runner,
    )?;
    if let Some(path) = routes {
        write_pinned_routes(path, known_hosts, runner, output)?;
    }
    for (command, path) in plan.commands.iter().zip([&plan.paths[0], &plan.paths[2]]) {
        generate_key(&directory, command, path, runner, output)?;
    }
    let mut public_keys = Vec::new();
    for (label, path) in [
        ("read-loop-master-public-key", &plan.paths[1]),
        ("read-codex-worker-public-key", &plan.paths[3]),
    ] {
        let bytes = read_public_key(&directory, label, path, runner, output)?;
        let text = String::from_utf8(bytes).map_err(|_error| {
            ProvisionError::runtime(
                "command_failure",
                format!("public key is not UTF-8: {path}"),
            )
        })?;
        let parsed = parse_key_text(path, &text)?;
        if parsed.len() != 1 {
            return Err(ProvisionError::runtime(
                "command_failure",
                format!("ssh-keygen produced multiple public keys: {path}"),
            ));
        }
        public_keys.push(text);
    }
    write_verbatim(output, public_keys[0].as_bytes())?;
    write_verbatim(output, public_keys[1].as_bytes())?;
    let master = public_keys[0].trim_end();
    let worker = public_keys[1].trim_end();
    let rendered = render_request_and_ssh(output_input, &options.loop_name, master, worker)?;
    output
        .write_all(rendered.as_bytes())
        .map_err(publication_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::tests::Reply;
    use crate::tests::ScriptedRunner;

    fn input(routes: &str) -> Result<LoopOutputInput, ProvisionError> {
        output_input_from_environment(|name| {
            Some(OsString::from(match name {
                COORDINATOR_ENV => "Example Coordinator",
                CLIENT_CONFIG_ENV => "/scratch/ssh_config",
                SSH_RECORDS_ENV => "node-worker\tnew-loop\t/scratch/new-loop-codex_ed25519",
                ROUTES_ENV => routes,
                _ => return None,
            }))
        })
    }

    /// ´test:unit:pinned-route-renders-endpoint-and-strict-companion´
    #[test]
    fn pinned_route_renders_endpoint_and_strict_companion() {
        let input = input("node-worker\t192.0.2.1\t2222\tssh-ed25519 AAAA node")
            .expect("valid pinned route");
        let rendered =
            render_request_and_ssh(&input, "new-loop", "master", "worker").expect("render");
        assert_eq!(
            rendered,
            concat!(
                "--- provisioning request for Example Coordinator ---\n",
                "To: Example Coordinator\nloop: new-loop\nrequested account: new-loop\n",
                "loop master public key: master\nCodex worker public key: worker\n",
                "--- end provisioning request ---\nInclude /scratch/ssh_config\n",
                "\nHost node-worker\n    HostName 192.0.2.1\n    Port 2222\n",
                "    User new-loop\n    IdentityFile /scratch/new-loop-codex_ed25519\n",
                "    IdentitiesOnly yes\n    UserKnownHostsFile /scratch/known_hosts.routes\n",
                "    StrictHostKeyChecking yes\n",
            )
        );
        assert_eq!(
            render_known_hosts(&input),
            "[192.0.2.1]:2222 ssh-ed25519 AAAA\n"
        );
    }

    /// ´test:unit:pinned-default-port-uses-bare-address´
    #[test]
    fn pinned_default_port_uses_bare_address() {
        let input = input("node-worker\t192.0.2.1\t22\tssh-ed25519 AAAA node")
            .expect("valid pinned default-port route");
        assert_eq!(render_known_hosts(&input), "192.0.2.1 ssh-ed25519 AAAA\n");
    }

    /// ´test:unit:unpinned-route-names-alias-and-accepts-new-key´
    #[test]
    fn unpinned_route_names_alias_and_accepts_new_key() {
        for route in [
            "node-worker\tnode.example\t22",
            "node-worker\tnode.example\t22\t",
        ] {
            let input = input(route).expect("unpinned route");
            let rendered =
                render_request_and_ssh(&input, "new-loop", "master", "worker").expect("render");
            assert!(rendered.contains("    HostName node.example\n    Port 22\n"));
            assert!(rendered.contains(
                "    StrictHostKeyChecking accept-new\n# Note: SSH route node-worker is unpinned\n"
            ));
            assert!(!rendered.contains("UserKnownHostsFile"));
            assert_eq!(render_known_hosts(&input), "");
        }
    }

    /// ´test:unit:route-validation-refuses-malformed-address-port-and-key´
    #[test]
    fn route_validation_refuses_malformed_address_port_and_key() {
        for address in [
            "",
            "-node",
            "node example",
            "192.0.2.999",
            "node:2222",
            "[2001:db8::1]",
            "node..example",
            "node\r",
        ] {
            let error = input(&format!("node-worker\t{address}\t2222")).expect_err("bad address");
            assert!(error.diagnostic("keygen").contains("address"));
        }
        for port in ["0", "65536", "-1", "22x", "022", "22 "] {
            let error = input(&format!("node-worker\t192.0.2.1\t{port}"))
                .expect_err("bad routes line port");
            assert!(error.diagnostic("keygen").contains("node-worker"));
            assert!(error.diagnostic("keygen").contains("port"));
        }
        for key in [
            "unknown AAAA",
            "ssh-ed25519",
            "ssh-ed25519 bad!",
            "ssh-ed25519 AAAA two comments",
        ] {
            let error =
                input(&format!("node-worker\t192.0.2.1\t22\t{key}")).expect_err("bad host key");
            assert!(error.diagnostic("keygen").contains("node-worker"));
        }
        input("node-worker\t2001:db8::1\t65535\tssh-ed25519 AAAA").expect("IPv6 route");
    }

    /// ´test:unit:routes-require-exact-alias-correspondence´
    #[test]
    fn routes_require_exact_alias_correspondence() {
        for routes in ["", "node-worker\t192.0.2.1\t22\nnode-worker\t192.0.2.2\t22"] {
            let error = input(routes).expect_err("missing or duplicate route");
            assert!(
                error
                    .diagnostic("keygen")
                    .contains("node-worker: expected exactly one route")
            );
        }
        let error =
            input("node-worker\t192.0.2.1\t22\nextra\t192.0.2.2\t22").expect_err("unmatched route");
        assert!(
            error
                .diagnostic("keygen")
                .contains("extra: no matching SSH record")
        );
        let mut input = input("node-worker\t192.0.2.1\t22").expect("valid route");
        input.ssh_records.push(input.ssh_records[0].clone());
        assert!(
            validate_output_input(&input)
                .expect_err("duplicate record")
                .diagnostic("keygen")
                .contains("node-worker: duplicate SSH record alias")
        );
    }

    /// ´test:unit:invalid-route-runs-no-key-command´
    #[test]
    fn invalid_route_runs_no_key_command() {
        let mut input = input("node-worker\t192.0.2.1\t22").expect("valid route");
        input.routes[0].port = "0".into();
        let mut runner = ScriptedRunner::default();
        let options = LoopOptions {
            loop_name: "new-loop".into(),
            directory: "/scratch".into(),
        };
        run_loop_keygen_with_input(&options, &input, &mut runner, &mut Vec::new())
            .expect_err("refuse before any command");
        assert_eq!(runner.commands, Vec::new());
    }

    /// ´test:unit:pinned-file-is-written-through-runner-before-keys´
    #[cfg(unix)]
    #[test]
    fn pinned_file_is_written_through_runner_before_keys() {
        let input = input("node-worker\t192.0.2.1\t2222\tssh-ed25519 AAAA node")
            .expect("valid pinned route");
        let options = LoopOptions {
            loop_name: "new-loop".into(),
            directory: "/scratch".into(),
        };
        let mut replies = Vec::new();
        for path in loop_paths(&options)
            .expect("paths")
            .into_iter()
            .chain(["/scratch/known_hosts.routes".into()])
        {
            for flag in ["-e", "-L"] {
                replies.push(Reply::status(format!("probe-key-path-{flag}-{path}"), 1));
            }
        }
        replies.extend([
            Reply::success("write-pinned-routes", Vec::new()),
            Reply::success("generate-loop-master-key", Vec::new()),
            Reply::success("generate-codex-worker-key", Vec::new()),
            Reply::success(
                "read-loop-master-public-key",
                b"ssh-ed25519 AAAA master\n".to_vec(),
            ),
            Reply::success(
                "read-codex-worker-public-key",
                b"ssh-ed25519 AAAA worker\n".to_vec(),
            ),
        ]);
        let mut runner = ScriptedRunner::new(replies);
        run_loop_keygen_with_input(&options, &input, &mut runner, &mut Vec::new()).expect("run");
        let write = &runner.commands[10];
        assert_eq!(write.input, b"[192.0.2.1]:2222 ssh-ed25519 AAAA\n");
        assert_eq!(
            write.argv,
            [
                "sh",
                "-c",
                "umask 077; set -C; cat > \"$1\"",
                "write-pinned-routes",
                "/scratch/known_hosts.routes"
            ]
        );
        assert!(write.mutation);
        runner.assert_done();
    }

    /// Runner that plays `ssh-keygen` through a closure over the private key path.
    #[cfg(windows)]
    struct Generator<F> {
        generate: F,
        commands: Vec<CommandSpec>,
    }

    #[cfg(windows)]
    impl<F: FnMut(&Path) -> i32> Runner for Generator<F> {
        fn run(&mut self, command: &CommandSpec) -> Result<crate::CommandOutput, crate::RunError> {
            self.commands.push(command.clone());
            let path = command.argv.last().expect("key path");
            Ok(crate::CommandOutput {
                status: (self.generate)(Path::new(path)),
                stdout: Vec::new(),
                stderr: Vec::new(),
                wall: std::time::Duration::ZERO,
            })
        }

        fn require_program(&self, _name: &str) -> Result<(), &'static str> {
            Ok(())
        }
    }

    /// Run key generation in `directory` with one pinned route beside it.
    #[cfg(windows)]
    fn generate(
        directory: &Path,
        generate: impl FnMut(&Path) -> i32,
    ) -> (Result<(), ProvisionError>, Vec<CommandSpec>, String) {
        let mut input = input("node-worker\t192.0.2.1\t2222\tssh-ed25519 AAAA node")
            .expect("valid pinned route");
        input.client_config = directory.join("ssh_config");
        let options = LoopOptions {
            loop_name: "new-loop".into(),
            directory: directory.into(),
        };
        let mut runner = Generator {
            generate,
            commands: Vec::new(),
        };
        let mut output = Vec::new();
        let result = run_loop_keygen_with_input(&options, &input, &mut runner, &mut output);
        let output = String::from_utf8(output).expect("UTF-8 report");
        (result, runner.commands, output)
    }

    #[cfg(windows)]
    fn verify_owner_only(path: &Path) -> Result<(), AccessError> {
        let (directory, name) = hold_parent(path).expect("held directory");
        let file = directory
            .open_file(Path::new(&name), Access::Traverse)
            .expect("file");
        verify_exact(file.as_handle(), &owner_only(path).expect("rule"))
    }

    #[cfg(windows)]
    fn write_pair(path: &Path) -> i32 {
        std::fs::write(path, "private fixture\n").expect("private key");
        std::fs::write(path.with_extension("pub"), "ssh-ed25519 AAAA key\n").expect("public key");
        0
    }

    /// ´test:unit:windows-keys-and-routes-carry-the-owner-rule-from-creation´
    #[cfg(windows)]
    #[test]
    fn windows_keys_and_routes_carry_the_owner_rule_from_creation() {
        let fixture = tempfile::tempdir().expect("fixture");
        let (result, commands, output) = generate(fixture.path(), |path| {
            assert_eq!(std::fs::read(path).expect("prepared file"), b"");
            verify_owner_only(path).expect("rule before the key exists");
            write_pair(path)
        });
        result.expect("key generation");
        assert_eq!(commands.len(), 2);
        for command in &commands {
            assert_eq!(command.argv[0], "ssh-keygen");
            assert_eq!(command.input, b"y\n");
        }
        for name in ["new-loop_ed25519", "new-loop-codex_ed25519"] {
            let path = fixture.path().join(name);
            verify_owner_only(&path).expect("rule of the finished key");
            assert_eq!(std::fs::read(path).expect("key"), b"private fixture\n");
        }
        let routes = fixture.path().join("known_hosts.routes");
        verify_owner_only(&routes).expect("rule of the routes file");
        assert_eq!(
            std::fs::read(routes).expect("routes"),
            b"[192.0.2.1]:2222 ssh-ed25519 AAAA\n"
        );
        assert!(output.contains("loop master public key: ssh-ed25519 AAAA key\n"));
    }

    /// The public key in the same directory has no such rule, which shows that the
    /// comparison tells the two apart.
    /// ´test:unit:windows-replaced-private-key-file-is-refused´
    #[cfg(windows)]
    #[test]
    fn windows_replaced_private_key_file_is_refused() {
        let fixture = tempfile::tempdir().expect("fixture");
        let (result, commands, output) = generate(fixture.path(), |path| {
            std::fs::remove_file(path).expect("remove prepared file");
            write_pair(path)
        });
        let error = result.expect_err("replaced key file");
        assert_eq!((error.class(), error.status()), ("command_failure", 1));
        assert!(
            error
                .diagnostic("keygen")
                .contains("replaced the prepared file")
        );
        assert_eq!(commands.len(), 1, "the second key is not generated");
        assert!(!output.contains("ssh-ed25519 AAAA key"));
        let kept = fixture.path().join("new-loop_ed25519");
        assert_eq!(std::fs::read(&kept).expect("kept"), b"private fixture\n");
        assert!(matches!(
            verify_owner_only(&kept.with_extension("pub")),
            Err(AccessError::Mismatch { .. })
        ));
    }

    /// ´test:unit:windows-key-file-under-a-changed-rule-is-refused´
    #[cfg(windows)]
    #[test]
    fn windows_key_file_under_a_changed_rule_is_refused() {
        use superloop_cli_common::platform::access::apply;

        let fixture = tempfile::tempdir().expect("fixture");
        let (result, _commands, _output) = generate(fixture.path(), |path| {
            let (directory, name) = hold_parent(path).expect("held directory");
            let file = directory
                .open_file(Path::new(&name), Access::Manage)
                .expect("file");
            let owner = Principal::current().expect("user");
            let readers = Principal::administrators().expect("administrators");
            apply(
                file.as_handle(),
                &AccessPolicy::owner_and_readers(owner, readers),
            )
            .expect("wider rule");
            write_pair(path)
        });
        let error = result.expect_err("changed rule");
        assert_eq!(error.class(), "command_failure");
        assert!(
            error
                .diagnostic("keygen")
                .contains("access-policy-mismatch")
        );
    }

    /// ´test:unit:windows-failed-or-silent-generator-leaves-no-key-file´
    #[cfg(windows)]
    #[test]
    fn windows_failed_or_silent_generator_leaves_no_key_file() {
        for (status, detail) in [(1, "exit 1"), (0, "wrote no key")] {
            let fixture = tempfile::tempdir().expect("fixture");
            let (result, commands, _output) = generate(fixture.path(), |_path| status);
            let error = result.expect_err("no key was generated");
            assert_eq!(error.class(), "command_failure");
            assert!(error.diagnostic("keygen").contains(detail), "{detail}");
            assert_eq!(commands.len(), 1);
            assert!(!fixture.path().join("new-loop_ed25519").exists());
            assert!(fixture.path().join("known_hosts.routes").exists());
        }
    }

    /// ´test:unit:windows-routes-file-is-created-once´
    #[cfg(windows)]
    #[test]
    fn windows_routes_file_is_created_once() {
        let fixture = tempfile::tempdir().expect("fixture");
        let path = fixture.path().join("known_hosts.routes");
        let write = |text: &str| {
            write_pinned_routes(
                path.to_str().expect("UTF-8 fixture path"),
                text.to_owned(),
                &mut ScriptedRunner::default(),
                &mut Vec::new(),
            )
        };
        write("first\n").expect("first write");
        let error = write("second\n").expect_err("existing routes file");
        assert_eq!((error.class(), error.status()), ("path_exists", 3));
        assert_eq!(std::fs::read(&path).expect("routes"), b"first\n");
    }

    /// ´test:unit:windows-only-the-user-key-directory-is-created´
    #[cfg(windows)]
    #[test]
    fn windows_only_the_user_key_directory_is_created() {
        let fixture = tempfile::tempdir().expect("fixture");
        let other = fixture.path().join("keys");
        let (result, commands, _output) = generate(&other, write_pair);
        assert_eq!(
            result.expect_err("missing directory").class(),
            "command_failure"
        );
        assert_eq!(commands, Vec::new());
        assert!(!other.exists());

        let user = fixture.path().join(".ssh");
        assert!(prepare_key_directory(&user, None).is_err());
        assert!(!user.exists());
        let held = prepare_key_directory(&user, Some(fixture.path())).expect("user key directory");
        let rule = owner_only(&user).expect("rule").for_subtree();
        verify_exact(held.as_handle(), &rule).expect("rule of the directory");
        prepare_key_directory(&user, Some(fixture.path())).expect("existing directory");
    }

    /// ´test:unit:windows-key-directory-without-a-held-form-is-refused´
    #[cfg(windows)]
    #[test]
    fn windows_key_directory_without_a_held_form_is_refused() {
        let error = prepare_key_directory(Path::new(r"\\server.invalid\share\keys"), None)
            .expect_err("network directory");
        assert_eq!((error.class(), error.status()), ("host-unsupported", 2));
        let fixture = tempfile::tempdir().expect("fixture");
        let file = fixture.path().join("keys");
        std::fs::write(&file, "kept\n").expect("file");
        let error = prepare_key_directory(&file, None).expect_err("file as the directory");
        assert_eq!((error.class(), error.status()), ("unsafe_path", 3));
    }

    /// ´test:unit:windows-unusable-routes-directory-creates-no-key-directory´
    #[cfg(windows)]
    #[test]
    fn windows_unusable_routes_directory_creates_no_key_directory() {
        let fixture = tempfile::tempdir().expect("fixture");
        let user = fixture.path().join(".ssh");
        let missing = fixture.path().join("missing").join("known_hosts.routes");
        for (routes, class) in [
            (
                r"\\server.invalid\share\known_hosts.routes",
                "host-unsupported",
            ),
            (
                missing.to_str().expect("UTF-8 fixture path"),
                "command_failure",
            ),
        ] {
            let error = prepare_generation(
                &user,
                Some(fixture.path()),
                Some(routes),
                &ScriptedRunner::default(),
            )
            .expect_err("unusable routes directory");
            assert_eq!(error.class(), class);
            assert!(!user.exists());
        }
    }

    /// Runner on a host without the bundled programs.
    #[cfg(windows)]
    struct NoPrograms;

    #[cfg(windows)]
    impl Runner for NoPrograms {
        fn run(&mut self, command: &CommandSpec) -> Result<crate::CommandOutput, crate::RunError> {
            panic!("started {:?}", command.argv);
        }

        fn require_program(&self, _name: &str) -> Result<(), &'static str> {
            Err("the bundled OpenSSH programs at their system directory path")
        }
    }

    /// ´test:unit:windows-keygen-without-the-bundled-generator-creates-nothing´
    #[cfg(windows)]
    #[test]
    fn windows_keygen_without_the_bundled_generator_creates_nothing() {
        const REFUSAL: &str = "account keygen: host-unsupported: account keygen requires the bundled OpenSSH programs at their system directory path\n";
        let fixture = tempfile::tempdir().expect("fixture");
        let options = LoopOptions {
            loop_name: "new-loop".into(),
            directory: fixture.path().into(),
        };
        for key in ["", "\tssh-ed25519 AAAA node"] {
            let mut input = input(&format!("node-worker\t192.0.2.1\t22{key}")).expect("route");
            input.client_config = fixture.path().join("ssh_config");
            let error =
                run_loop_keygen_with_input(&options, &input, &mut NoPrograms, &mut Vec::new())
                    .expect_err("missing generator");
            assert_eq!(error.status(), 2);
            assert_eq!(error.diagnostic("account keygen"), REFUSAL);
        }
        let error = prepare_generation(
            &fixture.path().join(".ssh"),
            Some(fixture.path()),
            None,
            &NoPrograms,
        )
        .expect_err("missing generator");
        assert_eq!(error.diagnostic("account keygen"), REFUSAL);
        let entries = std::fs::read_dir(fixture.path()).expect("fixture");
        assert_eq!(entries.count(), 0);
    }

    /// ´test:unit:windows-refused-rule-leaves-no-empty-object´
    #[cfg(windows)]
    #[test]
    fn windows_refused_rule_leaves_no_empty_object() {
        let fixture = tempfile::tempdir().expect("fixture");
        let file = fixture.path().join("key");
        let directory = fixture.path().join(".ssh");
        std::fs::write(&file, "").expect("file");
        std::fs::create_dir(&directory).expect("directory");
        let refused = AccessError::Mismatch {
            expected: "owner".into(),
            found: "everyone".into(),
        };
        for (path, kind) in [(&file, Kind::File), (&directory, Kind::Directory)] {
            let (parent, name) = hold_parent(path).expect("held directory");
            let taken = AccessError::Dir(DirError::AlreadyExists);
            let error = withdraw_creation(&parent, &name, kind, path, &taken);
            assert_eq!(error.class(), "path_exists");
            assert!(path.exists(), "an object of another program stays");
            let error = withdraw_creation(&parent, &name, kind, path, &refused);
            assert_eq!((error.class(), error.status()), ("host-unsupported", 2));
            assert!(!path.exists());
        }

        std::fs::create_dir(&directory).expect("directory");
        std::fs::write(directory.join("entry"), "").expect("entry");
        let (parent, name) = hold_parent(&directory).expect("held directory");
        let error = withdraw_creation(&parent, &name, Kind::Directory, &directory, &refused);
        assert!(error.diagnostic("keygen").contains("object remains"));
    }

    /// ´test:unit:windows-public-key-that-is-no-file-is-refused´
    #[cfg(windows)]
    #[test]
    fn windows_public_key_that_is_no_file_is_refused() {
        let fixture = tempfile::tempdir().expect("fixture");
        let (result, commands, output) = generate(fixture.path(), |path| {
            std::fs::write(path, "private fixture\n").expect("private key");
            std::fs::create_dir(path.with_extension("pub")).expect("directory");
            0
        });
        let error = result.expect_err("directory as the public key");
        assert_eq!((error.class(), error.status()), ("unsafe_path", 3));
        assert_eq!(commands.len(), 2);
        assert!(!output.contains("provisioning request"));
    }

    /// ´test:unit:windows-configuration-paths-escape-percent-or-refuse´
    #[cfg(windows)]
    #[test]
    fn windows_configuration_paths_escape_percent_or_refuse() {
        let mut input = input("node-worker\t192.0.2.1\t22").expect("valid route");
        input.ssh_records[0].identity_file = r"C:\100%d\key".into();
        let rendered =
            render_request_and_ssh(&input, "new-loop", "master", "worker").expect("render");
        assert!(rendered.contains("    IdentityFile C:/100%%d/key\n"));

        let mut variable = input.clone();
        variable.ssh_records[0].identity_file = r"C:\${NAME}\key".into();
        let mut refused = vec![variable];
        for config in [
            r"C:\100%d\config",
            r"C:\[keys]\config",
            r"C:\${NAME}\config",
        ] {
            let mut included = input.clone();
            included.client_config = config.into();
            refused.push(included);
        }
        for input in refused {
            let error = validate_output_input(&input).expect_err("ambiguous path");
            assert_eq!((error.class(), error.status()), ("host-unsupported", 2));
        }
    }

    /// ´test:unit:windows-routes-file-name-collision-ignores-case-and-trailing-dots´
    #[cfg(windows)]
    #[test]
    fn windows_routes_file_name_collision_ignores_case_and_trailing_dots() {
        let mut input =
            input("node-worker\t192.0.2.1\t22\tssh-ed25519 AAAA node").expect("valid pinned route");
        for name in [
            "known_hosts.routes",
            "Known_Hosts.Routes",
            "known_hosts.routes. ",
        ] {
            input.client_config = PathBuf::from(r"C:\scratch").join(name);
            let error = validate_output_input(&input).expect_err("colliding name");
            assert!(error.diagnostic("keygen").contains("must differ"), "{name}");
        }
    }

    /// ´test:unit:windows-public-key-read-returns-bytes-and-names-missing-file´
    #[cfg(windows)]
    #[test]
    fn windows_public_key_read_returns_bytes_and_names_missing_file() {
        let fixture = tempfile::tempdir().expect("fixture");
        let path = fixture.path().join("key.pub");
        let path = path.to_str().expect("UTF-8 fixture path");
        let directory = Dir::open_root(fixture.path()).expect("held directory");
        let mut runner = ScriptedRunner::default();
        let error = read_public_key(&directory, "read-key", path, &mut runner, &mut Vec::new())
            .expect_err("missing public key");
        assert_eq!(error.class(), "command_failure");
        assert!(error.diagnostic("keygen").contains(path));
        std::fs::write(path, b"ssh-ed25519 AAAA key\r\n").expect("public key");
        assert_eq!(
            read_public_key(&directory, "read-key", path, &mut runner, &mut Vec::new())
                .expect("read"),
            b"ssh-ed25519 AAAA key\r\n"
        );
    }
}
