//! Render reviewed node routes as passive owner-installable artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::IsTerminal as _;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::signin_home::{claude_home, lane_home};

const HEADING: &str = "## Node routes";
const FIELDS: [&str; 12] = [
    "node",
    "status",
    "hostname",
    "port",
    "host_key_algorithm",
    "host_key",
    "loop",
    "account",
    "worker_alias",
    "session_alias",
    "worker_identity",
    "session_identity",
];
type Result<T> = std::result::Result<T, String>;
pub(super) type Row = BTreeMap<String, String>;

/// The file of the Linux host that never holds a host key.
const LINUX_NULL_DEVICE: &str = "/dev/null";
/// The file that never holds a host key.
#[cfg(unix)]
pub(super) const NULL_DEVICE: &str = LINUX_NULL_DEVICE;
/// The file that never holds a host key: the host's null device.
#[cfg(windows)]
pub(super) const NULL_DEVICE: &str = "NUL";

/// The form of a worker key path on the host whose SSH client reads it.
#[derive(Clone, Copy)]
struct KeyPath {
    valid: fn(&str) -> bool,
    rule: &'static str,
}

const LINUX_KEY: KeyPath = KeyPath {
    valid: path_valid,
    rule: "an absolute path without dot components or unsafe characters",
};
#[cfg(unix)]
const HOST_KEY: KeyPath = LINUX_KEY;
#[cfg(windows)]
const HOST_KEY: KeyPath = KeyPath {
    valid: drive_path_valid,
    rule: "a drive path with forward slashes, without dot components or unsafe characters",
};

fn cells(line: &str) -> Vec<&str> {
    let line = line.trim();
    let line = line.strip_prefix('|').unwrap_or(line);
    line.strip_suffix('|')
        .unwrap_or(line)
        .split('|')
        .map(str::trim)
        .collect()
}

fn token(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum PathFault {
    DotComponent,
    UnsafeCharacter,
}

fn component_fault(part: &str) -> Option<PathFault> {
    if matches!(part, "." | "..") {
        Some(PathFault::DotComponent)
    } else if part
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        None
    } else {
        Some(PathFault::UnsafeCharacter)
    }
}

fn path_fault(value: &str) -> Option<PathFault> {
    // A dot component keeps precedence when another component is also unsafe.
    value.split('/').filter_map(component_fault).min()
}

fn path_valid(value: &str) -> bool {
    value.starts_with('/') && path_fault(value).is_none()
}

/// Accept a drive letter before the shared form. A path without a drive would depend on
/// the working directory.
#[cfg(windows)]
fn drive_path_valid(value: &str) -> bool {
    value.split_once(':').is_some_and(|(drive, path)| {
        drive.len() == 1 && drive.as_bytes()[0].is_ascii_alphabetic() && path_valid(path)
    })
}

fn absolute_path_form(value: &str) -> &'static str {
    match path_fault(value) {
        Some(PathFault::DotComponent) => "an absolute path with a dot component",
        Some(PathFault::UnsafeCharacter) => "an absolute path with an unsafe character",
        None => "an absolute path",
    }
}

fn validate(row: &Row, line: usize, key: KeyPath) -> Result<()> {
    for field in FIELDS {
        let value = &row[field];
        let valid = match field {
            "status" => matches!(value.as_str(), "active" | "retired"),
            "port" => value
                .parse::<u16>()
                .is_ok_and(|port| port != 0 && port.to_string() == *value),
            "hostname" => {
                !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b))
            }
            "host_key_algorithm" => matches!(
                value.as_str(),
                "ssh-ed25519"
                    | "ssh-rsa"
                    | "ecdsa-sha2-nistp256"
                    | "ecdsa-sha2-nistp384"
                    | "ecdsa-sha2-nistp521"
            ),
            "host_key" => {
                !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
            }
            "worker_identity" => (key.valid)(value),
            "session_identity" => value.strip_prefix("~/.ssh").is_some_and(path_valid),
            "worker_alias" => *value == format!("{}-worker", row["node"]),
            _ => token(value),
        };
        if !valid {
            let rule = match field {
                "status" => "active or retired",
                "port" => "a canonical decimal port from 1 to 65535",
                "hostname" => "a nonempty hostname using letters, digits, hyphens, dots or colons",
                "host_key_algorithm" => "a supported SSH host key algorithm",
                "host_key" => "a nonempty base64 host key",
                "worker_identity" => key.rule,
                "session_identity" => "an entry-relative ~/.ssh path",
                "worker_alias" => "the node token followed by -worker",
                _ => {
                    "a token starting with a letter or digit and containing only letters, digits, hyphens, underscores or dots"
                }
            };
            let form = if value.is_empty() {
                "an empty value"
            } else if value.starts_with('/') {
                if field == "worker_identity" {
                    absolute_path_form(value)
                } else {
                    "an absolute path"
                }
            } else if field == "session_identity" && !value.starts_with("~/.ssh/") {
                "a path not under ~/.ssh"
            } else {
                "an invalid form"
            };
            return Err(format!(
                "registry-row: {} line {line}: {field} must be {rule} (got {form})",
                row["loop"]
            ));
        }
    }
    Ok(())
}

/// Read the active rows for a sign-in home, whose SSH client runs on this host.
pub(super) fn registry(source: &str, selected: &str) -> Result<Vec<Row>> {
    keyed_rows(source, selected, false, HOST_KEY)
}

/// Read the active and retired rows for a sign-in home, whose SSH client runs on this
/// host.
pub(super) fn registry_history(source: &str, selected: &str) -> Result<Vec<Row>> {
    keyed_rows(source, selected, true, HOST_KEY)
}

fn registry_heading(line: &str) -> bool {
    if line == HEADING {
        return true;
    }
    let Some(label) = line
        .strip_prefix(HEADING)
        .and_then(|suffix| suffix.strip_prefix(" · `"))
        .and_then(|suffix| suffix.strip_suffix('`'))
    else {
        return false;
    };
    let word = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    let mut parts = label.split(':');
    parts.next().is_some_and(word)
        && parts.next().is_some_and(word)
        && parts.next().is_some_and(|name| name.split('-').all(word))
        && parts.next().is_none()
}

fn registry_row(headers: &[&str], source: &str, line: usize) -> Result<Row> {
    let values = cells(source);
    if values.len() != headers.len() {
        return Err(format!(
            "registry-row: line {line}: field count {}, expected {}",
            values.len(),
            headers.len()
        ));
    }
    let row: Row = headers
        .iter()
        .zip(values)
        .map(|(key, value)| (String::from(*key), String::from(value)))
        .collect();
    for field in ["node", "loop"] {
        if !token(&row[field]) {
            return Err(format!(
                "registry-row: line {line}: {field} must be a present valid token"
            ));
        }
    }
    Ok(row)
}

/// Read the rows for the artifacts of a Linux host.
pub(super) fn registry_rows(source: &str, selected: &str, retired: bool) -> Result<Vec<Row>> {
    keyed_rows(source, selected, retired, LINUX_KEY)
}

fn keyed_rows(source: &str, selected: &str, retired: bool, key: KeyPath) -> Result<Vec<Row>> {
    let mut lines = source.lines().enumerate();
    if !lines.any(|(_, line)| registry_heading(line)) {
        return Err(String::from("registry-table: missing ## Node routes"));
    }
    let (header_line, header) = lines
        .find(|(_, line)| !line.trim().is_empty())
        .ok_or("registry-table: missing header")?;
    let headers = cells(header);
    if headers.len() != FIELDS.len() {
        return Err(format!(
            "registry-field: line {}: field count {}, expected {}",
            header_line + 1,
            headers.len(),
            FIELDS.len()
        ));
    }
    for field in FIELDS {
        if !headers.contains(&field) {
            return Err(format!(
                "registry-field: line {}: missing {field}",
                header_line + 1
            ));
        }
    }
    let (separator_line, separator) = lines.next().ok_or("registry-table: missing separator")?;
    let separators = cells(separator);
    if separators.len() != headers.len()
        || separators
            .iter()
            .any(|cell| cell.len() < 3 || !cell.bytes().all(|b| b == b'-'))
    {
        return Err(format!(
            "registry-table: invalid separator at line {} (field count {}, expected {})",
            separator_line + 1,
            separators.len(),
            headers.len()
        ));
    }
    let mut rows = Vec::new();
    let mut identities = BTreeSet::new();
    let mut aliases = BTreeSet::new();
    for (index, line) in lines {
        if line.trim().is_empty() || line.starts_with('#') {
            break;
        }
        let row = registry_row(&headers, line, index + 1)?;
        // Every entry point, including render-routes, selects one loop only.
        // A foreign row must be identifiable, but its fields are not this loop's defect.
        if row["loop"] != selected {
            continue;
        }
        validate(&row, index + 1, key)?;
        if !identities.insert((row["node"].clone(), row["loop"].clone())) {
            return Err(format!(
                "registry-row: {selected} line {}: node/loop must be unique (duplicate node/loop)",
                index + 1
            ));
        }
        for field in ["worker_alias", "session_alias"] {
            if !aliases.insert(row[field].clone()) {
                return Err(format!(
                    "registry-row: {selected} line {}: {field} must be unique (duplicate alias)",
                    index + 1
                ));
            }
        }
        if retired || row["status"] == "active" {
            rows.push(row);
        }
    }
    rows.sort_by(|left, right| left["node"].cmp(&right["node"]));
    let active = rows
        .iter()
        .filter(|row| row["status"] == "active")
        .collect::<Vec<_>>();
    for field in ["account", "worker_identity"] {
        if active
            .first()
            .is_some_and(|first| active.iter().any(|row| row[field] != first[field]))
        {
            return Err(format!(
                "registry-field: selected routes require one {field}"
            ));
        }
    }
    Ok(rows)
}

/// Spell a local path as an OpenSSH configuration value: the path itself.
#[cfg(unix)]
pub(super) fn option_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Spell a local path as an OpenSSH configuration value.
///
/// A backslash can act as an escape there, a percent sign starts a token and a space
/// ends a value. No Windows file name contains a quotation mark. The caller refuses
/// `${`, which has no escape.
#[cfg(windows)]
pub(super) fn option_path(path: &Path) -> String {
    let text = path
        .display()
        .to_string()
        .replace('\\', "/")
        .replace('%', "%%");
    if text.contains([' ', '\'']) {
        format!("\"{text}\"")
    } else {
        text
    }
}

/// The entry of one alias in a configuration that the SSH client of this host reads.
pub(super) fn stanza(
    row: &Row,
    alias: &str,
    identity: &Path,
    known: &Path,
    policy: &str,
) -> String {
    let (identity, known) = (option_path(identity), option_path(known));
    stanza_text(row, alias, &identity, &known, NULL_DEVICE, policy)
}

fn stanza_text(
    row: &Row,
    alias: &str,
    identity: &str,
    known: &str,
    global: &str,
    policy: &str,
) -> String {
    let keepalive = if alias == "worker_alias" {
        "  ServerAliveInterval 30\n  ServerAliveCountMax 4\n"
    } else {
        ""
    };
    format!(
        "Host {}\n  HostName {}\n  Port {}\n  User {}\n  IdentityFile {identity}\n  IdentitiesOnly yes\n  UserKnownHostsFile {known}\n  GlobalKnownHostsFile {global}\n  StrictHostKeyChecking {policy}\n  UpdateHostKeys no\n{keepalive}\n",
        row[alias], row["hostname"], row["port"], row["account"]
    )
}

pub(super) fn known_hosts(rows: &[Row]) -> String {
    let mut known = String::new();
    for row in rows {
        let _written = writeln!(
            known,
            "[{}]:{} {} {}",
            row["hostname"], row["port"], row["host_key_algorithm"], row["host_key"]
        );
        if row["port"] == "22" {
            let _written = writeln!(
                known,
                "{} {} {}",
                row["hostname"], row["host_key_algorithm"], row["host_key"]
            );
        }
    }
    known
}

pub(crate) fn shell_word(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub(crate) const SIGN_IN_ROOTS: [&str; 4] = [
    "~/.config/gh-loops",
    "~/.config/gpg-loops",
    "~/.gnupg",
    "~/.claude-pure",
];

/// Append a relative path to a path of the Linux host that reads the artifacts.
#[cfg(unix)]
fn linux_join(base: &Path, part: &str) -> PathBuf {
    base.join(part)
}

/// Append a relative path to a path of the Linux host that reads the artifacts.
///
/// The path is text here: the host's own rule would insert a backslash.
#[cfg(windows)]
fn linux_join(base: &Path, part: &str) -> PathBuf {
    let base = base.to_string_lossy();
    let separator = if base.ends_with('/') { "" } else { "/" };
    PathBuf::from(format!("{base}{separator}{part}"))
}

/// The Codex home of a loop on the Linux host, as the sign-in home names it there.
#[cfg(windows)]
fn lane_home(owner: &Path, name: &str) -> PathBuf {
    linux_join(owner, &format!(".config/loops/{name}/codex"))
}

/// The Claude home of a loop on the Linux host, as the sign-in home names it there.
#[cfg(windows)]
fn claude_home(owner: &Path, name: &str) -> PathBuf {
    linux_join(owner, &format!(".config/loops/{name}/claude"))
}

/// The last component of a validated key path. It stays text, because Windows reads
/// two leading slashes as a share.
fn key_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
}

pub(super) fn render(rows: &[Row], owner: &Path, name: &str) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let known = known_hosts(rows);
    for (backend, artifact, home, alias, identity) in [
        (
            Some(crate::settings::BoxBackend::Codex),
            "codex",
            lane_home(owner, name),
            "worker_alias",
            "worker_identity",
        ),
        (
            Some(crate::settings::BoxBackend::Claude),
            "claude",
            claude_home(owner, name),
            "worker_alias",
            "worker_identity",
        ),
        (
            None,
            "session",
            PathBuf::from("~/.ssh"),
            "session_alias",
            "session_identity",
        ),
    ] {
        let mut config = match backend {
            Some(crate::settings::BoxBackend::Codex) => crate::shared_names::route_header(
                name,
                &rows
                    .iter()
                    .map(|row| row["node"].as_str())
                    .collect::<Vec<_>>(),
            ),
            Some(crate::settings::BoxBackend::Claude) | None => String::new(),
        };
        let known_file = linux_join(
            &home,
            match backend {
                Some(crate::settings::BoxBackend::Codex | crate::settings::BoxBackend::Claude) => {
                    "known_hosts.routes"
                }
                None => "known_hosts.clients",
            },
        );
        let policy = "yes";
        config.extend(rows.iter().map(|row| {
            let key = match backend {
                Some(crate::settings::BoxBackend::Codex) => {
                    linux_join(&linux_join(&home, "keys"), key_name(&row[identity]))
                }
                Some(crate::settings::BoxBackend::Claude) | None => PathBuf::from(&row[identity]),
            };
            let (key, known) = (key.to_string_lossy(), known_file.to_string_lossy());
            stanza_text(row, alias, &key, &known, LINUX_NULL_DEVICE, policy)
        }));
        files.insert(format!("{artifact}.ssh_config"), config);
        files.insert(format!("{artifact}.known_hosts"), known.clone());
    }
    let claude_path = claude_home(owner, name);
    let wrapper = linux_join(&claude_path, "node-ssh");
    let aliases = rows
        .iter()
        .map(|row| row["worker_alias"].as_str())
        .collect::<Vec<_>>()
        .join("|");
    let dispatch = match rows {
        [] => "echo 'node-ssh: no route' >&2; exit 64".to_owned(),
        [row] => format!("target='{}'", row["worker_alias"]),
        _ => format!(
            "case \"${{1-}}\" in {aliases}) target=$1;; *) echo 'node-ssh: unknown alias' >&2; exit 64;; esac\nshift"
        ),
    };
    let owner_home = shell_word(&owner.to_string_lossy());
    let config = shell_word(&linux_join(&claude_path, "ssh_config").to_string_lossy());
    let script = format!(
        "#!/bin/bash -p\n{dispatch}\ncase \"${{1-}}\" in ''|-*) echo 'node-ssh: command required and may not start with a dash' >&2; exit 64;; esac\nexec /usr/bin/env -i HOME={owner_home} PATH=/usr/bin:/bin /usr/bin/ssh -F {config} -o BatchMode=yes -o ConnectTimeout=15 \"$target\" -- \"$@\"\n"
    );
    files.insert(String::from("claude.node-ssh"), script);
    let commands = if rows.is_empty() {
        vec![]
    } else {
        vec![format!("{} *", wrapper.display())]
    };
    let allows: Vec<String> = commands
        .iter()
        .map(|command| format!("Bash({command})"))
        .collect();
    let claude_home = format!("~/.config/loops/{name}/claude");
    let hidden = SIGN_IN_ROOTS;
    let mut deny_read = vec!["~/.config/loops"];
    deny_read.extend(hidden);
    let deny = hidden.map(|path| format!("Read({path}/**)"));
    files.insert(String::from("claude.owner-settings.json"), format!("{}\n", serde_json::json!({"permissions":{"allow":allows,"deny":deny},"sandbox":{"enabled":true,"failIfUnavailable":true,"excludedCommands":commands,"filesystem":{"denyRead":deny_read,"allowRead":[claude_home]}}})));
    files
}

/// Replace the changed artifacts in the staging directory, each with mode 0600.
#[cfg(unix)]
fn publish(output: &Path, files: &BTreeMap<String, String>) -> Result<usize> {
    // The output is an explicitly selected staging directory, never a discovered home.
    if !fs::symlink_metadata(output).is_ok_and(|meta| meta.is_dir()) {
        return Err(String::from(
            "output-directory: supply an existing regular staging directory",
        ));
    }
    for name in files.keys() {
        match fs::symlink_metadata(output.join(name)) {
            Ok(meta) if !meta.is_file() => {
                return Err(format!("output-file: {name}: not a regular file"));
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("output-file: {name}: inspection failed"));
            }
            _ => (),
        }
    }
    let mut changed = 0;
    for (name, content) in files {
        let path = output.join(name);
        if fs::read(&path).is_ok_and(|bytes| bytes == content.as_bytes()) {
            continue;
        }
        let mut temporary = tempfile::NamedTempFile::new_in(output)
            .map_err(|_| String::from("output-file: publication failed"))?;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| String::from("output-file: publication failed"))?;
        temporary
            .write_all(content.as_bytes())
            .map_err(|_| String::from("output-file: publication failed"))?;
        temporary
            .persist(&path)
            .map_err(|_| String::from("output-file: publication failed"))?;
        changed += 1;
    }
    Ok(changed)
}

/// Replace the changed artifacts in the staging directory, each with the owner's access
/// rule alone from its first moment.
///
/// The directory is held without following a link while the artifacts are written.
#[cfg(windows)]
fn publish(output: &Path, files: &BTreeMap<String, String>) -> Result<usize> {
    use std::io::Read as _;
    use superloop_cli_common::platform::dir::{Access, Dir, DirError};

    let absent = || String::from("output-directory: supply an existing regular staging directory");
    let output = std::path::absolute(output).map_err(|_| absent())?;
    let staging = Dir::open_root_with(&output, Access::Traverse).map_err(|error| match &error {
        DirError::NotFound | DirError::KindMismatch => absent(),
        DirError::LinkRefused(_) => {
            String::from("output-directory: a component of the path is a link")
        }
        DirError::PathForm | DirError::NameRefused(_) | DirError::StorageUnsupported(_) => {
            format!("arguments: --output requires a folder on a local NTFS drive: {error}")
        }
        _ => String::from("output-directory: inspection failed"),
    })?;
    for name in files.keys() {
        match staging.open_file(Path::new(name), Access::Traverse) {
            Ok(_) | Err(DirError::NotFound) => (),
            Err(DirError::KindMismatch | DirError::LinkRefused(_)) => {
                return Err(format!("output-file: {name}: not a regular file"));
            }
            Err(_) => return Err(format!("output-file: {name}: inspection failed")),
        }
    }
    let mut changed = 0;
    for (name, content) in files {
        let unchanged = staging
            .open_file(Path::new(name), Access::Read)
            .is_ok_and(|mut file| {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).is_ok() && bytes == content.as_bytes()
            });
        if unchanged {
            continue;
        }
        crate::build::publish(&output.join(name), content.as_bytes())
            .map_err(|_| String::from("output-file: publication failed"))?;
        changed += 1;
    }
    Ok(changed)
}

fn run(args: &[OsString]) -> Result<serde_json::Value> {
    let mut options = BTreeMap::new();
    for pair in args.chunks(2) {
        let [key, value] = pair else {
            return Err(String::from("arguments: expected option/value pairs"));
        };
        let key = key.to_str().ok_or("arguments: non-UTF-8 option")?;
        if !["--registry", "--loop", "--owner-home", "--output"].contains(&key)
            || options.insert(key, value).is_some()
        {
            return Err(String::from("arguments: unknown or duplicate option"));
        }
    }
    let required = |key| {
        options
            .get(key)
            .copied()
            .ok_or_else(|| format!("arguments: missing {key}"))
    };
    let name = required("--loop")?
        .to_str()
        .filter(|name| token(name))
        .ok_or("arguments: invalid loop")?;
    let owner = required("--owner-home")?
        .to_str()
        .filter(|path| path_valid(path))
        .ok_or("arguments: invalid owner-home")?;
    let source = fs::read_to_string(required("--registry")?)
        .map_err(|_| String::from("registry-read: inspection failed"))?;
    let rows = registry_rows(&source, name, true)?;
    if rows.is_empty() {
        return Err("registry-loop: no routes for selected loop".into());
    }
    let rows = rows
        .into_iter()
        .filter(|row| row["status"] == "active")
        .collect::<Vec<_>>();
    let output = PathBuf::from(
        required("--output")?
            .to_str()
            .ok_or("arguments: non-UTF-8 output")?,
    );
    let files = render(&rows, Path::new(owner), name);
    let changed = publish(&output, &files)?;
    Ok(
        serde_json::json!({"loop":name,"nodes":rows.len(),"changed":changed,"output":output,"files":files.keys().collect::<Vec<_>>()}),
    )
}

/// Render a strict registry into an explicit staging directory and report changes.
pub fn command(args: &[OsString]) -> std::process::ExitCode {
    superloop_machine_output::install_json_panic_hook("superloop-lane render-routes");
    let started = std::time::Instant::now();
    let result = if std::io::stdout().is_terminal() {
        Err(String::from("arguments: terminal stdout refused"))
    } else {
        run(args)
    };
    let (status, report) = match result {
        Ok(fields) => (
            0,
            writeln!(
                std::io::stdout().lock(),
                "{}",
                serde_json::json!({"schema":1,"command":"superloop-lane render-routes","kind":"result","fields":fields,"wall_ms":started.elapsed().as_millis()})
            ),
        ),
        Err(reason) => {
            let usage = reason.starts_with("arguments:");
            (
                if usage { 2 } else { 1 },
                writeln!(
                    std::io::stderr().lock(),
                    "{}",
                    serde_json::json!({"schema":1,"command":"superloop-lane render-routes","kind":"refusal","class":if usage { "usage" } else { "failure" },"reason":reason})
                ),
            )
        }
    };
    if report.is_err() {
        return std::process::ExitCode::from(1);
    }
    std::process::ExitCode::from(status)
}

#[cfg(test)]
mod render_tests {
    use super::{Row, render};
    use std::path::Path;

    /// ´test:unit:rendered-routes-keep-each-backends-identity-form´
    #[test]
    fn rendered_routes_keep_each_backends_identity_form() {
        let row: Row = [
            ("node", "node-a"),
            ("hostname", "node.example"),
            ("port", "22"),
            ("account", "worker"),
            ("host_key_algorithm", "ssh-ed25519"),
            ("host_key", "fictional-key"),
            ("worker_alias", "worker-a"),
            ("session_alias", "session-a"),
            ("worker_identity", "/identity/worker"),
            ("session_identity", "/identity/session"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
        let files = render(&[row], Path::new("/owner"), "alpha");
        for name in ["codex.ssh_config", "claude.ssh_config"] {
            assert!(files[name].contains("ServerAliveInterval 30\n  ServerAliveCountMax 4\n"));
        }
        assert!(files["claude.node-ssh"].contains("ssh -F "));
        assert!(files["codex.ssh_config"].contains("/keys/worker"));
        assert!(!files["codex.ssh_config"].contains("/identity/worker"));
        assert!(files["claude.ssh_config"].contains("/identity/worker"));
        assert!(files["session.ssh_config"].contains("/identity/session"));
        assert!(files["session.ssh_config"].contains("known_hosts.clients"));
    }

    /// The artifacts are read on the Linux host whatever host renders them. The key path
    /// begins with two slashes, which Windows alone reads as a share.
    ///
    /// # Panics
    /// Panics if a rendered artifact follows the path rule of the rendering host.
    /// ´test:unit:rendered-routes-are-the-same-text-on-every-host´
    #[test]
    fn rendered_routes_are_the_same_text_on_every_host() {
        const TARGET: &str =
            "Host node-a-worker\n  HostName node.example\n  Port 22\n  User worker\n";
        const POLICY: &str =
            "  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n";
        const KEEPALIVE: &str = "  ServerAliveInterval 30\n  ServerAliveCountMax 4\n";
        const REGISTRY: &str = "## Node routes\r\n\r\n|node|status|hostname|port|host_key_algorithm|host_key|loop|account|worker_alias|session_alias|worker_identity|session_identity|\r\n|---|---|---|---|---|---|---|---|---|---|---|---|\r\n|node-a|active|node.example|22|ssh-ed25519|AAAA|alpha|worker|node-a-worker|node-a-alpha|//keys/shared/worker|~/.ssh/session|\r\n";

        let rows = super::registry_rows(REGISTRY, "alpha", true).expect("registry");
        let files = render(&rows, Path::new("/home/owner"), "alpha");
        for (name, expected) in [
            (
                "codex.ssh_config",
                format!(
                    "{}{TARGET}  IdentityFile /home/owner/.config/loops/alpha/codex/keys/worker\n  IdentitiesOnly yes\n  UserKnownHostsFile /home/owner/.config/loops/alpha/codex/known_hosts.routes\n{POLICY}{KEEPALIVE}\n",
                    crate::shared_names::route_header("alpha", &["node-a"])
                ),
            ),
            (
                "claude.ssh_config",
                format!(
                    "{TARGET}  IdentityFile //keys/shared/worker\n  IdentitiesOnly yes\n  UserKnownHostsFile /home/owner/.config/loops/alpha/claude/known_hosts.routes\n{POLICY}{KEEPALIVE}\n"
                ),
            ),
            (
                "session.ssh_config",
                format!(
                    "{}  IdentityFile ~/.ssh/session\n  IdentitiesOnly yes\n  UserKnownHostsFile ~/.ssh/known_hosts.clients\n{POLICY}\n",
                    TARGET.replace("node-a-worker", "node-a-alpha")
                ),
            ),
            (
                "codex.known_hosts",
                "[node.example]:22 ssh-ed25519 AAAA\nnode.example ssh-ed25519 AAAA\n".to_owned(),
            ),
            (
                "claude.node-ssh",
                "#!/bin/bash -p\ntarget='node-a-worker'\ncase \"${1-}\" in ''|-*) echo 'node-ssh: command required and may not start with a dash' >&2; exit 64;; esac\nexec /usr/bin/env -i HOME='/home/owner' PATH=/usr/bin:/bin /usr/bin/ssh -F '/home/owner/.config/loops/alpha/claude/ssh_config' -o BatchMode=yes -o ConnectTimeout=15 \"$target\" -- \"$@\"\n".to_owned(),
            ),
        ] {
            assert_eq!(files[name], expected, "{name}");
        }
        assert!(
            files["claude.owner-settings.json"]
                .contains("\"/home/owner/.config/loops/alpha/claude/node-ssh *\"")
        );
        for (name, text) in &files {
            assert!(!text.contains(['\\', '\r']), "{name}: {text}");
        }
        let slash = render(&rows, Path::new("/home/owner/"), "alpha");
        assert_eq!(slash["codex.ssh_config"], files["codex.ssh_config"]);
    }
}

#[cfg(all(test, windows))]
mod windows_publication_tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::Path;

    use super::{publish, run};
    use crate::account::Account;
    use crate::pinned::fixtures::{file, folder, junction, private, shared};
    use crate::pinned::read_private;

    fn artifacts() -> BTreeMap<String, String> {
        [("a.config", "first\n"), ("b.hosts", "second\n")]
            .map(|(name, text)| (name.to_owned(), text.to_owned()))
            .into()
    }

    /// ´test:unit:windows-route-artifacts-carry-the-private-rule-and-stay-when-unchanged´
    #[test]
    fn windows_route_artifacts_carry_the_private_rule_and_stay_when_unchanged() {
        let fixture = tempfile::tempdir().expect("fixture");
        let output = folder(fixture.path(), "out", &private());
        let open = file(&output, "a.config", &shared(), b"earlier");
        let mut files = artifacts();
        assert_eq!(publish(&output, &files), Ok(2));
        for (name, text) in &files {
            let path = output.join(name);
            assert_eq!(
                read_private(fixture.path(), &path, Account::Owner, 0o600, 64)
                    .expect("private artifact"),
                text.as_bytes()
            );
        }
        assert_eq!(publish(&output, &files), Ok(0));
        files.insert("a.config".into(), "changed\n".into());
        assert_eq!(publish(&output, &files), Ok(1));
        assert_eq!(std::fs::read(&open).expect("artifact"), b"changed\n");
        assert_eq!(std::fs::read_dir(&output).expect("listing").count(), 2);
    }

    /// The first artifact is free in every case, so a late check would leave it behind.
    ///
    /// ´test:unit:windows-route-staging-refuses-links-and-other-kinds-before-writing´
    #[test]
    fn windows_route_staging_refuses_links_and_other_kinds_before_writing() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let output = folder(root, "out", &private());
        let files = artifacts();
        let refusal = |output: &Path| publish(output, &files).expect_err("unusable staging");

        junction(&root.join("linked"), &output);
        folder(&output, "inner", &private());
        for linked in [root.join("linked"), root.join("linked").join("inner")] {
            assert_eq!(
                refusal(&linked),
                "output-directory: a component of the path is a link"
            );
        }
        let plain = file(root, "plain", &private(), b"");
        for path in [root.join("absent"), plain] {
            assert_eq!(
                refusal(&path),
                "output-directory: supply an existing regular staging directory"
            );
        }
        for path in [r"\\server\share\out", r"\\.\NUL"] {
            assert!(refusal(Path::new(path)).starts_with("arguments: --output requires "));
        }

        let taken = output.join("b.hosts");
        folder(&output, "b.hosts", &private());
        assert_eq!(refusal(&output), "output-file: b.hosts: not a regular file");
        std::fs::remove_dir(&taken).expect("removed folder");
        junction(&taken, &root.join("out").join("inner"));
        assert_eq!(refusal(&output), "output-file: b.hosts: not a regular file");
        assert!(!output.join("a.config").exists());
    }

    /// ´test:unit:windows-render-routes-reads-a-registry-and-reports-the-staging-path´
    #[test]
    fn windows_render_routes_reads_a_registry_and_reports_the_staging_path() {
        let fixture = tempfile::tempdir().expect("fixture");
        let output = folder(fixture.path(), "out", &private());
        let registry = fixture.path().join("servers.md");
        std::fs::write(
            &registry,
            "## Node routes\r\n\r\n|node|status|hostname|port|host_key_algorithm|host_key|loop|account|worker_alias|session_alias|worker_identity|session_identity|\r\n|---|---|---|---|---|---|---|---|---|---|---|---|\r\n|node-a|active|node.example|22|ssh-ed25519|AAAA|alpha|worker|node-a-worker|node-a-alpha|/keys/worker|~/.ssh/session|\r\n",
        )
        .expect("registry");
        let render = |owner: &str| {
            run(&[
                OsString::from("--registry"),
                registry.clone().into(),
                "--loop".into(),
                "alpha".into(),
                "--owner-home".into(),
                owner.into(),
                "--output".into(),
                output.clone().into(),
            ])
        };
        assert_eq!(
            render(r"C:\profiles\owner").expect_err("path of this host"),
            "arguments: invalid owner-home"
        );
        assert_eq!(std::fs::read_dir(&output).expect("listing").count(), 0);
        let report = render("/home/owner").expect("rendered routes");
        assert_eq!(report["changed"], 8);
        assert_eq!(report["output"].as_str(), output.to_str());
        assert_eq!(
            render("/home/owner").expect("unchanged routes")["changed"],
            0
        );
    }
}

#[cfg(test)]
mod path_tests {
    use super::{absolute_path_form, path_valid};

    /// # Panics
    /// Panics if path admission and its refusal form disagree on a component fault.
    /// ´claim:superlooplane:route-path-component-faults-are-shared´
    /// ´test:unit:component-faults-preserve-admission-and-diagnostic-precedence´
    #[test]
    fn component_faults_preserve_admission_and_diagnostic_precedence() {
        for accepted in [
            "/",
            "/keys//worker-key",
            "/keys/.hidden_key",
            "/keys/three...dots",
        ] {
            assert!(path_valid(accepted), "{accepted}");
            assert_eq!(absolute_path_form(accepted), "an absolute path");
        }
        for (rejected, form) in [
            ("/keys/./worker", "an absolute path with a dot component"),
            ("/keys/../worker", "an absolute path with a dot component"),
            (
                "/unsafe key/../worker",
                "an absolute path with a dot component",
            ),
            (
                "/keys/worker key",
                "an absolute path with an unsafe character",
            ),
            (
                "/keys/worker\tkey",
                "an absolute path with an unsafe character",
            ),
            ("/keys/κ", "an absolute path with an unsafe character"),
        ] {
            assert!(!path_valid(rejected), "{rejected}");
            assert_eq!(absolute_path_form(rejected), form, "{rejected}");
        }
        assert!(!path_valid("relative/key"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::{
        Row, drive_path_valid, option_path, registry, registry_history, registry_rows, stanza,
    };
    use std::path::Path;

    /// ´test:unit:windows-worker-identity-needs-a-drive-and-plain-components´
    #[test]
    fn windows_worker_identity_needs_a_drive_and_plain_components() {
        for accepted in ["C:/keys/worker", "d:/keys/worker-key"] {
            assert!(drive_path_valid(accepted), "{accepted}");
        }
        for refused in [
            "/keys/worker",
            "C:keys/worker",
            r"C:\keys\worker",
            "CC:/keys/worker",
            "1:/keys/worker",
            "C:/keys/../worker",
            "C:/keys/worker:stream",
            "C:/two words/worker",
            "//server/share/worker",
            "",
        ] {
            assert!(!drive_path_valid(refused), "{refused}");
        }
    }

    /// The sign-in home belongs to this host, the rendered artifacts to a Linux host.
    ///
    /// ´test:unit:windows-worker-key-has-the-form-of-the-reading-host´
    #[test]
    fn windows_worker_key_has_the_form_of_the_reading_host() {
        let table = |key: &str| {
            format!(
                "## Node routes\n\n|node|status|hostname|port|host_key_algorithm|host_key|loop|account|worker_alias|session_alias|worker_identity|session_identity|\n|---|---|---|---|---|---|---|---|---|---|---|---|\n|node-a|active|node.example|22|ssh-ed25519|AAAA|alpha|worker|node-a-worker|node-a-alpha|{key}|~/.ssh/session|\n"
            )
        };
        for (key, here) in [("C:/keys/worker", true), ("/keys/worker", false)] {
            let table = table(key);
            assert_eq!(registry(&table, "alpha").is_ok(), here, "{key}");
            assert_eq!(registry_history(&table, "alpha").is_ok(), here, "{key}");
            assert_eq!(
                registry_rows(&table, "alpha", false).is_ok(),
                !here,
                "{key}"
            );
        }
    }

    /// ´test:unit:windows-stanza-spells-paths-for-the-ssh-client´
    #[test]
    fn windows_stanza_spells_paths_for_the_ssh_client() {
        assert_eq!(option_path(Path::new(r"C:\keys\worker")), "C:/keys/worker");
        let row: Row = [
            ("alias", "node-a-worker"),
            ("hostname", "node.example"),
            ("port", "22"),
            ("account", "fixture"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
        assert_eq!(
            stanza(
                &row,
                "alias",
                Path::new(r"C:\two words\100%"),
                Path::new(r"C:\home\known"),
                "yes"
            ),
            "Host node-a-worker\n  HostName node.example\n  Port 22\n  User fixture\n  IdentityFile \"C:/two words/100%%\"\n  IdentitiesOnly yes\n  UserKnownHostsFile C:/home/known\n  GlobalKnownHostsFile NUL\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n\n"
        );
    }
}
