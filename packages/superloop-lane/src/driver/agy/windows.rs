//! Windows siblings of the Agy driver's home, custody and preflight work.
//!
//! Directories and files carry the owner's rule from their first moment, which takes
//! the place of the modes and the mask. No link is followed or written, and a cleanup
//! removes a link itself, never what it names.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind, Kind};
use superloop_cli_common::platform::publish::{Existing, PublishError, publish, stage};

use super::{MAX_CLEANUP_DEPTH, MAX_PURE_AUTHORITY_BYTES, PURE_AGENT, PURE_AUTHORITY};
use crate::build::{ChildResult, child, run_child};
use crate::host_refusal::detail;
use crate::signin_home::claude_fs::{
    current_owner, hold, private_directory, read, read_charter, verify_private,
};

/// Agy versions measured on Windows. An entry states that the sign-in storage, the
/// sandbox of each step mode and the denials of the pure agent were measured with it.
const MEASURED_VERSIONS: &[&str] = &[];
const PREFLIGHT_SECONDS: u64 = 5;
const DIAGNOSTIC_TAIL: usize = 4096;

/// The directories that a cleanup enters, each with the entries that it keeps there.
const RETAINED: [(&str, &[&str]); 3] = [
    ("agy-pure-home", &[".gemini"]),
    (".gemini", &["antigravity-cli"]),
    ("antigravity-cli", &["conversations", "brain"]),
];

/// Why this host runs no step, before anything is read or allocated. Absent settings
/// are left to the lifecycle, which names them.
pub(super) fn host_refusal() -> Option<String> {
    lane_lifecycle::execution_settings::command("agy")
        .ok()
        .and_then(|command| program_refusal(Path::new(command.get_program())))
        .or_else(|| unmeasured_host(MEASURED_VERSIONS))
}

fn unmeasured_host(measured: &[&str]) -> Option<String> {
    measured
        .is_empty()
        .then(|| "unmeasured-combination: no Agy version is measured on Windows".into())
}

/// Only a native program receives its arguments as they were given; a batch file reads
/// them again as commands.
fn program_refusal(program: &Path) -> Option<String> {
    let native = program
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    (!native).then(|| {
        format!(
            "host-unsupported: agy-lane requires a native Agy program, and {} is no .exe file; name it in backend_argv.agy",
            program.display()
        )
    })
}

/// Prepare the ordinary vendor home after registry selection, before spawn.
///
/// The charter is a private copy, because a link needs a privilege here. A copy that
/// differs from the publication stays and refuses: its content does not tell an older
/// charter from a foreign file.
pub(super) fn prepare(home: &Path) -> Result<(), String> {
    let owner = crate::caller_home()
        .map_err(|error| format!("agy-home-unregistered-loop: {}", error.line()))?;
    let charter = crate::signin_home::charter(&owner, None)
        .map_err(|error| format!("agy-charter-source: {error}"))?;
    prepare_with_source(&owner, home, &charter)
}

fn prepare_with_source(owner: &Path, home: &Path, charter: &Path) -> Result<(), String> {
    let published = read_charter(charter).map_err(|_| {
        format!(
            "agy-charter-source: published worker charter at {} is missing or unreadable; restore the instance publication before retrying",
            charter.display()
        )
    })?;
    hold(owner, home, false).map_err(|error| format!("agy-home-unsafe: {error}"))?;
    let gemini = hold(owner, &home.join(".gemini"), true)
        .map_err(|error| format!("agy-gemini-unsafe: {error}"))?;
    let present =
        || read(&gemini, "AGENTS.md").map_err(|error| format!("agy-charter-link: {error}"));
    if present()?.is_none() {
        publish_charter(&gemini, &published)
            .map_err(|error| format!("agy-charter-link: {error}"))?;
    }
    if present()?.as_deref() == Some(published.as_slice()) {
        return Ok(());
    }
    Err(format!(
        "agy-charter-link: {} is no copy of {}; remove it and retry",
        home.join(".gemini").join("AGENTS.md").display(),
        charter.display()
    ))
}

/// Publish the copy once. An object that takes the name first stays, and the caller
/// judges it.
fn publish_charter(gemini: &Dir, bytes: &[u8]) -> Result<(), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let rule = AccessPolicy::owner_only(current_owner()?);
    let staged = loop {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let staged = OsString::from(format!(".AGENTS.md.{}.{sequence}", std::process::id()));
        match stage(gemini, &staged, bytes, &rule) {
            Ok(()) => break staged,
            Err(PublishError::Access(AccessError::Dir(DirError::AlreadyExists))) => {}
            Err(error) => return Err(detail(&error)),
        }
    };
    let published = publish(
        gemini,
        &staged,
        OsStr::new("AGENTS.md"),
        Existing::Refuse,
        false,
    );
    match published {
        Ok(_) => Ok(()),
        Err(error) => {
            drop(gemini.remove(&staged, Kind::File));
            if matches!(error, PublishError::Exists) {
                Ok(())
            } else {
                Err(detail(&error))
            }
        }
    }
}

fn named(name: &OsStr, error: &dyn std::error::Error) -> String {
    format!("{}: {}", name.display(), detail(error))
}

/// Open or create a directory for the owner alone. An existing one with another rule
/// is refused, not changed.
fn ensure_private(parent: &Dir, name: &str) -> Result<Dir, String> {
    let name = OsStr::new(name);
    match create_dir_with(parent, name, &private_directory()?) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            let existing = parent
                .open_dir(Path::new(name), Access::Write)
                .map_err(|error| named(name, &error))?;
            verify_private(existing.as_handle())
                .map_err(|error| format!("{}: {error}", name.display()))?;
            Ok(existing)
        }
        created => created.map_err(|error| named(name, &error)),
    }
}

/// Remove one entry with everything below it, held directory by held directory. Of a link
/// only the link goes. An object of another kind stays and is an error; the entries
/// beside it are still removed.
fn remove_entry(parent: &Dir, name: &OsStr, depth: usize) -> Result<(), String> {
    if depth > MAX_CLEANUP_DEPTH {
        return Err(format!(
            "cleanup depth exceeds {MAX_CLEANUP_DEPTH} at {}",
            name.display()
        ));
    }
    let unlink = || {
        parent
            .remove_link(name)
            .map_err(|error| named(name, &error))
    };
    match parent.remove(name, Kind::File) {
        Ok(()) | Err(DirError::NotFound) => return Ok(()),
        Err(DirError::KindMismatch) => {}
        Err(DirError::LinkRefused(_)) => return unlink(),
        Err(error) => return Err(named(name, &error)),
    }
    // The host may report a link to a directory as a directory first.
    let directory = match parent.open_dir(Path::new(name), Access::Read) {
        Err(DirError::LinkRefused(_)) => return unlink(),
        opened => opened.map_err(|error| named(name, &error))?,
    };
    let mut first_error = None;
    for entry in directory.read_dir().map_err(|error| named(name, &error))? {
        if let Err(error) = remove_entry(&directory, &entry.name, depth + 1) {
            first_error.get_or_insert(error);
        }
    }
    // The host removes no directory that a handle holds.
    drop(directory);
    first_error.map_or_else(
        || {
            parent
                .remove(name, Kind::Directory)
                .map_err(|error| named(name, &error))
        },
        Err,
    )
}

/// Remove every entry except the directories named in `retained`, whose names the host
/// compares without case.
fn remove_unlisted(parent: &Dir, retained: &[&str]) -> Result<(), String> {
    let mut first_error = None;
    for entry in parent.read_dir().map_err(|error| detail(&error))? {
        if retained
            .iter()
            .any(|name| entry.name.eq_ignore_ascii_case(name))
        {
            if entry.kind == EntryKind::Directory {
                continue;
            }
            first_error.get_or_insert_with(|| format!("{}: is no directory", entry.name.display()));
        }
        if let Err(error) = remove_entry(parent, &entry.name, 0) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Remove copied authority, configuration and scratch files; keep the conversation
/// state. The first failure is reported after everything else was tried.
pub(super) fn clean_pure_credentials_and_runtime(run_dir: &Path) -> Result<(), String> {
    let root = match Dir::open_root_with(run_dir, Access::Read) {
        Ok(root) => root,
        Err(DirError::NotFound) => return Ok(()),
        Err(error) => return Err(named(run_dir.as_os_str(), &error)),
    };
    let mut first_error = None;
    let mut reached: Option<Dir> = None;
    for (name, retained) in RETAINED {
        let opened = reached
            .as_ref()
            .unwrap_or(&root)
            .open_dir(Path::new(name), Access::Read);
        match opened {
            Ok(directory) => {
                if let Err(error) = remove_unlisted(&directory, retained) {
                    first_error.get_or_insert(error);
                }
                reached = Some(directory);
            }
            Err(DirError::NotFound) => break,
            Err(error) => {
                first_error.get_or_insert_with(|| named(OsStr::new(name), &error));
                break;
            }
        }
    }
    for name in ["agy-runtime", "agy-tmp"] {
        if let Err(error) = remove_entry(&root, OsStr::new(name), 0) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn authority_directory(home: &Path) -> Result<Dir, String> {
    Dir::open_root_with(home, Access::Traverse)
        .and_then(|home| home.open_dir(Path::new(".gemini/antigravity-cli"), Access::Traverse))
        .map_err(|error| {
            format!(
                "AGY_HOME/.gemini/antigravity-cli (link or inaccessible): {}",
                detail(&error)
            )
        })
}

/// Copy one authority file for the owner alone. The read-only attribute keeps Agy from
/// writing to the copy by accident; the owner's account can remove it.
fn copy_authority(
    source: &Dir,
    destination: &Dir,
    name: &str,
    required: bool,
) -> Result<(), String> {
    let path = Path::new(name);
    match destination.remove(path.as_os_str(), Kind::File) {
        Ok(()) | Err(DirError::NotFound) => {}
        Err(_) => return Err(format!("destination {name} is not a regular file")),
    }
    let file = match source.open_file(path, Access::Read) {
        Err(DirError::NotFound) if !required => return Ok(()),
        Err(DirError::NotFound) => {
            return Err(format!(
                "source {name} is absent in AGY_HOME/.gemini/antigravity-cli"
            ));
        }
        opened => opened
            .map_err(|error| format!("source {name} is not a regular file: {}", detail(&error)))?,
    };
    let mut bytes = Vec::new();
    file.take(MAX_PURE_AUTHORITY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("source {name}: {error}"))?;
    if bytes.len() as u64 > MAX_PURE_AUTHORITY_BYTES {
        return Err(format!(
            "could not copy {name} into pure home within {MAX_PURE_AUTHORITY_BYTES} bytes"
        ));
    }
    let rule = AccessPolicy::owner_only(current_owner()?);
    let mut copy = create_new_with(destination, path.as_os_str(), &rule)
        .map_err(|error| named(path.as_os_str(), &error))?;
    let written = copy
        .write_all(&bytes)
        .and_then(|()| copy.metadata())
        .and_then(|metadata| {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(true);
            copy.set_permissions(permissions)
        });
    drop(copy);
    written.map_err(|error| {
        drop(destination.remove(path.as_os_str(), Kind::File));
        format!("could not copy {name} into pure home: {error}")
    })
}

/// Build the pure home of the next step and return its empty working directory.
pub(super) fn prepare_pure(home: &Path, run_dir: &Path) -> Result<PathBuf, String> {
    clean_pure_credentials_and_runtime(run_dir)?;
    let root = Dir::open_root(run_dir).map_err(|error| named(run_dir.as_os_str(), &error))?;
    let pure = ensure_private(&root, "agy-pure-home")?;
    let gemini = ensure_private(&pure, ".gemini")?;
    let cli = ensure_private(&gemini, "antigravity-cli")?;
    let agents = ensure_private(&ensure_private(&gemini, "config")?, "agents")?;
    let data = ensure_private(&pure, "AppData")?;
    for name in ["Local", "Roaming"] {
        ensure_private(&data, name)?;
    }
    for directory in [&pure, &gemini] {
        for name in ["GEMINI.md", "AGENTS.md", "CLAUDE.md"] {
            if !crate::held::exists_no_follow(directory, name).is_ok_and(|present| !present) {
                return Err(format!("{name} is present in pure home"));
            }
        }
    }
    let rule = AccessPolicy::owner_only(current_owner()?);
    for (directory, name, bytes) in [
        (&agents, "superloop-pure.md", PURE_AGENT),
        (&cli, "settings.json", b"{}\n"),
    ] {
        stage(directory, OsStr::new(name), bytes, &rule)
            .map_err(|error| named(OsStr::new(name), &error))?;
    }
    let source = authority_directory(home)?;
    for (index, name) in PURE_AUTHORITY.into_iter().enumerate() {
        copy_authority(&source, &cli, name, index < 2)?;
    }
    let cwd = ensure_private(&root, "cwd")?;
    if !cwd
        .read_dir()
        .map_err(|error| named(OsStr::new("cwd"), &error))?
        .is_empty()
    {
        return Err("pure cwd is not empty".into());
    }
    Ok(run_dir.join("cwd"))
}

/// Whether the pure working directory is readable and has no entry.
pub(super) fn pure_cwd_is_empty(run_dir: &Path) -> bool {
    Dir::open_root_with(run_dir, Access::Traverse)
        .and_then(|root| root.open_dir(Path::new("cwd"), Access::Read))
        .and_then(|cwd| cwd.read_dir())
        .is_ok_and(|entries| entries.is_empty())
}

/// Whether a variable of the driver reaches Agy: the terminal and locale settings of
/// the Unix form, and the names that Windows programs need to start others.
fn passes(name: &OsStr) -> bool {
    [
        "PATH",
        "LANG",
        "TERM",
        "TZ",
        "HOST_NICENESS_CHAIN",
        "SystemRoot",
        "SystemDrive",
        "windir",
        "ComSpec",
        "PATHEXT",
    ]
    .iter()
    .any(|kept| name.eq_ignore_ascii_case(kept))
        || name
            .to_str()
            .and_then(|name| name.get(..3))
            .is_some_and(|start| start.eq_ignore_ascii_case("LC_"))
}

/// Give the command the selected home as its profile and a private scratch directory.
///
/// The profile variables replace `HOME` and the XDG names. They do not isolate the
/// Credential Manager, which belongs to the account. `BROWSER` has no counterpart.
pub(super) fn isolated_environment(
    command: &mut Command,
    selected: &Path,
    run_dir: &Path,
) -> Result<(), String> {
    let root = Dir::open_root(run_dir).map_err(|error| named(run_dir.as_os_str(), &error))?;
    ensure_private(&root, "agy-tmp")?;
    let scratch = run_dir.join("agy-tmp");
    let nice_target = command.get_envs().find_map(|(name, value)| {
        (name == "SUPERLOOP_NICE_TARGET")
            .then(|| value.map(OsStr::to_owned))
            .flatten()
    });
    command
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| passes(name)))
        .env("USERPROFILE", selected)
        .env("APPDATA", selected.join("AppData").join("Roaming"))
        .env("LOCALAPPDATA", selected.join("AppData").join("Local"))
        .env("TEMP", &scratch)
        .env("TMP", &scratch)
        .env("SUPERLOOP_HEADLESS_LANE", "1")
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "1");
    if let Some(value) = nice_target {
        command.env("SUPERLOOP_NICE_TARGET", value);
    }
    Ok(())
}

/// Run a command with a cleared environment to its end in a unit that ends with it, at
/// the deadline and at the output limit.
fn bounded(command: &Command, cwd: &Path, seconds: u64) -> Result<ChildResult, String> {
    let text = |value: &OsStr| {
        value
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("name-not-representable: {} is not Unicode", value.display()))
    };
    let arguments = command.get_args().map(text).collect::<Result<_, _>>()?;
    let environment = command
        .get_envs()
        .filter_map(|(name, value)| Some((name, value?)))
        .map(|(name, value)| Ok((text(name)?, text(value)?)))
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    let cwd = std::path::absolute(cwd).map_err(|error| error.to_string())?;
    let program = Path::new(command.get_program());
    let spec = child(
        program,
        arguments,
        &environment,
        &cwd,
        seconds,
        "agy-preflight",
    );
    run_child(&spec, None).map_err(|error| error.line())
}

fn preflight(
    arguments: &[&str],
    selected: &Path,
    cwd: &Path,
    run_dir: &Path,
) -> Result<ChildResult, String> {
    let mut command = lane_lifecycle::execution_settings::command("agy")?;
    command.args(arguments);
    isolated_environment(&mut command, selected, run_dir)?;
    bounded(&command, cwd, PREFLIGHT_SECONDS)
}

/// Require a version whose behavior on Windows is measured, for every step mode.
pub(super) fn measured_version(selected: &Path, cwd: &Path, run_dir: &Path) -> Result<(), String> {
    let answer = preflight(&["--version"], selected, cwd, run_dir)
        .map_err(|error| format!("unmeasured-combination: agy --version: {error}"))?;
    judge_version(answer.status.success(), &answer.stdout, MEASURED_VERSIONS)
}

fn judge_version(succeeded: bool, output: &[u8], measured: &[&str]) -> Result<(), String> {
    let text = String::from_utf8_lossy(output);
    let answer = text.trim();
    let version = answer.strip_prefix("agy ").unwrap_or(answer);
    if succeeded && measured.contains(&version) {
        return Ok(());
    }
    let shown = answer.chars().take(128).collect::<String>();
    Err(format!(
        "unmeasured-combination: Agy version {shown:?} is not measured on Windows"
    ))
}

/// Require a file-backed sign-in of the selected home and Agy's own confirmation.
pub(super) fn auth_status(selected: &Path, cwd: &Path, run_dir: &Path) -> Result<(), String> {
    if !has_file_sign_in(selected) {
        return Err("agy-auth-absent: no file-backed sign-in".into());
    }
    let answer = preflight(&["login", "--status"], selected, cwd, run_dir)
        .map_err(|error| format!("agy-auth-preflight-spawn: {error}"))?;
    if answer.status.success() {
        return Ok(());
    }
    let tail = &answer.stderr[answer.stderr.len().saturating_sub(DIAGNOSTIC_TAIL)..];
    Err(format!(
        "agy-auth-absent: agy login --status reported not signed in for selected home: {}",
        String::from_utf8_lossy(tail).escape_debug()
    ))
}

fn has_file_sign_in(selected: &Path) -> bool {
    authority_directory(selected).is_ok_and(|source| {
        PURE_AUTHORITY[2..]
            .iter()
            .any(|name| source.open_file(Path::new(name), Access::Traverse).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use superloop_cli_common::platform::dir::{Access, Dir};

    use super::{
        bounded, clean_pure_credentials_and_runtime, copy_authority, has_file_sign_in,
        isolated_environment, judge_version, passes, prepare_pure, prepare_with_source,
        program_refusal, pure_cwd_is_empty, unmeasured_host,
    };
    use crate::driver::agy::{AgyBackend, Backend as _, MAX_PURE_AUTHORITY_BYTES};
    use crate::pinned::fixtures::{file, folder, junction, private, shared, system_program};
    use crate::signin_home::claude_fs::verify_private;

    const CLI: &str = ".gemini/antigravity-cli";

    fn write(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().expect("parent")).expect("fixture folder");
        fs::write(path, bytes).expect("fixture file");
    }

    /// An Agy home with a file-backed sign-in, and an empty run directory.
    fn signed_in(root: &Path) -> (PathBuf, PathBuf) {
        let (home, run) = (root.join("agy"), root.join("Lauf eins"));
        for name in [
            "jetski_state.pbtxt",
            "installation_id",
            "antigravity-oauth-token",
        ] {
            write(&home.join(CLI).join(name), name.as_bytes());
        }
        fs::create_dir(&run).expect("run directory");
        (home, run)
    }

    /// ´test:unit:windows-agy-program-is-native-and-its-version-measured´
    #[test]
    fn windows_agy_program_is_native_and_its_version_measured() {
        for native in [r"C:\Werkzeuge für Agy\agy.exe", r"C:\tools\AGY.EXE"] {
            assert_eq!(program_refusal(Path::new(native)), None);
        }
        for other in ["agy", "agy.cmd", "agy.bat", "agy.ps1", "agy.exe.cmd"] {
            let refusal = program_refusal(&Path::new(r"C:\npm").join(other)).expect("refused");
            assert!(refusal.starts_with("host-unsupported: "), "{refusal}");
            assert!(refusal.contains(other), "{refusal}");
        }
        assert_eq!(unmeasured_host(&["9.9.1"]), None);
        assert!(unmeasured_host(&[]).is_some_and(|text| text.starts_with("unmeasured-")));

        for answer in [&b"9.9.1\r\n"[..], b"agy 9.9.1\n"] {
            judge_version(true, answer, &["9.9.1"]).expect("measured version");
        }
        for (succeeded, answer, measured) in [
            (true, &b"9.9.1"[..], &[][..]),
            (false, b"9.9.1", &["9.9.1"]),
            (true, b"9.9.10", &["9.9.1"]),
            (true, b"9.9.1\nagy 9.9.1", &["9.9.1"]),
            (true, b"", &["9.9.1"]),
        ] {
            let refusal = judge_version(succeeded, answer, measured).expect_err("refused");
            assert_eq!(
                AgyBackend::default().refusal_token(&refusal).as_deref(),
                Some("unmeasured-combination"),
                "{refusal}"
            );
        }
    }

    /// ´test:unit:windows-agy-environment-carries-no-foreign-value´
    #[test]
    fn windows_agy_environment_carries_no_foreign_value() {
        for name in ["Path", "PATH", "SYSTEMROOT", "ComSpec", "LC_ALL", "lc_time"] {
            assert!(passes(OsStr::new(name)), "{name}");
        }
        for name in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "TEMP",
            "XDG_RUNTIME_DIR",
            "GEMINI_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "ANTIGRAVITY_CSRF_TOKEN",
            "LC",
            "PATHS",
        ] {
            assert!(!passes(OsStr::new(name)), "{name}");
        }

        let fixture = tempfile::tempdir().expect("fixture");
        let (home, run) = signed_in(fixture.path());
        let mut command = Command::new("agy.exe");
        command
            .env("GEMINI_API_KEY", "synthetic")
            .env("SUPERLOOP_NICE_TARGET", "10");
        isolated_environment(&mut command, &home, &run).expect("environment");
        let value = |wanted: &str| {
            command
                .get_envs()
                .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                .and_then(|(_, value)| value.map(PathBuf::from))
        };
        let scratch = run.join("agy-tmp");
        for (name, expected) in [
            ("USERPROFILE", Some(home.clone())),
            ("APPDATA", Some(home.join("AppData").join("Roaming"))),
            ("LOCALAPPDATA", Some(home.join("AppData").join("Local"))),
            ("TEMP", Some(scratch.clone())),
            ("TMP", Some(scratch)),
            ("SUPERLOOP_NICE_TARGET", Some("10".into())),
            (
                "SystemRoot",
                std::env::var_os("SystemRoot").map(PathBuf::from),
            ),
            ("GEMINI_API_KEY", None),
            ("HOME", None),
            ("USERNAME", None),
        ] {
            assert_eq!(value(name), expected, "{name}");
        }
        let scratch = Dir::open_root(&run)
            .and_then(|run| run.open_dir(Path::new("agy-tmp"), Access::Traverse))
            .expect("scratch directory");
        verify_private(scratch.as_handle()).expect("private scratch directory");
    }

    /// The descendant holds the working directory, so its removal shows the end of the
    /// whole tree.
    ///
    /// ´test:unit:windows-agy-preflight-deadline-ends-the-tree´
    #[test]
    fn windows_agy_preflight_deadline_ends_the_tree() {
        let fixture = tempfile::tempdir().expect("fixture");
        let work = folder(fixture.path(), "work", &private());
        let shell = |line: &str| {
            let mut command = Command::new(system_program("cmd.exe"));
            command.args(["/D", "/C"]).args(line.split(' ')).env_clear();
            for name in ["SystemRoot", "PATH"] {
                command.env(name, std::env::var_os(name).expect("host variable"));
            }
            command
        };
        let error = bounded(&shell("ping -n 120 127.0.0.1"), &work, 1).expect_err("deadline");
        assert!(error.contains("time limit"), "{error}");
        fs::remove_dir(&work).expect("released working directory");

        let answer = bounded(&shell("exit 3"), fixture.path(), 30).expect("answer");
        assert_eq!(answer.status.code(), Some(3));
        let script = file(fixture.path(), "agy.cmd", &private(), b"@echo 9.9.1\r\n");
        bounded(&Command::new(script), fixture.path(), 30).expect_err("command script");
    }

    /// ´test:unit:windows-agy-charter-is-a-checked-copy´
    #[test]
    fn windows_agy_charter_is_a_checked_copy() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let charter = file(owner, "charter.md", &private(), b"charter");
        let home = folder(owner, "agy", &private());
        let refusal = |home: &Path| {
            prepare_with_source(owner, home, &charter).expect_err("refused preparation")
        };
        assert!(refusal(&owner.join("absent")).starts_with("agy-home-unsafe: "));
        for _ in 0..2 {
            prepare_with_source(owner, &home, &charter).expect("prepared home");
        }
        let gemini = home.join(".gemini");
        let copy = gemini.join("AGENTS.md");
        assert_eq!(fs::read(&copy).expect("copy"), b"charter");
        assert_eq!(fs::read_dir(&gemini).expect("listing").count(), 1);

        fs::write(&charter, "new charter").expect("new publication");
        assert!(refusal(&home).starts_with("agy-charter-link: "));
        assert_eq!(fs::read(&copy).expect("kept copy"), b"charter");
        fs::remove_file(&copy).expect("removed copy");
        prepare_with_source(owner, &home, &charter).expect("current copy");
        assert_eq!(fs::read(&copy).expect("copy"), b"new charter");

        fs::remove_file(&copy).expect("removed copy");
        junction(&copy, owner);
        assert!(refusal(&home).starts_with("agy-charter-link: "));
        fs::remove_file(&charter).expect("withdrawn publication");
        assert!(refusal(&home).starts_with("agy-charter-source: "));
    }

    /// ´test:unit:windows-agy-home-alias-refuses-before-writing-through-it´
    #[test]
    fn windows_agy_home_alias_refuses_before_writing_through_it() {
        let fixture = tempfile::tempdir().expect("fixture");
        let owner = fixture.path();
        let charter = file(owner, "charter.md", &private(), b"charter");
        let home = folder(owner, "agy", &private());
        let outside = folder(owner, "outside", &private());
        junction(&home.join(".gemini"), &outside);
        let refusal = prepare_with_source(owner, &home, &charter).expect_err("linked folder");
        assert!(refusal.starts_with("agy-gemini-unsafe: "), "{refusal}");
        assert_eq!(fs::read_dir(&outside).expect("target").count(), 0);
    }

    /// The end of a step without its release is unconfirmed, so the end of the backend
    /// removes nothing that a live process could use.
    ///
    /// ´test:unit:windows-agy-unreleased-step-outlasts-its-backend´
    #[test]
    fn windows_agy_unreleased_step_outlasts_its_backend() {
        let fixture = tempfile::tempdir().expect("fixture");
        let (home, run) = signed_in(fixture.path());
        prepare_pure(&home, &run).expect("pure home");
        fs::create_dir(run.join("agy-tmp")).expect("scratch directory");
        let copy = run
            .join("agy-pure-home")
            .join(CLI)
            .join("jetski_state.pbtxt");
        let backend = AgyBackend::default();
        backend
            .cleanup
            .lock()
            .expect("cleanup lock")
            .push(run.clone());
        drop(backend);
        assert!(copy.exists());
        assert!(run.join("agy-tmp").exists());

        AgyBackend::default().step_released(&run);
        assert!(!copy.exists());
        assert!(!run.join("agy-tmp").exists());
    }

    /// A link that takes the name of a kept directory is an error and goes all the same,
    /// as on Linux.
    ///
    /// ´test:unit:windows-agy-cleanup-follows-no-link´
    #[test]
    fn windows_agy_cleanup_follows_no_link() {
        let fixture = tempfile::tempdir().expect("fixture");
        let run = fixture.path().join("run");
        let outside = fixture.path().join("outside");
        write(&outside.join("memory"), b"kept");
        let cli = run.join("agy-pure-home").join(CLI);
        write(&cli.join("conversations/session.db"), b"kept");
        write(&cli.join("cache/token"), b"synthetic");
        write(&cli.join("antigravity-oauth-token"), b"synthetic");
        write(&run.join("agy-tmp/file"), b"synthetic");
        junction(&cli.join("brain"), &outside);
        junction(&cli.join("cache").join("link"), &outside);

        let error = clean_pure_credentials_and_runtime(&run).expect_err("linked brain");
        assert!(error.contains("brain: is no directory"), "{error}");
        assert_eq!(fs::read(outside.join("memory")).expect("target"), b"kept");
        assert!(cli.join("conversations").join("session.db").exists());
        assert!(!cli.join("antigravity-oauth-token").exists());
        assert!(!run.join("agy-tmp").exists());
        assert!(!cli.join("cache").exists(), "the inner link is no error");
        fs::symlink_metadata(cli.join("brain")).expect_err("removed link");
        clean_pure_credentials_and_runtime(&run).expect("plain tree");

        fs::rename(run.join("agy-pure-home"), fixture.path().join("moved")).expect("moved home");
        junction(&run.join("agy-pure-home"), &fixture.path().join("moved"));
        fs::create_dir(run.join("agy-tmp")).expect("scratch");
        let error = clean_pure_credentials_and_runtime(&run).expect_err("linked home");
        assert!(error.starts_with("agy-pure-home: "), "{error}");
        assert!(!run.join("agy-tmp").exists());
        let kept = fixture.path().join("moved").join(CLI);
        assert!(kept.join("conversations").join("session.db").exists());
    }

    /// ´test:unit:windows-agy-pure-authority-is-a-private-read-only-copy´
    #[test]
    fn windows_agy_pure_authority_is_a_private_read_only_copy() {
        let fixture = tempfile::tempdir().expect("fixture");
        let source = folder(fixture.path(), "source", &private());
        let target = folder(fixture.path(), "target", &private());
        let [from, to] = [&source, &target].map(|path| Dir::open_root(path).expect("folder"));
        let original = file(&source, "token", &shared(), b"synthetic");
        // The second pass replaces the read-only copy of the first.
        for _ in 0..2 {
            copy_authority(&from, &to, "token", true).expect("copy");
        }
        let copy = target.join("token");
        assert_eq!(fs::read(&copy).expect("copy"), b"synthetic");
        assert!(fs::metadata(&copy).expect("copy").permissions().readonly());
        let held = to
            .open_file(Path::new("token"), Access::Traverse)
            .expect("held copy");
        verify_private(held.as_handle()).expect("the source rule is not carried over");
        drop(held);

        fs::remove_file(&original).expect("withdrawn source");
        copy_authority(&from, &to, "token", false).expect("optional source");
        assert!(!copy.exists());
        let refusal = copy_authority(&from, &to, "token", true).expect_err("required source");
        assert!(refusal.contains("is absent"), "{refusal}");
        junction(&original, fixture.path());
        copy_authority(&from, &to, "token", false).expect_err("linked source");
        fs::remove_dir(&original).expect("removed link");
        let size = usize::try_from(MAX_PURE_AUTHORITY_BYTES).expect("bound");
        fs::write(&original, vec![b'x'; size + 1]).expect("large source");
        copy_authority(&from, &to, "token", true).expect_err("large source");
        assert!(!copy.exists());
        fs::write(&original, vec![b'x'; size]).expect("largest source");
        copy_authority(&from, &to, "token", true).expect("largest source");
    }

    /// ´test:unit:windows-agy-pure-home-keeps-conversations-only´
    #[test]
    fn windows_agy_pure_home_keeps_conversations_only() {
        let fixture = tempfile::tempdir().expect("fixture");
        let (home, run) = signed_in(fixture.path());
        assert!(has_file_sign_in(&home));
        let cwd = prepare_pure(&home, &run).expect("pure home");
        assert_eq!(cwd, run.join("cwd"));
        assert!(pure_cwd_is_empty(&run));
        let pure = run.join("agy-pure-home");
        write(&pure.join(CLI).join("conversations/session.db"), b"kept");
        write(&pure.join(CLI).join("settings.json"), b"changed");
        write(&pure.join(".gemini/AGENTS.md"), b"foreign");
        write(&pure.join("AppData/Local/state"), b"foreign");
        prepare_pure(&home, &run).expect("second step");
        assert!(pure.join(CLI).join("conversations/session.db").exists());
        assert_eq!(
            fs::read(pure.join(CLI).join("settings.json")).expect("settings"),
            b"{}\n"
        );
        assert!(!pure.join(".gemini/AGENTS.md").exists());
        assert!(!pure.join("AppData/Local/state").exists());
        assert!(
            pure.join(".gemini/config/agents/superloop-pure.md")
                .exists()
        );

        write(&cwd.join("left"), b"foreign");
        assert!(!pure_cwd_is_empty(&run));
        let refusal = prepare_pure(&home, &run).expect_err("used working directory");
        assert_eq!(refusal, "pure cwd is not empty");
        fs::remove_file(cwd.join("left")).expect("removed entry");
        for name in ["installation_id", "antigravity-oauth-token"] {
            fs::remove_file(home.join(CLI).join(name)).expect("withdrawn authority");
        }
        prepare_pure(&home, &run).expect_err("required authority");
        assert!(!has_file_sign_in(&home));
        fs::remove_dir(&cwd).expect("removed working directory");
        assert!(!pure_cwd_is_empty(&run));
    }

    /// A folder that others can read is refused and keeps its rule.
    ///
    /// ´test:unit:windows-agy-pure-home-refuses-a-shared-folder´
    #[test]
    fn windows_agy_pure_home_refuses_a_shared_folder() {
        let fixture = tempfile::tempdir().expect("fixture");
        let (home, run) = signed_in(fixture.path());
        folder(&run, "agy-pure-home", &shared());
        let refusal = prepare_pure(&home, &run).expect_err("shared folder");
        assert!(refusal.contains("access-policy-mismatch"), "{refusal}");
        let entries = fs::read_dir(run.join("agy-pure-home")).expect("listing");
        assert_eq!(entries.count(), 0);
    }
}
