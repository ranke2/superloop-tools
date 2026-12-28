//! Windows sibling of the bridge installation, built on held directories.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::time::Duration;

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, verify_exact,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::{IdentityError, Principal};
use superloop_cli_common::platform::publish::{
    Existing, PublishError, publish, repeat_while_busy, stage,
};
use superloop_cli_common::platform::validate_component;

use crate::host_refusal::{detail, refuse};

/// How long the installation waits for the end of a hold on one installed copy. A
/// signature or a scan of the file is expected to end within this time. A connection that runs through
/// the copy can stay for hours, so whoever installs learns soon that a program is in use.
const COPY_WAIT: Duration = Duration::from_secs(5);

/// Install executable per-loop copies of this program, named with `.exe`.
///
/// A set `DESTDIR` is refused before the registry is read: a path with a drive
/// letter has no place below another root.
pub fn dispatch(args: &[OsString]) -> Option<u8> {
    let (command, operands) = args.split_first()?;
    if command != "_install-bridges" {
        return None;
    }
    if std::env::var_os("DESTDIR").is_some_and(|stage| !stage.is_empty()) {
        return Some(refuse("_install-bridges", "staged-destination"));
    }
    Some(match install(operands) {
        Ok(report) => u8::from(writeln!(std::io::stdout().lock(), "{report}").is_err()),
        Err(error) => {
            let _written = writeln!(std::io::stderr().lock(), "superloop bridges: {error}");
            2
        }
    })
}

fn install(args: &[OsString]) -> Result<serde_json::Value, String> {
    let [registry, destination] = args else {
        return Err("expected REGISTRY PRIVATE-DIRECTORY".into());
    };
    let destination = Path::new(destination);
    if !destination.is_absolute() {
        return Err("private directory must be absolute".into());
    }
    let owner = session_core::host::user_root().map_err(|refusal| refusal.word().to_owned())?;
    let registry =
        loop_home::load_registry(Path::new(registry)).map_err(|e| e.message().to_owned())?;
    let files = registry
        .rows(&owner)
        .into_iter()
        .flat_map(|row| ["gpg", "ssh"].map(|kind| format!("{}-{kind}.exe", row.name)))
        .collect::<Vec<_>>();
    // Every name is checked before the first object is created.
    for file in &files {
        validate_component(OsStr::new(file)).map_err(|refusal| format!("{refusal}: {file}"))?;
    }
    let program = std::env::current_exe()
        .and_then(std::fs::read)
        .map_err(|e| e.to_string())?;
    let rule = rule().map_err(|error| detail(&error))?;
    let directory = hold(destination, &rule).map_err(|error| {
        format!(
            "private directory {}: {}",
            destination.display(),
            detail(&error)
        )
    })?;
    let mut changed = 0;
    let mut bridges = Vec::new();
    for file in files {
        let target = destination.join(&file);
        if place(&directory, OsStr::new(&file), &program, &rule)
            .map_err(|error| format!("bridge destination {}: {error}", target.display()))?
        {
            changed += 1;
        }
        bridges.push(target);
    }
    Ok(serde_json::json!({"schema":1,"changed":changed,"bridges":bridges}))
}

/// The Windows form of mode 0755: the rule lets the installing account alone change
/// the object. The readers are the two host roles; other accounts have no entry.
/// It does not cover the directories above, whose rules decide who can put another
/// object in the place of this one.
fn rule() -> Result<AccessPolicy, IdentityError> {
    Ok(AccessPolicy::public_read(
        Principal::current()?,
        [Principal::system()?, Principal::administrators()?],
    ))
}

/// Hold the private directory without following links, and create what is missing
/// of it with the rule. An existing directory keeps its own rule, which is not
/// checked. The first directory below a drive root must exist.
fn hold(path: &Path, rule: &AccessPolicy) -> Result<Dir, AccessError> {
    match Dir::open_root(path) {
        Err(DirError::NotFound) => {}
        held => return Ok(held?),
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(DirError::PathForm.into());
    };
    create_dir_with(&hold(parent, rule)?, name, rule)
}

/// Publish one copy unless the same bytes already stand there under the rule, and
/// wait up to [`COPY_WAIT`] while the installed one is in use.
/// The result tells whether the file changed.
fn place(
    directory: &Dir,
    file: &OsStr,
    program: &[u8],
    rule: &AccessPolicy,
) -> Result<bool, Box<dyn Error>> {
    if is_current(directory, file, program, rule)? {
        return Ok(false);
    }
    // One short name serves every copy, so it fits wherever the final name does.
    let staged = OsString::from(format!(".bridge.{}", std::process::id()));
    stage(directory, &staged, program, rule).map_err(|error| detail(&error))?;
    let published = repeat_while_busy(COPY_WAIT, || {
        publish(directory, &staged, file, Existing::Replace, true)
    });
    if let Err(error) = published {
        // The failed publication is the cause to report; the removal is cleanup.
        drop(directory.remove(&staged, Kind::File));
        return Err(match error {
            PublishError::Busy { .. } => {
                "bridge-in-use: a process runs or holds the installed copy, which stays unchanged"
                    .into()
            }
            other => detail(&other).into(),
        });
    }
    Ok(true)
}

fn is_current(
    directory: &Dir,
    file: &OsStr,
    program: &[u8],
    rule: &AccessPolicy,
) -> Result<bool, Box<dyn Error>> {
    let installed = match directory.open_file(Path::new(file), Access::Read) {
        Ok(installed) => installed,
        Err(DirError::NotFound) => return Ok(false),
        Err(error) => return Err(detail(&error).into()),
    };
    match verify_exact(installed.as_handle(), rule) {
        Ok(()) => {}
        Err(AccessError::Mismatch { .. }) => return Ok(false),
        Err(error) => return Err(detail(&error).into()),
    }
    let mut bytes = Vec::new();
    installed
        .take(program.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes == program)
}

#[cfg(test)]
mod tests {
    use super::{COPY_WAIT, hold, place, rule};
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::Path;
    use std::time::Duration;

    use superloop_cli_common::platform::clock::awake_clock;

    /// Open the copy as a program does that shares reading and writing, not deletion.
    fn occupy(copy: &Path) -> fs::File {
        const SHARE_READ_AND_WRITE: u32 = 3;
        fs::File::options()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(copy)
            .expect("holder")
    }

    /// The hold ends a second after the staged file appears, later than one publication
    /// tries by itself.
    /// ´claim:superloop:windows-bridge-install-outlasts-a-short-hold-on-a-copy´
    /// ´test:unit:windows-bridge-install-outlasts-a-short-hold-on-a-copy´
    #[test]
    fn windows_bridge_install_outlasts_a_short_hold_on_a_copy() {
        let root = tempfile::tempdir().expect("fixture root");
        let rule = rule().expect("rule");
        let directory = hold(root.path(), &rule).expect("held directory");
        let copy = root.path().join("alpha-gpg.exe");
        fs::write(&copy, "old").expect("earlier copy");
        let holder = occupy(&copy);
        std::thread::scope(|scope| {
            let placing = scope.spawn(|| {
                place(&directory, "alpha-gpg.exe".as_ref(), b"new", &rule)
                    .map_err(|error| error.to_string())
            });
            let staged = || fs::read_dir(root.path()).expect("entries").count() == 2;
            while !staged() && !placing.is_finished() {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(1));
            drop(holder);
            assert_eq!(placing.join().expect("placing thread"), Ok(true));
        });
        assert_eq!(fs::read(&copy).expect("copy"), b"new");
        assert_eq!(fs::read_dir(root.path()).expect("entries").count(), 1);
    }

    /// ´claim:superloop:windows-bridge-install-refuses-a-held-copy-after-its-wait´
    /// ´test:unit:windows-bridge-install-refuses-a-held-copy-after-its-wait´
    #[test]
    fn windows_bridge_install_refuses_a_held_copy_after_its_wait() {
        let root = tempfile::tempdir().expect("fixture root");
        let rule = rule().expect("rule");
        let directory = hold(root.path(), &rule).expect("held directory");
        let copy = root.path().join("alpha-gpg.exe");
        fs::write(&copy, "old").expect("earlier copy");
        let _holder = occupy(&copy);
        let started = awake_clock().expect("clock");
        let error = place(&directory, "alpha-gpg.exe".as_ref(), b"new", &rule)
            .expect_err("held copy")
            .to_string();
        assert!(awake_clock().expect("clock") >= started + COPY_WAIT);
        assert!(error.starts_with("bridge-in-use: "), "{error}");
        assert_eq!(fs::read(&copy).expect("copy"), b"old");
        assert_eq!(fs::read_dir(root.path()).expect("entries").count(), 1);
    }
}
