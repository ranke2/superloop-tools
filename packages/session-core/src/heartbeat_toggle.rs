use crate::host::{HostRefusal, project_key, proves_absence, remove_file, user_root, working_root};
use crate::{Harness, ToggleError};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::project_root::project_root;

#[derive(Clone, Copy)]
pub enum ToggleCommand {
    On,
    Off,
    Status,
}

/// Flag path of a project root.
pub(crate) fn flag_path(state_dir: &Path, root: &Path) -> Result<PathBuf, HostRefusal> {
    Ok(state_dir.join(format!("heartbeat{}", project_key(root)?)))
}

/// Read the selected project flag.
///
/// # Errors
/// Returns a redacted error when the flag cannot be inspected, and the named
/// refusal of a project without a key.
pub fn enabled(state_dir: &Path, cwd: &Path, boundary: Option<&Path>) -> Result<bool, ToggleError> {
    let root = project_root(cwd, boundary);
    let flag = flag_path(state_dir, &root)?;
    match fs::metadata(&flag) {
        Ok(_) => Ok(true),
        Err(error) if proves_absence(&flag, &error) => Ok(false),
        Err(_) => Err(ToggleError::State),
    }
}

/// Run the selected toggle operation.
///
/// # Errors
/// Returns a redacted error when configuration, state access or formatting
/// fails, and the named refusal of a project without a key.
pub fn execute(
    command: ToggleCommand,
    state_dir: &Path,
    harness: Harness,
) -> Result<Vec<u8>, ToggleError> {
    let cwd = working_root().map_err(|_| ToggleError::State)?;
    execute_at(command, state_dir, harness, &cwd)
}

/// Run the selected toggle operation for one working directory.
pub(crate) fn execute_at(
    command: ToggleCommand,
    state_dir: &Path,
    harness: Harness,
    cwd: &Path,
) -> Result<Vec<u8>, ToggleError> {
    let boundary = user_root().ok();
    let root = project_root(cwd, boundary.as_deref());
    let flag = flag_path(state_dir, &root)?;
    if !matches!(command, ToggleCommand::Status) {
        fs::create_dir_all(state_dir).map_err(|_| ToggleError::State)?;
    }
    let mut output = String::new();
    match command {
        ToggleCommand::On => {
            let flag_file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&flag)
                .map_err(|_| ToggleError::State)?;
            flag_file
                .set_modified(SystemTime::now())
                .map_err(|_| ToggleError::State)?;
            writeln!(
                output,
                "heartbeat guard ON [{}] for {}",
                harness.label(),
                root.display()
            )
            .map_err(|_| ToggleError::State)?;
        }
        ToggleCommand::Off => {
            if let Err(error) = remove_file(&flag)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(ToggleError::State);
            }
            writeln!(
                output,
                "heartbeat guard OFF [{}] for {} (blocked-on-user state)",
                harness.label(),
                root.display()
            )
            .map_err(|_| ToggleError::State)?;
        }
        ToggleCommand::Status => {
            let status = if enabled(state_dir, cwd, boundary.as_deref())? {
                "ON"
            } else {
                "OFF"
            };
            writeln!(
                output,
                "{status} [{}] ({})",
                harness.label(),
                root.display()
            )
            .map_err(|_| ToggleError::State)?;
        }
    }
    Ok(output.into_bytes())
}
