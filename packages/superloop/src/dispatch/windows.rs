//! Windows sibling of the account delegation.

use std::error::Error;
use std::ffi::OsString;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::windows::fs::MetadataExt as _;
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};

use superloop_cli_common::platform::process;
use superloop_cli_common::platform::unit::{
    Limits, STOP_EVENT_ENV, StartRecord, Stream, Wait, spawn,
};

use crate::host_refusal::{detail, refuse};

/// Attribute of every symbolic link, junction and other reparse point.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Run the configured account helper to its end and end with its status.
///
/// Windows cannot replace a process, so the helper runs in a unit on this
/// program's streams, environment and directory. The unit ends with this process,
/// and nothing that the helper started outlives it.
///
/// A terminal on any standard stream is refused before the setting is read: the unit
/// has a console group of its own, so Ctrl+C would end this process and with it the
/// helper in the middle of a step.
///
/// This process ends here with all 32 bits of the helper's code, so the exception code
/// of a crashed helper stays visible. Like its Unix sibling the function returns only
/// when no helper ran to its end. The unit has been dropped by then, and this program has no
/// output of its own that could be cut short.
pub fn account(args: &[OsString]) -> u8 {
    if io::stdin().is_terminal() || io::stdout().is_terminal() || io::stderr().is_terminal() {
        return refuse("account", "foreground-console");
    }
    match configured().and_then(|program| run(program, args)) {
        Ok(code) => process::exit_with_code(code),
        Err(reason) => {
            let _written = writeln!(io::stderr().lock(), "superloop: {}", detail(&*reason));
            2
        }
    }
}

/// The absolute path of the helper, an `.exe` file that is no link.
///
/// The check catches a wrong setting. It is no protection against a replaced file:
/// whoever sets the variable chooses the program.
fn configured() -> Result<PathBuf, Box<dyn Error>> {
    let program = std::env::var_os("SUPERLOOP_ACCOUNT_BIN")
        .or_else(|| option_env!("SUPERLOOP_ACCOUNT_BIN").map(OsString::from))
        .map(PathBuf::from)
        .filter(|program| program.is_absolute())
        .ok_or("SUPERLOOP_ACCOUNT_BIN must name the configured absolute private account helper")?;
    // A batch file would read the arguments a second time.
    if !program
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        || !is_plain_file(&program)?
    {
        return Err(format!(
            "SUPERLOOP_ACCOUNT_BIN must name a regular .exe file that is no link: {}",
            program.display()
        )
        .into());
    }
    Ok(program)
}

fn is_plain_file(path: &Path) -> Result<bool, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("SUPERLOOP_ACCOUNT_BIN {}: {error}", path.display()))?;
    Ok(is_plain(metadata.is_file(), metadata.file_attributes()))
}

/// The standard library counts a reparse point that is no link, such as an app
/// execution alias, as a regular file. The attribute excludes every kind.
const fn is_plain(is_file: bool, attributes: u32) -> bool {
    is_file && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

fn run(program: PathBuf, args: &[OsString]) -> Result<u32, Box<dyn Error>> {
    let unit = spawn(StartRecord {
        program,
        arguments: args.to_vec(),
        // The stop event's value names an object of this process only.
        environment: std::env::vars_os()
            .filter(|(name, _)| !name.eq_ignore_ascii_case(STOP_EVENT_ENV))
            .collect(),
        directory: std::env::current_dir()?,
        inherited: Vec::new(),
        stdin: own(&io::stdin())?,
        stdout: own(&io::stdout())?,
        stderr: own(&io::stderr())?,
        priority: process::priority()?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })?;
    loop {
        if let Wait::Exited(code) = unit.wait(None)? {
            return Ok(code);
        }
    }
}

fn own(stream: &impl AsHandle) -> io::Result<Stream> {
    stream.as_handle().try_clone_to_owned().map(Stream::Handle)
}

#[cfg(test)]
mod tests {
    use super::{FILE_ATTRIBUTE_REPARSE_POINT, is_plain};

    /// ´claim:superloop:windows-account-helper-with-a-reparse-point-is-no-plain-file´
    /// ´test:unit:windows-account-helper-with-a-reparse-point-is-no-plain-file´
    #[test]
    fn windows_account_helper_with_a_reparse_point_is_no_plain_file() {
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
        assert!(is_plain(true, FILE_ATTRIBUTE_ARCHIVE));
        assert!(!is_plain(false, FILE_ATTRIBUTE_ARCHIVE));
        assert!(!is_plain(
            true,
            FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT
        ));
    }
}
