//! Answer calls to a replaced external program from the table beside this executable.

use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

const NAME: &str = env!("CARGO_BIN_NAME");

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let answered = std::env::current_exe().and_then(|program| {
        if arguments == ["--version"] && has_own_name(&program) {
            return report_version();
        }
        superloop_test_support::stand_in::answer(
            &program,
            &arguments,
            io::stdin().lock(),
            io::stdout().lock(),
            io::stderr().lock(),
        )
    });
    match answered {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            drop(writeln!(io::stderr(), "superloop-test-stand-in: {error}"));
            ExitCode::from(2)
        }
    }
}

/// A copy published under a replaced program's name answers `--version` from its table.
fn has_own_name(program: &Path) -> bool {
    program.file_stem().is_some_and(|stem| stem == NAME)
}

/// Write the version record that the build tree's version check reads from every program.
///
/// It is written by hand because this package has no internal source dependencies.
fn report_version() -> io::Result<u8> {
    writeln!(
        io::stderr(),
        r#"{{"schema":1,"command":"{NAME}","kind":"version","message":"version requested","fields":{{"type":"version","version":"{NAME} {}"}}}}"#,
        env!("CARGO_PKG_VERSION")
    )?;
    Ok(0)
}
