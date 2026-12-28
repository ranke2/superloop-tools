//! Bind the fixed imports of both programs to the system folder and embed their manifest.

use std::io::{self, Write};

/// The loader resolves fixed imports before the first instruction of a program, so
/// only the program file itself can keep it away from the folder of the program. The
/// flag does so for the search. The embedded manifest does so for a `.local` item, which
/// the loader heeds before the search when a program has no manifest. The linker writes
/// the manifest itself, by default with `asInvoker`, the rights of the caller.
fn main() -> io::Result<()> {
    let target = std::env::var("TARGET").map_err(io::Error::other)?;
    // The value is `LOAD_LIBRARY_SEARCH_SYSTEM32`.
    let arguments: &[&str] = if target.ends_with("-windows-msvc") {
        &["/DEPENDENTLOADFLAG:0x800", "/MANIFEST:EMBED"]
    } else if target.ends_with("-windows-gnullvm") {
        &[
            "-Wl,--dependent-load-flag=0x800",
            "-Wl,--Xlink=/manifest:embed",
        ]
    } else {
        // The linker of the other Windows target knows no such options, and the test
        // of the finished programs refuses its result.
        &[]
    };
    let mut out = io::stdout().lock();
    writeln!(out, "cargo::rerun-if-changed=build.rs")?;
    for argument in arguments {
        writeln!(out, "cargo::rustc-link-arg-bins={argument}")?;
    }
    Ok(())
}
