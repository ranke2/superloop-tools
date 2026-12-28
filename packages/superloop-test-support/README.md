# Executable fixture support · `guide:testsupport:executable-fixture-support`

This development-only library publishes fixture images for tests that later execute them. Callers own private fixture directories and use `publish_new` for an absent destination or `modify_existing` for an existing regular destination. The two operations stage bytes in a nonexecutable file, run the declared `/usr/bin/cp` writer and verify the result; on Windows they write the destination directly and verify it after closing it. They do not serve as a generic command runner or a hostile-path custody API.

On Unix the implementation uses file modes and requires executable `/usr/bin/cp`. On Windows it uses the standard library alone, and the mode argument has no effect: a file is executable by its name and contents, so an image needs the `.exe` suffix, and a script fixture has no Windows equivalent other than the stand-in program below. The tools' release battery exercises its publication fixture and an independent Git consumer on Linux with stable Rust and Rust 1.90.0. Other Unix platforms and Windows remain unverified by that battery.

**Specification (Isolated executable publication)** · `spec:testsupport:isolated-executable-publication`

On Unix, the executable publisher stages input bytes in a nonexecutable file whose inode is never used as the executable destination. It opens executable destinations for content writes only in the selected writer process after that process has executed its image; that writer starts no descendants while holding a destination writer. Publication returns success only after the writer has exited successfully and been reaped, and read-only checks establish the requested destination bytes and mode. Fresh publication requires an absent destination. Modification requires an existing regular, non-symlink destination and preserves its device and inode identity. The caller receives no writable destination descriptor. Failure is reported as fixture preparation failure and does not promise restoration of a partially modified destination.

On Windows, the publisher writes the destination in the calling process through a handle that no child can inherit and that refuses every other writer, rename and deletion. It closes that handle before it returns, and a second handle keeps the name on the written file until verification ends. Verification opens the image with the sharing that the program loader grants, which fails while any handle can write to the file, and compares the bytes. Fresh publication creates the name atomically and refuses an existing one. Modification rewrites the existing file in place, so its identity is retained, and refuses directories, links and other reparse points, read-only files, running images and files that another handle can write. The failure terms are the same as on Unix.

## Stand-in for an external program · `sec:testsupport:stand-in-program`

The `superloop-test-stand-in` program replaces an external program such as `ssh`, `cargo`, `git` or `sh` in a test without a script interpreter. A test publishes a copy under the replaced name; the copy answers each call from a table that lies beside it as `<program file>.stand-in`. The program is never installed.

A table is a `stand_in::StandIn`: an optional absolute record file and a list of cases tried in order. A `stand_in::Case` names the expected arguments, whether further arguments may follow, whether standard input is read to its end, a delay in milliseconds, the bytes for standard output and standard error, and the exit status. A call that no case matches writes a refusal to standard error and exits with status 2, and so does a missing or malformed table or a record that cannot be written. Under its own name the program answers `--version` with the version record that the build tree checks; a copy published under another name answers it from its table.

The record receives one line per event, with fields separated by tabs and escaped as by `slice::escape_ascii`: `CALL` and the arguments, `STDIN` and the bytes read, and `EXIT` and the status after the answer is written. A call without an `EXIT` line was refused or ended early. Backslashes in a recorded Windows path appear doubled.

Cargo builds the program with this package and names it to this package's integration tests as `CARGO_BIN_EXE_superloop-test-stand-in`. Tests of other packages receive the built path in `SUPERLOOP_TEST_STAND_IN` and refuse a missing binding by name. For a direct Cargo run, build it with `cargo build --package superloop-test-support --bin superloop-test-stand-in` and set the variable to the absolute path of the result.

```rust
use std::path::Path;
use superloop_test_support::stand_in::{Case, StandIn};

let program = std::env::var_os("SUPERLOOP_TEST_STAND_IN")
    .expect("build superloop-test-stand-in and bind SUPERLOOP_TEST_STAND_IN");
let directory = tempfile::tempdir().expect("fixture directory");
let ssh = StandIn {
    record: Some(directory.path().join("calls.log")),
    cases: vec![Case {
        arguments: vec!["-o".to_owned(), "BatchMode=yes".to_owned()],
        more_arguments: true,
        stdout: b"ready\n".to_vec(),
        ..Case::default()
    }],
}
.publish(Path::new(&program), directory.path(), "ssh")
.expect("publish ssh stand-in");
```

`publish` appends the host's executable suffix and returns the published path. Pass that path to the program under test, or put the directory first in its `PATH` with `std::env::join_paths`.

On Windows the second way does not reach every call. When the program under test starts a tool by its bare name and does not set `PATH` for that child itself, the standard library searches the program's own directory and the Windows system directories before `PATH`. The system directories can contain `tar`, `curl`, `sort`, `where` and other tools, and the real tool then answers. For such names, pass the published full path, and in either case assert from the record that the stand-in received the call.

`replace_table` gives a published stand-in new answers for later calls. The stand-in does not start other programs, read environment variables or keep state between calls; a fixture that needs one of these remains a program of its own.
