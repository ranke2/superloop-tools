//! Harness-free entry of the reply custody fixture.
//!
//! The fixture needs a Linux user namespace. On Windows no custody case runs;
//! the program checks that the mail service refuses by name and says so, and
//! `windows_refusals` covers every other mail command.

#[cfg(unix)]
#[path = "../reply_custody.rs"]
pub mod fixture;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    fixture::main()
}

#[cfg(windows)]
fn main() {
    use std::io::Write as _;

    let mut report = Vec::new();
    let status = loop_home::mail::command::entry(&["serve".into(), "home".into()], &mut report);
    assert_eq!(status, 2);
    assert_eq!(
        String::from_utf8_lossy(&report),
        "host-unsupported: superloop-mail serve requires mail-service-identity\n"
    );
    std::io::stdout()
        .write_all(b"reply custody: named refusal checked, 0 custody cases run\n")
        .expect("fixture result");
}
