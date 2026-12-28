//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`contained_caller_reaches_the_pipe_and_is_kept_out_by_its_rule`] |  | — |
//!
//! The contained caller of a measuring run, without a service and without administrator
//! rights. The exit value of the program is the only thing it tells.
#![cfg(windows)]

use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with};
use superloop_cli_common::platform::confine::{
    Confinement, Network, ensure_profile, remove_profile, start_confined,
};
use superloop_cli_common::platform::dir::Dir;
use superloop_cli_common::platform::identity::{Principal, Role, profile_name};
use superloop_cli_common::platform::unit::{
    Limits, Priority, StartRecord, Stream, Wait, passed_environment,
};
use superloop_entry::windows::measure::caller::failure_of;
use superloop_entry::windows::measure::service::entry_pipe;
use superloop_entry::windows::pipe::{Server, connect_attested};
use superloop_entry::windows::{random_digits, token};

/// Longest wait for the contained program.
const PATIENCE: Duration = Duration::from_secs(60);
/// Longest time in which the removal of the folder is repeated, because the file of a
/// program that ended a moment ago can still be in use.
const REMOVAL_LIMIT: Duration = Duration::from_secs(20);
/// Exit value of a contained caller that the rule of the pipe kept out.
const AT_PIPE: u32 = 50;

/// What the test makes and takes away again, also after a failure.
struct Remains {
    profile: String,
    folder: PathBuf,
}

impl Remains {
    /// Remove the profile and the folder, and name what stays.
    fn remove(&self) -> Vec<String> {
        let mut left = Vec::new();
        if let Err(error) = remove_profile(&self.profile) {
            left.push(format!("app container profile {}: {error}", self.profile));
        }
        let start = Instant::now();
        while let Err(error) = fs::remove_dir_all(&self.folder) {
            if error.kind() == io::ErrorKind::NotFound {
                break;
            }
            if start.elapsed() > REMOVAL_LIMIT {
                left.push(format!("folder {}: {error}", self.folder.display()));
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        left
    }
}

impl Drop for Remains {
    fn drop(&mut self) {
        let left = self.remove();
        if left.is_empty() {
            return;
        }
        let said = format!("not removed: {}", left.join("; "));
        // A second panic would end the process before the first one is told.
        if std::thread::panicking() {
            let _written = writeln!(io::stderr(), "{said}");
        } else {
            panic!("{said}");
        }
    }
}

/// The caller runs in a container without capabilities, as in a run, and meets a pipe
/// whose rule names the owner alone. Every other exit value is a failure with its reason.
///
/// ´test:integration:contained-caller-reaches-the-pipe-and-is-kept-out-by-its-rule´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn contained_caller_reaches_the_pipe_and_is_kept_out_by_its_rule() {
    let user = token::current_facts().expect("facts").user;
    let suffix = random_digits::<4>().expect("digits");
    let pipe = entry_pipe(&suffix);
    let rule = format!("O:{user}D:P(A;;GA;;;{user})");
    let _server = Server::first(&pipe, &rule).expect("pipe");

    let run = format!("contained-caller-{suffix}");
    let remains = Remains {
        profile: profile_name("entry-test", Role::Run(&run)).expect("profile name"),
        folder: tempfile::tempdir().expect("folder").keep(),
    };
    let readers = Principal::all_containers().expect("containers");
    let policy = AccessPolicy::owner_and_readers(Principal::current().expect("owner"), readers);
    let folder = remains.folder.join("program");
    let parent = Dir::open_root(&remains.folder).expect("held folder");
    // The copy takes the rule of the folder that it is made in.
    create_dir_with(&parent, "program".as_ref(), &policy.for_subtree()).expect("program folder");
    drop(parent);
    let program = folder.join("superloop-entry-measure.exe");
    fs::copy(env!("CARGO_BIN_EXE_superloop-entry-measure"), &program).expect("copy");

    // A run that is cut off from outside removes nothing and could not name what it left.
    let _told = writeln!(
        io::stderr(),
        "profile {}; folder {}",
        remains.profile,
        remains.folder.display()
    );
    ensure_profile(&remains.profile).expect("profile");
    // Entries of this form carry the folders of the drives and are no names.
    let named = std::env::vars_os().filter(|(name, _)| !name.as_encoded_bytes().starts_with(b"="));
    let caller = start_confined(
        StartRecord {
            program,
            arguments: ["caller", suffix.as_str(), "X3", "1"]
                .map(Into::into)
                .into(),
            environment: passed_environment(named),
            directory: folder,
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: None,
        },
        &Confinement {
            profile: remains.profile.clone(),
            network: Network::None,
            grants: Vec::new(),
        },
    )
    .expect("start");
    let waited = caller.unit.wait(Some(PATIENCE));
    caller.end().expect("end");
    match waited.expect("wait") {
        Wait::Exited(AT_PIPE) => {}
        Wait::Exited(code) => panic!("exit value {code:#x}: {}", failure_of(code)),
        Wait::DeadlineReached => panic!("still ran after {PATIENCE:?}"),
    }
    // The only instance is still free and open to its owner, so the rule decided.
    connect_attested(&pipe, &user, Duration::from_secs(5)).expect("pipe of the owner");
}
