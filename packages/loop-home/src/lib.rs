#![doc = include_str!("../README.md")]

#[cfg(unix)]
pub mod allocations;
#[cfg(windows)]
#[path = "allocations/windows.rs"]
pub mod allocations;
#[cfg(unix)]
pub mod ancestor;
pub mod anchor;
pub mod app;
#[cfg(unix)]
pub mod cache_migration;
#[cfg(unix)]
pub mod custody;
#[cfg(windows)]
#[path = "custody/windows.rs"]
pub mod custody;
#[cfg(unix)]
pub mod door_entry;
#[cfg(unix)]
pub mod door_frame;
mod driver_host;

/// Recognize the loop-specific private Claude host vector before an entry round.
#[cfg(unix)]
#[must_use]
pub fn private_claude_host_vector(words: &[String], entered: &std::path::Path) -> bool {
    driver_host::private_claude_vector_form(words, entered)
}
#[cfg(unix)]
mod driver_launch;
#[cfg(windows)]
pub mod driver_launch;
#[cfg(unix)]
pub mod ensure;
#[cfg(windows)]
#[path = "ensure/windows.rs"]
pub mod ensure;
#[cfg(unix)]
pub mod entry_listing;
#[cfg(windows)]
#[path = "entry_listing/windows.rs"]
pub mod entry_listing;
pub mod error;
pub mod mail;
pub mod planner;
pub mod program_selection;
pub mod registry;
pub mod runner;
pub mod verify;
#[cfg(unix)]
pub mod waits;
pub mod workers_settings;

/// Version of the protected boxed driver-entry argument interface.
pub const DRIVER_ENTRY_INTERFACE_VERSION: u32 = 5;

/// Version five adds the private Claude pool requests and member forms.
/// # Panics
/// Panics only if the protected parser violates its fixed fixture contract.
/// ´claim:loophome:driver-entry-interface-version-pins-private-form´
/// ´test:unit:driver-entry-interface-five-pins-private-form´
#[cfg(test)]
#[test]
#[allow(clippy::too_many_lines)]
fn driver_entry_interface_five_pins_private_form() {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    assert_eq!(
        DRIVER_ENTRY_INTERFACE_VERSION, 5,
        "update the versioned argument contract with the interface version"
    );
    let parse = |words: Vec<&str>| {
        app::parse_invocation(
            OsStr::new("superloop"),
            words,
            None,
            Some(OsStr::new("/fixture/owner")),
        )
    };
    let provider = parse(vec![
        "driver-credential",
        "alpha",
        "--driver-bin",
        "/fixture/driver",
        "--request",
        "prepare",
    ])
    .expect("version two credential form");
    assert_eq!(
        provider.action,
        app::Action::DriverCredential {
            name: "alpha".into(),
            driver_bin: PathBuf::from("/fixture/driver"),
            request: "prepare".into(),
            publication: None,
            call_deadline_ms: None,
            lease: None,
            pool_args: Vec::new(),
        }
    );
    let publication = parse(vec![
        "driver-credential",
        "alpha",
        "--driver-bin",
        "/fixture/driver",
        "--request",
        "publish",
        "--run",
        "R",
        "--run-dir",
        "/fixture/runs/R",
        "--purpose",
        "pure",
        "--budget",
        "3600",
    ])
    .expect("bounded publication form");
    assert_eq!(
        publication.action,
        app::Action::DriverCredential {
            name: "alpha".into(),
            driver_bin: PathBuf::from("/fixture/driver"),
            request: "publish".into(),
            publication: Some((
                "R".into(),
                PathBuf::from("/fixture/runs/R"),
                "pure".into(),
                3600,
            )),
            call_deadline_ms: None,
            lease: None,
            pool_args: Vec::new(),
        }
    );
    let issue = parse(vec![
        "driver-credential",
        "alpha",
        "--driver-bin",
        "/fixture/driver",
        "--request",
        "issue",
        "--run",
        "R",
        "--run-dir",
        "/fixture/runs/R",
        "--purpose",
        "boxed",
        "--step-budget",
        "3600",
        "--call-deadline-ms",
        "1799990000000",
    ])
    .expect("bounded lease issue form");
    assert_eq!(
        issue.action,
        app::Action::DriverCredential {
            name: "alpha".into(),
            driver_bin: PathBuf::from("/fixture/driver"),
            request: "issue".into(),
            publication: Some((
                "R".into(),
                PathBuf::from("/fixture/runs/R"),
                "boxed".into(),
                3600,
            )),
            call_deadline_ms: Some(1_799_990_000_000),
            lease: None,
            pool_args: Vec::new(),
        }
    );
    let ack = parse(vec![
        "driver-credential",
        "alpha",
        "--driver-bin",
        "/fixture/driver",
        "--request",
        "ack",
        "--run",
        "R",
        "--run-dir",
        "/fixture/runs/R",
        "--lease-id",
        "a0000000000000000000000000000000",
        "--sha256",
        "b000000000000000000000000000000000000000000000000000000000000000",
    ])
    .expect("bounded lease acknowledgement form");
    assert_eq!(
        ack.action,
        app::Action::DriverCredential {
            name: "alpha".into(),
            driver_bin: PathBuf::from("/fixture/driver"),
            request: "ack".into(),
            publication: None,
            call_deadline_ms: None,
            lease: Some((
                "R".into(),
                PathBuf::from("/fixture/runs/R"),
                "a0000000000000000000000000000000".into(),
                "b000000000000000000000000000000000000000000000000000000000000000".into(),
            )),
            pool_args: Vec::new(),
        }
    );
    for (request, tail, expected) in [
        ("pool-state", vec![], vec![]),
        ("pool-place", vec!["--member", "c"], vec!["c"]),
        ("pool-init", vec!["--member", "c"], vec!["c"]),
        ("pool-retire", vec!["--member", "c"], vec!["c"]),
        (
            "pool-switch",
            vec!["--member", "c", "--expect-revision", "4"],
            vec!["c", "4"],
        ),
        (
            "pool-reconcile",
            vec!["--expect-generation", "3"],
            vec!["3"],
        ),
    ] {
        let mut words = vec![
            "driver-credential",
            "alpha",
            "--driver-bin",
            "/fixture/driver",
            "--request",
            request,
        ];
        words.extend(tail);
        let invocation = parse(words).expect("version five pool form");
        let app::Action::DriverCredential { pool_args, .. } = invocation.action else {
            panic!("pool form selected the wrong action");
        };
        assert_eq!(pool_args, expected);
    }
    parse(vec![
        "driver-credential",
        "alpha",
        "--driver-bin",
        "/fixture/driver",
        "--request",
        "publish",
        "--run",
        "R",
        "--purpose",
        "pure",
        "--budget",
        "3600",
    ])
    .expect_err("publication waits for protected launch binding");
    for words in [
        vec![
            "driver-credential",
            "alpha",
            "--driver-bin",
            "/fixture/driver",
        ],
        vec![
            "driver-credential",
            "alpha",
            "--driver-bin",
            "/fixture/driver",
            "--request",
            "publish",
        ],
        vec![
            "driver-credential",
            "alpha",
            "--driver-bin",
            "/fixture/driver",
            "--request",
            "inspect",
            "extra",
        ],
    ] {
        assert!(parse(words).is_err());
    }
    for backend in [
        driver_launch::DriverBackend::Codex,
        driver_launch::DriverBackend::Claude,
    ] {
        let words = vec![
            "driver-launch",
            "alpha",
            "R",
            "--driver-bin",
            "/fixture/driver",
            "--run-dir",
            "/fixture/run",
            "--backend",
            backend.name(),
            "--",
            "--round",
            "work-1",
            "--backend",
            "literal-tail",
            "prompt with spaces",
        ];
        let invocation = parse(words.clone()).expect("version one private form");
        assert_eq!(
            invocation.action,
            app::Action::DriverLaunch {
                name: "alpha".into(),
                run: "R".into(),
                driver_bin: PathBuf::from("/fixture/driver"),
                run_dir: PathBuf::from("/fixture/run"),
                backend,
                arguments: [
                    "--round",
                    "work-1",
                    "--backend",
                    "literal-tail",
                    "prompt with spaces"
                ]
                .map(str::to_owned)
                .to_vec(),
            }
        );
        for end in 1..=10 {
            assert!(parse(words[..end].to_vec()).is_err(), "truncated at {end}");
        }
        for index in [3, 5, 7, 9] {
            let mut changed = words.clone();
            changed[index] = "--unversioned-option";
            assert!(parse(changed).is_err(), "changed boundary at {index}");
        }
        let mut unknown = words.clone();
        unknown[8] = "unversioned-vendor";
        assert!(parse(unknown).is_err());
        let mut unbound = words.clone();
        unbound.drain(7..9);
        assert!(parse(unbound).is_err());
        let mut repeated = words;
        repeated.splice(9..9, ["--backend", backend.name()]);
        assert!(parse(repeated).is_err());
    }
}

pub use app::enter_loop_entry;
#[cfg(windows)]
pub use app::{private_home, require_entry_service};
#[cfg(windows)]
pub use custody::{PinnedCustody, pin_custody};
#[cfg(unix)]
pub use custody::{bind_custody_entry, mount_pinned, pin_custody};
#[cfg(windows)]
pub use ensure::{
    EnsureClass, EnsureCounts, EnsureFailure, RootIdentity, RootRule, StandardRoot, ensure_roots,
    ensure_roots_entry, standard_roots,
};
#[cfg(unix)]
pub use ensure::{
    EnsureClass, EnsureCounts, EnsureFailure, RootOwner, StandardRoot, ensure_roots,
    ensure_roots_entry, standard_roots,
};
pub use error::LoopError;
pub use planner::{BridgeKind, CommandSpec, Custody, EntryPlan, IoMode, custody_tier};
#[cfg(unix)]
pub use planner::{ProvisionPlan, entry_plan, provision_plan};
pub use registry::{LoopRecord, Registry, load_registry, registry_path, validate_name};
pub use runner::{CommandDescriptors, CommandOutput, ProcessRunner, RunError, Runner};
#[cfg(unix)]
pub use verify::{VerifyRecord, assemble_verify, cleanup_probe_plan, verify_probe_plan};

#[cfg(all(test, unix))]
mod tests;
