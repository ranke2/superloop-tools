//! Custody of the private registry on Windows. Judging the entries needs the helper
//! program, so these tests stop before it.

use std::path::PathBuf;

use super::*;
use crate::pinned::fixtures::{file, folder, junction, private, shared};

/// A private home below a fixture folder.
fn home() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().expect("fixture");
    let home = folder(root.path(), "home", &private());
    (root, home)
}

fn rows(home: &Path) -> Vec<loop_home::LoopRecord> {
    ["alpha", "beta"]
        .map(|name| loop_home::LoopRecord {
            name: name.into(),
            boundary: Boundary::Owner,
            home: home.join("loops").join(name),
            launch: home.join(format!("checkout-{name}")),
            session: Some(format!("session-{name}")),
            door_floor: None,
        })
        .into()
}

fn refused(error: LaneError, expected: &str) {
    let LaneError {
        status,
        kind,
        detail,
        ..
    } = error;
    assert_eq!((status, kind), (2, "requests-registry-refusal"));
    assert!(detail.contains(expected), "{detail}");
}

/// A preview creates nothing. The first walk creates each folder with the owner's rule
/// alone, and a repeated walk finds the same folder.
///
/// ´test:unit:windows-registry-walk-creates-private-folders-once´
#[test]
fn windows_registry_walk_creates_private_folders_once() {
    let (_root, home) = home();
    let path = home.join("state").join("registry");
    let pinned = PinnedHome::open(&home).expect("home");
    let preview = pinned.walk(&path, true).expect("preview");
    assert!(preview.missing && preview.directory.is_none() && preview.identity.is_null());
    assert!(!home.join("state").exists());

    let first = pinned.walk(&path, false).expect("creation");
    assert!(first.created && !first.missing);
    let state = HeldDir::open_root(&home.join("state")).expect("intermediate folder");
    verify_private(state.as_handle(), &pinned.owner).expect("rule of the owner alone");
    let again = pinned.walk(&path, false).expect("repeat");
    assert!(!again.created && !again.missing);
    assert_eq!(again.identity, first.identity);
    refused(
        pinned.walk(&home, false).err().expect("home itself"),
        "normal child path",
    );
}

/// ´test:unit:windows-registry-walk-refuses-links-readers-and-other-spellings´
#[test]
fn windows_registry_walk_refuses_links_readers_and_other_spellings() {
    let (_root, home) = home();
    folder(&home, "Registry", &private());
    folder(&home, "readable", &shared());
    junction(&home.join("linked"), &home.join("Registry"));
    let pinned = PinnedHome::open(&home).expect("home");
    for dry in [true, false] {
        let walk = |path: &str| pinned.walk(&home.join(path), dry).err().expect("refusal");
        refused(walk("readable"), "not a private directory");
        refused(walk("registry"), "another spelling");
        refused(walk("registry/below"), "another spelling");
        refused(walk("linked"), "linked");
        refused(walk("linked/below"), "linked");
        pinned
            .walk(&home.join("Registry"), dry)
            .expect("stored spelling");
    }
    assert_eq!(
        std::fs::read_dir(home.join("Registry"))
            .expect("unchanged folder")
            .count(),
        0
    );
    let mut foreign = PinnedHome::open(&home).expect("home");
    foreign.owner = Principal::system().expect("system identity");
    refused(
        foreign
            .walk(&home.join("Registry"), false)
            .err()
            .expect("another owner"),
        "foreign owner",
    );
}

/// ´test:unit:windows-registry-destination-takes-drive-paths-only´
#[test]
fn windows_registry_destination_takes_drive_paths_only() {
    let home = Path::new(r"D:\owner");
    destination(home, Path::new(r"D:\owner\state\alpha")).expect("child path");
    for path in [
        r"\\?\D:\owner\state",
        r"\\server\share\state",
        r"D:owner\state",
        r"\owner\state",
        r"D:\owner\.\state",
        r"D:\owner\state\..\other",
        r"D:\owner\NUL",
        r"D:\owner\state.",
        r"D:\owner\state:stream",
        r"D:\other\state",
    ] {
        refused(
            destination(home, Path::new(path)).expect_err("refused form"),
            path,
        );
    }
}

/// The host finds a loop home under every case of its letters.
///
/// ´test:unit:windows-registry-separates-loop-homes-without-regard-to-case´
#[test]
fn windows_registry_separates_loop_homes_without_regard_to_case() {
    let home = Path::new(r"D:\owner");
    let rows = rows(home);
    let entry = |registry: &str, state: &str| {
        entry_text(
            home,
            &rows[0],
            &rows,
            &home.join(registry),
            &home.join(state),
        )
    };
    refused(
        entry("registry", r"LOOPS\Beta\state").expect_err("state in a loop home"),
        "inside estate LOOP_HOME of beta",
    );
    refused(
        entry(r"loops\ALPHA\registry", "state").expect_err("registry in a loop home"),
        "inside estate LOOP_HOME of alpha",
    );
    refused(
        entry(r"State\registry", "state").expect_err("registry in the state"),
        "must be separate",
    );
    refused(
        entry("registry", "Checkout-Beta").expect_err("authorization source in the state"),
        "authorization source of beta",
    );
    entry("registry", "stately").expect("separate folders");
}

/// The entry names the declared boundary and no number or identity.
///
/// ´test:unit:windows-registry-entry-declares-the-boundary´
#[test]
fn windows_registry_entry_declares_the_boundary() {
    let home = Path::new(r"D:\owner");
    let rows = rows(home);
    let text = entry_text(
        home,
        &rows[0],
        &rows,
        &home.join("registry"),
        &home.join("state"),
    )
    .expect("entry");
    assert_eq!(
        text,
        "LOOP_NAME=alpha\nLOOP_SID=session-alpha\nLOOP_CWD=D:\\owner\\checkout-alpha\n\
         LOOP_STATE_ROOT=D:\\owner\\state\nLOOP_BOUNDARY=owner\nLOOP_HOME=D:\\owner\\loops\\alpha\n"
    );
    let owner = current_owner().expect("owner");
    assert_eq!(reported_owner(&owner), Value::Null);
}

/// The helper's registry cannot express the boundary, so nothing is created for it.
///
/// ´test:unit:windows-registry-refuses-the-lock-boundary-before-any-folder´
#[test]
fn windows_registry_refuses_the_lock_boundary_before_any_folder() {
    let (_root, home) = home();
    let mut rows = rows(&home);
    rows[0].boundary = Boundary::Lock;
    for dry in [true, false] {
        let error = provision_with(
            &home,
            &home.join("loops.toml"),
            &rows[0],
            &rows,
            &home.join("registry"),
            &home.join("state"),
            dry,
            |_, _| panic!("no publication"),
        )
        .expect_err("lock boundary");
        refused(
            error,
            "host-unsupported: requests provision-registry requires the boundary",
        );
        assert_eq!(std::fs::read_dir(&home).expect("home").count(), 0);
    }
}

/// An entry would record a separation that nothing proves, so nothing is created for it.
///
/// ´test:unit:windows-registry-refuses-an-unproven-entry-service-before-any-folder´
#[test]
fn windows_registry_refuses_an_unproven_entry_service_before_any_folder() {
    let (_root, home) = home();
    let mut rows = rows(&home);
    rows[0].boundary = Boundary::EntryService;
    for dry in [true, false] {
        let error = provision_with(
            &home,
            &home.join("loops.toml"),
            &rows[0],
            &rows,
            &home.join("registry"),
            &home.join("state"),
            dry,
            |_, _| panic!("no publication"),
        )
        .expect_err("unproven separation");
        refused(
            error,
            "identity-strength-insufficient: requests provision-registry requires proof",
        );
        assert_eq!(std::fs::read_dir(&home).expect("home").count(), 0);
    }
}

/// A preview takes the lock of a running provisioning, and creates no lock file.
///
/// ´test:unit:windows-registry-lock-excludes-a-second-run´
#[test]
fn windows_registry_lock_excludes_a_second_run() {
    let (_root, home) = home();
    let registry = folder(&home, "registry", &private());
    let held = HeldDir::open_root(&registry).expect("registry");
    let owner = current_owner().expect("owner");
    let lock = |dry| lock_registry(&held, &registry, &owner, dry);
    assert!(lock(true).expect("preview without a lock file").is_none());
    assert!(!registry.join(REGISTRY_LOCK).exists());
    let running = lock(false).expect("first run");
    for dry in [true, false] {
        refused(lock(dry).expect_err("second run"), "another holder");
    }
    drop(running);
    assert!(lock(true).expect("preview after the run").is_some());
}

/// ´test:unit:windows-registry-listing-reads-private-entries-alone´
#[test]
fn windows_registry_listing_reads_private_entries_alone() {
    let (_root, home) = home();
    let registry = folder(&home, "registry", &private());
    file(&registry, "alpha.env", &private(), b"LOOP_NAME=alpha\n");
    file(&registry, "alpha.provision.json", &shared(), b"{}");
    let held = HeldDir::open_root(&registry).expect("registry");
    let owner = current_owner().expect("owner");
    let mut entries = Entries::read(Some(&held), &registry, &owner).expect("listing");
    assert_eq!(entries.names.len(), 2);
    assert_eq!(entries.texts.len(), 1);
    assert_eq!(entries.texts["alpha.env"], b"LOOP_NAME=alpha\n");
    entries.claim(&registry, "alpha.env").expect("same name");
    entries.claim(&registry, "beta.env").expect("new name");
    refused(
        entries
            .claim(&registry, "ALPHA.env")
            .expect_err("other spelling"),
        "another spelling",
    );

    file(&registry, "gamma.env", &shared(), b"LOOP_NAME=gamma\n");
    refused(
        Entries::read(Some(&held), &registry, &owner)
            .err()
            .expect("readable entry"),
        "gamma.env",
    );
}
