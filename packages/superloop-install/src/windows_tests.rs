//! # `superloop-install` Windows test matrix
//!
//! | Matrix | Tests | Contract |
//! |---|---:|---|
//! | Placement | 6 | Drives under a staging directory, live roots in every form, shares that no server is asked about, unfit storage, and the nearest folder of a missing root |
//! | Modes | 7 | Read-only files and their replacement, exact owner-only rule, private backups, rules open to others or safe beside them, and refused modes |
//! | Names | 2 | Streams, devices and trailing dots, and destinations that differ in letter case only |
//! | Links and holders | 8 | Junctions at a target, a backup, an input, a parent and above the repository, and a target in use, released, open for writing, or edited during the wait |

use std::fs;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, Reach, Rights, grant, verify_exact,
    verify_only_trusted_can_replace, verify_only_trusted_inherit,
};
use superloop_cli_common::platform::dir::{Access, Dir, Kind};
use superloop_cli_common::platform::identity::{Principal, Role, owner_and_host};

use super::{Fixture, copy_map, link_directory};
use crate::{
    FileRole, HELD_WAIT, InstallError, InstallReport, InstallRequest, RefusalClass, RefusalReason,
    TargetOutcome, capture_file, check_root, check_root_storage, install, live_destdir,
    live_destdir_with, normalize_rooted, write_report,
};

const fn staged<'a>(
    map: &'a Path,
    repository: &'a Path,
    stage: Option<&'a Path>,
) -> InstallRequest<'a> {
    InstallRequest {
        map_path: map,
        repository_root: repository,
        root_override: None,
        build_root: None,
        shape_root: None,
        registry_override: None,
        destdir: stage,
        release_tag: None,
        release_commit: None,
        dry_run: false,
    }
}

fn rooted_map(root: &str) -> String {
    format!(
        "root = '{root}'\n\n[[targets]]\nkind = \"copy\"\nsource = \"source.md\"\ndestination = \"target.md\"\nmode = \"0644\"\n"
    )
}

fn two_copies(first: &str, second: &str) -> String {
    let map = copy_map("source.md", first, "0644");
    let entry = copy_map("source.md", second, "0644");
    let entry = entry.split_once("[[targets]]").expect("target entry").1;
    format!("{map}\n[[targets]]{entry}")
}

/// Compare the file's rule with the owner-only rule, apart from the installer's own evidence.
fn owner_only(path: &Path) -> Result<(), AccessError> {
    let file = fs::File::open(path).expect("file");
    let owner = Principal::current().expect("owner");
    verify_exact(file.as_handle(), &AccessPolicy::owner_only(owner))
}

/// Let another principal change every file that is created in the folder later.
fn open_to_others(folder: &Path) {
    let entry = AccessEntry {
        principal: Principal::for_role("alpha", Role::Run("one")).expect("other principal"),
        rights: Rights::Modify,
        reach: Reach::Subtree,
    };
    let folder = Dir::open_root_with(folder, Access::Manage).expect("folder");
    let _grant = grant(folder.as_handle(), entry).expect("entry for others");
}

fn names_in(folder: &Path) -> Vec<String> {
    let mut names = fs::read_dir(folder)
        .expect("folder")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.into_string().expect("text name")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn assert_empty(folder: &Path) {
    assert_eq!(fs::read_dir(folder).expect("folder").count(), 0);
}

fn assert_host_refusal(error: InstallError, reason: RefusalReason) {
    assert_eq!(error.reason(), reason);
    assert_eq!(error.class(), RefusalClass::HostUnsupported);
    let requirement = reason.host_requirement().expect("named requirement");
    let mut report = Vec::new();
    write_report(&Err(error), Duration::ZERO, &mut report).expect("refusal report");
    let report = String::from_utf8(report).expect("text report");
    let first = format!("superloop-install: host-unsupported: install requires {requirement}\n");
    assert!(report.starts_with(&first), "{report}");
    assert!(
        report.contains(&format!("class=host-unsupported reason={reason}")),
        "{report}"
    );
    assert!(report.contains("RUN-REPORT exit=2 "), "{report}");
}

/// ´test:unit:staged-root-with-a-drive-stays-below-the-staging-directory´
#[test]
fn staged_root_with_a_drive_stays_below_the_staging_directory() {
    let temporary = tempfile::tempdir().expect("fixture");
    let repository = temporary.path().join("repository");
    let stage = temporary.path().join("stage");
    let live = temporary.path().join("live");
    fs::create_dir(&repository).expect("repository");
    fs::create_dir(&live).expect("live root");
    fs::write(repository.join("source.md"), b"bytes\n").expect("source");
    let map = temporary.path().join("map.toml");
    fs::write(&map, rooted_map(live.to_str().expect("text path"))).expect("map");

    let report = install(staged(&map, &repository, Some(&stage))).expect("staged install");

    assert_eq!(report.count(TargetOutcome::New), 1);
    assert!(
        !live.join("target.md").exists(),
        "the live root named by the map must stay untouched"
    );
    let below: PathBuf = live
        .components()
        .filter(|component| matches!(component, Component::Normal(_)))
        .collect();
    assert_eq!(
        fs::read(stage.join(below).join("target.md")).expect("staged target"),
        b"bytes\n"
    );
    let again = install(staged(&map, &repository, Some(&stage))).expect("second run");
    assert_eq!(again.count(TargetOutcome::Unchanged), 1);
}

/// ´test:unit:root-without-a-drive-is-placed-only-under-a-staging-directory´
#[test]
fn root_without_a_drive_is_placed_only_under_a_staging_directory() {
    let temporary = tempfile::tempdir().expect("fixture");
    let repository = temporary.path().join("repository");
    let stage = temporary.path().join("stage");
    fs::create_dir(&repository).expect("repository");
    fs::write(repository.join("source.md"), b"bytes\n").expect("source");
    let map = temporary.path().join("map.toml");
    fs::write(&map, rooted_map("/srv/example")).expect("map");
    let live = InstallRequest {
        root_override: Some(Path::new("/srv/example")),
        ..staged(&map, &repository, None)
    };

    assert_eq!(
        install(live).expect_err("no drive names no place").reason(),
        RefusalReason::InvalidRoot
    );
    install(staged(&map, &repository, Some(&stage))).expect("staged install");
    assert!(
        stage
            .join("srv")
            .join("example")
            .join("target.md")
            .is_file()
    );
    assert_eq!(normalize_rooted(Path::new("relative")), None);
}

/// ´test:unit:live-staging-roots-are-found-by-spelling-and-by-resolution´
#[test]
fn live_staging_roots_are_found_by_spelling_and_by_resolution() {
    for stage in [
        r"C:\",
        "c:/",
        r"C:\missing\..",
        r"\\?\C:\",
        r"\\server.invalid\share\",
    ] {
        assert!(live_destdir(Path::new(stage)), "{stage}");
    }
    // Only the host's own resolution shows that this name leads to a root. A junction to
    // a whole drive takes the same way, but stays out of a directory that is removed.
    let alias = Path::new(r"\\?\GLOBALROOT\??\C:\");
    assert!(normalize_rooted(alias).is_none_or(|path| !path.has_root()));
    assert!(live_destdir(alias));

    let temporary = tempfile::tempdir().expect("fixture");
    let linked = temporary.path().join("linked");
    link_directory(temporary.path(), &linked);
    for stage in [temporary.path(), &linked, &temporary.path().join("missing")] {
        assert!(!live_destdir(stage), "{}", stage.display());
    }
}

/// ´test:unit:staging-share-is-judged-without-asking-its-server´
#[test]
fn staging_share_is_judged_without_asking_its_server() {
    for (stage, live) in [
        (r"\\host.invalid\share", true),
        (r"\\host.invalid\share\folder\..", true),
        (r"\\host.invalid\share\folder", false),
        ("//host.invalid/share/folder", false),
        (r"\\?\UNC\host.invalid\share\folder", false),
        (r"\\?\unc\host.invalid\share\folder", false),
        (r"\\.\UNC\host.invalid\share\folder", false),
    ] {
        let judged = live_destdir_with(Path::new(stage), |path| {
            panic!("the host was asked about {}", path.display())
        });
        assert_eq!(judged, live, "{stage}");
    }
    // The same way does ask about a folder on a drive.
    assert!(live_destdir_with(Path::new(r"C:\folder"), |_path| Ok(
        PathBuf::from(r"\\?\C:\")
    )));
}

/// ´test:unit:unfit-storage-is-a-host-refusal-before-any-write´
#[test]
fn unfit_storage_is_a_host_refusal_before_any_write() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"new\n");
    fixture
        .run(&copy_map("source.md", "target.md", "0644"), true)
        .expect("the same plan fits the fixture folder");
    let drive = fixture.root.ancestors().last().expect("drive root");
    let error = install(InstallRequest {
        root_override: Some(drive),
        ..fixture.request(true)
    })
    .expect_err("drive root");
    assert_host_refusal(error, RefusalReason::HostStorage);
    // An answer from the absent host would be another reason.
    let share = Path::new(r"\\host.invalid\share\folder");
    for allow_missing in [false, true] {
        assert_eq!(
            check_root(share, allow_missing),
            Err(RefusalReason::HostStorage)
        );
    }
    let root = InstallRequest {
        root_override: Some(share),
        ..fixture.request(false)
    };
    let repository = InstallRequest {
        repository_root: share,
        ..fixture.request(false)
    };
    let stage = InstallRequest {
        destdir: Some(share),
        ..fixture.request(false)
    };
    for request in [root, repository, stage] {
        let error = install(request).expect_err("network share");
        assert_host_refusal(error, RefusalReason::HostStorage);
    }
    assert_empty(&fixture.root);
}

/// ´test:unit:missing-root-is-judged-by-its-nearest-folder´
#[test]
fn missing_root_is_judged_by_its_nearest_folder() {
    let fixture = Fixture::new();
    let missing = fixture.root.join("absent").join("deeper");
    assert_eq!(check_root(&missing, true), Ok(()));
    assert_eq!(
        check_root(&missing, false),
        Err(RefusalReason::RootUnavailable)
    );
    let link = fixture.root.join("linked");
    link_directory(&fixture.repository, &link);
    // The storage check alone must see the link, or a swap after the walk would pass.
    assert_eq!(
        check_root_storage(&link.join("absent")),
        Err(RefusalReason::RootSymlink)
    );
}

fn read_only(path: &Path) -> bool {
    fs::metadata(path).expect("file").permissions().readonly()
}

/// Set or clear the attribute by hand, as the refusal asks.
#[allow(
    clippy::permissions_set_readonly_false,
    reason = "Windows clears one attribute here and opens nothing to others"
)]
fn set_read_only(path: &Path, value: bool) {
    let mut permissions = fs::metadata(path).expect("file").permissions();
    permissions.set_readonly(value);
    fs::set_permissions(path, permissions).expect("read-only attribute");
}

/// ´test:unit:read-only-file-is-replaced-by-a-read-only-one´
#[test]
fn read_only_file_is_replaced_by_a_read_only_one() {
    let fixture = Fixture::new();
    for (name, mode, recorded) in [("shared.md", "0444", 0o444), ("private.md", "0400", 0o400)] {
        let map = copy_map("source.md", name, mode);
        let target = fixture.root.join(name);
        let backup = fixture.root.join(format!("{name}.pre-deploy"));
        fixture.source("source.md", b"first\n");
        fixture.run(&map, false).expect("read-only install");
        assert!(read_only(&target));
        let again = fixture.run(&map, false).expect("second run");
        assert_eq!(again.count(TargetOutcome::Unchanged), 1);

        // The second round also replaces the read-only backup of the first.
        for (old, new) in [("first\n", "second\n"), ("second\n", "third\n")] {
            fixture.source("source.md", new.as_bytes());
            let planned = fixture.run(&map, true).expect("dry-run");
            assert_eq!(planned.count(TargetOutcome::Changed), 1);
            assert_eq!(fs::read(&target).expect("untouched"), old.as_bytes());
            let report = fixture.run(&map, false).expect("read-only replacement");
            assert_eq!(report.count(TargetOutcome::Changed), 1);
            let after = report.targets[0].after.as_ref().expect("evidence");
            assert_eq!(after.mode, recorded, "{name}");
            assert_eq!(fs::read(&target).expect("new target"), new.as_bytes());
            assert_eq!(fs::read(&backup).expect("backup"), old.as_bytes());
            assert!(read_only(&target) && read_only(&backup));
        }
        let again = fixture.run(&map, false).expect("last run");
        assert_eq!(again.count(TargetOutcome::Unchanged), 1);
    }
    assert_eq!(
        names_in(&fixture.root),
        [
            "private.md",
            "private.md.pre-deploy",
            "shared.md",
            "shared.md.pre-deploy"
        ]
    );
}

/// ´test:unit:read-only-file-is-not-replaced-by-a-writable-one´
#[test]
fn read_only_file_is_not_replaced_by_a_writable_one() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"bytes\n");
    let map = copy_map("source.md", "target.md", "0444");
    fixture.run(&map, false).expect("read-only install");
    let target = fixture.root.join("target.md");
    let writable = copy_map("source.md", "target.md", "0644");
    assert_eq!(
        fixture
            .run(&writable, false)
            .expect_err("the attribute is part of the mode")
            .reason(),
        RefusalReason::EqualModeMismatch
    );

    fixture.source("source.md", b"changed\n");
    for dry_run in [true, false] {
        let error = fixture
            .run(&writable, dry_run)
            .expect_err("read-only target");
        assert!(error.touched().is_empty());
        assert_host_refusal(error, RefusalReason::ReadOnlyReplacement);
        assert_eq!(fs::read(&target).expect("kept target"), b"bytes\n");
        assert!(read_only(&target));
        assert_eq!(names_in(&fixture.root), ["target.md"]);
    }
    set_read_only(&target, false);
    fixture.run(&writable, false).expect("cleared target");
    assert_eq!(fs::read(&target).expect("new target"), b"changed\n");

    // The backup of a writable target is writable, so a read-only one stays as well.
    let backup = fixture.root.join("target.md.pre-deploy");
    set_read_only(&backup, true);
    fixture.source("source.md", b"last\n");
    let error = fixture.run(&writable, false).expect_err("read-only backup");
    assert!(error.touched().is_empty());
    assert_host_refusal(error, RefusalReason::ReadOnlyReplacement);
    assert_eq!(fs::read(&target).expect("kept target"), b"changed\n");
    assert_eq!(fs::read(&backup).expect("kept backup"), b"bytes\n");
    assert!(read_only(&backup));
}

/// ´test:unit:private-mode-installs-the-exact-owner-only-rule´
#[test]
fn private_mode_installs_the_exact_owner_only_rule() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"candidate\n");
    for (name, mode, private, recorded) in [
        ("private.md", "0600", true, 0o600),
        ("private-tool", "0700", true, 0o600),
        ("private-kept", "0500", true, 0o400),
        ("shared.md", "0644", false, 0o644),
        ("shared-tool", "0755", false, 0o644),
    ] {
        let map = copy_map("source.md", &format!("nested/{name}"), mode);
        let report = fixture.run(&map, false).expect("new target");
        let after = report.targets[0].after.as_ref().expect("evidence");
        assert_eq!(after.mode, recorded, "{name}");
        let rule = owner_only(&fixture.root.join("nested").join(name));
        assert_eq!(rule.is_ok(), private, "{name}: {rule:?}");
        let again = fixture.run(&map, false).expect("second run");
        assert_eq!(again.count(TargetOutcome::Unchanged), 1, "{name}");
    }
    // Equal bytes under the other rule are no installed target.
    for (name, mode) in [("private.md", "0644"), ("shared.md", "0600")] {
        let map = copy_map("source.md", &format!("nested/{name}"), mode);
        assert_eq!(
            fixture.run(&map, false).expect_err("other rule").reason(),
            RefusalReason::EqualModeMismatch,
            "{name}"
        );
    }
}

/// ´test:unit:backup-is-private-whatever-the-outgoing-rule´
#[test]
fn backup_is_private_whatever_the_outgoing_rule() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"new\n");
    for (name, outgoing) in [("private.md", 0o600), ("shared.md", 0o644)] {
        let target = fixture.target(name, b"old\n", outgoing);
        fixture
            .run(&copy_map("source.md", name, "0644"), false)
            .expect("changed target");
        assert!(owner_only(&target).is_err(), "{name}");
        let backup = fixture.root.join(format!("{name}.pre-deploy"));
        assert_eq!(fs::read(&backup).expect("backup"), b"old\n");
        owner_only(&backup).expect("private backup");
    }
}

/// ´test:unit:rule-that-lets-others-write-is-no-shared-mode´
#[test]
fn rule_that_lets_others_write_is_no_shared_mode() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"bytes\n");
    open_to_others(&fixture.root);
    for mode in ["0644", "0755", "0444"] {
        for (name, dry_run) in [
            ("target.md", true),
            ("target.md", false),
            ("new/folder/target.md", true),
            ("new/folder/target.md", false),
        ] {
            let error = fixture
                .run(&copy_map("source.md", name, mode), dry_run)
                .expect_err("folder that opens new files");
            assert!(error.touched().is_empty());
            assert_host_refusal(error, RefusalReason::SharedRuleOpen);
            assert_empty(&fixture.root);
        }
    }
    fixture
        .run(&copy_map("source.md", "private.md", "0600"), false)
        .expect("the owner-only rule does not come from the folder");

    let target = fixture.target("target.md", b"bytes\n", 0o644);
    let equal = |mode: &str, recorded: u32| {
        let evidence = capture_file(&target, FileRole::Destination)
            .expect("target")
            .evidence;
        assert_eq!(evidence.mode, recorded);
        let error = fixture
            .run(&copy_map("source.md", "target.md", mode), false)
            .expect_err("equal bytes that others can change");
        assert_eq!(error.class(), RefusalClass::Destination);
        assert_eq!(error.reason(), RefusalReason::EqualModeMismatch);
    };
    equal("0644", 0o666);
    set_read_only(&target, true);
    equal("0444", 0o466);

    let other = fixture.target("other.md", b"old\n", 0o644);
    for dry_run in [true, false] {
        let error = fixture
            .run(&copy_map("source.md", "other.md", "0644"), dry_run)
            .expect_err("replacement in the same folder");
        assert!(error.touched().is_empty());
        assert_host_refusal(error, RefusalReason::SharedRuleOpen);
        assert_eq!(fs::read(&other).expect("kept target"), b"old\n");
    }
    assert_eq!(
        names_in(&fixture.root),
        ["other.md", "private.md", "target.md"]
    );
}

/// An entry for the creator or for the creator's group names somebody only when the file is
/// created, so the plan lets the target pass and the staged file decides. Others can add
/// files of their own beside the entry for the creator. The entry for the group gives a safe
/// rule only to an account whose primary group is trusted, such as the account itself.
///
/// ´test:unit:folder-where-others-add-files-can-give-a-safe-rule´
#[test]
fn folder_where_others_add_files_can_give_a_safe_rule() {
    // The identifiers name the host's stand-ins for a creator and its group, and the group
    // of all users.
    for (entries, finding) in [
        (
            &["*S-1-3-0:(OI)(CI)(IO)(F)", "*S-1-5-32-545:(WD,AD)"][..],
            "creator owner ",
        ),
        (&["*S-1-3-1:(OI)(CI)(IO)(F)"][..], "creator group "),
    ] {
        let fixture = Fixture::new();
        fixture.source("source.md", b"bytes\n");
        let granted = Command::new("icacls")
            .arg(&fixture.root)
            .arg("/grant")
            .args(entries)
            .output()
            .expect("rule command");
        assert!(granted.status.success(), "{granted:?}");
        let folder = Dir::open_root_with(&fixture.root, Access::Traverse).expect("folder");
        let trusted = owner_and_host().expect("trusted principals");
        let undecided = verify_only_trusted_inherit(folder.as_handle(), Kind::File, &trusted)
            .expect_err("the folder alone does not settle the rule");
        assert!(
            undecided.to_string().contains(&format!(": {finding}")),
            "{undecided}"
        );
        drop(folder);

        // A file of the same account shows what the host makes of the entry.
        let probe = fixture.root.join("probe");
        let file = fs::File::create_new(&probe).expect("probe");
        let safe = verify_only_trusted_can_replace(file.as_handle(), &trusted).is_ok();
        drop(file);
        fs::remove_file(probe).expect("removed probe");
        assert!(safe || finding == "creator group ");

        let map = copy_map("source.md", "target.md", "0644");
        let planned = fixture.run(&map, true).expect("dry-run");
        assert_eq!(planned.count(TargetOutcome::New), 1, "{finding}");
        let outcome = fixture.run(&map, false);
        if safe {
            let report = outcome.expect("install");
            let after = report.targets[0].after.as_ref().expect("evidence");
            assert_eq!(after.mode, 0o644, "{finding}");
        } else {
            let error = outcome.expect_err("primary group that others belong to");
            assert_host_refusal(error, RefusalReason::SharedRuleOpen);
            assert_empty(&fixture.root);
        }
    }
}

/// ´test:unit:mode-that-windows-cannot-hold-is-refused´
#[test]
fn mode_that_windows_cannot_hold_is_refused() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"content\n");
    for mode in [
        "0640", "0750", "0666", "0775", "0711", "0000", "1755", "4755",
    ] {
        let error = fixture
            .run(&copy_map("source.md", "target.md", mode), false)
            .expect_err("mode without a Windows form");
        assert_host_refusal(error, RefusalReason::ModeNotRepresentable);
    }
    assert_empty(&fixture.root);
}

/// ´test:unit:redirected-names-are-refused-for-targets-and-inputs´
#[test]
fn redirected_names_are_refused_for_targets_and_inputs() {
    let fixture = Fixture::new();
    let source = fixture.source("source.md", b"content\n");
    for name in [
        "kept.md:stream",
        "nul.md",
        "folder./target.md",
        "target.md ",
    ] {
        let error = fixture
            .run(&copy_map("source.md", name, "0644"), false)
            .expect_err("redirected destination");
        assert_host_refusal(error, RefusalReason::NameNotRepresentable);
    }
    let mut stream = source.into_os_string();
    stream.push(":hidden");
    fs::write(&stream, b"hidden\n").expect("readable stream");
    let error = fixture
        .run(&copy_map("source.md:hidden", "target.md", "0644"), false)
        .expect_err("stream input");
    assert_host_refusal(error, RefusalReason::NameNotRepresentable);
    assert_empty(&fixture.root);
}

/// ´test:unit:destinations-that-differ-in-case-only-collide´
#[test]
fn destinations_that_differ_in_case_only_collide() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"content\n");
    let provenance = two_copies("target.md", "TARGET.md.Provenance").replacen(
        "mode = \"0644\"",
        "mode = \"0644\"\nprovenance = true",
        1,
    );
    for (map, reason) in [
        (
            two_copies("Folder/\u{e4}.md", "folder/\u{c4}.MD"),
            RefusalReason::DuplicateDestination,
        ),
        (
            two_copies("target.md", "Target.md.PRE-deploy"),
            RefusalReason::BackupDestinationCollision,
        ),
        (provenance, RefusalReason::ProvenanceCollision),
    ] {
        assert_eq!(
            fixture.run(&map, false).expect_err("one name").reason(),
            reason
        );
    }
    assert_empty(&fixture.root);
    let map = two_copies("one.md", "two.md");
    fixture.run(&map, false).expect("distinct names");
}

/// ´test:unit:junction-at-a-target-or-backup-name-is-refused´
#[test]
fn junction_at_a_target_or_backup_name_is_refused() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"new\n");
    let outside = fixture.repository.join("outside");
    fs::create_dir(&outside).expect("outside folder");
    link_directory(&outside, &fixture.root.join("linked.md"));
    let error = fixture
        .run(&copy_map("source.md", "linked.md", "0644"), false)
        .expect_err("junction target");
    assert_eq!(error.reason(), RefusalReason::DestinationSymlink);

    let target = fixture.target("target.md", b"old\n", 0o644);
    link_directory(&outside, &fixture.root.join("target.md.pre-deploy"));
    let error = fixture
        .run(&copy_map("source.md", "target.md", "0644"), false)
        .expect_err("junction backup");
    assert_eq!(error.reason(), RefusalReason::BackupDestinationType);
    assert_eq!(fs::read(target).expect("kept target"), b"old\n");
    assert_empty(&outside);
}

/// ´test:unit:junction-on-the-way-to-an-input-is-refused´
#[test]
fn junction_on_the_way_to_an_input_is_refused() {
    let fixture = Fixture::new();
    fixture.source("real/source.md", b"new\n");
    link_directory(
        &fixture.repository.join("real"),
        &fixture.repository.join("linked"),
    );
    let error = fixture
        .run(&copy_map("linked/source.md", "target.md", "0644"), false)
        .expect_err("junction input");
    assert_eq!(error.class(), RefusalClass::Source);
    assert_eq!(error.reason(), RefusalReason::SourceSymlink);
    fixture
        .run(&copy_map("real/source.md", "target.md", "0644"), false)
        .expect("the same input without the junction");
}

/// ´test:unit:junction-above-the-repository-is-refused-as-a-link´
#[test]
fn junction_above_the_repository_is_refused_as_a_link() {
    let fixture = Fixture::new();
    let real = fixture.temporary.path().join("real");
    let link = fixture.temporary.path().join("linked");
    fs::create_dir_all(real.join("repository")).expect("repository");
    fs::write(real.join("repository/source.md"), b"bytes\n").expect("source");
    link_directory(&real, &link);
    fs::write(&fixture.map, copy_map("source.md", "target.md", "0644")).expect("map");
    let run = |parent: &Path| {
        let repository = parent.join("repository");
        install(InstallRequest {
            repository_root: &repository,
            ..fixture.request(false)
        })
    };

    let error = run(&link).expect_err("junction above the repository");
    assert_eq!(error.class(), RefusalClass::Source);
    assert_eq!(error.reason(), RefusalReason::SourceSymlink);
    assert_empty(&fixture.root);
    run(&real).expect("the same repository by its own path");
}

/// ´test:unit:capture-refuses-a-junction-above-the-file´
#[test]
fn capture_refuses_a_junction_above_the_file() {
    let fixture = Fixture::new();
    let real = fixture.target("real/file.md", b"bytes\n", 0o644);
    let link = fixture.root.join("linked");
    link_directory(&fixture.root.join("real"), &link);
    let linked = link.join("file.md");
    assert_eq!(fs::read(&linked).expect("followed read"), b"bytes\n");
    // No earlier walk stands in front of this call.
    for (role, class, reason) in [
        (
            FileRole::Source,
            RefusalClass::Source,
            RefusalReason::SourceSymlink,
        ),
        (
            FileRole::Destination,
            RefusalClass::Destination,
            RefusalReason::DestinationSymlink,
        ),
        (
            FileRole::Backup,
            RefusalClass::Backup,
            RefusalReason::BackupVerify,
        ),
    ] {
        assert_eq!(
            capture_file(&linked, role).expect_err("junction parent"),
            (class, reason)
        );
    }
    let snapshot = capture_file(&real, FileRole::Destination).expect("plain path");
    assert_eq!(snapshot.bytes, b"bytes\n");
}

/// Hold a file for reading so that others may write it but not replace it.
fn hold(path: &Path) -> fs::File {
    const SHARE_READ_WRITE: u32 = 3;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_WRITE)
        .open(path)
        .expect("holder")
}

/// ´test:unit:target-held-by-another-reader-stays-complete´
#[test]
fn target_held_by_another_reader_stays_complete() {
    for mode in ["0644", "0444"] {
        let fixture = Fixture::new();
        let map = copy_map("source.md", "target.md", mode);
        fixture.source("source.md", b"old\n");
        fixture.run(&map, false).expect("old target");
        fixture.source("source.md", b"new\n");
        let target = fixture.root.join("target.md");
        let holder = hold(&target);
        let started = Instant::now();
        let error = fixture.run(&map, false).expect_err("held target");
        // The host's clock of the wait steps more coarsely than this one.
        assert!(started.elapsed() + Duration::from_secs(1) >= HELD_WAIT);
        assert_eq!(error.class(), RefusalClass::Install);
        assert_eq!(error.reason(), RefusalReason::TargetWrite);
        assert_eq!(fs::read(&target).expect("kept target"), b"old\n");
        assert_eq!(read_only(&target), mode == "0444");
        // The staged sibling is gone; the verified backup stays.
        assert_eq!(
            names_in(&fixture.root),
            ["target.md", "target.md.pre-deploy"]
        );
        drop(holder);
        fixture.run(&map, false).expect("released target");
        assert_eq!(fs::read(&target).expect("new target"), b"new\n");
    }
}

/// Run `act` a while after the backup shows that the run has reached the held target. The
/// pause is longer than the attempts of one replacement without the wait.
fn while_waiting(
    fixture: &Fixture,
    map: &str,
    act: impl FnOnce() + Send,
) -> Result<InstallReport, InstallError> {
    let backup = fixture.root.join("target.md.pre-deploy");
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let started = Instant::now();
            while !backup.exists() && started.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(Duration::from_secs(2));
            act();
        });
        fixture.run(map, false)
    })
}

/// ´test:unit:replacement-waits-for-a-reader-that-lets-go´
#[test]
fn replacement_waits_for_a_reader_that_lets_go() {
    for mode in ["0644", "0444"] {
        let fixture = Fixture::new();
        let map = copy_map("source.md", "target.md", mode);
        fixture.source("source.md", b"old\n");
        fixture.run(&map, false).expect("old target");
        fixture.source("source.md", b"new\n");
        let target = fixture.root.join("target.md");
        let holder = hold(&target);
        let report =
            while_waiting(&fixture, &map, move || drop(holder)).expect("the reader let go");
        assert_eq!(report.count(TargetOutcome::Changed), 1);
        assert_eq!(fs::read(&target).expect("new target"), b"new\n");
    }
}

/// ´test:unit:target-open-for-writing-is-not-replaced´
#[test]
fn target_open_for_writing_is_not_replaced() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"new\n");
    let target = fixture.target("target.md", b"old\n", 0o644);
    // The writer shares everything, so the host alone would let the replacement through.
    let writer = fs::OpenOptions::new()
        .append(true)
        .open(&target)
        .expect("writer");
    let map = copy_map("source.md", "target.md", "0644");
    let error = fixture.run(&map, false).expect_err("open for writing");
    assert_eq!(error.reason(), RefusalReason::TargetWrite);
    assert_eq!(fs::read(&target).expect("kept target"), b"old\n");
    drop(writer);
    fixture.run(&map, false).expect("closed target");
    assert_eq!(fs::read(&target).expect("new target"), b"new\n");
}

/// ´test:unit:bytes-written-during-the-wait-are-not-replaced´
#[test]
fn bytes_written_during_the_wait_are_not_replaced() {
    let fixture = Fixture::new();
    fixture.source("source.md", b"new\n");
    let target = fixture.target("target.md", b"old\n", 0o644);
    let holder = hold(&target);
    let error = while_waiting(
        &fixture,
        &copy_map("source.md", "target.md", "0644"),
        || {
            // The run excludes writers during its attempts and not between them.
            let started = Instant::now();
            while let Err(error) = fs::write(&target, b"edited\n") {
                assert!(started.elapsed() < HELD_WAIT, "{error}");
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(holder);
        },
    )
    .expect_err("edited target");
    assert_eq!(error.class(), RefusalClass::ConcurrentChange);
    assert_eq!(error.reason(), RefusalReason::StateChanged);
    assert_eq!(fs::read(&target).expect("kept edit"), b"edited\n");
    assert_eq!(
        names_in(&fixture.root),
        ["target.md", "target.md.pre-deploy"]
    );
}
