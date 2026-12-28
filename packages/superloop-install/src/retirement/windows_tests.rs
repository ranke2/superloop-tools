//! # Retained set and inventory test matrix on Windows
//!
//! | Matrix | Tests | Contract |
//! |---|---:|---|
//! | Paths | 4 | Drive form, stored names, case and short spellings, staged prefixes |
//! | Inventory | 6 | Modes from content and rule, links at every depth, second names, foreign rights, case duplicates, files open for writing |
//! | Retirement | 8 | Moves with identity, rule and mode, names of the new release in another case, writers and running programs, foreign recovery rules, kept inventories, exchanged and linked sources |
//! | Retained sets | 12 | Staging, repetition, root spellings, modes, changed sources, damaged members and rules, taken names, refused invocations, cleanup, links in a removed sibling |
//! | Maintenance lock | 5 | Bounded contention, exact rule, held names, release failure |
//! | Reports | 3 | Owner-only publication, read-only report kept, held report awaited |
//! | Admission pins | 4 | Programs held against changes, a hold that begins with the open, changed or written programs, wrong references and rules |
//! | Selection adapter | 1 | Evidence bound to its acquisition, unprepared sets |

use std::fs;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use superloop_cli_common::platform::access::{
    AccessEntry, AccessPolicy, Reach, Rights, create_new_with, grant, verify_exact,
};
use superloop_cli_common::platform::dir::{Access, Dir, FileIdentity, identity};
use superloop_cli_common::platform::identity::{Principal, Role};

use super::*;
use crate::tests::link_directory;

const LOCK_NAME: &str = ".installation-maintenance.lock";
const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The smallest content that reads as a program image, with a distinguishing tail.
fn program(tail: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0_u8; 64];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60] = 64;
    bytes.extend_from_slice(b"PE\0\0");
    bytes.extend_from_slice(tail);
    bytes
}

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    /// A staged closure below `stage`, its inventory, and an empty retained root.
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().expect("fixture root"),
        };
        fs::create_dir(fixture.path("sets")).expect("retained root");
        let staged = fixture.staged();
        fs::create_dir_all(staged.join("bin")).expect("staged directory");
        fs::write(staged.join("bin").join("hook.exe"), program(b"one")).expect("program");
        fs::write(staged.join("notes.txt"), b"notes\n").expect("text");
        fixture.take_inventory().expect("inventory");
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn staged(&self) -> PathBuf {
        staged_root(&self.path("stage"), Path::new(r"C:\tools")).expect("staged root")
    }

    fn take_inventory(&self) -> Result<usize> {
        inventory(&InventoryArgs {
            stage: self.path("stage"),
            prefix: PathBuf::from(r"C:\tools"),
            repository: "fixture".into(),
            source_commit: COMMIT.into(),
            report: self.path("inventory.json"),
        })
    }

    fn stage_program(&self, program: &str) -> Result<RetainedSetReport> {
        self.stage_into(&self.path("sets"), program)
    }

    fn stage_into(&self, retained_root: &Path, program: &str) -> Result<RetainedSetReport> {
        stage_retained_set(&RetainedSetArgs {
            inventory: &self.path("inventory.json"),
            stage: &self.path("stage"),
            retained_root,
            report: &self.path("report.json"),
            build_identity: "fixture-build",
            invocations: &[RetainedInvocation {
                arguments: vec!["--fixture".into()],
                program: program.into(),
            }],
            store_format: "serial_v1",
            protocol: "fixture-v1",
            runtime_prerequisites: &[],
            lock_timeout: Duration::from_millis(200),
        })
    }

    fn stage_set(&self) -> Result<RetainedSetReport> {
        self.stage_program("bin/hook.exe")
    }

    fn verify_set(&self, identity: &str) -> Result<String> {
        retained_verify(&RetainedVerifyArgs {
            retained_root: self.path("sets"),
            set: identity.into(),
        })
    }

    fn list(&self) -> String {
        retained_list(&RetainedListArgs {
            retained_root: self.path("sets"),
        })
        .expect("listing")
    }

    fn acquire(&self) -> Result<RetainedInstallationGuard> {
        RetainedInstallationGuard::acquire(&self.path("sets"), Duration::from_millis(50))
    }

    /// The names in the retained root apart from the lock.
    fn sets(&self) -> Vec<String> {
        fs::read_dir(self.path("sets"))
            .expect("retained root")
            .map(|entry| {
                let name = entry.expect("entry").file_name();
                name.into_string().expect("text name")
            })
            .filter(|name| name != LOCK_NAME)
            .collect()
    }

    fn rows(&self) -> Result<Vec<Entry>> {
        filesystem::inventory(&*filesystem::directory(&self.staged())?, Path::new(""))
    }

    /// Publish a copy of the staged files from rows that were taken before.
    fn copy(&self, rows: &[Entry], identity: &str) -> Result<()> {
        let guard = self.acquire()?;
        let source = filesystem::directory(&self.staged())?;
        let copied = filesystem::publish_retained_copy(
            guard.root(),
            &source,
            rows,
            identity,
            b"inventory",
            b"descriptor",
            b"report",
        );
        guard.finish(copied, "retained copy")
    }

    /// Add a file that only its owner reaches to the staged closure.
    fn add_private(&self, name: &str, bytes: &[u8]) {
        let held = Dir::open_root(&self.staged()).expect("staged directory");
        let rule = AccessPolicy::owner_only(Principal::current().expect("owner"));
        create_new_with(&held, name.as_ref(), &rule)
            .expect("private file")
            .write_all(bytes)
            .expect("private bytes");
    }
}

/// Give a principal that is neither the caller nor the host an entry on an object.
fn allow_other(object: &impl std::os::windows::io::AsHandle, rights: Rights) {
    let entry = AccessEntry {
        principal: Principal::for_role("alpha", Role::Run("one")).expect("other principal"),
        rights,
        reach: Reach::Object,
    };
    let _grant = grant(object.as_handle(), entry).expect("entry for another principal");
}

pub fn allow_other_on_directory(path: &Path, rights: Rights) {
    let held = Dir::open_root_with(path, Access::Manage).expect("directory");
    allow_other(&held, rights);
}

fn allow_other_on_file(path: &Path, rights: Rights) {
    let parent = Dir::open_root_with(path.parent().expect("parent"), Access::Traverse)
        .expect("parent directory");
    let file = parent
        .open_file(Path::new(path.file_name().expect("name")), Access::Manage)
        .expect("file");
    allow_other(&file, rights);
}

fn directory_identity(path: &Path) -> FileIdentity {
    let held = Dir::open_root_with(path, Access::Traverse).expect("directory");
    identity(held.as_handle()).expect("identity")
}

fn read_only(path: &Path) {
    let mut permissions = fs::metadata(path).expect("metadata").permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).expect("read-only attribute");
}

/// ´test:unit:custody-paths-start-at-a-drive-letter´
#[test]
fn custody_paths_start_at_a_drive_letter() {
    filesystem::absolute(Path::new(r"C:\tools\sets")).expect("drive path");
    for refused in [
        r"\\server\share\sets",
        r"\\?\C:\tools\sets",
        r"\\?\UNC\server\share\sets",
        r"\\.\C:\tools",
        r"\tools\sets",
        "C:tools",
        r"C:\",
        r"tools\sets",
        r"C:\tools\..\sets",
    ] {
        filesystem::absolute(Path::new(refused)).expect_err(refused);
    }
}

/// ´test:unit:redirected-names-have-no-custody´
#[test]
fn redirected_names_have_no_custody() {
    filesystem::relative(Path::new("bin/hook.exe")).expect("plain names");
    for refused in [
        "",
        "hook.exe:stream",
        "bin/nul",
        "bin/hook.",
        "../hook.exe",
        r"C:\hook.exe",
    ] {
        filesystem::relative(Path::new(refused)).expect_err(refused);
    }
    for refused in [r"C:\tools:stream", r"C:\tools\nul", r"C:\tools.\sets"] {
        filesystem::absolute(Path::new(refused)).expect_err(refused);
    }
}

/// ´test:unit:staged-prefix-drops-its-drive´
#[test]
fn staged_prefix_drops_its_drive() {
    assert_eq!(
        staged_root(Path::new(r"D:\stage"), Path::new(r"C:\opt\tools")),
        Ok(PathBuf::from(r"D:\stage\opt\tools"))
    );
    staged_root(Path::new(r"D:\"), Path::new(r"C:\opt\tools")).expect_err("a drive is no stage");
}

/// ´test:unit:report-inside-the-prefix-is-found-in-any-letter-case´
#[test]
fn report_inside_the_prefix_is_found_in_any_letter_case() {
    let fixture = tempfile::tempdir().expect("fixture");
    let managed = fixture.path().join("Managed");
    fs::create_dir(&managed).expect("managed directory");
    let respelled = fixture.path().join("mANAGED").join("report.json");
    assert!(!respelled.starts_with(&managed), "the spellings differ");
    outside(&respelled, &[&managed]).expect_err("the report lies in the managed directory");
    let absent = fixture.path().join("Absent");
    outside(&fixture.path().join("aBSENT").join("r.json"), &[&absent])
        .expect_err("a directory that does not exist is compared by its text");
    outside(&fixture.path().join("report.json"), &[&managed]).expect("a sibling is outside");
}

/// ´test:unit:inventory-mode-follows-content-attribute-and-rule´
#[test]
fn inventory_mode_follows_content_attribute_and_rule() {
    let fixture = Fixture::new();
    let staged = fixture.staged();
    fs::write(staged.join("fake.exe"), b"MZ is no program image").expect("text");
    fs::write(staged.join("program"), program(b"two")).expect("program without extension");
    fs::write(staged.join("fixed.txt"), b"fixed").expect("text");
    read_only(&staged.join("fixed.txt"));
    fixture.add_private("private.txt", b"");

    let modes: Vec<_> = fixture
        .rows()
        .expect("inventory")
        .into_iter()
        .map(|entry| (entry.destination, entry.mode))
        .collect();

    assert_eq!(
        modes,
        [
            (PathBuf::from("bin/hook.exe"), 0o755),
            (PathBuf::from("fake.exe"), 0o644),
            (PathBuf::from("fixed.txt"), 0o444),
            (PathBuf::from("notes.txt"), 0o644),
            (PathBuf::from("private.txt"), 0o600),
            (PathBuf::from("program"), 0o755),
        ]
    );
}

/// ´test:unit:inventory-refuses-junctions-at-every-depth´
#[test]
fn inventory_refuses_junctions_at_every_depth() {
    let fixture = Fixture::new();
    let elsewhere = fixture.path("elsewhere");
    fs::create_dir(&elsewhere).expect("link target");

    let below = fixture.staged().join("bin").join("linked");
    link_directory(&elsewhere, &below);
    let refused = fixture.take_inventory().expect_err("junction in the tree");
    assert!(refused.contains("refuses links"), "{refused}");
    fs::remove_dir(&below).expect("remove junction");
    fixture
        .take_inventory()
        .expect("inventory without junction");

    let around = fixture.path("around");
    link_directory(&fixture.path("stage"), &around);
    let mut arguments = InventoryArgs {
        stage: around,
        prefix: PathBuf::from(r"C:\tools"),
        repository: "fixture".into(),
        source_commit: COMMIT.into(),
        report: fixture.path("other.json"),
    };
    inventory(&arguments).expect_err("junction above the tree");
    assert!(!arguments.report.exists());
    arguments.stage = fixture.path("stage");
    inventory(&arguments).expect("the same tree by its own path");
}

/// ´test:unit:inventory-refuses-a-second-file-name´
#[test]
fn inventory_refuses_a_second_file_name() {
    let fixture = Fixture::new();
    fs::hard_link(
        fixture.staged().join("notes.txt"),
        fixture.path("second.txt"),
    )
    .expect("second name");
    let refused = fixture.rows().expect_err("a second name reaches the bytes");
    assert!(refused.contains("exclusively linked"), "{refused}");
}

/// ´test:unit:inventory-refuses-objects-that-others-can-change´
#[test]
fn inventory_refuses_objects_that_others_can_change() {
    let fixture = Fixture::new();
    let staged = fixture.staged();
    allow_other_on_file(&staged.join("notes.txt"), Rights::Read);
    fixture.rows().expect("reading changes nothing");
    allow_other_on_file(&staged.join("notes.txt"), Rights::Modify);
    let refused = fixture.rows().expect_err("a file that another can change");
    assert!(refused.contains("not writable by another"), "{refused}");

    let fixture = Fixture::new();
    allow_other_on_directory(&fixture.staged().join("bin"), Rights::Modify);
    let refused = fixture
        .rows()
        .expect_err("a directory that another can change");
    assert!(refused.contains("not writable by another"), "{refused}");
}

/// ´test:unit:inventory-refuses-a-file-that-is-open-for-writing´
#[test]
fn inventory_refuses_a_file_that_is_open_for_writing() {
    let fixture = Fixture::new();
    let writer = fs::File::options()
        .write(true)
        .open(fixture.staged().join("notes.txt"))
        .expect("writer");
    let refused = fixture.rows().expect_err("the bytes can change");
    assert!(refused.contains("another process holds"), "{refused}");
    drop(writer);
    fixture.rows().expect("inventory without a writer");
}

/// ´test:unit:inventory-destinations-that-differ-in-case-are-duplicates´
#[test]
fn inventory_destinations_that_differ_in_case_are_duplicates() {
    let entry = |destination: &str, mode| Entry {
        destination: destination.into(),
        sha256: "0".repeat(64),
        mode,
    };
    let mut reviewed = Inventory {
        schema: 1,
        repository: "fixture".into(),
        source_commit: COMMIT.into(),
        prefix: r"C:\tools".into(),
        files: vec![entry("bin/hook.exe", 0o755), entry("bin/other.exe", 0o755)],
    };
    inventory_validate(&reviewed).expect("two destinations");
    reviewed.files[1] = entry("Bin/HOOK.exe", 0o755);
    let refused = inventory_validate(&reviewed).expect_err("one destination twice");
    assert!(refused.contains("duplicate"), "{refused}");
    reviewed.files[1] = entry("bin/other.exe", 0o750);
    let refused = inventory_validate(&reviewed).expect_err("a mode without a Windows form");
    assert!(refused.contains("unsafe inventory mode"), "{refused}");
}

/// A live prefix below `live` with the files of an old release, and the inventories of
/// both releases. The new release holds `keep.txt` only.
struct Retirement {
    fixture: Fixture,
}

impl Retirement {
    /// Both lists name files that the new release lacks. The first ones carry the rule of
    /// their folder and the `private` ones the owner-only rule.
    fn new(files: &[(&str, &[u8])], private: &[(&str, &[u8])]) -> Self {
        let retirement = Self {
            fixture: Fixture {
                root: tempfile::tempdir().expect("fixture root"),
            },
        };
        let live = retirement.live("bin");
        fs::create_dir_all(&live).expect("live prefix");
        fs::write(live.join("keep.txt"), b"kept").expect("kept file");
        for (name, bytes) in files {
            fs::write(live.join(name), bytes).expect("old file");
        }
        for (name, bytes) in private {
            let held = Dir::open_root(&live).expect("live folder");
            let rule = AccessPolicy::owner_only(Principal::current().expect("owner"));
            create_new_with(&held, name.as_ref(), &rule)
                .expect("private file")
                .write_all(bytes)
                .expect("private bytes");
        }
        retirement.take_inventories();
        retirement
    }

    fn live(&self, below: &str) -> PathBuf {
        staged_root(&self.fixture.path("live"), Path::new(r"C:\tools"))
            .expect("live root")
            .join(below)
    }

    /// Record the live files as the old release and the kept one as the new release.
    fn take_inventories(&self) {
        let mut reviewed = Inventory {
            schema: 1,
            repository: "fixture".into(),
            source_commit: COMMIT.into(),
            prefix: r"C:\tools".into(),
            files: filesystem::directory(&self.live("bin"))
                .and_then(|held| filesystem::inventory(&held, Path::new("bin")))
                .expect("live files"),
        };
        filesystem::publish(&self.fixture.path("old.json"), &reviewed).expect("old inventory");
        reviewed.source_commit = "b".repeat(40);
        reviewed
            .files
            .retain(|entry| entry.destination == Path::new("bin/keep.txt"));
        filesystem::publish(&self.fixture.path("new.json"), &reviewed).expect("new inventory");
    }

    fn arguments(&self) -> RetireArgs {
        RetireArgs {
            old_inventory: self.fixture.path("old.json"),
            new_inventory: self.fixture.path("new.json"),
            prefix: r"C:\tools".into(),
            destdir: Some(self.fixture.path("live")),
            recovery: self.fixture.path("recovery"),
            report: self.fixture.path("retired.json"),
            destination: Vec::new(),
        }
    }

    fn retire(&self) -> Result<usize> {
        retire(&self.arguments())
    }

    fn report(&self) -> serde_json::Value {
        let bytes = fs::read(self.fixture.path("retired.json")).expect("report");
        serde_json::from_slice(&bytes).expect("report JSON")
    }

    /// The recovery paths of the completed moves.
    fn recovered(&self) -> Vec<PathBuf> {
        let report = self.report();
        let changes = report["changes"].as_array().expect("changes");
        changes
            .iter()
            .map(|change| change["recovery"].as_str().expect("path").into())
            .collect()
    }
}

fn file_identity(path: &Path) -> FileIdentity {
    identity(fs::File::open(path).expect("file").as_handle()).expect("identity")
}

/// ´test:unit:windows-retirement-moves-reviewed-files-with-identity-and-mode´
#[test]
fn windows_retirement_moves_reviewed_files_with_identity_and_mode() {
    let retirement = Retirement::new(
        &[("fixed.txt", b"fixed"), ("old.exe", &program(b"old"))],
        &[("private.txt", b"private"), ("private-fixed.txt", b"both")],
    );
    let live = retirement.live("bin");
    read_only(&live.join("fixed.txt"));
    read_only(&live.join("private-fixed.txt"));
    retirement.take_inventories();
    let names = ["fixed.txt", "old.exe", "private-fixed.txt", "private.txt"];
    let before = names.map(|name| file_identity(&live.join(name)));
    let modes = |folder: &Path| -> Vec<u32> {
        let held = filesystem::directory(folder).expect("folder");
        filesystem::inventory(&held, Path::new(""))
            .expect("files")
            .into_iter()
            .map(|entry| entry.mode)
            .collect()
    };
    assert_eq!(modes(&live), [0o444, 0o644, 0o755, 0o400, 0o600]);

    assert_eq!(retirement.retire(), Ok(4));

    let recovered = retirement.recovered();
    assert_eq!(recovered.len(), 4);
    assert_eq!(
        [0, 1, 2, 3].map(|row| file_identity(&recovered[row])),
        before
    );
    let mut moved = modes(&retirement.fixture.path("recovery"));
    moved.sort_unstable();
    assert_eq!(moved, [0o400, 0o444, 0o600, 0o755]);
    assert_eq!(fs::read_dir(&live).expect("live files").count(), 1);
    assert_eq!(fs::read(live.join("keep.txt")).expect("kept"), b"kept");
    let recovery = Dir::open_root_with(&retirement.fixture.path("recovery"), Access::Traverse)
        .expect("recovery");
    let owner = Principal::current().expect("owner");
    verify_exact(recovery.as_handle(), &AccessPolicy::owner_only(owner)).expect("owner-only rule");
    drop(recovery);

    assert_eq!(retirement.retire(), Ok(0), "the second run changes nothing");
    let report = retirement.report();
    assert_eq!(report["already_retired"].as_array().map(Vec::len), Some(4));
    assert_eq!(report["conflict"], serde_json::Value::Null);
}

/// ´test:unit:windows-retirement-keeps-names-of-the-new-release-in-any-case´
#[test]
fn windows_retirement_keeps_names_of_the_new_release_in_any_case() {
    let retirement = Retirement::new(&[("old.txt", b"old")], &[]);
    let path = retirement.fixture.path("new.json");
    let text = fs::read_to_string(&path).expect("new inventory");
    let respelled = text.replace("keep.txt", "KEEP.txt");
    assert_ne!(respelled, text);
    fs::write(&path, respelled).expect("another spelling");

    let mut arguments = retirement.arguments();
    arguments.destination = vec!["bin/Keep.TXT".into()];
    let refused = retire(&arguments).expect_err("the new release owns the file");
    assert!(refused.contains("new release owns"), "{refused}");
    arguments.destination = vec!["bin/old.txt".into(), "BIN/OLD.txt".into()];
    let refused = retire(&arguments).expect_err("one file twice");
    assert!(refused.contains("duplicate"), "{refused}");

    assert_eq!(retirement.retire(), Ok(1));
    assert!(retirement.live("bin").join("keep.txt").exists());
}

/// ´test:unit:windows-retirement-refuses-a-written-file-before-the-first-move´
#[test]
fn windows_retirement_refuses_a_written_file_before_the_first_move() {
    let retirement = Retirement::new(&[("first.txt", b"one"), ("second.txt", b"two")], &[]);
    let live = retirement.live("bin");
    let writer = fs::File::options()
        .write(true)
        .open(live.join("second.txt"))
        .expect("writer");
    let refused = retirement.retire().expect_err("open writer");
    assert!(refused.contains("another process holds"), "{refused}");
    assert_eq!(retirement.report()["conflict"], refused.as_str());
    assert!(live.join("first.txt").exists(), "nothing was moved");
    drop(writer);
    assert_eq!(retirement.retire(), Ok(2));
}

/// ´test:unit:windows-retirement-refuses-an-unsafe-recovery-directory´
#[test]
fn windows_retirement_refuses_an_unsafe_recovery_directory() {
    let retirement = Retirement::new(&[("old.txt", b"old")], &[]);
    let recovery = retirement.fixture.path("recovery");
    fs::create_dir(&recovery).expect("folder with the rule of its parent");
    let refused = retirement.retire().expect_err("not the owner-only rule");
    assert!(
        refused.contains("exact owner-only access rule"),
        "{refused}"
    );
    fs::remove_dir(&recovery).expect("remove folder");
    link_directory(&retirement.live("bin"), &recovery);
    let refused = retirement.retire().expect_err("a link");
    assert!(refused.contains("is a link"), "{refused}");
    fs::remove_dir(&recovery).expect("remove junction");

    let mut arguments = retirement.arguments();
    arguments.recovery = retirement.live("BIN").join("recovery");
    let refused = retire(&arguments).expect_err("recovery inside the prefix");
    assert!(refused.contains("must be outside"), "{refused}");
    assert!(retirement.live("bin").join("old.txt").exists());
    assert!(!retirement.fixture.path("retired.json").exists());
}

/// ´test:unit:windows-retirement-report-replaces-no-inventory-in-any-spelling´
#[test]
fn windows_retirement_report_replaces_no_inventory_in_any_spelling() {
    let retirement = Retirement::new(&[("old.txt", b"old")], &[]);
    for name in ["old.json", "OLD.json", "New.JSON"] {
        let path = retirement.fixture.path(name);
        let reviewed = fs::read(&path).expect("inventory");
        let mut arguments = retirement.arguments();
        arguments.report = path.clone();
        let refused = retire(&arguments).expect_err("the report would replace an inventory");
        assert!(refused.contains("preserve both reviewed"), "{refused}");
        assert_eq!(fs::read(&path).expect("inventory"), reviewed);
    }
    assert!(!retirement.fixture.path("recovery").exists());
}

/// ´test:unit:windows-retirement-refuses-linked-and-changed-sources´
#[test]
fn windows_retirement_refuses_linked_and_changed_sources() {
    let retirement = Retirement::new(&[("old.txt", b"old")], &[]);
    let old = retirement.live("bin").join("old.txt");
    let second = retirement.fixture.path("second.txt");
    fs::hard_link(&old, &second).expect("second name");
    let refused = retirement.retire().expect_err("a second name");
    assert!(refused.contains("exclusively linked"), "{refused}");
    fs::remove_file(&second).expect("remove second name");
    fs::write(&old, b"new").expect("same length");
    let refused = retirement.retire().expect_err("unreviewed bytes");
    assert!(refused.contains("digest or mode differs"), "{refused}");

    let bin = retirement.live("bin");
    let moved = retirement.fixture.path("moved");
    fs::rename(&bin, &moved).expect("move folder");
    link_directory(&moved, &bin);
    let refused = retirement.retire().expect_err("a linked folder");
    assert!(refused.contains("open destination parent"), "{refused}");
    assert!(moved.join("old.txt").exists());
}

/// The bytes of the command interpreter, which runs until its input ends.
fn interpreter() -> Vec<u8> {
    let system = std::env::var_os("SystemRoot").expect("system folder");
    fs::read(Path::new(&system).join("System32").join("cmd.exe")).expect("interpreter")
}

/// Retire while `tool` runs. The flag says whether it still ran afterwards.
fn retire_while_running(retirement: &Retirement, tool: &Path) -> (Result<usize>, bool) {
    let mut running = std::process::Command::new(tool)
        .args(["/D", "/K"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("running program");
    let outcome = retirement.retire();
    let alive = running.try_wait().expect("program state").is_none();
    drop(running.stdin.take());
    running.wait().expect("ended program");
    (outcome, alive)
}

/// ´test:unit:windows-retirement-leaves-a-writable-running-program-in-place´
#[test]
fn windows_retirement_leaves_a_writable_running_program_in_place() {
    let bytes = interpreter();
    let program: &[(&str, &[u8])] = &[("tool.exe", &bytes)];
    for (files, private) in [(program, &[][..]), (&[][..], program)] {
        let retirement = Retirement::new(files, private);
        let tool = retirement.live("bin").join("tool.exe");
        let (refused, alive) = retire_while_running(&retirement, &tool);
        assert!(alive, "the program ran during the retirement");
        let refused = refused.expect_err("a program in use");
        assert!(refused.contains("exclusive retirement move"), "{refused}");
        assert_eq!(retirement.recovered(), [] as [PathBuf; 0]);
        assert_eq!(fs::read(&tool).expect("program"), bytes);
        assert_eq!(retirement.retire(), Ok(1));
    }
}

/// ´test:unit:windows-retirement-moves-a-read-only-running-program´
#[test]
fn windows_retirement_moves_a_read_only_running_program() {
    let bytes = interpreter();
    let program: &[(&str, &[u8])] = &[("tool.exe", &bytes)];
    for (files, private) in [(program, &[][..]), (&[][..], program)] {
        let retirement = Retirement::new(files, private);
        let tool = retirement.live("bin").join("tool.exe");
        read_only(&tool);
        retirement.take_inventories();
        let before = file_identity(&tool);
        let (moved, alive) = retire_while_running(&retirement, &tool);
        assert_eq!(moved, Ok(1));
        assert!(alive, "the move does not end the program");
        assert!(!tool.exists(), "the old path no longer names the program");
        let recovered = retirement.recovered();
        assert_eq!(recovered.len(), 1);
        assert_eq!(file_identity(&recovered[0]), before);
        assert_eq!(fs::read(&recovered[0]).expect("program"), bytes);
    }
}

/// ´test:unit:retained-set-stages-once-and-verifies-after-source-removal´
#[test]
fn retained_set_stages_once_and_verifies_after_source_removal() {
    let fixture = Fixture::new();
    let report = fixture.stage_set().expect("staged set");
    let wrapper = fixture.path("sets").join(&report.set_identity);
    assert_eq!(fixture.sets(), [report.set_identity.as_str()]);
    let first = directory_identity(&wrapper);

    assert_eq!(fixture.stage_set().expect("second run"), report);
    assert_eq!(
        directory_identity(&wrapper),
        first,
        "the set is not replaced"
    );

    fs::remove_dir_all(fixture.path("stage")).expect("remove source");
    let verified = fixture.verify_set(&report.set_identity).expect("verified");
    assert!(
        verified.contains("files=2 byte_verification=verified"),
        "{verified}"
    );
    let listed = fixture.list();
    assert!(
        listed.contains("published=1 incomplete=0 damaged=0"),
        "{listed}"
    );

    let arguments = RetainedInstallVerifyArgs {
        retained_root: fixture.path("sets"),
        set: report.set_identity,
        inventory_sha256: report.inventory_sha256,
    };
    let observed = retained_install_verify_with(
        &arguments,
        &ProductionPrerequisiteChecker,
        &PrerequisiteContext::current(),
        Duration::from_millis(200),
    );
    assert_eq!(observed.outcome, "verified", "{:?}", observed.cause);
    let context = serde_json::to_value(PrerequisiteContext::current()).expect("context");
    assert_eq!(context["identity_strength"], "owner");
    assert!(context.get("effective_user_id").is_none());
}

/// ´test:unit:retained-objects-carry-the-exact-shared-rule´
#[test]
fn retained_objects_carry_the_exact_shared_rule() {
    let fixture = Fixture::new();
    let report = fixture.stage_set().expect("staged set");
    let rule = AccessPolicy::public_read(
        Principal::current().expect("owner"),
        [
            Principal::system().expect("system"),
            Principal::administrators().expect("administrators"),
        ],
    );
    let wrapper = fixture.path("sets").join(report.set_identity);
    for directory in [
        wrapper.clone(),
        wrapper.join("payload"),
        wrapper.join("payload").join("bin"),
    ] {
        let held = Dir::open_root_with(&directory, Access::Traverse).expect("directory");
        verify_exact(held.as_handle(), &rule).expect("directory rule");
    }
    for file in ["set.json", "inventory.json", "payload/bin/hook.exe"] {
        let file = fs::File::open(wrapper.join(file)).expect("file");
        verify_exact(file.as_handle(), &rule).expect("file rule");
    }
}

/// ´test:unit:retained-root-spelling-does-not-damage-a-set´
#[test]
fn retained_root_spelling_does_not_damage_a_set() {
    let fixture = Fixture::new();
    let report = fixture.stage_set().expect("staged set");
    let given = fixture.path("sets");
    let text = given.to_str().expect("text path");
    for spelling in [
        text.to_ascii_uppercase(),
        text.to_ascii_lowercase(),
        text.replace('\\', "/"),
    ] {
        assert_ne!(spelling, text, "the spellings differ");
        let root = PathBuf::from(&spelling);
        let listed = retained_list(&RetainedListArgs {
            retained_root: root.clone(),
        })
        .expect("listing");
        assert!(listed.contains("published=1"), "{spelling}: {listed}");
        assert!(listed.contains("damaged=0"), "{spelling}: {listed}");
        retained_verify(&RetainedVerifyArgs {
            retained_root: root.clone(),
            set: report.set_identity.clone(),
        })
        .expect(&spelling);
        let observed = retained_install_verify_with(
            &RetainedInstallVerifyArgs {
                retained_root: root.clone(),
                set: report.set_identity.clone(),
                inventory_sha256: report.inventory_sha256.clone(),
            },
            &ProductionPrerequisiteChecker,
            &PrerequisiteContext::current(),
            Duration::from_millis(200),
        );
        assert_eq!(observed.outcome, "verified", "{:?}", observed.cause);
        let again = fixture.stage_into(&root, "bin/hook.exe").expect(&spelling);
        assert_eq!(again, report, "{spelling}");
        assert_eq!(fixture.sets(), [report.set_identity.as_str()]);
    }
}

/// ´test:unit:retained-set-keeps-read-only-and-private-modes´
#[test]
fn retained_set_keeps_read_only_and_private_modes() {
    let fixture = Fixture::new();
    let staged = fixture.staged();
    fs::write(staged.join("fixed.txt"), b"fixed").expect("text");
    read_only(&staged.join("fixed.txt"));
    fs::write(staged.join("fixed.exe"), program(b"fixed")).expect("program");
    read_only(&staged.join("fixed.exe"));
    fixture.add_private("private.txt", b"private");
    fixture.add_private("private.exe", &program(b"private"));
    fixture.take_inventory().expect("inventory");

    let report = fixture.stage_set().expect("staged set");
    fixture.verify_set(&report.set_identity).expect("verified");
    assert_eq!(fixture.stage_set().expect("second run"), report);

    let payload = fixture
        .path("sets")
        .join(&report.set_identity)
        .join("payload");
    let held = filesystem::directory(&payload).expect("payload");
    let copied = filesystem::inventory(&held, Path::new("")).expect("copied inventory");
    assert_eq!(copied, fixture.rows().expect("source inventory"));
    for (name, mode) in [
        ("fixed.exe", 0o555),
        ("fixed.txt", 0o444),
        ("private.exe", 0o700),
        ("private.txt", 0o600),
    ] {
        let entry = copied
            .iter()
            .find(|entry| entry.destination == Path::new(name))
            .expect(name);
        assert_eq!(entry.mode, mode, "{name}");
    }
}

/// ´test:unit:source-directory-opened-to-others-after-review-is-refused´
#[test]
fn source_directory_opened_to_others_after_review_is_refused() {
    let fixture = Fixture::new();
    let rows = fixture.rows().expect("inventory");
    allow_other_on_directory(&fixture.staged().join("bin"), Rights::Modify);
    let refused = fixture
        .copy(&rows, &"b".repeat(64))
        .expect_err("another account can replace the source");
    assert!(
        refused.contains("directory must be caller-owned and not writable by another"),
        "{refused}"
    );
    assert_eq!(fixture.sets(), [] as [String; 0]);
}

/// ´test:unit:taken-retained-name-is-kept-and-leaves-no-sibling´
#[test]
fn taken_retained_name_is_kept_and_leaves_no_sibling() {
    let fixture = Fixture::new();
    let rows = fixture.rows().expect("inventory");
    let name = "b".repeat(64);
    let taken = fixture.path("sets").join(&name);
    fs::create_dir(&taken).expect("taken name");
    fs::write(taken.join("kept.txt"), b"kept").expect("content");
    let before = directory_identity(&taken);
    let refused = fixture
        .copy(&rows, &name)
        .expect_err("the final name is taken");
    assert!(refused.contains("the final name is taken"), "{refused}");
    assert_eq!(fixture.sets(), [name.as_str()]);
    assert_eq!(directory_identity(&taken), before);
    assert_eq!(fs::read(taken.join("kept.txt")).expect("content"), b"kept");
}

/// ´test:unit:changed-source-leaves-the-retained-root-empty´
#[test]
fn changed_source_leaves_the_retained_root_empty() {
    let fixture = Fixture::new();
    fs::write(fixture.staged().join("notes.txt"), b"other\n").expect("changed bytes");
    let refused = fixture.stage_set().expect_err("changed source");
    assert!(
        refused.contains("differs from reviewed inventory"),
        "{refused}"
    );
    assert_eq!(fixture.sets(), [] as [String; 0]);
}

/// ´test:unit:failed-windows-copy-removes-its-sibling´
#[test]
fn failed_windows_copy_removes_its_sibling() {
    let fixture = Fixture::new();
    let fixed = fixture.staged().join("fixed.txt");
    fs::write(&fixed, b"fixed").expect("text");
    read_only(&fixed);
    let mut rows = fixture.rows().expect("inventory");
    assert_eq!(rows[1].mode, 0o444, "a read-only copy precedes the failure");
    let last = rows.last_mut().expect("last entry");
    assert_eq!(last.destination, Path::new("notes.txt"));
    last.sha256 = "0".repeat(64);
    let refused = fixture
        .copy(&rows, &"b".repeat(64))
        .expect_err("the last digest differs");
    assert!(
        refused.contains("reviewed digest or mode differs"),
        "{refused}"
    );
    assert_eq!(fixture.sets(), [] as [String; 0]);
}

/// ´test:unit:removed-sibling-takes-its-links-and-not-their-targets´
#[test]
fn removed_sibling_takes_its_links_and_not_their_targets() {
    let fixture = Fixture::new();
    let sibling = fixture.path("sets").join(".retained-fixture");
    fs::create_dir_all(sibling.join("payload")).expect("sibling");
    link_directory(&fixture.staged(), &sibling.join("payload").join("linked"));
    let before = fixture.rows().expect("target");
    let guard = fixture.acquire().expect("guard");
    filesystem::remove_tree(guard.root(), ".retained-fixture".as_ref()).expect("removal");
    assert_eq!(fixture.sets(), [] as [String; 0]);
    assert_eq!(fixture.rows().expect("target"), before);
}

/// ´test:unit:damaged-windows-set-is-named-and-kept´
#[test]
fn damaged_windows_set_is_named_and_kept() {
    let fixture = Fixture::new();
    let set = fixture.stage_set().expect("staged set").set_identity;
    let wrapper = fixture.path("sets").join(&set);
    let notes = wrapper.join("payload").join("notes.txt");

    fs::write(&notes, b"other\n").expect("damage payload");
    let refused = fixture.verify_set(&set).expect_err("damaged payload");
    assert!(refused.contains("payload differs"), "{refused}");
    let again = fixture
        .stage_set()
        .expect_err("a damaged set is not reused");
    assert!(
        again.contains("restore it from reviewed evidence"),
        "{again}"
    );
    assert_eq!(fs::read(&notes).expect("payload"), b"other\n");
    fs::write(&notes, b"notes\n").expect("restore payload");
    fixture.verify_set(&set).expect("restored payload");

    fs::write(wrapper.join("extra"), b"").expect("fifth member");
    let listed = fixture.list();
    assert!(listed.contains("exactly four members"), "{listed}");
    assert!(
        listed.contains("published=0 incomplete=0 damaged=1"),
        "{listed}"
    );
}

/// ´test:unit:retained-directory-with-another-rule-is-refused´
#[test]
fn retained_directory_with_another_rule_is_refused() {
    let fixture = Fixture::new();
    let set = fixture.stage_set().expect("staged set").set_identity;
    fixture.verify_set(&set).expect("exact rules");
    let nested = fixture.path("sets").join(&set).join("payload").join("bin");
    allow_other_on_directory(&nested, Rights::Read);
    let refused = fixture.verify_set(&set).expect_err("an additional entry");
    assert!(refused.contains("exact shared access rule"), "{refused}");
}

/// ´test:unit:invocation-of-a-file-that-is-no-program-is-refused´
#[test]
fn invocation_of_a_file_that_is_no_program_is_refused() {
    let fixture = Fixture::new();
    let refused = fixture
        .stage_program("notes.txt")
        .expect_err("a text file is no program");
    assert!(refused.contains("not executable"), "{refused}");
    assert_eq!(fixture.sets(), [] as [String; 0]);
    assert!(!fixture.path("report.json").exists());
}

/// ´test:unit:windows-maintenance-lock-contention-is-bounded´
#[test]
fn windows_maintenance_lock_contention_is_bounded() {
    let fixture = Fixture::new();
    let held = fixture.acquire().expect("first holder");
    let refused = fixture.acquire().err().expect("second holder");
    assert!(refused.contains("timed out"), "{refused}");
    fixture.stage_set().expect_err("staging needs the lock");
    assert_eq!(fixture.sets(), [] as [String; 0]);
    held.release().expect("release");
    fixture
        .acquire()
        .expect("the released lock is free")
        .release()
        .expect("release");
}

/// ´test:unit:maintenance-lock-with-another-rule-is-refused´
#[test]
fn maintenance_lock_with_another_rule_is_refused() {
    let fixture = Fixture::new();
    let lock = fixture.path("sets").join(LOCK_NAME);
    fs::write(&lock, b"").expect("lock with the rule of its folder");
    let refused = fixture.acquire().err().expect("foreign lock file");
    assert!(refused.contains("exact shared access rule"), "{refused}");
    fs::remove_file(&lock).expect("the refusal released the lock");
    fixture.acquire().expect("lock made by the installer");
}

/// ´test:unit:held-guard-keeps-root-and-lock-names´
#[test]
fn held_guard_keeps_root_and_lock_names() {
    let fixture = Fixture::new();
    let sets = fixture.path("sets");
    let moved = fixture.path("moved");
    let guard = fixture.acquire().expect("guard");
    fs::rename(&sets, &moved).expect_err("the held root keeps its name");
    fs::remove_file(sets.join(LOCK_NAME)).expect_err("the held lock keeps its name");
    guard.check_held().expect("both names stand");
    guard.release().expect("release");
    fs::rename(&sets, &moved).expect("a free root can be renamed");
}

/// ´test:unit:guard-refuses-a-root-that-others-can-change´
#[test]
fn guard_refuses_a_root_that_others_can_change() {
    let fixture = Fixture::new();
    let guard = fixture.acquire().expect("guard");
    allow_other_on_directory(&fixture.path("sets"), Rights::Modify);
    guard.check_held().expect_err("the rule changed while held");
    guard.release().expect("release");
    let refused = fixture.acquire().err().expect("unsafe root");
    assert!(refused.contains("not writable by another"), "{refused}");
}

/// ´test:unit:windows-release-failure-keeps-the-primary-cause´
#[test]
fn windows_release_failure_keeps_the_primary_cause() {
    let fixture = Fixture::new();
    let mut guard = fixture.acquire().expect("guard");
    guard.inner.fail_unlock_for_test();
    let refused = guard
        .finish::<()>(Err("primary cause".into()), "fixture phase")
        .expect_err("both failures");
    assert!(refused.starts_with("primary cause; "), "{refused}");
    assert!(refused.contains("guard unlock failed"), "{refused}");
    assert!(refused.contains("fixture phase"), "{refused}");
    fixture
        .acquire()
        .expect("closing the file ended the lock")
        .release()
        .expect("release");
}

/// ´test:unit:custody-report-is-owner-only-and-replaced-whole´
#[test]
fn custody_report_is_owner_only_and_replaced_whole() {
    let fixture = Fixture::new();
    let report = fixture.path("inventory.json");
    let first = fs::read(&report).expect("first report");
    fs::write(fixture.staged().join("notes.txt"), b"other\n").expect("changed bytes");
    fixture.take_inventory().expect("second report");
    assert_ne!(fs::read(&report).expect("second report"), first);
    let owner = Principal::current().expect("owner");
    let file = fs::File::open(&report).expect("report");
    verify_exact(file.as_handle(), &AccessPolicy::owner_only(owner)).expect("owner-only rule");
}

/// ´test:unit:read-only-custody-report-is-kept´
#[test]
fn read_only_custody_report_is_kept() {
    let fixture = Fixture::new();
    let report = fixture.path("inventory.json");
    let first = fs::read(&report).expect("first report");
    read_only(&report);
    fs::write(fixture.staged().join("notes.txt"), b"other\n").expect("changed bytes");
    let refused = fixture.take_inventory().expect_err("read-only report");
    assert!(refused.contains("publish report"), "{refused}");
    assert_eq!(fs::read(&report).expect("report"), first);
    let left = fs::read_dir(fixture.root.path())
        .expect("fixture")
        .filter(|entry| {
            let name = entry.as_ref().expect("entry").file_name();
            name.to_string_lossy().starts_with(".retirement-report-")
        })
        .count();
    assert_eq!(left, 0, "the staged report is removed");
}

/// ´test:unit:held-custody-report-is-replaced-after-its-release´
#[test]
fn held_custody_report_is_replaced_after_its_release() {
    const SHARE_READ: u32 = 1;
    let fixture = Fixture::new();
    let report = fixture.path("inventory.json");
    let first = fs::read(&report).expect("first report");
    let holder = fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .open(&report)
        .expect("holder");
    fs::write(fixture.staged().join("notes.txt"), b"other\n").expect("changed bytes");
    std::thread::scope(|scope| {
        scope.spawn(move || {
            // Longer than the attempts of one publication without the wait.
            std::thread::sleep(Duration::from_secs(3));
            drop(holder);
        });
        fixture.take_inventory().expect("the reader let go");
    });
    assert_ne!(fs::read(&report).expect("second report"), first);
}

fn reference(report: &RetainedSetReport) -> ProgramSetRef {
    ProgramSetRef {
        identity: report.set_identity.clone(),
        inventory_sha256: report.inventory_sha256.clone(),
    }
}

fn hook() -> InvocationIdentity {
    InvocationIdentity {
        program: "bin/hook.exe".into(),
        arguments: vec!["--fixture".into()],
    }
}

/// ´test:unit:windows-admission-pin-holds-the-program-against-change´
#[test]
fn windows_admission_pin_holds_the_program_against_change() {
    let fixture = Fixture::new();
    let reference = reference(&fixture.stage_set().expect("staged set"));
    let sets = fixture.path("sets");
    let payload = sets.join(&reference.identity).join("payload");
    let program = payload.join("bin").join("hook.exe");
    let moved = fixture.path("moved");
    let pinned = pin_retained_set(&sets, &reference).expect("pinned set");
    assert_eq!(pinned.inventory_evidence().reference(), &reference);
    pinned.resolve(&hook()).expect("complete vector");
    pinned.resolve_path("bin/hook.exe").expect("single vector");
    let mut other = hook();
    other.arguments.clear();
    pinned.resolve(&other).expect_err("another vector");

    let (programs, evidence) = pinned.into_parts();
    drop(evidence);
    fs::write(&program, b"replaced").expect_err("a pinned program is not written");
    fs::rename(&program, &moved).expect_err("a pinned program keeps its name");
    fs::remove_file(&program).expect_err("a pinned program is not removed");
    fs::rename(&sets, &moved).expect_err("the folders above a pinned program keep their names");
    fs::read(&program).expect("a pinned program is read");
    drop(programs);
    fs::write(&program, b"replaced").expect("a released program is written");
}

/// ´test:unit:windows-admission-pin-leaves-no-moment-to-exchange-the-program´
#[test]
fn windows_admission_pin_leaves_no_moment_to_exchange_the_program() {
    let fixture = Fixture::new();
    let reference = reference(&fixture.stage_set().expect("staged set"));
    let sets = fixture.path("sets");
    let program = sets
        .join(&reference.identity)
        .join("payload")
        .join("bin")
        .join("hook.exe");
    let moved = fixture.path("moved");
    let mut opened = 0;
    let pinned = pin_retained_set_with(&sets, &reference, |_| {
        opened += 1;
        fs::rename(&program, &moved).expect_err("the first open holds the name");
        fs::write(&program, b"other").expect_err("the first open holds the bytes");
    })
    .expect("the opened program");
    assert_eq!(opened, 1);
    drop(pinned);
    fs::rename(&program, &moved).expect("the pin alone held the name");
}

/// ´test:unit:windows-admission-pin-refuses-changed-or-written-programs´
#[test]
fn windows_admission_pin_refuses_changed_or_written_programs() {
    let fixture = Fixture::new();
    let reference = reference(&fixture.stage_set().expect("staged set"));
    let sets = fixture.path("sets");
    let payload = sets.join(&reference.identity).join("payload");
    let program_path = payload.join("bin").join("hook.exe");
    let writer = fs::File::options()
        .write(true)
        .open(&program_path)
        .expect("writer");
    let refused = pin_retained_set(&sets, &reference).expect_err("open writer");
    assert!(refused.contains("hold retained file"), "{refused}");
    drop(writer);
    fs::write(payload.join("notes.txt"), b"other\n").expect("unrelated data");
    pin_retained_set(&sets, &reference).expect("admission covers the invoked programs");

    // The length and the program image stay the same, so only the digest differs.
    fs::write(&program_path, program(b"two")).expect("other program");
    let refused = pin_retained_set(&sets, &reference).expect_err("other bytes");
    assert!(refused.contains("digest or mode differs"), "{refused}");
}

/// ´test:unit:windows-admission-pin-refuses-wrong-reference-and-rule´
#[test]
fn windows_admission_pin_refuses_wrong_reference_and_rule() {
    let fixture = Fixture::new();
    let good = reference(&fixture.stage_set().expect("staged set"));
    let sets = fixture.path("sets");
    let mut wrong = good.clone();
    wrong.inventory_sha256 = "f".repeat(64);
    let refused = pin_retained_set(&sets, &wrong).expect_err("other digest");
    assert!(refused.contains("differs from the selected"), "{refused}");
    wrong.identity = "f".repeat(64);
    let refused = pin_retained_set(&sets, &wrong).expect_err("absent set");
    assert!(refused.contains("wrapper is absent"), "{refused}");

    let resolver = RetainedSetResolver::new(sets.clone());
    let pins = resolver.pin(&good).expect("selection pins");
    assert_eq!(pins.reference(), &good);
    let folder = sets.join(&good.identity).join("payload").join("bin");
    allow_other_on_directory(&folder, Rights::Read);
    let refused = resolver.pin(&good).expect_err("another rule");
    assert!(refused.contains("exact shared access rule"), "{refused}");
}

/// ´test:unit:windows-selection-adapter-binds-evidence-to-its-acquisition´
#[test]
fn windows_selection_adapter_binds_evidence_to_its_acquisition() {
    let fixture = Fixture::new();
    let reference = reference(&fixture.stage_set().expect("staged set"));
    let context = PrerequisiteContext::current();
    let guard = fixture.acquire().expect("guard");
    let prepared =
        prepare_retained_set(&guard, &reference, &ProductionPrerequisiteChecker, &context)
            .expect("prepared set");
    let (_, format, _, invocations) = prepared
        .view(&guard, &reference)
        .and_then(|view| view.descriptor_parts())
        .expect("evidence under its guard");
    assert_eq!(format, "serial_v1");
    assert_eq!(invocations, [hook()]);
    guard.release().expect("release");

    let mut adapter = RetainedSelectionAdapter::new(fixture.acquire().expect("second guard"));
    assert!(matches!(
        prepared.view(&adapter.guard, &reference),
        Err(PreparedViewFailure::Guard(_))
    ));
    assert!(matches!(
        adapter.verify_set(&reference),
        Err(MaintenanceCause::SetUnavailable(_))
    ));
    adapter
        .prepare(&reference, &ProductionPrerequisiteChecker, &context)
        .expect("evidence of this acquisition");
    assert!(adapter.verify_set(&reference).is_ok());
    InstallationMaintenanceGuard::release(adapter).expect("release");
    fixture.acquire().expect("the lock is free");
}
