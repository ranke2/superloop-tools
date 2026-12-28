//! Negative probes of the separation between a confined worker and everything else.
//!
//! The worker is this test program under the profile of one run, started by the record and
//! the grants of [`plan`] in a real worker tree. Each probe runs twice, each time for a run
//! of its own: once as prepared, where the host has to deny it, and once after the owner
//! opened the probed object to that run, where the same access has to succeed.
//!
//! A profile is an entry in the user's account, so every test here is ignored unless the
//! caller asks for it. The gate of the launcher requires an entered loop and is therefore
//! left out, except for the test that runs inside one.
#![cfg(windows)]

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use run_worker::windows::layout::{
    LaunchEnv, LoopPrincipals, Node, Placement, Principals, Stage, install, layout_plan,
    verify_prepared,
};
use run_worker::windows::plan::{StartPlan, WorkerStart, plan};
use run_worker::windows::store::Place;
use superloop_cli_common::platform::access::{
    AccessEntry, AccessError, AccessPolicy, Reach, Rights, create_dir_with, grant, verify_exact,
};
use superloop_cli_common::platform::confine::{
    ConfinedUnit, ensure_profile, remove_profile, start_confined,
};
use superloop_cli_common::platform::dir::Access;
use superloop_cli_common::platform::identity::{
    Principal, Role, Strength, profile_name, require_entry, strength,
};
use superloop_cli_common::platform::process::{ProcessState, process_identity, windows_directory};
use superloop_cli_common::platform::publish::stage;
use superloop_cli_common::platform::unit::{Stream, Wait};

/// Probes for the worker, as words and paths in turn. A path cannot hold the separator.
const PROBES_ENV: &str = "RUN_WORKER_PROBES";
const SEPARATOR: &str = "|";
/// The area of the loop that the test process entered, and the area of another loop.
const AREA_ENV: &str = "RUN_WORKER_PROBE_AREA";
const OTHER_AREA_ENV: &str = "RUN_WORKER_PROBE_OTHER_AREA";

/// The worker's answers, one line for each probe, in its clone.
const REPORT: &str = "report";
const DENIED: &str = "denied";
const REACHED: &str = "reached";
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;
const PATIENCE: Duration = Duration::from_secs(60);

/// One access of the worker, and what the owner has to open for it.
struct Probe {
    word: &'static str,
    path: PathBuf,
    opening: (PathBuf, Rights),
}

impl Probe {
    fn new(word: &'static str, path: PathBuf, rights: Rights) -> Self {
        Self {
            word,
            opening: (path.clone(), rights),
            path,
        }
    }

    /// An access that needs the right to change the directory of its path.
    fn in_parent(word: &'static str, path: PathBuf) -> Self {
        let parent = path.parent().expect("parent").to_owned();
        Self {
            word,
            path,
            opening: (parent, Rights::Modify),
        }
    }
}

/// A folder with one prepared worker, removed with its content and its profile.
struct Fixture {
    /// Holds the program, the listed file and the log. A confined start opens what it grants
    /// from the drive down, so these lie outside of a loop's area.
    root: PathBuf,
    /// Holds the loop home and the bait: the same folder, or one in an area. There everything
    /// takes its rule from the area, as in a real preparation.
    place: Place,
    placement: Placement,
    principals: Principals,
    run: String,
    profile: String,
}

impl Fixture {
    /// A worker of loop `alpha` in the temporary directory.
    fn temporary() -> Self {
        Self::new(&std::env::temp_dir().into(), "alpha", stand_in("alpha"))
    }

    fn new(parent: &Place, loop_name: &str, common: LoopPrincipals) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let run = format!("rw1.{stamp}");
        let name = format!("run-worker-{run}");
        let root = std::env::temp_dir().join(&name);
        fs::create_dir(&root).expect("fresh fixture");
        let place = parent.below(name);
        if *place != *root {
            fs::create_dir(&place).expect("fresh folder of the area");
        }
        let home = place.below("home");
        private_dir(&home);
        let (placement, principals) = tree(&home, loop_name, &run, 3, common);
        for folder in ["shared", "shared/logins"] {
            private_dir(&home.below(folder));
        }
        private_file(&home.below("shared/logins/session.json"), b"fixture");
        private_file(&root.join("domain.md").into(), b"fixture");
        let image = fs::read(std::env::current_exe().expect("test program")).expect("image");
        private_file(&root.join("worker.exe").into(), &image);
        fs::write(place.join("bait"), "fixture").expect("bait");
        let profile = profile_name(loop_name, Role::Run(&run)).expect("profile name");
        Self {
            root,
            place,
            placement,
            principals,
            run,
            profile,
        }
    }

    fn program(&self) -> PathBuf {
        self.root.join("worker.exe")
    }

    /// The one listed file that the worker reads outside its tree.
    fn listed(&self) -> PathBuf {
        self.root.join("domain.md")
    }

    /// Open one object to this run, as the owner can.
    fn open(&self, (path, rights): &(PathBuf, Rights)) {
        let entry = AccessEntry {
            principal: self.principals.worker.clone(),
            rights: *rights,
            reach: Reach::Object,
        };
        let _standing = if path.is_dir() {
            let directory = self
                .place
                .below(path)
                .open(Access::Manage)
                .expect("managed directory");
            grant(directory.as_handle(), entry)
        } else {
            grant(managed(&self.place.below(path)).as_handle(), entry)
        }
        .expect("opened object");
    }

    /// Start the worker by its own plan, with this program's child test in the place of the
    /// driver call.
    fn start(&self, probes: &[Probe]) -> ConfinedUnit {
        let driver = [text(&self.program())];
        let readable = [self.listed()];
        let system_root = windows_directory().expect("system folder");
        let StartPlan {
            mut record,
            confinement,
        } = plan(&WorkerStart {
            placement: &self.placement,
            run: &self.run,
            driver: &driver,
            readable: &readable,
            tools: &[],
            system_root: &system_root,
            settings: &[],
            model: "model-a",
            effort: "high",
            budget: 60,
            term: "xterm",
            lang: "C.UTF-8",
            open_network: false,
        })
        .expect("plan");
        assert_eq!(confinement.profile, self.profile);
        record.arguments = [
            "windows_worker_probe_child",
            "--exact",
            "--ignored",
            "--nocapture",
        ]
        .map(Into::into)
        .to_vec();
        record
            .environment
            .push((PROBES_ENV.into(), words(probes).into()));
        // A pipe would stay open in a descendant. The file holds the reason of a failure.
        let log = File::create(self.root.join("log")).expect("log");
        record.stdout = Stream::Handle(OwnedHandle::from(log.try_clone().expect("second log")));
        record.stderr = Stream::Handle(OwnedHandle::from(log));
        ensure_profile(&self.profile).expect("profile");
        start_confined(record, &confinement).expect("confined start")
    }

    /// Wait for the first process and read its answers.
    fn answers(&self, worker: &ConfinedUnit) -> Vec<String> {
        let ended = worker.unit.wait(Some(PATIENCE)).expect("wait");
        let log = fs::read(self.root.join("log")).expect("log");
        assert_eq!(ended, Wait::Exited(0), "{}", String::from_utf8_lossy(&log));
        fs::read_to_string(self.placement.clone_dir().join(REPORT))
            .expect("report")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn end(&self, worker: ConfinedUnit) {
        worker.end().expect("ended unit and withdrawn grants");
        remove_profile(&self.profile).expect("removed profile");
    }

    fn run(&self, probes: &[Probe]) -> Vec<String> {
        let worker = self.start(probes);
        let answers = self.answers(&worker);
        self.end(worker);
        answers
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A test that fails leaves its profile. An absent one is no error.
        let _absent = remove_profile(&self.profile);
        let _removed = fs::remove_dir_all(&self.root);
        let _removed = fs::remove_dir_all(&self.place);
    }
}

/// The identities of a loop without the entry service. The workers' shared identity stands
/// in for the loop's.
fn stand_in(loop_name: &str) -> LoopPrincipals {
    LoopPrincipals {
        owner: owner(),
        loop_members: Principal::for_role(loop_name, Role::Workers).expect("derived identity"),
    }
}

/// Prepare the tree of one run, with its settings and a file in its clone.
fn tree(
    home: &Place,
    loop_name: &str,
    run: &str,
    slot: u32,
    common: LoopPrincipals,
) -> (Placement, Principals) {
    let (lane, _stamp) = run.split_once('.').expect("run name");
    let placement = Placement {
        home: home.clone(),
        loop_name: loop_name.to_owned(),
        lane: lane.to_owned(),
        slot,
    };
    let principals = Principals {
        common,
        worker: Principal::for_role(loop_name, Role::Run(run)).expect("derived identity"),
    };
    let prepare = Stage::Prepare {
        brief: String::from("read back\n"),
    };
    install(&placement, &principals, &prepare).expect("prepared tree");
    // The launch rows refuse without a sign-in, so the row is written here by its table entry.
    let launch = Stage::Launch {
        estate: PathBuf::from(r"D:\estate"),
        charter: String::new(),
        claude_hook: PathBuf::from(r"D:\tools\superloop-claude-hook.exe"),
        record: LaunchEnv {
            driver: String::from("claude"),
            model: String::from("model-a"),
            effort: String::from("high"),
            budget: 60,
            started: String::from("2023-11-14T22:13:20Z"),
        },
    };
    let row = layout_plan(&placement, &launch)
        .expect("launch rows")
        .into_iter()
        .find(|row| row.path.ends_with("settings.json"))
        .expect("settings row");
    let Node::File(bytes) = &row.node else {
        panic!("the settings are no file: {row:?}");
    };
    let readers = [
        principals.common.loop_members.clone(),
        principals.worker.clone(),
    ];
    let settings = home.below(&row.path);
    file(
        &settings,
        bytes.as_bytes(),
        &AccessPolicy::public_read(principals.common.owner.clone(), readers),
    );
    if settings.mark().is_some() {
        let reader = AccessEntry {
            principal: principals.worker.clone(),
            rights: Rights::Read,
            reach: Reach::Object,
        };
        let _standing = grant(managed(&settings).as_handle(), reader).expect("reading worker");
    }
    fs::write(placement.clone_dir().join("source.txt"), "fixture").expect("clone content");
    (placement, principals)
}

fn owner() -> Principal {
    Principal::current().expect("own identity")
}

fn parent_and_name(path: &Path) -> (&Path, &std::ffi::OsStr) {
    (
        path.parent().expect("parent"),
        path.file_name().expect("name"),
    )
}

fn private_dir(path: &Place) {
    if path.mark().is_some() {
        return fs::create_dir(path).expect("directory by the rule of the area");
    }
    let (parent, name) = parent_and_name(path);
    let parent = path.below(parent).open(Access::Write).expect("held parent");
    create_dir_with(&parent, name, &AccessPolicy::owner_only(owner())).expect("directory");
}

/// Write a file with this rule, or in an area with the one that the area passes on.
fn file(path: &Place, bytes: &[u8], rule: &AccessPolicy) {
    if path.mark().is_some() {
        return fs::write(path, bytes).expect("file by the rule of the area");
    }
    let (parent, name) = parent_and_name(path);
    let parent = path.below(parent).open(Access::Write).expect("held parent");
    stage(&parent, name, bytes, rule).expect("file");
}

fn private_file(path: &Place, bytes: &[u8]) {
    file(path, bytes, &AccessPolicy::owner_only(owner()));
}

/// Open a file with the right to change its rule.
fn managed(path: &Place) -> File {
    let (parent, name) = parent_and_name(path);
    path.below(parent)
        .open(Access::Traverse)
        .expect("held folder")
        .open_file(Path::new(name), Access::Manage)
        .expect("managed file")
}

fn text(path: &Path) -> String {
    path.to_str().expect("text path").to_owned()
}

fn words(probes: &[Probe]) -> String {
    probes
        .iter()
        .flat_map(|probe| [probe.word.to_owned(), text(&probe.path)])
        .collect::<Vec<_>>()
        .join(SEPARATOR)
}

/// Require that a fresh worker is denied every probe, and that another one passes each of
/// them once its object is open to it. Return the fixture of the denied worker.
fn assert_separated(
    fixture: impl Fn() -> Fixture,
    probes: impl Fn(&Fixture) -> Vec<Probe>,
) -> Fixture {
    let closed = fixture();
    let denied = probes(&closed);
    assert_eq!(
        closed.run(&denied),
        vec![DENIED; denied.len()],
        "{}",
        words(&denied)
    );
    let opened = fixture();
    let reached = probes(&opened);
    for probe in &reached {
        opened.open(&probe.opening);
    }
    assert_eq!(
        opened.run(&reached),
        vec![REACHED; reached.len()],
        "{}",
        words(&reached)
    );
    closed
}

/// Try one access and name its outcome. Only the host's refusal counts as denied, so a
/// missing path or a held file cannot pass for a separation.
fn attempt(word: &str, path: &Path) -> String {
    let outcome = match word {
        "read" => fs::read(path).map(drop),
        "list" => fs::read_dir(path).map(drop),
        "write" => OpenOptions::new().write(true).open(path).map(drop),
        "create" => File::create_new(path).map(drop),
        "replace" => fs::remove_file(path).and_then(|()| File::create_new(path).map(drop)),
        "leave" => return leave_descendant(path),
        "hold" => {
            let held = OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(path)
                .expect("held file");
            std::thread::sleep(PATIENCE * 2);
            drop(held);
            Ok(())
        }
        _ => panic!("unknown probe {word}"),
    };
    match outcome {
        Ok(()) => REACHED.to_owned(),
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED) => DENIED.to_owned(),
        Err(error) => format!("failed: {error}"),
    }
}

/// Start a descendant that holds the file, and return its identifier while it runs.
#[allow(clippy::zombie_processes)] // the descendant is left to the unit
fn leave_descendant(path: &Path) -> String {
    let descendant = Command::new(std::env::current_exe().expect("test program"))
        .args([
            "windows_worker_probe_child",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env(PROBES_ENV, format!("hold{SEPARATOR}{}", text(path)))
        .spawn()
        .expect("descendant");
    while !path.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    descendant.id().to_string()
}

/// Worker side of the tests in this file.
///
/// ´claim:runworker:the-windows-probe-worker-runs-in-a-container-and-reports-each-access´
/// ´test:integration:windows-worker-probe-child´
#[test]
#[ignore = "the other tests of this file start it as their confined worker"]
fn windows_worker_probe_child() {
    let Some(probes) = std::env::var_os(PROBES_ENV) else {
        return;
    };
    assert_eq!(strength().expect("own token"), Strength::Container);
    let probes = probes.into_string().expect("text probes");
    let probes = probes.split(SEPARATOR).collect::<Vec<_>>();
    let answers = probes
        .chunks(2)
        .map(|probe| attempt(probe[0], Path::new(probe[1])) + "\n")
        .collect::<String>();
    fs::write(REPORT, answers).expect("report in the clone");
}

/// The worker reads its brief, its settings and the listed file, and writes its own leaves.
/// The denials of the other tests are therefore no failure of the container itself.
///
/// ´claim:runworker:a-confined-windows-worker-reaches-its-brief-settings-listed-file-and-own-leaves´
/// ´test:integration:windows-confined-worker-reaches-its-own-tree´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_confined_worker_reaches_its_own_tree() {
    let fixture = Fixture::temporary();
    let worker_home = fixture.placement.worker_home();
    let probes = [
        ("read", fixture.placement.lane_dir().join("brief.md")),
        ("read", worker_home.join(".claude").join("settings.json")),
        ("read", fixture.listed()),
        ("list", fixture.placement.clone_dir()),
        ("write", fixture.placement.clone_dir().join("source.txt")),
        ("replace", fixture.placement.clone_dir().join("source.txt")),
        ("create", worker_home.join(".cache").join("tmp").join("new")),
    ]
    .map(|(word, path)| Probe::new(word, path, Rights::Read));
    assert_eq!(fixture.run(&probes), [REACHED; 7]);
}

/// Files of the owner outside the grants stay closed, also the loop's sign-in.
///
/// ´claim:runworker:a-confined-windows-worker-reads-no-owner-file-outside-its-grants´
/// ´test:integration:windows-confined-worker-cannot-read-outside-its-grants´
#[test]
#[ignore = "creates container profiles in the user's account"]
fn windows_confined_worker_cannot_read_outside_its_grants() {
    assert_separated(Fixture::temporary, |fixture| {
        let shared = fixture.placement.home.join("shared");
        vec![
            Probe::new("read", fixture.place.join("bait"), Rights::Read),
            Probe::new("list", shared.join("logins"), Rights::Read),
            Probe::new(
                "read",
                shared.join("logins").join("session.json"),
                Rights::Read,
            ),
        ]
    });
}

/// A sibling lane of the same loop, and a lane of the same name in another loop, stay
/// closed. Their trees carry the rules of a real preparation.
///
/// ´claim:runworker:a-confined-windows-worker-reaches-no-tree-of-another-lane-or-loop´
/// ´test:integration:windows-confined-worker-cannot-reach-another-worker´
#[test]
#[ignore = "creates container profiles in the user's account"]
fn windows_confined_worker_cannot_reach_another_worker() {
    assert_separated(Fixture::temporary, |fixture| {
        let other_home = Place::from(fixture.root.join("beta"));
        private_dir(&other_home);
        let common = fixture.principals.common.clone();
        let (sibling, _) = tree(&fixture.placement.home, "alpha", "rw2.7", 4, common);
        let (foreign, _) = tree(&other_home, "beta", &fixture.run, 3, stand_in("beta"));
        [sibling, foreign]
            .iter()
            .flat_map(|other| {
                let clone = other.clone_dir();
                [
                    Probe::new("list", other.lane_dir(), Rights::Read),
                    Probe::new("read", other.lane_dir().join("brief.md"), Rights::Read),
                    Probe::new("read", clone.join("source.txt"), Rights::Read),
                    Probe::in_parent("create", clone.join("new")),
                ]
            })
            .collect()
    });
}

/// What describes and judges the worker can be neither written nor exchanged by it.
///
/// ´claim:runworker:a-confined-windows-worker-cannot-change-or-exchange-its-brief-or-settings´
/// ´test:integration:windows-confined-worker-cannot-replace-its-brief-or-settings´
#[test]
#[ignore = "creates container profiles in the user's account"]
fn windows_confined_worker_cannot_replace_its_brief_or_settings() {
    let paths = |fixture: &Fixture| {
        let settings = fixture.placement.worker_home().join(".claude");
        [
            fixture.placement.lane_dir().join("brief.md"),
            settings.join("settings.json"),
        ]
    };
    let closed = assert_separated(Fixture::temporary, |fixture| {
        paths(fixture)
            .into_iter()
            .flat_map(|path| {
                [
                    Probe::new("write", path.clone(), Rights::Modify),
                    Probe::in_parent("replace", path),
                ]
            })
            .collect()
    });
    let [brief, settings] = paths(&closed).map(|path| fs::read_to_string(path).expect("content"));
    assert_eq!(brief, "read back\n");
    assert!(settings.contains("PreToolUse"), "{settings}");
    verify_prepared(&closed.placement, &closed.principals).expect("unchanged tree");
}

/// ´claim:runworker:a-confined-windows-worker-creates-nothing-outside-its-own-leaves´
/// ´test:integration:windows-confined-worker-cannot-write-outside-its-leaves´
#[test]
#[ignore = "creates container profiles in the user's account"]
fn windows_confined_worker_cannot_write_outside_its_leaves() {
    assert_separated(Fixture::temporary, |fixture| {
        let placement = &fixture.placement;
        [
            fixture.root.clone(),
            placement.home.to_path_buf(),
            placement.home.join("worker-homes"),
            placement.home.join("runs"),
            placement.lane_dir(),
            placement.worker_home(),
            placement.worker_home().join(".claude"),
        ]
        .map(|folder| Probe::in_parent("create", folder.join("new")))
        .into()
    });
}

/// A descendant outlives the first process and has ended when the end of the unit returns.
/// The unit stops counting it shortly before that, so each round can meet that moment.
///
/// ´claim:runworker:the-end-of-a-confined-windows-worker-ends-its-descendant´
/// ´test:integration:windows-confined-worker-leaves-no-descendant´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_confined_worker_leaves_no_descendant() {
    for _ in 0..20 {
        assert_no_descendant();
    }
}

fn assert_no_descendant() {
    let fixture = Fixture::temporary();
    let path = fixture.placement.clone_dir().join("held");
    let worker = fixture.start(&[Probe::new("leave", path.clone(), Rights::Read)]);
    let answers = fixture.answers(&worker);
    let descendant = answers[0].parse::<u32>().expect("process identifier");
    let ProcessState::Live(stamp) = process_identity(descendant) else {
        panic!("the descendant ended before its unit");
    };
    assert!(!worker.unit.is_empty().expect("process count"));
    assert!(
        worker
            .unit
            .process_ids()
            .expect("processes")
            .contains(&descendant)
    );
    let refused = File::open(&path).expect_err("held file");
    assert_eq!(refused.raw_os_error(), Some(ERROR_SHARING_VIOLATION));

    fixture.end(worker);
    match process_identity(descendant) {
        ProcessState::Live(other) => assert_ne!(other, stamp, "the descendant outlived its unit"),
        ProcessState::Dead => {}
        ProcessState::Unknown(reason) => panic!("{reason}"),
    }
    File::open(&path).expect("released file");
}

/// Both granted files carry one more entry while the unit lives, and none after its end.
///
/// ´claim:runworker:the-end-of-a-confined-windows-worker-withdraws-its-file-grants´
/// ´test:integration:windows-confined-worker-leaves-no-grant´
#[test]
#[ignore = "creates a container profile in the user's account"]
fn windows_confined_worker_leaves_no_grant() {
    let fixture = Fixture::temporary();
    let rule = AccessPolicy::owner_only(owner());
    let granted = || {
        [fixture.program(), fixture.listed()]
            .iter()
            .filter(|path| {
                match verify_exact(managed(&Place::from((*path).clone())).as_handle(), &rule) {
                    Ok(()) => false,
                    Err(AccessError::Mismatch { .. }) => true,
                    Err(error) => panic!("{error}"),
                }
            })
            .count()
    };
    assert_eq!(granted(), 0);
    let worker = fixture.start(&[Probe::new("read", fixture.listed(), Rights::Read)]);
    assert_eq!(fixture.answers(&worker), [REACHED]);
    assert_eq!(granted(), 2);
    fixture.end(worker);
    assert_eq!(granted(), 0);
    verify_prepared(&fixture.placement, &fixture.principals).expect("unchanged tree");
}

/// A worker whose launcher carries the loop's marker gets nothing by it: neither its own
/// loop's area nor that of another loop. Without the entry the test fails and does not pass.
///
/// It needs an entry service that issued the marker to this process. The worker's tree lies in
/// the area, whose folder `open_area` holds; the files that need a grant lie outside of it.
///
/// ´claim:runworker:a-confined-windows-worker-gains-no-access-from-the-loop-marker-of-its-launcher´
/// ´test:integration:windows-confined-worker-gains-nothing-from-the-loop-marker´
#[test]
#[ignore = "runs inside a loop, with RUN_WORKER_PROBE_AREA and RUN_WORKER_PROBE_OTHER_AREA set, and creates container profiles"]
fn windows_confined_worker_gains_nothing_from_the_loop_marker() {
    assert_eq!(
        strength().expect("own token"),
        Strength::Entry,
        "the test process did not enter a loop"
    );
    let area = |name| PathBuf::from(std::env::var_os(name).expect(name));
    let (own, other) = (area(AREA_ENV), area(OTHER_AREA_ENV));
    let loop_name = own.file_name().and_then(|name| name.to_str());
    let loop_name = loop_name.expect("loop name");
    require_entry("the test process", loop_name).expect("entry into the loop");
    let other_name = other.file_name().and_then(|name| name.to_str());
    require_entry("the test process", other_name.expect("loop name"))
        .expect_err("the mark of one loop is none of another");
    let common = LoopPrincipals::derive(loop_name).expect("loop identities");
    let own = Place::area(own.clone(), common.loop_members.clone());

    // The bait takes its rule from the area, which names the loop's marker.
    let closed = assert_separated(
        || Fixture::new(&own, loop_name, common.clone()),
        |fixture| vec![Probe::new("read", fixture.place.join("bait"), Rights::Read)],
    );
    drop(closed);
    // Nobody in this loop can open the other area. The code of the refusal shows that it exists.
    let refused = fs::read_dir(&other)
        .map(drop)
        .map_err(|error: io::Error| error.raw_os_error());
    assert_eq!(refused, Err(Some(ERROR_ACCESS_DENIED)));
    let fixture = Fixture::new(&own, loop_name, common);
    assert_eq!(
        fixture.run(&[Probe::new("list", other, Rights::Read)]),
        [DENIED]
    );
}
