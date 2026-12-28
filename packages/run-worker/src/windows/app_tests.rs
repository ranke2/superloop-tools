//! The commands against injected effects. The rows, locks and rules are real; the entry,
//! git and the confined start are not.

use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use loop_home::{CommandOutput, CommandSpec, LoopRecord, RunError, load_registry};
use superloop_cli_common::platform::access::{AccessPolicy, create_new_with, verify_inherits_area};
use superloop_cli_common::platform::dir::{Access, Dir, Kind};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::process::{
    ProcessState, process_identity, system_directory, windows_directory,
};
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream, Unit, spawn};

use super::app::{Environment, Host, Monitor, ProcessHost, area_place};
use super::layout::{LoopPrincipals, sign_in_refusal};
use super::plan::{self, WorkerStart};
use super::run_worker_entry;
use super::store::tests::{Fixture, deviations, group, hold, junction, private_dir, stand_in_area};
use super::store::{Place, TableLock, lowest_free_slot, on_object};
use crate::error::WorkerError;
use crate::table::{Row, claim_slot, fill_launch, read_rows};
use crate::watch::lock_child;

const PATIENCE: Duration = Duration::from_secs(60);
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
/// Every step of a preparation, in order.
const STEPS: [&str; 7] = [
    "clone",
    "checkout",
    "config-name",
    "config-email",
    "config-signing",
    "remote-remove",
    "rev-parse",
];

/// Effects with chosen outcomes and a record of the external commands.
struct FakeHost<'a> {
    /// The area that the configured entry program names.
    area: PathBuf,
    /// The area that the question for the loop home names.
    home: PathBuf,
    /// The home as the place in an area, and the mark of its loop.
    place: Option<Place>,
    mark: Principal,
    /// The estate whose lane another caller tries to close during the clone.
    closing: Option<&'a Estate>,
    /// The number of admitted starts.
    admitted: usize,
    commands: Vec<CommandSpec>,
    /// The command that ends with a failure.
    failing: Option<&'static str>,
    /// The status of the entry program.
    entry_status: i32,
    signs_in: bool,
    /// The start is composed for an area that the entry service closed.
    closed: bool,
    /// The number of releases that fail before one succeeds.
    failing_releases: usize,
    released: Vec<String>,
    /// The worker of this host ends at once and leaves descendants in its clone.
    leaves_descendants: bool,
    /// The descendants as they ran before their unit was ended.
    left: Vec<(u32, ProcessState)>,
    /// The worker of this host ends only once this file exists.
    ends_after: PathBuf,
    /// The failure of the next start, which comes before any process.
    start_failure: Option<WorkerError>,
    /// The worker made this file, and a program holds it for this time. Afterwards the
    /// awaited file is created.
    holds: Option<(PathBuf, Duration)>,
}

impl FakeHost<'_> {
    fn new(estate: &Estate) -> Self {
        Self {
            area: estate.loop_home(),
            home: estate.loop_home(),
            place: estate.place.clone(),
            mark: estate.mark.clone(),
            closing: None,
            admitted: 0,
            commands: Vec::new(),
            failing: None,
            entry_status: 0,
            signs_in: true,
            closed: false,
            failing_releases: 0,
            released: Vec::new(),
            leaves_descendants: false,
            left: Vec::new(),
            ends_after: PathBuf::new(),
            start_failure: None,
            holds: None,
        }
    }

    fn labels(&self) -> Vec<&str> {
        self.commands
            .iter()
            .map(|command| command.label.as_str())
            .collect()
    }
}

impl Host for FakeHost<'_> {
    type Start = ();

    fn run(&mut self, command: &CommandSpec) -> Result<CommandOutput, RunError> {
        if command.label == "area-path" {
            assert_eq!(
                command.argv[1..],
                ["area", "path", "alpha", "--strength", "service"]
            );
            return Ok(CommandOutput {
                status: 0,
                stdout: format!("{}\r\n", self.area.display()).into_bytes(),
                stderr: Vec::new(),
                wall: Duration::ZERO,
            });
        }
        self.commands.push(command.clone());
        let failed = self.failing == Some(command.label.as_str());
        if command.label == "clone" {
            let git = Path::new(&command.argv[3]).join(".git");
            fs::create_dir(&git).expect("repository");
            fs::write(git.join("object"), HEAD).expect("object");
            if let Some(estate) = self.closing {
                let mut other = FakeHost::new(estate);
                estate.refused(&mut other, "close", 4, "worker lifetime is busy");
            }
            if self.failing.is_some() {
                junction(&git.join("linked"), &self.area.join("shared"));
                let mut read_only = fs::metadata(git.join("object"))
                    .expect("object")
                    .permissions();
                read_only.set_readonly(true);
                fs::set_permissions(git.join("object"), read_only).expect("read-only object");
            }
        }
        Ok(CommandOutput {
            status: match command.label.as_str() {
                "enter" => self.entry_status,
                _ => i32::from(failed),
            },
            stdout: format!("{HEAD}\r\n").into_bytes(),
            stderr: Vec::new(),
            wall: Duration::ZERO,
        })
    }

    fn enter(&mut self, _command: &str, loop_name: &str) -> Result<LoopPrincipals, WorkerError> {
        assert_eq!(loop_name, "alpha");
        Ok(LoopPrincipals {
            owner: Principal::current().expect("own identity"),
            loop_members: self.mark.clone(),
        })
    }

    /// A test cannot make a folder of `SYSTEM`, so the home is opened from its drive, also
    /// where it stands in for an area.
    fn home(&mut self, selected: &LoopRecord, mark: &Principal) -> Result<Place, WorkerError> {
        assert_eq!(selected.name, "alpha");
        assert_eq!(*mark, self.mark);
        let place = self.place.clone();
        Ok(place.unwrap_or_else(|| self.home.clone().into()))
    }

    fn sign_in(&mut self) -> Result<(), WorkerError> {
        if self.signs_in {
            Ok(())
        } else {
            Err(sign_in_refusal())
        }
    }

    fn admit(&mut self, start: &WorkerStart<'_>) -> Result<(), WorkerError> {
        let mut placement = start.placement.clone();
        if self.closed {
            let mark = Principal::for_role("alpha", Role::Workers).expect("identity");
            placement.home = Place::area(self.home.clone(), mark);
        } else if self.place.is_some() {
            // The refusal of a grant in an area has a test of its own; this start gets past it.
            placement.home = self.home.clone().into();
        }
        plan::plan(&WorkerStart {
            placement: &placement,
            ..start.clone()
        })?;
        self.admitted += 1;
        Ok(())
    }

    /// Run a program that ends with its input, and close that input after the awaited file.
    /// The unit ends by the operation that the end of a confined unit calls.
    fn drive(&mut self, (): (), monitor: Monitor<'_>) -> Result<u32, WorkerError> {
        if let Some(failure) = self.start_failure.take() {
            return Err(failure);
        }
        if self.leaves_descendants {
            let clone = self.area.join("worker-homes").join("rw1").join("clone");
            let mut unit = pings(&clone, "");
            let code = monitor(&mut unit);
            let ids = unit.process_ids().expect("processes");
            self.left = ids
                .into_iter()
                .map(|id| (id, process_identity(id)))
                .collect();
            assert!(unit.end(1, PATIENCE).expect("end"));
            return code;
        }
        let mut unit = started("sort.exe", &[], &std::env::temp_dir());
        let input = unit.stdin.take();
        let awaited = self.ends_after.clone();
        if let Some((path, time)) = self.holds.take() {
            fs::write(&path, "worker\n").expect("file of the worker");
            let (held, released) = (hold(&path), awaited.clone());
            std::thread::spawn(move || {
                std::thread::sleep(time);
                drop(held);
                fs::write(released, "").expect("awaited file");
            });
        }
        let closing = std::thread::spawn(move || {
            let start = Instant::now();
            while !awaited.exists() && start.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(input);
        });
        let code = monitor(&mut unit);
        closing.join().expect("input thread");
        code
    }

    fn release(&mut self, profile: &str) -> Result<(), WorkerError> {
        if self.failing_releases > 0 {
            self.failing_releases -= 1;
            return Err(WorkerError::runtime("the profile stays"));
        }
        self.released.push(profile.to_owned());
        Ok(())
    }
}

/// Start a program of the system folder in a unit of its own.
fn started(program: &str, arguments: &[&str], directory: &Path) -> Unit {
    let system = system_directory().expect("system folder");
    let root = windows_directory().expect("host folder");
    spawn(StartRecord {
        program: system.join(program),
        arguments: arguments.iter().map(OsString::from).collect(),
        environment: vec![
            ("SystemRoot".into(), root.into()),
            ("PATH".into(), system.into()),
        ],
        directory: directory.to_owned(),
        inherited: Vec::new(),
        stdin: Stream::Pipe,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: Priority::Normal,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .expect("start")
}

/// An interpreter that leaves four descendants in the directory and then goes on.
///
/// A process opens its working directory only after its start, so the unit is returned once
/// the interpreter has started descendants and therefore holds the directory.
fn pings(directory: &Path, then: &str) -> Unit {
    let line = "start /b ping.exe -n 600 127.0.0.1 & ".repeat(4) + then;
    let unit = started("cmd.exe", &["/d", "/c", &line], directory);
    let start = Instant::now();
    while unit.process_ids().expect("processes").len() < 4 {
        assert!(start.elapsed() < PATIENCE, "the descendants did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    unit
}

/// A profile with one registered loop, the area of the loop beside it, and everything that
/// its commands read. The place that the registry names lies in the profile and stays empty.
struct Estate {
    fixture: Fixture,
    environment: Environment,
    area: PathBuf,
    /// The area as the place of an area, once its folder passes on such a rule.
    place: Option<Place>,
    /// The workers' shared identity stands in for the loop's, and a group that the test
    /// holds does so in an area, whose objects open to the mark alone.
    mark: Principal,
}

impl Estate {
    fn new(label: &str, boundary: &str) -> Self {
        let fixture = Fixture::new(label);
        let home = fixture.home.clone();
        let area = home.with_file_name("area");
        for directory in ["", "shared", "shared/permissions"] {
            private_dir(&area.join(directory).components().collect::<PathBuf>());
        }
        private_file(&area.join("shared/permissions/domain.md"), "rubric\n");
        for directory in [
            ".config",
            ".config/loops",
            ".config/loops/alpha",
            ".var",
            ".var/loops",
            ".var/loops/alpha",
            "tools",
            "estate",
            "estate/charters",
        ] {
            private_dir(&home.join(directory));
        }
        let registry = format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", boundary = \"{boundary}\", launch = \"alpha\" }}]\n"
        );
        for (file, content) in [
            (".config/loops/registry.toml", registry.as_str()),
            (
                ".config/loops/allocations.toml",
                "[alpha]\nworkers = ['build-1', 'build-2']\n",
            ),
            (
                ".config/loops/alpha/workers.toml",
                "driver_argv = ['D:\\fixture\\driver.exe', '--backend', 'claude']\nbackend_argv = { claude = ['D:\\fixture\\claude.exe'] }\n",
            ),
            ("tools/superloop-entry.exe", ""),
            ("tools/git.exe", ""),
            ("estate/charters/worker.md", "charter\n"),
            ("brief.md", "read back\n"),
        ] {
            private_file(&home.join(file), content);
        }
        let tools = home.join("tools");
        let system = system_directory().expect("system folder");
        Self {
            environment: Environment {
                // The hook setting takes no path with a shell character, which a temporary
                // folder can have.
                claude_hook: system.join("sort.exe"),
                registry: home.join(".config").join("loops").join("registry.toml"),
                caller_home: home,
                entry: Some(tools.join("superloop-entry.exe")),
                git: Some(tools.join("git.exe")),
                program: PathBuf::from(r"D:\fixture\worker-run.exe"),
                system_root: PathBuf::from(r"D:\fixture\system"),
                term: String::from("xterm"),
                lang: String::from("C.UTF-8"),
                now: 1_700_000_000,
            },
            fixture,
            area,
            place: None,
            mark: Principal::for_role("alpha", Role::Workers).expect("identity"),
        }
    }

    /// An estate whose area passes on the rule of an area of the entry service.
    fn in_area(label: &str) -> Self {
        let mut estate = Self::new(label, "entry-service");
        estate.mark = group(&estate.fixture);
        estate.place = Some(stand_in_area(&estate.area, &estate.mark));
        // The set-up of a loop also makes its files by the rule of the area.
        let shared = estate.area.join("shared");
        fs::remove_dir_all(&shared).expect("folder of another rule");
        fs::create_dir_all(shared.join("permissions")).expect("folder of the loop");
        fs::write(shared.join("permissions").join("domain.md"), "rubric\n").expect("rubric");
        estate
    }

    /// The paths in the area that carry another rule than the area passes on.
    fn deviations(&self) -> Vec<String> {
        let mut found = deviations(&self.area, &self.mark)
            .into_iter()
            .map(|path| path.to_str().expect("text path").to_owned())
            .collect::<Vec<_>>();
        found.sort();
        found
    }

    fn loop_home(&self) -> PathBuf {
        self.area.clone()
    }

    /// The place that the registry names for every boundary.
    fn profile_home(&self) -> PathBuf {
        self.fixture.home.join(".var").join("loops").join("alpha")
    }

    fn record(&self) -> LoopRecord {
        load_registry(&self.environment.registry)
            .and_then(|registry| registry.row("alpha", &self.environment.caller_home))
            .expect("registered loop")
    }

    fn lane(&self) -> PathBuf {
        self.loop_home().join("worker-homes").join("rw1")
    }

    fn run_dir(&self) -> PathBuf {
        self.loop_home().join("runs").join("1")
    }

    fn table(&self) -> Place {
        let home = self.place.clone();
        home.unwrap_or_else(|| self.loop_home().into())
            .below(r"runs\table.tsv")
    }

    fn row(&self) -> Row {
        let mut rows = read_rows(&self.table()).expect("table");
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    }

    /// The complete command line of one command for lane `rw1`.
    fn words(&self, command: &str) -> Vec<OsString> {
        let mut words = [command, "alpha", "rw1"].map(OsString::from).to_vec();
        let path = |name: &str| self.fixture.home.join(name).into_os_string();
        match command {
            "prepare" => words.extend([
                "c0ffee".into(),
                "--hub".into(),
                path("hub.git"),
                "--brief".into(),
                path("brief.md"),
            ]),
            "launch" => words.extend([
                "--driver".into(),
                "claude".into(),
                "--estate".into(),
                path("estate"),
                "--budget".into(),
                "1".into(),
            ]),
            _ => {}
        }
        words
    }

    /// Run words as given and return status, output and error text. No command creates
    /// anything in the profile's place of the loop.
    fn run<H: Host>(&self, host: &mut H, words: Vec<OsString>) -> (u8, String, String) {
        let (mut output, mut error) = (Vec::new(), Vec::new());
        let status = run_worker_entry(words, &self.environment, host, &mut output, &mut error);
        let mut left = fs::read_dir(self.profile_home()).expect("listing");
        assert!(left.next().is_none(), "an entry in the profile");
        let text = |bytes| String::from_utf8(bytes).expect("UTF-8 text");
        (status, text(output), text(error))
    }

    /// Run one command as the copy inside the loop.
    fn inside<H: Host>(&self, host: &mut H, command: &str) -> (u8, String, String) {
        let mut words = self.words(command);
        words.insert(0, "_entered".into());
        self.run(host, words)
    }

    fn refused<H: Host>(&self, host: &mut H, command: &str, status: u8, text: &str) {
        let (found, output, error) = self.inside(host, command);
        assert!(error.starts_with("REFUSED "), "{error}");
        assert!(error.contains(text), "{error}");
        assert_eq!((found, output.as_str()), (status, ""), "{error}");
    }

    fn passed<H: Host>(&self, host: &mut H, command: &str) -> String {
        let (status, output, error) = self.inside(host, command);
        assert_eq!((status, error.as_str()), (0, ""), "{command}");
        output
    }

    /// The loop's home holds nothing that a command creates.
    fn assert_untouched(&self) {
        for name in ["runs", "worker-homes"] {
            assert!(!self.loop_home().join(name).exists(), "{name}");
        }
    }
}

fn private_file(path: &Path, content: &str) {
    let parent = Dir::open_root(path.parent().expect("parent")).expect("held parent");
    let rule = AccessPolicy::owner_only(Principal::current().expect("own identity"));
    create_new_with(&parent, path.file_name().expect("name"), &rule)
        .expect("file")
        .write_all(content.as_bytes())
        .expect("content");
}

/// Outside the loop each command becomes one call of the entry program, in the
/// service strength, whose status is passed on.
///
/// ´claim:runworker:a-windows-worker-command-outside-its-loop-is-one-entry-call-that-decides-its-status´
/// ´test:unit:windows-worker-commands-enter-their-loop-through-the-entry-program´
#[test]
fn windows_worker_commands_enter_their_loop_through_the_entry_program() {
    let estate = Estate::new("entry", "entry-service");
    for (command, returned, status, verdict) in [
        ("prepare", 0, 0, "ok"),
        ("launch", 2, 2, "usage"),
        ("launch", 4, 4, "refused"),
        // A code above 255 would pass as a success if only its low byte were kept.
        ("close", 256, 1, "failed"),
        ("close", -1, 1, "failed"),
        ("watch", 42, 42, "stall"),
    ] {
        let mut host = FakeHost::new(&estate);
        host.entry_status = returned;
        let words = estate.words(command);
        let (found, output, error) = estate.run(&mut host, words.clone());
        assert_eq!((found, error.as_str()), (status, ""));
        assert!(
            output.starts_with(&format!("RUN-REPORT exit={status} wall=")),
            "{output}"
        );
        assert!(output.ends_with(&format!(" verdict={verdict}\n")));
        let [entry] = host.commands.as_slice() else {
            panic!("one external command: {:?}", host.labels());
        };
        let program = estate.environment.entry.as_deref().expect("entry program");
        let expected = [
            program.to_str().expect("text"),
            "enter",
            "--strength",
            "service",
            "alpha",
            "--",
            r"D:\fixture\worker-run.exe",
            "_entered",
        ]
        .map(OsString::from)
        .into_iter()
        .chain(words)
        .collect::<Vec<_>>();
        assert_eq!(
            entry.argv.iter().map(OsString::from).collect::<Vec<_>>(),
            expected
        );
        estate.assert_untouched();
    }
}

/// A loop without the service boundary, and an entry program that is absent or has another
/// name, start nothing.
///
/// ´claim:runworker:a-windows-worker-command-without-the-service-boundary-or-installed-entry-starts-nothing´
/// ´test:unit:windows-worker-commands-refuse-a-missing-entry-before-any-start´
#[test]
fn windows_worker_commands_refuse_a_missing_entry_before_any_start() {
    let open = ["owner", "lock"].map(|boundary| {
        (
            Estate::new(&format!("{boundary}-boundary"), boundary),
            boundary,
        )
    });
    let mut host = FakeHost::new(&open[0].0);
    let mut refused = |estate: &Estate, commands: &[&str], text: &str| {
        for command in commands {
            let (status, output, error) = estate.run(&mut host, estate.words(command));
            assert_eq!(status, 2, "{error}");
            assert!(error.contains(text), "{error}");
            assert!(output.ends_with(" verdict=usage\n"), "{output}");
            assert_eq!(host.labels(), [] as [&str; 0]);
        }
        estate.assert_untouched();
    };
    for (estate, boundary) in &open {
        for command in ["prepare", "launch", "close"] {
            let text = format!(
                "identity-strength-insufficient: worker-run {command} requires the boundary entry-service, and loop alpha has {boundary}"
            );
            refused(estate, &[command], &text);
        }
    }
    let mut estate = Estate::new("no-entry", "entry-service");
    let tools = estate.fixture.home.join("tools");
    for (entry, text) in [
        (None, " in RUN_WORKER_ENTRY_BIN"),
        (Some(tools.join("git.exe")), "must name the installed"),
        (
            Some(tools.join("absent").join("superloop-entry.exe")),
            "RUN_WORKER_ENTRY_BIN: ",
        ),
        (
            Some(PathBuf::from("superloop-entry.exe")),
            "is not a plain absolute path",
        ),
    ] {
        estate.environment.entry = entry;
        refused(&estate, &["prepare", "launch", "close", "watch"], text);
    }
    // Without the service boundary no folder is closed to the watch, which enters nothing.
    for (estate, _) in &open {
        let (status, _, error) = estate.run(&mut host, estate.words("watch"));
        assert_eq!(status, 4);
        assert!(error.contains("lane rw1 has no prepared row"), "{error}");
        assert_eq!(host.labels(), [] as [&str; 0]);
    }
}

/// The inner word alone opens nothing: the process must carry the loop's marker.
///
/// ´claim:runworker:a-windows-inner-command-outside-the-loop-refuses-before-any-effect´
/// ´test:unit:windows-inner-commands-refuse-a-process-outside-the-loop´
#[test]
fn windows_inner_commands_refuse_a_process_outside_the_loop() {
    let estate = Estate::new("outside", "entry-service");
    for command in ["prepare", "launch", "close", "watch"] {
        estate.refused(
            &mut ProcessHost,
            command,
            2,
            &format!("identity-strength-insufficient: worker-run {command} "),
        );
        estate.assert_untouched();
    }
}

/// A loop home that the entry service does not protect receives no worker.
///
/// ´claim:runworker:windows-worker-commands-refuse-a-loop-home-outside-the-entry-area´
/// ´test:unit:windows-commands-refuse-a-home-outside-the-entry-area´
#[test]
fn windows_commands_refuse_a_home_outside_the_entry_area() {
    let estate = Estate::new("outside-area", "entry-service");
    // The configured program names a foreign folder or the place in the profile, or the
    // question for the loop home names that place.
    for (area, home) in [
        (PathBuf::from(r"D:\fixture\loops\alpha"), estate.loop_home()),
        (estate.profile_home(), estate.loop_home()),
        (estate.loop_home(), estate.profile_home()),
    ] {
        let mut host = FakeHost::new(&estate);
        (host.area, host.home) = (area, home);
        for command in ["prepare", "launch", "close", "watch"] {
            estate.refused(
                &mut host,
                command,
                2,
                &format!(
                    "identity-strength-insufficient: worker-run {command} requires the loop home"
                ),
            );
        }
        assert_eq!(host.labels(), [] as [&str; 0]);
    }
    estate.assert_untouched();
}

/// The real host opens the stated home as an area, with the mark of the loop, and passes the
/// status of a refusal on. The home of a loop with the boundary `entry-service` is never the
/// place in the profile, whether this machine has an entry program or not.
///
/// ´claim:runworker:the-windows-host-opens-the-stated-loop-home-by-the-way-of-an-area´
/// ´test:unit:windows-host-opens-the-stated-home-as-an-area´
#[test]
fn windows_host_opens_the_stated_home_as_an_area() {
    let mark = Principal::for_role("alpha", Role::Workers).expect("stand-in");
    let area = PathBuf::from(r"D:\areas\alpha");
    let expected = Place::area(area.clone(), mark.clone());
    assert_ne!(expected, Place::from(area.clone()));
    assert_eq!(area_place(Ok(area), &mark), Ok(expected));
    for (failure, status) in [
        ("entry-area: no answer", 1),
        ("identity-strength-insufficient: none", 2),
    ] {
        let refusal = area_place(Err((status, failure.to_owned())), &mark).expect_err("refusal");
        assert_eq!((refusal.status(), refusal.message()), (status, failure));
    }

    // Without the service boundary the home is the place in the profile.
    let owner = Estate::new("host-owner", "owner").record();
    let stated = Place::area(owner.home.clone(), mark.clone());
    assert_eq!(ProcessHost.home(&owner, &mark), Ok(stated));
    let service = Estate::new("host-service", "entry-service").record();
    let answer = ProcessHost.home(&service, &mark);
    assert!(answer.as_ref().map_or(true, |home| **home != *service.home));
}

/// A property that the host lacks keeps status two behind the subject of its refusal.
///
/// ´claim:runworker:an-unrepresentable-windows-name-in-ledger-or-registry-refuses-with-status-two´
/// ´test:unit:windows-worker-commands-keep-the-status-of-a-missing-property´
#[test]
fn windows_worker_commands_keep_the_status_of_a_missing_property() {
    let estate = Estate::new("properties", "entry-service");
    let mut host = FakeHost::new(&estate);
    let ledger = estate.fixture.home.join(".config/loops/allocations.toml");
    fs::write(&ledger, "[alpha]\nworkers = ['nul']\n").expect("ledger");
    estate.refused(
        &mut host,
        "prepare",
        2,
        "allocations: invalid worker for loop alpha: name-not-representable: ",
    );
    let registry = &estate.environment.registry;
    let source = fs::read_to_string(registry).expect("registry");
    fs::write(
        registry,
        source.replace("launch = \"alpha\"", "launch = \"work/a:b\""),
    )
    .expect("registry");
    estate.refused(
        &mut host,
        "prepare",
        2,
        "invalid launch for loop alpha: name-not-representable: ",
    );
    estate.assert_untouched();
}

/// ´claim:runworker:windows-preparation-runs-its-git-steps-in-order-and-records-the-resolved-head´
/// ´test:unit:windows-prepare-clones-in-the-order-of-the-unix-launcher´
#[test]
fn windows_prepare_clones_in_the_order_of_the_unix_launcher() {
    let estate = Estate::new("prepare", "entry-service");
    let mut host = FakeHost::new(&estate);
    let output = estate.passed(&mut host, "prepare");
    let clone = estate.lane().join("clone");
    assert_eq!(
        output,
        format!(
            "PREPARE loop=alpha lane=rw1 slot=1 commit={HEAD} clone={}\n",
            clone.display()
        )
    );
    assert_eq!(host.labels(), STEPS);
    assert_eq!(
        host.commands[1].argv[1..],
        [
            "-C",
            clone.to_str().expect("text"),
            "checkout",
            "--detach",
            "c0ffee"
        ]
    );
    assert_eq!(estate.row().commit, HEAD);
    assert_eq!(
        fs::read_to_string(estate.lane().join("brief.md")).expect("brief"),
        "read back\n"
    );
    estate.refused(&mut host, "prepare", 4, "lane rw1 is already live");
    assert!(clone.join(".git").is_dir());
    estate.refused(&mut host, "watch", 4, "no launch record: ");
}

/// A failure at any step removes the tree, with a link in it but not the link's target, and
/// leaves a row that `close` releases.
///
/// ´claim:runworker:a-failed-windows-preparation-removes-its-tree-and-keeps-a-closable-row´
/// ´test:unit:windows-failed-preparation-keeps-a-closable-row´
#[test]
fn windows_failed_preparation_keeps_a_closable_row() {
    let estate = Estate::new("unwind", "entry-service");
    for (index, step) in STEPS.into_iter().enumerate() {
        let mut host = FakeHost::new(&estate);
        host.failing = Some(step);
        estate.refused(&mut host, "prepare", 1, &format!("{step} exited 1"));
        assert_eq!(host.labels(), STEPS[..=index]);
        assert!(!estate.lane().exists(), "{step}");
        let target = estate.loop_home().join("shared/permissions/domain.md");
        assert!(target.is_file(), "{step}");
        assert_eq!(estate.row().commit, "");
        estate.refused(&mut host, "launch", 4, "worker preparation is incomplete");
        assert!(estate.passed(&mut host, "close").starts_with("CLOSE "));
        assert_eq!(read_rows(&estate.table()).expect("table"), []);
    }
}

/// A preparation refuses a lane that another command holds, and holds its own against a close.
///
/// ´claim:runworker:a-windows-preparation-refuses-a-held-lane-and-refuses-a-close-during-its-clone´
/// ´test:unit:windows-preparation-excludes-other-commands-of-its-lane´
#[test]
fn windows_preparation_excludes_other_commands_of_its_lane() {
    let estate = Estate::new("exclusive", "entry-service");
    let mut host = FakeHost::new(&estate);
    estate.passed(&mut host, "prepare");
    estate.passed(&mut host, "close");
    let held = TableLock::take_lifetime(&estate.table(), "rw1").expect("lifetime");
    estate.refused(&mut host, "prepare", 4, "worker lifetime is busy");
    assert_eq!(read_rows(&estate.table()).expect("table"), []);
    assert!(!estate.lane().exists());
    drop(held);

    host.closing = Some(&estate);
    estate.passed(&mut host, "prepare");
    assert_eq!(estate.row().commit, HEAD);
}

/// A tree without a row is refused, because a failed preparation would remove it.
///
/// ´claim:runworker:windows-preparation-refuses-and-keeps-a-tree-without-a-row´
/// ´test:unit:windows-prepare-keeps-a-tree-of-an-earlier-run´
#[test]
fn windows_prepare_keeps_a_tree_of_an_earlier_run() {
    let estate = Estate::new("kept-tree", "entry-service");
    fs::create_dir_all(estate.lane()).expect("earlier tree");
    fs::write(estate.lane().join("work"), "unsaved").expect("earlier work");
    let mut host = FakeHost::new(&estate);
    estate.refused(&mut host, "prepare", 4, "belongs to an earlier run");
    assert!(estate.lane().join("work").exists());
    assert!(!estate.table().exists());
}

/// What the preparation lacks is refused before a slot is claimed.
///
/// ´claim:runworker:windows-preparation-refuses-missing-inputs-before-a-slot-is-claimed´
/// ´test:unit:windows-prepare-refuses-missing-inputs-before-the-claim´
#[test]
fn windows_prepare_refuses_missing_inputs_before_the_claim() {
    let mut estate = Estate::new("inputs", "entry-service");
    let mut host = FakeHost::new(&estate);
    let git = estate.environment.git.take();
    estate.refused(&mut host, "prepare", 2, "git.exe in RUN_WORKER_GIT_BIN");
    estate.environment.git = git;

    let ledger = estate.fixture.home.join(".config/loops/allocations.toml");
    fs::write(&ledger, "[alpha]\nworkers = ['build-1']\nmailbox = true\n").expect("ledger");
    for command in ["prepare", "launch"] {
        estate.refused(
            &mut host,
            command,
            2,
            &format!("host-unsupported: worker-run {command} requires mail-store"),
        );
    }
    fs::write(&ledger, "[beta]\nworkers = ['build-1']\n").expect("ledger");
    estate.refused(&mut host, "prepare", 4, "allocations: missing worker");
    fs::write(&ledger, "[alpha]\nworkers = ['build-1']\n").expect("ledger");
    fs::remove_file(estate.fixture.home.join("brief.md")).expect("removal");
    estate.refused(&mut host, "prepare", 4, "no brief: ");
    assert_eq!(host.labels(), [] as [&str; 0]);
    estate.assert_untouched();
}

/// The passed budget leaves a notice and a running worker, whose own end decides the status.
///
/// ´claim:runworker:a-passed-windows-budget-leaves-a-notice-and-a-running-worker´
/// ´test:unit:windows-launch-outlives-its-budget-with-a-notice´
#[test]
fn windows_launch_outlives_its_budget_with_a_notice() {
    let estate = Estate::new("budget", "entry-service");
    let mut host = FakeHost::new(&estate);
    estate.refused(&mut host, "launch", 4, "run tree ");
    estate.passed(&mut host, "prepare");

    host.signs_in = false;
    estate.refused(&mut host, "launch", 2, "without its renewal secret");
    assert_eq!(estate.row().started, "", "a refused launch can be repeated");
    host.signs_in = true;
    host.closed = true;
    estate.refused(&mut host, "launch", 2, "a grant below the closed folders");
    assert_eq!(estate.row().started, "", "a refused launch can be repeated");
    assert!(!estate.run_dir().exists());
    host.closed = false;

    let notice = estate.run_dir().join("budget-notice.txt");
    host.ends_after.clone_from(&notice);
    assert_eq!(
        estate.passed(&mut host, "launch"),
        format!(
            "LAUNCH loop=alpha lane=rw1 slot=1 run={} driver=claude started=2023-11-14T22:13:20Z\n",
            estate.run_dir().display()
        )
    );
    let notice = fs::read_to_string(notice).expect("notice");
    assert!(notice.starts_with("lane=rw1\nslot=1\nchild="), "{notice}");
    assert!(
        notice.contains("\nbudget=1\nstate=over-budget\naction=notify\n"),
        "{notice}"
    );
    let child = lock_child(&estate.lane().join("monitor.lock").into()).expect("stamped child");
    assert!(child.is_some());
    assert_eq!(host.admitted, 1);
    estate.refused(&mut host, "launch", 4, "already launched at ");
    assert_eq!(host.admitted, 1, "a decided refusal has no effect");

    // The child is gone and left no report; a report decides before the child does.
    let (status, output, _) = estate.inside(&mut host, "watch");
    assert_eq!(status, 42);
    assert!(
        output.starts_with("WATCH stall loop=alpha lane=rw1 slot=1 "),
        "{output}"
    );
    fs::write(estate.run_dir().join("run-report.txt"), "done\n").expect("report");
    let (status, output, _) = estate.inside(&mut host, "watch");
    assert_eq!(status, 0);
    assert_eq!(output, "WATCH report loop=alpha lane=rw1 slot=1 done\n");
}

/// In an area a lane adds nothing but the entries of its worker, from its preparation to its
/// retired tree. The notice of a passed budget names no worker, although it lies in a folder
/// that the worker writes.
///
/// ´claim:runworker:a-windows-lane-in-an-area-adds-only-the-entries-of-its-worker´
/// ´test:unit:windows-lane-in-an-area-adds-the-entries-of-its-worker-alone´
#[test]
fn windows_lane_in_an_area_adds_the_entries_of_its_worker_alone() {
    let estate = Estate::in_area("area-lane");
    let mut host = FakeHost::new(&estate);
    estate.passed(&mut host, "prepare");
    let lane = [
        "",
        "\\brief.md",
        "\\clone",
        "\\clone\\.git",
        "\\clone\\.git\\object",
        "\\home",
        "\\home\\.cache",
        "\\home\\.cache\\tmp",
        "\\home\\.claude",
        "\\home\\.claude\\projects",
        "\\home\\.claude\\shell-snapshots",
        "\\home\\.claude\\statsig",
        "\\home\\.claude\\todos",
        "\\home\\.config",
        "\\home\\.local",
        "\\home\\.local\\share",
        "\\home\\.local\\state",
        "\\home\\.run",
    ];
    let mut expected = lane.map(|path| format!("worker-homes\\rw1{path}")).to_vec();
    assert_eq!(estate.deviations(), expected);

    let notice = estate.run_dir().join("budget-notice.txt");
    host.ends_after.clone_from(&notice);
    estate.passed(&mut host, "launch");
    let text = fs::read_to_string(&notice).expect("notice");
    assert!(text.starts_with("lane=rw1\nslot=1\nchild="), "{text}");
    let run = Dir::open_root(&estate.run_dir()).expect("run directory");
    let name = Path::new("budget-notice.txt");
    on_object(&run, name, Kind::File, Access::Traverse, |object| {
        verify_inherits_area(object, &estate.mark)
    })
    .expect("notice without the worker");
    drop(run);
    expected.extend(
        [
            "runs\\1",
            "runs\\1\\launch.env",
            "worker-homes\\rw1\\home\\.claude\\CLAUDE.md",
            "worker-homes\\rw1\\home\\.claude\\settings.json",
            "worker-homes\\rw1\\identity.env",
            "worker-homes\\rw1\\monitor.lock",
        ]
        .map(String::from),
    );
    expected.sort();
    assert_eq!(estate.deviations(), expected);

    let run = format!("rw1.{}", estate.row().claimed);
    estate.passed(&mut host, "close");
    assert_eq!(read_rows(&estate.table()), Ok(Vec::new()));
    assert!(!estate.lane().exists());
    let retired = estate.deviations();
    assert_eq!(retired.len(), expected.len());
    assert!(
        retired.iter().all(|path| path.contains(&run)),
        "{retired:?}"
    );

    // A preparation that fails removes its tree by the rights of the mark.
    host.failing = Some("checkout");
    estate.refused(&mut host, "prepare", 1, "checkout exited 1");
    assert!(!estate.lane().exists());
    assert_eq!(estate.deviations(), retired);
}

/// A program that holds the notice's name for a moment delays the notice. One that keeps it
/// leaves the worker's file, and the launch ends with that failure.
///
/// ´claim:runworker:a-windows-budget-notice-outlasts-a-short-hold-and-names-one-that-stays´
/// ´test:unit:windows-budget-notice-waits-for-the-end-of-a-hold´
#[test]
fn windows_budget_notice_waits_for_the_end_of_a_hold() {
    let estate = Estate::new("held-notice", "entry-service");
    let mut host = FakeHost::new(&estate);
    let notice = estate.run_dir().join("budget-notice.txt");
    for (seconds, status, content) in [(4, 0, "lane=rw1\n"), (20, 1, "worker\n")] {
        estate.passed(&mut host, "prepare");
        host.ends_after = estate.fixture.home.join(format!("released-{seconds}"));
        host.holds = Some((notice.clone(), Duration::from_secs(seconds)));
        let (found, output, error) = estate.inside(&mut host, "launch");
        assert_eq!(found, status, "{error}");
        assert!(output.starts_with("LAUNCH "), "{output}");
        assert_eq!(
            error.contains("budget notice: another process holds the object"),
            status == 1,
            "{error}"
        );
        let text = fs::read_to_string(&notice).expect("notice");
        assert!(text.starts_with(content), "{text}");
        estate.passed(&mut host, "close");
    }
}

/// An adapter path that the settings cannot carry, and an unnamed system folder, leave the
/// lane ready for another launch.
///
/// ´claim:runworker:an-unfit-windows-adapter-path-refuses-before-the-launch-is-stamped´
/// ´test:unit:windows-launch-refuses-an-adapter-path-before-its-stamp´
#[test]
fn windows_launch_refuses_an_adapter_path_before_its_stamp() {
    let mut estate = Estate::new("adapter", "entry-service");
    let mut host = FakeHost::new(&estate);
    // The worker of this host ends at once.
    host.ends_after.clone_from(&estate.fixture.home);
    estate.passed(&mut host, "prepare");
    let spaced = estate.fixture.home.join("tools").join("my hook.exe");
    private_file(&spaced, "");
    let plain = std::mem::replace(&mut estate.environment.claude_hook, spaced);
    estate.refused(&mut host, "launch", 2, "every shell reads as one word");
    let system = std::mem::take(&mut estate.environment.system_root);
    estate.refused(&mut host, "launch", 2, "the name of the system folder");
    estate.environment.system_root = system;
    assert_eq!(estate.row().started, "");
    assert_eq!(host.admitted, 0);
    assert!(!estate.run_dir().exists());
    estate.environment.claude_hook = plain;
    estate.passed(&mut host, "launch");
}

/// A held lifetime and a living child both keep the lane open.
///
/// ´claim:runworker:a-windows-close-refuses-while-the-lane-is-held-or-its-stamped-child-lives´
/// ´test:unit:windows-close-refuses-a-living-worker´
#[test]
fn windows_close_refuses_a_living_worker() {
    let estate = Estate::new("living", "entry-service");
    let mut host = FakeHost::new(&estate);
    estate.passed(&mut host, "prepare");
    let held = TableLock::take_lifetime(&estate.table(), "rw1").expect("lifetime");
    estate.refused(&mut host, "close", 4, "worker lifetime is busy");
    estate.refused(&mut host, "launch", 4, "worker lifetime is busy");
    drop(held);

    let own = std::process::id();
    let ProcessState::Live(stamp) = process_identity(own) else {
        panic!("this process is not observed as running");
    };
    let lock = estate.lane().join("monitor.lock");
    fs::write(&lock, format!("{own}\n{own}\n{}\n", stamp.as_raw())).expect("lock");
    estate.refused(&mut host, "close", 4, "is still running");
    assert!(estate.lane().exists());
    assert_eq!(host.released, [] as [String; 0]);

    // A lock that cannot be read does not show that no child runs.
    let unread = fs::File::options()
        .read(true)
        .share_mode(0)
        .open(&lock)
        .expect("held lock");
    estate.refused(&mut host, "close", 1, "monitor lock ");
    drop(unread);
    fs::write(&lock, format!("{own}\n")).expect("lock");
    estate.refused(&mut host, "close", 2, "the creation stamp of the monitored");
    assert!(estate.lane().exists());
    assert_eq!(host.released, [] as [String; 0]);

    // Another process with the same number is no reason to keep the lane.
    fs::write(&lock, format!("{own}\n{own}\n{}\n", stamp.as_raw() - 1)).expect("lock");
    estate.passed(&mut host, "close");
}

/// When a launch returns, no process of its worker's unit is left. Descendants that are
/// ended with their unit leave its count before their end, so each round can meet that moment.
///
/// The injected host ends the unit itself, so this shows what `Unit::end` confirms and not
/// that `ProcessHost` calls it.
///
/// ´claim:runworker:the-end-of-a-windows-unit-confirms-the-end-of-every-descendant´
/// ´test:unit:windows-launch-returns-after-the-end-of-every-descendant´
#[test]
fn windows_launch_returns_after_the_end_of_every_descendant() {
    let estate = Estate::new("descendants", "entry-service");
    let mut host = FakeHost::new(&estate);
    host.leaves_descendants = true;
    for round in 0..20 {
        estate.passed(&mut host, "prepare");
        estate.passed(&mut host, "launch");
        assert!(host.left.len() >= 4, "round {round}: {:?}", host.left);
        for (id, state) in &host.left {
            assert!(matches!(state, ProcessState::Live(_)), "{state:?}");
            assert_ne!(process_identity(*id), *state, "round {round}");
        }
        estate.passed(&mut host, "close");
    }
}

/// Processes that no lock file names hold a directory of the lane for longer than one move
/// tries. The close waits for them, and gives up with its row when they stay.
///
/// ´claim:runworker:a-windows-close-waits-for-holders-of-the-lane-and-keeps-its-row-when-they-stay´
/// ´test:unit:windows-close-outlasts-unnamed-descendants´
#[test]
fn windows_close_outlasts_unnamed_descendants() {
    const HELD: Duration = Duration::from_secs(3);
    let estate = Estate::new("ending", "entry-service");
    let mut host = FakeHost::new(&estate);
    for held in [estate.lane().join("clone"), estate.run_dir()] {
        estate.passed(&mut host, "prepare");
        fs::create_dir(estate.run_dir()).expect("run directory");
        let unit = pings(&held, "ping.exe -n 600 127.0.0.1");
        let ending = std::thread::spawn(move || {
            std::thread::sleep(HELD);
            drop(unit);
        });
        estate.passed(&mut host, "close");
        ending.join().expect("ended descendants");
        assert!(!held.exists());
    }

    estate.passed(&mut host, "prepare");
    let released = host.released.len();
    let unit = pings(&estate.lane().join("clone"), "ping.exe -n 600 127.0.0.1");
    estate.refused(&mut host, "close", 1, "another process holds the object");
    assert!(estate.lane().exists());
    assert_eq!(estate.row().lane, "rw1");
    assert_eq!(host.released.len(), released);
    drop(unit);
    estate.passed(&mut host, "close");
}

/// A writer that outlived its entry, as one that a broker started, is in no unit and in no
/// lock file. While it has a file of the lane open, the close keeps the slot, and the file
/// stays. A writer without an open file is the named limit: the close does not see it.
///
/// ´claim:runworker:a-windows-close-keeps-the-slot-while-a-leftover-writer-has-a-file-open´
/// ´test:unit:windows-close-keeps-the-slot-of-an-open-writer´
#[test]
fn windows_close_keeps_the_slot_of_an_open_writer() {
    let estate = Estate::new("writer", "entry-service");
    let mut host = FakeHost::new(&estate);
    estate.passed(&mut host, "prepare");
    fs::create_dir(estate.run_dir()).expect("run directory");
    let run = format!("rw1.{}", estate.row().claimed);
    // The writers stand outside of the lane, so that only the open file holds it.
    let outside = estate.area.parent().expect("folder of the fixture");
    let writer = |file: &Path| {
        let relative = file.strip_prefix(outside).expect("file of the loop");
        let line = format!("ping.exe -n 600 127.0.0.1 > {}", relative.display());
        let unit = started("cmd.exe", &["/d", "/c", &line], outside);
        let start = Instant::now();
        while !file.exists() {
            assert!(start.elapsed() < PATIENCE, "the writer did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        unit
    };
    for file in [
        estate.lane().join("clone").join("open.txt"),
        estate.run_dir().join("open.txt"),
    ] {
        let unit = writer(&file);
        estate.refused(&mut host, "close", 1, "another process holds the object");
        assert!(file.exists());
        assert_eq!(estate.row().uid, 1);
        assert_eq!(host.released, [] as [String; 0]);
        drop(unit);
    }

    let idle = started("ping.exe", &["-n", "600", "127.0.0.1"], outside);
    estate.passed(&mut host, "close");
    assert!(matches!(
        process_identity(idle.process_id()),
        ProcessState::Live(_)
    ));
    assert_eq!(read_rows(&estate.table()).expect("table"), []);
    for folder in ["worker-homes", "runs"] {
        let kept = estate.loop_home().join(folder).join(&run);
        let file = kept.join(if folder == "runs" {
            "open.txt"
        } else {
            "clone/open.txt"
        });
        assert!(file.is_file(), "{folder}");
    }
}

/// A command that was ended at a step from the row on leaves a lane that one close retires with
/// every file that is there, and a slot that the next preparation takes. The test makes the state that
/// each interruption leaves and kills no launcher.
///
/// ´claim:runworker:a-windows-close-retires-a-lane-that-was-interrupted-after-its-row´
/// ´test:unit:windows-close-retires-an-interrupted-lane´
#[test]
fn windows_close_retires_an_interrupted_lane() {
    let estate = Estate::new("interrupted", "entry-service");
    let mut host = FakeHost::new(&estate);
    // The worker of this host ends at once.
    host.ends_after.clone_from(&estate.fixture.home);
    estate.passed(&mut host, "prepare");
    estate.passed(&mut host, "close");
    let homes = estate.loop_home().join("worker-homes");
    let runs = estate.loop_home().join("runs");
    // The files that are there at the interruption, below the lane and below its run.
    let cases: [(&str, &[&str], &[&str]); 6] = [
        ("claimed", &[], &[]),
        ("cloning", &["clone/part"], &[]),
        ("stamped", &["brief.md"], &[]),
        ("starting", &["monitor.lock"], &["launch.env"]),
        ("running", &["monitor.lock"], &[".budget-notice.next"]),
        ("closing", &["brief.md"], &["launch.env"]),
    ];
    for (step, below_lane, below_run) in cases {
        if matches!(step, "claimed" | "cloning") {
            claim_slot(&estate.table(), "rw1", |taken| lowest_free_slot(1, taken)).expect(step);
        } else {
            estate.passed(&mut host, "prepare");
        }
        let run = format!("rw1.{}", estate.row().claimed);
        match step {
            "cloning" => {
                fs::create_dir_all(estate.lane().join("clone")).expect(step);
                fs::write(estate.lane().join("clone/part"), "").expect(step);
            }
            "stamped" => {
                let started = "2023-11-14T22:13:20Z";
                fill_launch(&estate.table(), "rw1", "claude", started).expect(step);
            }
            "starting" => {
                host.start_failure = Some(WorkerError::runtime("the start failed"));
                let (status, _, error) = estate.inside(&mut host, "launch");
                assert_eq!(status, 1, "{error}");
                let lock = fs::read_to_string(estate.lane().join("monitor.lock")).expect(step);
                assert_eq!(lock, "", "no child is named");
            }
            "running" => {
                estate.passed(&mut host, "launch");
                fs::write(estate.run_dir().join(".budget-notice.next"), "").expect(step);
            }
            "closing" => {
                estate.passed(&mut host, "launch");
                fs::rename(estate.lane(), homes.join(&run)).expect(step);
                fs::write(runs.join(".table.next"), "part").expect(step);
            }
            _ => {}
        }
        estate.refused(&mut host, "prepare", 4, "lane rw1 is already live");
        assert!(estate.passed(&mut host, "close").starts_with("CLOSE "));
        assert_eq!(read_rows(&estate.table()).expect(step), []);
        assert!(!runs.join(".table.next").exists(), "{step}");
        assert!(!estate.lane().exists() && !estate.run_dir().exists());
        for (folder, files) in [(&homes, below_lane), (&runs, below_run)] {
            for file in files {
                assert!(folder.join(&run).join(file).is_file(), "{step}: {file}");
            }
        }
        let released = host.released.last().expect(step);
        assert!(released.ends_with(&run), "{released}");
    }
    estate.passed(&mut host, "prepare");
    assert_eq!(estate.row().uid, 1);
}

/// An interrupted close is repeated to its end, keeps the lane's files under the run's name
/// and frees lane and slot.
///
/// ´claim:runworker:an-interrupted-windows-close-is-repeatable-and-keeps-the-files-of-the-lane´
/// ´test:unit:windows-interrupted-close-is-repeatable´
#[test]
fn windows_interrupted_close_is_repeatable() {
    let estate = Estate::new("close", "entry-service");
    let mut host = FakeHost::new(&estate);
    estate.refused(&mut host, "close", 4, "run tree ");
    estate.passed(&mut host, "prepare");
    let run = format!("rw1.{}", estate.row().claimed);
    fs::create_dir(estate.run_dir()).expect("run directory");
    fs::write(estate.run_dir().join("run-report.txt"), "done\n").expect("report");

    host.failing_releases = usize::MAX;
    estate.refused(&mut host, "close", 1, "the profile stays");
    assert_eq!(estate.row().lane, "rw1");
    assert!(!estate.lane().exists());

    fs::create_dir(estate.lane()).expect("second tree");
    estate.refused(&mut host, "close", 4, "changed-source: ");
    fs::remove_dir(estate.lane()).expect("removal");
    // An ending process can stop the removal of the profile for a moment.
    host.failing_releases = 2;

    assert_eq!(
        estate.passed(&mut host, "close"),
        "CLOSE loop=alpha lane=rw1 slot=1 mail=none slot=released\n"
    );
    assert_eq!(host.released.len(), 1);
    assert_eq!(read_rows(&estate.table()).expect("table"), []);
    let homes = estate.loop_home().join("worker-homes");
    assert!(homes.join(&run).join("clone").is_dir());
    let report = estate.loop_home().join("runs").join(&run);
    assert!(report.join("run-report.txt").is_file());
    estate.refused(&mut host, "close", 4, "lane rw1 has no prepared row");

    estate.passed(&mut host, "prepare");
    assert_eq!(estate.row().uid, 1);
    assert_ne!(format!("rw1.{}", estate.row().claimed), run);
}
