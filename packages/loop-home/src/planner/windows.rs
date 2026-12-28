//! Windows sibling of the entry plans.
//!
//! An entry is one program with exact arguments, a working directory and a
//! complete environment. No shell, mount or account change takes part, so the
//! private folder and the custody folders are named by their own paths.

use std::ffi::{OsStr, OsString};

use std::fs::File;
use std::path::{Path, PathBuf};

use superloop_cli_common::host_priority::MARKER_ENV;
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, owner_and_host};
use superloop_cli_common::platform::process::windows_directory;
use superloop_cli_common::platform::trusted::{RefusedAt, hold_trusted};
use superloop_cli_common::platform::unit::command_line;

use super::{BridgeKind, CommandSpec, IoMode, custody_tier};
use crate::LoopError;
use crate::registry::hold_trusted_file;
use crate::runner::CommandDescriptors;

/// Extensions that a command interpreter in the entry completes.
const EXECUTABLE_EXTENSIONS: &str = ".COM;.EXE;.BAT;.CMD";

/// One entry with everything that its start depends on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPlan {
    /// Exact argv, whose first word is an absolute program path.
    pub command: CommandSpec,
    /// Complete environment. The start takes nothing from the caller's process.
    pub environment: Vec<(OsString, OsString)>,
    /// Absolute working directory.
    pub directory: PathBuf,
}

/// The loop and host values from which an entry's environment is made.
#[derive(Clone, Debug)]
pub struct EntrySource<'a> {
    /// Validated loop name.
    pub name: &'a str,
    /// The loop's durable home, whose `private` folder the entry gets as its home.
    pub loop_home: &'a Path,
    /// The caller's profile folder.
    pub caller_home: &'a Path,
    /// The loop's declared runs root.
    pub runs_root: Option<&'a Path>,
    /// The deployed entry executable, whose folder ends the search path.
    pub executable: &'a Path,
    /// Folders of further programs, in search order after the system folders.
    pub tools: &'a [PathBuf],
    /// The caller's `LANG`, or its default.
    pub lang: &'a str,
    /// Checked marker of the host priority chain.
    pub priority_marker: Option<&'a str>,
}

/// Compose one entry from its complete argv.
///
/// The first word is an absolute path or a bare name that the entered search path
/// resolves to an `.exe` file. The loop's own `.local\bin` comes first there, as it
/// does on Unix; every other folder, and a program found in it, can be replaced by
/// the caller, administrators and the system alone. An absolute path is the
/// caller's own choice, and nobody checks who can replace it.
///
/// Composing creates nothing and refuses with status 2, while a refusal by the start
/// carries no status. Callers compose the plan before they create roots or a report.
///
/// The plan does not show that the custody folders are ready. Before every start the
/// caller checks the folder of `GH_CONFIG_DIR` as the Unix entry does, and refuses
/// with `forge-config-absent`, `forge-config-not-directory` or
/// `forge-config-inaccessible`; a program would otherwise create it without its rule.
///
/// A checked program is held against writing and replacement while the plan or a clone
/// of its command lives, and so until the start has returned.
///
/// # Errors
/// Refuses an empty command, a relative program path, a name that the search path
/// does not hold, an absent program, a batch file, an argument that the start cannot
/// pass, a relative home, and an untrusted search folder or program.
pub fn entry_plan(
    source: &EntrySource<'_>,
    command: &[String],
    directory: &Path,
    io: IoMode,
) -> Result<EntryPlan, LoopError> {
    if !source.caller_home.is_absolute() || !source.loop_home.is_absolute() {
        return Err(LoopError::refusal(
            "entry-home-relative: an entry needs absolute home folders",
        ));
    }
    let system_root = system_root()?;
    let trusted = trusted()?;
    let search = search_folders(source, &system_root, &trusted)?;
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| LoopError::refusal("entry-program-absent: the command is empty"))?;
    let (program, held) = resolve(program, &search, &trusted)?;
    let words = arguments.iter().map(OsString::from).collect::<Vec<_>>();
    command_line(Path::new(&program), &words)
        .map_err(|error| LoopError::refusal(format!("entry-arguments: {}", detail(&error))))?;
    let mut argv = vec![program];
    argv.extend_from_slice(arguments);
    let command = CommandSpec {
        label: String::from("enter"),
        argv,
        io,
        descriptors: CommandDescriptors::holding(held),
    };
    let path = std::env::join_paths(&search)
        .map_err(|error| LoopError::refusal(format!("entry-search-path: {error}")))?;
    Ok(EntryPlan {
        command,
        environment: environment(source, &system_root, path),
        directory: directory.to_owned(),
    })
}

/// Select the command executed by a bridge entry.
///
/// `GnuPG` has no fixed place on this host. The first `gpg.exe` in an absolute
/// folder of `search`, the caller's own search path, is the program; it must be
/// replaceable by the caller, administrators and the system alone, and a later
/// folder is no fallback for one that is not. The returned file holds the program
/// against writing and replacement; the caller keeps it until the start has returned.
///
/// The OpenSSH bridge refuses: which profile folder and key agent the host's client
/// uses in an entry is unmeasured, and the caller's own keys must not serve a loop.
///
/// # Errors
/// Refuses the OpenSSH bridge, an absent program, and one that others can replace.
pub fn bridge_command(
    kind: BridgeKind,
    search: &OsStr,
    arguments: &[String],
) -> Result<(Vec<String>, File), LoopError> {
    let name = match kind {
        BridgeKind::Gpg => "gpg.exe",
        BridgeKind::Ssh => {
            return Err(LoopError::refusal(
                "unmeasured-combination: run-bridge ssh requires a client confined to the loop's keys",
            ));
        }
    };
    let program = std::env::split_paths(search)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(name))
        .find(|program| program.is_file())
        .ok_or_else(|| {
            LoopError::refusal(format!(
                "bridge-program-absent: no absolute folder of PATH holds {name}"
            ))
        })?;
    let held = hold_program(&program, &trusted()?)?;
    let mut command = vec![program_text(program)?];
    command.extend_from_slice(arguments);
    Ok((command, held))
}

/// The entry's search path. The loop writes its own folder, so that one is not
/// checked against the loop.
fn search_folders(
    source: &EntrySource<'_>,
    system_root: &Path,
    trusted: &[Principal],
) -> Result<Vec<PathBuf>, LoopError> {
    let mut checked = vec![system_root.join("System32"), system_root.to_owned()];
    checked.extend_from_slice(source.tools);
    checked.push(
        source
            .executable
            .parent()
            .map(Path::to_owned)
            .unwrap_or_default(),
    );
    for folder in &checked {
        check_folder(folder, trusted)?;
    }
    checked.insert(0, below(source.loop_home, "private/.local/bin"));
    Ok(checked)
}

/// Turn the command's first word into the absolute path that a start needs.
///
/// The first folder of `search` is the loop's own. A program found in a later one is
/// checked itself, because a file can carry a wider rule than its folder, and comes back
/// held; a further folder is no fallback for a refused program.
fn resolve(
    program: &str,
    search: &[PathBuf],
    trusted: &[Principal],
) -> Result<(String, Option<File>), LoopError> {
    let path = Path::new(program);
    if path.is_absolute() {
        if !path.is_file() {
            return Err(LoopError::refusal(format!(
                "entry-program-absent: {program} is no file"
            )));
        }
        if path.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
        }) {
            return Err(LoopError::refusal(format!(
                "entry-program-rejected: {program} needs a command interpreter"
            )));
        }
        return Ok((program.to_owned(), None));
    }
    if path.file_name() != Some(path.as_os_str()) {
        return Err(LoopError::refusal(format!(
            "entry-program-relative: {program} is neither a bare name nor an absolute path"
        )));
    }
    let has_extension = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    let name = if has_extension {
        program.to_owned()
    } else {
        format!("{program}.exe")
    };
    let (place, found) = search
        .iter()
        .map(|folder| folder.join(&name))
        .enumerate()
        .find(|(_, candidate)| candidate.is_file())
        .ok_or_else(|| {
            LoopError::refusal(format!(
                "entry-program-absent: the entry's search path holds no {name}"
            ))
        })?;
    let held = (place > 0)
        .then(|| hold_program(&found, trusted))
        .transpose()?;
    Ok((program_text(found)?, held))
}

fn program_text(program: PathBuf) -> Result<String, LoopError> {
    program.into_os_string().into_string().map_err(|program| {
        LoopError::refusal(format!(
            "name-not-representable: {} is not Unicode text",
            program.display()
        ))
    })
}

/// The complete environment of an entry. The caller's other variables stay out.
///
/// `NoDefaultCurrentDirectoryInExePath` keeps the command interpreter and the host's
/// own search from taking a bare name out of the working directory before `PATH`.
fn environment(
    source: &EntrySource<'_>,
    system_root: &Path,
    path: OsString,
) -> Vec<(OsString, OsString)> {
    let home = below(source.loop_home, "private");
    let cache = below(source.caller_home, ".cache/loops").join(source.name);
    let temporary = below(&cache, "tmp/files");
    let custody = below(&custody_tier(source.caller_home, source.name), "");
    let folders = [
        ("HOME", home.clone()),
        ("USERPROFILE", home.clone()),
        ("TEMP", temporary.clone()),
        ("TMP", temporary.clone()),
        ("TMPDIR", temporary),
        ("XDG_RUNTIME_DIR", home.join(".run")),
        ("XDG_CONFIG_HOME", home.join(".config")),
        ("XDG_CACHE_HOME", cache.join("cache")),
        ("XDG_DATA_HOME", below(&home, ".local/share")),
        ("XDG_STATE_HOME", below(&home, ".local/state")),
        ("GNUPGHOME", custody.join("gpg")),
        ("GH_CONFIG_DIR", custody.join("gh")),
        ("SystemRoot", system_root.to_owned()),
        ("ComSpec", below(system_root, "System32/cmd.exe")),
    ];
    let texts = [
        ("USER", Some(source.name)),
        ("LANG", Some(source.lang)),
        ("PATHEXT", Some(EXECUTABLE_EXTENSIONS)),
        ("NoDefaultCurrentDirectoryInExePath", Some("1")),
        (MARKER_ENV, source.priority_marker),
    ];
    folders
        .into_iter()
        .map(|(name, folder)| (name, folder.into_os_string()))
        .chain(
            texts
                .into_iter()
                .filter_map(|(name, value)| Some((name, OsString::from(value?)))),
        )
        .chain(
            source
                .runs_root
                .map(|root| ("LANE_RUNS_ROOT", root.as_os_str().to_owned())),
        )
        .chain([("PATH", path)])
        .map(|(name, value)| (OsString::from(name), value))
        .collect()
}

/// Join a relative layout path with the host's separator throughout.
fn below(folder: &Path, relative: &str) -> PathBuf {
    folder.join(relative).components().collect()
}

/// The host's own folder as the host names it. The caller's `SystemRoot` has no part in it.
pub fn system_root() -> Result<PathBuf, LoopError> {
    windows_directory()
        .map_err(|error| LoopError::refusal(format!("system-root-absent: {}", detail(&error))))
}

/// Everyone who may replace a program of an entry: the owner, `SYSTEM`, administrators
/// and the installer, which owns the host's files and the root of the system drive.
pub fn trusted() -> Result<Vec<Principal>, LoopError> {
    owner_and_host()
        .and_then(|own| Ok([own.as_slice(), &[Principal::installer()?]].concat()))
        .map_err(|error| LoopError::refusal(format!("host-identity: {}", detail(&error))))
}

#[allow(clippy::needless_pass_by_value)]
fn untrusted(refused: RefusedAt) -> LoopError {
    LoopError::refusal(format!("program-folder-refused: {refused}"))
}

/// Hold a folder after checking it, every folder above it and the drive root.
fn check_folder(folder: &Path, trusted: &[Principal]) -> Result<Dir, LoopError> {
    hold_trusted(folder, trusted, Access::Traverse).map_err(untrusted)
}

fn hold_program(program: &Path, trusted: &[Principal]) -> Result<File, LoopError> {
    let (Some(folder), Some(name)) = (program.parent(), program.file_name()) else {
        return Err(LoopError::refusal(format!(
            "bridge-program-absent: {} names no file",
            program.display()
        )));
    };
    hold_trusted_file(folder, name, trusted).map_err(untrusted)
}

#[cfg(test)]
mod tests {
    use super::{
        EntrySource, bridge_command, check_folder, entry_plan, environment, resolve,
        search_folders, system_root, trusted,
    };
    use crate::driver_launch::tests::{open_to_a_worker, private, with_depositor as shared};
    use crate::{BridgeKind, IoMode, LoopError};
    use std::collections::BTreeSet;
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};
    use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, create_new_with};
    use superloop_cli_common::platform::dir::Dir;
    use superloop_cli_common::platform::identity::Principal;

    /// A folder below the caller's temporary folder with the caller's rule alone.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let name = format!("loop-home-{name}-{}", std::process::id());
            let parent = std::env::temp_dir();
            add_folder(&parent, &name, &private());
            Self(parent.join(name))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    fn add_folder(parent: &Path, name: &str, policy: &AccessPolicy) -> PathBuf {
        let held = Dir::open_root(parent).expect("fixture parent");
        create_dir_with(&held, OsStr::new(name), policy).expect("fixture folder");
        parent.join(name)
    }

    fn add_file(parent: &Path, name: &str) -> PathBuf {
        let held = Dir::open_root(parent).expect("fixture parent");
        create_new_with(&held, OsStr::new(name), &private()).expect("fixture file");
        parent.join(name)
    }

    fn host_trusted() -> Vec<Principal> {
        trusted().expect("trusted")
    }

    fn source<'a>(home: &'a Path, executable: &'a Path) -> EntrySource<'a> {
        EntrySource {
            name: "alpha",
            loop_home: home,
            caller_home: Path::new(r"D:\owner"),
            runs_root: None,
            executable,
            tools: &[],
            lang: "C.UTF-8",
            priority_marker: None,
        }
    }

    fn assert_refused<T: std::fmt::Debug>(result: Result<T, LoopError>, word: &str) {
        let refusal = result.expect_err(word);
        assert_eq!(refusal.status(), 2);
        assert!(refusal.message().starts_with(word), "{refusal}");
    }

    /// ´claim:loophome:windows-entry-environment-holds-exactly-the-declared-variables´
    /// ´test:unit:windows-entry-environment-is-exact-and-complete´
    #[test]
    fn windows_entry_environment_is_exact_and_complete() {
        let mut source = source(
            Path::new(r"D:\owner\.var\loops\alpha"),
            Path::new(r"D:\tools\superloop.exe"),
        );
        let table = |source: &EntrySource<'_>| {
            environment(source, Path::new(r"C:\Windows"), OsString::from(r"D:\bin"))
                .into_iter()
                .map(|(name, value)| format!("{}={}", name.display(), value.display()))
                .collect::<Vec<_>>()
        };
        let base = [
            r"HOME=D:\owner\.var\loops\alpha\private",
            r"USERPROFILE=D:\owner\.var\loops\alpha\private",
            r"TEMP=D:\owner\.cache\loops\alpha\tmp\files",
            r"TMP=D:\owner\.cache\loops\alpha\tmp\files",
            r"TMPDIR=D:\owner\.cache\loops\alpha\tmp\files",
            r"XDG_RUNTIME_DIR=D:\owner\.var\loops\alpha\private\.run",
            r"XDG_CONFIG_HOME=D:\owner\.var\loops\alpha\private\.config",
            r"XDG_CACHE_HOME=D:\owner\.cache\loops\alpha\cache",
            r"XDG_DATA_HOME=D:\owner\.var\loops\alpha\private\.local\share",
            r"XDG_STATE_HOME=D:\owner\.var\loops\alpha\private\.local\state",
            r"GNUPGHOME=D:\owner\.config\loops\alpha\private\gpg",
            r"GH_CONFIG_DIR=D:\owner\.config\loops\alpha\private\gh",
            r"SystemRoot=C:\Windows",
            r"ComSpec=C:\Windows\System32\cmd.exe",
            "USER=alpha",
            "LANG=C.UTF-8",
            "PATHEXT=.COM;.EXE;.BAT;.CMD",
            "NoDefaultCurrentDirectoryInExePath=1",
            r"PATH=D:\bin",
        ];
        assert_eq!(table(&source), base);
        source.runs_root = Some(Path::new(r"E:\runs"));
        source.priority_marker = Some("1:alpha:10");
        let whole = table(&source).into_iter().collect::<BTreeSet<_>>();
        let expected = base
            .into_iter()
            .chain([r"LANE_RUNS_ROOT=E:\runs", "HOST_NICENESS_CHAIN=1:alpha:10"])
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(whole, expected);
    }

    /// ´claim:loophome:windows-entry-plan-resolves-its-program-and-refuses-absent-and-relative-ones´
    /// ´test:unit:windows-entry-plan-resolves-its-program´
    #[test]
    fn windows_entry_plan_resolves_its_program() {
        let system = system_root().expect("system folder").join("System32");
        let executable = system.join("cmd.exe");
        let source = source(Path::new(r"D:\owner\.var\loops\alpha"), &executable);
        let words = ["cmd", "/d", "two words"].map(String::from);
        let plan = entry_plan(&source, &words, &system, IoMode::Capture).expect("plan");
        assert_eq!(Path::new(&plan.command.argv[0]), executable);
        assert_eq!(plan.command.argv[1..], words[1..]);
        assert_eq!(plan.directory, system);
        let path = plan
            .environment
            .iter()
            .find(|(name, _)| name == "PATH")
            .expect("search path");
        assert_eq!(
            std::env::split_paths(&path.1).next(),
            Some(PathBuf::from(
                r"D:\owner\.var\loops\alpha\private\.local\bin"
            ))
        );
        let refusal = |words: &[&str]| {
            let words = words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>();
            entry_plan(&source, &words, &system, IoMode::Capture)
        };
        assert_refused(refusal(&[]), "entry-program-absent: ");
        assert_refused(refusal(&["no-such-program"]), "entry-program-absent: ");
        // The file exists without the completed extension and is no image.
        assert_refused(refusal(&["drivers"]), "entry-program-absent: ");
        for program in [r".\cmd.exe", r"System32\cmd.exe", "C:cmd.exe", ".."] {
            assert_refused(refusal(&[program]), "entry-program-relative: ");
        }
        let absent = system.join("no-such-program.exe");
        assert_refused(
            refusal(&[absent.to_str().expect("path text")]),
            "entry-program-absent: ",
        );
        assert_refused(refusal(&["cmd", "a\0b"]), "entry-arguments: ");
        let mut relative = source.clone();
        relative.loop_home = Path::new(r".var\loops\alpha");
        assert_refused(
            entry_plan(&relative, &words, &system, IoMode::Capture),
            "entry-home-relative: ",
        );
    }

    /// ´claim:loophome:windows-entry-plan-holds-its-checked-program-against-change-while-it-lives´
    /// ´test:unit:windows-entry-plan-holds-its-program´
    #[test]
    fn windows_entry_plan_holds_its_program() {
        let fixture = Fixture::new("held");
        let tools = [add_folder(&fixture.0, "tools", &private())];
        let program = add_file(&tools[0], "tool.exe");
        let system = system_root().expect("system folder").join("System32");
        let executable = system.join("cmd.exe");
        let mut source = source(&fixture.0, &executable);
        source.tools = &tools;
        let words = [String::from("tool")];
        let plan = entry_plan(&source, &words, &system, IoMode::Capture).expect("plan");
        std::fs::write(&program, b"other").expect_err("held against writing");
        std::fs::rename(&program, tools[0].join("moved")).expect_err("held against renaming");
        drop(plan);
        std::fs::write(&program, b"other").expect("released with the plan");
    }

    /// The environment of the test's child names a folder of its own as the system folder.
    ///
    /// ´claim:loophome:windows-system-folder-comes-from-the-host-and-not-from-the-environment´
    /// ´test:unit:windows-system-folder-ignores-the-environment´
    #[test]
    fn windows_system_folder_ignores_the_environment() {
        const EXPECTED: &str = "LOOP_HOME_PLANNER_SYSTEM_FOLDER";
        let found = system_root().expect("system folder");
        if let Some(expected) = std::env::var_os(EXPECTED) {
            assert_eq!(found, PathBuf::from(expected));
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().expect("test program"))
            .args([
                "--exact",
                "planner::windows::tests::windows_system_folder_ignores_the_environment",
            ])
            .env(EXPECTED, &found)
            .env("SystemRoot", std::env::temp_dir())
            .output()
            .expect("child");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("1 passed"),
            "{text}"
        );
    }

    /// The first folder wins, and a batch file never stands in for a program.
    ///
    /// ´claim:loophome:windows-entry-search-takes-the-first-folder-and-never-a-batch-file´
    /// ´test:unit:windows-entry-search-keeps-its-order´
    #[test]
    fn windows_entry_search_keeps_its_order() {
        let fixture = Fixture::new("search");
        let first = add_folder(&fixture.0, "first", &private());
        let second = add_folder(&fixture.0, "second", &private());
        let script = add_file(&first, "tool.cmd");
        let later = add_file(&second, "tool.exe");
        let search = [first.clone(), second];
        let trusted = host_trusted();
        let resolve = |program: &str| resolve(program, &search, &trusted).map(|found| found.0);
        assert_eq!(resolve("tool").map(PathBuf::from), Ok(later));
        assert_refused(resolve("tool.cmd"), "entry-program-absent: ");
        assert_refused(
            resolve(script.to_str().expect("script text")),
            "entry-program-rejected: ",
        );
        let earlier = add_file(&first, "tool.exe");
        assert_eq!(
            resolve("tool.EXE").map(|program| program.to_lowercase()),
            Ok(earlier.display().to_string().to_lowercase())
        );
    }

    /// The loop's own folder comes first and is not checked against the loop.
    ///
    /// ´claim:loophome:windows-entry-refuses-a-foreign-writable-program-outside-the-loops-own-folder´
    /// ´test:unit:windows-entry-refuses-a-program-open-to-others´
    #[test]
    fn windows_entry_refuses_a_program_open_to_others() {
        let fixture = Fixture::new("program");
        let [own, tools, later] =
            ["own", "tools", "later"].map(|name| add_folder(&fixture.0, name, &private()));
        let search = [own.clone(), tools.clone(), later.clone()];
        let trusted = host_trusted();
        add_file(&later, "tool.exe");
        assert!(resolve("tool", &search, &trusted).is_ok());
        add_file(&tools, "tool.exe");
        open_to_a_worker(&tools.join("tool.exe"));
        assert!(check_folder(&tools, &trusted).is_ok());
        assert_refused(
            resolve("tool", &search, &trusted),
            "program-folder-refused: ",
        );
        let program = add_file(&own, "tool.exe");
        open_to_a_worker(&own.join("tool.exe"));
        assert_eq!(
            resolve("tool", &search, &trusted).map(|found| PathBuf::from(found.0)),
            Ok(program)
        );
    }

    /// ´claim:loophome:windows-search-folders-refuse-a-system-folder-below-an-open-parent´
    /// ´test:unit:windows-search-folders-refuse-an-open-system-folder´
    #[test]
    fn windows_search_folders_refuse_an_open_system_folder() {
        let fixture = Fixture::new("system");
        let root = add_folder(&fixture.0, "root", &shared());
        let system = add_folder(&root, "System32", &private());
        let executable = system.join("cmd.exe");
        let source = source(&fixture.0, &executable);
        assert_refused(
            search_folders(&source, &root, &host_trusted()),
            "program-folder-refused: ",
        );
    }

    /// ´claim:loophome:windows-search-folders-refuse-a-foreign-writer-on-the-folder-or-its-parent´
    /// ´test:unit:windows-search-folders-refuse-a-foreign-writer´
    #[test]
    fn windows_search_folders_refuse_a_foreign_writer() {
        let fixture = Fixture::new("folders");
        let trusted = host_trusted();
        let own = add_folder(&fixture.0, "own", &private());
        let open = add_folder(&fixture.0, "open", &shared());
        let nested = add_folder(&open, "nested", &private());
        assert!(check_folder(&own, &trusted).is_ok());
        // The last folder is private itself; its parent decides.
        for folder in [&open, &nested, &own.join("absent"), Path::new("own")] {
            assert_refused(check_folder(folder, &trusted), "program-folder-refused: ");
        }
        let system = system_root().expect("system folder").join("System32");
        let executable = system.join("cmd.exe");
        let home = fixture.0.join("home");
        let mut source = source(&home, &executable);
        let words = [String::from("cmd")];
        let tools = [own, open];
        source.tools = &tools[..1];
        assert!(entry_plan(&source, &words, &system, IoMode::Capture).is_ok());
        source.tools = &tools;
        assert_refused(
            entry_plan(&source, &words, &system, IoMode::Capture),
            "program-folder-refused: ",
        );
    }

    /// ´claim:loophome:windows-bridge-takes-the-first-program-or-refuses-its-folder´
    /// ´test:unit:windows-bridge-takes-the-first-checked-program´
    #[test]
    fn windows_bridge_takes_the_first_checked_program() {
        let fixture = Fixture::new("bridge");
        let own = add_folder(&fixture.0, "own", &private());
        let open = add_folder(&fixture.0, "open", &shared());
        let program = add_file(&own, "gpg.exe");
        add_file(&open, "gpg.exe");
        let arguments = ["--sign", "two words"].map(String::from);
        let bridge = |folders: &[&Path]| {
            let search = std::env::join_paths(folders).expect("search path");
            bridge_command(BridgeKind::Gpg, &search, &arguments)
        };
        let (command, held) =
            bridge(&[Path::new("relative"), &fixture.0, &own, &open]).expect("bridge");
        assert_eq!(Path::new(&command[0]), program);
        std::fs::remove_file(&program).expect_err("held program");
        drop(held);
        assert_eq!(command[1..], arguments);
        assert_refused(bridge(&[&open, &own]), "program-folder-refused: ");
        assert_refused(bridge(&[&fixture.0]), "bridge-program-absent: ");
    }

    /// ´claim:loophome:windows-ssh-bridge-refuses-an-unmeasured-client´
    /// ´test:unit:windows-ssh-bridge-refuses-an-unmeasured-client´
    #[test]
    fn windows_ssh_bridge_refuses_an_unmeasured_client() {
        let search = std::env::var_os("PATH").unwrap_or_default();
        assert_refused(
            bridge_command(BridgeKind::Ssh, &search, &[]),
            "unmeasured-combination: run-bridge ssh requires ",
        );
    }
}
