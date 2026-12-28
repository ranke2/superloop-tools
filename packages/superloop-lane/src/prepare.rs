//! Create the tool-owned settings and worker allocation before a first build.

use std::fs;
#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions};
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

use loop_home::registry::LoopRecord;
use serde_json::{Value, json};
#[cfg(windows)]
use superloop_cli_common::platform::access::{apply, create_dir_with};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, Kind, link_count};
#[cfg(windows)]
use superloop_cli_common::platform::identity::Principal;
#[cfg(windows)]
use superloop_cli_common::platform::publish::{self, PublishError};

#[cfg(windows)]
use crate::account::Account;
use crate::error::LaneError;
#[cfg(windows)]
use crate::host_refusal::detail;
#[cfg(unix)]
use crate::install::{install_allocation, lock_loop_config};
#[cfg(windows)]
use crate::pinned::{hold_directory, owner_executable, path_word, private_policy};
use crate::settings::Settings;
#[cfg(windows)]
use crate::signin_home::claude_fs::publish_unchanged;

/// Name of the entry program beside this one.
const ENTRY: &str = if cfg!(windows) {
    "superloop.exe"
} else {
    "superloop"
};

#[cfg(unix)]
static NEXT_PREPARE_TEMP: AtomicU64 = AtomicU64::new(0);
const DEFAULT_RESOURCES: &str = "{ memory_bytes = 2147483648, pids_max = 128, cpu_shares = 512 }";

#[cfg(unix)]
fn verified_driver(entry: &Path) -> Result<std::path::PathBuf, LaneError> {
    let owner = nix::unistd::Uid::effective().as_raw();
    crate::pinned::owner_executable(entry, owner)?;
    let driver = entry
        .parent()
        .ok_or_else(|| LaneError::input("owner-program", "entry program has no parent"))?
        .join("superloop-lane");
    crate::pinned::owner_executable(&driver, owner)?;
    Ok(driver)
}

/// Find the driver beside the entry. The settings hold both paths as text, so a path that
/// has none is refused here and never written in another spelling.
#[cfg(windows)]
fn verified_driver(entry: &Path) -> Result<std::path::PathBuf, LaneError> {
    owner_executable(entry, Account::Owner)?;
    let driver = entry.with_file_name("superloop-lane.exe");
    owner_executable(&driver, Account::Owner)?;
    for program in [entry, &driver] {
        path_word(program, "owner-program")?;
    }
    Ok(driver)
}

/// Exclude other changes to a configuration folder by the lock file in it, because this
/// host locks no folder. A dry run creates no lock file and checks the folder all the same.
#[cfg(windows)]
fn lock_loop_config(
    folder: &Path,
    dry_run: bool,
) -> Result<Option<crate::held::HeldLock>, LaneError> {
    crate::build::tool_folder::lock_configuration(&folder.join("workers.toml"), dry_run)
}

/// Report the loop's workers. The ledger of this host reserves names and no numbers, and
/// a name is the owner's decision, so an absent table is refused and never invented.
#[cfg(windows)]
fn recorded_allocation(home: &Path, loop_name: &str) -> Result<Value, LaneError> {
    use loop_home::allocations::{Allocations, allocations_path};

    let path = allocations_path(home);
    let workers = Allocations::read_or_empty(&path)
        .and_then(|ledger| ledger.require(loop_name).map(|entry| entry.workers.len()))
        .map_err(|error| {
            LaneError::input(
                "allocations",
                format!(
                    "{}; {} names the loop's workers as [{loop_name}] with workers = [\"NAME\"]",
                    error.message(),
                    path.display()
                ),
            )
        })?;
    Ok(json!({"workers": workers, "would_allocate": false, "allocated": false}))
}

#[cfg(unix)]
fn sign_in_metadata(home: &Path, row: &LoopRecord, dry_run: bool) -> Value {
    crate::sign_in::prepare_metadata(home, &row.name, row.uid, dry_run)
}

/// Give a present sign-in folder and its file the rule that lists the owner alone, which
/// every reader of the sign-in requires. No group of this host shares the folder.
///
/// An object that belongs to another account, a link and a file with a second name stay as
/// they are and become findings, because a new rule would vouch for their content.
#[cfg(windows)]
fn sign_in_metadata(home: &Path, row: &LoopRecord, dry_run: bool) -> Value {
    let folder = crate::credential::sign_in_dir(home, &row.name);
    let mut changed = 0_u64;
    let mut entries = Vec::new();
    for (path, kind) in [
        (folder.clone(), Kind::Directory),
        (folder.join("auth.json"), Kind::File),
    ] {
        if fs::symlink_metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        let state = private_sign_in(&path, kind, dry_run);
        changed += u64::from(matches!(state, Ok(SignIn::Restored)));
        entries.push(json!({
            "path": path,
            "access": "owner-only",
            "complete": matches!(state, Ok(SignIn::Private | SignIn::Restored)),
            "would_change": matches!(state, Ok(SignIn::Open)),
            "findings": state.err().map(|error| json!({"name": error.kind, "detail": error.detail})).into_iter().collect::<Vec<_>>(),
        }));
    }
    json!({"entries": entries, "changed": changed})
}

/// The rule of a sign-in object after its check.
#[cfg(windows)]
enum SignIn {
    Private,
    Restored,
    /// A dry run found another rule.
    Open,
}

#[cfg(windows)]
fn private_sign_in(path: &Path, kind: Kind, dry_run: bool) -> Result<SignIn, LaneError> {
    let refusal = |reason: &str| {
        LaneError::input("sign-in-metadata", format!("{}: {reason}", path.display()))
    };
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal("path names no object"));
    };
    let parent = hold_directory(parent, Account::Owner)?;
    let name = Path::new(name);
    let (folder, file);
    let (object, mode) = match kind {
        Kind::Directory => {
            folder = parent
                .open_dir(name, Access::Manage)
                .map_err(|error| refusal(&detail(&error)))?;
            (folder.as_handle(), 0o700)
        }
        Kind::File => {
            file = parent
                .open_file(name, Access::Manage)
                .map_err(|error| refusal(&detail(&error)))?;
            (file.as_handle(), 0o600)
        }
    };
    let owner = Principal::current().map_err(|error| refusal(&detail(&error)))?;
    if Principal::owner_of(object).map_err(|error| refusal(&detail(&error)))? != owner {
        return Err(refusal("the object belongs to another account"));
    }
    if kind == Kind::File && link_count(object).map_err(|error| refusal(&detail(&error)))? != 1 {
        return Err(refusal("file has more than one name"));
    }
    if crate::held::verify_private(object, &owner).is_ok() {
        return Ok(SignIn::Private);
    }
    if dry_run {
        return Ok(SignIn::Open);
    }
    apply(object, &private_policy(Account::Owner, mode)?)
        .map(|()| SignIn::Restored)
        .map_err(|error| refusal(&detail(&error)))
}

fn driver_arguments(driver: &Path) -> Vec<toml::Value> {
    [
        driver.to_string_lossy().into_owned(),
        "driver".into(),
        "start".into(),
        "--backend".into(),
        "codex".into(),
    ]
    .into_iter()
    .map(toml::Value::String)
    .collect()
}

fn seed_existing_settings(
    settings: &Settings,
    fallback_entry: &Path,
) -> Result<(String, Vec<&'static str>), LaneError> {
    let mut parsed: toml::Value = toml::from_str(&settings.source)
        .map_err(|error| LaneError::input("prepare-write", error.to_string()))?;
    let table = parsed
        .as_table_mut()
        .ok_or_else(|| LaneError::input("prepare-write", "settings root is not a table"))?;
    let mut written = Vec::new();
    if settings.driver_bin.is_none() {
        let entry = settings.entry_bin.as_deref().unwrap_or(fallback_entry);
        let driver = verified_driver(entry)?;
        table.insert(
            "driver_argv".into(),
            toml::Value::Array(driver_arguments(&driver)),
        );
        written.push("driver_argv");
    }
    if settings.resources.is_none() {
        let defaults: toml::Value = toml::from_str(&format!("resources = {DEFAULT_RESOURCES}"))
            .map_err(|error| LaneError::input("prepare-write", error.to_string()))?;
        table.insert("resources".into(), defaults["resources"].clone());
        written.push("resources");
    }
    let source = toml::to_string_pretty(&parsed)
        .map_err(|error| LaneError::input("prepare-write", error.to_string()))?;
    Ok((source, written))
}

/// Prepare one loop from a registry row, without overwriting its settings.
///
/// # Errors
///
/// Refuses an unsafe registry, directory, setting, or allocation ledger. Windows also
/// refuses a loop whose workers the ledger does not name.
pub fn run(home: &Path, loop_name: &str, dry_run: bool) -> Result<Value, LaneError> {
    let current = std::env::current_exe()
        .map_err(|error| LaneError::operation("prepare-program", error.to_string()))?;
    let entry = current
        .parent()
        .ok_or_else(|| LaneError::operation("prepare-program", "program has no parent"))?
        .join(ENTRY);
    run_with_entry_bin(home, loop_name, dry_run, &entry)
}

pub(crate) fn run_with_entry_bin(
    home: &Path,
    loop_name: &str,
    dry_run: bool,
    entry: &Path,
) -> Result<Value, LaneError> {
    #[cfg(windows)]
    crate::build::tool_folder::require_owner("prepare")?;
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let registry_path =
        loop_home::registry_path(std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(), home);
    let registry = loop_home::load_registry(&registry_path)
        .map_err(|error| LaneError::input("registry-row", error.message()))?;
    let row = registry
        .row(loop_name, home)
        .map_err(|error| LaneError::input("registry-row", error.message()))?;
    let runs_root = registry.runs_root(loop_name).ok_or_else(|| {
        LaneError::input("registry-row", "runs_root is absent from the registry row")
    })?;
    // Before the first change, so that a refused loop stays as it was.
    #[cfg(windows)]
    let allocation = recorded_allocation(home, loop_name)?;
    let root = home.join(".config/loops");
    let _root_lock = lock_loop_config(&root, dry_run)?;
    let directory = root.join(loop_name);
    let settings_path = directory.join("workers.toml");
    let _settings_lock = directory
        .exists()
        .then(|| lock_loop_config(&directory, dry_run))
        .transpose()?;
    let settings_exists = settings_path.exists();
    let mut settings_written = Vec::new();
    if settings_exists {
        let settings = Settings::read(&settings_path)?;
        settings.validate_grant(home, loop_name)?;
        if crate::build::payload::configured(&settings).is_empty() {
            return Err(LaneError::input(
                "missing-setting",
                "no vendor is named in backend_argv or vendor_hosts",
            ));
        }
        let (source, written) = seed_existing_settings(&settings, entry)?;
        settings_written = written;
        if !settings_written.is_empty() && !dry_run {
            write_settings_source(&directory, &settings_path, &source, Some(&settings.source))?;
        }
    } else if directory.exists() {
        let driver = verified_driver(entry)?;
        settings_written.extend([
            "runs_root",
            "entry_bin",
            "driver_argv",
            "resources",
            "vendor_hosts.codex",
        ]);
        if !dry_run {
            write_settings(&directory, &settings_path, runs_root, entry, &driver)?;
        }
    } else {
        let driver = verified_driver(entry)?;
        settings_written.extend([
            "runs_root",
            "entry_bin",
            "driver_argv",
            "resources",
            "vendor_hosts.codex",
        ]);
        if !dry_run {
            let stage = new_directory(&root, loop_name)?;
            let stage_settings = stage.join("workers.toml");
            if let Err(error) = write_settings(&stage, &stage_settings, runs_root, entry, &driver)
                .and_then(|()| publish_directory(&stage, &directory))
            {
                let _removed = fs::remove_dir_all(&stage);
                return Err(error);
            }
        }
    }
    #[cfg(unix)]
    let allocation = install_allocation(home, loop_name, true, dry_run)?;
    let sign_in = sign_in_metadata(home, &row, dry_run);
    let settings_change = !settings_written.is_empty();
    Ok(
        json!({"schema":1,"command":"prepare","loop":loop_name,"dry_run":dry_run,"changed":u64::from(settings_change && !dry_run) + u64::from(allocation["allocated"] == true) + sign_in["changed"].as_u64().unwrap_or(0),"would_write_settings":settings_change && dry_run,"settings_written":if dry_run { Vec::new() } else { settings_written.clone() },"would_seed_settings":if dry_run { settings_written } else { Vec::new() },"settings":settings_path,"allocation":allocation,"sign_in_metadata":sign_in}),
    )
}

#[cfg(unix)]
fn publish_directory(stage: &Path, directory: &Path) -> Result<(), LaneError> {
    fs::rename(stage, directory).map_err(|error| {
        LaneError::input("prepare-write", format!("{}: {error}", directory.display()))
    })
}

/// Give the finished folder its name, which must be free: this host names the folder and
/// its content at once, and a folder that appeared meanwhile stays as it is.
#[cfg(windows)]
fn publish_directory(stage: &Path, directory: &Path) -> Result<(), LaneError> {
    publish_beside(stage, directory, None)
}

/// Rename a finished object to its name in the same folder, which must be free or have the
/// content `earlier`.
///
/// The configuration locks refuse others at once, so nobody waits for this call, and it
/// waits for the end of a hold for the long limit. The settings are also edited without
/// these locks, so [`publish_unchanged`] refuses a change during the wait.
#[cfg(windows)]
fn publish_beside(staged: &Path, path: &Path, earlier: Option<&str>) -> Result<(), LaneError> {
    let (Some(parent), Some(name), Some(staged)) =
        (path.parent(), path.file_name(), staged.file_name())
    else {
        return Err(write_refusal(path, "path names no object"));
    };
    let parent = Dir::open_root_with(parent, Access::Write)
        .map_err(|error| write_refusal(path, &detail(&error)))?;
    publish_unchanged(&parent, staged, name, earlier.map(str::as_bytes)).map_err(|error| {
        let reason = match error {
            PublishError::Changed => "the file changed meanwhile and stays; repeat prepare".into(),
            error => detail(&error),
        };
        write_refusal(path, &reason)
    })
}

#[cfg(windows)]
fn write_refusal(path: &Path, reason: &str) -> LaneError {
    LaneError::input("prepare-write", format!("{}: {reason}", path.display()))
}

#[cfg(unix)]
fn new_directory(root: &Path, loop_name: &str) -> Result<std::path::PathBuf, LaneError> {
    loop {
        let suffix = NEXT_PREPARE_TEMP.fetch_add(1, Ordering::Relaxed);
        let stage = root.join(format!(
            ".prepare-{loop_name}-{}-{suffix}.tmp",
            std::process::id()
        ));
        match DirBuilder::new().mode(0o700).create(&stage) {
            Ok(()) => {
                fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).map_err(
                    |error| {
                        LaneError::input("prepare-write", format!("{}: {error}", stage.display()))
                    },
                )?;
                return Ok(stage);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(LaneError::input(
                    "prepare-write",
                    format!("{}: {error}", stage.display()),
                ));
            }
        }
    }
}

/// Create the folder that later takes the loop's name. It lists the owner alone from its
/// first moment, and no handle on it is left, because the host renames no held folder.
#[cfg(windows)]
fn new_directory(root: &Path, loop_name: &str) -> Result<std::path::PathBuf, LaneError> {
    let name = format!(".prepare-{loop_name}-{}.tmp", crate::build::attempt_id()?);
    let stage = root.join(&name);
    let policy = private_policy(Account::Owner, 0o700)?;
    let held = Dir::open_root_with(root, Access::Write)
        .map_err(|error| write_refusal(&stage, &detail(&error)))?;
    create_dir_with(&held, name.as_ref(), &policy)
        .map_err(|error| write_refusal(&stage, &detail(&error)))?;
    Ok(stage)
}

fn write_settings(
    directory: &Path,
    path: &Path,
    runs_root: &Path,
    entry: &Path,
    driver: &Path,
) -> Result<(), LaneError> {
    let source = format!(
        "runs_root = {}\nentry_bin = {}\ndriver_argv = {}\nresources = {DEFAULT_RESOURCES}\nvendor_hosts = {{ codex = [] }}\n",
        toml::Value::String(runs_root.to_string_lossy().into_owned()),
        toml::Value::String(entry.to_string_lossy().into_owned()),
        toml::Value::Array(driver_arguments(driver))
    );
    write_settings_source(directory, path, &source, None)
}

/// Publish the settings as a whole. The rename takes the name whether or not it is free.
#[cfg(unix)]
fn write_settings_source(
    directory: &Path,
    path: &Path,
    source: &str,
    _earlier: Option<&str>,
) -> Result<(), LaneError> {
    loop {
        let suffix = NEXT_PREPARE_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary = directory.join(format!(".workers-{}-{suffix}.tmp", std::process::id()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary);
        let Ok(mut file) = file else {
            let error = file.expect_err("file creation failed");
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(LaneError::input(
                "prepare-write",
                format!("{}: {error}", temporary.display()),
            ));
        };
        let result = file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| file.write_all(source.as_bytes()))
            .and_then(|()| file.sync_all())
            .and_then(|()| fs::rename(&temporary, path));
        if let Err(error) = result {
            let _removed = fs::remove_file(&temporary);
            return Err(LaneError::input(
                "prepare-write",
                format!("{}: {error}", path.display()),
            ));
        }
        return Ok(());
    }
}

/// Publish the settings as a whole, with the owner's rule from their first moment. They
/// replace a file with the content `earlier` only. Without it they take a free name, so a
/// file that appeared after the caller found none is never replaced. What the settings reader refuses is never written.
#[cfg(windows)]
fn write_settings_source(
    directory: &Path,
    path: &Path,
    source: &str,
    earlier: Option<&str>,
) -> Result<(), LaneError> {
    Settings::from_private_bytes(source.as_bytes().to_vec(), path)?;
    let staged = directory.join(format!(".workers-{}.tmp", crate::build::attempt_id()?));
    let folder = Dir::open_root_with(directory, Access::Write)
        .map_err(|error| write_refusal(path, &detail(&error)))?;
    let policy = private_policy(Account::Owner, 0o600)?;
    let name = staged.file_name().unwrap_or_default();
    publish::stage(&folder, name, source.as_bytes(), &policy)
        .map_err(|error| write_refusal(path, &detail(&error)))?;
    publish_beside(&staged, path, earlier).inspect_err(|_| {
        // Nothing is left to remove when only the last flush failed.
        let _removed = folder.remove(name, Kind::File);
    })
}

#[cfg(all(test, windows))]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use super::{publish_directory, run_with_entry_bin, write_settings, write_settings_source};
    use crate::account::Account;
    use crate::error::LaneError;
    use crate::held::{DRIVEN_HOLD_LIMIT, holds, within_hold_limit};
    use crate::pinned::fixtures::{file, folder, image, junction, private, shared};
    use crate::pinned::{hold_directory, read_private};
    use crate::settings::Settings;
    use crate::signin_home::claude_fs::change_during_a_hold;

    const REGISTRY: &[u8] = b"namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{ name = 'alpha', launch = 'work', boundary = 'owner', runs_root = 'C:\\fixture\\new runs' }]\n";
    const WRITTEN: [&str; 5] = [
        "runs_root",
        "entry_bin",
        "driver_argv",
        "resources",
        "vendor_hosts.codex",
    ];

    /// An owner with a registered loop, its workers and both programs.
    struct Fixture {
        home: tempfile::TempDir,
        loops: PathBuf,
        entry: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let home = tempfile::tempdir().expect("home");
            let loops = folder(
                &folder(home.path(), ".config", &private()),
                "loops",
                &private(),
            );
            file(&loops, "registry.toml", &private(), REGISTRY);
            file(
                &loops,
                "allocations.toml",
                &private(),
                b"[alpha]\nworkers = ['a', 'b']\n",
            );
            let programs = folder(home.path(), "programs", &private());
            let program = image(0x8664, 0x0002);
            file(&programs, "superloop-lane.exe", &private(), &program);
            let entry = file(&programs, "superloop.exe", &private(), &program);
            Self { home, loops, entry }
        }

        fn prepare(&self, dry_run: bool) -> Result<serde_json::Value, LaneError> {
            run_with_entry_bin(self.home.path(), "alpha", dry_run, &self.entry)
        }

        fn settings(&self) -> PathBuf {
            self.loops.join(r"alpha\workers.toml")
        }

        /// Every object below the configuration root; a file with its content.
        fn listing(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
            let mut found = BTreeMap::new();
            let mut folders = vec![self.loops.clone()];
            while let Some(folder) = folders.pop() {
                for entry in std::fs::read_dir(folder).expect("listing") {
                    let path = entry.expect("entry").path();
                    if path.is_dir() {
                        folders.push(path.clone());
                    }
                    found.insert(path.clone(), std::fs::read(path).ok());
                }
            }
            found
        }

        /// Require a refusal by this name that changes nothing but empty lock files.
        fn assert_refused(&self, kind: &str, part: &str) {
            for dry_run in [true, false] {
                let before = self.listing();
                let error = self.prepare(dry_run).expect_err("refused preparation");
                assert_eq!((error.status, error.kind), (2, kind), "{error}");
                assert!(error.detail.contains(part), "{error}");
                let mut after = self.listing();
                after.retain(|path, _| {
                    before.contains_key(path)
                        || dry_run
                        || path.extension().is_none_or(|kind| kind != "lock")
                });
                assert_eq!(after, before, "{error}");
            }
        }
    }

    /// ´test:unit:windows-prepare-previews-writes-once-and-repeats-without-a-change´
    #[test]
    fn windows_prepare_previews_writes_once_and_repeats_without_a_change() {
        let fixture = Fixture::new();
        let before = fixture.listing();
        let preview = fixture.prepare(true).expect("preview");
        assert_eq!(preview["changed"], 0);
        assert_eq!(preview["would_seed_settings"], serde_json::json!(WRITTEN));
        assert_eq!(fixture.listing(), before);

        let first = fixture.prepare(false).expect("first preparation");
        assert_eq!(first["changed"], 1);
        assert_eq!(first["settings_written"], serde_json::json!(WRITTEN));
        assert_eq!(first["allocation"]["workers"], 2);
        assert_eq!(first["allocation"]["allocated"], false);
        // The reader requires the exact rule of the folder and of the file.
        let settings = Settings::read(&fixture.settings()).expect("private settings");
        assert_eq!(
            settings.runs_root.as_deref(),
            Some(Path::new(r"C:\fixture\new runs"))
        );
        assert_eq!(settings.entry_bin.as_deref(), Some(fixture.entry.as_path()));
        assert_eq!(
            settings.driver_bin,
            Some(fixture.entry.with_file_name("superloop-lane.exe"))
        );
        settings
            .validate_grant(fixture.home.path(), "alpha")
            .expect("granted runs root");

        fixture
            .prepare(false)
            .expect("lock files of a present folder");
        let before = fixture.listing();
        for dry_run in [false, true] {
            let repeat = fixture.prepare(dry_run).expect("repeated preparation");
            assert_eq!(repeat["changed"], 0);
            assert_eq!(repeat["would_write_settings"], false);
        }
        assert_eq!(fixture.listing(), before);
        assert!(
            !before
                .keys()
                .any(|path| path.extension().is_some_and(|kind| kind == "tmp"))
        );
    }

    /// ´test:unit:windows-prepare-seeds-only-absent-settings´
    #[test]
    fn windows_prepare_seeds_only_absent_settings() {
        let fixture = Fixture::new();
        let configuration = folder(&fixture.loops, "alpha", &private());
        let kept = "entry_bin = 'C:\\elsewhere\\entry.exe'\ndriver_argv = ['C:\\elsewhere\\driver.exe', 'start']\nvendor_hosts = { codex = [] }\n";
        file(&configuration, "workers.toml", &private(), kept.as_bytes());
        assert_eq!(
            fixture.prepare(false).expect("seeded")["settings_written"],
            serde_json::json!(["resources"])
        );
        let seeded = Settings::read(&fixture.settings()).expect("seeded settings");
        assert_eq!(
            seeded.driver_argv,
            [r"C:\elsewhere\driver.exe", "start"].map(str::to_owned)
        );
        assert_eq!(
            seeded.entry_bin.as_deref(),
            Some(Path::new(r"C:\elsewhere\entry.exe"))
        );
        assert_eq!(seeded.resources.expect("defaults").pids_max, 128);
        assert_eq!(fixture.prepare(false).expect("repeat")["changed"], 0);
    }

    /// ´test:unit:windows-prepare-never-replaces-what-appeared-meanwhile´
    #[test]
    fn windows_prepare_never_replaces_what_appeared_meanwhile() {
        let fixture = Fixture::new();
        let present = folder(&fixture.loops, "alpha", &private());
        let stage = folder(&fixture.loops, ".prepare-alpha.tmp", &private());
        let error = publish_directory(&stage, &present).expect_err("taken name");
        assert_eq!(error.kind, "prepare-write");
        assert!(stage.is_dir());

        let path = file(&present, "workers.toml", &private(), b"earlier");
        let before = fixture.listing();
        let driver = fixture.entry.with_file_name("superloop-lane.exe");
        let runs_root = Path::new(r"C:\fixture\new runs");
        let error = write_settings(&present, &path, runs_root, &fixture.entry, &driver)
            .expect_err("taken name");
        assert_eq!(error.kind, "prepare-write");
        assert_eq!(fixture.listing(), before);
        // Settings that no reader accepts are not written either.
        write_settings_source(&present, &path, "entry_bin = 'relative.exe'\n", Some(""))
            .expect_err("invalid settings");
        assert_eq!(fixture.listing(), before);
    }

    /// One attempt takes more than half a second, so twenty of them outlast the limit that
    /// holds where another process waits.
    ///
    /// ´test:unit:windows-prepare-waits-for-a-hold-beyond-the-short-limit´
    #[test]
    fn windows_prepare_waits_for_a_hold_beyond_the_short_limit() {
        let fixture = Fixture::new();
        fixture.prepare(false).expect("preparation");
        let path = fixture.settings();
        let earlier = std::fs::read_to_string(&path).expect("settings");
        let folder = path.parent().expect("folder");
        let source = format!("{earlier}# changed\n");
        let write = || write_settings_source(folder, &path, &source, Some(&earlier));
        let before = fixture.listing();

        let holder = holds::open(&path);
        let error = within_hold_limit(Duration::from_secs(1), write).expect_err("held for good");
        assert_eq!(error.kind, "prepare-write");
        assert!(error.detail.contains("holds the object"), "{error}");
        drop(holder);
        assert_eq!(
            std::fs::read_to_string(&path).expect("kept settings"),
            earlier
        );
        assert_eq!(fixture.listing(), before);

        holds::hold(&path, holds::Until::Refused(20));
        let started = Instant::now();
        write().expect("settings after the hold");
        assert!(!holds::holding());
        assert!(started.elapsed() > DRIVEN_HOLD_LIMIT);
        assert_eq!(std::fs::read(&path).expect("settings"), source.as_bytes());
    }

    /// ´test:unit:windows-prepare-keeps-settings-that-change-during-the-wait´
    #[test]
    fn windows_prepare_keeps_settings_that_change_during_the_wait() {
        let fixture = Fixture::new();
        fixture.prepare(false).expect("preparation");
        let path = fixture.settings();
        let earlier = std::fs::read_to_string(&path).expect("settings");
        let folder = path.parent().expect("folder");
        let source = format!("{earlier}# added\n");
        let before = fixture.listing();
        let changing = change_during_a_hold(&path, b"# the owner's change\n");
        let error = within_hold_limit(Duration::from_secs(60), || {
            write_settings_source(folder, &path, &source, Some(&earlier))
        })
        .expect_err("changed during the hold");
        assert_eq!(error.kind, "prepare-write");
        assert!(error.detail.contains("changed meanwhile"), "{error}");
        drop(changing.join().expect("change"));
        assert_eq!(
            std::fs::read(&path).expect("kept change"),
            b"# the owner's change\n"
        );
        assert!(fixture.listing().keys().eq(before.keys()));
    }

    /// ´test:unit:windows-prepare-refuses-unnamed-workers-and-replaceable-programs´
    #[test]
    fn windows_prepare_refuses_unnamed_workers_and_replaceable_programs() {
        let fixture = Fixture::new();
        let driver = fixture.entry.with_file_name("superloop-lane.exe");
        std::fs::remove_file(&driver).expect("removed driver");
        fixture.assert_refused("owner-program", "superloop-lane.exe");
        file(
            driver.parent().expect("folder"),
            "superloop-lane.exe",
            &private(),
            b"@echo off\r\n",
        );
        fixture.assert_refused("owner-program", "no executable image");

        let ledger = fixture.loops.join("allocations.toml");
        std::fs::remove_file(&ledger).expect("removed ledger");
        fixture.assert_refused("allocations", "[alpha] with workers");
        file(
            &fixture.loops,
            "allocations.toml",
            &shared(),
            b"[alpha]\nworkers = ['a']\n",
        );
        fixture.assert_refused("allocations", "allocations.toml");
    }

    /// ´test:unit:windows-prepare-refuses-a-shared-or-linked-loop-folder´
    #[test]
    fn windows_prepare_refuses_a_shared_or_linked_loop_folder() {
        let fixture = Fixture::new();
        let elsewhere = folder(fixture.home.path(), "elsewhere", &private());
        let link = fixture.loops.join("alpha");
        junction(&link, &elsewhere);
        fixture.assert_refused("install-lock", "alpha");
        assert_eq!(std::fs::read_dir(&elsewhere).expect("target").count(), 0);
        std::fs::remove_dir(&link).expect("removed link");

        let open = folder(&fixture.loops, "alpha", &shared());
        fixture.assert_refused("install-lock", "alpha");
        assert_eq!(std::fs::read_dir(open).expect("folder").count(), 0);
    }

    /// ´test:unit:windows-prepare-is-busy-beside-another-writer´
    #[test]
    fn windows_prepare_is_busy_beside_another_writer() {
        let fixture = Fixture::new();
        fixture.prepare(false).expect("preparation");
        let held = super::lock_loop_config(&fixture.loops.join("alpha"), false).expect("lock");
        for dry_run in [true, false] {
            assert_eq!(
                fixture.prepare(dry_run).expect_err("held lock").kind,
                "install-busy"
            );
        }
        drop(held);
        fixture.prepare(false).expect("free lock");
    }

    /// ´test:unit:windows-prepare-restores-the-rule-of-a-sign-in´
    #[test]
    fn windows_prepare_restores_the_rule_of_a_sign_in() {
        let fixture = Fixture::new();
        fixture.prepare(false).expect("preparation");
        let lanes = folder(&fixture.loops.join("alpha"), "lanes", &private());
        let codex = folder(&lanes, "codex", &shared());
        let path = file(&codex, "auth.json", &shared(), b"{}");
        let read = || read_private(fixture.home.path(), &path, Account::Owner, 0o600, 16);

        let preview = fixture.prepare(true).expect("preview");
        assert_eq!(
            preview["sign_in_metadata"]["entries"][1]["would_change"],
            true
        );
        read().expect_err("rule before the preparation");
        let changed = fixture.prepare(false).expect("restored rules");
        assert_eq!(changed["changed"], 2);
        assert_eq!(read().expect("private sign-in"), b"{}");
        hold_directory(&codex, Account::Owner).expect("held folder");
        assert_eq!(fixture.prepare(false).expect("repeat")["changed"], 0);

        // A second name lies outside the folder's protection.
        std::fs::remove_file(&path).expect("removed sign-in");
        file(&codex, "auth.json", &shared(), b"{}");
        std::fs::hard_link(&path, fixture.home.path().join("second")).expect("second name");
        let refused = fixture.prepare(false).expect("report with a finding");
        assert_eq!(refused["changed"], 0);
        let entry = &refused["sign_in_metadata"]["entries"][1];
        assert_eq!(entry["complete"], false);
        assert_eq!(entry["findings"][0]["name"], "sign-in-metadata");
        read().expect_err("unchanged rule");
    }
}
