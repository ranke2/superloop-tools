//! Windows sibling of the disposable home, built on held directories and access rules.
//!
//! The worker's identity is the container profile of its run. The home lists that
//! identity where the Unix home names the worker's user or group. No object is handed
//! between processes, so the descriptor transfers of the Unix file have no sibling.

use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use loop_home::allocations::{Allocations, allocations_path};
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind, link_count};
use superloop_cli_common::platform::identity::{Principal, Role};
use superloop_cli_common::platform::validate_component;

use crate::account::Account;
use crate::engine::Engine;
use crate::engine_gate::home_grants;
use crate::error::LaneError;
use crate::held::exists_no_follow;
use crate::host_refusal::{detail, refused};
use crate::launch::{DeclaredSource, declared_sources, seed};
use crate::pinned::{hold_trusted, trusted};
use crate::plan::Plan;
use crate::settings::{BoxBackend, Settings};

pub const MAX_LETTER: u64 = 1_048_576;

fn reason(path: &Path, error: impl std::fmt::Display) -> LaneError {
    LaneError::input("unsafe-path", format!("{}: {error}", path.display()))
}

/// Read the allocation ledger, whose reader checks its folder and its rule.
///
/// # Errors
///
/// Refuses an unsafe folder or an invalid ledger.
pub fn read_allocations(home: &Path) -> Result<Allocations, LaneError> {
    Allocations::read(&allocations_path(home))
        .map_err(|error| LaneError::input("allocations", error.message()))
}

/// Hold a directory for creating entries in it.
///
/// It and every directory above it is no link, and only the owner, the host and its
/// administrators can replace it, at the drive root also the host's installer.
///
/// The owner of the directory itself may be the host, because the host owns the profile
/// folder of an account.
///
/// # Errors
///
/// Refuses a link, a relative path, an absent directory, or one that others can replace.
pub fn pin_parent(path: &Path, owner: Account) -> Result<Dir, LaneError> {
    hold_trusted(path, &trusted(owner)?, Access::Write)
        .map_err(|(reached, error)| reason(&reached, detail(&error)))
}

/// Hold a directory at or below a verified prefix. The prefix only bounds the path: the
/// descent always begins at the drive root.
///
/// # Errors
///
/// Refuses a path outside the prefix and what [`pin_parent`] refuses.
pub fn pin_parent_beneath(
    path: &Path,
    verified_prefix: &Path,
    owner: Account,
) -> Result<Dir, LaneError> {
    path.strip_prefix(verified_prefix)
        .map_err(|_| reason(path, "path is outside the verified owner home"))?;
    pin_parent(path, owner)
}

/// Hold the owner's home below directories that only the host and its administrators
/// can replace, as Linux asks for ancestors that root owns.
///
/// # Errors
///
/// Refuses a home directly below a drive root, an ancestor that the owner or others can
/// replace, and what [`pin_parent`] refuses.
pub fn verify_host_prefix(owner_home: &Path, owner: Account) -> Result<Dir, LaneError> {
    let above = owner_home
        .parent()
        .ok_or_else(|| reason(owner_home, "owner home has no parent"))?;
    let host = Principal::system()
        .and_then(|system| Ok([system, Principal::administrators()?]))
        .map_err(|error| reason(above, detail(&error)))?;
    let _ancestors = hold_trusted(above, &host, Access::Traverse).map_err(|(reached, error)| {
        reason(&reached, format!("host ancestor: {}", detail(&error)))
    })?;
    pin_parent(owner_home, owner)
}

/// Cross from the runs root, held by its owner's rule, into the directories of a round.
///
/// # Errors
///
/// Refuses a path outside the root, a link, and a directory that others can replace.
pub fn pin_loop_round(
    runs_root: &Path,
    path: &Path,
    root_owner: Account,
    round_owner: Account,
) -> Result<Dir, LaneError> {
    pin_loop_round_at(
        &pin_parent(runs_root, root_owner)?,
        runs_root,
        path,
        round_owner,
    )
}

/// Descend from the caller's held runs root into the directories of a round.
///
/// # Errors
///
/// Refuses a path outside that root, a link, and a directory that others can replace.
pub fn pin_loop_round_at(
    runs: &Dir,
    runs_root: &Path,
    path: &Path,
    round_owner: Account,
) -> Result<Dir, LaneError> {
    let relative = path
        .strip_prefix(runs_root)
        .map_err(|_| reason(path, "round is outside the runs root"))?;
    let trusted = trusted(round_owner)?;
    let mut held: Option<Dir> = None;
    let mut reached = runs_root.to_path_buf();
    for component in relative {
        reached.push(component);
        let next = held
            .as_ref()
            .unwrap_or(runs)
            .open_dir(Path::new(component), Access::Write)
            .map_err(|error| reason(&reached, detail(&error)))?;
        verify_only_trusted_can_replace(next.as_handle(), &trusted)
            .map_err(|error| reason(&reached, detail(&error)))?;
        held = Some(next);
    }
    held.ok_or_else(|| reason(path, "round directory is absent"))
}

/// Refuse a socket directory: the channels that take the place of sockets have names
/// and no directory.
///
/// # Errors
///
/// Always refuses, before the paths are read.
pub fn bind_socket_directory(
    _path: &Path,
    _prefix: &Path,
    _owner: Account,
) -> Result<Dir, LaneError> {
    Err(refused("socket handoff", "a directory of Unix sockets"))
}

/// Read one bounded regular letter through its held folder without following a link.
///
/// # Errors
///
/// Refuses an unsafe folder and what [`read_letter_at`] refuses.
pub fn read_letter(path: &Path, owner: Account) -> Result<Vec<u8>, LaneError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(reason(path, "path names no file"));
    };
    read_letter_at(&pin_parent(parent, owner)?, name, path, owner)
}

/// Read a bounded letter below a held directory.
///
/// A folder's rule does not shield the files in it on this host, so the file's own rule
/// and the number of its names are checked too.
///
/// # Errors
///
/// Refuses an unreadable, linked, nonregular or oversized letter, a second name, and a
/// letter that others can change.
pub fn read_letter_at(
    parent: &Dir,
    name: &OsStr,
    path: &Path,
    owner: Account,
) -> Result<Vec<u8>, LaneError> {
    let unread =
        |text: String| LaneError::input("letter-read", format!("{}: {text}", path.display()));
    let trusted = trusted(owner)?;
    let file = parent
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| match error {
            DirError::KindMismatch => LaneError::input(
                "letter-kind",
                format!("{} is not a regular file", path.display()),
            ),
            error => unread(detail(&error)),
        })?;
    verify_only_trusted_can_replace(file.as_handle(), &trusted)
        .map_err(|error| unread(detail(&error)))?;
    if link_count(file.as_handle()).map_err(|error| unread(detail(&error)))? != 1 {
        return Err(unread("file has more than one name".into()));
    }
    let mut bytes = Vec::new();
    file.take(MAX_LETTER + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| unread(error.to_string()))?;
    if bytes.len() as u64 > MAX_LETTER {
        return Err(LaneError::input(
            "letter-size",
            format!("{} exceeds {MAX_LETTER} bytes", path.display()),
        ));
    }
    Ok(bytes)
}

/// Who besides the owner has access to one object of a new run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rule {
    /// The owner alone.
    OwnerOnly,
    /// The worker reads, where Unix gives the object to the worker's group.
    RunReads,
    /// The worker changes the object and what is created below it, where Unix gives the
    /// object to the worker. The worker cannot change the rule.
    ///
    /// What a program creates below it later carries the same entries by inheritance and
    /// is not protected from inheritance, so [`AccessPolicy`]'s exact comparison refuses it.
    RunModifies,
}

impl Rule {
    const fn name(self) -> &'static str {
        match self {
            Self::OwnerOnly => "owner-only",
            Self::RunReads => "run-reads",
            Self::RunModifies => "run-modifies",
        }
    }
}

/// A held directory and its path.
#[derive(Clone)]
struct Place {
    dir: Rc<Dir>,
    path: PathBuf,
}

struct Made {
    at: Place,
    name: String,
    kind: Kind,
}

/// The objects of a run under construction, in the order of their creation.
struct Tree {
    owner: Principal,
    run: Principal,
    made: Vec<Made>,
    reports: Vec<Value>,
}

impl Tree {
    /// The rule that an object carries from its first moment.
    fn policy(&self, rule: Rule) -> AccessPolicy {
        let (owner, run) = (self.owner.clone(), self.run.clone());
        match rule {
            Rule::RunReads => AccessPolicy::owner_and_readers(owner, run),
            Rule::OwnerOnly => AccessPolicy::owner_only(owner),
            // What the worker creates later needs the owner's entry too: the host checks a
            // container's access against the account as well.
            Rule::RunModifies => AccessPolicy::owner_and_writer(owner, run).for_subtree(),
        }
    }

    fn dir(&mut self, at: &Place, name: &str, rule: Rule) -> Result<Place, LaneError> {
        let created = create_dir_with(&at.dir, OsStr::new(name), &self.policy(rule));
        Ok(Place {
            dir: Rc::new(self.record(at, name, Kind::Directory, rule, created)?),
            path: at.path.join(name),
        })
    }

    fn file(&mut self, at: &Place, name: &str, rule: Rule, bytes: &[u8]) -> Result<(), LaneError> {
        let created = create_new_with(&at.dir, OsStr::new(name), &self.policy(rule));
        self.record(at, name, Kind::File, rule, created)?
            .write_all(bytes)
            .map_err(|error| reason(&at.path.join(name), error))
    }

    /// Note a created object for its removal and report it.
    ///
    /// The creation compares the rule that the host stored. A reported rule is therefore
    /// the actual one.
    fn record<T>(
        &mut self,
        at: &Place,
        name: &str,
        kind: Kind,
        rule: Rule,
        created: Result<T, AccessError>,
    ) -> Result<T, LaneError> {
        let path = at.path.join(name);
        // An object with another rule than the requested one remains under its name.
        if matches!(created, Ok(_) | Err(AccessError::Mismatch { .. })) {
            self.made.push(Made {
                at: at.clone(),
                name: name.to_owned(),
                kind,
            });
        }
        let object = created.map_err(|error| match error {
            AccessError::Dir(DirError::AlreadyExists) => existing(&path),
            error => reason(&path, detail(&error)),
        })?;
        let state = json!({"policy": rule.name(), "role": "owner"});
        self.reports
            .push(json!({"actual": state, "path": path.to_string_lossy(), "wanted": state}));
        Ok(object)
    }

    /// Remove everything that was created, the latest first, and return the error to
    /// report. Content that others added stays, and its place is named.
    fn undo(mut self, original: LaneError) -> LaneError {
        let mut left = Vec::new();
        // Each value holds the directory it lies in, so a directory is released before
        // its own turn.
        while let Some(made) = self.made.pop() {
            match made.at.dir.remove(OsStr::new(&made.name), made.kind) {
                Ok(()) | Err(DirError::NotFound) => {}
                Err(error) => left.push(format!(
                    "{}: {}",
                    made.at.path.join(&made.name).display(),
                    detail(&error)
                )),
            }
        }
        if left.is_empty() {
            return original;
        }
        LaneError::input(
            "home-cleanup",
            format!("{}; after {}", left.join(", "), original.line()),
        )
    }
}

fn existing(path: &Path) -> LaneError {
    LaneError::input(
        "already-exists",
        format!("{} already exists", path.display()),
    )
}

/// Hold the parent of a planned path and check its name.
fn planned(path: &Path) -> Result<(Place, &str), LaneError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(reason(path, "missing parent or name"));
    };
    let name = validate_component(name).map_err(|error| reason(path, error))?;
    let place = Place {
        dir: Rc::new(pin_parent(parent, Account::Owner)?),
        path: parent.to_path_buf(),
    };
    Ok((place, name))
}

fn require_absent(at: &Place, name: &str) -> Result<(), LaneError> {
    let path = at.path.join(name);
    match exists_no_follow(&at.dir, name) {
        Ok(false) => Ok(()),
        Ok(true) => Err(existing(&path)),
        Err(error) => Err(reason(&path, error)),
    }
}

/// Check that the document describes the paths that are about to be created, before any
/// of them exists, and that its confined record grants exactly the parts of this home and
/// names the state folder of this provider. The saved document is what a later launch
/// reads.
pub(crate) fn verify_home_layout(plan: &Plan, backend: BoxBackend) -> Result<(), LaneError> {
    let refusal = |detail: String| LaneError::input("backend-layout", detail);
    for (key, path) in [
        ("home", &plan.home),
        ("driver_dir", &plan.driver_dir),
        ("letter", &plan.letter),
    ] {
        if plan.document[key].as_str().map(OsStr::new) != Some(path.as_os_str()) {
            return Err(refusal(format!("{key} differs from the planned path")));
        }
    }
    // A refusal of the workspace declaration is no fault of the layout and keeps its name.
    let engine = Engine::from_plan(&plan.document).map_err(|error| match error.kind {
        "engine" => refusal(error.detail),
        _ => error,
    })?;
    let Engine::Confined(record) = engine else {
        return Err(refusal("the plan names no confined start".into()));
    };
    let granted = record
        .grants
        .iter()
        .filter(|grant| grant.path.starts_with(&plan.home));
    if !granted.eq(&home_grants(&plan.home, backend)) {
        return Err(refusal("the granted parts of the home differ".into()));
    }
    let variable = backend.home_variable();
    let state = plan.home.join(backend.state_leaf());
    if record.environment.get(variable).map(Path::new) != Some(state.as_path()) {
        return Err(refusal(format!("{variable} is absent or differs")));
    }
    Ok(())
}

fn identity_name(run: &str) -> String {
    format!(".launch-{run}")
}

/// Create the home, driver directory and identity directory beneath held parents.
///
/// # Errors
///
/// Refuses a malformed declaration of sources, a document that names other paths or whose
/// confined record does not fit this home, an unsafe parent, an existing root, names without a container
/// profile, a failed creation, or a source that cannot be seeded. A refusal leaves nothing
/// behind, or names what is left.
pub fn make_home(
    owner_home: &Path,
    plan: &Plan,
    settings: &Settings,
    letter_bytes: &[u8],
) -> Result<Value, LaneError> {
    // A byte-order mark, which Windows editors write, must not hide the declaration.
    let letter_text = letter_bytes
        .strip_prefix("\u{feff}".as_bytes())
        .unwrap_or(letter_bytes);
    let sources = declared_sources(letter_text)?;
    let backend = BoxBackend::from_plan(&plan.document)?;
    settings.launch_backend(Some(backend))?;
    verify_home_layout(plan, backend)?;
    let word = |key: &str| {
        plan.document[key]
            .as_str()
            .ok_or_else(|| LaneError::input("run-identity", format!("{key} is absent")))
    };
    let role = Role::Run(word("run")?);
    let identities = Principal::for_role(word("loop")?, role)
        .and_then(|run| Ok((Principal::current()?, run)))
        .map_err(|error| LaneError::input("run-identity", detail(&error)))?;
    let (home_parent, home_name) = planned(&plan.home)?;
    let (driver_parent, driver_name) = planned(&plan.driver_dir)?;
    require_absent(&home_parent, home_name)?;
    require_absent(&driver_parent, driver_name)?;
    require_absent(&driver_parent, &identity_name(driver_name))?;
    let mut tree = Tree {
        owner: identities.0,
        run: identities.1,
        made: Vec::new(),
        reports: Vec::new(),
    };
    let filled =
        fill_driver(&mut tree, &driver_parent, driver_name, plan, settings).and_then(|()| {
            let home = tree.dir(&home_parent, home_name, Rule::RunReads)?;
            fill_home(&mut tree, &home, backend, &sources)?;
            let letter = plan
                .letter
                .strip_prefix(&plan.home)
                .ok()
                .and_then(Path::to_str)
                .ok_or_else(|| reason(&plan.letter, "letter is outside the home"))?;
            tree.file(&home, letter, Rule::RunReads, letter_bytes)
        });
    if let Err(error) = filled {
        return Err(tree.undo(error));
    }
    let seeded = match seed::seed_sources(owner_home, plan, &sources) {
        Ok(seeded) => seeded,
        Err(error) => return Err(undo_seeded(tree, plan, &sources, error)),
    };
    let mut reports = tree.reports;
    reports.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    Ok(
        json!({"created": reports, "declared_sources": seeded, "driver_dir": plan.driver_dir, "home": plan.home, "remaining": "launch must supply the installed inputs and start the confined worker"}),
    )
}

/// Remove a run whose seeding was refused. Git may have filled the repositories, so they
/// go as whole trees, which no value may hold any longer.
fn undo_seeded(
    mut tree: Tree,
    plan: &Plan,
    sources: &[DeclaredSource],
    error: LaneError,
) -> LaneError {
    let root = plan.home.join(".local").join("sources");
    tree.made.retain(|made| !made.at.path.starts_with(&root));
    let error = match seed::cleanup_created(&root, sources) {
        Ok(()) => error,
        Err(cleanup) => LaneError::input(
            "source-seed-cleanup",
            format!("{}; after {}", cleanup.detail, error.line()),
        ),
    };
    tree.undo(error)
}

/// Create the durable directories, which the worker does not reach.
///
/// The user and group tables of the Unix identity directory have no sibling, because
/// the profile name states the worker's identity.
fn fill_driver(
    tree: &mut Tree,
    parent: &Place,
    name: &str,
    plan: &Plan,
    settings: &Settings,
) -> Result<(), LaneError> {
    let driver = tree.dir(parent, name, Rule::OwnerOnly)?;
    tree.dir(&driver, "launch", Rule::OwnerOnly)?;
    tree.dir(parent, &identity_name(name), Rule::OwnerOnly)?;
    tree.file(
        &driver,
        "settings.toml",
        Rule::OwnerOnly,
        settings.source.as_bytes(),
    )?;
    let plan = format!("{}\n", plan.json()?);
    tree.file(&driver, "plan.json", Rule::OwnerOnly, plan.as_bytes())
}

/// Create the fixed layout of the home. The worker reads the home and changes only the
/// directories that it owns on Unix.
fn fill_home(
    tree: &mut Tree,
    home: &Place,
    backend: BoxBackend,
    sources: &[DeclaredSource],
) -> Result<(), LaneError> {
    let ssh = tree.dir(home, ".ssh", Rule::RunReads)?;
    tree.file(&ssh, "config", Rule::RunReads, b"Host *\n  BatchMode yes\n")?;
    // The host's Git converts line endings and refuses long paths by default.
    tree.file(
        home,
        ".gitconfig",
        Rule::RunReads,
        b"[commit]\n\tgpgsign = false\n[core]\n\tautocrlf = false\n\teol = lf\n\tlongpaths = true\n[user]\n\tname = Lane Worker\n\temail = worker@invalid\n",
    )?;
    let metadata = backend.metadata();
    let state = tree.dir(home, metadata.state_leaf, Rule::RunModifies)?;
    // No mount covers these files here: the owner writes the installed content into them.
    for name in metadata.template_files {
        tree.file(&state, name, Rule::RunReads, b"")?;
    }
    if let Some(projection) = metadata.projection.filter(|file| file.precreate) {
        tree.file(&state, projection.name, Rule::RunModifies, b"")?;
    }
    let cache = tree.dir(home, ".cache", Rule::RunModifies)?;
    // The plan sets `TEMP` to the second folder and grants both.
    for name in ["work", "tmp"] {
        tree.dir(&cache, name, Rule::RunModifies)?;
    }
    let local = tree.dir(home, ".local", Rule::RunReads)?;
    for name in ["bin", "door", "vendor", "inbox"] {
        tree.dir(&local, name, Rule::RunReads)?;
    }
    let libexec = tree.dir(&local, "libexec", Rule::RunReads)?;
    tree.dir(&libexec, "superloop", Rule::RunReads)?;
    tree.dir(&local, "outbox", Rule::RunModifies)?;
    let bares = tree.dir(&local, "sources", Rule::RunModifies)?;
    for source in sources {
        make_empty_bare(tree, &bares, &format!("{}.git", source.name))?;
    }
    Ok(())
}

/// Create an empty bare repository from its files, as on Unix, so that no template of
/// an installed Git adds hooks. The two host-dependent settings are those that
/// `git init` writes on this host.
fn make_empty_bare(tree: &mut Tree, sources: &Place, name: &str) -> Result<(), LaneError> {
    let bare = tree.dir(sources, name, Rule::RunModifies)?;
    for (name, nested) in [
        ("objects", &["info", "pack"][..]),
        ("refs", &["heads", "tags"]),
        ("hooks", &[]),
        ("info", &[]),
    ] {
        let child = tree.dir(&bare, name, Rule::RunModifies)?;
        for name in nested {
            tree.dir(&child, name, Rule::RunModifies)?;
        }
    }
    for (name, bytes) in [
        ("HEAD", "ref: refs/heads/main\n"),
        (
            "config",
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = true\n\tignorecase = true\n",
        ),
        ("description", "Unnamed repository\n"),
    ] {
        tree.file(&bare, name, Rule::RunModifies, bytes.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::os::windows::io::AsHandle as _;
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use superloop_cli_common::platform::access::{
        AccessError, AccessPolicy, verify_exact, verify_only_trusted_can_replace,
    };
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role};

    use super::{
        MAX_LETTER, Rule, Tree, bind_socket_directory, make_home, pin_loop_round, pin_parent,
        pin_parent_beneath, planned, read_allocations, read_letter, verify_host_prefix,
    };
    use crate::account::Account;
    use crate::engine_gate::fixtures::{CLAUDE, CODEX};
    use crate::engine_gate::home_grants;
    use crate::error::LaneError;
    use crate::pinned::fixtures::{file, folder, junction, open_to_stranger, private};
    use crate::plan::Plan;
    use crate::settings::{BoxBackend, Settings};

    fn settings() -> Settings {
        Settings {
            runs_root: None,
            backend_argv: ["codex", "claude"]
                .map(|name| (name.into(), vec![format!(r"C:\fixture\{name}.exe")]))
                .into(),
            driver_argv: vec![r"C:\fixture\driver.exe".into()],
            entry_bin: Some(r"C:\fixture\entry.exe".into()),
            driver_bin: Some(r"C:\fixture\driver.exe".into()),
            image_digest: None,
            template_dir: None,
            resources: None,
            socket_dir: None,
            vendor_hosts: BTreeMap::new(),
            sandbox_mode: "danger-full-access".into(),
            context_threshold: None,
            retention: "keep".into(),
            source: "# fixture settings\n".into(),
        }
    }

    /// The parents that a plan expects: one for homes, one for runs.
    fn parents() -> tempfile::TempDir {
        let fixture = tempfile::tempdir().expect("fixture");
        folder(fixture.path(), "homes", &private());
        folder(fixture.path(), "runs", &private());
        fixture
    }

    /// The plan fixture of a provider, moved to this home and run.
    fn plan(root: &Path, run: &str, backend: &str) -> Plan {
        let home = root.join("homes").join(format!("lane-alpha-{run}"));
        let text = if backend == "claude" { CLAUDE } else { CODEX };
        let place = json!(home).to_string();
        let moved = text.replace(
            r"C:\\profiles\\owner\\.cache\\tmp\\lane-alpha-r1",
            place.trim_matches('"'),
        );
        let mut document: Value = serde_json::from_str(&moved).expect("plan fixture");
        document["backend"] = json!(backend);
        document["run"] = json!(run);
        document["confinement"]["role"]["run"]["run"] = json!(run);
        let mut plan = Plan {
            driver_dir: root.join("runs").join(run),
            letter: home.join("brief.txt"),
            document,
            home,
        };
        name_paths(&mut plan);
        plan
    }

    /// Let the document name the paths of the plan.
    fn name_paths(plan: &mut Plan) {
        plan.document["home"] = json!(plan.home);
        plan.document["driver_dir"] = json!(plan.driver_dir);
        plan.document["letter"] = json!(plan.letter);
    }

    /// Every path below a folder.
    fn listing(root: &Path) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        for entry in fs::read_dir(root).expect("listing") {
            let entry = entry.expect("entry");
            if entry.file_type().expect("type").is_dir() {
                found.extend(listing(&entry.path()));
            }
            found.insert(entry.path());
        }
        found
    }

    fn assert_nothing_made(root: &Path) {
        assert_eq!(
            listing(root),
            [root.join("homes"), root.join("runs")].into()
        );
    }

    /// Require the complete rule of one object.
    fn assert_rule(path: &Path, rule: &str, run: &Principal) {
        let me = Principal::current().expect("own identity");
        let held = Dir::open_root(path.parent().expect("parent")).expect("held parent");
        let name = Path::new(path.file_name().expect("name"));
        let object: std::os::windows::io::OwnedHandle = if path.is_dir() {
            held.open_dir(name, Access::Manage)
                .expect("directory")
                .as_handle()
                .try_clone_to_owned()
                .expect("handle")
        } else {
            held.open_file(name, Access::Manage).expect("file").into()
        };
        let object = object.as_handle();
        let exact = |policy: &AccessPolicy| {
            verify_exact(object, policy).unwrap_or_else(|error| panic!("{path:?}: {error}"));
        };
        match rule {
            "owner-only" => exact(&AccessPolicy::owner_only(me)),
            "run-reads" => exact(&AccessPolicy::owner_and_readers(me, run.clone())),
            "run-modifies" => {
                verify_only_trusted_can_replace(object, std::slice::from_ref(&me))
                    .expect_err("the worker changes the object");
                verify_only_trusted_can_replace(object, &[me.clone(), run.clone()])
                    .expect("nobody else changes the object");
                exact(&AccessPolicy::owner_and_writer(me, run.clone()).for_subtree());
            }
            "passed-on" => {
                let policy = AccessPolicy::owner_and_writer(me, run.clone()).for_subtree();
                let Err(AccessError::Mismatch { expected, found }) = verify_exact(object, &policy)
                else {
                    panic!("{path:?} carries a rule of its own");
                };
                // Owner and entries agree; only the protection from inheritance differs.
                assert_eq!(
                    found,
                    expected.replacen(", protected, ", ", unprotected, ", 1),
                    "{path:?}"
                );
            }
            other => panic!("unknown rule {other}"),
        }
    }

    /// ´test:unit:windows-home-carries-the-planned-rule-on-every-object´
    #[test]
    fn windows_home_carries_the_planned_rule_on_every_object() {
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker identity");
        for (backend, state, vendor) in [
            (
                "codex",
                ".codex",
                &[
                    (r".codex\config.toml", "run-reads"),
                    (r".codex\AGENTS.md", "run-reads"),
                    (r".codex\auth.json", "run-modifies"),
                ][..],
            ),
            (
                "claude",
                ".claude",
                &[
                    (r".claude\settings.json", "run-reads"),
                    (r".claude\CLAUDE.md", "run-reads"),
                ],
            ),
        ] {
            let fixture = parents();
            let root = fixture.path();
            let plan = plan(root, "one", backend);
            let report = make_home(root, &plan, &settings(), b"Do the work.\n").expect("home");

            let mut expected = BTreeMap::from([
                (plan.home.clone(), "run-reads"),
                (plan.driver_dir.clone(), "owner-only"),
                (root.join(r"runs\.launch-one"), "owner-only"),
            ]);
            for name in ["launch", "settings.toml", "plan.json"] {
                expected.insert(plan.driver_dir.join(name), "owner-only");
            }
            let fixed = [
                (".ssh", "run-reads"),
                (r".ssh\config", "run-reads"),
                (".gitconfig", "run-reads"),
                (state, "run-modifies"),
                (".cache", "run-modifies"),
                (r".cache\tmp", "run-modifies"),
                (r".cache\work", "run-modifies"),
                (".local", "run-reads"),
                (r".local\bin", "run-reads"),
                (r".local\door", "run-reads"),
                (r".local\vendor", "run-reads"),
                (r".local\inbox", "run-reads"),
                (r".local\libexec", "run-reads"),
                (r".local\libexec\superloop", "run-reads"),
                (r".local\outbox", "run-modifies"),
                (r".local\sources", "run-modifies"),
                ("brief.txt", "run-reads"),
            ];
            for (name, rule) in fixed.iter().chain(vendor) {
                expected.insert(plan.home.join(name), rule);
            }
            for grant in home_grants(&plan.home, BoxBackend::parse(backend).expect("backend")) {
                assert!(expected.contains_key(&grant.path), "{grant:?}");
            }

            let created = report["created"].as_array().expect("created objects");
            let reported = created
                .iter()
                .map(|row| {
                    assert_eq!(row["actual"], row["wanted"]);
                    let word = |value: &Value| value.as_str().expect("text").to_owned();
                    (
                        PathBuf::from(word(&row["path"])),
                        word(&row["actual"]["policy"]),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            assert_eq!(reported.len(), created.len());
            let mut made = listing(root);
            made.remove(&root.join("homes"));
            made.remove(&root.join("runs"));
            assert_eq!(made, reported.keys().cloned().collect());
            assert_eq!(made, expected.keys().cloned().collect());
            for (path, rule) in &expected {
                assert_eq!(reported[path], *rule, "{path:?}");
                assert_rule(path, rule, &worker);
            }

            let read = |path: PathBuf| fs::read(path).expect("content");
            assert_eq!(read(plan.letter.clone()), b"Do the work.\n");
            assert_eq!(
                read(plan.driver_dir.join("settings.toml")),
                settings().source.as_bytes()
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&read(plan.driver_dir.join("plan.json")))
                    .expect("saved plan"),
                plan.document
            );
        }
    }

    /// Without the owner's passed-on entry neither the owner nor the worker, whose token
    /// carries the owner's account, could open what the worker created.
    ///
    /// ´test:unit:windows-objects-created-later-stay-open-to-owner-and-worker´
    #[test]
    fn windows_objects_created_later_stay_open_to_owner_and_worker() {
        let fixture = parents();
        let root = fixture.path();
        let plan = plan(root, "one", "codex");
        make_home(root, &plan, &settings(), b"").expect("home");
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker identity");
        let later = plan.home.join(r".local\outbox\later");
        fs::create_dir(&later).expect("later folder");
        fs::write(later.join("reply"), b"reply").expect("later file");
        assert_eq!(fs::read(later.join("reply")).expect("reply"), b"reply");
        for path in [later.join("reply"), later] {
            assert_rule(&path, "passed-on", &worker);
        }
    }

    /// ´test:unit:windows-home-refuses-each-existing-root´
    #[test]
    fn windows_home_refuses_each_existing_root() {
        for existing in [r"homes\lane-alpha-one", r"runs\one", r"runs\.launch-one"] {
            for linked in [false, true] {
                let fixture = parents();
                let root = fixture.path();
                let target = root.join(existing);
                if linked {
                    junction(&target, &root.join("homes"));
                } else {
                    fs::create_dir(&target).expect("existing root");
                }
                let before = fs::read_dir(root.join("runs")).expect("runs").count()
                    + fs::read_dir(root.join("homes")).expect("homes").count();
                let error = make_home(root, &plan(root, "one", "codex"), &settings(), b"")
                    .expect_err("existing root");
                assert_eq!(
                    (error.status, error.kind),
                    (2, "already-exists"),
                    "{existing} {linked}"
                );
                let after = fs::read_dir(root.join("runs")).expect("runs").count()
                    + fs::read_dir(root.join("homes")).expect("homes").count();
                assert_eq!((before, after), (1, 1), "{existing} {linked}");
            }
        }

        let fixture = parents();
        let root = fixture.path();
        let plan = plan(root, "one", "codex");
        make_home(root, &plan, &settings(), b"first").expect("first run");
        let before = listing(fixture.path());
        let error = make_home(root, &plan, &settings(), b"second").expect_err("second run");
        assert_eq!(error.kind, "already-exists");
        assert_eq!(listing(fixture.path()), before);
        assert_eq!(fs::read(&plan.letter).expect("letter"), b"first");
    }

    /// ´test:unit:windows-home-refuses-linked-parents-and-unusable-names´
    #[test]
    fn windows_home_refuses_linked_parents_and_unusable_names() {
        let fixture = parents();
        let root = fixture.path();
        for (run, kind) in [
            ("nul", "unsafe-path"),
            ("one:stream", "run-identity"),
            ("one.", "run-identity"),
            ("One", "run-identity"),
            (&"x".repeat(64), "run-identity"),
        ] {
            let error = make_home(root, &plan(root, run, "codex"), &settings(), b"")
                .expect_err("name without a safe form");
            assert_eq!((error.status, error.kind), (2, kind), "{run}");
            assert!(error.detail.contains("name-not-representable"), "{error}");
            assert_nothing_made(root);
        }

        junction(&root.join("link"), &root.join("runs"));
        let mut linked = plan(root, "one", "codex");
        linked.driver_dir = root.join("link").join("one");
        name_paths(&mut linked);
        let error = make_home(root, &linked, &settings(), b"").expect_err("linked parent");
        assert_eq!((error.status, error.kind), (2, "unsafe-path"));
        fs::remove_dir(root.join("link")).expect("link");
        assert_nothing_made(root);

        let mut nameless = plan(root, "one", "codex");
        nameless.document["run"] = Value::Null;
        let error = make_home(root, &nameless, &settings(), b"").expect_err("plan without a run");
        assert_eq!(error.kind, "backend-layout");
        let error = make_home(root, &plan(root, "one", "other"), &settings(), b"")
            .expect_err("unknown backend");
        assert_eq!(error.kind, "backend-selection");
        assert_nothing_made(root);
    }

    /// ´test:unit:windows-home-refuses-a-document-that-differs-from-its-plan´
    #[test]
    fn windows_home_refuses_a_document_that_differs_from_its_plan() {
        let fixture = parents();
        let root = fixture.path();
        for (key, values) in [
            ("home", [Value::Null, json!(root.join("homes"))]),
            ("driver_dir", [Value::Null, json!(root.join("runs"))]),
            ("letter", [Value::Null, json!(root.join("brief.txt"))]),
            ("confinement", [Value::Null, json!(false)]),
        ] {
            for value in values {
                let mut changed = plan(root, "one", "codex");
                changed.document[key] = value;
                let error =
                    make_home(root, &changed, &settings(), b"").expect_err("changed document");
                assert_eq!((error.status, error.kind), (2, "backend-layout"), "{key}");
                assert_nothing_made(root);
            }
        }
        let grants = "/confinement/grants";
        for (place, value) in [
            ("/engine".to_owned(), json!("container-box")),
            (format!("{grants}/0/rights"), json!("modify")),
            (format!("{grants}/1/path"), json!(root.join("homes"))),
            (
                "/confinement/environment/CODEX_HOME".to_owned(),
                json!(root.join("homes")),
            ),
        ] {
            let mut changed = plan(root, "one", "codex");
            *changed.document.pointer_mut(&place).expect("place") = value;
            let error = make_home(root, &changed, &settings(), b"").expect_err("changed record");
            assert_eq!((error.status, error.kind), (2, "backend-layout"), "{place}");
            assert_nothing_made(root);
        }
        // The fixture workspace belongs to run R.
        let mut declared = plan(root, "R", "codex");
        declared.document["compute_workspace"] = crate::plan::fixture_workspace_snapshot();
        let error = make_home(root, &declared, &settings(), b"").expect_err("declared workspace");
        assert_eq!(
            (error.status, error.line().as_str()),
            (
                2,
                "host-unsupported: a declared workspace requires file handles of a Linux file system"
            )
        );
        assert_nothing_made(root);
        make_home(root, &plan(root, "one", "codex"), &settings(), b"").expect("unchanged document");
    }

    /// The host ignores case, so the second name fails after nearly the whole run was
    /// created.
    ///
    /// ´test:unit:windows-interrupted-home-leaves-nothing-behind´
    #[test]
    fn windows_interrupted_home_leaves_nothing_behind() {
        let fixture = parents();
        let root = fixture.path();
        let plan = plan(root, "one", "codex");
        let error = make_home(root, &plan, &settings(), b"Sources: seed Seed\n")
            .expect_err("repeated source");
        assert_eq!((error.status, error.kind), (2, "already-exists"));
        assert!(error.detail.contains("Seed.git"), "{error}");
        assert_nothing_made(root);

        let mut outside = self::plan(root, "one", "codex");
        outside.letter = root.join("brief.txt");
        name_paths(&mut outside);
        let error =
            make_home(root, &outside, &settings(), b"").expect_err("letter outside the home");
        assert_eq!(error.kind, "unsafe-path");
        assert_nothing_made(root);
        make_home(root, &plan, &settings(), b"Sources: seed\n").expect("the names are free again");
    }

    /// ´test:unit:windows-home-cleanup-keeps-foreign-content-and-the-first-error´
    #[test]
    fn windows_home_cleanup_keeps_foreign_content_and_the_first_error() {
        let fixture = parents();
        let root = fixture.path();
        let target = root.join("homes").join("run");
        let (parent, name) = planned(&target).expect("held parent");
        let mut tree = Tree {
            owner: Principal::current().expect("own identity"),
            run: Principal::for_role("alpha", Role::Run("one")).expect("worker identity"),
            made: Vec::new(),
            reports: Vec::new(),
        };
        let run = tree.dir(&parent, name, Rule::OwnerOnly).expect("run");
        tree.file(&run, "own", Rule::RunModifies, b"own")
            .expect("own file");
        drop(run);
        fs::write(target.join("foreign"), b"kept").expect("foreign file");
        let error = tree.undo(LaneError::operation("fixture-create", "first failure"));
        assert_eq!((error.status, error.kind), (2, "home-cleanup"));
        assert!(error.detail.contains("run: "), "{error}");
        assert!(
            error
                .detail
                .ends_with("after fixture-create: first failure"),
            "{error}"
        );
        assert_eq!(listing(&target), [target.join("foreign")].into());
    }

    /// ´test:unit:windows-home-makes-the-sources-that-a-letter-declares´
    #[test]
    fn windows_home_makes_the_sources_that_a_letter_declares() {
        let fixture = parents();
        let root = fixture.path();
        for letter in [
            &b"\xff"[..],
            b"Sources: alpha alpha\n",
            b"Sources: alpha@short\n",
        ] {
            let error = make_home(root, &plan(root, "one", "codex"), &settings(), letter)
                .expect_err("malformed declaration");
            assert_eq!((error.status, error.kind), (2, "letter-sources"));
            assert_nothing_made(root);
        }
        let late = format!("{}Sources: alpha\n", "line\n".repeat(16));
        let unseeded =
            json!([{"name":"alpha","seed":null,"source_identity":null,"seeded_at_unix_ns":null}]);
        for (run, letter, declared) in [
            ("one", "Sources: alpha\n", &unseeded),
            ("two", "\u{feff}Sources: alpha\n", &unseeded),
            ("three", "Title\r\n- SOURCES : alpha\r\n", &unseeded),
            ("four", &late, &json!([])),
        ] {
            let plan = plan(root, run, "codex");
            let report =
                make_home(root, &plan, &settings(), letter.as_bytes()).expect("declared sources");
            assert_eq!(report["declared_sources"], *declared, "{run}");
            assert_eq!(
                plan.home.join(r".local\sources\alpha.git").is_dir(),
                *declared == unseeded,
                "{run}"
            );
            assert_eq!(
                fs::read(&plan.letter).expect("letter"),
                letter.as_bytes(),
                "{run}"
            );
        }
    }

    /// The files that Git makes carry the worker's entry without a second step. A refused seed
    /// comes after Git filled the first repository with read-only objects.
    ///
    /// ´test:unit:windows-home-seeds-sources-or-leaves-nothing-behind´
    #[test]
    fn windows_home_seeds_sources_or_leaves_nothing_behind() {
        crate::launch::checkout::use_host_git();
        let fixture = parents();
        let root = fixture.path();
        let source = crate::launch::seed::fixtures::source(root, "alpha", "tool");
        let runs_only = || {
            assert_eq!(listing(&root.join("homes")), BTreeSet::new());
            assert_eq!(listing(&root.join("runs")), BTreeSet::new());
        };
        let plan = plan(root, "one", "codex");
        let absent = "0".repeat(40);
        let letter = format!("Sources: tool@{} other@{absent}\n", source.seed);
        let error = make_home(root, &plan, &settings(), letter.as_bytes())
            .expect_err("a source that does not exist");
        assert_eq!((error.status, error.kind), (2, "source-seed-path"));
        runs_only();

        let letter = format!("Sources: tool@{}\n", source.seed);
        let report = make_home(root, &plan, &settings(), letter.as_bytes()).expect("seeded source");
        assert_eq!(report["declared_sources"][0]["seed"], source.seed.as_str());
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker identity");
        let bare = plan.home.join(r".local\sources\tool.git");
        let created = report["created"].as_array().expect("created objects");
        for path in listing(&bare) {
            // The seed points `HEAD` at its branch, for which Git makes the file anew.
            let own =
                path != bare.join("HEAD") && created.iter().any(|row| row["path"] == json!(path));
            assert_rule(
                &path,
                if own { "run-modifies" } else { "passed-on" },
                &worker,
            );
        }
        assert!(bare.join(r"refs\seeds\tool").is_file());
    }

    /// ´test:unit:windows-home-with-a-replaceable-git-leaves-nothing-behind´
    #[test]
    fn windows_home_with_a_replaceable_git_leaves_nothing_behind() {
        use crate::launch::checkout::{search_git_in, use_host_git};
        use crate::pinned::fixtures::system_program;

        use_host_git();
        let fixture = parents();
        let root = fixture.path();
        let source = crate::launch::seed::fixtures::source(root, "alpha", "tool");
        let programs = folder(root, "programs", &private());
        let bytes = fs::read(system_program("whoami.exe")).expect("system program");
        open_to_stranger(&file(&programs, "git.exe", &private(), &bytes));
        search_git_in(&programs);
        let letter = format!("Sources: tool@{}\n", source.seed);
        let error = make_home(
            root,
            &plan(root, "one", "codex"),
            &settings(),
            letter.as_bytes(),
        )
        .expect_err("a git that others replace");
        assert_eq!((error.status, error.kind), (2, "owner-program"));
        assert_eq!(listing(&root.join("homes")), BTreeSet::new());
        assert_eq!(listing(&root.join("runs")), BTreeSet::new());
    }

    /// ´test:unit:windows-empty-bare-is-a-repository-for-git´
    #[test]
    fn windows_empty_bare_is_a_repository_for_git() {
        let fixture = parents();
        let root = fixture.path();
        let plan = plan(root, "one", "codex");
        make_home(root, &plan, &settings(), b"Sources: seed\n").expect("home with a source");
        let bare = plan.home.join(r".local\sources\seed.git");
        let worker = Principal::for_role("alpha", Role::Run("one")).expect("worker identity");
        for path in listing(&bare) {
            assert_rule(&path, "run-modifies", &worker);
        }
        for (words, answer) in [
            (&["rev-parse", "--is-bare-repository"][..], "true"),
            (&["symbolic-ref", "HEAD"], "refs/heads/main"),
        ] {
            let output = std::process::Command::new("git")
                .arg("--git-dir")
                .arg(&bare)
                .args(words)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "NUL")
                .output()
                .expect("git");
            assert!(output.status.success(), "{output:?}");
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), answer);
        }
    }

    /// ´test:unit:windows-letter-reader-bounds-the-file-and-its-writers´
    #[test]
    fn windows_letter_reader_bounds_the_file_and_its_writers() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let read = |path: &Path| read_letter(path, Account::Owner);
        let refusal = |path: &Path| {
            let error = read(path).expect_err("refused letter");
            assert_eq!(error.status, 2);
            error.kind
        };
        let limit = usize::try_from(MAX_LETTER).expect("limit");
        let full = file(root, "full", &private(), &vec![b'x'; limit]);
        assert_eq!(read(&full).expect("exact limit").len(), limit);
        let over = file(root, "over", &private(), &vec![b'x'; limit + 1]);
        assert_eq!(refusal(&over), "letter-size");

        let path = file(root, "letter", &private(), b"letter");
        assert_eq!(read(&path).expect("letter"), b"letter");
        junction(&root.join("link"), root);
        assert_eq!(refusal(&root.join("link").join("letter")), "unsafe-path");
        assert_eq!(refusal(&root.join("link")), "letter-read");
        assert_eq!(refusal(&root.join("absent")), "letter-read");
        assert_eq!(refusal(&folder(root, "folder", &private())), "letter-kind");
        assert_eq!(refusal(Path::new("letter")), "unsafe-path");
        assert_eq!(refusal(Path::new("C:letter")), "unsafe-path");

        fs::hard_link(&path, root.join("second")).expect("second name");
        let error = read(&path).expect_err("letter with two names");
        assert!(error.detail.contains("more than one name"), "{error}");
        let open = file(root, "open", &private(), b"letter");
        read(&open).expect("private letter");
        open_to_stranger(&open);
        let error = read(&open).expect_err("letter with a foreign writer");
        assert!(error.detail.contains("untrusted-replacer"), "{error}");
    }

    /// ´test:unit:windows-pinned-parents-stay-inside-their-anchors´
    #[test]
    fn windows_pinned_parents_stay_inside_their_anchors() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let runs = folder(root, "runs", &private());
        let round = folder(&folder(&runs, "one", &private()), "steps", &private());
        let other = folder(root, "other", &private());
        junction(&runs.join("link"), &other);
        let pin = |path: &Path| pin_loop_round(&runs, path, Account::Owner, Account::Owner);
        pin(&round).expect("round");
        for path in [
            runs.clone(),
            other.clone(),
            runs.join("..").join("other"),
            runs.join("link"),
            runs.join("absent"),
        ] {
            let error = pin(&path).expect_err("no round of this root");
            assert_eq!((error.status, error.kind), (2, "unsafe-path"), "{path:?}");
        }
        let error = pin_loop_round(&runs, &round, Account::Owner, Account::Loop)
            .expect_err("role without an identity");
        assert_eq!((error.status, error.kind), (2, "host-unsupported"));

        pin_parent_beneath(&round, &runs, Account::Owner).expect("descendant");
        pin_parent_beneath(&runs, &runs, Account::Owner).expect("the prefix itself");
        assert_eq!(
            pin_parent_beneath(&other, &runs, Account::Owner)
                .expect_err("outside the prefix")
                .kind,
            "unsafe-path"
        );
    }

    /// A temporary folder has the owner's profile above it, which the owner can replace.
    ///
    /// ´test:unit:windows-host-prefix-accepts-only-ancestors-of-the-host´
    #[test]
    fn windows_host_prefix_accepts_only_ancestors_of_the_host() {
        let profile = std::env::home_dir().expect("profile folder");
        verify_host_prefix(&profile, Account::Owner).expect("profile below the host's folder");
        let fixture = tempfile::tempdir().expect("fixture");
        let home = folder(fixture.path(), "home", &private());
        pin_parent(&home, Account::Owner).expect("folder of the owner");
        let error = verify_host_prefix(&home, Account::Owner).expect_err("owner's ancestor");
        assert_eq!((error.status, error.kind), (2, "unsafe-path"));
        assert!(error.detail.contains("host ancestor"), "{error}");
    }

    /// ´test:unit:windows-home-reader-siblings-refuse-by-name´
    #[test]
    fn windows_home_reader_siblings_refuse_by_name() {
        let fixture = tempfile::tempdir().expect("fixture");
        let error = bind_socket_directory(fixture.path(), fixture.path(), Account::Owner)
            .expect_err("socket directory");
        assert_eq!(error.status, 2);
        assert_eq!(
            error.line(),
            "host-unsupported: socket handoff requires a directory of Unix sockets"
        );
        let error = read_allocations(fixture.path()).expect_err("absent ledger");
        assert_eq!((error.status, error.kind), (2, "allocations"));
    }
}
