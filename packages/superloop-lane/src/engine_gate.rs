//! Gate of a confined start, in the role that the box gate has for a container runtime.
//!
//! It judges the finished record and not the inputs of the plan, and it touches no disk.
//! Every path is compared as text, so the start itself still refuses links and replaced
//! objects. The network form is judged last: a refusal for it says that nothing else
//! is wrong with the record.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};
use superloop_cli_common::platform::identity::{Strength, strength};
use superloop_cli_common::platform::process::windows_directory;
use superloop_cli_common::platform::unit::command_line;

use crate::engine::{
    ConfinedPlan, Engine, PlannedGrant, PlannedNetwork, PlannedReach, PlannedRights, WorkerRole,
    run_profile,
};
use crate::error::LaneError;
use crate::host_refusal::detail;
use crate::pinned::path_word;
use crate::settings::{BoxBackend, RuntimeForm, plain_absolute};
use crate::shared_names::CLAUDE_PRINT_ARGUMENTS;

/// The refusal kind of a network form without a measurement.
const UNMEASURED: &str = "unmeasured-combination";

/// Working and temporary folders and the other leaves that a worker may change besides
/// the state folder of its program.
const WORK: &str = r".cache\work";
const TEMPORARY: &str = r".cache\tmp";
const OUTBOX: &str = r".local\outbox";
const SOURCES: &str = r".local\sources";

/// What the gate has to know about the process that starts the worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Starter {
    /// The owner's profile folder.
    pub owner_root: PathBuf,
    /// The host's system folder, which every program needs.
    pub system_root: PathBuf,
    pub strength: Strength,
}

impl Starter {
    /// Observe the calling process and the host.
    ///
    /// # Errors
    ///
    /// Refuses an unreadable token and folders without one plain spelling, and reports a
    /// host that does not name its system folder.
    pub fn observe(owner_root: &Path) -> Result<Self, LaneError> {
        let strength =
            strength().map_err(|error| LaneError::input("worker-identity", detail(&error)))?;
        let system_root = windows_directory()
            .map_err(|error| LaneError::operation("system-root", detail(&error)))?;
        for (kind, path) in [("home", owner_root), ("system-root", system_root.as_path())] {
            if !plain(path) {
                return Err(LaneError::input(
                    kind,
                    format!(
                        "{} has no plain spelling below a drive root",
                        path.display()
                    ),
                ));
            }
        }
        Ok(Self {
            owner_root: native(owner_root),
            system_root: native(&system_root),
            strength,
        })
    }
}

/// Judge the confined record of a plan document and state the result for the plan.
///
/// A network form without a measurement is a result: the plan shows that a start would be
/// refused and why. Every other refusal ends the plan.
///
/// # Errors
///
/// The errors of [`Engine::from_plan`], a declared workspace among them, those of
/// [`confined_gate`], and a container runtime.
pub fn plan_gate(document: &Value, starter: &Starter) -> Result<Value, LaneError> {
    let Engine::Confined(plan) = Engine::from_plan(document)? else {
        return Err(gate("plan names a container runtime"));
    };
    match confined_gate(&plan, starter) {
        Err(error) if error.kind == UNMEASURED => {
            Ok(json!({"refusal": error.line(), "verdict": "refused"}))
        }
        result => result,
    }
}

/// Verify the confinement of one worker immediately before it is planned or started.
///
/// # Errors
///
/// `identity-strength-insufficient` for a starter inside a container;
/// `name-not-representable` for names without a profile; `foreign-root`,
/// `credential-grant`, `writable-input` and `duplicate-grant` for a grant that the run
/// does not have; `script-program` and `unpinned-program`; `unlisted-variable`;
/// `open-network` and `unmeasured-combination` for the network form; `confined-gate` for
/// every other difference from the run's own form.
pub fn confined_gate(plan: &ConfinedPlan, starter: &Starter) -> Result<Value, LaneError> {
    if starter.strength == Strength::Container {
        return Err(LaneError::input(
            "identity-strength-insufficient",
            "a confined start requires the owner's token",
        ));
    }
    let backend = BoxBackend::parse(&plan.backend)?;
    let WorkerRole::Run { loop_name, run } = &plan.role;
    let profile = run_profile(loop_name, run)?;
    if plan.home != lane_home(&starter.owner_root, loop_name, run) {
        return Err(LaneError::input(
            "foreign-root",
            format!("{} is not the home of this run", plan.home.display()),
        ));
    }
    check_tools(plan, starter, loop_name)?;
    check_program(plan, backend)?;
    check_grants(plan, starter, loop_name, backend)?;
    check_environment(plan, starter, backend)?;
    check_command(plan, backend)?;
    if plan.job != job_name(loop_name, run) {
        return Err(gate("kill unit has another name than the run"));
    }
    if plan.limits.memory_bytes == 0
        || plan.limits.processes == 0
        || !(1..=9).contains(&plan.limits.cpu_weight_step)
    {
        return Err(gate("a limit of the kill unit is absent or out of range"));
    }
    match &plan.network {
        PlannedNetwork::None => {}
        PlannedNetwork::Open => {
            return Err(LaneError::input(
                "open-network",
                "a worker reaches its vendor through the proxy of its run only",
            ));
        }
        PlannedNetwork::ViaChannel(name) if *name == proxy_channel(&profile) => {
            return Err(LaneError::input(
                UNMEASURED,
                "a container that reaches its vendor proxy through a channel",
            ));
        }
        PlannedNetwork::ViaChannel(_) => {
            return Err(gate("channel is not that of the run's vendor proxy"));
        }
    }
    Ok(json!({
        "network": "none",
        "starter": if starter.strength == Strength::Entry { "entry" } else { "owner" },
        "verdict": "passed",
    }))
}

fn gate(reason: impl Into<String>) -> LaneError {
    LaneError::input("confined-gate", reason)
}

/// The disposable home of one run below the owner's profile.
pub(crate) fn lane_home(owner_root: &Path, loop_name: &str, run: &str) -> PathBuf {
    owner_root
        .join(r".cache\tmp")
        .join(format!("lane-{loop_name}-{run}"))
}

/// The kill unit of a run's first attempt.
pub(crate) fn job_name(loop_name: &str, run: &str) -> String {
    format!("superloop-lane-{loop_name}-{run}-attempt-1")
}

/// The channel that the vendor proxy of the run with this profile serves.
pub(crate) fn proxy_channel(profile: &str) -> String {
    format!("{profile}.proxy")
}

/// The folder whose files the worker may run.
pub(crate) fn program_folder(tools: &Path) -> PathBuf {
    tools.join("bin")
}

pub(crate) fn program_path(tools: &Path, backend: BoxBackend) -> PathBuf {
    program_folder(tools).join(format!("{}.exe", backend.name()))
}

/// Every part of the home that the worker may use.
///
/// A grant reaches no object that exists already below a folder, so each file that the
/// worker reads is named. The two template files lie in the writable state folder and
/// carry the owner's rule from their creation, so the worker reads but cannot replace
/// them. The projected sign-in file is not granted.
pub(crate) fn home_grants(home: &Path, backend: BoxBackend) -> Vec<PlannedGrant> {
    let state = home.join(backend.state_leaf());
    let [configuration, charter] = backend.template_files().map(|name| state.join(name));
    let read = [
        home.to_owned(),
        home.join("brief.txt"),
        home.join(".gitconfig"),
        home.join(".cache"),
        home.join(".local"),
        configuration,
        charter,
    ];
    let write = [
        state,
        home.join(WORK),
        home.join(TEMPORARY),
        home.join(OUTBOX),
        home.join(SOURCES),
    ];
    read.into_iter()
        .map(read_grant)
        .chain(write.map(|path| PlannedGrant {
            path,
            reach: PlannedReach::Subtree,
            rights: PlannedRights::Modify,
        }))
        .collect()
}

pub(crate) const fn read_grant(path: PathBuf) -> PlannedGrant {
    PlannedGrant {
        path,
        reach: PlannedReach::Object,
        rights: PlannedRights::Read,
    }
}

/// The complete environment of a worker.
pub(crate) fn environment(
    home: &Path,
    backend: BoxBackend,
    system_root: &Path,
) -> Result<BTreeMap<String, String>, LaneError> {
    let temporary = home.join(TEMPORARY);
    let state = home.join(backend.state_leaf());
    let entries: [(&str, &Path); 6] = [
        ("HOME", home),
        ("SystemRoot", system_root),
        ("TEMP", &temporary),
        ("TMP", &temporary),
        ("USERPROFILE", home),
        (backend.home_variable(), &state),
    ];
    entries
        .into_iter()
        .map(|(name, path)| Ok((name.to_owned(), path_word(path, "path-utf8")?)))
        .collect()
}

pub(crate) fn work_folder(home: &Path) -> PathBuf {
    home.join(WORK)
}

/// The words after those that the settings add to the vendor program.
pub(crate) fn vendor_words(
    home: &Path,
    backend: BoxBackend,
    sandbox_mode: &str,
) -> Result<Vec<String>, LaneError> {
    let work = work_folder(home);
    Ok(match backend.metadata().runtime_form {
        RuntimeForm::CodexExec => [
            "exec",
            "--json",
            "--sandbox",
            sandbox_mode,
            "--skip-git-repo-check",
            "-C",
            &path_word(&work, "path-utf8")?,
            "-o",
            &path_word(&work.join("last-message.md"), "path-utf8")?,
            "-",
        ]
        .map(str::to_owned)
        .to_vec(),
        RuntimeForm::ClaudePrint => CLAUDE_PRINT_ARGUMENTS.map(str::to_owned).to_vec(),
    })
}

/// Write a path with the host's separator only, as programs and the gate compare it.
pub(crate) fn native(path: &Path) -> PathBuf {
    path.components().collect()
}

/// Whether a path has one spelling below a drive root. A short name reaches the object of
/// a long one, so text that holds one cannot be compared.
fn plain(path: &Path) -> bool {
    path.to_str().is_some_and(plain_absolute)
        && !path.components().any(|part| {
            let part = part.as_os_str().to_string_lossy();
            part.split('~')
                .skip(1)
                .any(|tail| tail.starts_with(|first: char| first.is_ascii_digit()))
        })
}

/// The names of a path in one letter case, because lookup ignores case.
fn folded(path: &Path) -> Vec<String> {
    path.components()
        .filter(|part| !matches!(part, Component::RootDir))
        .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
        .collect()
}

/// Whether a folded path below the owner's profile lies in a place that holds sign-in
/// data, loop settings or the lock of the confined starts.
fn holds_credentials(below_owner: &[String], loop_name: &str) -> bool {
    below_owner.first().is_some_and(|name| {
        [".codex", ".claude", ".ssh"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    }) || credential_places(loop_name)
        .iter()
        .any(|place| below_owner.starts_with(place))
}

fn credential_places(loop_name: &str) -> [Vec<String>; 3] {
    [
        &[".config", "loops"][..],
        &[".local", "state", "superloop"],
        &[".var", "loops", loop_name, "lanes"],
    ]
    .map(|names| names.iter().map(|name| name.to_lowercase()).collect())
}

/// Accept a tool folder that contains nothing of the owner's and no part of another run.
fn check_tools(plan: &ConfinedPlan, starter: &Starter, loop_name: &str) -> Result<(), LaneError> {
    let refusal =
        |kind, reason: &str| LaneError::input(kind, format!("{}: {reason}", plan.tools.display()));
    if !plain(&plan.tools) {
        return Err(refusal("foreign-root", "tool folder has no plain spelling"));
    }
    let owner = folded(&starter.owner_root);
    let tools = folded(&plan.tools);
    if owner.starts_with(&tools) {
        return Err(refusal(
            "foreign-root",
            "tool folder covers the owner's profile",
        ));
    }
    let Some(below_owner) = tools.strip_prefix(owner.as_slice()) else {
        return Ok(());
    };
    if holds_credentials(below_owner, loop_name) {
        return Err(refusal(
            "credential-grant",
            "tool folder lies among sign-in data or loop settings",
        ));
    }
    let foreign = match below_owner {
        [cache, temporary, ..] if cache == ".cache" && temporary == "tmp" => true,
        [var, loops, rest @ ..] if var == ".var" && loops == "loops" => {
            !matches!(rest, [name, templates, _, ..]
                if *name == loop_name.to_lowercase() && templates == "runner-templates")
        }
        _ => false,
    };
    if foreign {
        return Err(refusal(
            "foreign-root",
            "tool folder lies among the files of runs and loops",
        ));
    }
    Ok(())
}

fn check_program(plan: &ConfinedPlan, backend: BoxBackend) -> Result<(), LaneError> {
    let refusal = |kind, reason: &str| {
        LaneError::input(kind, format!("{}: {reason}", plan.program.path.display()))
    };
    if !plan
        .program
        .path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Err(refusal(
            "script-program",
            "a worker program is an executable image",
        ));
    }
    if plan.program.path != program_path(&plan.tools, backend) {
        return Err(refusal(
            "unpinned-program",
            "program is not the one of the tool folder",
        ));
    }
    if plan.program.sha256.len() != 64
        || !plan
            .program
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(refusal("unpinned-program", "program has no SHA-256 digest"));
    }
    Ok(())
}

/// Accept exactly the run's own parts of the home and read-only files of the tool folder.
fn check_grants(
    plan: &ConfinedPlan,
    starter: &Starter,
    loop_name: &str,
    backend: BoxBackend,
) -> Result<(), LaneError> {
    let owner = folded(&starter.owner_root);
    let home = folded(&plan.home);
    let programs = folded(&program_folder(&plan.tools));
    let expected = home_grants(&plan.home, backend);
    let projection = backend
        .metadata()
        .projection
        .map(|file| folded(&plan.home.join(backend.state_leaf()).join(file.name)));
    let mut seen = BTreeSet::new();
    for grant in &plan.grants {
        let refusal = |kind, reason: &str| {
            LaneError::input(kind, format!("{}: {reason}", grant.path.display()))
        };
        if !plain(&grant.path) {
            return Err(refusal(
                "foreign-root",
                "path has no plain spelling below a drive root",
            ));
        }
        let path = folded(&grant.path);
        if owner.starts_with(&path) {
            return Err(refusal(
                "foreign-root",
                "path covers the owner's whole profile",
            ));
        }
        if projection.as_ref() == Some(&path)
            || path
                .strip_prefix(owner.as_slice())
                .is_some_and(|below_owner| {
                    holds_credentials(below_owner, loop_name)
                        || credential_places(loop_name)
                            .iter()
                            .any(|place| place.starts_with(below_owner))
                })
        {
            return Err(refusal(
                "credential-grant",
                "path reaches sign-in data or loop settings",
            ));
        }
        if path.starts_with(&home) {
            let own = expected
                .iter()
                .find(|own| own.path == grant.path)
                .ok_or_else(|| refusal("foreign-root", "path is no granted part of the home"))?;
            check_reach(grant, own, &refusal)?;
        } else if path.starts_with(&programs) {
            check_reach(grant, &read_grant(grant.path.clone()), &refusal)?;
        } else {
            return Err(refusal(
                "foreign-root",
                "path lies outside the run and its tool folder",
            ));
        }
        if !seen.insert(path) {
            return Err(refusal("duplicate-grant", "path is granted twice"));
        }
    }
    let program = read_grant(plan.program.path.clone());
    if let Some(absent) = expected
        .iter()
        .chain([&program])
        .find(|own| !plan.grants.contains(own))
    {
        return Err(gate(format!("{} is not granted", absent.path.display())));
    }
    Ok(())
}

/// Compare rights and reach with those of the run's own form.
fn check_reach(
    grant: &PlannedGrant,
    own: &PlannedGrant,
    refusal: &impl Fn(&'static str, &str) -> LaneError,
) -> Result<(), LaneError> {
    if (grant.rights, own.rights) == (PlannedRights::Modify, PlannedRights::Read) {
        return Err(refusal(
            "writable-input",
            "the worker only reads its programs, templates and brief",
        ));
    }
    if grant != own {
        return Err(refusal("confined-gate", "rights or reach differ"));
    }
    Ok(())
}

fn check_environment(
    plan: &ConfinedPlan,
    starter: &Starter,
    backend: BoxBackend,
) -> Result<(), LaneError> {
    let expected = environment(&plan.home, backend, &starter.system_root)?;
    if let Some(name) = plan
        .environment
        .keys()
        .find(|name| !expected.contains_key(*name))
    {
        return Err(LaneError::input(
            "unlisted-variable",
            format!("{name} is no variable of a confined worker"),
        ));
    }
    if let Some((name, _)) = expected
        .iter()
        .find(|(name, value)| plan.environment.get(*name) != Some(value))
    {
        return Err(gate(format!("variable {name} is absent or differs")));
    }
    Ok(())
}

fn check_command(plan: &ConfinedPlan, backend: BoxBackend) -> Result<(), LaneError> {
    if matches!(backend.metadata().runtime_form, RuntimeForm::CodexExec)
        && plan
            .arguments
            .windows(2)
            .any(|pair| pair[0] == "--sandbox" && pair[1] != "danger-full-access")
    {
        return Err(gate(
            "Codex must use danger-full-access inside its confinement",
        ));
    }
    let words = vendor_words(&plan.home, backend, "danger-full-access")?;
    if !ends_with_vendor_words(&plan.arguments, &words) {
        return Err(gate("arguments of the vendor program differ"));
    }
    if plan.directory != work_folder(&plan.home) {
        return Err(gate("working directory differs"));
    }
    let arguments = plan.arguments.iter().map(Into::into).collect::<Vec<_>>();
    command_line(&plan.program.path, &arguments).map_err(|error| gate(detail(&error)))?;
    Ok(())
}

/// Whether a command ends with the provider's words. A launch puts the model and effort of
/// its letter directly after `exec`.
fn ends_with_vendor_words(arguments: &[String], words: &[String]) -> bool {
    arguments.ends_with(words)
        || matches!(words, [exec, rest @ ..] if exec == "exec"
            && matches!(arguments.strip_suffix(rest), Some([.., before, model, _, effort, _])
                if before == exec
                    && model == "-m"
                    && effort == "--effort"))
}

/// Two plans of invented paths and the starter that they were written for.
#[cfg(test)]
pub(crate) mod fixtures {
    use serde_json::Value;
    use superloop_cli_common::platform::identity::Strength;

    use super::Starter;
    use crate::engine::{ConfinedPlan, Engine};

    /// A plan with vendor hosts, which needs the proxy channel.
    pub const CODEX: &str = include_str!("../tests/fixtures/plan-confined-codex.json");
    /// A plan without vendor hosts, which has no network.
    pub const CLAUDE: &str = include_str!("../tests/fixtures/plan-confined-claude.json");

    pub fn starter() -> Starter {
        Starter {
            owner_root: r"C:\profiles\owner".into(),
            system_root: r"C:\Windows".into(),
            strength: Strength::Owner,
        }
    }

    pub fn document(text: &str) -> Value {
        serde_json::from_str(text).expect("plan fixture")
    }

    pub fn confined(text: &str) -> ConfinedPlan {
        match Engine::from_plan(&document(text)).expect("confined fixture") {
            Engine::Confined(plan) => *plan,
            Engine::ContainerBox { .. } => panic!("fixture is confined"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use superloop_cli_common::platform::identity::Strength;

    use super::fixtures::{CLAUDE, CODEX, confined, document, starter};
    use super::{Starter, confined_gate, plan_gate, read_grant};
    use crate::engine::{ConfinedPlan, PlannedGrant, PlannedNetwork, PlannedReach, PlannedRights};

    const HOME: &str = r"C:\profiles\owner\.cache\tmp\lane-alpha-r1";

    /// The refusal of the passing fixture after one change.
    fn refused(change: impl FnOnce(&mut ConfinedPlan)) -> &'static str {
        let mut plan = confined(CLAUDE);
        change(&mut plan);
        let error = confined_gate(&plan, &starter()).expect_err("changed record");
        assert_eq!(error.status, 2, "{error}");
        error.kind
    }

    fn granted(path: impl Into<PathBuf>) -> &'static str {
        let path = path.into();
        refused(|plan| plan.grants.push(read_grant(path)))
    }

    /// ´test:unit:windows-confined-gate-passes-the-planned-record´
    #[test]
    fn windows_confined_gate_passes_the_planned_record() {
        let mut starter = starter();
        for (strength, name) in [(Strength::Owner, "owner"), (Strength::Entry, "entry")] {
            starter.strength = strength;
            assert_eq!(
                confined_gate(&confined(CLAUDE), &starter).expect("passed"),
                json!({"network": "none", "starter": name, "verdict": "passed"})
            );
        }
        // Further files of the program folder are readable without being named here.
        let mut plan = confined(CLAUDE);
        let extra = plan.tools.join(r"bin\parts\helper.dll");
        plan.grants.push(read_grant(extra));
        confined_gate(&plan, &starter).expect("further file");
    }

    /// ´test:unit:windows-confined-gate-refuses-a-starter-in-a-container´
    #[test]
    fn windows_confined_gate_refuses_a_starter_in_a_container() {
        let starter = Starter {
            strength: Strength::Container,
            ..starter()
        };
        for text in [CLAUDE, CODEX] {
            let error = confined_gate(&confined(text), &starter).expect_err("container");
            assert_eq!(
                (error.status, error.kind),
                (2, "identity-strength-insufficient")
            );
            assert!(plan_gate(&document(text), &starter).is_err());
        }
    }

    /// ´test:unit:windows-confined-gate-refuses-credential-grants´
    #[test]
    fn windows_confined_gate_refuses_credential_grants() {
        for path in [
            r"C:\profiles\owner\.config\loops\alpha\workers.toml",
            r"C:\profiles\owner\.config\loops",
            r"C:\profiles\owner\.config",
            r"C:\PROFILES\Owner\.CONFIG\Loops\alpha",
            r"C:\profiles\owner\.codex\auth.json",
            r"C:\profiles\owner\.codex-alpha",
            r"C:\profiles\owner\.claude.json",
            r"C:\profiles\owner\.ssh\id",
            r"C:\profiles\owner\.local\state\superloop",
            r"C:\profiles\owner\.local\state",
            r"C:\profiles\owner\.var\loops\alpha\lanes\claude",
            r"C:\profiles\owner\.var\loops\alpha",
            r"C:\profiles\owner\.cache\tmp\lane-alpha-r1\.claude\.credentials.json",
        ] {
            assert_eq!(granted(path), "credential-grant", "{path}");
        }
        let mut plan = confined(CODEX);
        plan.grants
            .push(read_grant(plan.home.join(r".codex\auth.json")));
        let error = confined_gate(&plan, &starter()).expect_err("projected sign-in");
        assert_eq!(error.kind, "credential-grant");
    }

    /// ´test:unit:windows-confined-gate-refuses-foreign-roots´
    #[test]
    fn windows_confined_gate_refuses_foreign_roots() {
        for path in [
            r"C:\",
            r"C:\profiles",
            r"C:\profiles\owner",
            r"c:\Profiles\OWNER",
            r"C:\profiles\other",
            r"C:\profiles\owner\documents",
            r"C:\profiles\owner\.cache\tmp",
            r"C:\profiles\owner\.cache\tmp\lane-alpha-r2",
            r"C:\profiles\owner\.cache\tmp\lane-alpha-r1\.ssh",
            r"C:\profiles\owner\.var\loops\alpha\runs\r1",
            r"C:\profiles\owner\.cache\tmp\lane-alpha-r1\..\lane-alpha-r2",
            r"C:\PROFIL~1\owner\documents",
            r"\\server\share\folder",
            r"C:folder",
            "folder",
        ] {
            assert_eq!(granted(path), "foreign-root", "{path}");
        }
        assert_eq!(
            refused(|plan| {
                let templates = plan.tools.join("settings.json");
                plan.grants.push(read_grant(templates));
            }),
            "foreign-root"
        );
        assert_eq!(
            refused(|plan| plan.home = HOME.replace("r1", "r2").into()),
            "foreign-root"
        );
    }

    /// ´test:unit:windows-confined-gate-refuses-misplaced-tool-folders´
    #[test]
    fn windows_confined_gate_refuses_misplaced_tool_folders() {
        let moved = |tools: &str| {
            let mut plan = confined(CLAUDE);
            let old = std::mem::replace(&mut plan.tools, tools.into());
            let place = |path: &Path| {
                path.strip_prefix(&old)
                    .map_or_else(|_| path.to_owned(), |rest| Path::new(tools).join(rest))
            };
            plan.program.path = place(&plan.program.path);
            for grant in &mut plan.grants {
                grant.path = place(&grant.path);
            }
            confined_gate(&plan, &starter()).map_err(|error| error.kind)
        };
        for tools in [
            r"D:\tools",
            r"C:\profiles\owner\tools",
            r"C:\profiles\owner\.var\loops\alpha\runner-templates\claude\other",
        ] {
            assert!(moved(tools).is_ok(), "{tools}");
        }
        for (tools, kind) in [
            (r"C:\profiles\owner", "foreign-root"),
            (r"C:\profiles", "foreign-root"),
            (r"C:\PROFIL~1\tools", "foreign-root"),
            (r"\\server\share\tools", "foreign-root"),
            (HOME, "foreign-root"),
            (
                r"C:\profiles\owner\.cache\tmp\lane-alpha-r2",
                "foreign-root",
            ),
            (
                r"C:\profiles\owner\.var\loops\beta\runner-templates\claude\x",
                "foreign-root",
            ),
            (
                r"C:\profiles\owner\.var\loops\alpha\runs\r1",
                "foreign-root",
            ),
            (r"C:\profiles\owner\.config\loops\alpha", "credential-grant"),
            (r"C:\profiles\owner\.CLAUDE-alpha", "credential-grant"),
        ] {
            assert_eq!(moved(tools), Err(kind), "{tools}");
        }
    }

    /// ´test:unit:windows-confined-gate-refuses-wider-and-repeated-grants´
    #[test]
    fn windows_confined_gate_refuses_wider_and_repeated_grants() {
        let changed = |path: &Path, change: fn(&mut PlannedGrant)| {
            refused(|plan| {
                let grant = plan
                    .grants
                    .iter_mut()
                    .find(|grant| grant.path == path)
                    .expect("planned grant");
                change(grant);
            })
        };
        let home = Path::new(HOME);
        let program = confined(CLAUDE).program.path;
        for path in [
            program.clone(),
            program.parent().expect("program folder").to_owned(),
            home.to_owned(),
            home.join("brief.txt"),
            home.join(r".claude\settings.json"),
            home.join(r".claude\CLAUDE.md"),
        ] {
            assert_eq!(
                changed(&path, |grant| grant.rights = PlannedRights::Modify),
                "writable-input",
                "{}",
                path.display()
            );
            assert_eq!(
                changed(&path, |grant| grant.reach = PlannedReach::Subtree),
                "confined-gate"
            );
        }
        assert_eq!(
            changed(&home.join(r".cache\work"), |grant| grant.rights =
                PlannedRights::Read),
            "confined-gate"
        );
        for path in [program, home.join("brief.txt")] {
            assert_eq!(granted(path), "duplicate-grant");
        }
        let upper = confined(CLAUDE).tools.join(r"BIN\CLAUDE.EXE");
        assert_eq!(granted(upper), "duplicate-grant");
    }

    /// ´test:unit:windows-confined-gate-requires-every-grant-of-the-run´
    #[test]
    fn windows_confined_gate_requires_every_grant_of_the_run() {
        let plan = confined(CLAUDE);
        for (index, grant) in plan.grants.iter().enumerate() {
            // The program folder may stay unlisted; the program itself may not.
            if grant.path == plan.tools.join("bin") {
                continue;
            }
            assert_eq!(
                refused(|plan| {
                    plan.grants.remove(index);
                }),
                "confined-gate",
                "{}",
                grant.path.display()
            );
        }
    }

    /// ´test:unit:windows-confined-gate-requires-the-pinned-program´
    #[test]
    fn windows_confined_gate_requires_the_pinned_program() {
        for script in ["claude.cmd", "claude.bat", "claude.ps1", "claude"] {
            assert_eq!(
                refused(|plan| plan.program.path.set_file_name(script)),
                "script-program",
                "{script}"
            );
        }
        for program in ["codex.exe", "CLAUDE.exe"] {
            assert_eq!(
                refused(|plan| plan.program.path.set_file_name(program)),
                "unpinned-program"
            );
        }
        for digest in [
            String::new(),
            "a".repeat(63),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            assert_eq!(
                refused(|plan| plan.program.sha256 = digest),
                "unpinned-program"
            );
        }
    }

    /// ´test:unit:windows-confined-gate-takes-the-selected-model-behind-exec-only´
    #[test]
    fn windows_confined_gate_takes_the_selected_model_behind_exec_only() {
        let judged = |words: &[&str]| {
            let mut plan = confined(CODEX);
            plan.network = PlannedNetwork::None;
            let exec = plan.arguments.iter().position(|word| word == "exec");
            let at = exec.expect("exec") + 1;
            plan.arguments
                .splice(at..at, words.iter().map(|word| String::from(*word)));
            confined_gate(&plan, &starter()).map_err(|error| error.kind)
        };
        let selected = ["-m", "model", "--effort", "high"];
        judged(&[]).expect("no model");
        judged(&selected).expect("selected model");
        for words in [
            &selected[..2],
            &["-m", "model", "-c", "sandbox_mode=none"],
            &["-m", "model", "-c", "model_reasoning_effort=high"],
            &["--profile", "-m", "model", "--effort", "high"],
        ] {
            assert_eq!(judged(words), Err("confined-gate"), "{words:?}");
        }
    }

    /// ´test:unit:windows-confined-gate-closes-the-environment´
    #[test]
    fn windows_confined_gate_closes_the_environment() {
        for name in [
            "PATH",
            "ANTHROPIC_API_KEY",
            "CODEX_HOME",
            "HTTPS_PROXY",
            "Temp",
            "SUPERLOOP_STOP_EVENT",
        ] {
            assert_eq!(
                refused(|plan| {
                    plan.environment.insert(name.to_owned(), HOME.to_owned());
                }),
                "unlisted-variable",
                "{name}"
            );
        }
        for name in confined(CLAUDE).environment.into_keys() {
            assert_eq!(
                refused(|plan| {
                    plan.environment
                        .insert(name.clone(), r"C:\profiles\owner".to_owned());
                }),
                "confined-gate",
                "{name}"
            );
            assert_eq!(
                refused(|plan| {
                    plan.environment.remove(&name);
                }),
                "confined-gate"
            );
        }
    }

    /// ´test:unit:windows-confined-gate-judges-the-network-last´
    #[test]
    fn windows_confined_gate_judges_the_network_last() {
        assert_eq!(
            refused(|plan| plan.network = PlannedNetwork::Open),
            "open-network"
        );
        let channel = |name: &str| PlannedNetwork::ViaChannel(name.to_owned());
        assert_eq!(
            refused(|plan| plan.network = channel("superloop.alpha.run.r2.proxy")),
            "confined-gate"
        );
        assert_eq!(
            refused(|plan| plan.network = channel("superloop.alpha.run.r1.proxy")),
            "unmeasured-combination"
        );
        assert_eq!(
            refused(|plan| {
                plan.network = channel("superloop.alpha.run.r1.proxy");
                plan.limits.processes = 0;
            }),
            "confined-gate"
        );
    }

    /// Only the missing measurement is a result; another fault ends the plan although
    /// the network form would be refused as well.
    ///
    /// ´test:unit:windows-plan-gate-shows-the-missing-measurement-only´
    #[test]
    fn windows_plan_gate_shows_the_missing_measurement_only() {
        let result = plan_gate(&document(CODEX), &starter()).expect("shown result");
        assert_eq!(result["verdict"], "refused");
        assert!(
            result["refusal"]
                .as_str()
                .is_some_and(|line| line.starts_with("unmeasured-combination: "))
        );
        let mut open = document(CODEX);
        open["confinement"]["network"] = json!("open");
        assert_eq!(
            plan_gate(&open, &starter()).expect_err("open network").kind,
            "open-network"
        );
        // The fixture workspace belongs to run R.
        let mut declared = document(CLAUDE);
        declared["run"] = json!("R");
        declared["compute_workspace"] = crate::plan::fixture_workspace_snapshot();
        assert_eq!(
            plan_gate(&declared, &starter())
                .expect_err("workspace")
                .line(),
            "host-unsupported: a declared workspace requires file handles of a Linux file system"
        );
        declared["compute_workspace"] = Value::Null;
        assert_eq!(
            plan_gate(&declared, &starter())
                .expect_err("malformed workspace")
                .kind,
            "door-workspace-protocol-refusal"
        );
        assert_eq!(
            plan_gate(&json!({"runtime_argv": []}), &starter())
                .expect_err("container runtime")
                .kind,
            "confined-gate"
        );
    }

    /// The places of all single values below a value.
    fn leaves(value: &Value, place: &str, found: &mut Vec<String>) {
        match value {
            Value::Object(fields) => {
                for (name, value) in fields {
                    leaves(value, &format!("{place}/{name}"), found);
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    leaves(value, &format!("{place}/{index}"), found);
                }
            }
            _ => found.push(place.to_owned()),
        }
    }

    /// ´test:unit:windows-confined-gate-notices-every-changed-field´
    #[test]
    fn windows_confined_gate_notices_every_changed_field() {
        for text in [CODEX, CLAUDE] {
            let plan = document(text);
            let mut places = Vec::new();
            leaves(&plan["confinement"], "/confinement", &mut places);
            leaves(&plan["resources"], "/resources", &mut places);
            assert!(places.len() > 50, "{}", places.len());
            for place in places {
                let value = plan.pointer(&place).expect("place");
                let others = match (value.as_str(), value.as_u64()) {
                    (Some(text), _) => vec![json!(format!("{text}x"))],
                    // Neighbouring shares can request the same weight.
                    (_, Some(shares)) if place.ends_with("/cpu_shares") => {
                        vec![json!(0), json!(shares * 2)]
                    }
                    (_, Some(number)) => vec![json!(0), json!(number + 1)],
                    _ => vec![json!(0)],
                };
                for other in others {
                    let mut changed = plan.clone();
                    *changed.pointer_mut(&place).expect("place") = other.clone();
                    let result = plan_gate(&changed, &starter());
                    assert!(result.is_err(), "{place} {other}: {result:?}");
                }
            }
        }
    }
}
