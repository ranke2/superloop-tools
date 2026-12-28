//! Windows sibling of the start in `launch.rs`: the checks of a launch, its reservation and
//! home, the helper, the driver, and the end of an interrupted run.
//!
//! The order of the checks is that of Linux. The checked tool folder and the confined gate
//! take the place of the container program and its image, and one process does what Linux
//! hands to a private namespace. An account number becomes a role and a descriptor a held
//! directory. A started child is the kill unit that owns it, so a launcher that ends takes
//! its helper and its driver with it.
//!
//! A start needs the worker's sign-in and a measured network form. Whatever refuses one of
//! them is named by a dry run and ends a start before its first write.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::windows::io::{AsHandle as _, BorrowedHandle};
use std::os::windows::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    AccessError, apply, create_new_with, revoke_principal, verify_exact,
    verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Entry, EntryKind, link_count};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::lock::{FileLock, LockMode};
use superloop_cli_common::platform::process::{ProcessStamp, priority};
use superloop_cli_common::platform::unit::{Limits, StartRecord, Stream, Unit, Wait, spawn};

use super::{
    DeclaredSource, LaunchModel, LaunchRequest, RECORD_HOST, attempt_belongs_to_round,
    backend_program_check, compare_pinned_plan, completed_recovery_guidance, declared_sources,
    differing_plan_keys, driver_completion, driver_identity, driver_runtime_contract,
    entry_interface, failed_driver_recovery, helper_control_warnings, helper_identity,
    helper_parent_end, helper_parent_identity, helper_stopped_end, initial_reservation,
    insert_fresh_model, installed_generation, interrupted_report_step,
    interrupted_settlement_success, journal_interrupted_reaping, launch_environment,
    launch_process_start, launcher_identity, letters, lock_mailbox, lock_run_preparation,
    lock_runs_root, observer_identity, persist_recovery_field, persist_settlement_field,
    planned_step_dir, preview_backend_gate, publish_interrupted_phase, publish_reservation,
    read_reservation, reaping, record_dispatch_letter, report, reservation_path,
    retain_startup_refusal, retire, rotation_source_bytes, rounds, select_worker_profile,
    settings_path, settlement_observer_ready, steering,
};
use crate::account::{Account, caller};
use crate::build::tool_folder::read_report;
use crate::build::{self, CODEX_EXEC_OPTIONS, hex_digest, payload, read_digest, sha256};
use crate::container_helper::{ProcessPresence, host_launch_bound, process_presence};
use crate::credential;
use crate::door::Scope;
use crate::engine::{ConfinedPlan, Engine, run_profile};
use crate::engine_gate::{Starter, confined_gate, program_folder, vendor_words};
use crate::error::LaneError;
use crate::held::{DRIVEN_HOLD_LIMIT, HOLD_LIMIT, HeldLock, within_hold_limit};
use crate::home;
use crate::host_refusal::{detail, refused};
use crate::pinned::{
    hold_directory, hold_executable, owner_executable, path_word, private_policy, read_private,
    read_private_optional, trusted,
};
use crate::plan::Plan;
use crate::settings::{BoxBackend, Settings};

const CONFINED: &str = "a confined worker runtime";
const EVIDENCE: &str = "a verified owner and access rule beneath a held directory";
/// The first line that a helper writes to standard output once it serves its channel.
pub const HELPER_READY: &str = "superloop-lane-helper ready";
/// The words around the letter's path in the prompt of a first round.
pub const FIRST_PROMPT_START: &str = "Read ";
pub const FIRST_PROMPT_END: &str =
    " and carry out the work it describes, reporting as the brief asks.";
/// Time in which a helper becomes ready. It includes the wait of the helper for a held
/// record, so a helper that hangs without ending is noticed only after it.
const HELPER_READY_BOUND: Duration = Duration::from_secs(30 + HOLD_LIMIT.as_secs());
/// Time in which a helper ends after a stop request. It includes the wait of the helper for
/// the held evidence of its last attempt.
pub const HELPER_STOP_BOUND: Duration = Duration::from_secs(90 + HOLD_LIMIT.as_secs());
/// Bound of a forced end, as for the removal of a container.
pub const END_BOUND: Duration = Duration::from_secs(30);
/// Exit status of a process that this launcher ended by force.
pub const STOPPED: u32 = 1;
const POLL: Duration = Duration::from_millis(20);
const EVIDENCE_BYTES_MAX: usize = 65_536;
const REPLY_BYTES_MAX: u64 = 1_048_576;

/// What a start asks of the host and of other programs. Tests answer in their place.
trait Outside {
    fn entry_version(
        &self,
        entry: &Path,
        owner_home: &Path,
        environment: &BTreeMap<String, String>,
    ) -> Result<String, LaneError>;
    fn driver_contract(
        &self,
        driver: &Path,
        owner_home: &Path,
        environment: &BTreeMap<String, String>,
        backend: BoxBackend,
        preview: bool,
    ) -> Result<&'static str, LaneError>;
    fn hold_home(&self, owner_home: &Path) -> Result<Dir, LaneError>;
    /// Whether a run can receive its sign-in at all. Opens no path.
    fn admit_sign_in(&self, backend: BoxBackend) -> Result<(), LaneError>;
    /// Check the owner's sign-in, and renew it when due, before a run exists.
    fn renew_sign_in(
        &self,
        owner_home: &Path,
        loop_name: &str,
        backend: BoxBackend,
    ) -> Result<(), LaneError>;
    /// Give the created home its sign-in.
    fn project_sign_in(
        &self,
        owner_home: &Path,
        loop_name: &str,
        run_home: &Path,
        backend: BoxBackend,
    ) -> Result<(), LaneError>;
}

struct Host;

impl Outside for Host {
    fn entry_version(
        &self,
        entry: &Path,
        owner_home: &Path,
        environment: &BTreeMap<String, String>,
    ) -> Result<String, LaneError> {
        entry_interface(entry, owner_home, environment)
    }

    fn driver_contract(
        &self,
        driver: &Path,
        owner_home: &Path,
        environment: &BTreeMap<String, String>,
        backend: BoxBackend,
        preview: bool,
    ) -> Result<&'static str, LaneError> {
        driver_runtime_contract(driver, owner_home, environment, backend, preview)
    }

    fn hold_home(&self, owner_home: &Path) -> Result<Dir, LaneError> {
        home::verify_host_prefix(owner_home, caller())
    }

    fn admit_sign_in(&self, backend: BoxBackend) -> Result<(), LaneError> {
        credential::admit_projection(backend)
    }

    fn renew_sign_in(
        &self,
        owner_home: &Path,
        loop_name: &str,
        backend: BoxBackend,
    ) -> Result<(), LaneError> {
        credential::preflight(owner_home, loop_name, backend)
    }

    fn project_sign_in(
        &self,
        owner_home: &Path,
        loop_name: &str,
        run_home: &Path,
        backend: BoxBackend,
    ) -> Result<(), LaneError> {
        credential::prepare_run(owner_home, loop_name, run_home, backend)
    }
}

/// Preview or start one supervised worker round.
///
/// # Errors
///
/// Refuses missing grants and pins, an unmeasured network form and a missing sign-in before
/// it creates a home or starts a helper.
pub fn run(owner_home: &Path, request: &LaunchRequest) -> Result<Value, LaneError> {
    run_with_failure_report(owner_home, request, &mut |_| {})
}

/// Run a launch and hand an unsaved report to the caller if publication refuses.
///
/// # Errors
///
/// Refuses failed preflight, launch, settlement, or report publication.
pub fn run_with_failure_report(
    owner_home: &Path,
    request: &LaunchRequest,
    on_failure: &mut dyn FnMut(&Value),
) -> Result<Value, LaneError> {
    let lane_bin = std::env::current_exe()
        .map_err(|error| LaneError::operation("launch-program", error.to_string()))?;
    run_with_program(owner_home, request, on_failure, &lane_bin)
}

/// Continue a run with `--round`. For a first launch, refuse the options without a Windows
/// form, then check and start with a named helper.
pub fn run_with_program(
    owner_home: &Path,
    request: &LaunchRequest,
    on_failure: &mut dyn FnMut(&Value),
    lane_bin: &Path,
) -> Result<Value, LaneError> {
    if request.round.is_some() {
        return rounds::resume(owner_home, request, on_failure, lane_bin);
    }
    for (asked, command, property) in [
        (
            request.observe,
            "launch --observe",
            "a measured network observer",
        ),
        (
            request.compute_workspace.is_some(),
            "launch --compute-workspace",
            "file handles of a Linux file system",
        ),
        (
            request.door_scope == Scope::Work,
            "launch --door-scope work",
            "a verified door installation",
        ),
    ] {
        if asked {
            return Err(refused(command, property));
        }
    }
    launch(owner_home, request, on_failure, lane_bin, &Host)
}

/// Take the shared lock of the loop's configuration, unless the loop is paused.
///
/// The caller keeps the lock until the worker has started, so no installation changes
/// the templates between the reading of its generation and their use.
pub fn held_configuration(
    owner_home: &Path,
    request: &LaunchRequest,
) -> Result<HeldLock, LaneError> {
    // The names form the path of the lock file, so they are checked before it is opened.
    loop_home::validate_name(&request.loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    if !crate::valid_run_name(&request.run) {
        return Err(LaneError::input(
            "run-name",
            format!("bad run name: {}", request.run),
        ));
    }
    let config = owner_home.join(".config/loops").join(&request.loop_name);
    let configuration = crate::door_node::lock_loop_config(&config, true)?;
    super::admission::ensure_open(&config, Account::Owner, &request.loop_name)?;
    Ok(configuration)
}

/// Load the plan of a launch under the lock of [`held_configuration`].
fn held_plan(
    owner_home: &Path,
    request: &LaunchRequest,
) -> Result<(HeldLock, Plan, Settings), LaneError> {
    let configuration = held_configuration(owner_home, request)?;
    let load = if request.dry_run {
        crate::load_launch_preview_plan
    } else {
        crate::load_launch_plan
    };
    let (plan, settings) = load(
        owner_home,
        &request.loop_name,
        &request.run,
        request.backend,
    )?;
    Ok((configuration, plan, settings))
}

/// What the checks before the first write established.
struct Checked {
    backend: BoxBackend,
    root: PathBuf,
    entry: PathBuf,
    entry_version: String,
    environment: BTreeMap<String, String>,
    driver: PathBuf,
    driver_contract: &'static str,
    driver_sha256: String,
    letter: Vec<u8>,
    stop: bool,
    sources: Vec<DeclaredSource>,
    selection: LaunchModel,
    gate: Value,
    /// What keeps a start from its first write although every other check passed.
    refusals: Vec<LaneError>,
    /// The entry, the helper and the driver, held until the driver has ended: the entry
    /// starts the driver at a time that this process does not see.
    _programs: [File; 3],
    /// The template's texts and programs, held until the entry has started, when the lock
    /// of the configuration ends as well.
    template: Vec<File>,
}

/// Hold the texts and the granted programs of the template, so that every later comparison
/// by path reads the bytes that the run receives. The limits are those of
/// [`hold_executable`].
fn hold_template(plan: &Plan, settings: &Settings) -> Result<Vec<File>, LaneError> {
    let backend = BoxBackend::from_plan(&plan.document)?;
    let template = backend.template_dir(settings)?;
    let record = confined(plan)?;
    let folder = program_folder(&template);
    let trusted = trusted(caller())?;
    let programs = record.grants.iter().map(|grant| grant.path.clone());
    std::iter::once("manifest")
        .chain(backend.template_files())
        .map(|name| template.join(name))
        .chain(programs.filter(|path| path.starts_with(&folder) && *path != folder))
        .map(|path| {
            let refusal = |reason: String| {
                LaneError::input("template-pin", format!("{}: {reason}", path.display()))
            };
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(refusal("path names no file".into()));
            };
            let (parent, name) = (hold_directory(parent, caller())?, Path::new(name));
            // A granted folder carries no bytes to hold.
            if parent.open_dir(name, Access::Traverse).is_ok() {
                return Ok(None);
            }
            let mut file = parent
                .hold_file(name)
                .map_err(|error| refusal(detail(&error)))?;
            verify_only_trusted_can_replace(file.as_handle(), &trusted)
                .map_err(|error| refusal(detail(&error)))?;
            if link_count(file.as_handle()).map_err(|error| refusal(detail(&error)))? != 1 {
                return Err(refusal("file has more than one name".into()));
            }
            if path == record.program.path
                && read_digest(&mut file).map_err(|error| refusal(error.to_string()))?
                    != record.program.sha256
            {
                return Err(template_differs(&path));
            }
            Ok(Some(file))
        })
        .filter_map(Result::transpose)
        .collect()
}

pub fn confined(plan: &Plan) -> Result<ConfinedPlan, LaneError> {
    match Engine::from_plan(&plan.document)? {
        Engine::Confined(confined) => Ok(*confined),
        Engine::ContainerBox { .. } => Err(LaneError::input(
            "engine",
            "the plan names no confined start",
        )),
    }
}

/// Bind the letter's model to the plan. For Codex the words stand directly after `exec`, as
/// on Linux, for Claude before the provider's own.
pub fn select_launch_model(plan: &mut Plan, selection: &Value) -> Result<(), LaneError> {
    let backend = BoxBackend::from_plan(&plan.document)?;
    let word = |key: &str| {
        selection[key]
            .as_str()
            .ok_or_else(|| LaneError::input("plan-json", format!("{key} is absent")))
    };
    let (model, effort) = (word("model")?, word("effort")?);
    let words = match backend {
        BoxBackend::Codex => ["-m", model, "--effort", effort],
        BoxBackend::Claude => ["--model", model, "--effort", effort],
    }
    .map(str::to_owned);
    let mut record = confined(plan)?;
    let own = vendor_words(&record.home, backend, "danger-full-access")?;
    if !record.arguments.ends_with(&own) {
        return Err(LaneError::input(
            "plan-json",
            "the arguments of the vendor program differ",
        ));
    }
    let behind_exec = usize::from(backend == BoxBackend::Codex);
    let at = record.arguments.len() - own.len() + behind_exec;
    record.arguments.splice(at..at, words);
    plan.document["confinement"] = serde_json::to_value(record)
        .map_err(|error| LaneError::operation("plan-json", error.to_string()))?;
    plan.document["model_selection"] = selection.clone();
    Ok(())
}

fn runs_root(plan: &Plan) -> Result<&Path, LaneError> {
    plan.driver_dir
        .parent()
        .ok_or_else(|| LaneError::input("runs-root", "run has no parent"))
}

pub fn identity_dir(driver_dir: &Path) -> Result<PathBuf, LaneError> {
    let run = driver_dir.file_name().and_then(|name| name.to_str());
    let run = run.ok_or_else(|| LaneError::input("runs-root", "run has no name"))?;
    Ok(driver_dir.with_file_name(format!(".launch-{run}")))
}

fn letter_bytes(request: &LaunchRequest, owner_home: &Path) -> Result<Vec<u8>, LaneError> {
    request.rotation_source.as_ref().map_or_else(
        || home::read_letter(&request.letter, caller()),
        |source| rotation_source_bytes(&source.file, &source.digest, owner_home, caller()),
    )
}

/// Make every check that changes nothing, in the order of Linux. An interrupted run keeps
/// the model that its record names.
fn check(
    owner_home: &Path,
    request: &LaunchRequest,
    lane_bin: &Path,
    outside: &dyn Outside,
    plan: &mut Plan,
    settings: &Settings,
    recovering: Option<&Value>,
) -> Result<Checked, LaneError> {
    let missing = |key: &str| LaneError::input("missing-setting", format!("{key} is absent"));
    let backend = BoxBackend::from_plan(&plan.document)?;
    let entry = settings
        .entry_bin
        .clone()
        .ok_or_else(|| missing("entry_bin"))?;
    let held_entry = hold_executable(&entry, caller())?;
    let environment = launch_environment(owner_home)?;
    let entry_version = outside.entry_version(&entry, owner_home, &environment)?;
    if settings.sandbox_mode != "danger-full-access" {
        return Err(LaneError::input(
            "confined-gate",
            "sandbox_mode must be danger-full-access inside the confinement",
        ));
    }
    let root = runs_root(plan)?.to_path_buf();
    check_mount_roots(plan, settings, owner_home)?;
    path_word(lane_bin, "owner-program")?;
    let held_lane = hold_executable(lane_bin, caller())?;
    let letter = letter_bytes(request, owner_home)?;
    let stop = letters::stop_declaration(&letter)?;
    let sources = declared_sources(&letter)?;
    let selection =
        LaunchModel::select(&letter, request.model.as_deref(), request.effort.as_deref())?
            .dispatch(
                recovering,
                backend,
                &credential::sign_in_dir(owner_home, &request.loop_name),
            )?;
    select_launch_model(plan, &selection.record())?;
    let driver = settings
        .driver_bin
        .clone()
        .ok_or_else(|| missing("driver_bin"))?;
    let mut held_driver = hold_executable(&driver, caller())?;
    let driver_contract =
        outside.driver_contract(&driver, owner_home, &environment, backend, request.dry_run)?;
    let driver_sha256 = read_digest(&mut held_driver).map_err(|error| {
        LaneError::operation("driver-contract", format!("{}: {error}", driver.display()))
    })?;
    let template = hold_template(plan, settings)?;
    check_pins(plan, settings, owner_home, request.observe, false)?;
    installed_proxy(owner_home, request)?;
    let mut refusals = Vec::new();
    let gate = match confined_gate(&confined(plan)?, &Starter::observe(owner_home)?) {
        Ok(gate) => gate,
        // The plan reader names this one refusal as a result, and so does a dry run.
        Err(error) if error.kind == "unmeasured-combination" => {
            let gate = json!({"refusal": error.line(), "verdict": "refused"});
            refusals.push(error);
            gate
        }
        Err(error) => return Err(error),
    };
    if let Err(error) = outside.admit_sign_in(backend) {
        refusals.push(error);
    }
    plan.document["confined_gate"] = gate.clone();
    Ok(Checked {
        backend,
        root,
        entry,
        entry_version,
        environment,
        driver,
        driver_contract,
        driver_sha256,
        letter,
        stop,
        sources,
        selection,
        gate,
        refusals,
        _programs: [held_entry, held_lane, held_driver],
        template,
    })
}

/// The words of the entry for the first round of a run.
fn entry_argv(
    driver: &Path,
    plan: &Plan,
    request: &LaunchRequest,
    directory: &Path,
    selection: &LaunchModel,
) -> Result<Vec<String>, LaneError> {
    let mut argv = entry_argv_round(
        driver,
        plan,
        &request.loop_name,
        &request.run,
        "dispatch",
        request.budget,
        Some(directory),
        None,
        None,
    )?;
    insert_fresh_model(&mut argv, selection);
    Ok(argv)
}

fn launch(
    owner_home: &Path,
    request: &LaunchRequest,
    on_failure: &mut dyn FnMut(&Value),
    lane_bin: &Path,
    outside: &dyn Outside,
) -> Result<Value, LaneError> {
    let started = Instant::now();
    let (configuration, mut plan, settings) = held_plan(owner_home, request)?;
    let reservation = reservation_path(runs_root(&plan)?, &request.run);
    let recovering = read_reservation(&reservation)?
        .filter(|saved| saved["phase"] == "started" || failed_driver_recovery(saved));
    let mut checked = check(
        owner_home,
        request,
        lane_bin,
        outside,
        &mut plan,
        &settings,
        recovering.as_ref(),
    )?;
    refuse_digest(request)?;
    if let Some(saved) = recovering {
        plan.retain_attempt_wall(&saved["plan"])?;
        return interrupted_launch(
            owner_home, request, &plan, &saved, lane_bin, started, on_failure,
        );
    }
    let scope = launch_run_scope(&request.loop_name)?;
    let dead =
        preview_dead_preparation(owner_home, &checked.root, &request.loop_name, &request.run)?;
    let (profile, skipped) = {
        // Taking the lock creates its file, which a dry run must not do.
        let _lock = (!request.dry_run)
            .then(|| lock_runs_root(&checked.root, false, caller()))
            .transpose()?;
        select_worker_profile(&checked.root, &request.loop_name, &request.run)?
    };
    // The retirement of a dead preparation moves its home aside.
    if dead["state"] == "none" && std::fs::symlink_metadata(&plan.home).is_ok() {
        return Err(LaneError::input(
            "already-exists",
            format!("{} already exists", plan.home.display()),
        ));
    }
    let held_home = outside.hold_home(owner_home)?;
    let held_runs = home::pin_parent(&checked.root, caller())?;
    let homes = plan
        .home
        .parent()
        .ok_or_else(|| LaneError::input("home", "worker home has no parent"))?;
    home::pin_parent(homes, caller())?;
    let fresh_dir = planned_step_dir(&plan, "dispatch")?;
    let argv = entry_argv(
        &checked.driver,
        &plan,
        request,
        &fresh_dir,
        &checked.selection,
    )?;
    if request.dry_run {
        return preview_report(
            owner_home, request, &plan, &checked, lane_bin, &profile, &skipped, &dead, &argv,
            started,
        );
    }
    if !checked.refusals.is_empty() {
        return Err(checked.refusals.swap_remove(0));
    }
    let retired = retire_dead_preparation(owner_home, request, &dead)?;
    let guards = (configuration, std::mem::take(&mut checked.template));
    let start = Start {
        owner_home,
        request,
        lane_bin,
        outside,
        checked: &checked,
        reservation: &reservation,
        held_home: &held_home,
        held_runs: &held_runs,
    };
    let _lease = lock_run_preparation(&checked.root, &request.run, caller())?;
    // Another launch may have made and ended this run while this one waited. From here on
    // a record is this launch's own, so a failure may complete it.
    if read_reservation(&reservation)?.is_some() {
        return Err(changed_reservation());
    }
    let (preparation, record, helper) =
        start.prepare(&plan, &fresh_dir, scope).map_err(|error| {
            // Without a record nothing of this run was written.
            if matches!(read_reservation(&reservation), Ok(None)) {
                return error;
            }
            let saved = record_failed_pre_driver(&reservation, &error);
            retain_startup_refusal(error, saved)
        })?;
    let mut report = start.drive(
        &plan,
        argv,
        guards,
        &preparation,
        &record,
        helper,
        on_failure,
        started,
    )?;
    // The saved report has a fixed set of fields, so only the answer names the archive.
    if let Some(retired) = retired {
        report["dead_preparation_retired"] = retired;
    }
    Ok(report)
}

/// What a dry run reports: every checked fact, and what would keep a start from its first
/// write.
#[expect(
    clippy::too_many_arguments,
    reason = "each value is one part of the report"
)]
fn preview_report(
    owner_home: &Path,
    request: &LaunchRequest,
    plan: &Plan,
    checked: &Checked,
    lane_bin: &Path,
    profile: &str,
    skipped: &[String],
    dead: &Value,
    argv: &[String],
    started: Instant,
) -> Result<Value, LaneError> {
    preview_backend_gate(owner_home, &request.loop_name, checked.backend)?;
    let mut preview = plan.document.clone();
    preview["declared_sources"] = json!(
        checked
            .sources
            .iter()
            .map(|source| json!({"name":source.name,"seed":source.seed}))
            .collect::<Vec<_>>()
    );
    preview["reservation_census"] = json!({"skipped_count":skipped.len(),"skipped_names":skipped});
    let mut report = json!({
        "schema":1, "command":"launch", "dry_run":true, "observe":false, "enforcing":true,
        "plan":preview, "confined_gate":checked.gate, "network":checked.gate["network"],
        "start_refusals":checked.refusals.iter().map(LaneError::line).collect::<Vec<_>>(),
        "dead_preparation":dead,
        "checks_performed":[
            "entry program and its interface version",
            backend_program_check(checked.backend),
            "granted paths outside the home",
            "letter, model selection and declared sources",
            "driver runtime contract",
            "installation record, build report, templates and vendor program",
            "confined gate",
            "worker profile and run records",
            "owner home, runs root and homes folder",
        ],
        "checks_on_launch":[
            "worker profile recheck under exclusive lock",
            "owner sign-in and its projection",
            "templates and vendor program after the home exists",
            "helper readiness",
            "readback settlement",
        ],
        "driver_sha256":checked.driver_sha256, "driver_contract":checked.driver_contract,
        "entry_interface":checked.entry_version,
        "selection":{"backend":checked.backend.name(),"worker_profile":profile,"model":checked.selection.record()},
        "helper_argv":{"program":lane_bin,"argv":helper_argv(&plan.driver_dir, owner_home, &checked.root)?},
        "invocation":{"program":checked.entry,"argv":argv},
        "environment":checked.environment, "changed":false,
        "wall_seconds":started.elapsed().as_secs_f64(),
    });
    if let Some(request) = &checked.selection.request {
        report["selection"]["model_request"] = request.clone();
        report["selection"]["resolution"] =
            json!("Preview only. Dispatch reads the catalogue again.");
    }
    Ok(report)
}

/// The parts of a start that every step after the checks uses.
struct Start<'a> {
    owner_home: &'a Path,
    request: &'a LaunchRequest,
    lane_bin: &'a Path,
    outside: &'a dyn Outside,
    checked: &'a Checked,
    reservation: &'a Path,
    held_home: &'a Dir,
    held_runs: &'a Dir,
}

type Helper = (Unit, ProcessStamp, JoinHandle<Vec<u8>>);

impl Start<'_> {
    fn record(&self) -> Result<Value, LaneError> {
        read_reservation(self.reservation)?.ok_or_else(|| {
            LaneError::input("helper-session", "protected run reservation is absent")
        })
    }

    /// Reserve the run, make its home and runtime and start its helper. An error leaves the
    /// record for the caller to complete.
    fn prepare(
        &self,
        plan: &Plan,
        fresh_dir: &Path,
        scope: Option<Value>,
    ) -> Result<(Value, Value, Helper), LaneError> {
        let (request, checked) = (self.request, self.checked);
        let preparation = private_make(self.owner_home, request, checked, self.outside)?;
        {
            let _mailbox = lock_mailbox(&checked.root, &request.run, caller())?;
            let mut record = self.record()?;
            record_dispatch_letter(
                &mut record,
                request.budget,
                &checked.letter,
                checked.stop,
                letters::unix_ns()?,
                self.owner_home,
                fresh_dir,
            )?;
            record["driver_sha256"] = json!(checked.driver_sha256);
            record["driver_contract"] = json!(checked.driver_contract);
            publish_reservation(self.reservation, &record)?;
        }
        private_prepare_runtime(
            self.owner_home,
            &checked.root,
            &request.loop_name,
            &request.run,
            self.outside,
        )?;
        {
            let _mailbox = lock_mailbox(&checked.root, &request.run, caller())?;
            let mut record = self.record()?;
            if let Some(scope) = scope {
                record["run_scope"] = scope;
            }
            record["helper_spawn_state"] = json!("starting");
            publish_reservation(self.reservation, &record)?;
        }
        let helper = start_helper_observed(
            request,
            plan,
            self.owner_home,
            &checked.environment,
            self.held_home,
            &checked.root,
            self.held_runs,
            self.lane_bin,
            // The started helper writes the same record.
            |pid, start| rounds::record_helper_parent(self.reservation, pid, start),
        )?;
        Ok((preparation, self.record()?, helper))
    }

    /// Run the driver beside its helper, end both and settle the round. `guards` are the
    /// configuration lock and the held template.
    #[expect(clippy::too_many_arguments, reason = "each value has one owner")]
    #[expect(
        clippy::too_many_lines,
        reason = "the order of the ends is one sequence"
    )]
    fn drive(
        &self,
        plan: &Plan,
        argv: Vec<String>,
        guards: (HeldLock, Vec<File>),
        preparation: &Value,
        record: &Value,
        (helper, helper_start, helper_stderr): Helper,
        on_failure: &mut dyn FnMut(&Value),
        started: Instant,
    ) -> Result<Value, LaneError> {
        let (request, checked, reservation) = (self.request, self.checked, self.reservation);
        let mut driver_started = false;
        let mut child_end = build::ChildEnd::default();
        let result = host_launch_bound(record).and_then(|bound| {
            build::run_checked_with_pid(
                &checked.entry,
                argv,
                &checked.environment,
                self.owner_home,
                bound,
                "driver-launch",
                &mut child_end,
                |pid| {
                    within_hold_limit(DRIVEN_HOLD_LIMIT, || {
                        let _mailbox = lock_mailbox(&checked.root, &request.run, caller())?;
                        let mut record = self.record()?;
                        if record["phase"] != "preparing"
                            || record["loop"] != request.loop_name
                            || record["run"] != request.run
                        {
                            return Err(LaneError::input(
                                "helper-session",
                                "reservation changed before driver start",
                            ));
                        }
                        record["driver_entry_pid"] = json!(pid);
                        record["driver_entry_start"] = json!(launch_process_start(pid)?);
                        publish_reservation(reservation, &record)
                    })?;
                    driver_started = true;
                    drop(guards);
                    Ok(())
                },
            )
        });
        let successful = result.as_ref().map_or(Ok(()), |output| {
            record_fresh_step_directory(plan, &request.run, output)
        });
        persist_settlement_field(
            reservation,
            "driver_end",
            driver_completion(&result, driver_started, &child_end),
        )?;
        let mut helper_stop =
            stop_helper_with_bound(&helper, plan, self.held_runs, HELPER_STOP_BOUND);
        // What the helper left ends with it, so its own exit is not the end of its unit.
        let emptied = matches!(helper.end(STOPPED, END_BOUND), Ok(true));
        if let Ok(Wait::Exited(code)) = helper.wait(Some(Duration::ZERO)) {
            persist_settlement_field(
                reservation,
                "helper_end",
                helper_stopped_end(
                    helper.process_id(),
                    helper_start.as_raw(),
                    ExitStatus::from_raw(code),
                    &helper_stop,
                ),
            )?;
        }
        if emptied && let Err(error) = &mut helper_stop {
            let bytes = helper_stderr.join().unwrap_or_default();
            error
                .detail
                .push_str(&build::bounded_diagnostic_lines(&bytes));
        }
        let observer_end = json!({"state":"not-started","socket":{"state":"not-applicable"}});
        persist_settlement_field(reservation, "observer_end", observer_end.clone())?;
        helper_stop?;
        persist_settlement_field(reservation, "observation_end", json!("completed"))?;
        let settlement = private_settle(self.owner_home, plan, &request.loop_name, &request.run)
            .map(|report| report.to_string());
        persist_settlement_field(
            reservation,
            "readback_end",
            json!(
                settlement
                    .as_ref()
                    .map_or_else(LaneError::line, |_| "completed".into())
            ),
        )?;
        let reaped = reaping::own_units_report(emptied && child_end.emptied);
        persist_settlement_field(reservation, "reaping", reaped.clone())?;
        let reaping = reaping::reaping_verdict(&reaped);
        let settled = result.is_ok()
            && successful.is_ok()
            && settlement.is_ok()
            && settlement_observer_ready(&observer_end, "not-started", false)
            && reaping.is_ok();
        let record = {
            let _mailbox = lock_mailbox(&checked.root, &request.run, caller())?;
            let mut record = self.record()?;
            if !settled {
                let round = record["rounds"]
                    .as_array_mut()
                    .and_then(|rounds| rounds.last_mut())
                    .ok_or_else(|| LaneError::input("round-record", "active round is absent"))?;
                round["phase"] = json!("failed");
                if round["settlement_error"].is_null()
                    && let Err(error) = &settlement
                {
                    round["settlement_error"] = json!(error.line());
                }
                if result.is_ok()
                    && let Err(error) = &reaping
                {
                    round["settlement_error"] = json!(error.line());
                }
            }
            record["phase"] = json!(if settled { "settled" } else { "failed" });
            record["observer_state"] = json!("not-started");
            record["settlement_uncertain"] = json!(false);
            publish_reservation(reservation, &record)?;
            record
        };
        let step = record["active_round"]
            .as_str()
            .ok_or_else(|| LaneError::input("launch-report", "active round is absent"))?;
        let settlement_report = report::settlement_result(
            &settlement,
            &request.loop_name,
            &request.run,
            step,
            &record,
        )?;
        let output = result.as_ref().map_or_else(LaneError::line, Clone::clone);
        let publication = report::recorded_publication(&record)?;
        let report = json!({
            "schema":1, "command":"launch", "dry_run":false, "observe":false, "enforcing":true,
            "observed":null, "home":plan.home,
            "driver_dir":plan.driver_dir, "round_dir":report::round_dir(plan, &record, None)?,
            "preparation":preparation.to_string(), "model_request":record.get("model_request"),
            "driver_report":output.trim_end(),
            "settlement":settlement_report, "credential_publication":publication,
            "evidence":"driver directory outside home",
            "wall_seconds":started.elapsed().as_secs_f64(),
        });
        if let Err(settlement_error) = settlement {
            report::finish_with_fallback(
                self.held_runs,
                &request.run,
                None,
                report.clone(),
                on_failure,
            )?;
            let error = result
                .err()
                .or_else(|| successful.err())
                .unwrap_or(settlement_error);
            return Err(report::reported_refusal(
                error,
                &report,
                &checked.root,
                &request.loop_name,
                &request.run,
                None,
            ));
        }
        result?;
        successful?;
        reaping?;
        report::finish_with_fallback(self.held_runs, &request.run, None, report, on_failure)
    }
}

/// Require a successful report line of the first round and record its directory.
fn record_fresh_step_directory(plan: &Plan, run: &str, output: &str) -> Result<(), LaneError> {
    let line = output.lines().last().unwrap_or_default();
    let exit = line
        .split_whitespace()
        .find_map(|field| field.strip_prefix("exit="));
    if exit != Some("0") {
        return Err(LaneError::input(
            "round-record",
            "fresh driver terminal report is not successful",
        ));
    }
    rounds::record_step_directory(plan, run, "dispatch", output)
}

/// Lock the record at its path in the runs root against every other writer.
fn lock_record(reservation: &Path) -> Result<HeldLock, LaneError> {
    let run = reservation
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(".reservation-")?.strip_suffix(".json"));
    let (Some(root), Some(run)) = (reservation.parent(), run) else {
        return Err(LaneError::input(
            "launch-reservation",
            "reservation name is malformed",
        ));
    };
    lock_mailbox(root, run, caller())
}

/// Complete the record of a run that failed before its driver.
fn record_failed_pre_driver(reservation: &Path, reason: &LaneError) -> Result<(), LaneError> {
    let _mailbox = lock_record(reservation)?;
    let mut record = read_reservation(reservation)?.ok_or_else(|| {
        LaneError::input(
            "launch-reservation",
            "protected reservation vanished before failure record",
        )
    })?;
    record["phase"] = json!("failed");
    record["pre_driver_failure"] = json!(reason.line());
    record["driver_end"] = json!({"state":"not-started"});
    if record["helper_end"]["state"] != "completed" {
        record["helper_end"] = if record["helper_spawn_state"] == "not-started" {
            json!({"state":"not-started"})
        } else {
            json!({"state":"failed","detail":reason.line()})
        };
    }
    if let Some(round) = record["rounds"]
        .as_array_mut()
        .and_then(|rounds| rounds.last_mut())
    {
        round["phase"] = json!("failed");
        round["ended_by"] = json!("failed-at-start");
        round["settlement_error"] = json!(reason.line());
    }
    record["observer_end"] = json!({"state":"not-started","socket":{"state":"not-applicable"}});
    record["observer_state"] = json!("not-started");
    record["settlement_uncertain"] = json!(false);
    publish_reservation(reservation, &record)
}

/// The run unit that encloses this launcher, if its environment names one.
///
/// A launcher without one owns the units of its helper and its driver itself, so both end
/// with it, and no unit is recorded that nobody measured.
pub fn launch_run_scope(loop_name: &str) -> Result<Option<Value>, LaneError> {
    if std::env::var_os("SUPERLOOP_RUN_SCOPE_UNIT").is_none() {
        return Ok(None);
    }
    reaping::current_scope(loop_name).map(Some)
}

/// Check the vendor proxy of the finished installation, or a named one with equal bytes.
pub fn installed_proxy(owner_home: &Path, request: &LaunchRequest) -> Result<PathBuf, LaneError> {
    let record = installed_generation(owner_home, &request.loop_name)?;
    let recorded = |key: &str| {
        record[key]
            .as_str()
            .ok_or_else(|| LaneError::input("install-generation", format!("{key} is absent")))
    };
    let selected = match &request.proxy_bin {
        Some(proxy) => proxy.clone(),
        None => PathBuf::from(recorded("proxy_bin")?),
    };
    owner_executable(&selected, caller())?;
    if sha256(&selected)? != recorded("proxy_sha256")? {
        return Err(LaneError::input(
            "proxy-program",
            "proxy executable differs from the pilot generation",
        ));
    }
    Ok(selected)
}

/// The words that enter the loop and start its driver, as on Linux. The brief is named by
/// its path in the run's own home.
#[expect(clippy::too_many_arguments, reason = "the Unix sibling takes the same")]
pub fn entry_argv_round(
    driver: &Path,
    plan: &Plan,
    loop_name: &str,
    run: &str,
    step: &str,
    budget: u64,
    fresh_dir: Option<&Path>,
    resume: Option<(&str, &Path, &LaunchModel)>,
    mail: Option<&Value>,
) -> Result<Vec<String>, LaneError> {
    if step != "dispatch" || mail.is_some() {
        return Err(refused(
            "driver arguments of a mailed round",
            "a mail store",
        ));
    }
    let backend = BoxBackend::from_plan(&plan.document)?;
    let run_dir = path_word(&plan.driver_dir, "run-directory")?;
    let letter = path_word(&plan.letter, "letter-path")?;
    let budget = budget.to_string();
    let driver = path_word(driver, "driver-program")?;
    let mut argv = [
        "driver-launch",
        loop_name,
        run,
        "--driver-bin",
        &driver,
        "--run-dir",
        &run_dir,
        "--backend",
        backend.name(),
        "--",
        "-t",
        &budget,
        "-n",
        step,
        "-C",
        &run_dir,
        "-s",
        "workspace-write",
    ]
    .map(str::to_owned)
    .to_vec();
    if let Some(directory) = fresh_dir {
        argv.extend(["-d".into(), path_word(directory, "round-directory")?]);
    }
    if let Some((thread, prior_dir, selection)) = resume {
        argv.extend([
            "-r".into(),
            thread.into(),
            "-d".into(),
            path_word(prior_dir, "round-directory")?,
            "-m".into(),
            selection.model.clone(),
            "-e".into(),
            selection.effort.clone(),
        ]);
    }
    argv.extend([
        "--step-letter".into(),
        letter.clone(),
        format!("{FIRST_PROMPT_START}{letter}{FIRST_PROMPT_END}"),
    ]);
    Ok(argv)
}

/// Check every granted path that exists before the home: it lies in the program folder of
/// this backend's template, no link leads to it, and only trusted accounts can replace it.
pub fn check_mount_roots(
    plan: &Plan,
    settings: &Settings,
    _owner_home: &Path,
) -> Result<(), LaneError> {
    let backend = BoxBackend::from_plan(&plan.document)?;
    let programs = program_folder(&backend.template_dir(settings)?);
    let refusal = |path: &Path, reason: &str| {
        LaneError::input("mount-source", format!("{}: {reason}", path.display()))
    };
    let trusted = trusted(caller())?;
    for grant in confined(plan)?.grants {
        let path = grant.path.as_path();
        if path.starts_with(&plan.home) {
            continue;
        }
        if !path.starts_with(&programs) {
            return Err(refusal(
                path,
                "a granted path lies outside the run and its tools",
            ));
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(refusal(path, "path names no object"));
        };
        let parent = hold_directory(parent, caller())?;
        let name = Path::new(name);
        let failed = |error: &dyn std::error::Error| refusal(path, &detail(error));
        if let Ok(folder) = parent.open_dir(name, Access::Traverse) {
            verify_only_trusted_can_replace(folder.as_handle(), &trusted)
                .map_err(|error| failed(&error))?;
            continue;
        }
        let file = parent
            .open_file(name, Access::Read)
            .map_err(|error| failed(&error))?;
        verify_only_trusted_can_replace(file.as_handle(), &trusted)
            .map_err(|error| failed(&error))?;
        if link_count(file.as_handle()).map_err(|error| failed(&error))? != 1 {
            return Err(refusal(path, "file has more than one name"));
        }
    }
    Ok(())
}

/// Compare the plan with the settings, the finished installation, the build report and the
/// bytes of the template, which the caller holds.
pub fn check_pins(
    plan: &Plan,
    settings: &Settings,
    owner_home: &Path,
    observed: bool,
    identity_created: bool,
) -> Result<(), LaneError> {
    if observed {
        return Err(refused("launch --observe", "a measured network observer"));
    }
    let backend = BoxBackend::from_plan(&plan.document)?;
    let vendor = backend.metadata().vendor;
    let loop_name = plan.document["loop"].as_str().unwrap_or_default();
    let image = settings
        .image_digest
        .as_deref()
        .ok_or_else(|| LaneError::input("missing-setting", "image_digest is absent"))?;
    let template = backend.template_dir(settings)?;
    let generation = installed_generation(owner_home, loop_name)?;
    let folder_key = match backend {
        BoxBackend::Codex => "template_dir",
        BoxBackend::Claude => "claude_template_dir",
    };
    if generation["phase"] != "complete"
        || generation["image_digest"] != image
        || (generation[folder_key].as_str().map(Path::new) != Some(template.as_path())
            && generation["template_dir"].as_str().map(Path::new) != Some(template.as_path()))
    {
        return Err(LaneError::input(
            "install-generation",
            format!(
                "the installation differs from workers.toml; run install --pilot {loop_name} first"
            ),
        ));
    }
    let report_path = settings_path(owner_home, loop_name).with_file_name("image-build.json");
    let build_refusal = |reason: &str| {
        LaneError::input(
            "build-report",
            format!("{}: {reason}", report_path.display()),
        )
    };
    let report =
        read_report(owner_home, &report_path)?.ok_or_else(|| build_refusal("report is absent"))?;
    if report["image_digest"] != image {
        return Err(build_refusal("image_digest differs from workers.toml"));
    }
    let record = confined(plan)?;
    let program = record.program.sha256.as_str();
    let probe = &report[format!("{}_exec_probe", backend.name())];
    if report[vendor.hash_key] != program || probe[vendor.hash_key] != program {
        return Err(build_refusal(
            "the measured program is not the planned one; run build again",
        ));
    }
    check_probed_options(backend, &record.arguments, probe)?;
    if generation[vendor.hash_key] != program || sha256(&record.program.path)? != program {
        return Err(template_differs(&record.program.path));
    }
    check_template(backend, &template, image, &record)?;
    if identity_created {
        verify_private_dir(&identity_dir(&plan.driver_dir)?, "worker-identity")?;
    }
    Ok(())
}

fn template_differs(path: &Path) -> LaneError {
    LaneError::input(
        "template-pin",
        format!("{} differs from the installation", path.display()),
    )
}

/// Compare the texts and programs of a template with its manifest, and the programs with
/// the granted paths.
fn check_template(
    backend: BoxBackend,
    template: &Path,
    image: &str,
    record: &ConfinedPlan,
) -> Result<(), LaneError> {
    let anchor = template
        .parent()
        .ok_or_else(|| LaneError::input("template-pin", "template has no parent"))?;
    let read = |name: &str| {
        read_private(
            anchor,
            &template.join(name),
            caller(),
            0o600,
            EVIDENCE_BYTES_MAX,
        )
    };
    let manifest: Value = serde_json::from_slice(&read("manifest")?)
        .map_err(|error| LaneError::input("template-pin", format!("manifest: {error}")))?;
    if manifest["image_digest"] != image {
        return Err(template_differs(&template.join("manifest")));
    }
    for (name, key) in backend
        .template_files()
        .into_iter()
        .zip(["config_sha256", "charter_sha256"])
    {
        if manifest[key] != hex_digest(&read(name)?) {
            return Err(template_differs(&template.join(name)));
        }
    }
    let folder = program_folder(template);
    let listed = manifest["programs"]
        .as_array()
        .ok_or_else(|| template_differs(&template.join("manifest")))?;
    let granted = record
        .grants
        .iter()
        .filter(|grant| grant.path.starts_with(&folder) && grant.path != folder)
        .count();
    if granted != listed.len() {
        return Err(template_differs(&folder));
    }
    for tool in listed {
        let path = folder.join(tool["name"].as_str().unwrap_or_default());
        if tool["sha256"] != sha256(&path)? {
            return Err(template_differs(&path));
        }
    }
    Ok(())
}

/// Require that the measured help of the program names every planned option. Words that the
/// settings put before `exec` are no part of that help and stay unjudged, as on Linux.
fn check_probed_options(
    backend: BoxBackend,
    arguments: &[String],
    probe: &Value,
) -> Result<(), LaneError> {
    let (argv, required) = match backend {
        BoxBackend::Codex => (json!(["exec", "--help"]), json!(CODEX_EXEC_OPTIONS)),
        BoxBackend::Claude => (json!(["--help"]), json!(payload::CLAUDE_EXEC_OPTIONS)),
    };
    if probe["argv"] != argv || probe["required_options"] != required {
        return Err(LaneError::input(
            "backend-exec-help",
            "the probe measured another command or other options; run build",
        ));
    }
    let help = probe["stdout"].as_str().unwrap_or_default();
    let named = |option: &str| {
        help.split(|part: char| part.is_whitespace() || matches!(part, ',' | '=' | '['))
            .any(|word| word == option)
    };
    let exec = arguments.iter().position(|word| word == "exec");
    let options = arguments[exec.map_or(0, |at| at + 1)..]
        .iter()
        .filter(|word| word.starts_with('-') && *word != "-");
    for option in options {
        if !named(option) {
            return Err(LaneError::input(
                "backend-exec-help",
                format!("planned option {option} is absent from the measured help; run build"),
            ));
        }
    }
    Ok(())
}

/// Require a directory with exactly the owner's private rule, reached without a link.
fn verify_private_dir(path: &Path, kind: &'static str) -> Result<(), LaneError> {
    let held = hold_directory(path, caller())?;
    verify_exact(held.as_handle(), &private_policy(caller(), 0o700)?)
        .map_err(|error| LaneError::input(kind, format!("{}: {}", path.display(), detail(&error))))
}

/// Rebuild the plan of a recorded run from the current settings and compare both.
pub fn pinned_plan_from_record(
    owner_home: &Path,
    loop_name: &str,
    run: &str,
    record: &Value,
) -> Result<(Plan, Settings), LaneError> {
    let backend = BoxBackend::from_plan(&record["plan"])?;
    let (mut plan, settings) = crate::load_launch_plan(owner_home, loop_name, run, Some(backend))?;
    if record["loop"] != loop_name
        || record["run"] != run
        || record["worker_profile"] != run_profile(loop_name, run)?.as_str()
        || record["plan"]["driver_dir"] != plan.driver_dir.display().to_string()
    {
        return Err(LaneError::input(
            "plan-read",
            "protected plan names another run",
        ));
    }
    let first = record["active_round"].is_null() || record["active_round"] == "dispatch";
    // The copy in the home is the letter that the launch checked; its source may change.
    let bytes = if first {
        home::read_letter(&plan.letter, caller())?
    } else {
        steering::retained_letter(&plan, record)?
    };
    if first && let Some(expected) = record["rotation_source_sha256"].as_str() {
        let actual = hex_digest(&bytes);
        if actual != expected {
            return Err(LaneError::input(
                "rotate-source",
                format!("expected digest {expected} differs from inbox digest {actual}"),
            ));
        }
    }
    let recorded = &record["model_selection"];
    let selection = LaunchModel::select(
        &bytes,
        recorded["model"].as_str(),
        recorded["effort"].as_str(),
    )?
    .pinned(recorded, record.get("model_request"));
    let same = if first {
        selection.record() == *recorded
    } else {
        selection.model == recorded["model"] && selection.effort == recorded["effort"]
    };
    if !same {
        return Err(LaneError::input(
            "letter-model",
            "letter declaration differs from the recorded model selection",
        ));
    }
    select_launch_model(&mut plan, recorded)?;
    plan.retain_workspace(&record["plan"])?;
    plan.retain_attempt_wall(&record["plan"])?;
    compare_pinned_plan(&record["plan"], &plan.document)?;
    Ok((plan, settings))
}

const ATTEMPT_ERRORS: [&str; 5] = [
    "stream_error",
    "wait_error",
    "stop_error",
    "thread_error",
    "post_start_error",
];

/// Whether the worker of a complete end record was seen to be gone.
fn attempt_ended(path: &Path, number: i32, evidence: &Value) -> Result<bool, LaneError> {
    if evidence["schema"] != 1
        || evidence["attempt"] != number
        || evidence["bounded"] != true
        || evidence["status"].as_i64().is_none()
        || !evidence["stream_errors"].is_array()
        || ATTEMPT_ERRORS
            .iter()
            .any(|key| evidence.get(*key).is_none())
    {
        return Err(LaneError::input(
            "settlement-attempt",
            format!("{} is incomplete", path.display()),
        ));
    }
    match evidence["removal"]["state"].as_str() {
        Some("removed" | "absent") => Ok(true),
        Some("pending" | "failed") => Ok(false),
        _ => Err(LaneError::input(
            "settlement-uncertain",
            format!("{} has no recognized removal evidence", path.display()),
        )),
    }
}

/// Judge the start and end records of a round's attempts, as on Linux. Missing evidence
/// needs the statement that the unit of the run is gone.
pub fn attempt_evidence_complete(
    driver_dir: &Path,
    record: &Value,
    mut unit_absent: impl FnMut() -> Result<bool, LaneError>,
) -> Result<Value, LaneError> {
    let (Some(root), Some(run)) = (
        driver_dir.parent(),
        driver_dir.file_name().and_then(|name| name.to_str()),
    ) else {
        return Err(LaneError::input(
            "settlement-attempt",
            "path names no run directory",
        ));
    };
    let custody = root.join(format!(".launch-{run}"));
    verify_private_dir(&custody, "settlement-attempt")?;
    let read = |name: &str| -> Result<Option<Value>, LaneError> {
        let path = custody.join(name);
        let refusal = |reason: String| {
            LaneError::input(
                "settlement-attempt",
                format!("{}: {reason}", path.display()),
            )
        };
        read_private_optional(root, &path, caller(), 0o600, EVIDENCE_BYTES_MAX)
            .map_err(|error| refusal(error.line()))?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|error| refusal(error.to_string())))
            .transpose()
    };
    let refusal = |name: &str, reason: &str| {
        LaneError::input(
            "settlement-attempt",
            format!("{} {reason}", custody.join(name).display()),
        )
    };
    let mut attempts = Vec::new();
    let (mut missing, mut gap, mut unfinished, mut retry) = (false, false, false, false);
    for number in 1..=4 {
        let start_name = format!("container-attempt-{number}.start.json");
        let start = read(&start_name)?;
        if let Some(marker) = &start {
            if !attempt_belongs_to_round(marker, record) {
                missing = true;
                continue;
            }
            if marker["schema"] != 1
                || marker["attempt"] != number
                || marker["state"] != "started"
                || !marker["container_name"].is_string()
            {
                return Err(refusal(&start_name, "is incomplete"));
            }
        }
        let name = format!("container-attempt-{number}.status.json");
        let Some(evidence) = read(&name)? else {
            missing = true;
            unfinished |= start.is_some();
            continue;
        };
        if start.is_none() {
            return Err(refusal(&name, "has no protected start"));
        }
        gap |= missing;
        if !attempt_belongs_to_round(&evidence, record) {
            missing = true;
            unfinished = true;
            continue;
        }
        unfinished |= !attempt_ended(&custody.join(&name), number, &evidence)?;
        let clean = evidence["stream_errors"]
            .as_array()
            .is_some_and(Vec::is_empty)
            && ATTEMPT_ERRORS.iter().all(|key| evidence[*key].is_null());
        retry = evidence["status"] != 0 && evidence["capacity_evidence"] == true;
        attempts.push(json!({"attempt":number,"status":evidence["status"],"removal":evidence["removal"]["state"],"error_free":clean,"capacity_evidence":evidence["capacity_evidence"]}));
    }
    let incomplete = attempts.is_empty() || gap || unfinished || retry;
    if incomplete
        && !unit_absent().map_err(|error| LaneError::input("settlement-uncertain", error.line()))?
    {
        return Err(LaneError::input(
            "settlement-uncertain",
            "the absence of the run unit is not established",
        ));
    }
    Ok(
        json!({"state":if incomplete { "absence-confirmed-with-missing-evidence" } else { "complete" },"attempts":attempts,"container_absence_checked":incomplete}),
    )
}

/// Judge whether an interrupted run can be settled. Changes nothing.
fn interrupted_settlement(
    record: &Value,
    plan: &Plan,
    letter: &Path,
    mut presence: impl FnMut(u32, u64) -> ProcessPresence,
    unit_absent: impl FnMut() -> Result<bool, LaneError>,
) -> Result<Value, LaneError> {
    if reaping::recovery_verdict(record).is_ok() {
        return Err(LaneError::input(
            "launch-report",
            format!(
                "interrupted settlement already completed; {}",
                completed_recovery_guidance(record)
            ),
        ));
    }
    if record["model_selection"].is_null() {
        return Err(LaneError::input(
            "launch-reservation",
            "older started reservation has no model selection",
        ));
    }
    if record["plan"] != plan.document || record["letter_source"] != json!(letter) {
        return Err(LaneError::input(
            "launch-reservation",
            format!(
                "started reservation differs from this plan or letter; differing plan keys: {}",
                differing_plan_keys(&record["plan"], &plan.document)
            ),
        ));
    }
    if observer_identity(record)?.is_some() {
        return Err(LaneError::input(
            "settlement-identity",
            "observer identity differs from launch mode",
        ));
    }
    let mut identities = json!({"observer":null});
    for (name, identity) in [
        ("launcher", launcher_identity(record)?),
        ("driver", driver_identity(record)?),
        ("helper", helper_identity(record)?),
        ("helper_parent", helper_parent_identity(record)?),
    ] {
        let (pid, start) = identity.ok_or_else(|| {
            LaneError::input("settlement-identity", format!("{name} identity is absent"))
        })?;
        match presence(pid, start) {
            ProcessPresence::Absent => {}
            ProcessPresence::Present => {
                return Err(LaneError::input(
                    "launch-busy",
                    format!("{name} is still alive"),
                ));
            }
            ProcessPresence::Unknown => {
                return Err(LaneError::input(
                    "settlement-uncertain",
                    format!("{name} absence cannot be established"),
                ));
            }
        }
        identities[name] = json!([pid, start]);
    }
    let attempts = attempt_evidence_complete(&plan.driver_dir, record, unit_absent)?;
    Ok(
        json!({"state":"would-complete-interrupted-settlement","identities":identities,"presence":"all-absent","attempt_evidence":attempts,"existing_ends":{"driver":record["driver_end"],"helper":record["helper_end"],"observer":record["observer_end"],"observation":record["observation_end"],"readback":record["readback_end"]}}),
    )
}

fn refuse_digest(request: &LaunchRequest) -> Result<(), LaneError> {
    if request.expect_digest.is_some() {
        return Err(LaneError::input(
            "settlement-digest",
            "no recovery of this host publishes a digest to expect",
        ));
    }
    Ok(())
}

/// Preview or settle a run whose launcher ended early. No new worker starts.
pub fn interrupted_launch(
    owner_home: &Path,
    request: &LaunchRequest,
    plan: &Plan,
    saved: &Value,
    lane_bin: &Path,
    started: Instant,
    on_failure: &mut dyn FnMut(&Value),
) -> Result<Value, LaneError> {
    refuse_digest(request)?;
    // A continuation names no letter, so the recorded source stands for it, as on Linux.
    let letter = if request.round.is_some() {
        saved["letter_source"].as_str().map(Path::new)
    } else {
        Some(request.letter.as_path())
    }
    .ok_or_else(|| LaneError::input("launch-reservation", "recorded letter source is absent"))?;
    let runs = home::pin_parent(runs_root(plan)?, caller())?;
    let step = interrupted_report_step(saved)?;
    report::require_unoccupied(&runs, &request.run, step).map_err(|mut error| {
        if error.kind == "launch-report" {
            error.detail.push_str("; ");
            error.detail.push_str(completed_recovery_guidance(saved));
        }
        error
    })?;
    let preview = interrupted_settlement(saved, plan, letter, process_presence, || {
        reaping::run_unit_absent(saved)
    })?;
    // The completion writes each end before it reaps, so its last refusal comes first.
    let admitted = reaping::run_unit_absent(saved).and_then(|absent| {
        if absent {
            return Ok(());
        }
        Err(LaneError::input(
            "launch-busy",
            "the run unit is still held; repeat the launch when its owner has ended",
        ))
    });
    if request.dry_run {
        let refusals = admitted
            .err()
            .iter()
            .map(LaneError::line)
            .collect::<Vec<_>>();
        return Ok(
            json!({"schema":1,"command":"launch","dry_run":true,"plan":plan.document,"interrupted_settlement":preview,"start_refusals":refusals,"checks_performed":["interrupted settlement process identities and complete attempt evidence"],"changed":false,"wall_seconds":started.elapsed().as_secs_f64()}),
        );
    }
    admitted?;
    complete_interrupted_launch(
        owner_home,
        request,
        plan,
        saved,
        lane_bin,
        started,
        on_failure,
        process_presence,
        |record| reaping::reap_interrupted_scope(record, owner_home),
    )
}

/// Complete the ends that an interrupted run lacks and publish its phase.
///
/// The final report of an absent driver is not taken as its end, so a run whose launcher
/// recorded no driver end settles as failed.
#[expect(clippy::too_many_arguments, reason = "the Unix sibling takes more")]
pub fn complete_interrupted_launch(
    owner_home: &Path,
    request: &LaunchRequest,
    plan: &Plan,
    saved: &Value,
    _lane_bin: &Path,
    started: Instant,
    on_failure: &mut dyn FnMut(&Value),
    presence: impl FnMut(u32, u64) -> ProcessPresence,
    reap: impl FnOnce(&Value) -> Result<Value, LaneError>,
) -> Result<Value, LaneError> {
    let root = runs_root(plan)?;
    let reservation = reservation_path(root, &request.run);
    let letter = saved["letter_source"].as_str().ok_or_else(|| {
        LaneError::input("launch-reservation", "recorded letter source is absent")
    })?;
    let step = interrupted_report_step(saved)?;
    let round_dir = report::round_dir(plan, saved, step)?;
    let _lease = lock_run_preparation(root, &request.run, caller())?;
    if read_reservation(&reservation)?.as_ref() != Some(saved) {
        return Err(LaneError::input(
            "launch-reservation",
            "reservation changed before recovery; repeat the launch dry run",
        ));
    }
    let runs = home::pin_parent(root, caller())?;
    let decision = interrupted_settlement(saved, plan, Path::new(letter), presence, || {
        reaping::run_unit_absent(saved)
    })?;
    let ends = [
        ("driver_end", json!({"state":"absent-on-recovery"})),
        (
            "helper_end",
            json!({"state":"absent-on-recovery","pid":saved["helper_pid"],"start":saved["helper_start"]}),
        ),
        (
            "observer_end",
            json!({"state":"not-started","socket":{"state":"not-applicable"}}),
        ),
        ("observation_end", json!("completed")),
    ];
    let mut current = saved.clone();
    for (field, end) in ends {
        if current[field].is_null() {
            current = persist_recovery_field(&reservation, field, end)?;
        }
    }
    if current["readback_end"].is_null() {
        let end = private_settle(owner_home, plan, &request.loop_name, &request.run)
            .map_or_else(|error| error.line(), |_| "completed".into());
        current = persist_recovery_field(&reservation, "readback_end", json!(end))?;
    }
    let (current, reaping_error) =
        journal_interrupted_reaping(&reservation, &current, &decision, reap)?;
    let evidence = &decision["attempt_evidence"];
    let success = interrupted_settlement_success(&current, evidence) && reaping_error.is_none();
    let current = publish_interrupted_phase(&reservation, &current, success, evidence, caller())?;
    if let Some(error) = reaping_error {
        return Err(error);
    }
    let ended_by = current["rounds"]
        .as_array()
        .and_then(|rounds| rounds.last())
        .map_or(Value::Null, |round| round["ended_by"].clone());
    let completed = json!({"state":"completed-interrupted-settlement","phase":current["phase"],"ended_by":ended_by,"attempt_evidence":evidence,"observer_socket":current["observer_end"]["socket"]});
    let report = json!({"schema":1,"command":"launch","dry_run":false,"model_request":saved.get("model_request"),"interrupted_settlement":completed,"home":plan.home,"driver_dir":plan.driver_dir,"round_dir":round_dir,"wall_seconds":started.elapsed().as_secs_f64()});
    report::finish_with_fallback(&runs, &request.run, step, report, on_failure)
}

/// Record the worker's reply and the end of its round.
pub fn private_settle(
    owner_home: &Path,
    plan: &Plan,
    loop_name: &str,
    run: &str,
) -> Result<Value, LaneError> {
    verify_settlement_driver_dir(&plan.driver_dir, caller())?;
    let (_, reconciliation) = letters::reconcile_run(plan, run, owner_home, caller(), true)?;
    let readback = rounds::recover_step_directory(plan, run)
        .and_then(|()| record_readback_with_owner(plan, loop_name, run, true, caller()))
        .map_err(|error| {
            let saved = rounds::record_failed_settlement(plan, run, &error);
            retain_startup_refusal(error, saved)
        })?;
    rounds::record_settlement_with_recovery(plan, run, &readback, false)?;
    let settled = read_reservation(&reservation_path(runs_root(plan)?, run))?
        .ok_or_else(|| LaneError::input("round-end", "settled reservation is absent"))?;
    let ended_by = rounds::settled_round_end(&settled)?;
    Ok(
        json!({"schema":1,"command":"settle-evidence","driver_dir":plan.driver_dir,"paths_changed":0,"letter_reconciliation":reconciliation,"readback":readback,"ended_by":ended_by}),
    )
}

/// Require that the run directory carries exactly its owner's private rule. The role of
/// the loop needs the loop's name, which this interface does not carry.
pub fn verify_settlement_driver_dir(root: &Path, loop_account: Account) -> Result<(), LaneError> {
    if loop_account != Account::Owner {
        return Err(refused("driver directory", EVIDENCE));
    }
    verify_private_dir(root, "driver-dir")
}

/// Compare the retained reply with its verified delivery and keep the result beside it.
///
/// The Git canary of a Linux launch comes from its bound source matrix, which this host
/// does not measure, and is recorded as unmeasured.
pub fn record_readback_with_owner(
    plan: &Plan,
    loop_name: &str,
    run: &str,
    persist: bool,
    owner: Account,
) -> Result<Value, LaneError> {
    let root = runs_root(plan)?;
    let saved = read_reservation(&reservation_path(root, run))?
        .ok_or_else(|| LaneError::input("readback-plan", "protected reservation is absent"))?;
    if saved["loop"] != loop_name
        || saved["run"] != run
        || saved["plan"]["home"] != plan.home.display().to_string()
        || saved["plan"]["driver_dir"] != plan.driver_dir.display().to_string()
    {
        return Err(LaneError::input(
            "readback-plan",
            "saved run plan differs from the selected home",
        ));
    }
    let step = saved["active_round"]
        .as_str()
        .ok_or_else(|| LaneError::input("round-record", "active round is absent"))?;
    letters::valid_step(step)?;
    let delivery = saved["mail_replies"]
        .as_array()
        .and_then(|bindings| bindings.iter().find(|binding| binding["step"] == step))
        .ok_or_else(|| LaneError::input("readback", steering::MISSING_REPLY_BINDING))?;
    let mut readback = inspect_readback(&plan.driver_dir.join(format!("reply-{step}.txt")), owner)?;
    if delivery["worker_profile"] != saved["worker_profile"]
        || readback["bytes"] != delivery["bytes"]
        || readback["sha256"] != delivery["evidence_digest"]
    {
        return Err(LaneError::input(
            "readback",
            "retained reply differs from its verified service delivery",
        ));
    }
    readback["worker_profile"] = saved["worker_profile"].clone();
    readback["mail"] = delivery.clone();
    readback["git_worktree_canary"] = json!({"state":"unmeasured"});
    let name = format!("readback-evidence-{step}.json");
    let path = plan.driver_dir.join(&name);
    if let Some(bytes) = read_private_optional(root, &path, owner, 0o600, EVIDENCE_BYTES_MAX)? {
        let earlier: Value = serde_json::from_slice(&bytes)
            .map_err(|error| LaneError::input("readback-evidence", error.to_string()))?;
        if earlier != readback {
            return Err(LaneError::input(
                "readback-evidence",
                "saved readback differs from the worker reply",
            ));
        }
        return Ok(readback);
    }
    if persist {
        let failed = |reason: String| {
            LaneError::operation("readback-evidence", format!("{}: {reason}", path.display()))
        };
        let held = home::pin_loop_round(root, &plan.driver_dir, owner, owner)?;
        let mut file = create_new_with(&held, name.as_ref(), &private_policy(owner, 0o600)?)
            .map_err(|error| failed(detail(&error)))?;
        file.write_all(format!("{readback}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|error| failed(error.to_string()))?;
    }
    Ok(readback)
}

/// Read a bounded reply that only trusted accounts can change.
pub fn inspect_readback(path: &Path, worker: Account) -> Result<Value, LaneError> {
    let refusal =
        |reason: String| LaneError::input("readback", format!("{}: {reason}", path.display()));
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(refusal("path names no file".into()));
    };
    let file = hold_directory(parent, worker)?
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| refusal(detail(&error)))?;
    verify_only_trusted_can_replace(file.as_handle(), &trusted(worker)?)
        .map_err(|error| refusal(detail(&error)))?;
    if link_count(file.as_handle()).map_err(|error| refusal(detail(&error)))? != 1 {
        return Err(refusal("file has more than one name".into()));
    }
    let mut bytes = Vec::new();
    file.take(REPLY_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refusal(error.to_string()))?;
    if bytes.len() as u64 > REPLY_BYTES_MAX {
        return Err(refusal(format!("reply exceeds {REPLY_BYTES_MAX} bytes")));
    }
    Ok(json!({"path":path,"bytes":bytes.len(),"sha256":hex_digest(&bytes)}))
}

fn changed_reservation() -> LaneError {
    LaneError::input(
        "launch-reservation",
        "reservation changed before the start; repeat the launch dry run",
    )
}

/// The request that retires a dead preparation: a preview without a digest.
fn retire_request(loop_name: &str, run: &str, digest: Option<&str>) -> retire::RetireRequest {
    retire::RetireRequest {
        loop_name: loop_name.to_owned(),
        run: Some(run.to_owned()),
        generations: false,
        dry_run: digest.is_none(),
        confirm_uncertain: false,
        confirm_missing_lease: false,
        confirm_missing_harvest_fields: false,
        rewrite: false,
        node: false,
        expect_digest: digest.map(str::to_owned),
    }
}

/// Whether a record shows a preparation that ended before its driver. Without a driver no
/// client asked for a worker.
fn is_dead_preparation(record: &Value) -> Result<bool, LaneError> {
    let unstarted = record["driver_end"]["state"] == "not-started";
    Ok(driver_identity(record)?.is_none()
        && match record["phase"].as_str() {
            Some("preparing") => unstarted || record["driver_end"].is_null(),
            Some("failed") => unstarted && record["pre_driver_failure"].is_string(),
            _ => false,
        })
}

/// State that no earlier preparation holds the run, or preview the retirement of a dead
/// one. A run that reached its driver, and one whose retirement was interrupted, is left to
/// `retire`.
///
/// The retirement itself is that of `retire`: it measures every recorded process and unit,
/// moves the run aside and withdraws what its profile was granted. Its digest binds the
/// record that was judged here and the route of the loop's compute node.
///
/// With a registered node `retire` also removes the run's paths there, over the network and
/// with an outcome that can stay open. A launch does not do that on the side.
///
/// # Errors
///
/// Refuses every other earlier run, a loop with a registered node and what `retire` refuses.
pub fn preview_dead_preparation(
    owner_home: &Path,
    root: &Path,
    loop_name: &str,
    run: &str,
) -> Result<Value, LaneError> {
    let path = reservation_path(root, run);
    let Some(record) = read_reservation(&path)? else {
        return Ok(json!({"state":"none","retirement_to_journal":null}));
    };
    if !is_dead_preparation(&record)? {
        return Err(LaneError::input(
            "launch-reservation",
            format!(
                "the earlier run is no preparation that ended before its driver and is retained; preview retire {loop_name} {run} --dry-run or name another run"
            ),
        ));
    }
    let preview = retire::run(owner_home, &retire_request(loop_name, run, None))?;
    if read_reservation(&path)?.as_ref() != Some(&record) {
        return Err(changed_reservation());
    }
    let node = &preview["retirement"]["node_retirement"];
    if node["outcome"]["owed"] != false {
        return Err(LaneError::input(
            "launch-reservation",
            format!(
                "the dead preparation is retained, because its retirement has a part on the loop's compute node ({}); preview retire {loop_name} {run} --dry-run or name another run",
                node["plan"]["reason"].as_str().unwrap_or("unmeasured")
            ),
        ));
    }
    Ok(json!({
        "state":"would-retire-dead-preparation",
        "node_retirement":node,
        "retirement_to_journal":preview["retirement"]["journal"],
        "preview_sha256":preview["preview_sha256"],
    }))
}

/// Retire a previewed dead preparation. Returns its archived record and its node part, or
/// none where the preview found no preparation.
fn retire_dead_preparation(
    owner_home: &Path,
    request: &LaunchRequest,
    dead: &Value,
) -> Result<Option<Value>, LaneError> {
    let Some(digest) = dead["preview_sha256"].as_str() else {
        return Ok(None);
    };
    let retirement = retire_request(&request.loop_name, &request.run, Some(digest));
    let done = retire::run(owner_home, &retirement)?;
    let done = &done["retirement"];
    Ok(Some(
        json!({"record":done["record"],"node_retirement":done["node_retirement"]}),
    ))
}

/// The lock file that orders the changes of confined starts and ends to access lists, and
/// its folder below the owner's home. The platform layer uses the same ones.
///
/// shortcut: the names repeat private ones of the platform layer; call its own withdrawal
/// once it offers one under this lock.
const GRANT_LOCK_FOLDER: &str = r".local\state\superloop";
const GRANT_LOCK: &str = "grants.lock";
const GRANT_LOCK_LIMIT: Duration = Duration::from_secs(30);

fn entries_stay(path: &Path, reason: &str) -> LaneError {
    LaneError::operation(
        "access-entries",
        format!(
            "{}: the access entries of the run's profile were not withdrawn: {reason}",
            path.display()
        ),
    )
}

/// Withdraw every entry of a run from objects that the grants of its plan name. An absent
/// object carries none. A repeated call passes over what is done.
///
/// Files of the tool folder are shared with other runs, whose starts and ends change the
/// same lists, so the changes happen under the lock of those.
///
/// # Errors
///
/// Names the object whose entries stay.
pub fn withdraw_grants<'a>(
    worker: &Principal,
    owner_home: &Path,
    granted: impl IntoIterator<Item = &'a Path>,
) -> Result<(), LaneError> {
    let mut granted = granted.into_iter().peekable();
    if granted.peek().is_none() {
        return Ok(());
    }
    let folder = owner_home.join(GRANT_LOCK_FOLDER);
    let failed = |reason: String| {
        LaneError::operation(
            "access-entries",
            format!("{}: {reason}", folder.join(GRANT_LOCK).display()),
        )
    };
    std::fs::create_dir_all(&folder).map_err(|error| failed(error.to_string()))?;
    let held = Dir::open_root(&folder).map_err(|error| failed(detail(&error)))?;
    let _lock = FileLock::acquire(
        &held,
        OsStr::new(GRANT_LOCK),
        LockMode::Exclusive,
        GRANT_LOCK_LIMIT,
    )
    .map_err(|error| failed(detail(&error)))?;
    for path in granted {
        withdraw_from(path, |object| {
            revoke_principal(object, worker).map(|_removed| ())
        })?;
    }
    Ok(())
}

/// Clean the object under a path. An absent one is passed over.
fn withdraw_from(
    path: &Path,
    clean: impl Fn(BorrowedHandle<'_>) -> Result<(), AccessError>,
) -> Result<(), LaneError> {
    let cleaned = match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => Dir::open_root_with(folder, Access::Traverse)
            .map_err(AccessError::from)
            .and_then(|folder| clean_child(&folder, Path::new(name), clean)),
        _ => Err(DirError::PathForm.into()),
    };
    match cleaned {
        Err(AccessError::Dir(DirError::NotFound)) => Ok(()),
        cleaned => cleaned.map_err(|error| entries_stay(path, &detail(&error))),
    }
}

fn clean_child(
    folder: &Dir,
    name: &Path,
    clean: impl Fn(BorrowedHandle<'_>) -> Result<(), AccessError>,
) -> Result<(), AccessError> {
    match folder.open_dir(name, Access::Manage) {
        Err(DirError::KindMismatch) => clean(folder.open_file(name, Access::Manage)?.as_handle()),
        opened => clean(opened?.as_handle()),
    }
}

/// Withdraw every entry of a run from an object of that run and from everything below it,
/// each held by itself. An absent object carries none. A repeated call passes over what is
/// done.
///
/// Only the run and the owner use these objects, so no other start changes their lists. The
/// worker owns what it created, and its rule can hold the entry in a form that cannot be
/// taken out alone. Such an object receives the owner's private rule instead.
///
/// # Errors
///
/// Names the object whose entries stay. A link is one, because the platform layer opens
/// none and its own list can name the run.
pub fn withdraw_below(worker: &Principal, root: &Path) -> Result<(), LaneError> {
    let private = private_policy(caller(), 0o700)?;
    let clean = |object: BorrowedHandle<'_>| match revoke_principal(object, worker) {
        Err(AccessError::EntryInherited { .. } | AccessError::NotWithdrawable { .. }) => {
            apply(object, &private)
        }
        removed => removed.map(|_removed| ()),
    };
    let failed = |path: &Path, error: &DirError| entries_stay(path, &detail(error));
    withdraw_from(root, clean)?;
    let top = match Dir::open_root_with(root, Access::Read) {
        Ok(top) => top,
        Err(DirError::NotFound | DirError::KindMismatch) => return Ok(()),
        Err(error) => return Err(failed(root, &error)),
    };
    // The handles of one branch at most are open, and no depth exhausts the stack.
    let mut open = vec![(listed(root, &top)?, root.to_path_buf(), top)];
    while let Some((entries, path, folder)) = open.last_mut() {
        let Some(entry) = entries.pop() else {
            open.pop();
            continue;
        };
        let path = path.join(&entry.name);
        if entry.kind == EntryKind::Link {
            return Err(entries_stay(
                &path,
                "it is a link; remove the link, then repeat",
            ));
        }
        let name = Path::new(&entry.name);
        clean_child(folder, name, clean).map_err(|error| entries_stay(&path, &detail(&error)))?;
        if entry.kind == EntryKind::Directory {
            let below = folder
                .open_dir(name, Access::Read)
                .map_err(|error| failed(&path, &error))?;
            open.push((listed(&path, &below)?, path, below));
        }
    }
    Ok(())
}

fn listed(path: &Path, folder: &Dir) -> Result<Vec<Entry>, LaneError> {
    folder
        .read_dir()
        .map_err(|error| entries_stay(path, &detail(&error)))
}

/// The owner's home of a run's home, whose place below it is fixed.
///
/// # Errors
///
/// Refuses a home that does not lie where every run has it.
pub fn owner_home_of(run_home: &Path) -> Result<&Path, LaneError> {
    run_home
        .ancestors()
        .nth(3)
        .filter(|owner| run_home.parent() == Some(&owner.join(r".cache\tmp")))
        .ok_or_else(|| {
            LaneError::input(
                "access-entries",
                format!("{} is no run home", run_home.display()),
            )
        })
}

fn helper_argv(
    run_dir: &Path,
    owner_home: &Path,
    runs_root: &Path,
) -> Result<Vec<String>, LaneError> {
    Ok(vec![
        "_container-helper".into(),
        "--run-dir".into(),
        path_word(run_dir, "run-directory")?,
        "--owner-home".into(),
        path_word(owner_home, "owner-home")?,
        "--verified-runs-root".into(),
        path_word(runs_root, "runs-root")?,
    ])
}

/// Let the helper check a later round without changing anything.
pub fn preflight_helper_round(
    request: &LaunchRequest,
    plan: &Plan,
    environment: &BTreeMap<String, String>,
    (owner_home, _held_home): (&Path, &Dir),
    (runs_root, _held_runs): (&Path, &Dir),
    lane_bin: &Path,
) -> Result<Value, LaneError> {
    let round = request
        .round
        .clone()
        .ok_or_else(|| LaneError::input("round-step", "round absent"))?;
    let mut words = helper_argv(&plan.driver_dir, owner_home, runs_root)?;
    words.extend([
        "--preflight-round".into(),
        round.clone(),
        "--budget".into(),
        request.budget.to_string(),
    ]);
    words.extend(request.thread_choice.map(|choice| choice.flag().to_owned()));
    let output = build::run_checked(
        lane_bin,
        words,
        environment,
        owner_home,
        60,
        "helper-preflight",
    )?;
    let report: Value = serde_json::from_str(&output)
        .map_err(|error| LaneError::input("helper-preflight", error.to_string()))?;
    if report["state"] != "passed"
        || report["step"] != round.as_str()
        || report["budget_seconds"] != request.budget
        || report["changed"] != false
    {
        return Err(LaneError::input(
            "helper-preflight",
            "private preflight report differs",
        ));
    }
    Ok(report)
}

/// Start the helper in a unit of its own, record its identity and wait for its first line.
///
/// The unit's stop event takes the place of the control socket. The two held directories
/// keep their names from being changed for as long as the caller holds them.
#[expect(clippy::too_many_arguments, reason = "the Unix sibling takes more")]
pub fn start_helper_observed(
    request: &LaunchRequest,
    plan: &Plan,
    owner_home: &Path,
    environment: &BTreeMap<String, String>,
    _held_home: &Dir,
    runs_root: &Path,
    _held_runs: &Dir,
    lane_bin: &Path,
    record_parent: impl FnMut(u32, u64) -> Result<(), LaneError>,
) -> Result<(Unit, ProcessStamp, JoinHandle<Vec<u8>>), LaneError> {
    let argv = helper_argv(&plan.driver_dir, owner_home, runs_root);
    argv.and_then(|argv| {
        owner_executable(lane_bin, caller())?;
        Ok(argv)
    })
    .map_err(|error| not_started(&reservation_path(runs_root, &request.run), error))
    .and_then(|argv| {
        start_helper_unit(
            &reservation_path(runs_root, &request.run),
            lane_bin,
            &argv,
            environment,
            owner_home,
            HELPER_READY_BOUND,
            record_parent,
        )
    })
}

fn not_started(reservation: &Path, error: LaneError) -> LaneError {
    let saved = persist_settlement_field(reservation, "helper_spawn_state", json!("not-started"));
    retain_startup_refusal(error, saved.map(|_| ()))
}

fn start_helper_unit(
    reservation: &Path,
    program: &Path,
    argv: &[String],
    environment: &BTreeMap<String, String>,
    owner_home: &Path,
    ready_bound: Duration,
    mut record_parent: impl FnMut(u32, u64) -> Result<(), LaneError>,
) -> Result<Helper, LaneError> {
    let failed =
        |error: &dyn std::error::Error| LaneError::operation("helper-start", detail(error));
    let spawned = priority()
        .map_err(|error| failed(&error))
        .and_then(|priority| {
            spawn(StartRecord {
                program: program.to_owned(),
                arguments: argv.iter().map(Into::into).collect(),
                environment: environment
                    .iter()
                    .map(|(name, value)| (name.into(), value.into()))
                    .collect(),
                directory: owner_home.to_owned(),
                inherited: Vec::new(),
                stdin: Stream::Null,
                stdout: Stream::Pipe,
                stderr: Stream::Pipe,
                priority,
                limits: Limits::default(),
                stop_event: true,
                name: None,
            })
            .map_err(|error| failed(&error))
        });
    let mut unit = match spawned {
        Ok(unit) => unit,
        Err(error) => return Err(not_started(reservation, error)),
    };
    let (pid, stamp) = (unit.process_id(), unit.stamp());
    let (Some(stdout), Some(mut stderr)) = (unit.stdout.take(), unit.stderr.take()) else {
        return Err(LaneError::operation(
            "helper-start",
            "helper output pipe is absent",
        ));
    };
    let stderr = std::thread::spawn(move || {
        let mut tail = Vec::new();
        let mut chunk = [0_u8; 1024];
        while let Ok(count) = stderr.read(&mut chunk) {
            if count == 0 {
                break;
            }
            tail.extend_from_slice(&chunk[..count]);
            if tail.len() > 4096 {
                tail.drain(..tail.len() - 4096);
            }
        }
        helper_control_warnings(&tail, &mut std::io::stderr().lock());
        tail
    });
    let (sender, lines) = channel();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        let mut line = Vec::new();
        let read = stdout.by_ref().take(256).read_until(b'\n', &mut line);
        if read.is_ok_and(|count| count > 0) {
            // The receiver is gone when the launcher has given up.
            drop(sender.send(String::from_utf8_lossy(&line).trim_end().to_owned()));
        }
        drop(sender);
        drop(std::io::copy(&mut stdout, &mut std::io::sink()));
    });
    let ready =
        record_parent(pid, stamp.as_raw()).and_then(|()| await_ready(&unit, &lines, ready_bound));
    let Err(mut error) = ready else {
        return Ok((unit, stamp, stderr));
    };
    let ended = unit.end(STOPPED, END_BOUND);
    let saved = match (ended, unit.wait(Some(Duration::ZERO))) {
        (Ok(true), Ok(Wait::Exited(code))) => {
            let bytes = stderr.join().unwrap_or_default();
            error
                .detail
                .push_str(&build::bounded_diagnostic_lines(&bytes));
            let end = helper_parent_end(
                pid,
                stamp.as_raw(),
                ExitStatus::from_raw(code),
                Some(&error),
            );
            record_parent_end(reservation, pid, stamp.as_raw(), end)
        }
        _ => Err(LaneError::operation(
            "helper-start",
            "a process of the helper outlived its forced end",
        )),
    };
    Err(retain_startup_refusal(error, saved))
}

/// Record the end of a helper that did not become ready.
fn record_parent_end(
    reservation: &Path,
    pid: u32,
    start: u64,
    end: Value,
) -> Result<(), LaneError> {
    let _mailbox = lock_record(reservation)?;
    let mut saved = read_reservation(reservation)?.ok_or_else(|| {
        LaneError::input("helper-start", "reservation vanished before parent end")
    })?;
    saved["helper_parent_pid"] = json!(pid);
    saved["helper_parent_start"] = json!(start);
    saved["helper_spawn_state"] = json!("running");
    saved["helper_end"] = end;
    publish_reservation(reservation, &saved)
}

/// Wait for the first line of a helper and compare it.
fn await_ready(unit: &Unit, lines: &Receiver<String>, bound: Duration) -> Result<(), LaneError> {
    let failed = |reason: String| Err(LaneError::operation("helper-start", reason));
    match lines.recv_timeout(bound) {
        Ok(line) if line == HELPER_READY => Ok(()),
        Ok(line) => failed(format!(
            "helper answered {line:?} in place of its readiness"
        )),
        Err(RecvTimeoutError::Timeout) => failed(format!(
            "helper did not become ready within {} seconds",
            bound.as_secs_f64()
        )),
        // The output closes shortly before the process is reported as ended.
        Err(RecvTimeoutError::Disconnected) => match unit.wait(Some(Duration::from_secs(5))) {
            Ok(Wait::Exited(code)) => {
                failed(format!("helper exited {}", ExitStatus::from_raw(code)))
            }
            _ => failed("helper closed its output before its readiness".into()),
        },
    }
}

/// Ask the helper to stop and wait for its end. One that stays is ended by force with
/// everything that it started, and named.
pub fn stop_helper_with_bound(
    helper: &Unit,
    _plan: &Plan,
    _held_runs: &Dir,
    stop_bound: Duration,
) -> Result<Option<LaneError>, LaneError> {
    let failed = |reason: String| LaneError::operation("helper-stop", reason);
    let judged = |code: u32| {
        let status = ExitStatus::from_raw(code);
        if status.success() {
            Ok(())
        } else {
            Err(failed(format!("helper exited {status}")))
        }
    };
    let wait = |bound| {
        helper
            .wait(Some(bound))
            .map_err(|error| failed(detail(&error)))
    };
    if let Wait::Exited(code) = wait(Duration::ZERO)? {
        return judged(code).map(|()| None);
    }
    let asked = helper
        .request_stop()
        .map_err(|error| failed(detail(&error)))
        .err();
    let begun = Instant::now();
    while begun.elapsed() < stop_bound {
        if let Wait::Exited(code) = wait(POLL)? {
            return judged(code).map(|()| asked);
        }
    }
    let ended = helper.end(STOPPED, END_BOUND);
    let end = if matches!(ended, Ok(true)) {
        "it was ended by force"
    } else {
        "a process outlived its forced end"
    };
    let mut error = failed(format!(
        "helper did not finish within {} seconds; {end}",
        stop_bound.as_secs_f64()
    ));
    if let Some(asked) = asked {
        error.detail = format!("{}; {}", asked.detail, error.detail);
    }
    Err(error)
}

/// Reserve the run and create its home under the exclusive lock of the runs root. The
/// calling process repeats the checks that the first write depends on. The letter is the one
/// that they read before, so a later change of its file reaches no part of the run.
fn private_make(
    owner_home: &Path,
    request: &LaunchRequest,
    checked: &Checked,
    outside: &dyn Outside,
) -> Result<Value, LaneError> {
    let (loop_name, run) = (request.loop_name.as_str(), request.run.as_str());
    let (mut plan, settings) =
        crate::load_launch_plan(owner_home, loop_name, run, request.backend)?;
    let root = runs_root(&plan)?.to_path_buf();
    let _lock = lock_runs_root(&root, true, caller())?;
    let (profile, skipped) = select_worker_profile(&root, loop_name, run)?;
    if read_reservation(&reservation_path(&root, run))?.is_some() {
        return Err(changed_reservation());
    }
    let selection = checked.selection.record();
    select_launch_model(&mut plan, &selection)?;
    check_mount_roots(&plan, &settings, owner_home)?;
    check_pins(&plan, &settings, owner_home, false, false)?;
    let backend = BoxBackend::from_plan(&plan.document)?;
    outside.renew_sign_in(owner_home, loop_name, backend)?;
    let rotation = request
        .rotation_source
        .as_ref()
        .map(|source| source.digest.as_str());
    let mut record = initial_reservation(
        &plan,
        loop_name,
        run,
        0,
        &selection,
        &checked.sources,
        &request.letter,
        rotation,
        &skipped,
        request.door_scope,
    );
    if let Some(fields) = record.as_object_mut() {
        fields.remove("worker_uid");
    }
    if let Some(request) = &checked.selection.request {
        record["model_request"] = request.clone();
    }
    record["host"] = json!(RECORD_HOST);
    record["worker_profile"] = json!(profile);
    // The launcher makes the home itself here, so its end is measurable from the first
    // record on and a preparation that breaks off can be judged.
    let launcher = std::process::id();
    record["launcher_pid"] = json!(launcher);
    record["launcher_start"] = json!(launch_process_start(launcher)?);
    let reservation = reservation_path(&root, run);
    // The publications below write this copy, so nobody changes the record between them.
    let _mailbox = lock_mailbox(&root, run, caller())?;
    publish_reservation(&reservation, &record)?;
    let made = home::make_home(owner_home, &plan, &settings, &checked.letter);
    if let Err(error) = &made
        && error.kind.starts_with("source-seed")
    {
        record["source_seed_attempts"] = json!([{"refusal":error.line()}]);
        publish_reservation(&reservation, &record)?;
    }
    let mut made = made?;
    record["declared_sources"] = made["declared_sources"].clone();
    publish_reservation(&reservation, &record)?;
    made["worker_profile"] = json!(profile);
    Ok(made)
}

/// Check the reserved run again, write the template content into its home, give it its
/// sign-in, name the client that its driver starts and keep what was checked. The saved plan
/// in the run directory holds the start of the worker itself.
fn private_prepare_runtime(
    owner_home: &Path,
    runs_root: &Path,
    loop_name: &str,
    run: &str,
    outside: &dyn Outside,
) -> Result<Value, LaneError> {
    let reservation = reservation_path(runs_root, run);
    let record = read_reservation(&reservation)?.ok_or_else(|| {
        LaneError::input(
            "launch-reservation",
            format!("{} is absent", reservation.display()),
        )
    })?;
    let (plan, settings) = pinned_plan_from_record(owner_home, loop_name, run, &record)?;
    if plan.driver_dir != runs_root.join(run) {
        return Err(LaneError::input(
            "launch-reservation",
            "verified runs root differs from the registry plan",
        ));
    }
    check_mount_roots(&plan, &settings, owner_home)?;
    check_pins(&plan, &settings, owner_home, false, true)?;
    let gate = confined_gate(&confined(&plan)?, &Starter::observe(owner_home)?)?;
    verify_private_dir(&plan.driver_dir, "runtime-dir")?;
    verify_private_dir(&plan.driver_dir.join("launch"), "runtime-dir")?;
    let backend = BoxBackend::from_plan(&plan.document)?;
    let template = backend.template_dir(&settings)?;
    let anchor = template
        .parent()
        .ok_or_else(|| LaneError::input("template-pin", "template has no parent"))?;
    let state = plan.home.join(backend.state_leaf());
    let failed = |name: &str, reason: String| {
        LaneError::operation("runtime-file", format!("{name}: {reason}"))
    };
    let held = home::pin_parent(&plan.home, caller())?
        .open_dir(Path::new(backend.state_leaf()), Access::Write)
        .map_err(|error| failed(backend.state_leaf(), detail(&error)))?;
    for name in backend.template_files() {
        let bytes = read_private(
            anchor,
            &template.join(name),
            caller(),
            0o600,
            EVIDENCE_BYTES_MAX,
        )?;
        let mut file = held
            .open_file(Path::new(name), Access::Write)
            .map_err(|error| failed(name, detail(&error)))?;
        file.set_len(0)
            .and_then(|()| file.write_all(&bytes))
            .and_then(|()| file.sync_all())
            .map_err(|error| failed(name, error.to_string()))?;
    }
    outside.project_sign_in(owner_home, loop_name, &plan.home, backend)?;
    record_client(&plan, &settings)?;
    record_launch_evidence(&plan, &settings, &record, &gate)?;
    Ok(
        json!({"schema":1,"command":"prepare-runtime","state":state,"driver_dir":plan.driver_dir,"durability":"requested"}),
    )
}

/// Name the client that the driver starts for each attempt and its environment, once.
///
/// The client is the configured driver itself, which answered for this contract and starts
/// no other program; on Linux it is the launcher's program. The client reads no variable but
/// `LANE_ATTEMPT_END`, which the driver sets for each attempt; `HOME` keeps the form of the
/// file.
fn record_client(plan: &Plan, settings: &Settings) -> Result<(), LaneError> {
    let driver = settings
        .driver_bin
        .as_deref()
        .ok_or_else(|| LaneError::input("missing-setting", "driver_bin is absent"))?;
    let driver = path_word(driver, "runtime-client")?;
    let run_dir = path_word(&plan.driver_dir, "run-directory")?;
    let words = [&driver, "_container-client", "--run-dir", &run_dir];
    let runtime = home::pin_parent(&plan.driver_dir.join("launch"), caller())?;
    let policy = private_policy(caller(), 0o600)?;
    for (name, bytes) in [
        ("runtime.argv", nul_framed(&words)?),
        ("runtime.env", nul_framed(&[&format!("HOME={run_dir}")])?),
    ] {
        let failed =
            |reason: String| LaneError::operation("runtime-client", format!("{name}: {reason}"));
        let mut file = create_new_with(&runtime, name.as_ref(), &policy)
            .map_err(|error| failed(detail(&error)))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| failed(error.to_string()))?;
    }
    Ok(())
}

/// Frame words as the driver reads them, each one ended by a NUL, within its bound.
fn nul_framed(words: &[&str]) -> Result<Vec<u8>, LaneError> {
    let mut bytes = Vec::new();
    for word in words {
        bytes.extend_from_slice(word.as_bytes());
        bytes.push(0);
    }
    if bytes.len() > EVIDENCE_BYTES_MAX {
        return Err(LaneError::input(
            "runtime-client",
            format!("client words exceed {EVIDENCE_BYTES_MAX} bytes"),
        ));
    }
    Ok(bytes)
}

/// Keep the checked facts of a start beside its attempts, once, as on Linux.
///
/// The container program's image and arguments have no place here; the confined record of
/// the plan takes it. The Git matrix of the bound sources needs a container, so it is
/// recorded as unmeasured.
fn record_launch_evidence(
    plan: &Plan,
    settings: &Settings,
    record: &Value,
    gate: &Value,
) -> Result<(), LaneError> {
    let contract = record["driver_contract"]
        .as_str()
        .filter(|contract| *contract == "boxed-runtime 1");
    let digest = record["driver_sha256"]
        .as_str()
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let (Some(contract), Some(digest)) = (contract, digest) else {
        return Err(LaneError::input(
            "driver-contract",
            "protected reservation lacks the boxed-runtime 1 contract or the driver digest",
        ));
    };
    let confinement = &plan.document["confinement"];
    let evidence = json!({
        "schema":1, "command":"launch", "loop":record["loop"], "run":record["run"],
        "round":record["active_round"], "budget_seconds":record["rounds"][0]["budget_seconds"],
        "observe":false, "enforcing":true, "image_digest":settings.image_digest,
        "model_selection":record["model_selection"], "driver_sha256":digest,
        "driver_contract":contract, "confined_gate":gate,
        "bound_source_matrix":{"state":"unmeasured"},
        "reservation_census":record["reservation_census"],
        "dead_preparation_retired":record["dead_preparation_retired"],
        "retry_retirements":record["retry_retirements"],
        "runtime_program":confinement["program"], "runtime_argv":confinement["arguments"],
        "runtime_environment":confinement["environment"], "worker_home":plan.home,
        "driver_dir":plan.driver_dir,
        "checks":"granted paths, installed pins, backend, tool folder and confined gate passed",
    });
    let failed = |reason: String| LaneError::operation("launch-evidence", reason);
    let identity = home::pin_parent(&identity_dir(&plan.driver_dir)?, caller())?;
    let policy = private_policy(caller(), 0o600)?;
    let mut file = create_new_with(&identity, "launch-evidence.json".as_ref(), &policy)
        .map_err(|error| failed(detail(&error)))?;
    file.write_all(format!("{evidence}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| failed(error.to_string()))
}

#[cfg(test)]
#[path = "start_windows_tests.rs"]
pub mod tests;
