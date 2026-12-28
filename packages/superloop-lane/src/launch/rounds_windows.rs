//! Windows side of the continuation rounds: the evidence of a round below held
//! directories, its request file, and the resumed launch with its rollback.
//!
//! The driver runs as the owner, so every object of a round belongs to the owner, whose
//! access rule takes the place of the loop's user. No second identity has to look into the
//! run: the launcher reads and writes these files itself, and the private inspection of the
//! Unix launch has no sibling. The channels of a run have names and no files, so a rollback
//! checks that the name is free where Unix compares socket files.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::io::AsHandle as _;
use std::os::windows::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitStatus;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use superloop_cli_common::platform::channel::{self, ChannelError};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, FileIdentity, Kind, identity};
use superloop_cli_common::platform::publish::{self, Existing, PublishError};
use superloop_cli_common::platform::unit::{Unit, Wait};

use super::rollback::{self, refusal};
use super::{
    EndedRound, begin_round, check_identity, check_round_evidence, choice_preview,
    choice_thread_files, continuation_argv, continuation_round, ensure_not_rotated,
    interrupted_round, record_helper_parent, record_step_directory, request_names, request_text,
    require_thread_choice, selected_round_model,
};
use crate::account::{Account, caller};
use crate::build;
use crate::container_helper::{ProcessPresence, process_presence, valid_thread};
use crate::engine::Engine;
use crate::error::LaneError;
use crate::held::{DRIVEN_HOLD_LIMIT, exists_no_follow, within_hold_limit};
use crate::home;
use crate::host_refusal::{detail, refused};
use crate::launch::{
    END_BOUND, HELPER_STOP_BOUND, LaunchRequest, MAX_RESERVATION_BYTES, STOPPED,
    compare_pinned_plan, driver_completion, entry_interface, follow, held_configuration,
    helper_stopped_end, interrupted_launch, launch_environment, launch_process_start, letters,
    lock_mailbox, lock_run_preparation, persist_settlement_field, preflight_helper_round,
    private_settle, publish_reservation, read_reservation, read_reservation_raw, reaping,
    reservation_path, select_launch_model, start_helper_observed, stop_helper_with_bound,
};
use crate::pinned::{private_policy, read_held};
use crate::plan::Plan;
use crate::settings::BoxBackend;

/// The role whose files a round consists of: the owner, as whom the driver runs.
#[expect(clippy::unnecessary_wraps, reason = "the Unix sibling can refuse")]
pub const fn round_evidence_uid(_plan: &Plan) -> Result<Account, LaneError> {
    Ok(caller())
}

/// Hold a directory of a round. It and every directory above it below the drive root is
/// no link, and only the owner, the host and its administrators can replace it.
fn hold_round_directory(path: &Path, owner: Account, kind: &'static str) -> Result<Dir, LaneError> {
    home::pin_parent(path, owner).map_err(|error| LaneError {
        kind: if error.kind == "unsafe-path" {
            kind
        } else {
            error.kind
        },
        ..error
    })
}

/// Open the events of a step, and return their size and the start of the current step.
///
/// The event file and each boundary file carry a rule of their own, so each is judged
/// beside the directory: another account that can change one could name a foreign thread.
pub fn thread_evidence(
    directory: &Path,
    owner: Account,
) -> Result<Option<(File, usize, usize)>, LaneError> {
    const KIND: &str = "round-thread";
    let held = hold_round_directory(directory, owner, KIND)?;
    let Some(events) = follow::open_regular_at(&held, "events.jsonl", KIND, true)? else {
        return Ok(None);
    };
    let size = events
        .metadata()
        .map_err(|error| LaneError::input(KIND, error.to_string()))?
        .len();
    let size = usize::try_from(size)
        .map_err(|_| LaneError::input(KIND, "event size exceeds addressable range"))?;
    let start = follow::validated_boundaries(&held, size, owner)
        .map_err(|error| LaneError::input(KIND, error.detail))?
        .current_start;
    Ok(Some((events, size, start)))
}

/// Require a step directory that is no link and that no other account can replace.
pub fn check_step_directory(_plan: &Plan, path: &Path, _step: &str) -> Result<(), LaneError> {
    hold_round_directory(path, caller(), "round-directory").map(|_| ())
}

/// Hold the directory of a step for its report, whose rule the report reader checks.
pub fn report_directory(directory: &Path) -> Result<(Dir, Account), LaneError> {
    let owner = caller();
    Ok((
        hold_round_directory(directory, owner, "round-directory")?,
        owner,
    ))
}

/// A round request whose two names were free in the held run directory.
pub struct PreparedRoundRequest {
    directory: Dir,
    name: String,
    temporary: String,
    bytes: Vec<u8>,
}

pub fn prepare_round_request(
    plan: &Plan,
    record: &Value,
    step: &str,
    budget: u64,
) -> Result<PreparedRoundRequest, LaneError> {
    const KIND: &str = "round-evidence";
    let directory = hold_round_directory(&plan.driver_dir, caller(), KIND)?;
    let [name, temporary] = request_names(record, step)?;
    let mut body = request_text(plan, record, step, budget)?;
    body.push('\n');
    for leaf in [&name, &temporary] {
        if exists_no_follow(&directory, leaf)
            .map_err(|error| LaneError::input(KIND, error.to_string()))?
        {
            return Err(LaneError::input(KIND, format!("{leaf} already exists")));
        }
    }
    Ok(PreparedRoundRequest {
        directory,
        name,
        temporary,
        bytes: body.into_bytes(),
    })
}

impl PreparedRoundRequest {
    /// Write the request under its temporary name and give it the final one.
    ///
    /// It lists the owner alone from its first moment, so no later change of owner is
    /// needed, and it never takes the place of an existing file. Write-through is
    /// requested, not established.
    pub fn publish(self) -> Result<(), LaneError> {
        let failed = |error: &PublishError| {
            LaneError::operation(
                "round-evidence",
                format!("{}: {}", self.temporary, detail(error)),
            )
        };
        let temporary = OsStr::new(&self.temporary);
        // A taken temporary name fails here, and that file belongs to someone else.
        publish::stage(
            &self.directory,
            temporary,
            &self.bytes,
            &private_policy(caller(), 0o600)?,
        )
        .map_err(|error| failed(&error))?;
        publish::publish(
            &self.directory,
            temporary,
            OsStr::new(&self.name),
            Existing::Refuse,
            true,
        )
        .map(|_requested| ())
        .map_err(|error| {
            if !error.is_unsettled() {
                let _removed = self.directory.remove(temporary, Kind::File);
            }
            failed(&error)
        })
    }
}

/// Compare the reservation with the round and publish the round's request.
///
/// The worker's environment is part of its confined plan, so no client environment is
/// refreshed here.
pub fn record_round(plan: &Plan, path: &Path, step: &str, budget: u64) -> Result<(), LaneError> {
    let record = read_reservation(path)?
        .ok_or_else(|| LaneError::input("round-record", "reservation is absent"))?;
    check_round_evidence(&record, step, budget)?;
    prepare_round_request(plan, &record, step, budget)?.publish()
}

/// The helper process that an attempt started, if it started one.
///
/// A unit that is dropped waits for the end of its processes, so a caller drops the unit
/// first and then asks for the absence.
#[derive(Default)]
pub struct HelperReceipt {
    started: Cell<Option<(u32, u64)>>,
    emptied: Cell<bool>,
}

impl HelperReceipt {
    pub fn started(&self, pid: u32, start: u64) {
        self.started.set(Some((pid, start)));
    }

    /// Note that the unit of the started helper was seen to be empty. Every process that
    /// the helper started, a worker included, belonged to that unit.
    pub fn emptied(&self) {
        self.emptied.set(true);
    }

    /// Whether the started helper itself has ended. An unreadable process is no absence.
    pub fn absent(&self) -> bool {
        self.started
            .get()
            .is_none_or(|(pid, start)| process_presence(pid, start) == ProcessPresence::Absent)
    }
}

/// What a failed attempt needs to put the settled reservation back.
pub struct Restoration<'a> {
    pub path: &'a Path,
    pub nonce: &'a str,
    pub plan: &'a Plan,
    pub root: &'a Path,
    pub runs: &'a Dir,
}

impl Restoration<'_> {
    /// Undo a failed attempt, or keep its record where the undoing is not shown to be safe.
    pub fn refuse(&self, error: LaneError, helper: &HelperReceipt) -> LaneError {
        rollback::finish_at(error, self.path, self.nonce, helper, self.runs, || {
            self.quiescent(helper)?;
            self.remove_request()?;
            self.quiescent(helper)
        })
    }

    /// Require that nothing of the attempt runs.
    ///
    /// Without a started helper no worker can exist. With one, the end of the helper alone
    /// says nothing about its worker, so the helper's unit must have been seen to be empty.
    fn quiescent(&self, helper: &HelperReceipt) -> Result<(), LaneError> {
        let record = read_reservation(self.path)?.ok_or_else(|| refusal("reservation absent"))?;
        let _before = rollback::before(&record, self.nonce)?;
        if helper.started.get().is_some() && !helper.emptied.get() {
            return Err(refusal("the unit of the helper was not seen to be empty"));
        }
        let profile = record["worker_profile"]
            .as_str()
            .ok_or_else(|| refusal("worker profile absent"))?;
        require_free_channel(&crate::engine_gate::proxy_channel(profile))
    }

    /// Remove the request of this attempt and nothing else.
    fn remove_request(&self) -> Result<(), LaneError> {
        let record = read_reservation(self.path)?.ok_or_else(|| refusal("reservation absent"))?;
        let run = record["run"]
            .as_str()
            .ok_or_else(|| refusal("run absent"))?;
        let _lock = lock_mailbox(self.root, run, caller())?;
        let record = read_reservation(self.path)?.ok_or_else(|| refusal("reservation absent"))?;
        let _before = rollback::before(&record, self.nonce)?;
        if exists_no_follow(self.runs, &format!(".reservation-{}.tmp", self.nonce))
            .map_err(refusal)?
        {
            return Err(refusal("reservation temporary retained"));
        }
        if self.plan.driver_dir != self.root.join(run)
            || record["plan"]["driver_dir"] != self.plan.driver_dir.display().to_string()
        {
            return Err(refusal("driver directory differs"));
        }
        let step = record["active_round"]
            .as_str()
            .ok_or_else(|| refusal("step absent"))?;
        letters::valid_step(step)?;
        let request = record["round_rollback"]["request"]
            .as_str()
            .ok_or_else(|| refusal("request absent"))?;
        let directory = hold_round_directory(&self.plan.driver_dir, caller(), "round-rollback")?;
        // Both names are judged before the first is removed.
        let mut leaves = Vec::new();
        for name in request_names(&record, step)? {
            if let Some(judged) = request_leaf(&directory, &name, request.as_bytes())? {
                leaves.push((name, judged));
            }
        }
        for (name, judged) in &leaves {
            remove_leaf(&directory, name, judged)?;
        }
        publish::request_directory_flush(&directory)
            .map(|_requested| ())
            .map_err(|error| refusal(detail(&error)))
    }
}

/// Require that no process serves a channel of the run. A name vanishes with the process
/// that serves it, so a taken one shows that something of the run still lives.
fn require_free_channel(name: &str) -> Result<(), LaneError> {
    match channel::listen(name, &[]) {
        Ok(_released) => Ok(()),
        Err(ChannelError::AlreadyServed) => Err(refusal(format!("channel {name} is still served"))),
        Err(error) => Err(refusal(format!("channel {name}: {}", detail(&error)))),
    }
}

/// Find a request file that carries exactly the owner's rule, one name and these bytes.
///
/// The file stays open beside its identity, which names it only while a handle holds it.
fn request_leaf(
    directory: &Dir,
    name: &str,
    expected: &[u8],
) -> Result<Option<(File, FileIdentity)>, LaneError> {
    let custody = |reason: String| refusal(format!("request custody differs: {name}: {reason}"));
    let file = match directory.open_file(Path::new(name), Access::Read) {
        Ok(file) => file,
        Err(DirError::NotFound) => return Ok(None),
        Err(error) => return Err(custody(detail(&error))),
    };
    let found = identity(file.as_handle()).map_err(|error| custody(detail(&error)))?;
    let limit = usize::try_from(MAX_RESERVATION_BYTES).map_err(refusal)?;
    let reader = file
        .try_clone()
        .map_err(|error| custody(error.to_string()))?;
    let bytes = read_held(
        reader,
        Path::new(name),
        &private_policy(caller(), 0o600)?,
        limit,
    )
    .map_err(|error| custody(error.detail))?;
    if bytes != expected {
        return Err(refusal(format!("request bytes differ: {name}")));
    }
    Ok(Some((file, found)))
}

/// Remove a judged request file, which the caller holds open, unless its name leads to
/// another file by now.
fn remove_leaf(
    directory: &Dir,
    name: &str,
    (_held, expected): &(File, FileIdentity),
) -> Result<(), LaneError> {
    directory
        .remove_expected(OsStr::new(name), *expected)
        .map_err(|error| match error {
            DirError::Changed => refusal("replacement retained"),
            error => refusal(detail(&error)),
        })
}

/// The command of the confined worker as its plan saves it, continuing the named thread.
///
/// A launch puts the model and effort of its letter directly after `exec` for Codex and
/// before the provider's own words for Claude.
pub fn worker_command(plan: &Plan, thread: Option<&str>) -> Result<Vec<String>, LaneError> {
    let differs = |reason: &str| LaneError::input("round-thread", reason);
    let Engine::Confined(confined) = Engine::from_plan(&plan.document)? else {
        return Err(refused("launch --round", "a run that this host confined"));
    };
    let program = crate::pinned::path_word(&confined.program.path, "round-program")?;
    let mut words = confined.arguments;
    if let Some(thread) = thread {
        // The shared rule admits a leading hyphen, with which the thread would be an option
        // of the vendor's program.
        if !valid_thread(thread) || thread.starts_with('-') {
            return Err(differs("request thread is malformed"));
        }
        let own = match words.as_slice() {
            [model, _, effort, _, own @ ..] if model == "--model" && effort == "--effort" => own,
            own => own,
        };
        let first = own.first().map(String::as_str);
        match BoxBackend::from_plan(&plan.document)? {
            BoxBackend::Claude => {
                if first != Some("-p")
                    || words
                        .iter()
                        .any(|word| matches!(word.as_str(), "--resume" | "-r"))
                {
                    return Err(differs("saved Claude print or resume boundary differs"));
                }
                words.extend(["--resume".to_owned(), thread.to_owned()]);
            }
            BoxBackend::Codex => {
                if first != Some("exec") || words.pop().as_deref() != Some("-") {
                    return Err(differs("saved Codex prompt boundary differs"));
                }
                words.extend(["resume".to_owned(), thread.to_owned(), "-".to_owned()]);
            }
        }
    }
    words.insert(0, program);
    Ok(words)
}

/// Refuse to compare a delivery with the mail store, which this host does not keep.
pub fn verify_delivery(_plan: &Plan, _record: &Value, _step: &str) -> Result<Value, LaneError> {
    Err(refused("launch --round", "a mail store"))
}

/// Preview or run the next round, honoring explicit failed-round thread choices.
///
/// # Errors
///
/// Refuses a missing choice or letter, an unsettled run, a changed identity or plan, and
/// by name every step of the launch that has no Windows form.
pub fn resume(
    owner_home: &Path,
    request: &LaunchRequest,
    on_failure: &mut dyn FnMut(&Value),
    lane_bin: &Path,
) -> Result<Value, LaneError> {
    resume_with(
        owner_home,
        request,
        on_failure,
        lane_bin,
        entry_interface,
        verify_delivery,
        home::verify_host_prefix,
    )
}

/// Load the plan of a saved run under the shared lock of the loop's configuration, and
/// return it with the lock, the settings and the reservation.
fn saved_plan(
    owner_home: &Path,
    request: &LaunchRequest,
) -> Result<
    (
        crate::held::HeldLock,
        Plan,
        crate::settings::Settings,
        Value,
    ),
    LaneError,
> {
    let configuration = held_configuration(owner_home, request)?;
    let (paths, _) = crate::load_plan_for_record(owner_home, &request.loop_name, &request.run)?;
    let record = read_reservation(&reservation_path(runs_root(&paths)?, &request.run))?
        .ok_or_else(|| LaneError::input("round-record", "reservation is absent"))?;
    ensure_not_rotated(&record, &request.run)?;
    if record["loop"] != request.loop_name || record["run"] != request.run {
        return Err(LaneError::input(
            "round-record",
            "reservation names another run; inspect the selected reservation before retrying launch",
        ));
    }
    let load = if request.dry_run {
        crate::load_launch_preview_plan
    } else {
        crate::load_launch_plan
    };
    let (mut plan, settings) = load(
        owner_home,
        &request.loop_name,
        &request.run,
        Some(BoxBackend::from_plan(&record["plan"])?),
    )?;
    select_launch_model(&mut plan, &record["model_selection"])?;
    plan.retain_workspace(&record["plan"])?;
    plan.retain_attempt_wall(&record["plan"])?;
    compare_pinned_plan(&record["plan"], &plan.document)?;
    Ok((configuration, plan, settings, record))
}

fn runs_root(plan: &Plan) -> Result<&Path, LaneError> {
    plan.driver_dir
        .parent()
        .ok_or_else(|| LaneError::input("round-home", "runs root is absent"))
}

/// Settle an interrupted round instead of starting the next one.
fn recover(
    owner_home: &Path,
    request: &LaunchRequest,
    plan: &Plan,
    record: &Value,
    on_failure: &mut dyn FnMut(&Value),
    lane_bin: &Path,
    began: Instant,
) -> Result<Value, LaneError> {
    if request.thread_choice.is_some() {
        return Err(LaneError::input(
            "round-choice",
            "interrupted recovery starts no next round; omit --fresh-thread and --resume-thread",
        ));
    }
    interrupted_launch(
        owner_home, request, plan, record, lane_bin, began, on_failure,
    )
}

/// Find the binding of an unused step in a settled reservation, and the letter it names.
fn settled_binding<'a>(
    request: &LaunchRequest,
    record: &'a Value,
    step: &str,
) -> Result<(&'a Value, &'a str), LaneError> {
    let binding = record["mail"]
        .as_array()
        .and_then(|bindings| bindings.iter().find(|binding| binding["step"] == step))
        .ok_or_else(|| {
            LaneError::input(
                "mail-delivery",
                format!(
                    "step has no verified delivery binding; bind mail to {} {} before resume",
                    request.loop_name, request.run
                ),
            )
        })?;
    if record["rounds"]
        .as_array()
        .is_none_or(|rounds| rounds.iter().any(|round| round["step"] == step))
    {
        return Err(LaneError::input(
            "round-step",
            "round step is already used or rounds are absent",
        ));
    }
    let named = |key: &str, reason: &str| {
        binding[key]
            .as_str()
            .ok_or_else(|| LaneError::input("mail-delivery", reason))
    };
    named("delivery", "delivery instant absent")?;
    Ok((binding, named("inbox_name", "inbox name absent")?))
}

/// Require a settled reservation, whose next round takes no settlement digest.
fn require_settled(request: &LaunchRequest, record: &Value) -> Result<(), LaneError> {
    if request.expect_digest.is_some() {
        return Err(LaneError::input(
            "settlement-digest",
            "--expect-digest applies only to interrupted recovery",
        ));
    }
    if record["phase"] != "settled" || record.get("letters").is_some() {
        return Err(LaneError::input(
            "round-state",
            format!(
                "resume requires a settled mail reservation; run settle {} {} --round STEP --dry-run and apply its preview_sha256 with --expect-digest; reconcile legacy runs at cutover",
                request.loop_name, request.run
            ),
        ));
    }
    Ok(())
}

/// Resume with a chosen version query of the entry, check of the delivery and check of the
/// folders above the owner's home.
pub fn resume_with(
    owner_home: &Path,
    request: &LaunchRequest,
    on_failure: &mut dyn FnMut(&Value),
    lane_bin: &Path,
    interface: impl FnOnce(&Path, &Path, &BTreeMap<String, String>) -> Result<String, LaneError>,
    verify: impl FnOnce(&Plan, &Value, &str) -> Result<Value, LaneError>,
    pin_home: impl FnOnce(&Path, Account) -> Result<Dir, LaneError>,
) -> Result<Value, LaneError> {
    if request.backend.is_some() {
        return Err(LaneError::input(
            "round-selection",
            "resume cannot change the recorded backend",
        ));
    }
    let began = Instant::now();
    let step = request
        .round
        .as_deref()
        .ok_or_else(|| LaneError::input("round-step", "round is absent"))?;
    // The start belongs into the lifetime of this lock.
    let (_configuration, plan, settings, record) = saved_plan(owner_home, request)?;
    if interrupted_round(&record, step) {
        return recover(
            owner_home, request, &plan, &record, on_failure, lane_bin, began,
        );
    }
    require_settled(request, &record)?;
    let choice = require_thread_choice(&record, request.thread_choice);
    if let Err(error) = &choice
        && (!request.dry_run || request.thread_choice.is_some())
    {
        return Err(LaneError::input(error.kind, error.detail.clone()));
    }
    let entry_program = settings
        .entry_bin
        .as_deref()
        .ok_or_else(|| LaneError::input("round-program", "entry_bin is absent"))?;
    // The entry probe precedes the private mail binding, so a mismatched pair
    // refuses before any child touches the run (´req:superlooplane:entry-version-before-reservation´).
    let environment = launch_environment(owner_home)?;
    crate::pinned::owner_executable(entry_program, caller())?;
    interface(entry_program, owner_home, &environment)?;
    let (binding, letter) = settled_binding(request, &record, step)?;
    if verify(&plan, &record, step)? != *binding {
        return Err(LaneError::input(
            "mail-delivery",
            "delivery differs from the pinned reservation",
        ));
    }
    let driver = settings
        .driver_bin
        .as_deref()
        .ok_or_else(|| LaneError::input("round-program", "driver_bin is absent"))?;
    let held_home = pin_home(owner_home, caller())?;
    let root = runs_root(&plan)?;
    let runs = home::pin_parent(root, caller())?;
    check_identity(&plan, &record)?;
    let files = choice_thread_files(&plan, &record)?;
    let preview = choice_preview(&record, request.thread_choice, &files, step);
    let fresh = choice.map_err(|error| {
        LaneError::input(error.kind, format!("{}; preview={preview}", error.detail))
    })?;
    let selection = selected_round_model(&record, b"")?;
    let (directory, argv) = continuation_argv(&plan, &record, driver, request, &selection)?;
    let helper_preflight = preflight_helper_round(
        request,
        &plan,
        &environment,
        (owner_home, &held_home),
        (root, &runs),
        lane_bin,
    )?;
    if request.dry_run {
        let thread = record["thread_id"].as_str().filter(|_| !fresh);
        return Ok(
            json!({"schema":1,"command":"launch","dry_run":true,"round":step,
                "budget_seconds":request.budget,"letter":letter,
                "letter_reconciliation_preview":[],"helper_preflight":helper_preflight,
                "thread_choice":preview,"thread_id":thread,"home":plan.home,
                "worker_profile":record["worker_profile"],
                "invocation":{"program":entry_program,"argv":argv},
                "worker_command":worker_command(&plan, thread)?,
                "changed":false,"wall_seconds":began.elapsed().as_secs_f64()}),
        );
    }
    Continuation {
        owner_home,
        request,
        plan: &plan,
        record: &record,
        binding,
        letter,
        step,
        directory: &directory,
        argv,
        entry_program,
        environment: &environment,
        home: &held_home,
        root,
        runs: &runs,
        lane_bin,
        began,
    }
    .run(on_failure)
}

/// A checked next round, up to which nothing was written.
pub struct Continuation<'a> {
    pub owner_home: &'a Path,
    pub request: &'a LaunchRequest,
    pub plan: &'a Plan,
    pub record: &'a Value,
    pub binding: &'a Value,
    pub letter: &'a str,
    pub step: &'a str,
    pub directory: &'a Path,
    pub argv: Vec<String>,
    pub entry_program: &'a Path,
    pub environment: &'a BTreeMap<String, String>,
    pub home: &'a Dir,
    pub root: &'a Path,
    pub runs: &'a Dir,
    pub lane_bin: &'a Path,
    pub began: Instant,
}

/// A running helper: its unit, its start stamp and the reader of its errors.
type Helper = (Unit, u64, JoinHandle<Vec<u8>>);

impl Continuation<'_> {
    /// Reserve the round, publish its request, dispatch the driver and settle the round.
    ///
    /// Until the driver is dispatched, a failure puts the settled reservation back byte for
    /// byte; from the dispatch on it stays recorded for the settlement.
    pub fn run(self, on_failure: &mut dyn FnMut(&Value)) -> Result<Value, LaneError> {
        let path = reservation_path(self.root, &self.request.run);
        let _lease = lock_run_preparation(self.root, &self.request.run, caller())?;
        if !cfg!(test) {
            reaping::ensure_scoped_new_launch()?;
        }
        let (nonce, published) = self.reserve(&path)?;
        let restoration = Restoration {
            path: &path,
            nonce: &nonce,
            plan: self.plan,
            root: self.root,
            runs: self.runs,
        };
        let receipt = HelperReceipt::default();
        let prepared = published
            .and_then(|()| record_round(self.plan, &path, self.step, self.request.budget))
            .and_then(|()| self.start_helper(&path, &receipt));
        let helper = match prepared {
            Ok(helper) => helper,
            Err(error) => return Err(restoration.refuse(error, &receipt)),
        };
        let bound = read_reservation(&path)
            .and_then(|record| {
                record.ok_or_else(|| {
                    LaneError::input("helper-session", "protected run reservation is absent")
                })
            })
            .and_then(|record| crate::container_helper::host_launch_bound(&record))
            .and_then(|bound| rollback::intent(&path, &nonce).map(|()| bound));
        let bound = match bound {
            Ok(bound) => bound,
            Err(error) => {
                let (emptied, _stopped) = end_helper(&path, helper, self.plan, self.runs);
                if emptied {
                    receipt.emptied();
                }
                return Err(restoration.refuse(error, &receipt));
            }
        };
        self.dispatch(&path, &nonce, bound, helper, on_failure)
    }

    /// Replace the settled reservation by the preparing one that carries it.
    ///
    /// The inner result is the publication, whose failure can still have replaced the file.
    fn reserve(&self, path: &Path) -> Result<(String, Result<(), LaneError>), LaneError> {
        let _mailbox = lock_mailbox(self.root, &self.request.run, caller())?;
        let (mut saved, before) = read_reservation_raw(path, true)?
            .ok_or_else(|| LaneError::input("round-record", "reservation vanished"))?;
        ensure_not_rotated(&saved, &self.request.run)?;
        if saved != *self.record {
            return Err(LaneError::input(
                "round-record",
                "reservation changed during preview",
            ));
        }
        let round = continuation_round(&saved, self.request, self.directory, self.binding)?;
        begin_round(
            &mut saved,
            self.plan,
            &self.request.loop_name,
            self.step,
            round,
        )?;
        let text = request_text(self.plan, &saved, self.step, self.request.budget)?;
        let nonce = rollback::prepare(&mut saved, &before, &format!("{text}\n"))?;
        let published = publish_reservation(path, &saved);
        match rollback::publication(path, &before, published) {
            rollback::Publication::Unchanged(error) => Err(error),
            rollback::Publication::Attempt(result) => Ok((nonce, result)),
        }
    }

    fn start_helper(&self, path: &Path, receipt: &HelperReceipt) -> Result<Helper, LaneError> {
        persist_settlement_field(path, "helper_spawn_state", json!("starting"))?;
        let (unit, stamp, errors) = start_helper_observed(
            self.request,
            self.plan,
            self.owner_home,
            self.environment,
            self.home,
            self.root,
            self.runs,
            self.lane_bin,
            |pid, start| {
                receipt.started(pid, start);
                record_helper_parent(path, pid, start)
            },
        )
        .inspect_err(|_| {
            // The start records this end only after it saw the helper's unit empty.
            if let Some((pid, start)) = receipt.started.get()
                && let Ok(Some(saved)) = read_reservation(path)
                && saved["helper_end"]["parent_pid"] == pid
                && saved["helper_end"]["parent_start"] == start
            {
                receipt.emptied();
            }
        })?;
        Ok((unit, stamp.as_raw(), errors))
    }

    /// Run the driver, stop the helper, settle the round and publish its report.
    fn dispatch(
        self,
        path: &Path,
        nonce: &str,
        bound: u64,
        helper: Helper,
        on_failure: &mut dyn FnMut(&Value),
    ) -> Result<Value, LaneError> {
        let run = &self.request.run;
        let mut started = false;
        let mut end = build::ChildEnd::default();
        let driver = build::run_checked_with_pid(
            self.entry_program,
            self.argv,
            self.environment,
            self.owner_home,
            bound,
            "driver-launch",
            &mut end,
            |pid| {
                within_hold_limit(DRIVEN_HOLD_LIMIT, || {
                    persist_settlement_field(path, "driver_entry_pid", json!(pid))?;
                    persist_settlement_field(
                        path,
                        "driver_entry_start",
                        json!(launch_process_start(pid)?),
                    )?;
                    started = true;
                    rollback::dispatched(path, nonce)
                })
            },
        );
        let directory = driver.as_ref().map_or(Ok(()), |output| {
            record_step_directory(self.plan, run, self.step, output)
        });
        persist_settlement_field(
            path,
            "driver_end",
            driver_completion(&driver, started, &end),
        )?;
        let (emptied, helper_end) = end_helper(path, helper, self.plan, self.runs);
        helper_end?;
        let settlement = private_settle(self.owner_home, self.plan, &self.request.loop_name, run)
            .map(|settled| settled.to_string());
        persist_settlement_field(
            path,
            "readback_end",
            json!(
                settlement
                    .as_ref()
                    .map_or_else(LaneError::line, |_| "completed".into())
            ),
        )?;
        // This launcher belongs to the run unit, so it measures the two units that it owns.
        let reaping = reaping::own_units_report(emptied && end.emptied);
        persist_settlement_field(path, "reaping", reaping.clone())?;
        let ended = EndedRound {
            request: self.request,
            step: self.step,
            root: self.root,
            runs: self.runs,
            letter: self.letter,
            began: self.began,
            driver,
            directory,
            settlement,
            reaping: Ok(reaping),
        };
        let (round_dir, publication) = ended.publish(self.plan, path)?;
        ended.finish(&round_dir, &publication, &publication, on_failure)
    }
}

/// Stop the helper, end its unit and record the helper's end, with its last errors in a
/// refusal. The first value says whether the unit was seen to be empty.
fn end_helper(
    path: &Path,
    (unit, start, errors): Helper,
    plan: &Plan,
    runs: &Dir,
) -> (bool, Result<(), LaneError>) {
    let stopped = stop_helper_with_bound(&unit, plan, runs, HELPER_STOP_BOUND);
    // What the helper left ends with it, so its own exit is not the end of its unit.
    let emptied = matches!(unit.end(STOPPED, END_BOUND), Ok(true));
    let recorded = record_helper_end(path, &unit, start, &stopped);
    let ended = recorded.and_then(|()| {
        stopped.map(|_| ()).map_err(|mut error| {
            // The errors end with the last process that holds their pipe.
            drop(unit);
            let bytes = errors.join().unwrap_or_default();
            error
                .detail
                .push_str(&build::bounded_diagnostic_lines(&bytes));
            error
        })
    });
    (emptied, ended)
}

fn record_helper_end(
    path: &Path,
    unit: &Unit,
    start: u64,
    stopped: &Result<Option<LaneError>, LaneError>,
) -> Result<(), LaneError> {
    let waited = unit
        .wait(Some(Duration::ZERO))
        .map_err(|error| LaneError::operation("helper-stop", detail(&error)))?;
    if let Wait::Exited(code) = waited {
        persist_settlement_field(
            path,
            "helper_end",
            helper_stopped_end(
                unit.process_id(),
                start,
                ExitStatus::from_raw(code),
                stopped,
            ),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod removal_tests {
    use super::*;
    use crate::pinned::fixtures::{file, private};

    /// A file that took the name after the comparison stays, and so does its content.
    ///
    /// ´test:unit:windows-round-removes-only-the-judged-request´
    #[test]
    fn windows_round_removes_only_the_judged_request() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = fixture.path();
        let path = file(root, "request", &private(), b"judged");
        let folder = Dir::open_root(root).expect("folder");
        let judged = folder
            .open_file(Path::new("request"), Access::Read)
            .expect("judged file");
        let found = identity(judged.as_handle()).expect("identity");
        let judged = (judged, found);
        std::fs::rename(&path, root.join("aside")).expect("moved");
        file(root, "request", &private(), b"another");
        let error = remove_leaf(&folder, "request", &judged).expect_err("replacement");
        assert!(error.detail.contains("replacement retained"), "{error}");
        assert_eq!(std::fs::read(&path).expect("kept"), b"another");
        remove_leaf(&folder, "aside", &judged).expect("judged file");
        assert!(!root.join("aside").exists());
    }
}
