//! Windows command entry.
//!
//! Help answers. `gateway` and `launch --host` run their configured programs, and
//! `supervise` runs the lane services. `prepare` writes the first settings of a loop, and
//! `repair` restores its finished installation. `plan` prints the plan of a confined run,
//! `make-home` creates the home of one, `build` makes the tool folder that takes the
//! place of an image, and `install` makes the templates from it. `install-door` adds the
//! door's client and service. `workspace-digests` prints the digests of the door's private
//! policy tables. `prepare-signin-home` and
//! `check-signin-home` serve the sign-in homes; `render-routes` and `register-door-node`
//! run their shared bodies, and `bound-roots` and `network-evidence` the shared rules on
//! held directories. `read-launch-report`, `rewrite-launch-reports`, `checkout`,
//! `checkpoint`, `mark-imported`, `harvest`, `record-hosts`, `settle`, `follow`, `rotate`,
//! `retire`, `pause` and `resume` run their library bodies, and so do `launch` without
//! `--repin-door` and the plain form of `census`. `requests` runs its shared body, except
//! for the forms that this host cannot carry out. `pool-state --backend codex` shows the last
//! Codex reading.
//! `set-door-scope` checks its request and `_box-init` its container and runtime folder
//! before they refuse. `_container-helper` serves the request channel of one run and starts
//! its confined worker, and `_container-client` hands it one prompt. `driver` keeps its
//! shared grammar and hands a well-formed action to the library. `_claude-provider` and
//! `_door-sign-in` require the entry into their loop. Every other command with an effect
//! refuses by name before it reads its operands, its input or any path.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use superloop_lane::account::Account;
use superloop_lane::error::LaneError;
use superloop_lane::{
    box_entry, build, caller_home, container_helper, credential, home, host_refusal, install,
    install_door, launch, prepare, repair, requests,
};

const CONFINED: &str = "a confined worker runtime";
const NAMESPACE: &str = "a Linux user namespace";
const PLACED: &str = "file handles of a Linux file system";
const DOOR: &str = "a verified door installation";
const MAIL: &str = "a mail store";
const WAITS: &str = "a wait store";
const POOL: &str = "a private Claude pool";
const EARLIER_FORM: &str = "a run record in the form of an earlier version";

/// Every refused command and the property it requires. An entry that names an option
/// stands for the only form of its command that is refused here, and `pool-state` for every
/// form but the Codex one. The library answers every other command.
const REFUSED: &[(&str, &str)] = &[
    ("wait", WAITS),
    ("waits", WAITS),
    ("later", WAITS),
    ("seen", WAITS),
    ("close", WAITS),
    ("pool-state", POOL),
    ("placement", PLACED),
    ("launch --repin-door", DOOR),
    ("bind-mail", MAIL),
    ("bind-reply", MAIL),
    ("exercise", CONFINED),
    ("_bind-mail", NAMESPACE),
    ("_bind-reply", NAMESPACE),
    ("_checkout", NAMESPACE),
    ("_checkpoint", NAMESPACE),
    ("_choose-uid", NAMESPACE),
    ("_driver-report", NAMESPACE),
    ("_exercise-context-private", NAMESPACE),
    ("_exercise-door-attribution", NAMESPACE),
    ("_exercise-door-shape", NAMESPACE),
    ("_exercise-harvest", NAMESPACE),
    ("_exercise-home-layout", NAMESPACE),
    ("_exercise-layout-canary", NAMESPACE),
    ("_exercise-measure", NAMESPACE),
    ("_exercise-mounts", NAMESPACE),
    ("_exercise-network", NAMESPACE),
    ("_follow-private", NAMESPACE),
    ("_harvest", NAMESPACE),
    ("_harvest-recover", NAMESPACE),
    ("_inspect-round", NAMESPACE),
    ("_install-door-private", NAMESPACE),
    ("_install-private", NAMESPACE),
    ("_mail-worker-birth", NAMESPACE),
    ("_mail-worker-pins", NAMESPACE),
    ("_mail-worker-state", NAMESPACE),
    ("_make-home", NAMESPACE),
    ("_mark-imported", NAMESPACE),
    ("_observed-hosts", NAMESPACE),
    ("_pool-import-private", NAMESPACE),
    ("_pool-rollback-private", NAMESPACE),
    ("_prepare-runtime", NAMESPACE),
    ("_proxy", NAMESPACE),
    ("_rotation-handover", NAMESPACE),
    ("_settle-evidence", NAMESPACE),
    ("_wait-look", WAITS),
];

/// Answer one invocation.
pub fn run() -> ExitCode {
    let started = Instant::now();
    let words = std::env::args_os().skip(1).collect::<Vec<_>>();
    let command = words.first().and_then(|word| word.to_str());
    let operands = words.get(1..).unwrap_or_default();
    let answer = match command {
        Some("driver") => return superloop_lane::driver::command(operands),
        Some("bound-roots") => return launch::bound_roots::command(operands),
        Some("render-routes") => return superloop_lane::routes::command(operands),
        Some("gateway") => return superloop_lane::gateway_dispatch::command(operands),
        Some("launch") if operands.first().is_some_and(|word| word == "--host") => {
            return superloop_lane::worker_launch::command(&operands[1..]);
        }
        Some(name @ ("prepare-signin-home" | "check-signin-home")) => match text(operands) {
            Ok(args) => {
                let check = name == "check-signin-home";
                return ExitCode::from(superloop_lane::signin_home::command(&args, check));
            }
            Err(error) => Err(error),
        },
        Some("_box-init") => match box_entry::command(operands) {
            Ok(status) => return ExitCode::from(status),
            Err(error) => Err(error),
        },
        Some("_container-helper") => {
            match text(operands).and_then(|words| container_helper::command(&words)) {
                Ok(Some(report)) => Ok(report.to_string()),
                Ok(None) => return ExitCode::SUCCESS,
                Err(error) => Err(error),
            }
        }
        Some("_container-client") => match container_client(operands) {
            // A status that this host cannot return stays a failure.
            Ok(status) => return ExitCode::from(u8::try_from(status).unwrap_or(1)),
            Err(error) => Err(error),
        },
        Some("--help") if operands.is_empty() => Ok(super::USAGE.clone()),
        Some("supervise") => {
            superloop_lane::supervise::run(operands).map(|report| report.to_string())
        }
        Some("launch") if !operands.iter().any(|word| word == "--repin-door") => {
            launch_run(operands)
        }
        Some("make-home") => make_home(operands),
        Some("plan") => plan(operands),
        Some("prepare") => run_prepare(operands),
        Some("build") => run_build(operands),
        Some("install") => run_install(operands),
        Some("repair") => run_repair(operands),
        Some("install-door") => run_install_door(operands),
        Some("register-door-node") => register_door_node(operands),
        Some("read-launch-report") => read_launch_report(operands),
        Some("rewrite-launch-reports") => rewrite_launch_reports(operands),
        Some("checkout") => checkout(operands),
        Some("checkpoint") => checkpoint(operands),
        Some("mark-imported") => mark_imported(operands),
        Some("harvest") => harvest(operands),
        Some("settle") => settle(operands),
        Some("record-hosts") => record_hosts(operands),
        Some("rotate") => rotate(operands),
        Some("retire") => retire(operands),
        Some("census") => census(operands),
        Some("follow") => match follow(operands) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => Err(error),
        },
        Some(name @ ("pause" | "resume")) => admission(operands, name == "pause"),
        Some("requests") => match run_requests(operands) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => Err(error),
        },
        Some("set-door-scope") => set_door_scope(operands),
        Some("pool-state") if codex_selected(operands) => match codex_pool_state(operands) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => Err(error),
        },
        Some("network-evidence") => network_evidence(&words),
        Some("workspace-digests") => workspace_digests(operands),
        Some("_claude-provider") => {
            credential::claude_provider(operands).map(|report| report.to_string())
        }
        Some("_door-sign-in") => {
            credential::receive_door_sign_in(operands).map(|report| report.to_string())
        }
        _ => Err(refusal(&words)),
    };
    let answered = answer.and_then(|text| {
        writeln!(io::stdout().lock(), "{text}")
            .map_err(|error| LaneError::operation("stdout", error.to_string()))
    });
    let Err(error) = answered else {
        return ExitCode::SUCCESS;
    };
    let _written = writeln!(
        io::stderr().lock(),
        "{}",
        super::refusal_line(&error, started.elapsed().as_secs_f64())
    );
    ExitCode::from(error.status)
}

/// Read every operand as text, or answer with the usage.
fn text(operands: &[OsString]) -> Result<Vec<String>, LaneError> {
    operands
        .iter()
        .map(|word| word.to_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(usage)
}

fn usage() -> LaneError {
    LaneError::input("usage", super::USAGE.as_str())
}

/// Hand the prompt on standard input to the helper of a run and return its status.
fn container_client(operands: &[OsString]) -> Result<i32, LaneError> {
    match operands {
        [option, run_dir] if option == "--run-dir" && Path::new(run_dir).is_absolute() => {
            container_helper::client(Path::new(run_dir))
        }
        _ => Err(LaneError::input(
            "helper-usage",
            "_container-client --run-dir DIR",
        )),
    }
}

/// Read one launch request and hand it to the library.
fn launch_run(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::LaunchRequest::parse(&text(operands)?)?;
    launch::run_with_failure_report(&caller_home()?, &request, &mut |unsaved| {
        super::print_unsaved_launch_report(io::stdout().lock(), unsaved);
    })
    .map(|report| report.to_string())
}

/// Hand a letter and the plan of one run to the library and return its report. The
/// settings and the plan come first, so their named refusals precede every creation.
fn make_home(operands: &[OsString]) -> Result<String, LaneError> {
    let [loop_name, run, option, letter] = operands else {
        return Err(usage());
    };
    let (Some(loop_name), Some(run)) = (loop_name.to_str(), run.to_str()) else {
        return Err(usage());
    };
    if option != "--letter" {
        return Err(usage());
    }
    let owner_home = caller_home()?;
    let (plan, settings) = superloop_lane::load_plan(&owner_home, loop_name, run)?;
    let bytes = home::read_letter(Path::new(letter), Account::Owner)?;
    home::make_home(&owner_home, &plan, &settings, &bytes).map(|report| report.to_string())
}

/// Plan one run without changing the disk.
fn plan(operands: &[OsString]) -> Result<String, LaneError> {
    let [loop_name, run] = text(operands)?.try_into().map_err(|_| usage())?;
    let (plan, _settings) = superloop_lane::load_plan(&caller_home()?, &loop_name, &run)?;
    plan.json()
}

/// Print the digests of a loop's protected workspace policy bodies.
fn workspace_digests(operands: &[OsString]) -> Result<String, LaneError> {
    let [loop_name] = operands else {
        return Err(LaneError::input("usage", "workspace-digests LOOP"));
    };
    let loop_name = loop_name.to_str().ok_or_else(usage)?;
    superloop_lane::door::workspace_digests(&caller_home()?, loop_name)
}

/// Write the settings of a loop before its first build.
fn run_prepare(operands: &[OsString]) -> Result<String, LaneError> {
    let words = text(operands)?;
    let (loop_name, dry_run) = match words.as_slice() {
        [name] => (name, false),
        [name, flag] if flag == "--dry-run" => (name, true),
        _ => return Err(LaneError::input("usage", "prepare LOOP [--dry-run]")),
    };
    prepare::run(&caller_home()?, loop_name, dry_run).map(|report| report.to_string())
}

/// Restore the finished installation of a loop.
fn run_repair(operands: &[OsString]) -> Result<String, LaneError> {
    let request = repair::RepairRequest::parse(&text(operands)?)?;
    repair::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Make the tool folder of a loop from the pinned vendor programs.
fn run_build(operands: &[OsString]) -> Result<String, LaneError> {
    let request = build::BuildRequest::parse(&text(operands)?)?;
    build::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Install the templates of a loop from its tool folder.
fn run_install(operands: &[OsString]) -> Result<String, LaneError> {
    let words = text(operands)?;
    if words.iter().any(|word| word == "--move-proxy") {
        return Err(host_refusal::refused(
            "install --move-proxy",
            "a vendor proxy that serves the whole loop",
        ));
    }
    let request = install::InstallRequest::parse(&words)?;
    install::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Install the door's client and service of a loop.
fn run_install_door(operands: &[OsString]) -> Result<String, LaneError> {
    let request = install_door::DoorRequest::parse(&text(operands)?)?;
    install_door::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Check a compute node of the loop's door and hand it to the library.
fn register_door_node(operands: &[OsString]) -> Result<String, LaneError> {
    superloop_lane::door_node::run(&caller_home()?, &text(operands)?)
        .map(|report| report.to_string())
}

/// Read the launch report of a run or of one round.
fn read_launch_report(operands: &[OsString]) -> Result<String, LaneError> {
    let words = text(operands)?;
    let (loop_name, run, step) = match words.as_slice() {
        [loop_name, run] => (loop_name, run, None),
        [loop_name, run, option, step] if option == "--round" => {
            (loop_name, run, Some(step.as_str()))
        }
        _ => {
            return Err(LaneError::input(
                "read-launch-report-usage",
                "read-launch-report LOOP RUN [--round STEP]",
            ));
        }
    };
    launch::report::read(&caller_home()?, loop_name, run, step).map(|report| report.to_string())
}

/// Rewrite the launch reports of a loop, or show what would change.
fn rewrite_launch_reports(operands: &[OsString]) -> Result<String, LaneError> {
    let words = text(operands)?;
    let (loop_name, dry_run) = match words.as_slice() {
        [name] => (name, false),
        [name, flag] if flag == "--dry-run" => (name, true),
        _ => {
            return Err(LaneError::input(
                "rewrite-launch-reports-usage",
                "rewrite-launch-reports LOOP [--dry-run]",
            ));
        }
    };
    launch::report::rewrite(&caller_home()?, loop_name, dry_run).map(|report| report.to_string())
}

/// Hand one checkout request to the library after an abandoned run was reconciled.
fn checkout(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::checkout::CheckoutRequest::parse(&text(operands)?)?;
    let home = caller_home()?;
    if !request.dry_run {
        launch::reaping::reconcile_public(&home, &request.loop_name, &request.run)?;
    }
    launch::checkout::run(&home, &request).map(|report| report.to_string())
}

/// Hand one checkpoint request to the library after an abandoned run was reconciled.
fn checkpoint(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::checkpoint::CheckpointRequest::parse(&text(operands)?)?;
    let home = caller_home()?;
    if !request.dry_run {
        launch::reaping::reconcile_public(&home, &request.loop_name, &request.run)?;
    }
    launch::checkpoint::run(&home, &request).map(|report| report.to_string())
}

/// Hand one import mark to the library after an abandoned run was reconciled.
fn mark_imported(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::imports::MarkImportedRequest::parse(&text(operands)?)?;
    let home = caller_home()?;
    launch::reaping::reconcile_public(&home, &request.loop_name, &request.run)?;
    launch::imports::run(&home, &request).map(|report| report.to_string())
}

/// Hand one harvest request to the library.
fn harvest(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::harvest::HarvestRequest::parse(&text(operands)?)?;
    launch::harvest::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Preview or repeat the settlement of a failed round. A report that could not be saved
/// is printed instead.
fn settle(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::settle::SettleRequest::parse(&text(operands)?)?;
    launch::settle::run_with_failure_report(&caller_home()?, &request, &mut |unsaved| {
        super::print_unsaved_launch_report(io::stdout().lock(), unsaved);
    })
    .map(|report| report.to_string())
}

/// Hand one selection of observed hosts to the library. Unless it only shows them, an
/// abandoned run is reconciled first; the library refuses a malformed run name.
fn record_hosts(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::RecordHostsRequest::parse(&text(operands)?)?;
    let home = caller_home()?;
    if !request.dry_run && !request.list && superloop_lane::valid_run_name(&request.run) {
        launch::reaping::reconcile_public(&home, &request.loop_name, &request.run)?;
    }
    launch::record_hosts(&home, &request).map(|report| report.to_string())
}

/// Hand one rotation to the library, which reconciles an abandoned run itself.
fn rotate(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::rotation::RotateRequest::parse(&text(operands)?)?;
    launch::rotation::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Hand one retirement to the library, which refuses its unported forms before it reads
/// anything and computes the end of an abandoned run under its own locks. The node
/// records of an earlier version exist on no Windows host.
fn retire(operands: &[OsString]) -> Result<String, LaneError> {
    let words = text(operands)?;
    if words.first().is_some_and(|word| word == "rewrite-node") {
        return Err(host_refusal::refused("retire rewrite-node", EARLIER_FORM));
    }
    let request = launch::retire::RetireRequest::parse(&words)?;
    launch::retire::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Report every run of a loop. The forms that convert or inventory what only an earlier
/// version left refuse before they read any path.
fn census(operands: &[OsString]) -> Result<String, LaneError> {
    let words = text(operands)?;
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["rewrite", ..] => Err(host_refusal::refused("census rewrite", EARLIER_FORM)),
        ["rewrite-replies", ..] => Err(host_refusal::refused(
            "census rewrite-replies",
            EARLIER_FORM,
        )),
        [loop_name] => {
            launch::census::run(&caller_home()?, loop_name).map(|report| report.to_string())
        }
        [_, "--mail-migration"] => Err(host_refusal::refused("census --mail-migration", MAIL)),
        _ => Err(LaneError::input("census-usage", "census LOOP")),
    }
}

/// Write the rounds of a run to the standard output.
fn follow(operands: &[OsString]) -> Result<(), LaneError> {
    let words = text(operands)?;
    let [loop_name, run, rest @ ..] = words.as_slice() else {
        return Err(LaneError::input(
            "follow-usage",
            "follow LOOP RUN [--round STEP] [--round-only]",
        ));
    };
    let (round, round_only) = super::parse_follow_options(rest)?;
    launch::follow::run(
        &caller_home()?,
        loop_name,
        run,
        round,
        round_only,
        &mut io::stdout().lock(),
    )
}

/// Close or open a loop for new launches.
fn admission(operands: &[OsString], paused: bool) -> Result<String, LaneError> {
    let [loop_name] = text(operands)?
        .try_into()
        .map_err(|_| LaneError::input("admission-usage", "pause LOOP or resume LOOP"))?;
    launch::admission::set(&caller_home()?, &loop_name, paused).map(|report| report.to_string())
}

/// Read or change the door requests of a loop.
///
/// The forms that this host cannot carry out refuse before they read their input or any
/// path: the library would first create the lock of the store. A judgement ends in a commit
/// of the request helper, which promises durable rows.
fn run_requests(operands: &[OsString]) -> Result<(), LaneError> {
    let words = text(operands)?;
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["publish-snapshot", _] => Err(host_refusal::refused(
            "requests publish-snapshot",
            "a policy snapshot that binds the loop without a user number",
        )),
        ["rewrite", _, "--expect-digest", _] => Err(host_refusal::refused(
            "requests rewrite --expect-digest",
            DOOR,
        )),
        [action @ ("triage" | "review" | "adjudicate"), _, ..] => Err(LaneError::input(
            "durability-undeclared",
            format!("requests {action} requires a declared durability for the request store"),
        )),
        _ => requests::commands::run(
            &caller_home()?,
            &words,
            &mut io::stdin().lock(),
            &mut io::stdout().lock(),
        ),
    }
}

/// Whether a `pool-state` request names the Codex backend, which needs no Claude pool.
fn codex_selected(operands: &[OsString]) -> bool {
    matches!(operands, [flag, backend, ..] if flag == "--backend" && backend == "codex")
}

/// Write the last Codex reading of a loop to the standard output.
fn codex_pool_state(operands: &[OsString]) -> Result<(), LaneError> {
    let [_, _, loop_name] = operands else {
        return Err(usage());
    };
    let loop_name = loop_name.to_str().ok_or_else(usage)?;
    let table = superloop_lane::driver::status::codex_pool_state(&caller_home()?, loop_name)
        .map_err(|detail| LaneError::input("pool-state", detail))?;
    write!(io::stdout().lock(), "{table}")
        .map_err(|error| LaneError::operation("stdout", error.to_string()))
}

/// Check a scope change and hand it to the library.
fn set_door_scope(operands: &[OsString]) -> Result<String, LaneError> {
    let request = launch::door_scope::Request::parse(&text(operands)?)?;
    launch::door_scope::run(&caller_home()?, &request).map(|report| report.to_string())
}

/// Hand the observation on standard input to the library, which reads it last.
fn network_evidence(words: &[OsString]) -> Result<String, LaneError> {
    let mut input = io::stdin().lock();
    launch::network_evidence::run(&caller_home()?, &text(words)?, &mut input)
        .map(|report| report.to_string())
}

/// Name the missing property of a known command; any other word is a usage error.
fn refusal(words: &[OsString]) -> LaneError {
    let command = words
        .first()
        .and_then(|word| word.to_str())
        .unwrap_or_default();
    REFUSED
        .iter()
        .find(|(name, _)| name.split_whitespace().next() == Some(command))
        .map_or_else(usage, |(name, property)| {
            host_refusal::refused(name, property)
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    use super::{REFUSED, refusal};

    /// The first word of every alternative at the outer level of the usage text.
    fn usage_commands() -> BTreeSet<String> {
        let mut depth = 0_u32;
        let mut alternatives = vec![String::new()];
        for character in super::super::USAGE.chars() {
            match character {
                '{' | '[' => depth += 1,
                '}' | ']' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                '|' if depth == 1 => alternatives.push(String::new()),
                _ if depth == 1 => alternatives
                    .last_mut()
                    .expect("one alternative")
                    .push(character),
                _ => {}
            }
        }
        alternatives
            .iter()
            .filter_map(|text| text.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }

    /// # Panics
    /// Panics if a command of the usage text is unknown to the Windows entry, or
    /// the entry refuses a public command that the usage text does not name.
    /// ´test:unit:windows-refusals-cover-every-usage-command´
    #[test]
    fn windows_refusals_cover_every_usage_command() {
        let refused = REFUSED
            .iter()
            .filter(|(name, _)| !name.starts_with('_'))
            .filter_map(|(name, _)| name.split_whitespace().next())
            .chain([
                "bound-roots",
                "census",
                "prepare",
                "repair",
                "build",
                "driver",
                "gateway",
                "install",
                "install-door",
                "make-home",
                "network-evidence",
                "register-door-node",
                "render-routes",
                "read-launch-report",
                "rewrite-launch-reports",
                "checkout",
                "checkpoint",
                "mark-imported",
                "harvest",
                "settle",
                "record-hosts",
                "requests",
                "rotate",
                "retire",
                "follow",
                "pause",
                "resume",
                "prepare-signin-home",
                "check-signin-home",
                "plan",
                "set-door-scope",
                "supervise",
                "workspace-digests",
                "--help",
                "--version",
            ])
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(usage_commands(), refused);
        assert!(super::super::USAGE.contains("|launch --host "));
    }

    /// # Panics
    /// Panics if a private word of the Unix dispatcher has no Windows refusal.
    /// ´test:unit:windows-refusals-cover-every-private-word´
    #[test]
    fn windows_refusals_cover_every_private_word() {
        // The dispatcher takes its binding words from the mail module.
        let binding = include_str!("../../loop-home/src/mail/steering.rs")
            .split('"')
            .filter(|text| text.starts_with("_bind-"))
            .collect::<BTreeSet<_>>();
        assert!(!binding.is_empty(), "the mail module names its words");
        for word in binding {
            assert!(REFUSED.iter().any(|(name, _)| *name == word), "{word}");
        }
        let mut found = 0;
        for source in [
            include_str!("main.rs"),
            include_str!("launch/reader_entry.rs"),
            include_str!("launch/exercise_entry.rs"),
        ] {
            for word in source.split('"').filter(|text| {
                text.len() > 1
                    && text.starts_with('_')
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || b"_-".contains(&byte))
            }) {
                found += 1;
                // The library answers these words.
                assert!(
                    ["_claude-provider", "_container-client", "_container-helper"].contains(&word)
                        || REFUSED.iter().any(|(name, _)| *name == word),
                    "{word}"
                );
            }
        }
        assert!(found > 20, "the dispatcher names its private words");
    }

    /// # Panics
    /// Panics if a wait or pool command loses its refusal or names another property.
    /// ´test:unit:windows-wait-and-pool-commands-name-their-property´
    #[test]
    fn windows_wait_and_pool_commands_name_their_property() {
        for (property, commands) in [
            (
                "a wait store",
                &["wait", "waits", "later", "seen", "close", "_wait-look"][..],
            ),
            ("a private Claude pool", &["pool-state"]),
            (
                "a Linux user namespace",
                &["_pool-import-private", "_pool-rollback-private"],
            ),
        ] {
            for command in commands {
                for words in [&[*command][..], &[*command, "alpha", "--summary"]] {
                    let words = words.iter().map(OsString::from).collect::<Vec<_>>();
                    let error = refusal(&words);
                    assert_eq!(error.status, 2, "{words:?}");
                    assert_eq!(
                        error.line(),
                        format!("host-unsupported: {command} requires {property}")
                    );
                }
            }
        }
    }

    /// # Panics
    /// Panics if an empty or unknown command is refused as a host property.
    /// ´test:unit:windows-unknown-words-stay-usage-errors´
    #[test]
    fn windows_unknown_words_stay_usage_errors() {
        for words in [
            &[][..],
            &["unknown"],
            &["_unknown"],
            &["--host"],
            &["--help", "x"],
        ] {
            let words = words.iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(refusal(&words).kind, "usage", "{words:?}");
        }
    }
}
