//! Windows sibling of the public commands that enter a loop.
//!
//! The registry row's boundary decides the way, and no way replaces another one.
//! With `owner` this process prepares the loop's roots and starts the command itself.
//! With `lock` and `entry-service` the loop's folders lie in a private area that only
//! an entry reaches, so this program starts itself again through `superloop-entry.exe`
//! with exactly that strength; the entered half prepares the area, resolves the
//! command and starts it. The entry program is called by path and is no dependency.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

use serde_json::Value;
use superloop_cli_common::platform::access::{AccessPolicy, create_new_with};
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::process::{program_files_directory, random_bytes};
use superloop_cli_common::platform::trusted::hold_trusted;

use super::publish_error;
use crate::custody::pin_custody;
use crate::driver_launch::run_paths::PinnedRunPath;
use crate::driver_launch::{
    DriverBackend, select_driver_backend, settings_path, validate_driver_launch,
};
use crate::ensure::{
    EnsureClass, EnsureCounts, RootAction, RootIdentity, RootInspection, RootObservation, RootRule,
    ensure_roots, inspect_roots, standard_roots,
};
use crate::planner::{
    BridgeKind, EntryPlan, EntrySource, IoMode, bridge_command, custody_tier, entry_plan, trusted,
};
use crate::registry::{Boundary, hold_trusted_file, validate_name};
use crate::runner::{exit_status, publication_error};
use crate::verify::{
    Probe, Roots, Separation, VerifyReport, inspect_runs_root, lies_in, registry_drift,
};
use crate::workers_settings::{read_execution_settings, read_runs_root};
use crate::{
    CommandDescriptors, CommandOutput, CommandSpec, LoopError, LoopRecord, ProcessRunner, Runner,
};

/// Private word of the half that runs inside an area.
pub(super) const ENTERED: &str = "_enter-area";
/// Private word of the command that `verify` runs in an entry.
pub(super) const PROBE: &str = "_verify-probe";
/// What standard error says once about every entry with the boundary `lock`.
const LOCK_NOTE: &str = "superloop: boundary=lock: during an entry the owner's other programs can read this loop's area, key files included; an entry that is broken off leaves it open until the next entry or superloop-entry sweep";
/// File name of the entry program.
const PROGRAM: &str = "superloop-entry.exe";
/// The question to the entry program in the words of a refusal.
const STATUS: &str = "superloop-entry status";

/// What the half inside an area was told by the half that started it.
pub(super) struct Entered {
    pub area: PathBuf,
    pub report: PathBuf,
    /// The boundary that the entry program was asked for.
    pub boundary: Boundary,
}

/// One public command that enters a loop.
#[derive(Clone, Copy, Debug)]
pub(super) enum Step<'a> {
    Enter(&'a [String]),
    Provision,
    /// Runs [`PROBE`] and prepares nothing.
    Verify,
    Bridge(BridgeKind, &'a [String]),
    Launch(Launch<'a>),
}

/// The operands of `driver-launch` after the loop's name.
#[derive(Clone, Copy, Debug)]
pub(super) struct Launch<'a> {
    pub run: &'a str,
    pub driver_bin: &'a Path,
    pub run_dir: &'a Path,
    pub backend: DriverBackend,
    pub arguments: &'a [String],
}

impl Launch<'_> {
    /// The configured driver for the requested backend, followed by the caller's words.
    fn command(&self, driver_argv: &[String]) -> Result<Vec<String>, LoopError> {
        if Path::new(&driver_argv[0]) != self.driver_bin {
            return Err(LoopError::refusal(
                "driver_argv differs from the validated driver path",
            ));
        }
        let mut command = select_driver_backend(driver_argv, self.backend)?;
        command.extend_from_slice(self.arguments);
        Ok(command)
    }
}

impl Step<'_> {
    const fn label(self) -> &'static str {
        match self {
            Self::Enter(_) => "enter",
            Self::Provision => "provision",
            Self::Verify => "verify",
            Self::Bridge(BridgeKind::Gpg, _) => "run-bridge gpg",
            Self::Bridge(BridgeKind::Ssh, _) => "run-bridge ssh",
            Self::Launch(_) => "driver-launch",
        }
    }

    /// The public words of this command, for the half inside the area.
    fn words(self, name: &str) -> Vec<String> {
        // Both paths came as text, so the conversion loses nothing.
        let [driver, run_dir] = match self {
            Self::Launch(launch) => [launch.driver_bin, launch.run_dir].map(Path::to_string_lossy),
            _ => Default::default(),
        };
        let (front, tail): (&[&str], &[String]) = match self {
            Self::Enter(command) => (&["enter", name, "--"], command),
            Self::Provision => (&["provision", name], &[]),
            Self::Verify => (&["verify", name], &[]),
            Self::Bridge(BridgeKind::Gpg, tail) => (&["run-bridge", "gpg", name, "--"], tail),
            Self::Bridge(BridgeKind::Ssh, tail) => (&["run-bridge", "ssh", name, "--"], tail),
            Self::Launch(launch) => (
                &[
                    "driver-launch",
                    name,
                    launch.run,
                    "--driver-bin",
                    &driver,
                    "--run-dir",
                    &run_dir,
                    "--backend",
                    launch.backend.name(),
                    "--",
                ],
                launch.arguments,
            ),
        };
        front
            .iter()
            .map(|word| (*word).to_owned())
            .chain(tail.iter().cloned())
            .collect()
    }
}

/// One command with its registered loop.
pub(super) struct Entry<'a> {
    pub step: Step<'a>,
    pub record: &'a LoopRecord,
    pub runs_root: Option<&'a Path>,
    pub caller_home: &'a Path,
    pub json: bool,
    /// Checked marker of the host priority chain.
    pub marker: Option<String>,
}

/// What one started entry left: the complete code of its command and its new folders.
type Ended = (i32, EnsureCounts);

impl Entry<'_> {
    /// Enter by the boundary of the registry row and report the end.
    ///
    /// # Errors
    /// Every refusal that precedes the first change. A later failure is published
    /// with the entry report and returned as its status.
    pub fn run<R: Runner, E: io::Write>(
        &self,
        runner: &mut R,
        error: &mut E,
    ) -> Result<u8, LoopError> {
        let label = self.step.label();
        let boundary = self.record.boundary;
        if let Step::Bridge(kind, arguments) = self.step {
            if boundary == Boundary::EntryService {
                return Err(LoopError::host_unsupported(
                    label,
                    "a key agent inside the entry",
                ));
            }
            if kind == BridgeKind::Ssh {
                bridge_command(kind, OsStr::new(""), arguments)?;
            }
        }
        let _held = self.hold_run()?;
        if boundary == Boundary::Owner {
            let identity = RootIdentity::admit(label, boundary)?;
            let plan = self.plan(&self.record.home, self.caller_home, IoMode::Inherit)?;
            if plan.is_some() {
                self.require_client_folder()?;
            }
            note(
                error,
                "superloop: boundary=owner: nothing separates this loop from the owner's other programs",
            );
            let started = Instant::now();
            let result = self.run_as_owner(plan, &identity, runner);
            return Ok(self.finish(result, started.elapsed(), error));
        }
        // Held until the program has started again through it.
        let (program, _held_program) = entry_program(label, boundary)?;
        // The entry program starts the entered half in a console group of its own.
        if !matches!(self.step, Step::Provision) && io::stdin().is_terminal() {
            return Err(LoopError::host_unsupported(label, "foreground-console"));
        }
        if boundary == Boundary::Lock {
            note(error, LOCK_NOTE);
        }
        let started = Instant::now();
        let result = self.run_through(&program, &executable()?, runner, error);
        Ok(self.finish(result, started.elapsed(), error))
    }

    /// Check a driver launch and hold its run directory. Other commands have none.
    ///
    /// # Errors
    /// The refusals of [`validate_driver_launch`], among them those of the boundaries
    /// `lock` and `entry-service`.
    fn hold_run(&self) -> Result<Option<PinnedRunPath>, LoopError> {
        let Step::Launch(launch) = self.step else {
            return Ok(None);
        };
        validate_driver_launch(
            self.caller_home,
            self.record,
            self.runs_root,
            launch.run,
            launch.driver_bin,
            launch.run_dir,
            launch.backend,
        )
        .map(Some)
    }

    /// Refuse a custody tier without its `ssh` folder, which the hold of an entry
    /// needs. Asked before the first change, its absence changes nothing.
    fn require_client_folder(&self) -> Result<(), LoopError> {
        let tier = custody_tier(self.caller_home, &self.record.name);
        if is_folder(&tier)? && !is_folder(&tier.join("ssh"))? {
            return Err(LoopError::refusal(format!(
                "ssh-custody-absent: {} is missing; create it beside the other custody folders",
                tier.join("ssh").display()
            )));
        }
        Ok(())
    }

    /// Report the loop's folders, what its entry gives and what separates it.
    ///
    /// Nothing is created or corrected. With `lock` the entry program still opens the
    /// area for the probe and closes it afterwards, as it does for every entry.
    ///
    /// # Errors
    /// Every refusal of an entry, and a probe that failed or left out a statement. A
    /// boundary that does not hold is reported and named with status 1.
    pub fn verify<R: Runner, W: io::Write, E: io::Write>(
        &self,
        runner: &mut R,
        output: &mut W,
        error: &mut E,
    ) -> Result<u8, LoopError> {
        let started = Instant::now();
        let LoopRecord { name, boundary, .. } = self.record;
        let drift = registry_drift(self.record, self.caller_home)?;
        let mut report = if *boundary == Boundary::Owner {
            self.observe_as_owner(runner)?
        } else {
            let (program, _held_program) = entry_program(self.step.label(), *boundary)?;
            if *boundary == Boundary::Lock {
                note(error, LOCK_NOTE);
            }
            self.observe_area(&program, &executable()?, runner)?
        };
        report.registry_drift = drift;
        writeln!(output, "{}", report.to_json()).map_err(|failure| publication_error(&failure))?;
        let (status, reason) = report.verdict(name);
        if let Some(reason) = reason {
            publish_error(error, &LoopError::runtime(reason));
        }
        let wall = started.elapsed().as_secs_f64();
        let boundary = boundary.as_str();
        let Roots {
            would_create,
            would_correct,
            ..
        } = report.roots;
        if self.json {
            writeln!(
                error,
                "{{\"loop\":\"{name}\",\"boundary\":\"{boundary}\",\"exit\":{status},\"wall_seconds\":{wall:.1},\"would_create\":{would_create},\"would_correct\":{would_correct}}}"
            )
        } else {
            writeln!(
                error,
                "ENTER-REPORT loop={name} boundary={boundary} exit={status} wall={wall:.1}s would_create={would_create} would_correct={would_correct}"
            )
        }
        .map_err(|failure| publication_error(&failure))?;
        Ok(status)
    }

    /// Compare the roots in this process and enter only a complete home.
    fn observe_as_owner<R: Runner>(&self, runner: &mut R) -> Result<VerifyReport, LoopError> {
        let identity = RootIdentity::admit(self.step.label(), Boundary::Owner)?;
        let rows = standard_roots(self.caller_home, &self.record.name);
        let inspection = inspect_roots(&rows, &identity)
            .map_err(|failure| LoopError::refusal(failure.to_string()))?;
        let mut report = VerifyReport {
            boundary: self.record.boundary,
            separation: Separation::None,
            registry_drift: None,
            runs_root: None,
            roots: Roots::new(&inspection)?,
            probe: None,
        };
        if report.roots.status != 0 {
            return Ok(report);
        }
        self.require_client_folder()?;
        report.runs_root = inspect_runs_root(self.record, self.runs_root, None)?;
        report.probe = Some(self.probe(&self.record.home, self.caller_home, runner)?);
        Ok(report)
    }

    /// Check the runs root and try the area with its folders from outside, then take the
    /// folders and the probe from an entry.
    fn observe_area<R: Runner>(
        &self,
        program: &str,
        executable: &str,
        runner: &mut R,
    ) -> Result<VerifyReport, LoopError> {
        let area = stated_area(self.record, self.step.label(), program, runner)?;
        let runs_root = inspect_runs_root(self.record, self.runs_root, Some(&area))?;
        let folders = area_folders(&area, &self.record.name);
        let separation = Separation::of_area(&area, folders.into_iter().map(|(path, _)| path));
        let (ended, _report) =
            self.enter_area(program, executable, area, IoMode::Capture, runner)?;
        let mut probe = Probe::parse(&answered(ended)?)?;
        Ok(VerifyReport {
            boundary: self.record.boundary,
            separation,
            registry_drift: None,
            runs_root,
            roots: probe.take_area_roots()?,
            probe: Some(probe),
        })
    }

    /// Run [`PROBE`] as the command of an entry from this process.
    fn probe<R: Runner>(
        &self,
        loop_home: &Path,
        folders: &Path,
        runner: &mut R,
    ) -> Result<Probe, LoopError> {
        let plan = self
            .plan(loop_home, folders, IoMode::Capture)?
            .ok_or_else(|| LoopError::runtime("verify: the entry has no command"))?;
        let ended = runner
            .run_entry(&plan)
            .map_err(|failure| LoopError::runtime(format!("verify entry: {}", failure.detail)))?;
        let mut probe = Probe::parse(&answered(ended)?)?;
        probe.compare_environment(&plan.environment);
        Ok(probe)
    }

    /// Prepare the loop's roots, hold its custody and run the command in this process.
    fn run_as_owner<R: Runner>(
        &self,
        plan: Option<EntryPlan>,
        identity: &RootIdentity,
        runner: &mut R,
    ) -> Result<Ended, LoopError> {
        let name = &self.record.name;
        let counts = ensure_roots(
            &standard_roots(self.caller_home, name),
            identity,
            &mut io::sink(),
        )
        .map_err(|failure| LoopError::refusal(failure.to_string()))?;
        let Some(plan) = plan else {
            return Ok((0, counts));
        };
        let tier = custody_tier(self.caller_home, name);
        let held = is_folder(&tier)?
            .then(|| pin_custody(identity, self.caller_home, name))
            .transpose()
            .map_err(|failure| LoopError::refusal(failure.to_string()))?;
        if held.as_ref().is_some_and(|custody| custody.gh.is_none()) {
            return Err(LoopError::refusal(format!(
                "forge-config-absent: {}; run superloop provision {name}",
                tier.join("gh").display()
            )));
        }
        let code = start(runner, &plan)?;
        drop(held);
        Ok((code, counts))
    }

    /// Start `executable` again inside the loop's area.
    fn run_through<R: Runner, E: io::Write>(
        &self,
        program: &str,
        executable: &str,
        runner: &mut R,
        error: &mut E,
    ) -> Result<Ended, LoopError> {
        let provision = matches!(self.step, Step::Provision);
        let label = self.step.label();
        let area = stated_area(self.record, label, program, runner)?;
        // The service answers for an existing area itself; the lock refuses one.
        if provision && (self.record.boundary == Boundary::EntryService || !is_folder(&area)?) {
            ask(self.record, label, "create", program, runner)?;
        }
        // Provisioning needs no terminal and has no output but its refusals.
        let io = if provision {
            IoMode::Capture
        } else {
            IoMode::Inherit
        };
        let (output, report) = self.enter_area(program, executable, area, io, runner)?;
        let _written = error.write_all(&output.stderr);
        Ok(report.read(output.status))
    }

    /// Start `executable` inside `area` with the words of this command.
    fn enter_area<R: Runner>(
        &self,
        program: &str,
        executable: &str,
        area: PathBuf,
        io: IoMode,
        runner: &mut R,
    ) -> Result<(CommandOutput, ReportFile), LoopError> {
        let name = self.record.name.as_str();
        let label = self.step.label();
        let report = ReportFile::create()?;
        let strength = strength(self.record.boundary);
        let mut argv = [program, "enter", "--strength", strength, name, "--"]
            .map(str::to_owned)
            .to_vec();
        argv.extend([
            executable.to_owned(),
            ENTERED.to_owned(),
            text(area)?,
            text(report.0.clone())?,
            self.record.boundary.as_str().to_owned(),
        ]);
        argv.extend(self.step.words(name));
        let output = runner
            .run(&spec(label, argv, io))
            .map_err(|failure| LoopError::runtime(format!("{label}: {}", failure.detail)))?;
        Ok((output, report))
    }

    /// Run the command from inside the area, which holds every folder of the loop.
    /// `verify` prepares nothing there and writes the statement of its probe to `output`.
    ///
    /// The word does not prove an entry: started outside one, it acts with the caller's
    /// own rights on the loop's own area alone, which is closed unless an entry left or
    /// keeps it open.
    ///
    /// # Errors
    /// Refuses the boundary `owner`, a registry row whose boundary is not the entered
    /// one, any folder but the loop's area, an absent area, a folder of it that is a
    /// link or a file, and every plan that a start refuses.
    pub fn run_inside<R: Runner, W: io::Write>(
        &self,
        entered: &Entered,
        runner: &mut R,
        output: &mut W,
    ) -> Result<u8, LoopError> {
        let LoopRecord { name, boundary, .. } = self.record;
        let (area, report) = (entered.area.as_path(), entered.report.as_path());
        if *boundary == Boundary::Owner {
            return Err(LoopError::refusal(format!(
                "{ENTERED}: loop {name} has no area"
            )));
        }
        if entered.boundary != *boundary {
            return Err(LoopError::refusal(format!(
                "entry-boundary-changed: loop {name} was entered with {}, its registry row names {}",
                entered.boundary.as_str(),
                boundary.as_str()
            )));
        }
        // The program stays held for the comparison of the area's rules.
        let service = (*boundary == Boundary::EntryService)
            .then(|| entry_program(self.step.label(), *boundary))
            .transpose()?;
        let own = match &service {
            Some((program, _held)) => stated_area(self.record, self.step.label(), program, runner)?,
            None => self.record.home.clone(),
        };
        if area != own {
            return Err(LoopError::refusal(format!(
                "entry-area-mismatch: {} is not the area of loop {name}",
                area.display()
            )));
        }
        if !is_folder(area)? {
            return Err(LoopError::refusal(format!(
                "area-absent: {}",
                area.display()
            )));
        }
        if matches!(self.step, Step::Verify) {
            let mut probe = self.probe(area, area, runner)?;
            if let Some((program, _held)) = &service {
                self.compare_area(program, &mut probe, runner)?;
            }
            return writeln!(output, "{}", probe.to_line()?)
                .map(|()| 0)
                .map_err(|failure| publication_error(&failure));
        }
        let _held = self.hold_run()?;
        let plan = self.plan(area, area, IoMode::Inherit)?;
        let created = prepare_area(area, name)?;
        append(report, &created.to_string())?;
        let Some(plan) = plan else {
            return Ok(0);
        };
        let code = start(runner, &plan)?;
        append(report, &format!(" {code}"))?;
        Ok(exit_status(code))
    }

    /// Add the objects of the area whose rule differs, as the entry program names them.
    ///
    /// It answers an entered process alone. Without the mark the report fails for that
    /// reason, which its refusal would hide.
    fn compare_area<R: Runner>(
        &self,
        program: &str,
        probe: &mut Probe,
        runner: &mut R,
    ) -> Result<(), LoopError> {
        if !probe.is_marked() {
            return Ok(());
        }
        let label = self.step.label();
        let argv = [program, "area", "check", &self.record.name].map(str::to_owned);
        let output = runner
            .run(&spec(label, argv.to_vec(), IoMode::Capture))
            .map_err(|failure| LoopError::runtime(format!("{label}: {}", failure.detail)))?;
        probe.area_deviations = Some(deviations(output)?);
        Ok(())
    }

    /// Compose the command's start, or nothing for `provision`. Nothing is created.
    ///
    /// `folders` holds the loop's `.config` and `.cache`: the caller's profile or the
    /// area. As on Unix the key ring is named even while it is absent, so that no program
    /// takes another one; the forge folder is named only when the loop has custody.
    fn plan(
        &self,
        loop_home: &Path,
        folders: &Path,
        io: IoMode,
    ) -> Result<Option<EntryPlan>, LoopError> {
        let name = &self.record.name;
        let search = std::env::var_os("PATH").unwrap_or_default();
        let tier = custody_tier(folders, name);
        let unread = |failure: io::Error| {
            LoopError::refusal(format!("could not inspect the entry's folders: {failure}"))
        };
        let backend = match self.step {
            Step::Provision => return Ok(None),
            Step::Launch(launch) => Some(launch.backend.name()),
            Step::Enter(_) | Step::Verify | Step::Bridge(..) => None,
        };
        let configured = settings_path(self.caller_home, name)
            .try_exists()
            .map_err(unread)?
            .then(|| {
                let settings = read_execution_settings(
                    self.caller_home,
                    self.record,
                    self.runs_root,
                    backend,
                )?;
                let root = read_runs_root(self.caller_home, self.record, self.runs_root)?;
                Ok::<_, LoopError>((settings, root))
            })
            .transpose()?;
        let composed;
        let mut bridge = None;
        let command = match self.step {
            Step::Provision => return Ok(None),
            Step::Enter(command) => command,
            Step::Launch(launch) => {
                let (settings, _) = configured.as_ref().ok_or_else(|| {
                    LoopError::refusal("missing-setting: the workers settings are gone")
                })?;
                composed = launch.command(&settings.driver_argv)?;
                &composed
            }
            Step::Verify => {
                composed = vec![
                    executable()?,
                    PROBE.to_owned(),
                    name.clone(),
                    self.record.boundary.as_str().to_owned(),
                    text(folders.to_owned())?,
                ];
                &composed
            }
            Step::Bridge(kind, arguments) => {
                let ring = tier.join("gpg");
                if !is_folder(&ring)? {
                    return Err(LoopError::refusal(format!(
                        "gpg-keyring-absent: {} is missing; create it and establish the loop's key there",
                        ring.display()
                    )));
                }
                let (words, held) = bridge_command(kind, &search, arguments)?;
                (composed, bridge) = (words, Some(held));
                &composed
            }
        };
        let lang = std::env::var("LANG").unwrap_or_else(|_| String::from("C.UTF-8"));
        let mut plan = entry_plan(
            &EntrySource {
                name,
                loop_home,
                caller_home: folders,
                runs_root: configured.as_ref().map(|(_, root)| root.as_path()),
                executable: Path::new(&executable()?),
                tools: &tools(&search)?,
                lang: &lang,
                priority_marker: self.marker.as_deref(),
            },
            command,
            &std::env::current_dir().map_err(unread)?,
            io,
        )?;
        if bridge.is_some() {
            plan.command.descriptors = CommandDescriptors::holding(bridge);
        }
        if !is_folder(&tier)? {
            plan.environment.retain(|(name, _)| name != "GH_CONFIG_DIR");
        }
        if let Some((settings, _)) = configured {
            plan.environment
                .extend(settings.environment().iter().filter_map(|entry| {
                    let (name, value) = entry.split_once('=')?;
                    Some((OsString::from(name), OsString::from(value)))
                }));
        }
        if let Step::Launch(launch) = self.step {
            plan.environment.extend([
                ("LANE_BOXED_RUNTIME".into(), "1".into()),
                ("LANE_RUN_DIR".into(), launch.run_dir.into()),
            ]);
        }
        Ok(Some(plan))
    }

    /// Publish a failure and the entry report, and return the process status.
    fn finish<E: io::Write>(
        &self,
        result: Result<Ended, LoopError>,
        wall: Duration,
        error: &mut E,
    ) -> u8 {
        let (code, counts, status) = match result {
            Ok((code, counts)) => (code, counts, exit_status(code)),
            Err(failure) => {
                let status = publish_error(error, &failure);
                (i32::from(status), EnsureCounts::default(), status)
            }
        };
        let name = &self.record.name;
        let boundary = self.record.boundary.as_str();
        let code = code.cast_unsigned();
        let wall = wall.as_secs_f64();
        let EnsureCounts { created, corrected } = counts;
        let written = if self.json {
            writeln!(
                error,
                "{{\"loop\":\"{name}\",\"boundary\":\"{boundary}\",\"exit\":{code},\"wall_seconds\":{wall:.1},\"created\":{created},\"corrected\":{corrected}}}"
            )
        } else {
            writeln!(
                error,
                "ENTER-REPORT loop={name} boundary={boundary} exit={code} wall={wall:.1}s created={created} corrected={corrected}"
            )
        };
        if written.is_err() && status == 0 {
            1
        } else {
            status
        }
    }
}

fn note<E: io::Write>(error: &mut E, line: &str) {
    let _written = writeln!(error, "{line}");
}

fn spec(label: &str, argv: Vec<String>, io: IoMode) -> CommandSpec {
    CommandSpec {
        label: label.to_owned(),
        argv,
        io,
        descriptors: CommandDescriptors::default(),
    }
}

/// Run one entry and return the complete code of its command.
fn start<R: Runner>(runner: &mut R, plan: &EntryPlan) -> Result<i32, LoopError> {
    runner
        .run_entry(plan)
        .map(|output| output.status)
        .map_err(|failure| LoopError::runtime(format!("enter: {}", failure.detail)))
}

/// Ask the entry program one question and pass its refusal on with its status.
fn answer<R: Runner>(runner: &mut R, label: &str, argv: Vec<String>) -> Result<String, LoopError> {
    let output = runner
        .run(&spec(label, argv, IoMode::Capture))
        .map_err(|failure| LoopError::runtime(format!("{label}: {}", failure.detail)))?;
    answered(output)
}

/// The entry program's word for a boundary with an area.
fn strength(boundary: Boundary) -> &'static str {
    if boundary == Boundary::EntryService {
        "service"
    } else {
        "lock"
    }
}

/// Ask the entry program one question about a loop's area.
fn ask<R: Runner>(
    record: &LoopRecord,
    label: &str,
    command: &str,
    program: &str,
    runner: &mut R,
) -> Result<String, LoopError> {
    let strength = strength(record.boundary);
    let words = [
        program,
        "area",
        command,
        &record.name,
        "--strength",
        strength,
    ];
    answer(runner, label, words.map(str::to_owned).to_vec())
}

/// The place of a loop's area as the entry program states it.
///
/// # Errors
/// Refuses an answer that is no absolute path. With `entry-service` it also refuses any
/// form but a plain path on a drive and every place in the owner's profile, which the
/// owner's other programs reach.
fn stated_area<R: Runner>(
    record: &LoopRecord,
    label: &str,
    program: &str,
    runner: &mut R,
) -> Result<PathBuf, LoopError> {
    let area = PathBuf::from(ask(record, label, "path", program, runner)?);
    let service = record.boundary == Boundary::EntryService;
    let plain = || {
        area.components().all(|part| match part {
            Component::Prefix(prefix) => matches!(prefix.kind(), Prefix::Disk(_)),
            Component::RootDir | Component::Normal(_) => true,
            Component::CurDir | Component::ParentDir => false,
        })
    };
    if !area.is_absolute() || (service && !plain()) {
        return Err(LoopError::runtime(
            "entry-area: the entry program names no absolute path",
        ));
    }
    // The registry places the row's home at `.var/loops/NAME` in the profile.
    let profile = record.home.ancestors().nth(3);
    if service && profile.is_none_or(|profile| lies_in(&area, profile)) {
        return Err(LoopError::runtime(format!(
            "entry-area: the entry program names a folder in the owner's profile for loop {}",
            record.name
        )));
    }
    Ok(area)
}

/// The home of a loop: the folder that holds `private`, `mail` and `runs`.
///
/// `LoopRecord::home` always names the place in the owner's profile. With `entry-service`
/// the home is the loop's area, which the installed entry program alone knows, so
/// `runner` asks that program. The answer is a computed place: it shows neither that the
/// area exists nor that this process reaches it.
///
/// # Errors
/// With `entry-service` a missing or replaceable entry program, its refusal, and an
/// answer in the owner's profile. No failure yields the place in the profile.
pub fn private_home(row: &LoopRecord, runner: &mut impl Runner) -> Result<PathBuf, LoopError> {
    const LABEL: &str = "private-home";
    if row.boundary != Boundary::EntryService {
        return Ok(row.home.clone());
    }
    let (program, _held) = installed_program(LABEL, "the entry service")?;
    stated_area(row, LABEL, &program, runner)
}

/// The paths that `area check` printed, one on each line in quoted form.
///
/// Status 1 stands for deviations and for a failure alike; only a failure has a text on
/// standard error.
fn deviations(output: CommandOutput) -> Result<Vec<String>, LoopError> {
    let named = !output.stdout.is_empty();
    match output.status {
        0 if !named => Ok(Vec::new()),
        1 if named && output.stderr.is_empty() => String::from_utf8(output.stdout)
            .map(|paths| paths.lines().map(str::to_owned).collect())
            .map_err(|_| LoopError::runtime("entry-area: the answer is no Unicode text")),
        _ => answered(output).and_then(|_| {
            Err(LoopError::runtime(
                "entry-area: the check names deviations with status 0",
            ))
        }),
    }
}

/// The captured answer of an ended program, or its refusal with its status.
fn answered(output: CommandOutput) -> Result<String, LoopError> {
    let line = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).trim().to_owned();
        if text.is_empty() {
            return format!("the entry ended with status {}", output.status);
        }
        text
    };
    match output.status {
        0 => String::from_utf8(output.stdout)
            .map(|answer| answer.trim_end_matches(['\r', '\n']).to_owned())
            .map_err(|_| LoopError::runtime("entry-area: the answer is no Unicode text")),
        2 => Err(LoopError::refusal(line(&output.stderr))),
        _ => Err(LoopError::runtime(line(&output.stderr))),
    }
}

/// Whether a path is a plain folder. An absent one is `false`; a link is refused.
fn is_folder(path: &Path) -> Result<bool, LoopError> {
    let refused = |reason: String| {
        LoopError::refusal(format!(
            "entry-folder-refused: {}: {reason}",
            path.display()
        ))
    };
    match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => Ok(true),
        Ok(_) => Err(refused(String::from("no plain folder"))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(refused(error.to_string())),
    }
}

/// The folders of a loop inside its area, in the order of their creation.
///
/// The area is the loop's home, and it takes the place of the caller's profile for the
/// loop's `.cache` and its custody tier. The owner's own rows stay in the profile. So
/// does `waits`, because the host step records in it are the owner's alone.
fn area_folders(area: &Path, name: &str) -> Vec<(PathBuf, EnsureClass)> {
    let loop_home = area.join(".var/loops").join(name);
    let kept = [area.join(".cache"), custody_tier(area, name)];
    standard_roots(area, name)
        .into_iter()
        .filter_map(|row| {
            if let Ok(rest) = row.path.strip_prefix(&loop_home) {
                return (row.rule != RootRule::Owner).then(|| (area.join(rest), row.ensure));
            }
            kept.iter()
                .any(|folder| row.path.starts_with(folder))
                .then_some((row.path, row.ensure))
        })
        .collect()
}

/// Whether the preparation of an area creates an absent folder.
fn is_required(path: &Path, class: EnsureClass) -> Result<bool, LoopError> {
    match class {
        EnsureClass::Created | EnsureClass::Checked => Ok(true),
        EnsureClass::WhenPresent => Ok(false),
        EnsureClass::CreatedWhenParentPresent => path.parent().map_or(Ok(false), is_folder),
    }
}

/// Compare the folders of an area from inside the entry, without a change.
///
/// Their owner and rule stay `unmeasured`: the entry program sets them, and nothing
/// here can name the rule of the loop's mark.
fn inspect_area(area: &Path, name: &str) -> RootInspection {
    let observe = |(path, class): (PathBuf, EnsureClass)| {
        let found = is_folder(&path)
            .and_then(|present| Ok((present, !present && is_required(&path, class)?)));
        let (kind, action) = match found {
            Ok((true, _)) => ("directory", RootAction::Nothing),
            Ok((false, true)) => ("missing", RootAction::Create),
            Ok((false, false)) => ("missing", RootAction::Nothing),
            Err(refusal) => ("refused", RootAction::Refuse(refusal.to_string())),
        };
        let unmeasured = (kind != "missing").then_some("unmeasured");
        RootObservation {
            path,
            kind,
            owner_role: unmeasured,
            rule: unmeasured,
            required: String::from("area-inherited"),
            action,
        }
    };
    RootInspection {
        observations: area_folders(area, name).into_iter().map(observe).collect(),
    }
}

/// State what the entered process holds, as one JSON line.
///
/// # Errors
/// Refuses other operands than `NAME BOUNDARY FOLDERS` and reports a failed output.
pub(super) fn verify_probe<W: io::Write>(
    operands: &[OsString],
    output: &mut W,
) -> Result<(), LoopError> {
    let usage = || LoopError::refusal(format!("usage: superloop {PROBE} NAME BOUNDARY FOLDERS"));
    let [name, boundary, folders] = operands else {
        return Err(usage());
    };
    let name = name.to_str().ok_or_else(usage)?;
    validate_name(name)?;
    let boundary = boundary
        .to_str()
        .and_then(Boundary::parse)
        .ok_or_else(usage)?;
    let folders = Path::new(folders);
    if !folders.is_absolute() {
        return Err(usage());
    }
    let roots = (boundary != Boundary::Owner)
        .then(|| Roots::new(&inspect_area(folders, name)))
        .transpose()?;
    let probe = Probe::measure(name, boundary, folders, roots, std::env::vars_os())?;
    writeln!(output, "{}", probe.to_line()?).map_err(|error| publication_error(&error))
}

/// Create the missing folders of an area and return their number.
///
/// Each takes the rule that it inherits. The entry program sets and checks the rules
/// of an area, so this step claims nothing about them. The folders above an area can
/// be closed to the entered process, which reaches them by path alone.
fn prepare_area(area: &Path, name: &str) -> Result<usize, LoopError> {
    let mut created = 0;
    for (path, class) in area_folders(area, name) {
        if !is_folder(&path)? && is_required(&path, class)? {
            fs::create_dir(&path).map_err(|error| {
                LoopError::refusal(format!("entry-folder-refused: {}: {error}", path.display()))
            })?;
            created += 1;
        }
    }
    Ok(created)
}

/// The machine's programs: the folders of `search` that only administrators, the
/// system and its installer can replace. They stand for `/usr/bin` of the Unix entry;
/// every other folder of the caller stays out.
fn tools(search: &OsStr) -> Result<Vec<PathBuf>, LoopError> {
    let host = host_principals()?;
    Ok(std::env::split_paths(search)
        .filter(|folder| hold_trusted(folder, &host, Access::Traverse).is_ok())
        .collect())
}

/// Everyone who controls the host, without the owner.
fn host_principals() -> Result<Vec<Principal>, LoopError> {
    let owner = Principal::current().map_err(|error| LoopError::refusal(detail(&error)))?;
    let mut host = trusted()?;
    host.retain(|principal| *principal != owner);
    Ok(host)
}

/// The entry program of a boundary: the installed one for `entry-service`, and the
/// one beside this program for `lock`.
fn entry_program(label: &str, boundary: Boundary) -> Result<(String, fs::File), LoopError> {
    if boundary == Boundary::EntryService {
        return installed_program(label, "the entry service");
    }
    let folder = Path::new(&executable()?).parent().map(Path::to_owned);
    checked_program(
        folder,
        &trusted()?,
        label,
        "the entry program beside superloop",
    )
}

/// The installed entry program.
///
/// The host names the program folder, and the caller's environment has no part in it. The
/// rule decides as well: nobody but the host's own identities may be able to replace the
/// installed program.
fn installed_program(label: &str, property: &str) -> Result<(String, fs::File), LoopError> {
    let programs = program_files_directory().map_err(|error| {
        LoopError::refusal(format!("program-folder-refused: {}", detail(&error)))
    })?;
    let folder = Some(programs.join("superloop-entry"));
    checked_program(folder, &host_principals()?, label, property)
}

/// Require an entry service that answers on a checked Windows build.
///
/// A loop's mark can have a name although nothing issues it, so whoever relies on
/// entered processes asks here first. The answer shows that the service responds to this
/// user. It does not show that an entry succeeds.
///
/// # Errors
/// Refuses with `identity-strength-insufficient` unless the installed entry program,
/// held and replaceable by the host's identities only, reports `"service": true` and
/// `"host_checked": true`. A missing field counts as false.
pub fn require_entry_service(command: &str) -> Result<(), LoopError> {
    installed_program(STATUS, "the installed entry program")
        .and_then(|(program, _held)| service_answers(&program, &mut ProcessRunner))
        .map_err(|reason| {
            LoopError::refusal(format!(
                "identity-strength-insufficient: {command} requires the entry service: {}",
                reason.message()
            ))
        })
}

/// Ask a checked entry program whether the service answers and the host is checked.
fn service_answers<R: Runner>(program: &str, runner: &mut R) -> Result<(), LoopError> {
    let words = [program, "status", "--json"].map(str::to_owned);
    let report: Value = serde_json::from_str(&answer(runner, STATUS, words.to_vec())?)
        .map_err(|_| LoopError::runtime(format!("{STATUS}: the answer is no JSON")))?;
    for field in ["service", "host_checked"] {
        if report[field] != true {
            return Err(LoopError::refusal(format!(
                "{STATUS} does not report {field}"
            )));
        }
    }
    Ok(())
}

fn checked_program(
    folder: Option<PathBuf>,
    trusted: &[Principal],
    label: &str,
    property: &str,
) -> Result<(String, fs::File), LoopError> {
    let folder = folder
        .filter(|folder| folder.join(PROGRAM).is_file())
        .ok_or_else(|| LoopError::host_unsupported(label, property))?;
    let held = hold_trusted_file(&folder, OsStr::new(PROGRAM), trusted)
        .map_err(|refused| LoopError::refusal(format!("program-folder-refused: {refused}")))?;
    Ok((text(folder.join(PROGRAM))?, held))
}

fn executable() -> Result<String, LoopError> {
    std::env::current_exe()
        .map_err(|_| LoopError::refusal("could not resolve the entry executable"))
        .and_then(text)
}

fn text(path: PathBuf) -> Result<String, LoopError> {
    path.into_os_string().into_string().map_err(|path| {
        LoopError::refusal(format!(
            "name-not-representable: {} is not Unicode text",
            path.display()
        ))
    })
}

/// Owner-private file in which the entered half states the number of new folders and
/// the complete code of its command. It is removed with the value.
struct ReportFile(PathBuf);

impl ReportFile {
    fn create() -> Result<Self, LoopError> {
        let folder = std::env::temp_dir();
        let failed = |reason: String| {
            LoopError::runtime(format!(
                "could not create report in {}: {reason}",
                folder.display()
            ))
        };
        let digits = random_bytes().map_err(|error| failed(detail(&error)))?;
        let name = format!("superloop-ensure-{:016x}", u64::from_ne_bytes(digits));
        let owner = Principal::current().map_err(|error| failed(detail(&error)))?;
        let held = Dir::open_root(&folder).map_err(|error| failed(detail(&error)))?;
        create_new_with(&held, OsStr::new(&name), &AccessPolicy::owner_only(owner))
            .map_err(|error| failed(detail(&error)))?;
        Ok(Self(folder.join(name)))
    }

    /// Complete the status of the entry program. The stated code counts only when it
    /// gives that status, because the entry program can fail after the command.
    fn read(&self, status: i32) -> Ended {
        let stated = fs::read_to_string(&self.0).unwrap_or_default();
        let mut numbers = stated.split_whitespace();
        let created = numbers.next().and_then(|number| number.parse().ok());
        let code = numbers
            .next()
            .and_then(|number| number.parse().ok())
            .filter(|code| i32::from(exit_status(*code)) == status);
        let counts = EnsureCounts {
            created: created.unwrap_or(0),
            corrected: 0,
        };
        (code.unwrap_or(status), counts)
    }
}

impl Drop for ReportFile {
    fn drop(&mut self) {
        let _removed = fs::remove_file(&self.0);
    }
}

fn append(report: &Path, statement: &str) -> Result<(), LoopError> {
    OpenOptions::new()
        .append(true)
        .open(report)
        .and_then(|mut report| report.write_all(statement.as_bytes()))
        .map_err(|error| {
            LoopError::runtime(format!(
                "could not write report {}: {error}",
                report.display()
            ))
        })
}

/// Tell whether a folder holds an entry: `1`, nothing, or `unavailable`.
///
/// It takes the place of the shell that the Unix listing runs inside the entry.
///
/// # Errors
/// Refuses other operands than one path and reports a failed output.
pub(super) fn list_inbox<W: io::Write>(
    operands: &[OsString],
    output: &mut W,
) -> Result<(), LoopError> {
    let [inbox] = operands else {
        return Err(LoopError::refusal("usage: superloop _list-inbox DIRECTORY"));
    };
    let answer = match fs::read_dir(inbox).map(|mut entries| entries.next()) {
        Ok(None) => return Ok(()),
        Ok(Some(Ok(_))) => "1",
        Ok(Some(Err(_))) | Err(_) => "unavailable",
    };
    writeln!(output, "{answer}").map_err(|error| publication_error(&error))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        ENTERED, Entered, Entry, PROBE, PROGRAM, Step, area_folders, checked_program,
        host_principals, inspect_area, is_folder, prepare_area, private_home, service_answers,
        stated_area,
    };
    use crate::allocations::tests::junction;
    use crate::driver_launch::tests::{Profile, alpha, private};
    use crate::planner::trusted;
    use crate::registry::Boundary;
    use crate::verify::{Probe, Roots, Separation};
    use crate::{
        BridgeKind, CommandOutput, CommandSpec, EntryPlan, IoMode, LoopRecord, RunError, Runner,
    };

    /// Answers as the entry program and as the half that it starts.
    struct Script {
        area: PathBuf,
        /// Text of the entered half's report and status of the entry program.
        entered: (&'static str, i32),
        /// Captured output of the entered half.
        stated: String,
        refused: Option<&'static str>,
        seen: Vec<CommandSpec>,
    }

    impl Script {
        fn new(area: &Path, entered: (&'static str, i32)) -> Self {
            Self {
                area: area.to_owned(),
                entered,
                stated: String::new(),
                refused: None,
                seen: Vec::new(),
            }
        }

        fn words(&self) -> Vec<String> {
            self.seen
                .iter()
                .map(|spec| spec.argv[1..].join(" "))
                .collect()
        }
    }

    impl Runner for Script {
        fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
            self.seen.push(request.clone());
            let mut output = CommandOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                wall: Duration::ZERO,
            };
            if let Some(refusal) = self.refused {
                output.status = 2;
                output.stderr = refusal.as_bytes().to_vec();
            } else if request.argv[1] == "enter" {
                let place = request.argv.iter().position(|word| word == ENTERED);
                let report = &request.argv[place.expect("private word") + 2];
                assert_eq!(std::fs::read(report).expect("empty report"), b"");
                std::fs::write(report, self.entered.0).expect("report");
                output.status = self.entered.1;
                output.stdout = self.stated.clone().into_bytes();
            } else {
                output.stdout = format!("{}\r\n", self.area.display()).into_bytes();
            }
            Ok(output)
        }
    }

    fn entry<'a>(step: Step<'a>, record: &'a LoopRecord) -> Entry<'a> {
        Entry {
            step,
            record,
            runs_root: None,
            caller_home: Path::new(r"D:\fixture"),
            json: false,
            marker: None,
        }
    }

    /// ´claim:loophome:the-windows-entry-program-receives-the-strength-of-the-declared-boundary´
    /// ´test:unit:windows-entry-program-receives-the-exact-strength´
    #[test]
    fn windows_entry_program_receives_the_exact_strength() {
        let command = ["tool", "two words", "--"].map(String::from);
        for (boundary, strength) in [
            (Boundary::Lock, "lock"),
            (Boundary::EntryService, "service"),
        ] {
            let record = alpha(boundary);
            let mut script = Script::new(Path::new(r"D:\area"), ("3 300", 1));
            let ended = entry(Step::Enter(&command), &record).run_through(
                r"D:\tools\superloop-entry.exe",
                r"D:\tools\superloop.exe",
                &mut script,
                &mut Vec::new(),
            );
            let (code, counts) = ended.expect("entry");
            assert_eq!((code, counts.created, counts.corrected), (300, 3, 0));
            let [path, enter] = script.seen.as_slice() else {
                panic!("unexpected starts {:?}", script.seen);
            };
            assert_eq!(
                path.argv[1..],
                ["area", "path", "alpha", "--strength", strength]
            );
            assert_eq!((path.io, enter.io), (IoMode::Capture, IoMode::Inherit));
            assert_eq!(
                enter.argv[..9],
                [
                    r"D:\tools\superloop-entry.exe",
                    "enter",
                    "--strength",
                    strength,
                    "alpha",
                    "--",
                    r"D:\tools\superloop.exe",
                    ENTERED,
                    r"D:\area",
                ]
            );
            assert_eq!(
                enter.argv[10..],
                [
                    boundary.as_str(),
                    "enter",
                    "alpha",
                    "--",
                    "tool",
                    "two words",
                    "--"
                ]
            );
            assert!(!Path::new(&enter.argv[9]).exists(), "report remains");
        }
    }

    /// A failure of the entry program after the command keeps its own status.
    ///
    /// ´claim:loophome:a-failed-windows-entry-status-survives-a-stated-success´
    /// ´test:unit:windows-entry-status-outweighs-a-stated-code´
    #[test]
    fn windows_entry_status_outweighs_a_stated_code() {
        let record = alpha(Boundary::Lock);
        for (entered, code) in [(("0 0", 1), 1), (("", 2), 2), (("0 7", 7), 7)] {
            let ended = entry(Step::Enter(&[]), &record)
                .run_through(
                    "entry",
                    "self",
                    &mut Script::new(Path::new(r"D:\area"), entered),
                    &mut Vec::new(),
                )
                .expect("entry");
            assert_eq!(ended.0, code);
        }
    }

    /// ´claim:loophome:windows-provision-requests-an-absent-lock-area-and-every-service-area´
    /// ´test:unit:windows-provision-creates-an-absent-area-only´
    #[test]
    fn windows_provision_creates_an_absent_area_only() {
        let profile = Profile::new("entry-provision");
        let absent = profile.0.join("absent");
        for (boundary, area, creates) in [
            (Boundary::Lock, &profile.0, false),
            (Boundary::Lock, &absent, true),
            (Boundary::EntryService, &profile.0, true),
        ] {
            let record = alpha(boundary);
            let mut script = Script::new(area, ("0", 0));
            entry(Step::Provision, &record)
                .run_through("entry", "self", &mut script, &mut Vec::new())
                .expect("provision");
            let words = script.words();
            assert_eq!(
                words
                    .iter()
                    .any(|words| words.starts_with("area create alpha ")),
                creates,
                "{words:?}"
            );
            assert!(
                words
                    .last()
                    .is_some_and(|last| last.ends_with(" provision alpha"))
            );
        }
    }

    /// ´claim:loophome:a-windows-entry-program-refusal-or-relative-area-ends-the-entry´
    /// ´test:unit:windows-entry-program-refusal-ends-the-entry´
    #[test]
    fn windows_entry_program_refusal_ends_the_entry() {
        let record = alpha(Boundary::EntryService);
        let mut script = Script::new(Path::new(r"D:\area"), ("", 0));
        script.refused = Some("superloop-entry: loop-name: refused\r\n");
        let refusal = entry(Step::Provision, &record)
            .run_through("entry", "self", &mut script, &mut Vec::new())
            .expect_err("refusal");
        assert_eq!(refusal.status(), 2);
        assert_eq!(refusal.message(), "superloop-entry: loop-name: refused");
        assert_eq!(script.seen.len(), 1);

        let mut script = Script::new(Path::new("relative"), ("", 0));
        let refusal = entry(Step::Provision, &record)
            .run_through("entry", "self", &mut script, &mut Vec::new())
            .expect_err("relative area");
        assert_eq!(refusal.status(), 1);
        assert_eq!(script.seen.len(), 1);
    }

    /// The owner can replace a program below the own profile, so it never passes as
    /// the installed one, whatever the environment names.
    ///
    /// ´claim:loophome:an-owner-replaceable-windows-entry-program-is-never-the-installed-one´
    /// ´test:unit:windows-installed-entry-program-belongs-to-the-host´
    #[test]
    fn windows_installed_entry_program_belongs_to_the_host() {
        let profile = Profile::new("entry-program");
        let folder = Some(profile.0.clone());
        let host = host_principals().expect("host");
        let owner = trusted().expect("owner");
        let absent = checked_program(folder.clone(), &owner, "enter", "the entry service")
            .expect_err("absent program");
        assert_eq!(
            absent.message(),
            "host-unsupported: enter requires the entry service"
        );
        profile.file(PROGRAM, &private(), "");
        checked_program(folder.clone(), &owner, "enter", "x").expect("own program");
        let refusal = checked_program(folder, &host, "enter", "x").expect_err("replaceable");
        assert_eq!(refusal.status(), 2);
        assert!(refusal.message().starts_with("program-folder-refused: "));
    }

    /// The answers stand in for the installed program, so none of this machine is asked.
    ///
    /// ´claim:loophome:a-windows-service-loop-home-is-its-area-and-never-a-folder-of-the-profile´
    /// ´test:unit:windows-service-home-never-lies-in-the-profile´
    #[test]
    fn windows_service_home_never_lies_in_the_profile() {
        let service = alpha(Boundary::EntryService);
        let ask = |record: &LoopRecord, answer: &str| {
            let mut script = Script::new(Path::new(answer), ("", 0));
            let home = stated_area(record, "private-home", "entry", &mut script);
            assert_eq!(script.seen.len(), 1);
            assert_eq!(script.seen[0].io, IoMode::Capture);
            (home, script.words().remove(0))
        };
        // A sibling whose name starts like the profile's is no part of it.
        for area in [r"D:\areas\alpha", r"D:\fixture-areas\alpha"] {
            assert_eq!(
                ask(&service, area),
                (
                    Ok(PathBuf::from(area)),
                    String::from("area path alpha --strength service")
                )
            );
        }
        for answer in [
            r"D:\fixture",
            r"D:\fixture\.var\loops\alpha",
            r"d:\FIXTURE\areas\alpha",
            "D:/fixture/areas/alpha",
            r"D:\areas\..\fixture\alpha",
            r"\\?\D:\fixture\areas\alpha",
            r"\\host\share\alpha",
            r"areas\alpha",
            r"\areas\alpha",
            "",
        ] {
            let refusal = ask(&service, answer).0.expect_err(answer);
            assert_eq!(refusal.status(), 1, "{answer}");
            assert!(refusal.message().starts_with("entry-area: "), "{refusal}");
        }
        let mut script = Script::new(Path::new(r"D:\areas\alpha"), ("", 0));
        script.refused = Some("superloop-entry: loop-name: refused\r\n");
        let refusal =
            stated_area(&service, "private-home", "entry", &mut script).expect_err("refusal");
        assert_eq!(refusal.status(), 2);
        assert_eq!(refusal.message(), "superloop-entry: loop-name: refused");

        // The other boundaries keep their place in the profile and ask nobody.
        for boundary in [Boundary::Owner, Boundary::Lock] {
            let record = alpha(boundary);
            let mut script = Script::new(Path::new(r"D:\areas\alpha"), ("", 0));
            assert_eq!(private_home(&record, &mut script), Ok(record.home.clone()));
            assert_eq!(script.words().len(), 0);
        }
    }

    /// Gives one fixed end to the check of an area.
    struct Checked(Option<(i32, &'static str, &'static str)>);

    impl Runner for Checked {
        fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
            assert_eq!(request.argv, ["entry", "area", "check", "alpha"]);
            assert_eq!(request.io, IoMode::Capture);
            let (status, stdout, stderr) = self.0.ok_or_else(|| RunError {
                wall: Duration::ZERO,
                detail: String::from("no answer"),
            })?;
            Ok(CommandOutput {
                status,
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
                wall: Duration::ZERO,
            })
        }
    }

    /// The statement of an entered process with the given mark, before the check.
    fn statement(mark: &str) -> Probe {
        let source = "{\"custody\":{},\"env\":{},\"env_drift\":[],\"group_mark\":\"MARK\",\"home\":\"home\",\"private\":\"readable\",\"roots\":{\"status\":0,\"would_create\":0,\"would_correct\":0,\"rows\":[]}}";
        Probe::parse(&source.replace("MARK", mark)).expect("statement")
    }

    /// ´claim:loophome:windows-verify-takes-the-deviating-objects-of-an-entered-area-from-the-entry-program´
    /// ´test:unit:windows-verify-asks-for-the-rules-of-an-entered-area´
    #[test]
    fn windows_verify_asks_for_the_rules_of_an_entered_area() {
        let record = alpha(Boundary::EntryService);
        let verify = entry(Step::Verify, &record);
        let check = |answer| {
            let mut probe = statement("present");
            verify
                .compare_area("entry", &mut probe, &mut Checked(answer))
                .map(|()| probe)
        };
        for (answer, found) in [
            ((0, "", ""), Vec::new()),
            (
                (1, "D:\\\\area\\\\a\r\nD:\\\\area\\\\b\\n\r\n", ""),
                vec![r"D:\\area\\a", r"D:\\area\\b\n"],
            ),
        ] {
            let probe = check(Some(answer)).expect("answer");
            assert_eq!(
                probe.area_deviations,
                Some(found.iter().map(|path| (*path).to_owned()).collect())
            );
            let mut script = Script::new(Path::new(r"D:\area"), ("", 0));
            script.stated = probe.to_line().expect("line");
            let report = verify
                .observe_area("entry", "self", &mut script)
                .expect("observation");
            assert_eq!(
                report.to_json()["area_deviations"],
                serde_json::json!(found)
            );
        }
        for (answer, status) in [
            (Some((0, "D:\\\\area\\\\a\r\n", "")), 1),
            (Some((1, "", "")), 1),
            (Some((1, "", "superloop-entry: area-read-failed\r\n")), 1),
            // A list that broke off is no complete one.
            (
                Some((
                    1,
                    "D:\\\\area\\\\a\r\n",
                    "superloop-entry: output-failed\r\n",
                )),
                1,
            ),
            (Some((2, "", "superloop-entry: identity-strength\r\n")), 2),
            (None, 1),
        ] {
            let failure = check(answer).expect_err("no complete answer");
            assert_eq!(failure.status(), status, "{answer:?}");
        }

        // Without the mark nobody is asked, and the report names the mark.
        let mut unmarked = statement("absent");
        verify
            .compare_area(
                "entry",
                &mut unmarked,
                &mut Script::new(Path::new(""), ("", 0)),
            )
            .expect("no question");
        assert_eq!(unmarked.area_deviations, None);
        let mut script = Script::new(Path::new(r"D:\area"), ("", 0));
        script.stated = statement("present").to_line().expect("line");
        let failure = verify
            .observe_area("entry", "self", &mut script)
            .expect_err("omitted check");
        assert_eq!(failure.message(), "verify probe omitted area_deviations");
    }

    /// Gives one fixed end to the question for the service.
    struct Answer(Result<(i32, &'static str), &'static str>);

    impl Runner for Answer {
        fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
            assert_eq!(request.argv, ["entry", "status", "--json"]);
            assert_eq!(request.io, IoMode::Capture);
            let (status, stdout) = self.0.map_err(|detail| RunError {
                wall: Duration::ZERO,
                detail: detail.to_owned(),
            })?;
            Ok(CommandOutput {
                status,
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
                wall: Duration::ZERO,
            })
        }
    }

    /// The program that this stands for has passed the folder check, which has a test of
    /// its own.
    ///
    /// ´claim:loophome:windows-service-question-passes-only-an-answering-service-on-a-checked-host´
    /// ´test:unit:windows-service-question-needs-both-answers´
    #[test]
    fn windows_service_question_needs_both_answers() {
        let ask = |answer| service_answers("entry", &mut Answer(answer));
        let both = "{\"service\":true,\"host_checked\":true,\"lock\":false}\r\n";
        ask(Ok((0, both))).expect("both answers");
        for answer in [
            Ok((0, "{\"service\":true,\"host_checked\":false}")),
            Ok((0, "{\"service\":false,\"host_checked\":true}")),
            Ok((0, "{\"service\":false,\"host_checked\":false}")),
            Ok((0, "{\"service\":true}")),
            Ok((0, "{\"host_checked\":true}")),
            Ok((0, "{\"service\":\"true\",\"host_checked\":\"true\"}")),
            Ok((0, "{\"service\":1,\"host_checked\":1}")),
            Ok((0, "[true,true]")),
            Ok((0, "service host_checked")),
            Ok((0, "")),
            Ok((1, both)),
            Ok((2, both)),
            Err("no answer"),
        ] {
            assert!(ask(answer).is_err(), "{answer:?}");
        }
        let unchecked = ask(Ok((0, "{\"service\":true}"))).expect_err("unchecked host");
        assert_eq!(
            unchecked.message(),
            "superloop-entry status does not report host_checked"
        );
    }

    /// ´claim:loophome:windows-service-bridges-and-the-lock-ssh-bridge-refuse-before-any-start´
    /// ´test:unit:windows-service-loop-keeps-no-key-files´
    #[test]
    fn windows_service_loop_keeps_no_key_files() {
        for (boundary, kind, message) in [
            (
                Boundary::EntryService,
                BridgeKind::Gpg,
                "host-unsupported: run-bridge gpg requires a key agent inside the entry",
            ),
            (
                Boundary::EntryService,
                BridgeKind::Ssh,
                "host-unsupported: run-bridge ssh requires a key agent inside the entry",
            ),
            (
                Boundary::Lock,
                BridgeKind::Ssh,
                "unmeasured-combination: run-bridge ssh requires a client confined to the loop's keys",
            ),
        ] {
            let record = alpha(boundary);
            let mut script = Script::new(Path::new(r"D:\area"), ("", 0));
            let mut error = Vec::new();
            let refusal = entry(Step::Bridge(kind, &[]), &record)
                .run(&mut script, &mut error)
                .expect_err(message);
            assert_eq!((refusal.status(), refusal.message()), (2, message));
            assert!(script.seen.is_empty() && error.is_empty());
        }
    }

    /// ´claim:loophome:a-windows-area-has-the-loop-folders-without-the-var-and-lanes-folders´
    /// ´test:unit:windows-area-holds-every-folder-of-the-loop´
    #[test]
    fn windows_area_holds_every_folder_of_the_loop() {
        let area = Path::new(r"D:\area");
        let folders = area_folders(area, "alpha")
            .into_iter()
            .map(|(path, _)| path)
            .collect::<Vec<_>>();
        for expected in [
            "private/.local/bin",
            "runs",
            ".cache",
            ".cache/loops/alpha/tmp/files",
            ".config/loops/alpha/private/gh",
        ] {
            assert!(folders.contains(&area.join(expected)), "{expected}");
        }
        for foreign in [".var", ".config/loops/alpha/lanes", "waits"] {
            let foreign = area.join(foreign);
            assert!(!folders.iter().any(|path| path.starts_with(&foreign)));
        }
    }

    /// Measures the area with the environment of the plan, in the place of a start.
    struct Inside(PathBuf);

    impl Runner for Inside {
        fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
            panic!("no plain start belongs to a probe: {request:?}");
        }

        fn run_entry(&mut self, plan: &EntryPlan) -> Result<CommandOutput, RunError> {
            let area = self.0.to_str().expect("path text");
            assert_eq!(plan.command.argv[1..], [PROBE, "alpha", "lock", area]);
            assert_eq!(plan.command.io, IoMode::Capture);
            let roots = Roots::new(&inspect_area(&self.0, "alpha")).expect("roots");
            let environment = plan.environment.clone();
            let probe = Probe::measure("alpha", Boundary::Lock, &self.0, Some(roots), environment);
            Ok(CommandOutput {
                status: 0,
                stdout: probe.expect("probe").to_line().expect("line").into_bytes(),
                stderr: Vec::new(),
                wall: Duration::ZERO,
            })
        }
    }

    /// The statement of the inner half, and the outer half that reads it.
    ///
    /// ´claim:loophome:windows-verify-reports-an-unprepared-area-and-creates-nothing-in-it´
    /// ´test:unit:windows-verify-enters-an-area-without-preparing-it´
    #[test]
    fn windows_verify_enters_an_area_without_preparing_it() {
        let profile = Profile::new("entry-verify");
        let area = &profile.0;
        let mut record = alpha(Boundary::Lock);
        record.home.clone_from(area);
        let mut verify = entry(Step::Verify, &record);
        verify.caller_home = area;
        let inside = || {
            let mut output = Vec::new();
            let entered = Entered {
                area: area.clone(),
                report: area.join("no-report"),
                boundary: Boundary::Lock,
            };
            let status = verify.run_inside(&entered, &mut Inside(area.clone()), &mut output);
            assert_eq!(status, Ok(0));
            String::from_utf8(output).expect("statement")
        };
        let incomplete = inside();
        let mut content = std::fs::read_dir(area).expect("area");
        assert!(content.next().is_none(), "the probe prepares nothing");

        let required = prepare_area(area, "alpha").expect("preparation");
        for (stated, status, missing) in [(incomplete, 3, required), (inside(), 0, 0)] {
            assert!(stated.contains("\"env_drift\":[]"), "{stated}");
            let mut script = Script::new(area, ("", 0));
            script.stated = stated;
            let report = verify
                .observe_area("entry", "self", &mut script)
                .expect("observation");
            assert_eq!(report.separation, Separation::Open);
            let roots = report.roots;
            assert_eq!((roots.status, roots.would_create), (status, missing));
            let words = script.words();
            assert_eq!(words.len(), 2, "{words:?}");
            assert_eq!(words[0], "area path alpha --strength lock");
            assert!(words[1].ends_with(" lock verify alpha"), "{words:?}");
            assert_eq!(script.seen[1].io, IoMode::Capture);
        }
    }

    /// ´claim:loophome:windows-verify-refuses-unusable-host-files-before-an-entry´
    /// ´test:unit:windows-verify-judges-the-host-files-before-an-entry´
    #[test]
    fn windows_verify_judges_the_host_files_before_an_entry() {
        let profile = Profile::new("entry-order");
        let absent = profile.0.join("absent");
        for boundary in [Boundary::Lock, Boundary::EntryService] {
            let record = alpha(boundary);
            let mut verify = entry(Step::Verify, &record);
            verify.runs_root = Some(&absent);
            let mut script = Script::new(&profile.0.join("area"), ("", 0));
            let failure = verify
                .observe_area("entry", "self", &mut script)
                .expect_err("absent runs root");
            assert_eq!(failure.status(), 1);
            assert!(failure.message().starts_with("runs_root for loop alpha "));
            assert_eq!(script.words().len(), 1, "the question for the area alone");
        }

        let file = ".local/share/superloop-tools/loops.d/alpha.env";
        std::fs::create_dir_all(profile.0.join(file)).expect("folder in the file's place");
        for boundary in [Boundary::Owner, Boundary::Lock, Boundary::EntryService] {
            let record = alpha(boundary);
            let mut verify = entry(Step::Verify, &record);
            verify.caller_home = &profile.0;
            let mut script = Script::new(&profile.0, ("", 0));
            let (mut output, mut error) = (Vec::new(), Vec::new());
            let failure = verify
                .verify(&mut script, &mut output, &mut error)
                .expect_err("unreadable env file");
            assert_eq!(failure.status(), 1);
            assert!(failure.message().contains("alpha.env"), "{failure}");
            assert!(script.seen.is_empty() && output.is_empty() && error.is_empty());
        }
    }

    /// ´claim:loophome:windows-verify-keeps-an-entry-refusal-and-fails-without-a-statement´
    /// ´test:unit:windows-verify-passes-a-refused-entry-on´
    #[test]
    fn windows_verify_passes_a_refused_entry_on() {
        let record = alpha(Boundary::EntryService);
        let verify = entry(Step::Verify, &record);
        let mut script = Script::new(Path::new(r"D:\area"), ("", 0));
        script.refused = Some("superloop-entry: area-absent: refused\r\n");
        let refusal = verify
            .observe_area("entry", "self", &mut script)
            .expect_err("refusal");
        assert_eq!(refusal.status(), 2);
        assert_eq!(refusal.message(), "superloop-entry: area-absent: refused");
        for (status, stated) in [(0, ""), (0, "group_mark=present"), (1, "{}")] {
            let mut script = Script::new(Path::new(r"D:\area"), ("", status));
            stated.clone_into(&mut script.stated);
            let failure = verify
                .observe_area("entry", "self", &mut script)
                .expect_err("no statement");
            assert_eq!(failure.status(), 1);
        }
    }

    /// ´claim:loophome:a-windows-area-inspection-distinguishes-missing-folders-from-links´
    /// ´test:unit:windows-area-inspection-names-links-and-missing-folders´
    #[test]
    fn windows_area_inspection_names_links_and_missing_folders() {
        let profile = Profile::new("entry-inspect");
        let area = &profile.0;
        let missing = inspect_area(area, "alpha");
        assert_eq!(missing.status(), 3);
        let required = missing.would_counts().created;
        assert_eq!(prepare_area(area, "alpha").expect("preparation"), required);
        let complete = inspect_area(area, "alpha");
        assert_eq!(complete.status(), 0);
        assert!(complete.to_json().contains("\"rule\":\"unmeasured\""));

        std::fs::remove_dir(area.join("shared")).expect("empty folder");
        junction(&area.join("shared"), &area.join("src"));
        let linked = inspect_area(area, "alpha");
        std::fs::remove_dir(area.join("shared")).expect("link removal");
        assert_eq!(linked.status(), 4);
        assert!(linked.to_json().contains("no plain folder"));
    }

    /// ´claim:loophome:a-windows-area-preparation-is-repeatable-and-refuses-links´
    /// ´test:unit:windows-area-preparation-refuses-links-and-repeats´
    #[test]
    fn windows_area_preparation_refuses_links_and_repeats() {
        let profile = Profile::new("entry-area");
        let area = &profile.0;
        assert!(prepare_area(area, "alpha").expect("first") > 0);
        assert_eq!(prepare_area(area, "alpha").expect("second"), 0);
        assert!(!area.join(".config").exists());
        std::fs::create_dir_all(area.join(".config/loops/alpha/private")).expect("tier");
        assert_eq!(prepare_area(area, "alpha").expect("custody"), 1);
        assert!(is_folder(&area.join(".config/loops/alpha/private/gh")).expect("gh"));

        std::fs::remove_dir(area.join("shared")).expect("empty folder");
        junction(&area.join("shared"), &area.join("src"));
        let refusal = prepare_area(area, "alpha").expect_err("link");
        assert_eq!(refusal.status(), 2);
        assert!(
            refusal.message().ends_with(": no plain folder"),
            "{refusal}"
        );
        std::fs::remove_dir(area.join("shared")).expect("link removal");
    }
}
