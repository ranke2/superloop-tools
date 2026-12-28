//! Windows sibling of the door installation: the client that takes the place of `ssh` in
//! a template, the door's service and their generation record.
//!
//! The door serves one loop, so its files carry the marker of that loop, which the entry
//! service alone gives. A loop without it is refused before anything is created, a lock
//! file included.
//!
//! The client is replaced in its place, because a template has one path for it. The
//! service gets one folder for each digest, so a program that runs is never overwritten.
//! The supervisor starts it from the supervision record, which takes the place of the
//! user unit.

#[path = "install_door/form.rs"]
mod form;

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use loop_home::registry::Boundary;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, verify_exact,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::Principal;
use superloop_cli_common::platform::publish::{self, Existing, PublishError};

use crate::account::Account;
use crate::build::tool_folder::{
    Tool, hold_folder, hold_tools, lock_configuration, prepare_state, private_folder,
    publish_tools, require_owner, state_path, tool_refusal,
};
use crate::build::{attempt_id, hex_digest, publish as publish_private, source_bytes};
use crate::container_helper::{ProcessPresence, process_presence};
use crate::error::LaneError;
use crate::held::publish_waiting;
use crate::host_refusal::{detail, refused};
use crate::install::{
    configuration, exclude_supervisor, lock_holder, read_generation, require_installed, supervised,
};
use crate::launch::{reservation_records, terminal_before_launcher};
use crate::pinned::{
    hold_directory, owner_executable, path_word, read_held, read_private_optional,
};
use crate::settings::Settings;
use crate::supervise::{Service, Services, check_record, read_record, record_path};
pub use form::DoorRequest;
use form::{agent_admission_report, blocked};

const COMMAND: &str = "install-door";
/// The schema of both records. A Unix reader knows the schemas 1 and 2 and so refuses this
/// one.
const SCHEMA: u32 = 3;
const PLATFORM: &str = "windows";
const RECORD_FILE: &str = "door-install-generation.json";
const ATTEMPT_FILE: &str = "door-install-attempt.json";
const CLIENT_SOURCE: &str = "superloop-lane-door-ssh.exe";
const CLIENT_FOLDER: &str = "libexec";
const CLIENT_FILE: &str = "ssh.exe";
/// One name is enough, because the configuration lock excludes a second writer.
const CLIENT_STAGED: &str = "ssh.exe.next";
const SERVICE_FILE: &str = "superloop-lane-door-service.exe";
const SERVICE_FOLDERS: &str = "door-services";
const SERVICE_NAME: &str = "door";
/// `RestartSec` of the door's user unit.
const RESTART_PAUSE_SECONDS: u64 = 2;
const RECORD_BYTES_MAX: usize = 65_536;
/// `FILE_LIMIT` of the Unix installation, for the sources and the installed client.
const PROGRAM_BYTES_MAX: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Complete,
}

/// The generation record of this host. Only a finished installation writes one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    schema: u32,
    platform: String,
    phase: Phase,
    #[serde(rename = "loop")]
    loop_name: String,
    template_dir: PathBuf,
    stub_sha256: String,
    /// The door's entry in the supervision record.
    service: Service,
    /// The names that the door answers.
    registered: Vec<String>,
    agent: Value,
}

/// What an installation puts under names that a later one replaces.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Programs {
    template_dir: PathBuf,
    stub_sha256: String,
    service: Service,
}

impl Generation {
    fn programs(&self) -> Programs {
        Programs {
            template_dir: self.template_dir.clone(),
            stub_sha256: self.stub_sha256.clone(),
            service: self.service.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum AttemptPhase {
    Attempted,
    Complete,
}

/// The record that precedes the first change of an installation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    schema: u32,
    platform: String,
    phase: AttemptPhase,
    #[serde(rename = "loop")]
    loop_name: String,
    /// The programs of this attempt, after those of the unfinished ones before it. Any of
    /// them can be in place, so the next installation may replace each.
    programs: Vec<Programs>,
}

/// What an installation takes from outside the profile.
struct Parts<'a> {
    client: &'a Path,
    service: &'a Path,
    /// The marker that the processes of the loop carry.
    reader: Principal,
    /// Whether the loop can read the rubric of its door configuration.
    rubric: fn(&Path, &str, &Value, Boundary) -> Result<(), LaneError>,
}

/// Inspect or install the door of a loop.
///
/// A dry run changes nothing and creates nothing. When a supervisor, another installation
/// or a run holds the loop, it reports the holder.
///
/// # Errors
///
/// `host-unsupported` for `--podman-bin` and for a rubric that no process of the loop can
/// read; `identity-strength-insufficient` for a caller or a loop that needs another
/// identity; `install-busy` while a supervisor, another installation or a run holds the
/// loop; `install-door-conflict` for a client or a service that no installation of this
/// loop recorded; `install-door-presence` for a registered runs root that is absent;
/// `install-door-generation` and `install-door-attempt` for a record of another form. After a failure the next installation continues.
pub fn run(home: &Path, request: &DoorRequest) -> Result<Value, LaneError> {
    run_asking(home, request, crate::credential::ask_service)
}

fn run_asking(
    home: &Path,
    request: &DoorRequest,
    service: crate::credential::ServiceQuestion,
) -> Result<Value, LaneError> {
    if !request.podman_bin.as_os_str().is_empty() {
        return Err(refused("install-door --podman-bin", "a container runtime"));
    }
    require_owner(COMMAND)?;
    let row = crate::read_plan_registry(home)?
        .row(&request.loop_name, home)
        .map_err(|error| LaneError::input("install-door-row", error.message()))?;
    let reader =
        crate::credential::require_service(COMMAND, &request.loop_name, row.boundary, service)?;
    let program = std::env::current_exe()
        .map_err(|error| LaneError::operation("install-program", error.to_string()))?;
    let parts = Parts {
        client: &program.with_file_name(CLIENT_SOURCE),
        service: &program.with_file_name(SERVICE_FILE),
        reader,
        rubric: check_rubric,
    };
    run_with(home, request, &parts)
}

fn check_rubric(
    home: &Path,
    loop_name: &str,
    agent: &Value,
    identity: Boundary,
) -> Result<(), LaneError> {
    crate::door::agent::check_rubric(
        Path::new(agent["entry"].as_str().unwrap_or_default()),
        home,
        loop_name,
        Path::new(agent["rubric_path"].as_str().unwrap_or_default()),
        identity,
    )
    .map(drop)
}

/// Install for a loop whose marker the caller established.
fn run_with(home: &Path, request: &DoorRequest, parts: &Parts<'_>) -> Result<Value, LaneError> {
    let started = Instant::now();
    let loop_name = request.loop_name.as_str();
    let settings_path = configuration(home, loop_name).join("workers.toml");
    // Before a lock creates its file, so that a refused loop keeps its folders unchanged.
    Settings::read(&settings_path)?;
    let busy = |holders: &[String]| {
        if request.dry_run {
            Ok(blocked(request, holders, started))
        } else {
            Err(LaneError::input("install-busy", holders.join(", ")))
        }
    };
    if let Some(holder) = supervised(home, loop_name)? {
        return busy(&[holder]);
    }
    let _configuration = match lock_configuration(&settings_path, request.dry_run) {
        Err(error) if error.kind == "install-busy" => return busy(&[error.detail]),
        lock => lock?,
    };
    let runs = run_records(home, loop_name)?;
    let holders = holding_runs(&runs);
    if !holders.is_empty() {
        return busy(&holders);
    }
    let plan = Plan::observe(home, request, parts, &runs)?;
    if plan.changed() > 0 {
        if request.dry_run {
            if let Some(holder) = lock_holder(home, loop_name)? {
                return busy(&[holder]);
            }
        } else {
            let _supervision = exclude_supervisor(home, loop_name)?;
            plan.apply()?;
        }
    }
    Ok(plan.report(request, started))
}

/// The reservations of a loop. A loop without a registered runs root has none; a registered
/// one that is absent shows nothing about its runs.
fn run_records(home: &Path, loop_name: &str) -> Result<Vec<(String, Value)>, LaneError> {
    let registry = crate::read_plan_registry(home)?;
    let Some(root) = registry.runs_root(loop_name) else {
        return Ok(Vec::new());
    };
    if hold_folder(root, Access::Traverse)?.is_none() {
        return Err(LaneError::input(
            "install-door-presence",
            format!("reservations unreadable: {} is absent", root.display()),
        ));
    }
    let mut records = reservation_records(root)?;
    records.sort_by(|left, right| left.0.cmp(&right.0));
    for (run, record) in &records {
        if record["loop"] != loop_name || record["run"] != run.as_str() {
            return Err(LaneError::input(
                "install-door-presence",
                format!("run {run} identity differs"),
            ));
        }
    }
    Ok(records)
}

/// Name every run of which a recorded process runs or whose end is not shown. A recorded
/// launcher that runs counts as a holder, although Linux finds it by its lock.
///
/// Linux also asks the container runtime for a worker that outlived its launcher. Here the
/// kill unit of the launcher ends the worker, unless another process keeps the unit open;
/// the recorded processes are the evidence against that.
fn holding_runs(records: &[(String, Value)]) -> Vec<String> {
    records
        .iter()
        .filter_map(|(run, record)| {
            let held: Vec<String> = ["launcher", "driver_entry", "helper", "observer"]
                .into_iter()
                .filter_map(|name| match recorded_presence(record, name) {
                    ProcessPresence::Absent => None,
                    ProcessPresence::Present => Some(format!("{name} alive")),
                    ProcessPresence::Unknown => Some(format!("{name} unknown")),
                })
                .collect();
            let phase = record["phase"].as_str().unwrap_or("phase absent");
            (!held.is_empty()).then(|| format!("run {run} ({phase}; {})", held.join(", ")))
        })
        .collect()
}

/// Observe one recorded process of a run. Only the launcher is always recorded, unless the
/// run ended before it.
fn recorded_presence(record: &Value, name: &str) -> ProcessPresence {
    let (pid, start) = (
        &record[format!("{name}_pid")],
        &record[format!("{name}_start")],
    );
    match (
        pid.as_u64().and_then(|pid| u32::try_from(pid).ok()),
        start.as_u64(),
    ) {
        (Some(pid), Some(start)) => process_presence(pid, start),
        _ if pid.is_null()
            && start.is_null()
            && (name != "launcher" || terminal_before_launcher(record)) =>
        {
            ProcessPresence::Absent
        }
        _ => ProcessPresence::Unknown,
    }
}

/// The client in the template and the rule that lets the loop start it.
struct Client {
    tool: Tool,
    template: PathBuf,
    policy: AccessPolicy,
    /// The digest that is installed under its name.
    installed: Option<String>,
}

/// Everything that one installation compared before its first change.
struct Plan {
    home: PathBuf,
    client: Client,
    service: Tool,
    service_present: bool,
    services: Services,
    services_action: &'static str,
    node: Option<crate::door_node::Plan>,
    generation: Generation,
    earlier: Option<Generation>,
    /// The attempt record that this installation writes, if any, before its end.
    attempt: Option<Attempt>,
    /// Whether the attempt record precedes the changes or is there already.
    new_attempt: bool,
    agent_metadata: Value,
    repin_unmeasured_runs: Vec<Value>,
}

impl Plan {
    fn observe(
        home: &Path,
        request: &DoorRequest,
        parts: &Parts<'_>,
        runs: &[(String, Value)],
    ) -> Result<Self, LaneError> {
        let loop_name = request.loop_name.as_str();
        path_word(home, "install-door-path")?;
        let row = crate::read_plan_registry(home)?
            .row(loop_name, home)
            .map_err(|error| LaneError::input("install-door-row", error.message()))?;
        let config = configuration(home, loop_name);
        let node = crate::door_node::plan(
            &hold_directory(&config, Account::Owner)?,
            &config,
            loop_name,
            Account::Owner,
        )?;
        let settings = Settings::read(&config.join("workers.toml"))?;
        let agent = crate::door::config::read(home, loop_name, settings.entry_bin.as_deref())?;
        (parts.rubric)(home, loop_name, &agent, row.boundary)?;
        let agent_metadata = crate::door::metadata::inspect(
            Path::new(agent["entry"].as_str().unwrap_or_default()),
            home,
            loop_name,
            Path::new(agent["executable"].as_str().unwrap_or_default()),
        );
        settings.validate_grant(home, loop_name)?;
        let template = installed_template(home, loop_name, &settings, &row.home)?;
        let earlier = read_door_generation(home, loop_name)?;

        let unfinished = read_door_attempt(home, loop_name)?
            .filter(|prior| prior.phase == AttemptPhase::Attempted)
            .map(|prior| prior.programs);
        let recorded: Vec<Programs> = earlier
            .iter()
            .map(Generation::programs)
            .chain(unfinished.iter().flatten().cloned())
            .collect();

        let client = Client::observe(parts, template, &recorded)?;
        let service = measure(SERVICE_FILE, "door service", parts.service)?;
        let program = service_path(home, loop_name, &service.sha256);
        let service_present = hold_tools(&program, std::slice::from_ref(&service))?.is_some();
        let generation = Generation {
            schema: SCHEMA,
            platform: PLATFORM.to_owned(),
            phase: Phase::Complete,
            loop_name: loop_name.to_owned(),
            template_dir: client.template.clone(),
            stub_sha256: client.tool.sha256.clone(),
            service: Service {
                name: SERVICE_NAME.to_owned(),
                program: program.join(SERVICE_FILE),
                arguments: vec![loop_name.to_owned()],
                sha256: service.sha256.clone(),
                channel: format!("superloop-lane-door-{loop_name}"),
                restart_pause_seconds: RESTART_PAUSE_SECONDS,
            },
            registered: vec!["ssh".to_owned()],
            agent,
        };
        let (services, services_action) =
            supervision(home, loop_name, &generation.service, &recorded)?;
        let mut plan = Self {
            home: home.to_owned(),
            repin_unmeasured_runs: other_pins(runs, earlier.as_ref(), &client.tool.sha256),
            client,
            service,
            service_present,
            services,
            services_action,
            node,
            generation,
            earlier,
            attempt: None,
            new_attempt: false,
            agent_metadata,
        };
        plan.new_attempt = plan.changed() > 0;
        if plan.new_attempt || unfinished.is_some() {
            let own = plan.generation.programs();
            let mut programs = unfinished.unwrap_or_default();
            programs.retain(|programs| *programs != own);
            programs.push(own);
            plan.attempt = Some(Attempt {
                schema: SCHEMA,
                platform: PLATFORM.to_owned(),
                phase: AttemptPhase::Attempted,
                loop_name: loop_name.to_owned(),
                programs,
            });
        }
        Ok(plan)
    }

    /// Every object that this installation compared except the node files, with what
    /// happens to it.
    fn actions(&self) -> Vec<Value> {
        let config = configuration(&self.home, &self.generation.loop_name);
        let action = |path: &Path, action: &str| json!({"path": path, "action": action});
        let mut actions = vec![
            action(&self.client.path(), self.client.action()),
            action(
                &self.generation.service.program,
                if self.service_present {
                    "unchanged"
                } else {
                    "create"
                },
            ),
            action(
                &record_path(&self.home, &self.generation.loop_name),
                self.services_action,
            ),
            action(
                &config.join(RECORD_FILE),
                match &self.earlier {
                    Some(earlier) if *earlier == self.generation => "unchanged",
                    Some(_) => "replace",
                    None => "create",
                },
            ),
        ];
        if self.attempt.is_some() {
            actions.push(action(
                &config.join(ATTEMPT_FILE),
                if self.new_attempt {
                    "record"
                } else {
                    "complete"
                },
            ));
        }
        actions
    }

    fn changed(&self) -> u64 {
        let own = self
            .actions()
            .iter()
            .filter(|row| row["action"] != "unchanged")
            .count() as u64;
        own + self
            .node
            .as_ref()
            .map_or(0, crate::door_node::Plan::changed)
    }

    /// Write the attempt, the client, the service, the node files, the supervision record,
    /// the generation and the end of the attempt, in this order. An end before the
    /// generation leaves the earlier one; the next installation finds what is written and
    /// continues, with the same programs or with others.
    ///
    /// The generation follows the supervision record, so whoever reads the generation finds
    /// every part that it names.
    fn apply(&self) -> Result<(), LaneError> {
        let loop_name = self.generation.loop_name.as_str();
        let config = configuration(&self.home, loop_name);
        let attempt_path = config.join(ATTEMPT_FILE);
        if self.new_attempt {
            write_record(&attempt_path, &self.attempt)?;
        }
        if self.client.installed.as_ref() != Some(&self.client.tool.sha256) {
            self.client.write()?;
        }
        let folder = service_path(&self.home, loop_name, &self.service.sha256);
        let service = std::slice::from_ref(&self.service);
        if !self.service_present {
            let path = state_path(&self.home, loop_name).join(SERVICE_FOLDERS);
            let state = prepare_state(&self.home, loop_name)?;
            let folders = private_folder(&state, SERVICE_FOLDERS, &path)?;
            publish_tools(
                &folders,
                &path,
                &self.service.sha256,
                service,
                &attempt_id()?,
            )?;
        }
        // The finished record names only what was read back, and nobody changes the service
        // while it is recorded.
        let _held = hold_tools(&folder, service)?.ok_or_else(|| unverified(&folder))?;
        if let Some(node) = &self.node {
            node.apply(&config)?;
        }
        if self.services_action != "unchanged" {
            write_record(&record_path(&self.home, loop_name), &self.services)?;
        }
        if self.earlier.as_ref() != Some(&self.generation) {
            write_record(&config.join(RECORD_FILE), &self.generation)?;
        }
        if let Some(mut completed) = self.attempt.clone() {
            completed.phase = AttemptPhase::Complete;
            completed.programs = vec![self.generation.programs()];
            write_record(&attempt_path, &completed)?;
        }
        Ok(())
    }

    /// The report names no node root: a loop with a registered node is refused before,
    /// because the client's value for no global host-key list is not measured.
    fn report(&self, request: &DoorRequest, started: Instant) -> Value {
        let mut actions = self.actions();
        if let Some(node) = &self.node {
            actions.extend(node.actions.iter().cloned());
        }
        agent_admission_report(json!({
            "schema": 1,
            "command": COMMAND,
            "platform": PLATFORM,
            "loop": request.loop_name,
            "dry_run": request.dry_run,
            "changed": self.changed(),
            "actions": actions,
            "repin_unmeasured_runs": self.repin_unmeasured_runs,
            "agent": self.generation.agent,
            "agent_metadata": self.agent_metadata,
            "stub_sha256": self.generation.stub_sha256,
            "service_sha256": self.generation.service.sha256,
            "durability": "requested",
            "unit_activation_performed": false,
            "activation": [format!("superloop-lane supervise start {}", request.loop_name)],
            "wall_seconds": started.elapsed().as_secs_f64(),
        }))
    }
}

impl Client {
    /// Measure the source and what is installed. A program under this name is replaced
    /// only if the generation or an unfinished attempt of this loop names it.
    fn observe(
        parts: &Parts<'_>,
        template: PathBuf,
        recorded: &[Programs],
    ) -> Result<Self, LaneError> {
        let owner = Principal::current()
            .map_err(|error| LaneError::operation("install-door-owner", detail(&error)))?;
        let mut client = Self {
            tool: measure(CLIENT_FILE, "door stub", parts.client)?,
            template,
            policy: AccessPolicy::owner_and_readers(owner, parts.reader.clone()),
            installed: None,
        };
        client.installed = client.read()?;
        let known = |found: &String| {
            *found == client.tool.sha256
                || recorded.iter().any(|programs| {
                    programs.template_dir == client.template && programs.stub_sha256 == *found
                })
        };
        match &client.installed {
            Some(found) if !known(found) => Err(LaneError::input(
                "install-door-conflict",
                format!(
                    "{} has the sha256 {found}, which no installation of this loop recorded; remove it and repeat the command",
                    client.path().display()
                ),
            )),
            _ => Ok(client),
        }
    }

    fn folder(&self) -> PathBuf {
        self.template.join(CLIENT_FOLDER)
    }

    fn path(&self) -> PathBuf {
        self.folder().join(CLIENT_FILE)
    }

    fn action(&self) -> &'static str {
        match &self.installed {
            Some(found) if *found == self.tool.sha256 => "unchanged",
            Some(_) => "replace",
            None => "create",
        }
    }

    /// Digest the installed client, or find it absent. The folder and the file carry
    /// exactly the rule that lets the loop read them, so an entry that a run added and did
    /// not withdraw is refused; the refusal names the way out.
    fn read(&self) -> Result<Option<String>, LaneError> {
        let (path, folder) = (self.path(), self.folder());
        if hold_folder(&self.template, Access::Traverse)?.is_none() {
            return Err(tool_refusal(
                &self.template,
                "the template is absent; run install first",
            ));
        }
        let Some(held) = hold_folder(&folder, Access::Read)? else {
            return Ok(None);
        };
        self.require_rule(&held)?;
        match held.open_file(Path::new(CLIENT_FILE), Access::Read) {
            Ok(file) => read_held(file, &path, &self.policy, PROGRAM_BYTES_MAX)
                .map(|bytes| Some(hex_digest(&bytes)))
                .map_err(|error| LaneError {
                    detail: format!("{}; remove this file and repeat the command", error.detail),
                    ..error
                }),
            Err(DirError::NotFound) => Ok(None),
            Err(error) => Err(tool_refusal(&path, &detail(&error))),
        }
    }

    fn require_rule(&self, folder: &Dir) -> Result<(), LaneError> {
        verify_exact(folder.as_handle(), &self.policy).map_err(|error| {
            tool_refusal(
                &self.folder(),
                &format!(
                    "{}; remove this folder and repeat the command",
                    detail(&error)
                ),
            )
        })
    }

    /// Create the client below its folder with the finished rule and give it its name.
    ///
    /// The configuration and supervisor locks refuse others at once, so nobody waits for
    /// this call, and it waits for the end of a hold as [`publish_waiting`] states.
    fn write(&self) -> Result<(), LaneError> {
        let (path, folder) = (self.path(), self.folder());
        let failed = |path: &Path, error: &dyn std::error::Error| {
            LaneError::operation(
                "install-door-write",
                format!("{}: {}", path.display(), detail(error)),
            )
        };
        let template = hold_folder(&self.template, Access::Write)?
            .ok_or_else(|| tool_refusal(&self.template, "the template is gone"))?;
        let held = match create_dir_with(&template, OsStr::new(CLIENT_FOLDER), &self.policy) {
            Err(AccessError::Dir(DirError::AlreadyExists)) => template
                .open_dir(Path::new(CLIENT_FOLDER), Access::Write)
                .map_err(AccessError::from),
            created => created,
        }
        .map_err(|error| failed(&folder, &error))?;
        self.require_rule(&held)?;
        let (staged, name) = (OsStr::new(CLIENT_STAGED), OsStr::new(CLIENT_FILE));
        // An interrupted installation can have left it.
        match held.remove(staged, Kind::File) {
            Ok(()) | Err(DirError::NotFound) => {}
            Err(error) => return Err(failed(&folder.join(staged), &error)),
        }
        publish::stage(&held, staged, &self.tool.bytes, &self.policy)
            .and_then(|()| publish_waiting(&held, staged, name, Existing::Replace))
            .map_err(|error| {
                // The failure is the cause to report; the next installation repeats this.
                drop(held.remove(staged, Kind::File));
                if matches!(error, PublishError::Busy { .. }) {
                    LaneError::input(
                        "install-busy",
                        format!(
                            "{}: another process holds the installed client; end the runs of this loop and repeat the command",
                            path.display()
                        ),
                    )
                } else {
                    failed(&path, &error)
                }
            })?;
        if self.read()?.as_ref() != Some(&self.tool.sha256) {
            return Err(unverified(&path));
        }
        Ok(())
    }
}

/// Measure a program that only the owner, the host and its administrators can replace.
/// The bytes that were measured are the ones that are written, and the limit is the one
/// with which the installed client is read back.
fn measure(file: &'static str, label: &str, path: &Path) -> Result<Tool, LaneError> {
    owner_executable(path, Account::Owner)?;
    let bytes = source_bytes(path, label, PROGRAM_BYTES_MAX as u64, true)?;
    Tool::measure(file, label, path, &hex_digest(&bytes))
}

fn unverified(path: &Path) -> LaneError {
    LaneError::operation(
        "install-door-verify",
        format!("{}: a written file is gone or differs", path.display()),
    )
}

fn write_record(path: &Path, record: &impl Serialize) -> Result<(), LaneError> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|error| LaneError::operation("install-door-write", error.to_string()))?;
    publish_private(path, &bytes)
}

fn service_path(home: &Path, loop_name: &str, digest: &str) -> PathBuf {
    state_path(home, loop_name)
        .join(SERVICE_FOLDERS)
        .join(digest)
}

/// The Codex template of the settings, which must be the one of a finished installation.
fn installed_template(
    home: &Path,
    loop_name: &str,
    settings: &Settings,
    loop_home: &Path,
) -> Result<PathBuf, LaneError> {
    let template = settings
        .template_dir
        .clone()
        .ok_or_else(|| LaneError::input("install-door-setting", "template_dir is absent"))?;
    if template.parent() != Some(loop_home.join(r"runner-templates\codex").as_path()) {
        return Err(LaneError::input(
            "install-door-setting",
            "template root differs from row",
        ));
    }
    require_installed(home, loop_name, settings.image_digest.as_deref())?;
    // An unfinished one is refused by now.
    if read_generation(home, loop_name)?.is_none_or(|vendor| vendor.template_dir != template) {
        return Err(LaneError::input(
            "install-door-generation",
            "vendor generation is not complete for this template",
        ));
    }
    Ok(template)
}

/// Read a record of the door, which only the owner can access. The refusal of another form
/// has the given name.
fn read_door_record<T: DeserializeOwned>(
    home: &Path,
    path: &Path,
    kind: &'static str,
) -> Result<Option<T>, LaneError> {
    read_private_optional(home, path, Account::Owner, 0o600, RECORD_BYTES_MAX)?
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|error| LaneError::input(kind, format!("{}: {error}", path.display())))
        })
        .transpose()
}

fn read_door_generation(home: &Path, loop_name: &str) -> Result<Option<Generation>, LaneError> {
    const KIND: &str = "install-door-generation";
    let path = configuration(home, loop_name).join(RECORD_FILE);
    let Some(record) = read_door_record::<Generation>(home, &path, KIND)? else {
        return Ok(None);
    };
    let refusal = |reason: &str| LaneError::input(KIND, format!("{}: {reason}", path.display()));
    if (record.schema, record.platform.as_str()) != (SCHEMA, PLATFORM)
        || record.registered != ["ssh"]
    {
        return Err(refusal("the record has an unknown form"));
    }
    if record.loop_name != loop_name {
        return Err(refusal("the record belongs to another loop"));
    }
    Ok(Some(record))
}

/// The service entry and the agent configuration of the completed installation, for the
/// door that runs as this program.
///
/// # Errors
///
/// `door-install` without a completed installation and for a program other than the
/// recorded one.
pub(crate) fn running_door(
    home: &Path,
    loop_name: &str,
    program: &Path,
) -> Result<(Service, Value), LaneError> {
    let refusal = |reason: &str| LaneError::input("door-install", reason);
    let Generation { service, agent, .. } = read_door_generation(home, loop_name)?
        .ok_or_else(|| refusal("no completed door installation; run install-door"))?;
    if program != service.program
        || measure(SERVICE_FILE, "door service", program)?.sha256 != service.sha256
    {
        return Err(refusal("service differs from the completed generation"));
    }
    Ok((service, agent))
}

fn read_door_attempt(home: &Path, loop_name: &str) -> Result<Option<Attempt>, LaneError> {
    const KIND: &str = "install-door-attempt";
    let path = configuration(home, loop_name).join(ATTEMPT_FILE);
    let record = read_door_record::<Attempt>(home, &path, KIND)?;
    if record.as_ref().is_some_and(|record| {
        (record.schema, record.platform.as_str()) != (SCHEMA, PLATFORM)
            || record.loop_name != loop_name
    }) {
        return Err(LaneError::input(
            KIND,
            format!(
                "{}: the record has an unknown form or belongs to another loop",
                path.display()
            ),
        ));
    }
    Ok(record)
}

/// The supervision record with the door's entry, and what happens to the file. Other
/// services keep their entries and their order. A door entry is replaced only if the
/// generation or an unfinished attempt of this loop names it.
fn supervision(
    home: &Path,
    loop_name: &str,
    door: &Service,
    recorded: &[Programs],
) -> Result<(Services, &'static str), LaneError> {
    let path = record_path(home, loop_name);
    let conflict = |reason: &str| {
        LaneError::input(
            "install-door-conflict",
            format!("{}: {reason}", path.display()),
        )
    };
    let absent =
        std::fs::symlink_metadata(&path).is_err_and(|error| error.kind() == ErrorKind::NotFound);
    let (mut services, mut action) = if absent {
        let empty = Services {
            schema: 1,
            loop_name: loop_name.to_owned(),
            services: Vec::new(),
        };
        (empty, "create")
    } else {
        (read_record(home, loop_name)?.0, "replace")
    };
    match services
        .services
        .iter_mut()
        .find(|entry| entry.name == SERVICE_NAME)
    {
        None => services.services.push(door.clone()),
        Some(entry) if entry == door => action = "unchanged",
        Some(entry) if recorded.iter().any(|programs| programs.service == *entry) => {
            *entry = door.clone();
        }
        Some(_) => {
            return Err(conflict(
                "the service door is none that an installation of this loop recorded",
            ));
        }
    }
    check_record(&services, loop_name).map_err(|reason| conflict(&reason))?;
    Ok((services, action))
}

/// The runs that pin another client than the new one. This host has no command that pins
/// them again and does not judge whether they need it.
fn other_pins(
    runs: &[(String, Value)],
    earlier: Option<&Generation>,
    next_client: &str,
) -> Vec<Value> {
    if earlier.is_none_or(|earlier| earlier.stub_sha256 == next_client) {
        return Vec::new();
    }
    runs.iter()
        .filter(|(_, record)| {
            record["plan"]["door"]["stub_sha256"]
                .as_str()
                .is_some_and(|pin| pin != next_client)
        })
        .map(|(run, _)| json!({"run": run, "kind": "repin-door-uncertain"}))
        .collect()
}

#[cfg(test)]
#[path = "install_door_windows_tests.rs"]
mod tests;
