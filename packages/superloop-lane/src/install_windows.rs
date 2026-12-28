//! Windows sibling of the installation: templates, their generation record and the
//! settings' pointer to them.
//!
//! The sources are the checked copies of the tool folder. Each vendor gets one template
//! folder for each folder digest, so a program that runs is never overwritten. The
//! templates belong to the owner alone; the start of a run adds the read entries of that
//! run, so an installation adds none.
//!
//! No service is installed. A vendor proxy of this host serves one run, and a supervision
//! record without a service is refused, so the generation only pins the proxy program.

#[path = "install/form.rs"]
mod form;

use std::path::{Path, PathBuf};
use std::time::Instant;

use loop_home::allocations::{Allocations, allocations_path};
use loop_home::registry::{Boundary, LoopRecord};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use superloop_cli_common::platform::dir::Access;
use superloop_cli_common::platform::lock::FileLock;

use crate::account::Account;
use crate::build::payload::{CLAUDE, CODEX, Vendor, configured};
use crate::build::tool_folder::{
    CODEX_HOST, CODEX_HOST_FILE, Tool, hold_folder, hold_tools, listing_digest, lock_configuration,
    private_folder, program_file, publish_tools, read_report, require_owner, tool_folder,
    tool_refusal,
};
use crate::build::{
    attempt_id, hex_digest, publish, publish_evidence, publish_settings, sha256, source_bytes,
};
use crate::error::LaneError;
use crate::host_refusal::refused;
use crate::pinned::{owner_executable, path_word, read_private_optional};
use crate::settings::Settings;
use crate::supervise::{Condition, probe_lock, record_path, status, take_lock};
use form::blocked_install;
pub use form::{InstallRequest, InstallScope, ProxyMoveRequest};

const SCHEMA: u32 = 2;
const PLATFORM: &str = "windows";
const RECORD_FILE: &str = "install-generation.json";
const PROXY_FILE: &str = "superloop-lane-vendor-proxy.exe";
const TEMPLATES: &str = "runner-templates";
const PROGRAMS: &str = "bin";
const MANIFEST: &str = "manifest";
const TEXT_BYTES_MAX: usize = 65_536;
const CODEX_CONFIG: &str = include_str!("../data/codex-config.toml");
const CLAUDE_SETTINGS: &str = include_str!("../data/claude-settings.json");

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Preparing,
    Complete,
}

/// The generation record of this host. The schema number keeps a Unix reader from taking
/// it for the record of a container installation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Generation {
    schema: u32,
    platform: String,
    #[serde(rename = "loop")]
    loop_name: String,
    phase: Phase,
    pub(crate) image_digest: String,
    tools_commit: String,
    /// Digest over every file of the templates.
    source_fingerprint: String,
    pub(crate) template_dir: PathBuf,
    /// The settings' pointer before this installation, while it is unfinished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_template_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claude_template_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codex_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codex_host_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claude_sha256: Option<String>,
    proxy_bin: PathBuf,
    proxy_sha256: String,
}

impl Generation {
    pub(crate) fn unfinished(&self) -> bool {
        self.phase == Phase::Preparing
    }
}

pub(crate) fn configuration(home: &Path, loop_name: &str) -> PathBuf {
    home.join(r".config\loops").join(loop_name)
}

/// Read the generation record of a loop, which only its owner can access.
///
/// # Errors
///
/// `install-generation` for a record of another form, host or loop, and
/// `protected-file` for one with another access rule.
pub(crate) fn read_generation(
    home: &Path,
    loop_name: &str,
) -> Result<Option<Generation>, LaneError> {
    let path = configuration(home, loop_name).join(RECORD_FILE);
    let Some(bytes) = read_private_optional(home, &path, Account::Owner, 0o600, TEXT_BYTES_MAX)?
    else {
        return Ok(None);
    };
    let refusal = |reason: &str| {
        LaneError::input(
            "install-generation",
            format!("{}: {reason}", path.display()),
        )
    };
    let record: Generation =
        serde_json::from_slice(&bytes).map_err(|error| refusal(&error.to_string()))?;
    if (record.schema, record.platform.as_str()) != (SCHEMA, PLATFORM) {
        return Err(refusal("the record has an unknown form"));
    }
    if record.loop_name != loop_name {
        return Err(refusal("the record belongs to another loop"));
    }
    Ok(Some(record))
}

/// Refuse a plan whose settings name other programs than the finished installation, or that
/// would read templates which an unfinished one was changing. A loop without a record has
/// no installation to compare.
///
/// # Errors
///
/// `install-generation` for such a state and for a record that [`read_generation`] refuses.
pub(crate) fn require_installed(
    home: &Path,
    loop_name: &str,
    image: Option<&str>,
) -> Result<(), LaneError> {
    let Some(record) = read_generation(home, loop_name)? else {
        return Ok(());
    };
    let reason = if record.unfinished() {
        format!("the installation of {} is unfinished", record.image_digest)
    } else {
        match image {
            Some(image) if image != record.image_digest => format!(
                "workers.toml names {image}, and {} is installed",
                record.image_digest
            ),
            _ => return Ok(()),
        }
    };
    Err(LaneError::input(
        "install-generation",
        format!("{reason}; run install --pilot {loop_name} first"),
    ))
}

/// Inspect or make the templates of a loop and point its settings to them.
///
/// A dry run changes nothing and creates nothing. When a supervisor or another
/// installation holds the loop, it reports the holder.
///
/// # Errors
///
/// `host-unsupported` for an option or a loop area of another host's form;
/// `identity-strength-insufficient` for a caller or a loop that needs another identity;
/// `install-busy` while a supervisor or another installation holds the loop;
/// `install-source` for a program that differs from the build report;
/// `install-conflict` and `install-generation` for a state that no installation of this
/// loop left. After a failure the record names either a valid installation or an unfinished
/// one, which the next installation continues.
///
/// The generation record, the manifest of a template and the settings wait while another
/// process holds the earlier file, and the locks stay held meanwhile. A program folder is
/// refused at once with `tool-folder`, and the configuration and the charter of a template
/// with `build-publish`, because a worker can use them. Settings that changed since they
/// were read are kept with `settings-changed`; `settings-read` names why they cannot be read.
///
/// With `repair` set, the recorded generation supplies the proxy and the build report the
/// settings' pins. `repair-generation` then refuses whatever would lead to another record.
pub fn run(home: &Path, request: &InstallRequest) -> Result<Value, LaneError> {
    let unsupported = [
        (
            request.podman_bin.is_some(),
            "--podman-bin",
            "a container runtime",
        ),
        (
            request.unit_dir.is_some(),
            "--unit-dir",
            "user units of a service manager",
        ),
        (
            request.scope == InstallScope::ProxyRecord,
            "--refresh-proxy",
            "a vendor proxy that serves the whole loop",
        ),
    ];
    if let Some((_, option, property)) = unsupported.iter().find(|(given, ..)| *given) {
        return Err(refused(&format!("install {option}"), property));
    }
    let started = Instant::now();
    require_owner("install")?;
    let loop_name = request.loop_name.as_str();
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let settings_path = configuration(home, loop_name).join("workers.toml");
    // Before a lock creates its file, so that a refused loop keeps its folders unchanged.
    Settings::read(&settings_path)?;
    open_row(home, request)?;
    if let Some(holder) = supervised(home, loop_name)? {
        return if request.dry_run {
            Ok(blocked_install(request, &[holder], started))
        } else {
            Err(LaneError::input("install-busy", holder))
        };
    }
    let _configuration = match lock_configuration(&settings_path, request.dry_run) {
        Err(error) if request.dry_run && error.kind == "install-busy" => {
            return Ok(blocked_install(request, &[error.detail], started));
        }
        lock => lock?,
    };
    let plan = Plan::observe(home, request, &settings_path)?;
    if plan.changed() > 0 {
        if request.dry_run {
            if let Some(holder) = lock_holder(home, loop_name)? {
                return Ok(blocked_install(request, &[holder], started));
            }
        } else {
            let _supervision = exclude_supervisor(home, loop_name)?;
            plan.apply(&settings_path)?;
        }
    }
    plan.report(request, &settings_path, started)
}

/// Exclude a supervisor while the returned value lives. One that started since the last
/// observation keeps the lock.
pub(crate) fn exclude_supervisor(home: &Path, loop_name: &str) -> Result<FileLock, LaneError> {
    take_lock(home, loop_name).map_err(|error| install_busy(loop_name, error))
}

/// Say for a dry run what [`exclude_supervisor`] would refuse. A supervisor that has not
/// published its state holds only the lock.
pub(crate) fn lock_holder(home: &Path, loop_name: &str) -> Result<Option<String>, LaneError> {
    match probe_lock(home, loop_name).map_err(|error| install_busy(loop_name, error)) {
        Err(error) if error.kind == "install-busy" => Ok(Some(error.detail)),
        probed => probed.map(|()| None),
    }
}

fn install_busy(loop_name: &str, mut error: LaneError) -> LaneError {
    if error.kind == "supervise-busy" {
        error.kind = "install-busy";
        error.detail = format!("{}; {}", error.detail, stop_hint(loop_name));
    }
    error
}

fn stop_hint(loop_name: &str) -> String {
    format!("superloop-lane supervise stop {loop_name} ends a supervisor")
}

/// Name the supervisor that runs or whose end is not shown.
pub(crate) fn supervised(home: &Path, loop_name: &str) -> Result<Option<String>, LaneError> {
    let observed = status(home, loop_name)?;
    if matches!(observed.state, Condition::Stopped | Condition::Failed) {
        return Ok(None);
    }
    let process = observed
        .supervisor
        .map_or_else(String::new, |process| format!(" as process {}", process.id));
    let detail = observed
        .detail
        .map_or_else(String::new, |detail| format!(": {detail}"));
    Ok(Some(format!(
        "the supervisor of loop {loop_name}{process} is {:?}{detail}; {}",
        observed.state,
        stop_hint(loop_name)
    )))
}

/// Read the registry row of a loop that this installation accepts.
fn open_row(home: &Path, request: &InstallRequest) -> Result<LoopRecord, LaneError> {
    let row = crate::read_plan_registry(home)?
        .row(&request.loop_name, home)
        .map_err(|error| LaneError::input("registry-row", error.message()))?;
    let command = if request.repair { "repair" } else { "install" };
    require_open_area(command, row.boundary)?;
    Ok(row)
}

/// Only a loop without a separation of its own is installed: its area is always open, and
/// its workers start with the owner's token.
fn require_open_area(command: &str, boundary: Boundary) -> Result<(), LaneError> {
    match boundary {
        Boundary::Owner => Ok(()),
        Boundary::Lock => Err(refused(
            command,
            "a loop area that is open while nobody has entered it",
        )),
        Boundary::EntryService => Err(LaneError::input(
            "identity-strength-insufficient",
            format!(
                "{command} accepts a loop with the boundary {}, found {}",
                Boundary::Owner.as_str(),
                boundary.as_str()
            ),
        )),
    }
}

/// One vendor's folder below the loop's area.
struct Template {
    vendor: Vendor,
    folder: PathBuf,
    programs: Vec<Tool>,
    /// Names and contents of the files beside the program folder.
    texts: Vec<(&'static str, Vec<u8>)>,
    programs_present: bool,
    /// Indices of the texts that are absent or differ.
    stale: Vec<usize>,
}

/// Everything that one installation compared before its first change.
struct Plan {
    home: PathBuf,
    loop_home: PathBuf,
    digest: String,
    templates: Vec<Template>,
    generation: Generation,
    generation_changed: bool,
    /// The earlier record names the folder whose files this installation replaces.
    in_place: bool,
    /// The settings as they were read, and new ones when the pointer or a restored pin
    /// changes.
    settings: Option<(String, String)>,
    /// The keys that a repair takes back from the build report.
    restored_pins: Vec<String>,
    workers: usize,
}

impl Plan {
    #[allow(clippy::too_many_lines)]
    fn observe(
        home: &Path,
        request: &InstallRequest,
        settings_path: &Path,
    ) -> Result<Self, LaneError> {
        let loop_name = request.loop_name.as_str();
        let row = open_row(home, request)?;
        // The preparing step refuses an area with entries but without this folder.
        let prepared = row.home.join("private");
        if hold_folder(&prepared, Access::Traverse)?.is_none() {
            return Err(LaneError::input(
                "loop-home",
                format!(
                    "{} is absent; run loop-home provision {loop_name} first",
                    prepared.display()
                ),
            ));
        }
        let settings = Settings::read(settings_path)?;
        settings.validate_grant(home, loop_name)?;
        let workers = Allocations::read(&allocations_path(home))
            .and_then(|ledger| ledger.require(loop_name).map(|entry| entry.workers.len()))
            .map_err(|error| LaneError::input("allocations", error.message()))?;
        let report_path = settings_path.with_file_name("image-build.json");
        let prior = read_generation(home, loop_name)?;
        let found = settings.source.clone();
        let (settings, restored_pins) = if request.repair {
            let report = read_report(home, &report_path)?;
            require_repairable(loop_name, prior.as_ref(), report.as_ref())?;
            restored_settings(settings, settings_path, report.as_ref())?
        } else {
            (settings, Vec::new())
        };
        let image = settings.image_digest.as_deref().ok_or_else(|| {
            LaneError::input("missing-setting", "image_digest is absent; run build first")
        })?;
        // The settings reader admits this form alone.
        let digest = image.trim_start_matches("sha256:").to_owned();
        let build_refusal = |reason: &str| {
            LaneError::input(
                "build-report",
                format!("{}: {reason}", report_path.display()),
            )
        };
        let report = read_report(home, &report_path)?
            .ok_or_else(|| build_refusal("the report is absent; run build first"))?;
        if report["image_digest"] != image {
            return Err(build_refusal("image_digest differs from workers.toml"));
        }
        let tools_commit = report["tools_commit"]
            .as_str()
            .ok_or_else(|| build_refusal("tools_commit is absent"))?;
        let templates = Template::all(home, request, &settings, &report, &digest, &row.home)?;
        // A repair keeps the recorded proxy.
        let proxy = match &prior {
            Some(prior) if request.repair => checked_proxy(prior.proxy_bin.clone()),
            _ => proxy_program(request),
        }?;

        let first = &templates[0];
        let hash = |file: &str| {
            templates
                .iter()
                .flat_map(|template| &template.programs)
                .find(|tool| tool.file == file)
                .map(|tool| tool.sha256.clone())
        };
        refuse_other_unfinished(prior.as_ref(), image)?;
        let previous = previous_template(
            settings.template_dir.as_deref(),
            &first.folder,
            prior.as_ref(),
        )?;
        let generation = Generation {
            schema: SCHEMA,
            platform: PLATFORM.to_owned(),
            loop_name: loop_name.to_owned(),
            phase: Phase::Preparing,
            image_digest: image.to_owned(),
            tools_commit: tools_commit.to_owned(),
            source_fingerprint: fingerprint(&templates),
            template_dir: first.folder.clone(),
            previous_template_dir: previous,
            claude_template_dir: templates
                .iter()
                .find(|template| template.vendor == CLAUDE)
                .map(|template| template.folder.clone()),
            codex_sha256: hash(program_file(CODEX)),
            codex_host_sha256: hash(CODEX_HOST_FILE),
            claude_sha256: hash(program_file(CLAUDE)),
            proxy_sha256: sha256(&proxy)?,
            proxy_bin: proxy,
        };
        let in_place = prior
            .as_ref()
            .is_some_and(|prior| prior.template_dir == first.folder);
        let generation_changed = prior != Some(generation.completed());
        if request.repair && generation_changed {
            return Err(repair_refusal(
                loop_name,
                "the build report, the texts of this program or the vendor proxy differ from those of the recorded installation",
            ));
        }
        let settings = if settings.template_dir.as_ref() == Some(&first.folder) {
            (!restored_pins.is_empty()).then_some(settings.source)
        } else {
            Some(pointed_settings(&settings, settings_path, &first.folder)?)
        }
        .map(|updated| (found, updated));
        Ok(Self {
            home: home.to_owned(),
            loop_home: row.home,
            digest,
            templates,
            generation,
            generation_changed,
            in_place,
            settings,
            restored_pins,
            workers,
        })
    }

    fn changed(&self) -> usize {
        self.templates
            .iter()
            .map(|template| usize::from(!template.programs_present) + template.stale.len())
            .sum::<usize>()
            + usize::from(self.generation_changed)
            + usize::from(self.settings.is_some())
    }

    /// Write the templates, then the unfinished record, then the pointer, then the
    /// finished record. An end before the first record leaves the earlier one valid, and
    /// one after it is continued by the next installation.
    ///
    /// If the earlier record names the same folder, the unfinished record comes first,
    /// because the files that the earlier one vouches for are replaced one by one.
    fn apply(&self, settings_path: &Path) -> Result<(), LaneError> {
        let attempt = attempt_id()?;
        if self.in_place {
            publish_generation(&self.home, &self.generation)?;
        }
        for template in &self.templates {
            template.write(&self.loop_home, &self.digest, &attempt)?;
        }
        if !self.in_place {
            publish_generation(&self.home, &self.generation)?;
        }
        if let Some((found, updated)) = &self.settings {
            publish_settings(settings_path, found, updated)?;
        }
        publish_generation(&self.home, &self.generation.completed())
    }

    fn report(
        &self,
        request: &InstallRequest,
        settings_path: &Path,
        started: Instant,
    ) -> Result<Value, LaneError> {
        let loop_name = request.loop_name.as_str();
        let destination = |path: &Path, would_update: bool| -> Result<Value, LaneError> {
            Ok(json!({
                "path": path_word(path, "install-path")?,
                "access": "owner-only",
                "would_update": would_update,
            }))
        };
        let mut destinations = Vec::new();
        for template in &self.templates {
            destinations.push(destination(
                &template.folder.join(PROGRAMS),
                !template.programs_present,
            )?);
            for (index, (name, _)) in template.texts.iter().enumerate() {
                destinations.push(destination(
                    &template.folder.join(name),
                    template.stale.contains(&index),
                )?);
            }
        }
        destinations.push(destination(
            &settings_path.with_file_name(RECORD_FILE),
            self.generation_changed,
        )?);
        destinations.push(destination(settings_path, self.settings.is_some())?);
        // An earlier record, whoever wrote it, is what a supervisor would run.
        let supervised = std::fs::symlink_metadata(record_path(&self.home, loop_name)).is_ok();
        let activation = if supervised {
            vec![format!("superloop-lane supervise start {loop_name}")]
        } else {
            Vec::new()
        };
        let mut report = json!({
            "schema": 1,
            "command": "install",
            "platform": PLATFORM,
            "pilot": request.pilot,
            "loop": loop_name,
            "installed_backends": self.templates.iter().map(|template| template.vendor.name).collect::<Vec<_>>(),
            "dry_run": request.dry_run,
            "blocked": false,
            "changed": self.changed(),
            "allocation": {"workers": self.workers, "would_allocate": false, "allocated": false},
            "destinations": destinations,
            "image_digest": self.generation.image_digest,
            "template_dir": self.generation.template_dir,
            "claude_template_dir": self.generation.claude_template_dir,
            "proxy_bin": self.generation.proxy_bin,
            "proxy_sha256": self.generation.proxy_sha256,
            "durability": "requested",
            "supervision_record_written": false,
            "supervision_record": "each run needs its own vendor proxy, so the installation records no service",
            "unit_activation_performed": false,
            "activation": activation,
            "wall_seconds": started.elapsed().as_secs_f64(),
        });
        if request.repair {
            report["restored_pins"] = json!(self.restored_pins);
        }
        Ok(report)
    }
}

/// Replace the record, which one installation does twice in a short time, and wait while
/// the earlier one is held.
fn publish_generation(home: &Path, record: &Generation) -> Result<(), LaneError> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|error| LaneError::operation("install-generation", error.to_string()))?;
    let path = configuration(home, &record.loop_name).join(RECORD_FILE);
    publish_evidence(&path, &bytes)
}

impl Generation {
    /// The same installation after its last step.
    fn completed(&self) -> Self {
        Self {
            phase: Phase::Complete,
            previous_template_dir: None,
            ..self.clone()
        }
    }
}

impl Template {
    /// Measure the source programs of every configured vendor and compare them with the
    /// report, with the digest of their folder and with what is installed.
    fn all(
        home: &Path,
        request: &InstallRequest,
        settings: &Settings,
        report: &Value,
        digest: &str,
        loop_home: &Path,
    ) -> Result<Vec<Self>, LaneError> {
        let source = tool_folder(home, &request.loop_name, digest);
        let _held = hold_folder(&source, Access::Traverse)?
            .ok_or_else(|| tool_refusal(&source, "the folder is absent; run build first"))?;
        let mut templates = Vec::new();
        for vendor in configured(settings) {
            let mut files = vec![(program_file(vendor), vendor.name, vendor.hash_key)];
            if vendor == CODEX {
                // The listing of a folder is compared in the order of its names.
                files.insert(0, (CODEX_HOST_FILE, CODEX_HOST, "codex_host_sha256"));
            }
            let programs = files
                .into_iter()
                .map(|(file, label, key)| {
                    let expected = report[key].as_str().ok_or_else(|| {
                        LaneError::input("build-report", format!("{key} is absent"))
                    })?;
                    Tool::measure(file, label, &source.join(file), expected).map_err(|mut error| {
                        error.kind = "install-source";
                        error
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let folder: PathBuf = loop_home
                .join(TEMPLATES)
                .join(vendor.name)
                .join(digest)
                .components()
                .collect();
            path_word(&folder, "install-path")?;
            let texts = texts(request, vendor, &programs, report)?;
            templates.push(Self {
                programs_present: hold_tools(&folder.join(PROGRAMS), &programs)?.is_some(),
                stale: stale(loop_home, &folder, &texts)?,
                vendor,
                folder,
                programs,
                texts,
            });
        }
        if templates.is_empty() {
            return Err(LaneError::input(
                "missing-setting",
                "no vendor is named in backend_argv or vendor_hosts",
            ));
        }
        let mut tools = templates
            .iter()
            .flat_map(|template| &template.programs)
            .collect::<Vec<_>>();
        tools.sort_by_key(|tool| tool.file);
        if listing_digest(tools) != digest {
            return Err(LaneError::input(
                "install-source",
                format!(
                    "{}: the programs of the configured vendors are not those of this folder's digest; run build again",
                    source.display()
                ),
            ));
        }
        Ok(templates)
    }

    fn write(&self, loop_home: &Path, digest: &str, attempt: &str) -> Result<(), LaneError> {
        let mut folder = hold_folder(loop_home, Access::Write)?
            .ok_or_else(|| tool_refusal(loop_home, "the loop's area is gone"))?;
        let mut path = loop_home.to_owned();
        for name in [TEMPLATES, self.vendor.name, digest] {
            path.push(name);
            folder = private_folder(&folder, name, &path)?;
        }
        if !self.programs_present {
            publish_tools(&folder, &path, PROGRAMS, &self.programs, attempt)?;
        }
        for index in &self.stale {
            let (name, bytes) = &self.texts[*index];
            // The manifest is a record. A configuration or charter that is in use is
            // reported at once, like a program.
            let replace = if *name == MANIFEST {
                publish_evidence
            } else {
                publish
            };
            replace(&path.join(name), bytes)?;
        }
        // The finished record names only what was read back.
        if hold_tools(&path.join(PROGRAMS), &self.programs)?.is_none()
            || !stale(loop_home, &path, &self.texts)?.is_empty()
        {
            return Err(LaneError::operation(
                "install-verify",
                format!("{}: a written file is gone or differs", path.display()),
            ));
        }
        Ok(())
    }
}

/// The configuration, the charter and the manifest of a template. The programs of this
/// package carry the first two; a named data folder replaces them.
fn texts(
    request: &InstallRequest,
    vendor: Vendor,
    programs: &[Tool],
    report: &Value,
) -> Result<Vec<(&'static str, Vec<u8>)>, LaneError> {
    let read = |name: &'static str, built_in: &str| {
        if request.data_dir.as_os_str().is_empty() {
            Ok(built_in.as_bytes().to_vec())
        } else {
            source_bytes(
                &request.data_dir.join(name),
                name,
                TEXT_BYTES_MAX as u64,
                false,
            )
        }
    };
    let config = if vendor == CODEX {
        read("codex-config.toml", CODEX_CONFIG)?
    } else {
        read("claude-settings.json", CLAUDE_SETTINGS)?
    };
    let charter = read("worker-AGENTS-confined.md", crate::engine::WORKER_CHARTER)?;
    let manifest = json!({
        "schema": 1,
        "image_digest": report["image_digest"],
        "tools_commit": report["tools_commit"],
        "config_sha256": hex_digest(&config),
        "charter_sha256": hex_digest(&charter),
        "programs": programs.iter().map(|tool| {
            json!({"name": tool.file, "sha256": tool.sha256})
        }).collect::<Vec<_>>(),
    });
    Ok(vec![
        (vendor.config, config),
        (vendor.charter, charter),
        (MANIFEST, format!("{manifest}\n").into_bytes()),
    ])
}

/// The indices of the texts that are absent below a template folder or differ.
fn stale(
    loop_home: &Path,
    folder: &Path,
    texts: &[(&'static str, Vec<u8>)],
) -> Result<Vec<usize>, LaneError> {
    if hold_folder(folder, Access::Traverse)?.is_none() {
        return Ok((0..texts.len()).collect());
    }
    let mut stale = Vec::new();
    for (index, (name, bytes)) in texts.iter().enumerate() {
        let found = read_private_optional(
            loop_home,
            &folder.join(name),
            Account::Owner,
            0o600,
            TEXT_BYTES_MAX,
        )?;
        if found.as_ref() != Some(bytes) {
            stale.push(index);
        }
    }
    Ok(stale)
}

fn fingerprint(templates: &[Template]) -> String {
    let mut lines = String::new();
    for template in templates {
        for tool in &template.programs {
            lines.push_str(&tool.sha256);
            lines.push('\n');
        }
        for (_, bytes) in &template.texts {
            lines.push_str(&hex_digest(bytes));
            lines.push('\n');
        }
    }
    hex_digest(lines.as_bytes())
}

/// The proxy that a run of this loop starts: the named one, or the one beside this
/// program.
fn proxy_program(request: &InstallRequest) -> Result<PathBuf, LaneError> {
    let proxy = if request.proxy_bin.as_os_str().is_empty() {
        std::env::current_exe()
            .map_err(|error| LaneError::operation("install-program", error.to_string()))?
            .with_file_name(PROXY_FILE)
    } else {
        request.proxy_bin.clone()
    };
    checked_proxy(proxy)
}

fn checked_proxy(proxy: PathBuf) -> Result<PathBuf, LaneError> {
    owner_executable(&proxy, Account::Owner)?;
    path_word(&proxy, "install-path")?;
    Ok(proxy)
}

fn repair_refusal(loop_name: &str, reason: &str) -> LaneError {
    LaneError::input(
        "repair-generation",
        format!("{reason}; run install --pilot {loop_name}"),
    )
}

/// A repair restores one finished installation of the reported build and makes no other.
fn require_repairable(
    loop_name: &str,
    prior: Option<&Generation>,
    report: Option<&Value>,
) -> Result<(), LaneError> {
    let reason = match (prior, report) {
        (None, _) => "no installation is recorded",
        (Some(prior), _) if prior.unfinished() => "the recorded installation is unfinished",
        (_, None) => "the build report is absent",
        (Some(prior), Some(report)) if report["image_digest"] != prior.image_digest => {
            "the last build is not the installed one"
        }
        _ => return Ok(()),
    };
    Err(repair_refusal(loop_name, reason))
}

/// Take the pinned digest and each absent vendor program back from the build report, and
/// name the keys. A program that the settings name must be that of the report; its further
/// arguments stay.
fn restored_settings(
    settings: Settings,
    path: &Path,
    report: Option<&Value>,
) -> Result<(Settings, Vec<String>), LaneError> {
    let failed = |reason: String| LaneError::operation("settings-write", reason);
    let mut table: toml::Table =
        toml::from_str(&settings.source).map_err(|error| failed(error.to_string()))?;
    let pin = |key: &str| report.and_then(|report| report[key].as_str());
    let mut restored = Vec::new();
    if let Some(image) = pin("image_digest")
        && settings.image_digest.as_deref() != Some(image)
    {
        table.insert("image_digest".into(), image.into());
        restored.push("image_digest".to_owned());
    }
    for vendor in configured(&settings) {
        let program = pin(vendor.program_key);
        if let Some(argv) = settings.backend_argv.get(vendor.name) {
            let current = argv.first().map(String::as_str);
            if current.is_none() || current != program {
                return Err(LaneError::input(
                    "backend-program",
                    format!(
                        "backend_argv.{} names {}, and the build report names {}; run build again",
                        vendor.name,
                        current.unwrap_or("no program"),
                        program.unwrap_or("no program")
                    ),
                ));
            }
            continue;
        }
        let Some(program) = program else {
            continue;
        };
        table
            .entry("backend_argv")
            .or_insert_with(|| toml::Table::new().into())
            .as_table_mut()
            .ok_or_else(|| failed("backend_argv is not a table".to_owned()))?
            .insert(vendor.name.into(), vec![program].into());
        restored.push(format!("backend_argv.{}", vendor.name));
    }
    if restored.is_empty() {
        return Ok((settings, restored));
    }
    let source = toml::to_string_pretty(&table).map_err(|error| failed(error.to_string()))?;
    Ok((
        Settings::from_private_bytes(source.into_bytes(), path)?,
        restored,
    ))
}

/// Refuse to take over an unfinished installation of other programs.
fn refuse_other_unfinished(prior: Option<&Generation>, image: &str) -> Result<(), LaneError> {
    match prior {
        Some(prior) if prior.unfinished() && prior.image_digest != image => Err(LaneError::input(
            "install-generation",
            format!(
                "an unfinished installation names {}, and workers.toml names {image}; build those programs again and repeat the installation",
                prior.image_digest
            ),
        )),
        _ => Ok(()),
    }
}

/// Accept the settings' pointer only if an installation of this loop wrote it, and return
/// the one that this installation replaces.
fn previous_template(
    current: Option<&Path>,
    target: &Path,
    prior: Option<&Generation>,
) -> Result<Option<PathBuf>, LaneError> {
    let earlier = prior.and_then(|prior| {
        if prior.unfinished() {
            prior.previous_template_dir.as_deref()
        } else {
            Some(prior.template_dir.as_path())
        }
    });
    match current {
        None => Ok(None),
        // The pointer of an interrupted installation is in place already.
        Some(current) if current == target => Ok(None),
        Some(current) if Some(current) == earlier => Ok(Some(current.to_owned())),
        Some(current) => Err(LaneError::input(
            "install-conflict",
            format!(
                "template_dir names {}, which no installation of this loop recorded; remove the key from workers.toml to install {}",
                current.display(),
                target.display()
            ),
        )),
    }
}

/// The settings with their new pointer. What the reader refuses is never written.
fn pointed_settings(
    settings: &Settings,
    path: &Path,
    template: &Path,
) -> Result<String, LaneError> {
    let failed = |reason: String| LaneError::operation("settings-write", reason);
    let mut table: toml::Table =
        toml::from_str(&settings.source).map_err(|error| failed(error.to_string()))?;
    table.insert(
        "template_dir".into(),
        toml::Value::String(path_word(template, "install-path")?),
    );
    let updated = toml::to_string_pretty(&table).map_err(|error| failed(error.to_string()))?;
    Settings::from_private_bytes(updated.clone().into_bytes(), path)?;
    Ok(updated)
}

#[cfg(test)]
#[path = "install_windows_tests.rs"]
mod tests;
