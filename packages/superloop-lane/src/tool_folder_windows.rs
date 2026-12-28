//! The checked tool folder that takes the place of a worker image on Windows.
//!
//! A build copies the pinned vendor programs into a folder named after the digest of its
//! listing, starts the copies for their version and help, and records the result in the
//! form of the image report. The programs of the host that a worker also needs are not
//! copied; the report names them with path and digest.
//!
//! While an installation is unfinished, only the programs that it names are built. A finished
//! one stays as it is until the next installation replaces it.
//!
//! The probes run with the owner's rights and network. Unix runs those of Claude in an
//! image without a network.

use std::ffi::{OsStr, OsString};
use std::io::Cursor;
use std::os::windows::io::AsHandle as _;

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, create_dir_with, create_new_with, verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind, Kind};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Strength, owner_and_host, require_strength,
};
use superloop_cli_common::platform::process;
use superloop_cli_common::platform::publish::{self, Existing};

use super::payload::{CLAUDE, CLAUDE_EXEC_OPTIONS, CODEX, ProgramInput, Vendor};
use super::windows::MACHINE;
use super::*;
use crate::account::Account;
use crate::door_node::{CONFIG_LOCK, hold_loop_config, lock_loop_config};
use crate::held::HeldLock;
use crate::host_refusal::{detail, refused};
use crate::pinned::{
    hold_trusted, image_machine, path_word, private_policy, read_private_optional,
};

/// The folder of the lane's own state, which no worker grant may cover.
const STATE_ROOT: &str = r".local\state\superloop\lane";
const FOLDERS: &str = "tool-folders";
/// Names of unfinished folders, which no digest begins with.
const STAGED: &str = "staged-";
const REPORT_BYTES_MAX: usize = 1_048_576;
const PROBE_SECONDS: u64 = 30;
/// Tells this report from that of an image; both use the field `image_digest`.
const IMAGE_KIND: &str = "tool-folder";

const CODEX_FILE: &str = "codex.exe";
pub const CODEX_HOST: &str = "codex-code-mode-host";
pub const CODEX_HOST_FILE: &str = "codex-code-mode-host.exe";
const CLAUDE_FILE: &str = "claude.exe";
/// Programs of the host that a worker expects.
const BASE_PROGRAMS: [&str; 4] = ["git", "node", "python", "rg"];

/// One start of a copied program: its file, its arguments and the name of a failure.
type Start = (&'static str, &'static [&'static str], &'static str);

const CODEX_STARTS: [Start; 3] = [
    (CODEX_FILE, &["--version"], "codex-version"),
    (CODEX_FILE, &["exec", "--help"], "codex-exec-help"),
    (CODEX_HOST_FILE, &["--help"], "codex-host-help"),
];
const CLAUDE_STARTS: [Start; 2] = [
    (CLAUDE_FILE, &["--version"], "claude-version"),
    (CLAUDE_FILE, &["--help"], "claude-exec-help"),
];

fn starts(vendor: Vendor) -> &'static [Start] {
    if vendor == CODEX {
        &CODEX_STARTS
    } else {
        &CLAUDE_STARTS
    }
}

/// Refuse the options that describe an image, which this host does not build.
pub(super) fn refuse_image_options(options: &BTreeMap<&str, String>) -> Result<(), LaneError> {
    ["--base-image", "--podman-bin", "--template-dir"]
        .into_iter()
        .find(|option| options.contains_key(option))
        .map_or(Ok(()), |option| {
            Err(refused(
                &format!("build {option}"),
                "a container image builder",
            ))
        })
}

/// Describe or make the tool folder of a loop and record it outside the worker's reach.
///
/// A dry run checks every input, starts no program and changes nothing.
///
/// # Errors
///
/// Refuses a loop whose unfinished installation names other programs, an unpinned or changed program, a script, a program for another processor, an
/// absent program of the host and a changed tool folder. Settings and report stay as they
/// are unless every probe succeeded. Both wait while another process holds the earlier file,
/// and settings that changed since they were read are kept with `settings-changed`;
/// `settings-read` names why they cannot be read. A folder of programs is published at once
/// or refused.
pub fn run(home: &Path, request: &BuildRequest) -> Result<Value, LaneError> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    build(home, request, &search, |program, arguments, name| {
        start(home, program, arguments, name)
    })
}

fn build(
    home: &Path,
    request: &BuildRequest,
    search: &OsStr,
    probe: impl Fn(&Path, &[&str], &'static str) -> Result<String, LaneError>,
) -> Result<Value, LaneError> {
    let began = Instant::now();
    require_owner("build")?;
    let loop_name = request.loop_name.as_str();
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let settings_path = home
        .join(".config/loops")
        .join(loop_name)
        .join("workers.toml");
    let report_path = settings_path.with_file_name("image-build.json");
    // Before the lock creates its file, so that a refused loop keeps its folder unchanged.
    Settings::read(&settings_path)?;
    let _lock = lock_configuration(&settings_path, request.dry_run)?;
    let settings = Settings::read(&settings_path)?;
    settings.validate_grant(home, loop_name)?;
    let prior = read_report(home, &report_path)?;

    let inputs = Inputs::measure(request, &settings)?;
    let base_programs = BASE_PROGRAMS
        .into_iter()
        .map(|name| base_program(name, search))
        .collect::<Result<Vec<_>, _>>()?;
    let root = state_path(home, loop_name).join(FOLDERS);
    let digest = inputs.digest();
    let image = format!("sha256:{digest}");
    refuse_unfinished(home, loop_name, &image)?;
    let folder = root.join(&digest);
    let mut held = hold_tools(&folder, &inputs.tools)?;
    let action = if held.is_some() { "reuse" } else { "build" };
    let (updated, settings_written) =
        updated_settings(&settings.source, &inputs, &root, &folder, &image)?;
    // What the reader refuses is never written.
    Settings::from_private_bytes(updated.clone().into_bytes(), &settings_path)?;

    let mut record = inputs.record(&image, &folder, &base_programs)?;
    if request.dry_run {
        let children = inputs
            .vendors
            .iter()
            .flat_map(|(vendor, _)| starts(*vendor))
            .map(|(file, arguments, _)| Ok(json!({"program": word(&folder.join(file))?, "argv": arguments, "limit_seconds": PROBE_SECONDS})))
            .collect::<Result<Vec<_>, LaneError>>()?;
        record["dry_run"] = json!(true);
        record["action"] = json!(action);
        record["children"] = json!(children);
        record["would_write_settings"] = json!(settings_written);
        return Ok(record);
    }
    let attempt = attempt_id()?;
    if held.is_none() {
        let state = prepare_state(home, loop_name)?;
        let folders = private_folder(&state, FOLDERS, &root)?;
        publish_tools(&folders, &root, &digest, &inputs.tools, &attempt)?;
        drop((folders, state));
        held = hold_tools(&folder, &inputs.tools)?;
    }
    // The starts open the copies by path; the held files keep the checked content there.
    let held = held.ok_or_else(|| tool_refusal(&folder, "the published folder is gone"))?;
    for (vendor, _) in &inputs.vendors {
        let outputs = starts(*vendor)
            .iter()
            .map(|(file, arguments, name)| probe(&folder.join(file), arguments, name))
            .collect::<Result<Vec<_>, _>>()?;
        add_evidence(*vendor, &outputs, &mut record)?;
    }
    drop(held);

    let report_written = prior.as_ref() != Some(&record);
    if report_written {
        let bytes = serde_json::to_vec_pretty(&record)
            .map_err(|error| LaneError::operation("build-report", error.to_string()))?;
        publish_evidence(&report_path, &bytes)?;
    }
    if !settings_written.is_empty() {
        publish_settings(&settings_path, &settings.source, &updated)?;
    }
    record["changed"] = json!(action == "build" || report_written || !settings_written.is_empty());
    record["action"] = json!(action);
    record["old_image_digest"] = json!(settings.image_digest);
    record["settings_written"] = json!(settings_written);
    record["build_report_written"] = json!(report_written);
    record["build_report"] = json!(word(&report_path)?);
    record["check"] = json!(
        "copies carry the pinned digests and answered version and help as the owner, without confinement"
    );
    record["wall_seconds"] = json!(began.elapsed().as_secs_f64());
    Ok(record)
}

/// Only the owner outside every container builds and installs: the probes of a build inherit
/// the identity, and the programs of an installation run with it.
pub fn require_owner(command: &str) -> Result<(), LaneError> {
    require_strength(command, &[Strength::Owner])
        .map(drop)
        .map_err(|error| identity_refusal(&error))
}

fn identity_refusal(error: &IdentityError) -> LaneError {
    match error {
        IdentityError::StrengthInsufficient {
            command,
            accepted,
            actual,
        } => LaneError::input(
            "identity-strength-insufficient",
            format!("{command} accepts {accepted:?}, found {actual:?}"),
        ),
        error => LaneError::operation("build-identity", detail(error)),
    }
}

/// Refuse other programs than those of an unfinished installation, which could then not be
/// finished: it takes its programs from the folder that report and settings name.
fn refuse_unfinished(home: &Path, loop_name: &str, image: &str) -> Result<(), LaneError> {
    match crate::install::read_generation(home, loop_name)? {
        Some(record) if record.unfinished() && record.image_digest != image => {
            Err(LaneError::input(
                "install-generation",
                format!(
                    "an unfinished installation names {}; repeat install --pilot {loop_name} first",
                    record.image_digest
                ),
            ))
        }
        _ => Ok(()),
    }
}

fn word(path: &Path) -> Result<String, LaneError> {
    path_word(path, "build-input")
}

pub fn tool_refusal(path: &Path, reason: &str) -> LaneError {
    LaneError::input("tool-folder", format!("{}: {reason}", path.display()))
}

fn tool_failure(path: &Path, error: &dyn std::error::Error) -> LaneError {
    LaneError::operation(
        "tool-folder",
        format!("{}: {}", path.display(), detail(error)),
    )
}

/// Start one copy to its end and return its standard output.
fn start(
    home: &Path,
    program: &Path,
    arguments: &[&str],
    name: &'static str,
) -> Result<String, LaneError> {
    let host = |folder: Result<PathBuf, _>| {
        folder.map_err(|error| LaneError::operation("build-input", detail(&error)))
    };
    let temporary = word(&std::env::temp_dir())?;
    let environment = BTreeMap::from([
        (
            String::from("PATH"),
            word(&host(process::system_directory())?)?,
        ),
        (
            String::from("SystemRoot"),
            word(&host(process::windows_directory())?)?,
        ),
        (String::from("TEMP"), temporary.clone()),
        (String::from("TMP"), temporary),
        (String::from("USERPROFILE"), word(home)?),
    ]);
    run_checked(
        program,
        arguments.iter().map(|word| String::from(*word)).collect(),
        &environment,
        home,
        PROBE_SECONDS,
        name,
    )
}

/// Read the report of an earlier build.
pub fn read_report(home: &Path, path: &Path) -> Result<Option<Value>, LaneError> {
    let Some(bytes) = read_private_optional(home, path, Account::Owner, 0o600, REPORT_BYTES_MAX)?
    else {
        return Ok(None);
    };
    let refusal =
        |reason: &str| LaneError::input("build-report", format!("{}: {reason}", path.display()));
    let report: Value =
        serde_json::from_slice(&bytes).map_err(|error| refusal(&error.to_string()))?;
    if report["image_kind"] != IMAGE_KIND {
        return Err(refusal("the report describes no tool folder"));
    }
    Ok(Some(report))
}

/// A program whose bytes were compared with its pin.
pub struct Tool {
    pub file: &'static str,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

impl Tool {
    pub fn measure(
        file: &'static str,
        label: &str,
        path: &Path,
        expected: &str,
    ) -> Result<Self, LaneError> {
        if !path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        {
            return Err(LaneError::input(
                "build-input",
                format!("{label} {} is not an .exe program", path.display()),
            ));
        }
        let bytes = source_bytes(path, label, MAX_CODEX_BYTES, true)?;
        if !matches!(image_machine(&mut Cursor::new(&bytes)), Ok(Some(MACHINE))) {
            return Err(LaneError::input(
                "build-input",
                format!(
                    "{label} {} is no program image for this processor",
                    path.display()
                ),
            ));
        }
        let sha256 = hex_digest(&bytes);
        if sha256 != expected {
            return Err(LaneError::input(
                "build-input",
                format!("{label} program sha256 differs: expected {expected}, found {sha256}"),
            ));
        }
        Ok(Self {
            file,
            bytes,
            sha256,
        })
    }
}

/// The pinned programs of every configured vendor.
struct Inputs {
    /// Each vendor with the source of its program.
    vendors: Vec<(Vendor, ProgramInput)>,
    /// Sorted by file name.
    tools: Vec<Tool>,
    codex_host: Option<PathBuf>,
}

impl Inputs {
    fn measure(request: &BuildRequest, settings: &Settings) -> Result<Self, LaneError> {
        let mut inputs = Self {
            vendors: Vec::new(),
            tools: Vec::new(),
            codex_host: None,
        };
        for vendor in payload::configured(settings) {
            let (file, input) = if vendor == CODEX {
                let input = ProgramInput {
                    bin: request.codex_bin.clone(),
                    version: request.codex_version.clone(),
                    sha256: request.codex_sha256.clone(),
                    source: request.codex_source.clone(),
                };
                (CODEX_FILE, input)
            } else {
                let input = request.claude.clone().ok_or_else(|| {
                    LaneError::input(
                        "build-input",
                        "configured Claude requires --claude-bin, --claude-version, --claude-sha256 and --claude-source",
                    )
                })?;
                (CLAUDE_FILE, input)
            };
            payload::validate_program(&input, vendor)?;
            inputs
                .tools
                .push(Tool::measure(file, vendor.name, &input.bin, &input.sha256)?);
            if vendor == CODEX {
                inputs.tools.push(Tool::measure(
                    CODEX_HOST_FILE,
                    CODEX_HOST,
                    &request.codex_host_bin,
                    &request.codex_host_sha256,
                )?);
                inputs.codex_host = Some(request.codex_host_bin.clone());
            }
            inputs.vendors.push((vendor, input));
        }
        if inputs.vendors.is_empty() {
            return Err(LaneError::input(
                "missing-setting",
                "no vendor is named in backend_argv or vendor_hosts",
            ));
        }
        inputs.tools.sort_by_key(|tool| tool.file);
        Ok(inputs)
    }

    fn digest(&self) -> String {
        listing_digest(&self.tools)
    }

    /// The report without the evidence of the probes. Equal inputs give an equal record.
    fn record(
        &self,
        image: &str,
        folder: &Path,
        base_programs: &[Value],
    ) -> Result<Value, LaneError> {
        let mut record = json!({
            "schema": 1,
            "command": "build",
            "image_kind": IMAGE_KIND,
            "image_digest": image,
            "tool_folder": word(folder)?,
            "tools": self.tools.iter().map(|tool| {
                json!({"name": tool.file, "size": tool.bytes.len(), "sha256": tool.sha256})
            }).collect::<Vec<_>>(),
            "base_programs": base_programs,
            "tools_commit": option_env!("SUPERLOOP_TOOLS_COMMIT").unwrap_or("unrecorded"),
            "build_environment": {},
        });
        for (vendor, input) in &self.vendors {
            record[vendor.version_key] = json!(input.version);
            record[vendor.hash_key] = json!(input.sha256);
            record[vendor.source_key] = json!(input.source);
            record[vendor.program_key] = json!(word(&folder.join(program_file(*vendor)))?);
            record["build_environment"][vendor.bin_key] = json!(word(&input.bin)?);
        }
        if let Some(host) = &self.codex_host {
            let tool = self.tools.iter().find(|tool| tool.file == CODEX_HOST_FILE);
            record["codex_host_sha256"] = json!(tool.map(|tool| &tool.sha256));
            record["build_environment"]["codex_host_bin"] = json!(word(host)?);
            record["codex_exec_probe"] = json!({
                "companions": [{
                    "name": CODEX_HOST,
                    "path": word(&folder.join(CODEX_HOST_FILE))?,
                    "sha256": tool.map(|tool| &tool.sha256),
                }],
            });
        }
        Ok(record)
    }
}

/// The digest of a listing: one line of name, size and digest for each file.
pub fn listing_digest<'a>(tools: impl IntoIterator<Item = &'a Tool>) -> String {
    let listing = tools
        .into_iter()
        .map(|tool| format!("{} {} {}\n", tool.file, tool.bytes.len(), tool.sha256));
    hex_digest(listing.collect::<Vec<_>>().concat().as_bytes())
}

pub fn program_file(vendor: Vendor) -> &'static str {
    if vendor == CODEX {
        CODEX_FILE
    } else {
        CLAUDE_FILE
    }
}

/// Check the answers of a vendor's starts and add them to the record.
fn add_evidence(vendor: Vendor, outputs: &[String], record: &mut Value) -> Result<(), LaneError> {
    let version = record[vendor.version_key]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let found = outputs[0].trim_end();
    let accepted = if vendor == CODEX {
        ["codex", "codex-cli"]
            .iter()
            .any(|name| found == format!("{name} {version}"))
    } else {
        found == format!("{version} (Claude Code)")
    };
    if !accepted {
        return Err(LaneError::input(
            "build-input",
            format!(
                "{} program version differs: expected {version}, found {}",
                vendor.name,
                found.escape_debug()
            ),
        ));
    }
    let help = &outputs[1];
    if vendor == CLAUDE {
        payload::claude_help(help)?;
        record["claude_exec_probe"] = json!({
            "argv": ["--help"], "stdout": help, "required_options": CLAUDE_EXEC_OPTIONS,
            "claude_sha256": record["claude_sha256"], "image_digest": record["image_digest"],
            "companions": [],
        });
        return Ok(());
    }
    checked_exec_help(help)?;
    let host_help = &outputs[2];
    if host_help.is_empty() || host_help.len() > MAX_EXEC_HELP_BYTES {
        return Err(LaneError::input(
            "codex-host-help",
            "code-mode host help is absent or too large",
        ));
    }
    record["codex_host_probe"] = json!({
        "argv": ["--help"], "stdout": host_help, "sha256": record["codex_host_sha256"],
    });
    record["codex_exec_probe"]["argv"] = json!(["exec", "--help"]);
    record["codex_exec_probe"]["stdout"] = json!(help);
    record["codex_exec_probe"]["required_options"] = json!(CODEX_EXEC_OPTIONS);
    record["codex_exec_probe"]["codex_sha256"] = record["codex_sha256"].clone();
    Ok(())
}

/// Measure the first program of this name in the folders of a search path.
///
/// A name that the platform layer does not open is passed over, because an app execution
/// alias stands for no program file. The result names each one that is present, since an
/// ordinary search could start it. The digest covers the named file alone, not a program that it starts.
fn base_program(name: &str, search: &OsStr) -> Result<Value, LaneError> {
    let file = format!("{name}.exe");
    let mut passed_over = Vec::new();
    for folder in std::env::split_paths(search) {
        let path = folder.join(&file);
        match Dir::open_root_with(&folder, Access::Traverse)
            .and_then(|folder| folder.open_file(Path::new(&file), Access::Traverse))
        {
            Ok(_) => {}
            Err(DirError::NotFound) => continue,
            Err(
                error @ (DirError::LinkRefused(_)
                | DirError::NameRefused(_)
                | DirError::PathForm
                | DirError::KindMismatch
                | DirError::StorageUnsupported(_)),
            ) => {
                // Anything but a plain absence stays visible.
                if !fs::symlink_metadata(&path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                {
                    passed_over.push((path.display().to_string(), detail(&error)));
                }
                continue;
            }
            Err(error) => {
                return Err(LaneError::input(
                    "base-program",
                    format!("{}: {}", path.display(), detail(&error)),
                ));
            }
        }
        let owner = Principal::current()
            .map_err(|error| LaneError::operation("build-identity", detail(&error)))?;
        loop_home::workers_settings::owner_executable(&path, owner)
            .map_err(|error| LaneError::input("base-program", error.message()))?;
        let bytes = source_bytes(&path, name, MAX_CODEX_BYTES, true)?;
        return Ok(json!({
            "name": name, "path": word(&path)?, "size": bytes.len(), "sha256": hex_digest(&bytes),
            "passed_over": passed_over.iter().map(|(path, reason)| {
                json!({"path": path, "reason": reason})
            }).collect::<Vec<_>>(),
        }));
    }
    let passed_over = passed_over
        .iter()
        .map(|(path, reason)| format!("; passed over {path}: {reason}"))
        .collect::<Vec<_>>();
    Err(refused(
        "build",
        &format!(
            "{file} as a program file, not a link, in a folder of PATH{}",
            passed_over.concat()
        ),
    ))
}

/// Point the settings to the copies, and name the changed keys.
///
/// A configured program must be the source of this build or a copy of an earlier one. Its
/// further arguments stay.
fn updated_settings(
    source: &str,
    inputs: &Inputs,
    root: &Path,
    folder: &Path,
    image: &str,
) -> Result<(String, Vec<String>), LaneError> {
    let failed = |reason: &str| LaneError::operation("settings-write", reason);
    let mut table: toml::Table =
        toml::from_str(source).map_err(|error| failed(&error.to_string()))?;
    let mut written = Vec::new();
    let backend = table
        .entry("backend_argv")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or_else(|| failed("backend_argv is not a table"))?;
    for (vendor, input) in &inputs.vendors {
        let program = word(&folder.join(program_file(*vendor)))?;
        let argv = backend
            .entry(vendor.name)
            .or_insert_with(|| toml::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| failed("backend_argv entry is not an array"))?;
        match argv.first().and_then(toml::Value::as_str) {
            Some(current) if current == program => continue,
            Some(current)
                if Path::new(current) != input.bin && !Path::new(current).starts_with(root) =>
            {
                return Err(LaneError::input(
                    "backend-program",
                    format!(
                        "backend_argv.{} names {current}, neither the source of this build nor a copy of an earlier one",
                        vendor.name
                    ),
                ));
            }
            Some(_) => argv[0] = toml::Value::String(program),
            None => argv.push(toml::Value::String(program)),
        }
        written.push(format!("backend_argv.{}", vendor.name));
    }
    if table.get("image_digest").and_then(toml::Value::as_str) != Some(image) {
        table.insert("image_digest".into(), toml::Value::String(image.into()));
        written.push("image_digest".into());
    }
    let updated = toml::to_string_pretty(&table).map_err(|error| failed(&error.to_string()))?;
    Ok((updated, written))
}

/// The loop's state folder, which no worker grant may cover.
pub fn state_path(home: &Path, loop_name: &str) -> PathBuf {
    home.join(STATE_ROOT).join(loop_name)
}

/// The folder of a build with this digest.
pub fn tool_folder(home: &Path, loop_name: &str, digest: &str) -> PathBuf {
    state_path(home, loop_name).join(FOLDERS).join(digest)
}

fn trusted() -> Result<[Principal; 3], LaneError> {
    owner_and_host().map_err(|error| LaneError::operation("build-identity", detail(&error)))
}

/// Hold a folder that only the owner, the host and its administrators can replace, or
/// find it absent.
pub fn hold_folder(path: &Path, access: Access) -> Result<Option<Dir>, LaneError> {
    match hold_trusted(path, &trusted()?, access) {
        Ok(folder) => Ok(Some(folder)),
        Err((_, AccessError::Dir(DirError::NotFound))) => Ok(None),
        Err((place, error)) => Err(tool_refusal(&place, &detail(&error))),
    }
}

/// Hold the loop's state folder for writing, creating it with its private rule.
pub fn prepare_state(home: &Path, loop_name: &str) -> Result<Dir, LaneError> {
    let root = home.join(STATE_ROOT);
    fs::create_dir_all(&root).map_err(|error| tool_failure(&root, &error))?;
    let held = hold_folder(&root, Access::Write)?
        .ok_or_else(|| tool_refusal(&root, "the state folder is gone"))?;
    private_folder(&held, loop_name, &root.join(loop_name))
}

/// Hold a private folder for writing, creating it when it is absent.
pub fn private_folder(parent: &Dir, name: &str, path: &Path) -> Result<Dir, LaneError> {
    let owner = Principal::current()
        .map_err(|error| LaneError::operation("build-identity", detail(&error)))?;
    let folder = match create_dir_with(
        parent,
        OsStr::new(name),
        &AccessPolicy::owner_only(owner).for_subtree(),
    ) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => parent
            .open_dir(Path::new(name), Access::Write)
            .map_err(AccessError::from),
        created => created,
    }
    .map_err(|error| tool_failure(path, &error))?;
    verify_only_trusted_can_replace(folder.as_handle(), &trusted()?)
        .map_err(|error| tool_refusal(path, &detail(&error)))?;
    Ok(folder)
}

/// Exclude other changes to the loop's configuration while the returned value lives. A
/// dry run shares the lock with others and creates nothing: without the file nobody
/// holds it, and the folder is checked as for the lock.
pub fn lock_configuration(
    settings_path: &Path,
    dry_run: bool,
) -> Result<Option<HeldLock>, LaneError> {
    let config = settings_path
        .parent()
        .ok_or_else(|| tool_refusal(settings_path, "path names no file"))?;
    let absent = fs::symlink_metadata(config.join(CONFIG_LOCK))
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    if dry_run && absent {
        hold_loop_config(config)?;
        return Ok(None);
    }
    lock_loop_config(config, dry_run).map(Some)
}

/// A folder and its files, held against renaming, writing and deletion.
pub struct HeldTools {
    _folder: Dir,
    _files: Vec<fs::File>,
}

/// Compare a published folder with its listing and hold what was compared, or find the
/// folder absent. Readers that a run admitted do not matter; whoever could change a file
/// does. The limits of the hold are those of [`Dir::hold_file`].
pub fn hold_tools(path: &Path, tools: &[Tool]) -> Result<Option<HeldTools>, LaneError> {
    let Some(folder) = hold_folder(path, Access::Read)? else {
        return Ok(None);
    };
    let changed = |reason: &str| {
        tool_refusal(
            path,
            &format!("{reason}; remove this folder and repeat the command"),
        )
    };
    let mut entries = folder
        .read_dir()
        .map_err(|error| tool_failure(path, &error))?;
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    if !entries
        .iter()
        .map(|entry| (entry.name.as_os_str(), entry.kind))
        .eq(tools
            .iter()
            .map(|tool| (OsStr::new(tool.file), EntryKind::File)))
    {
        return Err(changed("the entries differ from the listing"));
    }
    let trusted = trusted()?;
    let mut files = Vec::new();
    for tool in tools {
        let place = path.join(tool.file);
        let mut held = folder
            .hold_file(Path::new(tool.file))
            .map_err(|error| tool_failure(&place, &error))?;
        verify_only_trusted_can_replace(held.as_handle(), &trusted)
            .map_err(|error| changed(&format!("{}: {}", tool.file, detail(&error))))?;
        let mut bytes = Vec::new();
        (&mut held)
            .take(tool.bytes.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| tool_failure(&place, &error))?;
        if bytes != tool.bytes {
            return Err(changed(&format!(
                "{} differs from its digest {}",
                tool.file, tool.sha256
            )));
        }
        files.push(held);
    }
    Ok(Some(HeldTools {
        _folder: folder,
        _files: files,
    }))
}

/// Write the tools below an unfinished name of `root`, whose path is `path`, and give the
/// complete folder its name. Folders that an interrupted command left unfinished are removed
/// first.
pub fn publish_tools(
    root: &Dir,
    path: &Path,
    name: &str,
    tools: &[Tool],
    attempt: &str,
) -> Result<(), LaneError> {
    for entry in root
        .read_dir()
        .map_err(|error| tool_failure(path, &error))?
    {
        if entry.name.to_string_lossy().starts_with(STAGED) {
            discard(root, &entry.name)
                .map_err(|error| tool_failure(&path.join(&entry.name), &error))?;
        }
    }
    let staged = OsString::from(format!("{STAGED}{attempt}"));
    let published = write_tools(root, &staged, &path.join(&staged), tools).and_then(|()| {
        publish::publish(root, &staged, OsStr::new(name), Existing::Refuse, true)
            .map_err(|error| tool_failure(&path.join(name), &error))
    });
    if published.is_err() {
        // The failure is the cause to report; the next command repeats the removal.
        drop(discard(root, &staged));
    }
    published.map(drop)
}

/// Write every tool into a new private folder and close it, ready for its final name.
fn write_tools(root: &Dir, staged: &OsStr, path: &Path, tools: &[Tool]) -> Result<(), LaneError> {
    let policy = private_policy(Account::Owner, 0o700)?;
    let folder =
        create_dir_with(root, staged, &policy).map_err(|error| tool_failure(path, &error))?;
    for tool in tools {
        let place = path.join(tool.file);
        let mut file = create_new_with(&folder, OsStr::new(tool.file), &policy)
            .map_err(|error| tool_failure(&place, &error))?;
        file.write_all(&tool.bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| tool_failure(&place, &error))?;
    }
    Ok(())
}

/// Remove an unfinished folder, which holds files alone.
fn discard(root: &Dir, name: &OsStr) -> Result<(), DirError> {
    let folder = root.open_dir(Path::new(name), Access::Read)?;
    for entry in folder.read_dir()? {
        folder.remove(&entry.name, Kind::File)?;
    }
    drop(folder);
    root.remove(name, Kind::Directory)
}

#[cfg(test)]
#[path = "tool_folder_windows_tests.rs"]
mod tests;
