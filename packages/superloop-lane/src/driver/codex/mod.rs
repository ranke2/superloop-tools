#![doc = include_str!("README.md")]

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use crate::account::caller;
#[cfg(windows)]
use crate::error::LaneError;
#[cfg(windows)]
use crate::pinned::{hold_executable, path_word, read_private};

/// The one mode that does not rest on the sandbox of Codex itself.
#[cfg(windows)]
const UNCONFINED: &str = "danger-full-access";

pub use lane_lifecycle::Backend;
pub use lane_lifecycle::{
    BudgetMonitor, ClockSample, Config, ContextUse, DEFAULT_POOL_THRESHOLD, LaneResult,
    MonitorDecision, RUNAWAY_MULTIPLIER, RateLimitRejection, RateLimitState, STALL_WINDOW_SECONDS,
    SUSPEND_GAP_THRESHOLD_SECONDS, SuspendDetector, TerminalResult, UsageError, Verdict,
    fallback_report, fallback_result, internal_diagnostic, publication_diagnostic, publish,
    read_prompt, runtime_diagnostic, usage_diagnostic,
};
use lane_lifecycle::{
    contains_pair, json_strings, last_complete_line, object_value, top_level_has_key,
    top_level_string_value, top_level_u64_value, value_after_key,
};

/// Codex CLI command and event-stream backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct CodexBackend;

/// Why this host cannot run the parsed step, before anything is read or allocated.
///
/// A boxed step starts no Codex here, so its sandbox mode decides nothing. Absent settings
/// are left to the lifecycle and an unreadable Codex configuration to the record of its
/// roots, which name them.
#[cfg(windows)]
fn host_refusal(config: &Config) -> Option<String> {
    if CodexBackend.boxed_runtime() {
        return boxed_client().err().map(|error| error.line());
    }
    if config.sandbox() != UNCONFINED {
        return Some(format!(
            "unmeasured-combination: the effect of the Codex sandbox mode {} on Windows is not measured; only {UNCONFINED} runs",
            config.sandbox().display()
        ));
    }
    let configured = configured_roots().unwrap_or_default();
    let workdir = std::path::absolute(config.workdir()).ok();
    if let Some(refusal) = workdir
        .into_iter()
        .chain(configured.into_iter().map(PathBuf::from))
        .find_map(|root| root_text(&root).err())
    {
        return Some(refusal);
    }
    let command = lane_lifecycle::execution_settings::command("codex").ok()?;
    program_refusal(Path::new(command.get_program()))
}

/// Only a native program receives its arguments as they were given; a batch file
/// reads them again as commands.
#[cfg(windows)]
fn program_refusal(program: &Path) -> Option<String> {
    let native = program
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    (!native).then(|| {
        format!(
            "host-unsupported: codex-lane requires a native Codex program, and {} is no .exe file; name codex.exe in backend_argv.codex, not the npm wrapper codex.cmd",
            program.display()
        )
    })
}

/// Asks the lifecycle for its own host refusal and never for a step: its settings
/// check fails, unless the model check already has, and the lifecycle asks both before
/// it changes or allocates a run.
// shortcut: `execute` is the only public way to that refusal for a fresh step;
// replace this type once lane-lifecycle offers the check itself.
#[cfg(windows)]
struct HostProbe;

#[cfg(windows)]
impl Backend for HostProbe {
    fn name(&self) -> &'static str {
        CodexBackend.name()
    }

    fn model_source(&self) -> lane_lifecycle::ModelSource {
        CodexBackend.model_source()
    }

    fn isolate_process_group(&self) -> bool {
        CodexBackend.isolate_process_group()
    }

    fn execution_evidence(&self) -> Result<Option<serde_json::Value>, String> {
        Err("a host probe runs no step".into())
    }

    fn command(&self, _config: &Config, _run_dir: &Path) -> Result<Command, String> {
        Err("a host probe runs no step".into())
    }

    fn program(&self) -> Option<OsString> {
        None
    }

    fn thread_id(&self, _events: &[u8]) -> Option<String> {
        None
    }

    fn last_message(&self, _events: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn terminal_result(&self, _events: &[u8]) -> Option<TerminalResult> {
        None
    }

    fn rate_limit_rejection(&self, _events: &[u8]) -> Option<RateLimitRejection> {
        None
    }

    fn rate_limit_state(&self, _events: &[u8]) -> Option<RateLimitState> {
        None
    }

    fn config_dir(&self) -> Option<PathBuf> {
        None
    }

    fn lock_file(&self) -> &'static str {
        CodexBackend.lock_file()
    }

    fn configure_pure(&self, _config: &mut Config, _run_dir: &Path) -> Result<(), Option<String>> {
        Err(None)
    }
}

/// The property the shared lifecycle lacks on this host for the probed step.
#[cfg(windows)]
fn lifecycle_refusal(probe: &LaneResult) -> Option<String> {
    let diagnostic = std::str::from_utf8(probe.stderr_diagnostic()?).ok()?;
    let refusal = diagnostic
        .strip_prefix(HostProbe.name())?
        .strip_prefix(": ")?;
    refusal
        .starts_with("host-unsupported: ")
        .then(|| refusal.trim_end().to_owned())
}

/// Why a root of the resumed run's record has no place on this host. The probe's report
/// names the run directory in one word, and the words of a refusal or a model follow it.
///
/// An unreadable or malformed record is left to the step, which names it.
#[cfg(windows)]
fn recorded_root_refusal(config: &Config, probe: &LaneResult) -> Option<String> {
    let run_dir = std::str::from_utf8(probe.report())
        .ok()?
        .split_ascii_whitespace()
        .find_map(|word| word.strip_prefix("dir="))
        .filter(|directory| config.is_resume() && *directory != "unknown")?;
    recorded_roots(&Path::new(run_dir).join("bound-roots.json"))
        .ok()?
        .iter()
        .find_map(|root| root_text(Path::new(root)).err())
}

/// The host refusal of a well-formed invocation with its parsed step. A malformed
/// one has none here and keeps its usage answer. A step is judged before its
/// prompt is read, and a resume before its recovery could change the run directory.
#[cfg(windows)]
fn invocation_refusal(arguments: &[OsString]) -> Option<(Config, String)> {
    let config = lane_lifecycle::parse_args(arguments).ok()?;
    let refusal = host_refusal(&config).or_else(|| {
        let probe = lane_lifecycle::execute(&HostProbe, &config, b"");
        recorded_root_refusal(&config, &probe).or_else(|| lifecycle_refusal(&probe))
    })?;
    Some((config, refusal))
}

/// Text of a root in the record; bytes that are not UTF-8 are replaced.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // the Windows sibling refuses instead of replacing
fn root_text(root: &Path) -> Result<String, String> {
    Ok(root.to_string_lossy().into_owned())
}

/// Text of a root in the record, as the host resolves it: `bound-roots` compares text,
/// so it could not place a root behind a link. A path that is not Unicode is refused,
/// because a replaced name would record another directory.
#[cfg(windows)]
fn root_text(root: &Path) -> Result<String, String> {
    if root.to_str().is_none() {
        return Err(format!(
            "name-not-representable: {} is not Unicode",
            root.display()
        ));
    }
    crate::launch::bound_roots::resolved_spelling(root).ok_or_else(|| {
        format!(
            "host-unsupported: codex-lane requires roots that resolve to a path on a drive, and {} does not",
            root.display()
        )
    })
}

/// Replace the record by a rename from its staged sibling.
#[cfg(unix)]
fn publish_bound_roots(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let staged = path.with_file_name(".bound-roots.json.tmp");
    fs::write(&staged, bytes)?;
    fs::rename(staged, path)
}

/// Replace the record through the lifecycle's publication below the held run
/// directory; a reader that excludes deletion ends it as busy.
#[cfg(windows)]
fn publish_bound_roots(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    lane_lifecycle::atomic_write(path, bytes)
}

/// The writable roots of the Codex configuration, in its spelling.
fn configured_roots() -> Result<Vec<String>, String> {
    let mut roots = Vec::new();
    let home = CodexBackend.config_dir();
    if let Some(home) = home {
        let source = match fs::read_to_string(home.join("config.toml")) {
            Ok(source) => source,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("bound-roots-config: {error}")),
        };
        let value: toml::Value =
            toml::from_str(&source).map_err(|error| format!("bound-roots-config: {error}"))?;
        if let Some(configured) = value
            .get("sandbox_workspace_write")
            .and_then(|table| table.get("writable_roots"))
        {
            for root in configured.as_array().ok_or("bound-roots-config-shape")? {
                let root = root.as_str().ok_or("bound-roots-config-shape")?;
                if !Path::new(root).is_absolute() {
                    return Err("bound-roots-config-relative".into());
                }
                roots.push(root.to_owned());
            }
        }
    }
    Ok(roots)
}

/// The roots of an earlier record, in its spelling; a run without a record has none.
fn recorded_roots(path: &Path) -> Result<Vec<String>, String> {
    let mut roots = Vec::new();
    if path.exists() {
        let prior: serde_json::Value = serde_json::from_slice(
            &fs::read(path).map_err(|error| format!("bound-roots-read: {error}"))?,
        )
        .map_err(|error| format!("bound-roots-read: {error}"))?;
        let object = prior.as_object().ok_or("bound-roots-shape")?;
        if object.len() != 2 || prior["schema"].as_u64() != Some(1) {
            return Err("bound-roots-shape".into());
        }
        for root in prior["roots"].as_array().ok_or("bound-roots-shape")? {
            let root = root.as_str().ok_or("bound-roots-shape")?;
            if !Path::new(root).is_absolute() {
                return Err("bound-roots-shape".into());
            }
            roots.push(root.to_owned());
        }
    }
    Ok(roots)
}

fn record_bound_roots(config: &Config, run_dir: &Path) -> Result<(), String> {
    let mut roots = std::collections::BTreeSet::new();
    let path = run_dir.join("bound-roots.json");
    for root in recorded_roots(&path)?
        .into_iter()
        .chain(configured_roots()?)
    {
        roots.insert(root_text(Path::new(&root))?);
    }
    roots.insert(root_text(
        &std::path::absolute(config.workdir())
            .map_err(|error| format!("bound-roots-workdir: {error}"))?,
    )?);
    let record = serde_json::json!({"schema":1,"roots":roots});
    let bytes =
        serde_json::to_vec(&record).map_err(|error| format!("bound-roots-write: {error}"))?;
    publish_bound_roots(&path, &bytes).map_err(|error| format!("bound-roots-write: {error}"))
}

fn runtime_command(bytes: &[u8]) -> Result<Command, String> {
    if bytes.is_empty() || bytes.len() > 65_536 || bytes.last() != Some(&0) {
        return Err("runtime.argv is empty, oversized, or lacks its final NUL".into());
    }
    let words = bytes[..bytes.len() - 1]
        .split(|byte| *byte == 0)
        .map(|word| {
            std::str::from_utf8(word).map_err(|error| format!("runtime.argv UTF-8: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (program, args) = words.split_first().ok_or("runtime.argv has no program")?;
    if program.is_empty() || args.iter().any(|arg| arg.is_empty()) {
        return Err("runtime.argv has an empty program or argument".into());
    }
    let mut command = Command::new(program);
    command.args(args);
    Ok(command)
}

fn runtime_environment(bytes: &[u8]) -> Result<Vec<(String, String)>, String> {
    if bytes.is_empty() || bytes.len() > 65_536 || bytes.last() != Some(&0) {
        return Err("runtime.env is empty, oversized, or lacks its final NUL".into());
    }
    let mut values = Vec::new();
    for entry in bytes[..bytes.len() - 1].split(|byte| *byte == 0) {
        let entry =
            std::str::from_utf8(entry).map_err(|error| format!("runtime.env UTF-8: {error}"))?;
        let (key, value) = entry.split_once('=').ok_or("runtime.env entry lacks '='")?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b'_' || byte.is_ascii_digit())
            || values.iter().any(|(prior, _)| prior == key)
        {
            return Err("runtime.env has an invalid or duplicate key".into());
        }
        values.push((key.to_owned(), value.to_owned()));
    }
    if !values.iter().any(|(key, _)| key == "HOME") {
        return Err("runtime.env lacks HOME".into());
    }
    Ok(values)
}

/// The request client of the run that the entry selected, from the two files that its
/// launcher wrote.
///
/// The caller can set `LANE_BOXED_RUNTIME` and `LANE_RUN_DIR`, and the owner's access rule
/// admits every program of the owner. So the content decides as well: this very program, as
/// the client of this very run directory, with that directory as its only variable.
#[cfg(windows)]
fn boxed_client() -> Result<Command, LaneError> {
    let refusal = |reason: String| LaneError::input("runtime-client", reason);
    let own = std::env::current_exe().map_err(|error| refusal(error.to_string()))?;
    hold_executable(&own, caller())?;
    let run_dir = std::env::var_os("LANE_RUN_DIR")
        .ok_or_else(|| refusal("LANE_RUN_DIR is absent for boxed runtime".into()))?;
    let run_dir = path_word(Path::new(&run_dir), "runtime-client")?;
    let read = |name: &str| {
        let anchor = Path::new(&run_dir);
        let path = anchor.join("launch").join(name);
        read_private(anchor, &path, caller(), 0o600, 65_536)
    };
    let mut command = runtime_command(&read("runtime.argv")?).map_err(refusal)?;
    if Path::new(command.get_program()) != own
        || !command
            .get_args()
            .eq(["_container-client", "--run-dir", &run_dir])
    {
        return Err(refusal(format!(
            "runtime.argv does not name {} as the request client of {run_dir}",
            own.display()
        )));
    }
    let environment = runtime_environment(&read("runtime.env")?).map_err(refusal)?;
    if environment != [("HOME".to_owned(), run_dir)] {
        return Err(refusal(
            "runtime.env does not name the run directory as its only variable".into(),
        ));
    }
    command.env_clear().envs(environment);
    Ok(command)
}

impl Backend for CodexBackend {
    fn name(&self) -> &'static str {
        "codex-lane"
    }

    /// The process unit that holds a Windows step ends with it, so no descendant of
    /// Codex outlives the step there. A Unix step leaves its descendants running.
    #[cfg(windows)]
    fn isolate_process_group(&self) -> bool {
        true
    }

    fn program(&self) -> Option<OsString> {
        lane_lifecycle::execution_settings::command("codex")
            .ok()
            .map(|command| command.get_program().to_owned())
    }

    fn execution_evidence(&self) -> Result<Option<serde_json::Value>, String> {
        lane_lifecycle::execution_settings::evidence("codex").map(Some)
    }

    fn boxed_runtime(&self) -> bool {
        std::env::var("LANE_BOXED_RUNTIME").as_deref() == Ok("1")
    }

    fn resolve_series(
        &self,
        family: &str,
    ) -> Result<lane_lifecycle::ResolvedSeries, (&'static str, String)> {
        let home = self
            .config_dir()
            .ok_or_else(|| catalogue_error("CODEX_HOME is required"))?;
        resolve_series(&home, family).map_err(|(kind, detail)| {
            (
                kind,
                format!("{detail}; pass -m MODEL to bypass the selected CODEX_HOME catalogue"),
            )
        })
    }

    fn model_source(&self) -> lane_lifecycle::ModelSource {
        use lane_lifecycle::ModelSource;

        if self.boxed_runtime() {
            ModelSource::Boxed
        } else {
            ModelSource::Driver
        }
    }

    fn command(&self, config: &Config, run_dir: &Path) -> Result<Command, String> {
        #[cfg(windows)]
        if self.boxed_runtime() {
            return boxed_client().map_err(|error| error.line());
        } else if let Some(refusal) = host_refusal(config) {
            return Err(refusal);
        }
        #[cfg(unix)]
        if self.boxed_runtime() {
            let run_root = std::env::var_os("LANE_RUN_DIR")
                .ok_or("LANE_RUN_DIR is absent for boxed runtime")?;
            let argv_path = PathBuf::from(run_root).join("launch/runtime.argv");
            let mut bytes = Vec::new();
            File::open(&argv_path)
                .map_err(|error| format!("runtime argv {}: {error}", argv_path.display()))?
                .take(65_537)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("runtime argv {}: {error}", argv_path.display()))?;
            let mut command = runtime_command(&bytes)
                .map_err(|error| format!("{}: {error}", argv_path.display()))?;
            let environment_path = argv_path.with_file_name("runtime.env");
            let mut environment_bytes = Vec::new();
            File::open(&environment_path)
                .map_err(|error| {
                    format!(
                        "runtime environment {}: {error}",
                        environment_path.display()
                    )
                })?
                .take(65_537)
                .read_to_end(&mut environment_bytes)
                .map_err(|error| {
                    format!(
                        "runtime environment {}: {error}",
                        environment_path.display()
                    )
                })?;
            command.env_clear().envs(
                runtime_environment(&environment_bytes)
                    .map_err(|error| format!("{}: {error}", environment_path.display()))?,
            );
            return Ok(command);
        }
        self.config_dir()
            .ok_or("CODEX_HOME is required for a host Codex start or resume")?;
        record_bound_roots(config, run_dir)?;
        let mut command = lane_lifecycle::execution_settings::command("codex")?;
        command
            .args(["exec", "--json", "--skip-git-repo-check"])
            .arg("-C")
            .arg(config.workdir())
            .arg("-s")
            .arg(config.sandbox())
            .arg("-o")
            .arg(run_dir.join("last-message.txt"));
        if let Some(model) = config.model() {
            command.arg("-m").arg(model);
        }
        if let Some(effort) = config.effort() {
            command.arg("--effort").arg(effort);
        }
        if let Some(session) = config.session() {
            command.arg("resume").arg(session);
        }
        command.arg("-");
        Ok(command)
    }

    fn observe_usage(
        &self,
        events: &[u8],
        bound: Option<&str>,
        start: u64,
        run: &Path,
    ) -> Option<RateLimitState> {
        let home = self.config_dir()?;
        let mut thread = bound.map(str::to_owned);
        for line in events.split(|byte| *byte == b'\n') {
            if let Ok(event) = serde_json::from_slice::<serde_json::Value>(line)
                && event["type"] == "thread.started"
            {
                let id = event["thread_id"].as_str()?;
                if thread.as_deref().is_some_and(|prior| prior != id) {
                    return None;
                }
                thread = Some(id.to_owned());
            }
        }
        let reading = thread
            .and_then(|id| crate::launch::thread_files::rollout(&home, &id))
            .and_then(|file| last_turn(&file, start))
            .unwrap_or_default();
        let Ok(mut bytes) = serde_json::to_vec(&reading) else {
            return None;
        };
        bytes.push(b'\n');
        let _step = lane_lifecycle::write_observation(&run.join(READING), &bytes);
        publish_newer(&home, &reading, &bytes);
        let mut full = reading
            .windows
            .iter()
            .filter(|row| row.used_percent >= 100.0);
        let row = full.next()?;
        if full.next().is_some() {
            return None;
        }
        Some(RateLimitState::new(
            "rejected".to_owned(),
            Some(window_name(row.window_minutes)?.to_owned()),
            None,
            Some(row.resets_at),
        ))
    }

    fn thread_id(&self, events: &[u8]) -> Option<String> {
        let mut last = None;
        for line in events.split(|byte| *byte == b'\n') {
            let Some(strings) = json_strings(line) else {
                continue;
            };
            if contains_pair(&strings, "type", "thread.started") {
                last = value_after_key(&strings, "thread_id").map(str::to_owned);
            }
        }
        last
    }

    fn last_message(&self, events: &[u8]) -> Option<Vec<u8>> {
        let mut last = None;
        for line in events.split(|byte| *byte == b'\n') {
            let Some(strings) = json_strings(line) else {
                continue;
            };
            if !contains_pair(&strings, "type", "agent_message") {
                continue;
            }
            let message =
                value_after_key(&strings, "text").or_else(|| value_after_key(&strings, "message"));
            if let Some(message) = message.filter(|message| !message.is_empty()) {
                last = Some(message.as_bytes().to_vec());
            }
        }
        last
    }

    /// The turn event a finished Codex turn ends on.
    ///
    /// Every completed turn in the captured transcripts closes with a
    /// `turn.completed` line carrying the turn's usage, written immediately
    /// after the last `item.completed`, and a turn the provider ended closes
    /// with `turn.failed` carrying the error it reported. Either is the finish
    /// the step reached, so a region ending in one states what an interrupted
    /// driver never published. The shape carries no duration of its own, so
    /// nothing in a Codex transcript measures the step and a reconstruction
    /// from one reports the wall it can defend: none.
    fn terminal_result(&self, events: &[u8]) -> Option<TerminalResult> {
        let line = last_complete_line(events)?;
        match top_level_string_value(line, "type").as_deref() {
            Some("turn.completed") => Some(TerminalResult::new(false, None)),
            Some("turn.failed") => Some(TerminalResult::new(true, None)),
            _ => None,
        }
    }

    fn context_use(&self, event: &[u8]) -> Option<ContextUse> {
        match top_level_string_value(event, "type")?.as_str() {
            "turn.failed" => Some(ContextUse::unknown("codex-exec-json", "turn-failed")),
            "turn.completed" => {
                let Some(usage) = object_value(event, "usage") else {
                    let reason = if top_level_has_key(event, "usage") {
                        "usage-malformed"
                    } else {
                        "usage-absent"
                    };
                    return Some(ContextUse::unknown("codex-exec-json", reason));
                };
                if [
                    "input_tokens",
                    "cached_input_tokens",
                    "cache_write_input_tokens",
                    "output_tokens",
                    "reasoning_output_tokens",
                ]
                .iter()
                .any(|key| top_level_u64_value(usage, key).is_none())
                {
                    return Some(ContextUse::unknown("codex-exec-json", "usage-malformed"));
                }
                Some(ContextUse::unknown("codex-exec-json", "window-unreported"))
            }
            _ => None,
        }
    }

    fn rate_limit_rejection(&self, events: &[u8]) -> Option<RateLimitRejection> {
        // Only the final complete event speaks for this turn.
        let event: serde_json::Value = serde_json::from_slice(last_complete_line(events)?).ok()?;
        if event["type"] != "turn.failed" {
            return None;
        }
        let message = event["error"]["message"].as_str()?;
        if !message.starts_with("You’ve hit your usage limit.")
            && !message.starts_with("You've hit your usage limit.")
        {
            return None;
        }
        let state = RateLimitState::new("rejected".to_owned(), None, None, None);
        let rejection = RateLimitRejection::from_state(state)?;
        let Some((prefix, hint)) = message.rsplit_once("ry again at ") else {
            return Some(rejection);
        };
        if !prefix.ends_with(['t', 'T']) {
            return Some(rejection);
        }
        Some(rejection.with_reset_hint(hint.strip_suffix('.').unwrap_or(hint)))
    }

    fn rate_limit_state(&self, _events: &[u8]) -> Option<RateLimitState> {
        None
    }

    fn retryable_capacity(&self, events: &[u8]) -> bool {
        events.split(|byte| *byte == b'\n').any(|line| {
            let Some(strings) = json_strings(line) else {
                return false;
            };
            if !contains_pair(&strings, "type", "error")
                && !contains_pair(&strings, "type", "turn.failed")
            {
                return false;
            }
            value_after_key(&strings, "message").is_some_and(|message| {
                let lower = message.to_ascii_lowercase();
                lower.contains("model") && lower.contains("at capacity")
            })
        })
    }

    fn config_dir(&self) -> Option<PathBuf> {
        if self.boxed_runtime() {
            return std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(|home| PathBuf::from(home).join(".codex"));
        }
        std::env::var_os("CODEX_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    fn charter_path(&self) -> Option<PathBuf> {
        self.config_dir().map(|home| home.join("AGENTS.md"))
    }

    fn charter_override_path(&self) -> Option<PathBuf> {
        self.config_dir()
            .map(|home| home.join("AGENTS.override.md"))
    }

    fn backend_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn lock_file(&self) -> &'static str {
        // The monitors that share the re-export are closed on Windows.
        #[cfg(windows)]
        return superloop_cli_common::bound_roots::CODEX_LOCK_FILE;
        #[cfg(unix)]
        crate::driver::monitor_lock::CODEX_LOCK_FILE
    }

    fn configure_pure(&self, _config: &mut Config, _run_dir: &Path) -> Result<(), Option<String>> {
        Err(None)
    }
}

/// Parse a Codex lane invocation and validate any durable resume boundary.
///
/// # Errors
///
/// Returns a classed usage error for invalid arguments or resume state.
pub fn parse_args<I, A>(arguments: I) -> Result<Config, UsageError>
where
    I: IntoIterator<Item = A>,
    A: Into<OsString>,
{
    let mut config = lane_lifecycle::parse_args(arguments)?;
    lane_lifecycle::validate_resume(&CodexBackend, &mut config)?;
    Ok(config)
}

/// Execute one Codex lane step and settle its durable marker.
#[must_use]
pub fn execute(config: &Config, prompt: &[u8]) -> LaneResult {
    lane_lifecycle::execute(&CodexBackend, config, prompt)
}

fn catalogue_error(reason: &str) -> (&'static str, String) {
    ("model-catalogue", reason.to_owned())
}

fn series_version(slug: &str, family: &str) -> Option<(u64, u64)> {
    let (version, name) = slug.strip_prefix("gpt-")?.split_once('-')?;
    if name != family {
        return None;
    }
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    if !major
        .bytes()
        .chain(minor.bytes())
        .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[derive(serde::Deserialize)]
struct Catalogue {
    fetched_at: String,
    client_version: String,
    models: Vec<CatalogueRow>,
}

#[derive(serde::Deserialize)]
struct CatalogueRow {
    slug: String,
    visibility: String,
}

pub(crate) fn resolve_series(
    home: &Path,
    family: &str,
) -> Result<lane_lifecycle::ResolvedSeries, (&'static str, String)> {
    let cache = read_catalogue(home)?;
    choose_series(cache, family)
}

/// Open one file of the client's home for reading, never through a link in its place and
/// without waiting for a writer.
#[cfg(unix)]
fn open_home_file(home: &Path, name: &str) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    File::options()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(home.join(name))
        .map_err(|error| error.to_string())
}

/// Open one file of the client's home for reading, below its held folder. The descent
/// refuses a link in every component and any object but a file.
#[cfg(windows)]
fn open_home_file(home: &Path, name: &str) -> Result<File, String> {
    use superloop_cli_common::platform::dir::{Access, Dir};

    Dir::open_root_with(home, Access::Traverse)
        .and_then(|held| held.open_file(Path::new(name), Access::Read))
        .map_err(|error| crate::host_refusal::detail(&error))
}

fn read_catalogue(home: &Path) -> Result<Catalogue, (&'static str, String)> {
    const LIMIT: u64 = 4 * 1024 * 1024;
    const CATALOGUE: &str = "models_cache.json";
    let path = home.join(CATALOGUE);
    let refusal = |reason: &str| catalogue_error(&format!("{}: {reason}", path.display()));
    let file = open_home_file(home, CATALOGUE).map_err(|error| refusal(&error))?;
    let metadata = file
        .metadata()
        .map_err(|error| refusal(&error.to_string()))?;
    if !metadata.is_file() {
        return Err(refusal("not a regular file"));
    }
    if metadata.len() > LIMIT {
        return Err(refusal("file exceeds 4 MiB"));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT)
        .read_to_end(&mut bytes)
        .map_err(|error| refusal(&error.to_string()))?;
    let cache: Catalogue =
        serde_json::from_slice(&bytes).map_err(|error| refusal(&error.to_string()))?;
    if lane_lifecycle::parse_utc_instant(&cache.fetched_at).is_none() {
        return Err(refusal("invalid UTC fetched_at"));
    }
    Ok(cache)
}

fn choose_series(
    cache: Catalogue,
    family: &str,
) -> Result<lane_lifecycle::ResolvedSeries, (&'static str, String)> {
    let mut best = None;
    let mut tied = false;
    for row in cache.models {
        if row.visibility != "list" {
            continue;
        }
        let Some(version) = series_version(&row.slug, family) else {
            continue;
        };
        match best.as_ref().map(|(prior, _)| version.cmp(prior)) {
            Some(std::cmp::Ordering::Less) => (),
            Some(std::cmp::Ordering::Equal) => tied = true,
            _ => {
                best = Some((version, row.slug));
                tied = false;
            }
        }
    }
    let (_, model) = best.filter(|_| !tied).ok_or_else(|| {
        (
            "model-series-unresolved",
            if tied {
                format!("series:{family} has a tie at the newest version in the catalogue fetched at {}", cache.fetched_at)
            } else {
                format!("no match for series:{family} in the catalogue fetched at {}", cache.fetched_at)
            },
        )
    })?;
    Ok(lane_lifecycle::ResolvedSeries {
        model,
        catalogue: serde_json::json!({"fetched_at":cache.fetched_at,"client_version":cache.client_version}),
    })
}

const READING: &str = "codex-reading.json";

#[derive(Default, serde::Deserialize, serde::Serialize)]
pub(crate) struct Reading {
    windows: Vec<Allowance>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Allowance {
    window_minutes: u64,
    used_percent: f64,
    observed_at: String,
    resets_at: u64,
}

impl Reading {
    fn newest(&self) -> Option<&str> {
        self.windows
            .iter()
            .map(|row| row.observed_at.as_str())
            .max()
    }
}

fn publish_newer(home: &Path, reading: &Reading, bytes: &[u8]) {
    if reading.newest().is_some() && reading.newest() > snapshot(home).newest() {
        let _home = lane_lifecycle::write_observation(&home.join(READING), bytes);
    }
}

/// Whether an open file is the caller's own private snapshot: a regular file of one name
/// and bounded size, by its owner, mode and link count.
#[cfg(unix)]
fn private_snapshot(file: &File) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    file.metadata().is_ok_and(|meta| {
        meta.is_file()
            && meta.uid() == nix::unistd::Uid::effective().as_raw()
            && meta.mode() & 0o777 == 0o600
            && meta.nlink() == 1
            && meta.len() <= 65536
    })
}

/// Whether an open file is the caller's own private snapshot: a regular file of one name
/// and bounded size, whose complete access rule is the owner's alone.
#[cfg(windows)]
fn private_snapshot(file: &File) -> bool {
    use std::os::windows::io::AsHandle as _;

    use superloop_cli_common::platform::{access::verify_exact, dir::link_count};

    file.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() <= 65536)
        && crate::pinned::private_policy(caller(), 0o600)
            .is_ok_and(|policy| verify_exact(file.as_handle(), &policy).is_ok())
        && link_count(file.as_handle()).is_ok_and(|names| names == 1)
}

fn snapshot(home: &Path) -> Reading {
    let Ok(file) = open_home_file(home, READING) else {
        return Reading::default();
    };
    if !private_snapshot(&file) {
        return Reading::default();
    }
    let mut reading: Reading = serde_json::from_reader(file.take(65536)).unwrap_or_default();
    let now = current_stamp();
    reading
        .windows
        .retain(|row| valid_stamp(&row.observed_at) && row.observed_at <= now);
    reading
}

const fn window_name(minutes: u64) -> Option<&'static str> {
    match minutes {
        10080 => Some("seven_day"),
        300 => Some("five_hour"),
        _ => None,
    }
}

pub(crate) fn allowance_table(home: &Path, name: &str) -> String {
    use std::fmt::Write as _;

    let reading = snapshot(home);
    let mut table = String::new();
    let width = name.len().max(4);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let _header = writeln!(
        table,
        "{:width$}  member  {:18}  {:9}  {:24}  resets UTC",
        "loop", "window", "used", "observed UTC"
    );
    let mut lengths = vec![10080, 300];
    lengths.extend(
        reading
            .windows
            .iter()
            .map(|row| row.window_minutes)
            .filter(|length| window_name(*length).is_none()),
    );
    for minutes in lengths {
        let label =
            window_name(minutes).map_or_else(|| format!("unknown ({minutes} min)"), str::to_owned);
        let _prefix = write!(table, "{name:width$}  active  {label:18}  ");
        if let Some(row) = reading.windows.iter().find(|row| {
            row.window_minutes == minutes
                && valid_stamp(&row.observed_at)
                && (0.0..=100.0).contains(&row.used_percent)
                && row.resets_at <= 253_402_300_799
        }) {
            let _values = writeln!(
                table,
                "{:9}  {}  {}{}",
                format!("{}%", row.used_percent),
                row.observed_at,
                lane_lifecycle::iso8601_utc(row.resets_at),
                if row.resets_at <= now {
                    " (expired)"
                } else {
                    ""
                }
            );
        } else {
            table.push_str("unknown    unknown                   unknown\n");
        }
    }
    table
}

fn current_stamp() -> String {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut stamp = lane_lifecycle::iso8601_utc(elapsed.as_secs());
    stamp.pop();
    format!("{stamp}.{:03}Z", elapsed.subsec_millis())
}

fn valid_stamp(stamp: &str) -> bool {
    stamp.len() == 24
        && stamp
            .bytes()
            .zip(b"0000-00-00T00:00:00.000Z")
            .all(|(byte, expected)| {
                if *expected == b'0' {
                    byte.is_ascii_digit()
                } else {
                    byte == *expected
                }
            })
}

/// Fill the buffer from a position of the file, or fail at its end.
#[cfg(unix)]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

/// Fill the buffer from a position of the file, or fail at its end. One read of this host
/// may return less than it was asked for, and it moves the file's own position.
#[cfg(windows)]
fn read_exact_at(file: &File, mut buffer: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::io::ErrorKind;
    use std::os::windows::fs::FileExt as _;

    while !buffer.is_empty() {
        match file.seek_read(buffer, offset) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                buffer = &mut buffer[count..];
                offset += count as u64;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn last_turn(file: &File, start: u64) -> Option<Reading> {
    use std::fmt::Write as _;

    let now = current_stamp();
    let mut lower = lane_lifecycle::iso8601_utc(start / 1000);
    lower.pop();
    write!(lower, ".{:03}Z", start % 1000).ok()?;
    let mut end = file.metadata().ok()?.len();
    let mut pending = Vec::new();
    let mut turn = None;
    let mut reading = Reading::default();
    let mut block = vec![0; 65536];
    'scan: for _ in 0..16 {
        let size = usize::try_from(end.min(65536)).ok()?;
        end -= size as u64;
        read_exact_at(file, &mut block[..size], end).ok()?;
        for &byte in block[..size].iter().rev() {
            if byte != b'\n' {
                pending.push(byte);
                continue;
            }
            if pending.is_empty() {
                continue;
            }
            pending.reverse();
            let event: serde_json::Value = serde_json::from_slice(&pending).ok()?;
            pending.clear();
            let stamp = event["timestamp"].as_str()?;
            if stamp < lower.as_str() && valid_stamp(stamp) {
                break 'scan;
            }
            if !valid_stamp(stamp) || stamp > now.as_str() {
                return None;
            }
            if event["type"] != "event_msg" {
                continue;
            }
            let payload = &event["payload"];
            match payload["type"].as_str()? {
                "task_complete" if turn.is_none() && reading.windows.is_empty() => {
                    turn = Some(payload["turn_id"].as_str()?.to_owned());
                }
                "task_complete" => return None,
                "task_started" => {
                    let id = payload["turn_id"].as_str()?;
                    return turn
                        .as_deref()
                        .is_none_or(|last| last == id)
                        .then_some(reading);
                }
                "token_count" => {
                    let limits = &payload["rate_limits"];
                    if limits["limit_id"] != "codex"
                        || limits.get("limit_name") != Some(&serde_json::Value::Null)
                    {
                        continue;
                    }
                    for slot in ["primary", "secondary"] {
                        let window = &payload["rate_limits"][slot];
                        if let (Some(minutes), Some(used), Some(reset)) = (
                            window["window_minutes"].as_u64(),
                            window["used_percent"].as_f64(),
                            window["resets_at"].as_u64(),
                        ) && minutes > 0
                            && (0.0..=100.0).contains(&used)
                            && reset <= 253_402_300_799
                            && !reading
                                .windows
                                .iter()
                                .any(|row| row.window_minutes == minutes)
                        {
                            reading.windows.push(Allowance {
                                window_minutes: minutes,
                                used_percent: used,
                                observed_at: stamp.to_owned(),
                                resets_at: reset,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if end == 0 {
            break;
        }
    }
    Some(reading)
}

#[cfg(test)]
mod tests {
    use super::{Backend as _, CodexBackend, runtime_command, runtime_environment};

    /// ´test:unit:boxed-command-keeps-every-planned-argument-and-refuses-broken-records´
    #[test]
    fn boxed_command_keeps_every_planned_argument_and_refuses_broken_records() {
        let command =
            runtime_command(b"/usr/bin/podman\0run\0--network=none\0image\0codex\0exec\0-\0")
                .expect("argv");
        assert_eq!(command.get_program(), "/usr/bin/podman");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["run", "--network=none", "image", "codex", "exec", "-"]
        );
        for invalid in [
            b"".as_slice(),
            b"podman",
            b"podman\0\0",
            b"podman\0bad\xff\0",
        ] {
            assert!(runtime_command(invalid).is_err());
        }
    }

    /// ´test:unit:boxed-runtime-uses-one-pinned-container-environment´
    #[test]
    fn boxed_runtime_uses_one_pinned_container_environment() {
        let values = runtime_environment(
            b"HOME=/home/owner\0PATH=/usr/bin:/bin\0XDG_RUNTIME_DIR=/run/user/1000\0",
        )
        .expect("container environment");
        assert_eq!(values[0], ("HOME".into(), "/home/owner".into()));
        assert_eq!(
            values[2],
            ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into())
        );
        for invalid in [
            b"".as_slice(),
            b"HOME=/home/owner",
            b"PATH=/usr/bin\0",
            b"HOME=/home/owner\0HOME=/elsewhere\0",
            b"bad-key=value\0HOME=/home/owner\0",
        ] {
            assert!(runtime_environment(invalid).is_err());
        }
    }

    /// ´test:unit:only-a-model-capacity-error-is-retryable´
    #[test]
    fn only_a_model_capacity_error_is_retryable() {
        let backend = CodexBackend;
        assert!(backend.retryable_capacity(
            b"{\"type\":\"error\",\"message\":\"The selected model is at capacity\"}\n"
        ));
        assert!(backend.retryable_capacity(
            b"{\"type\":\"turn.failed\",\"error\":{\"message\":\"Model is at capacity\"}}\n"
        ));
        assert!(
            !backend
                .retryable_capacity(b"{\"type\":\"error\",\"message\":\"model access denied\"}\n")
        );
        assert!(!backend.retryable_capacity(
            b"{\"type\":\"item.completed\",\"message\":\"model is at capacity\"}\n"
        ));
    }

    /// The line every completed turn in the captured transcripts ends on.
    const TURN_COMPLETED: &str = r#"{"type":"turn.completed","usage":{"input_tokens":17338944,"cached_input_tokens":17018496,"cache_write_input_tokens":0,"output_tokens":65375,"reasoning_output_tokens":26970}}"#;

    /// The line a turn the provider ended carries instead.
    const TURN_FAILED: &str =
        r#"{"type":"turn.failed","error":{"message":"You've hit your usage limit."}}"#;

    /// ´test:unit:codex-exec-usage-never-claims-a-context-window´
    #[test]
    fn codex_exec_usage_never_claims_a_context_window() {
        let backend = CodexBackend;
        for (event, reason) in [
            (TURN_COMPLETED, "window-unreported"),
            (r#"{"type":"turn.completed"}"#, "usage-absent"),
            (
                r#"{"type":"turn.completed","note":"usage"}"#,
                "usage-absent",
            ),
            (
                r#"{"type":"turn.completed","nested":{"usage":4}}"#,
                "usage-absent",
            ),
            (
                r#"{"type":"turn.completed","usage":{"input_tokens":"bad"}}"#,
                "usage-malformed",
            ),
            (TURN_FAILED, "turn-failed"),
        ] {
            let state = backend.context_use(event.as_bytes()).expect("turn state");
            assert_eq!(state.reason, reason);
            assert_eq!(state.source, "codex-exec-json");
            assert_eq!(state.used, None);
            assert_eq!(state.window, None);
            assert_eq!(state.fraction(), None);
        }
        assert_eq!(backend.context_use(br#"{"type":"turn.started"}"#), None);
    }

    /// ´test:unit:the-codex-turn-event-carries-the-terminal-result´
    #[test]
    fn the_codex_turn_event_carries_the_terminal_result() {
        let message =
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"final answer"}}"#;
        let completed = format!("{message}\n{TURN_COMPLETED}\n");
        let failed = format!("{message}\n{TURN_FAILED}\n");

        let terminal = CodexBackend
            .terminal_result(completed.as_bytes())
            .expect("terminal result");
        assert!(!terminal.is_error());
        assert_eq!(terminal.duration_ms(), None);
        assert_eq!(
            CodexBackend.last_message(completed.as_bytes()),
            Some(b"final answer".to_vec())
        );

        let terminal = CodexBackend
            .terminal_result(failed.as_bytes())
            .expect("terminal result");
        assert!(terminal.is_error());
        assert_eq!(terminal.duration_ms(), None);
    }

    /// ´test:unit:usage-stop-requires-the-final-failed-turn´
    #[test]
    fn usage_stop_requires_the_final_failed_turn() {
        let failed = |message: &str| {
            serde_json::json!({"type":"turn.failed","error":{"message":message}}).to_string() + "\n"
        };
        let stop = failed("You've hit your usage limit. Try again at 9:58 PM.");
        assert!(CodexBackend.rate_limit_rejection(stop.as_bytes()).is_some());
        for events in [
            failed("You've hit your usage limit for MODEL."),
            failed("429 after retries"),
            format!("{stop}{{\"type\":\"turn.completed\"}}\n"),
            format!("{stop}{{\"type\":\"item.completed\"}}\n"),
            serde_json::json!({"type":"error","message":"You’ve hit your usage limit."})
                .to_string()
                + "\n",
            serde_json::json!({"type":"item.completed","item":{"text":stop}}).to_string() + "\n",
        ] {
            assert!(
                CodexBackend
                    .rate_limit_rejection(events.as_bytes())
                    .is_none()
            );
        }
    }

    /// ´test:unit:only-the-last-turn-supplies-windows´
    #[test]
    fn only_the_last_turn_supplies_windows() {
        use std::io::{Seek as _, SeekFrom, Write as _};

        let mut file = tempfile::tempfile().expect("record");
        file.seek(SeekFrom::Start(144 * 1024 * 1024)).expect("size");
        writeln!(file).expect("prior boundary");
        let mut event = |kind: &str, windows: serde_json::Value| {
            let line = serde_json::json!({
                "timestamp":"2026-12-24T16:05:02.173Z", "type":"event_msg",
                "payload":{"type":kind,"turn_id":"turn","rate_limits":windows}
            });
            writeln!(file, "{line}").expect("event");
        };
        event("task_started", serde_json::Value::Null);
        event(
            "item",
            serde_json::Value::String("x".repeat(2 * 1024 * 1024)),
        );
        event(
            "token_count",
            serde_json::json!({"limit_id":"codex","limit_name":null,"secondary":{"window_minutes":10080,"used_percent":100.0,"resets_at":1_798_322_334}}),
        );
        event(
            "token_count",
            serde_json::json!({"limit_id":"codex","primary":{"window_minutes":10080,"used_percent":1.0,"resets_at":1_798_322_334}}),
        );
        for (id, name) in [("premium", None), ("codex", Some("model"))] {
            event(
                "token_count",
                serde_json::json!({"limit_id":id,"limit_name":name,"primary":{"window_minutes":10080,"used_percent":10.0,"resets_at":1_798_322_334}}),
            );
        }
        event("token_count", serde_json::Value::Null);
        event("task_complete", serde_json::Value::Null);
        let length = file.metadata().expect("size").len();
        let start = std::time::Instant::now();
        let reading = super::last_turn(&file, 0).expect("turn");
        assert_eq!(
            reading.windows.len(),
            1,
            "144 MiB tail {:?}",
            start.elapsed()
        );
        file.set_len(length - 1).expect("remove newline");
        let mut tail = vec![0; 1024];
        super::read_exact_at(&file, &mut tail, length - 1025).expect("tail");
        let last = tail
            .iter()
            .rposition(|byte| *byte == b'\n')
            .expect("boundary");
        file.set_len(length - 1024 + last as u64).expect("kill");
        assert_eq!(super::last_turn(&file, 0).expect("open").windows.len(), 1);
        let home = tempfile::tempdir().expect("home");
        let table = super::allowance_table(home.path(), "alpha");
        assert!(table.contains("seven_day           unknown"));
        lane_lifecycle::write_observation(
            &home.path().join(super::READING),
            &serde_json::to_vec(&reading).expect("snapshot"),
        )
        .expect("publish");
        assert!(super::allowance_table(home.path(), "alpha").contains("seven_day           100%"));
        let snapshot = serde_json::to_vec(&reading).expect("bytes");
        super::publish_newer(&home.path().join(super::READING), &reading, &snapshot);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| super::publish_newer(home.path(), &reading, &snapshot));
            }
        });
        assert_eq!(super::snapshot(home.path()).windows.len(), 1);
        let future = String::from_utf8(snapshot)
            .expect("json")
            .replace("2026-", "9999-");
        let path = home.path().join(super::READING);
        lane_lifecycle::write_observation(&path, future.as_bytes()).expect("future");
        assert!(super::snapshot(home.path()).windows.is_empty());
        let record = tempfile::tempfile().expect("future record");
        let mut bytes = vec![0; 4096];
        super::read_exact_at(
            &file,
            &mut bytes,
            file.metadata().expect("length").len() - 4096,
        )
        .expect("events");
        let text = String::from_utf8_lossy(&bytes).replace("2026-", "9999-");
        writeln!(&record, "{text}").expect("future events");
        assert!(super::last_turn(&record, 0).is_none());
        assert!(
            super::last_turn(&file, 1_798_128_302_174)
                .expect("old")
                .windows
                .is_empty()
        );
    }

    /// ´test:unit:an-unfinished-codex-region-has-no-terminal-result´
    #[test]
    fn an_unfinished_codex_region_has_no_terminal_result() {
        let events = include_bytes!(
            "../../../tests/driver_codex/fixtures/expected/normal-completion.events"
        );
        let interrupted = format!(
            "{TURN_COMPLETED}\n{{\"type\":\"item.started\",\"item\":{{\"type\":\"agent_message\"}}}}\n"
        );

        assert_eq!(
            CodexBackend.last_message(events),
            Some(b"final answer".to_vec())
        );
        assert_eq!(CodexBackend.terminal_result(events), None);
        assert_eq!(CodexBackend.terminal_result(interrupted.as_bytes()), None);
        assert_eq!(CodexBackend.terminal_result(b""), None);
    }

    /// ´test:unit:windows-codex-home-files-are-read-without-links-and-by-their-rule´
    #[cfg(windows)]
    #[test]
    fn windows_codex_home_files_are_read_without_links_and_by_their_rule() {
        use crate::pinned::fixtures::{file, folder, junction, private, shared};

        let fixture = tempfile::tempdir().expect("home");
        let home = fixture.path();
        let refused = |part: &str| {
            let (kind, detail) = super::read_catalogue(home)
                .err()
                .expect("refused catalogue");
            assert_eq!(kind, "model-catalogue");
            assert!(detail.contains(part), "{detail}");
        };
        refused("no object has this name");
        let cache = home.join("models_cache.json");
        std::fs::create_dir(&cache).expect("folder in place of the catalogue");
        refused("or the reverse");
        std::fs::remove_dir(&cache).expect("removed folder");
        junction(&cache, &folder(home, "elsewhere", &private()));
        refused("is a link");
        std::fs::remove_dir(&cache).expect("removed link");
        let large = std::fs::File::create(&cache).expect("large catalogue");
        large.set_len(4 * 1024 * 1024 + 1).expect("size");
        refused("file exceeds 4 MiB");

        let row = serde_json::json!({"windows":[{"window_minutes":300,"used_percent":1.0,
            "observed_at":"2024-01-01T00:00:00.000Z","resets_at":1}]});
        let bytes = row.to_string();
        let windows = || super::snapshot(home).windows.len();
        let path = file(home, super::READING, &private(), bytes.as_bytes());
        assert_eq!(windows(), 1);
        let second = home.join("second");
        std::fs::hard_link(&path, &second).expect("second name");
        assert_eq!(windows(), 0);
        std::fs::remove_file(&second).expect("one name");
        assert_eq!(windows(), 1);
        std::fs::write(&path, format!("{bytes}{}", " ".repeat(65536))).expect("large snapshot");
        assert_eq!(windows(), 0);
        std::fs::remove_file(&path).expect("removed snapshot");
        file(home, super::READING, &shared(), bytes.as_bytes());
        assert_eq!(windows(), 0);
    }

    /// ´test:unit:windows-codex-program-is-a-native-executable´
    #[cfg(windows)]
    #[test]
    fn windows_codex_program_is_a_native_executable() {
        use std::path::Path;

        for native in [r"C:\Werkzeuge für Codex\codex.exe", r"C:\tools\CODEX.EXE"] {
            assert_eq!(super::program_refusal(Path::new(native)), None);
        }
        for other in [
            "codex.cmd",
            "codex.bat",
            "codex.ps1",
            "codex",
            "codex.exe.cmd",
        ] {
            let program = Path::new(r"C:\npm").join(other);
            let refusal = super::program_refusal(&program).expect("refused program");
            assert!(refusal.starts_with("host-unsupported: "), "{refusal}");
            assert!(refusal.contains(other), "{refusal}");
        }
    }

    /// ´test:unit:windows-bound-root-names-are-never-replaced´
    #[cfg(windows)]
    #[test]
    fn windows_bound_root_names_are_never_replaced() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt as _;
        use std::path::Path;

        assert_eq!(
            super::root_text(Path::new(r"C:\Läufe eins")).as_deref(),
            Ok(r"C:\Läufe eins")
        );
        let unpaired = OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800]);
        let refusal = super::root_text(Path::new(&unpaired)).expect_err("unpaired surrogate");
        assert!(refusal.starts_with("name-not-representable: "), "{refusal}");
    }
}

mod entry;

pub(super) use entry::main as command;
