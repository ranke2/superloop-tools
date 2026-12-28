//! Durable model selection and step evidence.

use super::{
    Backend, Config, EVENT_START_FILE, LaneResult, MAX_RUN_REPORT_BYTES, Verdict, annotate_refusal,
    annotate_session_load_reserved, atomic_write, backend_settings_record, current_step_name,
    diagnostic_line, execution_settings, open_regular_leaf, report_bytes, report_lane,
    session_load_state, session_load_suffix, step_events, valid_token,
};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::Path;

/// Source of a step's selected model.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ModelSource {
    /// Host argument recorded before spawn.
    Driver,
    /// Host client initialization event.
    Client,
    /// Protected entry supplies its own selection.
    Boxed,
}

pub const MODEL_SELECTION_FILE: &str = "model-selection.json";
const MAX_MODEL_SELECTION_BYTES: usize = 1_048_576;

#[derive(Debug, PartialEq, Eq)]
pub struct ModelSelection {
    pub model: String,
    pub requested: Option<String>,
    basis: String,
    pub catalogue: Option<serde_json::Value>,
    pub changed_from: Option<String>,
    pub changed_step: Option<String>,
}

impl ModelSelection {
    pub fn read(run_dir: &Path) -> io::Result<Option<Self>> {
        let file = match open_regular_leaf(&run_dir.join(MODEL_SELECTION_FILE)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("model selection is not a regular file"));
        }
        let mut bytes = Vec::new();
        file.take((MAX_MODEL_SELECTION_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_MODEL_SELECTION_BYTES {
            return Err(io::Error::other(
                "model selection exceeds observation bound",
            ));
        }
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        let invalid = || io::Error::other("invalid model selection record");
        let required = |key: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(invalid)
        };
        let optional = |key: &str| match value.get(key) {
            Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(text)) => Ok(Some(text.clone())),
            _ => Err(invalid()),
        };
        let model = required("model")?;
        if model.is_empty() {
            return Err(invalid());
        }
        let requested = optional("requested")?;
        let basis = required("basis")?;
        if !matches!(basis.as_str(), "driver" | "caller-adopted" | "client-init")
            || !matches!(
                value.get("catalogue"),
                Some(serde_json::Value::Null | serde_json::Value::Object(_))
            )
        {
            return Err(invalid());
        }
        if let Some(serde_json::Value::Object(catalogue)) = value.get("catalogue")
            && (["fetched_at", "client_version", "step"].iter().any(|key| {
                !catalogue
                    .get(*key)
                    .is_some_and(serde_json::Value::is_string)
            }) || !requested
                .as_deref()
                .is_some_and(|request| request.starts_with("series:")))
        {
            return Err(invalid());
        }
        let changed_from = if value.get("changed_from").is_some() {
            optional("changed_from")?
        } else {
            None
        };
        let changed_step = if value.get("changed_step").is_some() {
            optional("changed_step")?
        } else {
            None
        };
        if (changed_from.is_some() && changed_step.is_none())
            || changed_step
                .as_deref()
                .is_some_and(|step| !valid_token(step))
        {
            return Err(invalid());
        }
        Ok(Some(Self {
            model,
            requested,
            basis,
            catalogue: value["catalogue"]
                .as_object()
                .map(|_| value["catalogue"].clone()),
            changed_from,
            changed_step,
        }))
    }

    pub fn write(&self, run_dir: &Path) -> io::Result<()> {
        let record = serde_json::json!({
            "model": self.model, "requested": self.requested, "basis": self.basis,
            "catalogue": self.catalogue, "changed_from": self.changed_from, "changed_step": self.changed_step,
        });
        let bytes = record.to_string();
        if bytes.len() > MAX_MODEL_SELECTION_BYTES {
            return Err(io::Error::other(
                "model selection exceeds observation bound",
            ));
        }
        atomic_write(&run_dir.join(MODEL_SELECTION_FILE), bytes.as_bytes())
    }

    pub fn pending_change(&self, run_dir: &Path) -> bool {
        self.changed_step.as_deref().is_some_and(|step| {
            report_lane(run_dir).as_deref() != Some(step)
                && !run_dir
                    .join("steps")
                    .join(step)
                    .join("run-report.txt")
                    .is_file()
        })
    }
}

/// Literal and cache evidence captured before allocation.
pub struct ResolvedSeries {
    /// Winning listed slug.
    pub model: String,
    /// Catalogue metadata from the same read.
    pub catalogue: serde_json::Value,
}

pub enum Selector<'a> {
    Literal(&'a str),
    Change(&'a str),
    Series {
        request: &'a str,
        resolved: Option<ResolvedSeries>,
    },
}

impl<'a> Selector<'a> {
    const fn value(&self) -> &'a str {
        match self {
            Self::Literal(model) | Self::Change(model) => model,
            Self::Series { request, .. } => request,
        }
    }

    const fn replacement(&self) -> Option<&'a str> {
        match self {
            Self::Change(model) => Some(*model),
            _ => None,
        }
    }
}

pub fn validate_model_selector<'a>(
    config: &'a Config,
    source: ModelSource,
    backend: &dyn Backend,
) -> Result<Option<Selector<'a>>, (&'static str, String)> {
    let invalid = || {
        (
            "model-selector-invalid",
            "invalid model selector".to_owned(),
        )
    };
    let request = config
        .model
        .as_ref()
        .map(|model| model.to_str().ok_or_else(invalid))
        .transpose()?;
    let change = request.and_then(|model| model.strip_prefix("change:"));
    if let Some(family) = request.and_then(|model| model.strip_prefix("series:")) {
        if source != ModelSource::Driver {
            return Err((
                "model-selector-invalid",
                "use a native client alias or literal model".into(),
            ));
        }
        if family.is_empty()
            || !family
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(invalid());
        }
        return Ok(Some(Selector::Series {
            request: request.ok_or_else(invalid)?,
            resolved: if config.is_resume() {
                None
            } else {
                Some(backend.resolve_series(family)?)
            },
        }));
    }
    if change.is_some_and(|model| {
        model.is_empty() || model.starts_with("change:") || model.starts_with("series:")
    }) || (change.is_some() && (source == ModelSource::Boxed || !config.is_resume()))
    {
        return Err(invalid());
    }
    if source == ModelSource::Driver && !config.is_resume() && request.is_none() {
        return Err(("model-required", "select a model with -m MODEL".to_owned()));
    }
    Ok(change
        .map(Selector::Change)
        .or_else(|| request.map(Selector::Literal)))
}

pub fn select_host_model(
    config: &mut Config,
    run_dir: &Path,
    selector: Option<Selector<'_>>,
) -> Result<(), (&'static str, String)> {
    if !config.is_resume()
        && let Some(Selector::Series {
            request,
            resolved:
                Some(ResolvedSeries {
                    model,
                    mut catalogue,
                }),
        }) = selector
    {
        catalogue["step"] = serde_json::json!(config.name());
        ModelSelection {
            model: model.clone(),
            requested: Some(request.into()),
            basis: "driver".into(),
            catalogue: Some(catalogue),
            changed_from: None,
            changed_step: None,
        }
        .write(run_dir)
        .map_err(|error| {
            (
                "settings-evidence",
                format!(
                    "cannot write {}: {error}",
                    run_dir.join(MODEL_SELECTION_FILE).display()
                ),
            )
        })?;
        config.model = Some(model.into());
        return Ok(());
    }
    select_driver_model(config, run_dir, selector)
}

fn select_driver_model(
    config: &mut Config,
    run_dir: &Path,
    selector: Option<Selector<'_>>,
) -> Result<(), (&'static str, String)> {
    let change = matches!(selector, Some(Selector::Change(_)));
    let prior = match ModelSelection::read(run_dir) {
        Ok(record) => record,
        Err(_) if change => None,
        Err(error) => return Err(model_settings_error(run_dir, &error)),
    };
    if prior.is_none() && matches!(selector, Some(Selector::Series { .. })) {
        return Err((
            "model-required",
            "adopt a legacy Codex run with -m MODEL using a literal".into(),
        ));
    }
    select_model_from_prior(config, run_dir, prior, false, selector)
}

fn model_settings_error(run_dir: &Path, error: &io::Error) -> (&'static str, String) {
    (
        "settings-evidence",
        format!(
            "{}: {}; to select a model use -m change:MODEL",
            run_dir.join(MODEL_SELECTION_FILE).display(),
            error
        ),
    )
}

/// Preserve the selected argument and carry a pending replacement to settlement.
/// inv:superlooplane:recorded-model-selects-later-steps
fn select_model_from_prior(
    config: &mut Config,
    run_dir: &Path,
    prior: Option<ModelSelection>,
    adopted: bool,
    selector: Option<Selector<'_>>,
) -> Result<(), (&'static str, String)> {
    let required = || ("model-required", "select a model with -m MODEL".to_owned());
    let settings = |error: io::Error| {
        (
            "settings-evidence",
            format!(
                "cannot write {}: {error}",
                run_dir.join(MODEL_SELECTION_FILE).display()
            ),
        )
    };
    let (request, change) = match selector {
        Some(Selector::Change(model)) => (None, Some(model)),
        Some(other) => (Some(other.value()), None),
        None => (None, None),
    };
    let (mut selection, mut write) = if let Some(model) = change {
        if prior.as_ref().is_some_and(|record| record.model == model) {
            (prior.ok_or_else(required)?, adopted)
        } else {
            let mut record = ModelSelection {
                model: model.to_owned(),
                requested: Some(model.to_owned()),
                basis: "driver".to_owned(),
                catalogue: None,
                changed_from: prior.and_then(|record| {
                    if record.pending_change(run_dir) {
                        record.changed_from
                    } else {
                        Some(record.model)
                    }
                }),
                changed_step: Some(config.name.clone()),
            };
            if record.changed_from.as_deref() == Some(model) {
                record.changed_from = None;
                record.changed_step = None;
            }
            (record, true)
        }
    } else if let Some(record) = prior {
        if request.is_some_and(|model| {
            model != record.model && Some(model) != record.requested.as_deref()
        }) {
            let model = execution_settings::token(&record.model);
            return Err((
                "model-resume-mismatch",
                format!(
                    "this run is on {model}; omit -m or pass {model}; to change it use -m change:MODEL"
                ),
            ));
        }
        (record, adopted)
    } else {
        let model = request.ok_or_else(required)?.to_owned();
        let record = ModelSelection {
            requested: Some(model.clone()),
            model,
            basis: if config.is_resume() {
                "caller-adopted"
            } else {
                "driver"
            }
            .to_owned(),
            catalogue: None,
            changed_from: None,
            changed_step: None,
        };
        (record, true)
    };
    if selection.pending_change(run_dir) && selection.changed_step.as_deref() != Some(config.name())
    {
        selection.changed_step = Some(config.name.clone());
        write = true;
    }
    if write {
        selection.write(run_dir).map_err(settings)?;
    }
    config.model = Some(OsString::from(selection.model));
    Ok(())
}

fn observed_model(
    backend: &dyn Backend,
    events: &[u8],
    session: Option<&str>,
    latest: bool,
) -> io::Result<Option<String>> {
    let mut inits = events
        .split_inclusive(|byte| *byte == b'\n')
        .filter(|line| line.ends_with(b"\n"))
        .filter(|line| {
            line.windows(b"\"init\"".len())
                .any(|part| part == b"\"init\"")
        })
        .filter_map(|line| backend.client_model_init(line))
        .filter(|(thread, _)| session.is_none_or(|session| thread == session));
    let init = if latest { inits.last() } else { inits.next() };
    init.map(|(_, model)| {
        model
            .filter(|model| !model.is_empty())
            .ok_or_else(|| io::Error::other("client init model is absent, empty or not text"))
    })
    .transpose()
}

pub fn settle_client_model(
    backend: &dyn Backend,
    run_dir: &Path,
    events: &[u8],
    requested: Option<String>,
) -> io::Result<()> {
    if backend.model_source() == ModelSource::Client
        && ModelSelection::read(run_dir)?.is_none()
        && let Some(model) = observed_model(backend, events, None, false)?
    {
        ModelSelection {
            model,
            requested,
            basis: "client-init".into(),
            catalogue: None,
            changed_from: None,
            changed_step: None,
        }
        .write(run_dir)?;
    }
    Ok(())
}

pub fn recover_client_model(
    backend: &dyn Backend,
    run_dir: &Path,
    prior_name: &str,
) -> io::Result<()> {
    if backend.model_source() == ModelSource::Client
        && fs::read(run_dir.join(EVENT_START_FILE)).is_ok_and(|start| start == b"0\n")
        && ModelSelection::read(run_dir).is_ok_and(|record| record.is_none())
        && let Some(events) = step_events(run_dir, Some(backend))
    {
        let evidence = backend_settings_record(&run_dir.join("backend-settings.json"))?;
        let policy = &evidence["step_policy"];
        let requested = if policy["name"].as_str() == Some(prior_name) {
            policy["model_requested"].as_str().map(str::to_owned)
        } else {
            None
        };
        settle_client_model(backend, run_dir, &events, requested)?;
    }
    Ok(())
}

pub fn select_client_resume(
    backend: &dyn Backend,
    config: &mut Config,
    run_dir: &Path,
    selector: Option<Selector<'_>>,
) -> Result<(), (&'static str, String)> {
    let settings = |error: io::Error| model_settings_error(run_dir, &error);
    let requested = selector.as_ref().map(Selector::value);
    let change = selector.as_ref().and_then(Selector::replacement);
    let prior = match ModelSelection::read(run_dir) {
        Ok(Some(prior)) => {
            return select_model_from_prior(config, run_dir, Some(prior), false, selector);
        }
        Err(_) if change.is_some() => {
            return select_model_from_prior(config, run_dir, None, false, selector);
        }
        Err(error) => return Err(settings(error)),
        Ok(None) => {
            let events = fs::read(run_dir.join("events.jsonl")).map_err(settings)?;
            let model = match observed_model(backend, &events, config.session(), true) {
                Ok(Some(model)) => model,
                Ok(None) | Err(_) if change.is_some() => {
                    return select_model_from_prior(config, run_dir, None, false, selector);
                }
                Ok(None) => {
                    return Err(settings(io::Error::other(
                        "validated thread has no complete init model",
                    )));
                }
                Err(error) => return Err(settings(error)),
            };
            ModelSelection {
                model,
                requested: change.or(requested).map(str::to_owned),
                basis: "client-init".into(),
                catalogue: None,
                changed_from: None,
                changed_step: None,
            }
        }
    };
    select_model_from_prior(config, run_dir, Some(prior), true, selector)
}

pub fn model_record_notice(backend: &dyn Backend, run_dir: &Path, error: &io::Error) {
    let _ignored = writeln!(
        io::stderr().lock(),
        "{}: settings-evidence: model record not written at {}: {error}",
        backend.name(),
        run_dir.join(MODEL_SELECTION_FILE).display()
    );
}

#[derive(Default)]
pub struct ModelReport {
    pub fetched: Option<String>,
    pub model: Option<String>,
    pub requested: Option<String>,
    observed: Option<String>,
    pub changed_from: Option<String>,
}

impl ModelReport {
    pub fn read(
        backend: &dyn Backend,
        run_dir: &Path,
        name: &str,
        request: Option<&str>,
        events: Option<&[u8]>,
    ) -> Self {
        let evidence =
            backend_settings_record(&run_dir.join("backend-settings.json")).unwrap_or_default();
        let policy = &evidence["step_policy"];
        let saved = |key: &str| {
            if policy["name"].as_str() == Some(name) {
                policy[key].as_str()
            } else {
                None
            }
        };
        if backend.model_source() == ModelSource::Boxed {
            return Self {
                model: request.or_else(|| saved("model")).map(str::to_owned),
                ..Self::default()
            };
        }
        let record = ModelSelection::read(run_dir).ok().flatten();
        let observed =
            events.and_then(|events| observed_model(backend, events, None, false).ok().flatten());
        let changed_from = record
            .as_ref()
            .filter(|record| {
                record.changed_step.as_deref() == Some(name)
                    && current_step_name(run_dir).as_deref() == Some(name)
            })
            .map(|record| {
                record
                    .changed_from
                    .clone()
                    .unwrap_or_else(|| "unknown".into())
            });
        let requested = record.as_ref().map_or_else(
            || {
                request
                    .or_else(|| saved("model_requested"))
                    .map(str::to_owned)
            },
            |record| record.requested.clone(),
        );
        Self {
            fetched: record
                .as_ref()
                .and_then(|record| record.catalogue.as_ref())
                .filter(|catalogue| catalogue["step"] == name)
                .and_then(|catalogue| catalogue["fetched_at"].as_str())
                .map(str::to_owned),
            model: record.map(|record| record.model),
            requested,
            observed,
            changed_from,
        }
    }

    pub fn suffix(&self, base_len: usize) -> (String, bool) {
        let fields = [
            ("model", Some(self.model.as_deref().unwrap_or("unknown"))),
            (
                "model_requested",
                self.requested
                    .as_deref()
                    .filter(|value| Some(*value) != self.model.as_deref()),
            ),
            (
                "model_observed",
                self.observed
                    .as_deref()
                    .filter(|value| Some(*value) != self.model.as_deref()),
            ),
            ("model_catalogue_fetched_at", self.fetched.as_deref()),
            ("model_changed_from", self.changed_from.as_deref()),
        ];
        let minimum = fields
            .iter()
            .filter(|(_, value)| value.is_some())
            .map(|(key, _)| key.len() + 2 + "unknown".len())
            .sum::<usize>();
        let mut available = MAX_RUN_REPORT_BYTES.saturating_sub(base_len + minimum);
        let mut suffix = String::new();
        let mut shortened = false;
        for (key, value) in fields {
            let Some(value) = value else { continue };
            let encoded = execution_settings::token(value);
            let encoded = if encoded.len() <= "unknown".len() + available {
                available = available + "unknown".len() - encoded.len();
                encoded
            } else {
                shortened = true;
                "unknown".into()
            };
            let _ignored = write!(suffix, " {key}={encoded}");
        }
        (suffix, shortened)
    }
}

fn append_model_suffix(report: &mut Vec<u8>, suffix: &str) {
    if report.last() == Some(&b'\n') {
        report.pop();
    }
    report.extend_from_slice(suffix.as_bytes());
    report.push(b'\n');
}

fn report_model_notice(backend: &dyn Backend, run_dir: &Path) {
    let _ignored = writeln!(
        io::stderr().lock(),
        "{}: model name exceeds report bound; see {}/model-selection.json, events.jsonl and backend-settings.json",
        backend.name(),
        run_dir.display()
    );
}

pub fn annotate_run_model(
    report: &mut Vec<u8>,
    backend: &dyn Backend,
    run_text: &str,
    name: &str,
    request: Option<&str>,
    events: Option<&[u8]>,
) {
    if run_text == "unknown" {
        return;
    }
    let run_dir = Path::new(run_text);
    let model = ModelReport::read(backend, run_dir, name, request, events);
    let (suffix, shortened) = model.suffix(report.len());
    if shortened {
        report_model_notice(backend, run_dir);
    }
    append_model_suffix(report, &suffix);
}

pub fn with_run_model(
    mut result: LaneResult,
    backend: &dyn Backend,
    config: &Config,
    run_text: &str,
) -> LaneResult {
    annotate_run_model(
        &mut result.report,
        backend,
        run_text,
        config.name(),
        config.model().and_then(OsStr::to_str),
        None,
    );
    result
}

pub fn model_refusal(
    backend: &dyn Backend,
    config: &Config,
    run_text: &str,
    class: &str,
    detail: &str,
) -> LaneResult {
    let status = if class == "settings-evidence" { 1 } else { 2 };
    let mut report = report_bytes(
        config.name(),
        status,
        0,
        config.budget,
        Verdict::Failed,
        0,
        run_text,
    );
    if class != "settings-evidence" {
        annotate_refusal(&mut report, class);
    }
    annotate_run_model(
        &mut report,
        backend,
        run_text,
        config.name(),
        config.model().and_then(OsStr::to_str),
        None,
    );
    LaneResult {
        status,
        report,
        diagnostic: None,
        stderr_diagnostic: Some(diagnostic_line(backend.name(), class, detail)),
    }
}

pub fn annotate_model_and_session(
    report: &mut Vec<u8>,
    model: &ModelReport,
    session: Option<&serde_json::Value>,
    written: bool,
    refusal: Option<&str>,
    backend: &dyn Backend,
    run_dir: &Path,
) {
    let refusal_len = refusal.map_or(0, |token| " refusal=".len() + token.len());
    let session_min = session.map_or(0, |evidence| {
        let totals =
            ["plugins", "mcp_servers"].map(|field| evidence[field].as_array().map_or(0, Vec::len));
        session_load_suffix(
            session_load_state(evidence, written),
            &[Vec::new(), Vec::new()],
            totals,
        )
        .len()
    });
    let (suffix, shortened) = model.suffix(report.len() + refusal_len + session_min);
    if let Some(evidence) = session {
        annotate_session_load_reserved(report, evidence, written, refusal_len + suffix.len());
    }
    if let Some(token) = refusal {
        annotate_refusal(report, token);
    }
    if shortened {
        report_model_notice(backend, run_dir);
    }
    append_model_suffix(report, &suffix);
}

pub fn model_observation_notice(backend: &dyn Backend, run_dir: &Path, model: &ModelReport) {
    if let (Some(selected), Some(observed)) = (&model.model, &model.observed)
        && selected != observed
    {
        let _ignored = OpenOptions::new()
            .create(true)
            .append(true)
            .open(run_dir.join("stderr.txt"))
            .and_then(|mut file| {
                writeln!(
                    file,
                    "{}: observed model {} differs from selected model {}",
                    backend.name(),
                    execution_settings::token(observed),
                    execution_settings::token(selected)
                )
            });
    }
}

#[cfg(test)]
mod tests {
    use crate::parse_arguments;
    use crate::tests::{FreshRunFixture, outlasting_holds};
    use std::ffi::OsString;
    use std::fs;

    /// # Panics
    /// Panics if record publication or validation differs from the fixture.
    /// ´claim:lifecycle:driver-model-record-round-trip-and-refusal´
    /// ´test:unit:driver-model-record-round-trip-and-refusal´
    #[test]
    fn driver_model_record_round_trip_and_refusal() {
        let fixture = FreshRunFixture::new("model-record");
        let record = super::ModelSelection {
            model: "model-v2".into(),
            requested: Some("model-v2".into()),
            basis: "driver".into(),
            catalogue: None,
            changed_from: Some("model-v1".into()),
            changed_step: Some("second".into()),
        };
        assert_eq!(
            super::ModelSelection::read(&fixture.0).expect("absent record"),
            None
        );
        let mut config =
            parse_arguments(&["-t60", "-mchange:model-v1", "prompt"].map(OsString::from))
                .expect("replacement");
        config.session = Some("session".into());
        super::select_model_from_prior(
            &mut config,
            &fixture.0,
            Some(super::ModelSelection {
                model: "model-v2".into(),
                requested: None,
                basis: "driver".into(),
                catalogue: None,
                changed_from: Some("model-v1".into()),
                changed_step: Some("lost".into()),
            }),
            false,
            Some(super::Selector::Change("model-v1")),
        )
        .expect("cancel pending change");
        let restored = super::ModelSelection::read(&fixture.0)
            .expect("read replacement")
            .expect("replacement");
        assert_eq!(restored.model, "model-v1");
        assert_eq!(restored.changed_step, None);
        assert_eq!(restored.changed_from, None);
        outlasting_holds(|| record.write(&fixture.0)).expect("publish record");
        assert_eq!(
            super::ModelSelection::read(&fixture.0).expect("read record"),
            Some(record)
        );
        let path = fixture.0.join(super::MODEL_SELECTION_FILE);
        fs::write(&path, b"{\"model\":false}").expect("malformed record");
        assert!(super::ModelSelection::read(&fixture.0).is_err());
        fs::write(&path, vec![b' '; super::MAX_MODEL_SELECTION_BYTES + 1])
            .expect("oversized record");
        assert!(
            super::ModelSelection::read(&fixture.0)
                .expect_err("bounded read")
                .to_string()
                .contains("observation bound")
        );
    }

    /// # Panics
    /// Panics if a failed replacement changes the prior record or loses its refusal class.
    /// ´claim:lifecycle:failed-driver-model-replacement-keeps-record´
    /// ´test:unit:failed-driver-model-replacement-keeps-record´
    #[cfg(unix)]
    #[test]
    fn failed_driver_model_replacement_keeps_record() {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = FreshRunFixture::new("model-write-refusal");
        let mut config = parse_arguments(&["-t60", "-mfirst", "prompt"].map(OsString::from))
            .expect("fresh config");
        super::select_driver_model(
            &mut config,
            &fixture.0,
            Some(super::Selector::Literal("first")),
        )
        .expect("first selection");
        let prior = fs::read(fixture.0.join(super::MODEL_SELECTION_FILE)).expect("prior record");
        config.session = Some("session".into());
        config.model = Some("change:second".into());
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o500)).expect("deny write");
        let result = super::select_driver_model(
            &mut config,
            &fixture.0,
            Some(super::Selector::Change("second")),
        );
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).expect("restore write");
        assert_eq!(
            result.as_ref().expect_err("replacement refuses").0,
            "settings-evidence"
        );
        let detail = result.expect_err("write failure").1;
        assert!(detail.contains("cannot write") && !detail.contains("change:"));
        assert_eq!(
            fs::read(fixture.0.join(super::MODEL_SELECTION_FILE)).expect("retained record"),
            prior
        );
    }

    /// A holder that excludes deletion makes the replacement fail here.
    /// # Panics
    /// Panics if a failed replacement changes the prior record or loses its refusal class.
    /// ´claim:lifecycle:a-held-windows-model-record-is-kept-and-refused-by-class´
    /// ´test:unit:a-held-windows-model-record-is-kept-and-refused-by-class´
    #[cfg(windows)]
    #[test]
    fn a_held_windows_model_record_is_kept_and_refused_by_class() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let fixture = FreshRunFixture::new("model-write-refusal");
        let mut config = parse_arguments(&["-t60", "-mfirst", "prompt"].map(OsString::from))
            .expect("fresh config");
        super::select_driver_model(
            &mut config,
            &fixture.0,
            Some(super::Selector::Literal("first")),
        )
        .expect("first selection");
        let path = fixture.0.join(super::MODEL_SELECTION_FILE);
        let prior = fs::read(&path).expect("prior record");
        config.session = Some("session".into());
        // Reading and writing stay shared; deletion does not.
        let holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&path)
            .expect("excluding holder");
        let (class, detail) = crate::within_hold_limit(std::time::Duration::ZERO, || {
            super::select_driver_model(
                &mut config,
                &fixture.0,
                Some(super::Selector::Change("second")),
            )
        })
        .expect_err("replacement refuses");
        drop(holder);
        assert_eq!(class, "settings-evidence");
        assert!(detail.contains("cannot write") && !detail.contains("change:"));
        assert_eq!(fs::read(&path).expect("retained record"), prior);
    }

    /// # Panics
    /// Panics if report names are lost, misencoded or exceed the reader's bound.
    /// ´claim:lifecycle:model-report-fields-are-bounded-and-ordered´
    /// ´test:unit:model-report-fields-are-bounded-and-ordered´
    #[test]
    fn model_report_fields_are_bounded_and_ordered() {
        let model = super::ModelReport {
            fetched: None,
            model: Some("model [large]".into()),
            requested: Some("alias".into()),
            observed: Some("other model".into()),
            changed_from: Some("old%model".into()),
        };
        let (suffix, shortened) = model.suffix(100);
        assert_eq!(
            suffix,
            " model=model%20%5Blarge%5D model_requested=alias model_observed=other%20model model_changed_from=old%25model"
        );
        assert!(!shortened);
        let long = super::ModelReport {
            fetched: None,
            model: Some("x".repeat(9000)),
            requested: Some("alias".into()),
            observed: Some("other".into()),
            changed_from: None,
        };
        let (suffix, shortened) = long.suffix(4000);
        assert!(shortened);
        assert_eq!(
            suffix,
            " model=unknown model_requested=alias model_observed=other"
        );
        assert!(4000 + suffix.len() <= crate::MAX_RUN_REPORT_BYTES);
        let matching = super::ModelReport {
            fetched: None,
            model: Some("same".into()),
            requested: Some("same".into()),
            observed: Some("same".into()),
            changed_from: None,
        };
        assert_eq!(matching.suffix(0).0, " model=same");
        assert_eq!(super::ModelReport::default().suffix(0).0, " model=unknown");
        let evidence = serde_json::json!({"state":"measured", "plugins":["p".repeat(60), "q".repeat(60)], "mcp_servers":["s".repeat(60)]});
        let mut report = vec![b'x'; 3700];
        report.push(b'\n');
        let long = super::ModelReport {
            fetched: None,
            model: Some("m".repeat(300)),
            ..super::ModelReport::default()
        };
        let (suffix, shortened) = long.suffix(report.len() + 80);
        assert!(!shortened);
        crate::annotate_session_load_reserved(&mut report, &evidence, true, suffix.len());
        super::append_model_suffix(&mut report, &suffix);
        assert!(report.len() <= crate::MAX_RUN_REPORT_BYTES);
        let text = std::str::from_utf8(&report).expect("report text");
        assert!(text.contains("loaded_plugins_omitted="));
        assert!(text.ends_with(&format!("{suffix}\n")));
    }
}
