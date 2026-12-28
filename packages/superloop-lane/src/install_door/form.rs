//! Request, attempt record and report forms of a door installation, as values. The Windows
//! attempt record has a form of its own beside its installation.
//!
//! Nothing here reads or changes the host.

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;

use serde_json::{Value, json};

use crate::error::LaneError;

#[cfg(unix)]
const ATTEMPT_KEYS: [&str; 5] = ["schema", "phase", "loop", "from", "to"];

#[derive(Clone)]
pub struct DoorRequest {
    pub loop_name: String,
    pub dry_run: bool,
    /// Explicit selection; an empty path means the option was omitted.
    pub podman_bin: PathBuf,
}

impl DoorRequest {
    /// Parse the exact public command form.
    ///
    /// # Errors
    ///
    /// Refuses extra or misplaced arguments.
    pub fn parse(args: &[String]) -> Result<Self, LaneError> {
        let [loop_name, rest @ ..] = args else {
            return Err(LaneError::input(
                "install-door-usage",
                "install-door LOOP [--dry-run] [--podman-bin FILE]",
            ));
        };
        let mut dry_run = false;
        let mut podman_bin = None;
        let mut words = rest.iter();
        while let Some(word) = words.next() {
            match word.as_str() {
                "--dry-run" if !dry_run => dry_run = true,
                "--podman-bin" => {
                    let value =
                        words
                            .next()
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| {
                                LaneError::input(
                                    "install-door-usage",
                                    "--podman-bin needs a nonempty value",
                                )
                            })?;
                    if podman_bin.replace(PathBuf::from(value)).is_some() {
                        return Err(LaneError::input(
                            "install-door-usage",
                            "--podman-bin repeated",
                        ));
                    }
                }
                other => {
                    return Err(LaneError::input(
                        "install-door-usage",
                        format!("unexpected install-door argument {other}"),
                    ));
                }
            }
        }
        loop_home::validate_name(loop_name)
            .map_err(|error| LaneError::input("install-door-usage", error.message()))?;
        Ok(Self {
            loop_name: loop_name.clone(),
            dry_run,
            podman_bin: podman_bin.unwrap_or_default(),
        })
    }

    #[cfg(unix)]
    pub(super) fn selected_program(&self) -> Option<&Path> {
        (!self.podman_bin.as_os_str().is_empty()).then_some(self.podman_bin.as_path())
    }

    #[cfg(unix)]
    pub(super) fn program(&self) -> &Path {
        self.selected_program()
            .unwrap_or_else(|| Path::new("/usr/bin/podman"))
    }
}

/// The answer of a dry run while something else holds the loop.
pub(super) fn blocked(request: &DoorRequest, busy: &[String], started: Instant) -> Value {
    json!({"schema":1,"command":"install-door","loop":request.loop_name,"dry_run":true,"blocked":true,"busy":busy,"actions":[],"changed":0,"wall_seconds":started.elapsed().as_secs_f64()})
}

/// The record that precedes the first change of an installation. `from` and `to` name the
/// templates of the earlier generation and of this one.
#[cfg(unix)]
pub(super) fn attempted(loop_name: &str, from: Option<&Value>, to: &Value) -> Value {
    json!({"schema":1,"phase":"attempted","loop":loop_name,"from":from,"to":to})
}

/// Read the record of an earlier attempt of this loop.
///
/// # Errors
///
/// `install-door-attempt` for a record of another form, phase or loop.
#[cfg(unix)]
pub(super) fn read_attempt(bytes: &[u8], loop_name: &str) -> Result<Value, LaneError> {
    let prior: Value = serde_json::from_slice(bytes)
        .map_err(|error| LaneError::input("install-door-attempt", error.to_string()))?;
    if prior.as_object().is_none_or(|object| {
        object.len() != ATTEMPT_KEYS.len()
            || ATTEMPT_KEYS.iter().any(|key| !object.contains_key(*key))
    }) || prior["schema"] != 1
        || prior["loop"] != loop_name
        || !matches!(prior["phase"].as_str(), Some("attempted" | "complete"))
    {
        return Err(LaneError::input(
            "install-door-attempt",
            "old attempt shape differs",
        ));
    }
    Ok(prior)
}

/// Whether an earlier attempt wrote everything for this template except its own end.
#[cfg(unix)]
pub(super) fn unfinished_attempt(prior: Option<&Value>, to: &Value) -> bool {
    prior.is_some_and(|prior| prior["phase"] == "attempted" && prior["to"] == *to)
}

/// Add the summary of the agent program's admission to a report.
pub(super) fn agent_admission_report(mut report: Value) -> Value {
    let admission = crate::door::metadata::program_admission(&report["agent_metadata"]);
    report["agent_program_admission"] = admission;
    report
}
