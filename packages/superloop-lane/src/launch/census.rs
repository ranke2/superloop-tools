//! Read protected reservations without traversing loop-owned run directories.
//!
//! On Windows a run names the container profile of its worker instead of a worker number,
//! so there is no allocation to report. The rewrites of earlier record forms and the mail
//! inventory stay on Linux, because no Windows host wrote what they convert.

#[cfg(unix)]
use super::*;
#[cfg(windows)]
use super::{
    LaneError, Path, PathBuf, RUNS_LOCK, Settings, Value, admission, driver_identity,
    helper_identity, helper_parent_identity, json, launcher_identity, lock_runs_root,
    observer_identity, reaping, valid_run_name,
};
use crate::account::{Account, caller};
#[cfg(windows)]
use crate::door_node::lock_loop_config;
#[cfg(windows)]
use crate::held::{HeldDir, HeldLock};
#[cfg(windows)]
use crate::host_refusal::detail;
#[cfg(unix)]
use crate::install::lock_loop_config;
#[cfg(windows)]
use std::{
    fs,
    os::windows::io::AsHandle as _,
    time::{Duration, Instant},
};
#[cfg(windows)]
use superloop_cli_common::platform::{
    access::{AccessPolicy, verify_exact},
    dir::{Access, EntryKind},
    identity::{Principal, Role},
};

/// The member of a record that names the worker.
#[cfg(unix)]
const WORKER: &str = "worker_uid";
#[cfg(windows)]
const WORKER: &str = "worker_profile";

#[derive(Clone, Copy, PartialEq, Eq)]
enum DesignationMember {
    Absent,
    Valid,
    Invalid,
}

fn designation_member(round: &Value) -> DesignationMember {
    let Some(member) = round.get("reply_designation") else {
        return DesignationMember::Absent;
    };
    if member.as_object().is_some_and(|fields| fields.len() == 1) && member["state"] == "unmeasured"
    {
        DesignationMember::Valid
    } else {
        DesignationMember::Invalid
    }
}

fn started_without_writer_identity(record: &Value) -> bool {
    record["phase"] == "started"
        && ["launcher_pid", "driver_entry_pid", "helper_pid"]
            .iter()
            .any(|key| record[*key].is_null())
}

fn retirement_command(record: &Value, loop_name: &str, run: &str, action: &str) -> String {
    let flags = record["retirement_absence_plan"]["flags"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let options = if flags.is_empty() {
        String::new()
    } else {
        format!(" {flags}")
    };
    format!("superloop-lane retire {loop_name} {run}{options} {action}")
}

fn unrecorded_writer_blocker(record: &Value) -> Option<String> {
    match reaping::check_unsettled_driver(record) {
        Ok(reaping::UnsettledDriverCheck::Absent) => None,
        Ok(reaping::UnsettledDriverCheck::Unreadable(error)) => Some(format!(
            "Report evidence cannot be read ({error}); retirement cannot establish absence and no command of this program converts the row. Retain the record and its recovery evidence for owner repair."
        )),
        Err(error) => Some(format!(
            "Retirement refuses this run ({error}), while strict launch recovery requires a converted row; no command of this program converts it. Retain the record and its recovery evidence for owner repair."
        )),
    }
}

fn root_entries(root: &Path) -> Result<Vec<(String, PathBuf)>, LaneError> {
    let mut entries = fs::read_dir(root)
        .map_err(|error| LaneError::input("census-root", format!("{}: {error}", root.display())))?
        .map(|entry| {
            entry.map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| LaneError::input("census-root", error.to_string()))?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

/// Find pending whole-record rewrites holding this run under the caller's runs-root lock.
#[cfg(unix)]
pub(super) fn pending_record_rewrites(
    root: &Path,
    loop_name: &str,
    run: &str,
) -> Result<Vec<Value>, LaneError> {
    let mut counts = DesignationCounts::default();
    for (name, path) in root_entries(root)? {
        counts.rewrite(&name, &path, root, loop_name)?;
    }
    Ok(counts
        .blockers
        .into_iter()
        .filter(|row| row["run"] == run)
        .collect())
}

#[derive(Default)]
struct DesignationCounts {
    live_without_member: usize,
    retired_without_member: usize,
    live_invalid_member: usize,
    retired_invalid_member: usize,
    retained_records: usize,
    retained_bytes: u64,
    pending_rollback_before_images: usize,
    stranded_rollback_before_images: usize,
    pending_absence_plans: usize,
    pending_census_rewrites: usize,
    pending_retirement_rewrites: usize,
    pending_node_retirement_rewrites: usize,
    pending_reply_rewrites: usize,
    blockers: Vec<Value>,
    rollback_evidence: Vec<Value>,
}

impl DesignationCounts {
    fn preparing(&mut self, root: &Path, record: &Value, loop_name: &str, owner: Account) {
        if record["phase"] != "preparing" {
            return;
        }
        let run = record["run"].as_str().unwrap_or_default();
        let lease = match probe_retirement_lease(root, run, owner) {
            Ok(Some(_)) => "unheld",
            Ok(None) => "absent",
            Err(error) if error.kind == "retire-busy" => return,
            Err(error) => {
                self.blockers.push(json!({"kind":"preparing-lease-unmeasured","run":run,
                    "next_command":null,"clears_by":format!(
                        "The preparation lease cannot be measured ({error}); inspect the run before retirement."
                    )}));
                return;
            }
        };
        let flag = if lease == "absent" {
            " --confirm-missing-lease"
        } else {
            ""
        };
        if lease == "absent" && record["launcher_pid"].is_null() {
            self.blockers.push(json!({"kind":"preparing-without-lease-or-launcher","run":run,
                "lease":lease,"next_command":null,
                "clears_by":"Neither a lease nor a launcher identity is recorded, so retirement cannot prove this preparation absent and no command of this program converts it; any old-form row it holds keeps the census above zero. Retain the record and its recovery evidence for its owner's repair."}));
            return;
        }
        self.blockers.push(json!({"kind":"preparing-without-launch","run":run,
            "lease":lease,
            "next_command":format!("superloop-lane retire {loop_name} {run}{flag} --dry-run"),
            "clears_by":format!("Inspect the recovery evidence and confirmation flags in the retirement preview; apply with superloop-lane retire {loop_name} {run}{flag} --expect-digest HEX, carrying before --expect-digest any other confirmation flag that preview needed.{}", after_retirement(loop_name))}));
    }

    fn row(&mut self, record: &Value, retired: bool, loop_name: &str) {
        let run = record["run"].as_str().unwrap_or_default();
        let mut absent = 0;
        let mut invalid = 0;
        for round in record["rounds"].as_array().into_iter().flatten() {
            match designation_member(round) {
                DesignationMember::Absent => absent += 1,
                DesignationMember::Invalid => invalid += 1,
                DesignationMember::Valid => {}
            }
        }
        if retired {
            self.retired_without_member += absent;
            self.retired_invalid_member += invalid;
        } else {
            self.live_without_member += absent;
            self.live_invalid_member += invalid;
        }
        if absent > 0 {
            let missing_writer = !retired && started_without_writer_identity(record);
            let blocked_writer = missing_writer
                .then(|| unrecorded_writer_blocker(record))
                .flatten();
            let no_route = !retired
                && self.blockers.iter().any(|row| {
                    row["run"] == run && row["kind"] == "preparing-without-lease-or-launcher"
                });
            let first = if !retired && record["phase"] == "preparing" {
                self.blockers
                    .iter()
                    .find(|row| row["run"] == run && row["kind"] == "preparing-without-launch")
                    .and_then(|row| row["next_command"].as_str())
                    .map(str::to_owned)
                    .unwrap_or_default()
            } else if blocked_writer.is_some() {
                String::new()
            } else if (!retired && record["phase"] == "retiring") || missing_writer {
                retirement_command(record, loop_name, run, "--dry-run")
            } else {
                format!("superloop-lane census rewrite-replies {loop_name} --dry-run")
            };
            let guidance = if no_route {
                "Neither a lease nor a launcher identity is recorded; no command of this program converts this preparation. Retain its recovery evidence for its owner's repair.".to_owned()
            } else if let Some(reason) = blocked_writer {
                reason
            } else if first.is_empty() {
                "Wait for the live launch to finish, or inspect the preparation blocker before repeating the census.".to_owned()
            } else if missing_writer || (!retired && record["phase"] == "retiring") {
                "Preview and apply the named retirement with its confirmation flags; then preview and apply the reply-row rewrite to its retired row.".to_owned()
            } else if !retired && record["phase"] == "started" {
                "After the recorded writers are absent, convert the row; then follow strict launch recovery for an interrupted settlement, or retire the run if no settlement was interrupted.".to_owned()
            } else if !retired && record["phase"] == "preparing" {
                "Retire the run using the preview's confirmations, then preview the reply-row rewrite and replace HEX with its preview_sha256.".to_owned()
            } else {
                "Replace HEX with preview_sha256 from the dry run.".to_owned()
            };
            self.blockers.push(json!({"kind":"rounds-without-member","run":run,
                "retired":retired,"count":absent,
                "next_command":if first.is_empty() { Value::Null } else { json!(&first) },
                "apply_command":if first.is_empty() { Value::Null } else if (!retired && record["phase"] == "retiring") || missing_writer {
                    json!(retirement_command(record, loop_name, run, "--expect-digest HEX"))
                } else {
                    json!(format!("superloop-lane census rewrite-replies {loop_name} --expect-digest HEX"))
                },
                "then":guidance}));
        }
        if invalid > 0 {
            self.blockers.push(json!({"kind":"rounds-with-invalid-member","run":run,
                "retired":retired,"count":invalid,"next_command":null,
                "clears_by":"Repair the invalid protected row with its owner; conversion refuses it."}));
        }
        if !retired && record.get("round_rollback").is_some() {
            if record.get("dispatch_intent").is_some() {
                self.stranded_rollback_before_images += 1;
                self.rollback_evidence.push(json!({"kind":"rollback-after-dispatch-intent",
                    "run":run,"next_command":null,
                    "clears_by":"No restore command exists after dispatch intent; retain the run for owner repair."}));
            } else {
                self.pending_rollback_before_images += 1;
                self.rollback_evidence.push(json!({"kind":"pending-round-rollback",
                    "run":run,"next_command":null,
                    "clears_by":"A live launch may restore before intent or consume the image at spawn receipt. A crash leaves no standalone restore command; retain the run for owner repair."}));
            }
        }
        if !retired && record.get("retirement_absence_plan").is_some() {
            self.pending_absence_plans += 1;
            self.blockers
                .push(json!({"kind":"pending-absence-plan","run":run,
                "next_command":retirement_command(record, loop_name, run, "--dry-run"),
                "apply_command":retirement_command(record, loop_name, run, "--expect-digest HEX"),
                "then":"Replace HEX with the preview_sha256 from the dry run."}));
        }
    }

    #[cfg(unix)]
    #[allow(clippy::case_sensitive_file_extension_comparisons)] // Protected journal names are exact.
    #[allow(clippy::too_many_lines)] // Three recorded journal forms have distinct recovery routes.
    fn rewrite(
        &mut self,
        name: &str,
        path: &Path,
        root: &Path,
        loop_name: &str,
    ) -> Result<bool, LaneError> {
        if name == ".census-replies-pending.json" {
            let bytes = super::retire::absences::read_bytes(path)?.ok_or_else(|| {
                LaneError::input("census-record", format!("{} vanished", path.display()))
            })?;
            let journal: Value = serde_json::from_slice(&bytes).map_err(|error| {
                LaneError::input("census-record", format!("{}: {error}", path.display()))
            })?;
            let (plan, digest) = reply_rewrite::validate_journal(&journal, loop_name)?;
            if journal["phase"] == "pending" {
                self.pending_reply_rewrites += 1;
                for run in plan["runs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    self.blockers.push(json!({"kind":"pending-reply-row-rewrite","run":run,
                        "next_command":format!("superloop-lane census rewrite-replies {loop_name} --expect-digest {digest}")}));
                }
            }
            return Ok(true);
        }
        let kind = if name.starts_with(".census-rewrite-") && name.ends_with(".json") {
            0
        } else if name.starts_with(".retire-rewrite-") && name.ends_with(".json") {
            1
        } else if name == ".retire-node-rewrite.json" {
            2
        } else {
            return Ok(false);
        };
        let bytes = super::retire::absences::read_bytes(path)?.ok_or_else(|| {
            LaneError::input("census-record", format!("{} vanished", path.display()))
        })?;
        let journal: Value = serde_json::from_slice(&bytes).map_err(|error| {
            LaneError::input("census-record", format!("{}: {error}", path.display()))
        })?;
        match journal["phase"].as_str() {
            Some("pending") => match kind {
                0 | 1 => {
                    let run = name
                        .strip_prefix(if kind == 0 {
                            ".census-rewrite-"
                        } else {
                            ".retire-rewrite-"
                        })
                        .and_then(|name| name.strip_suffix(".json"))
                        .filter(|run| valid_run_name(run))
                        .ok_or_else(|| {
                            LaneError::input(
                                "census-record",
                                format!("{} has no valid run", path.display()),
                            )
                        })?;
                    let (kind_name, preview, apply) = if kind == 0 {
                        self.pending_census_rewrites += 1;
                        (
                            "pending-census-rewrite",
                            format!("superloop-lane census rewrite {loop_name} {run} --dry-run"),
                            format!(
                                "superloop-lane census rewrite {loop_name} {run} --expect-digest HEX"
                            ),
                        )
                    } else {
                        self.pending_retirement_rewrites += 1;
                        (
                            "pending-retirement-rewrite",
                            format!("superloop-lane retire rewrite {loop_name} {run} --dry-run"),
                            format!(
                                "superloop-lane retire rewrite {loop_name} {run} --expect-digest HEX"
                            ),
                        )
                    };
                    self.blockers.push(json!({"kind":kind_name,"run":run,
                        "next_command":preview,
                        "apply_command":apply,
                        "then":"Replace HEX with the preview_sha256 from the dry run."}));
                }
                _ => {
                    self.pending_node_retirement_rewrites += 1;
                    let entries = match journal["schema"].as_u64() {
                        Some(1) => journal["plan"]["files"].as_array(),
                        Some(2) => journal["manifest"].as_array(),
                        _ => None,
                    };
                    let manifest = entries.ok_or_else(|| {
                        LaneError::input(
                            "census-record",
                            format!("{} has no rewrite file inventory", path.display()),
                        )
                    })?;
                    let mut runs = std::collections::BTreeSet::new();
                    for entry in manifest {
                        let recorded = entry["path"].as_str().map(Path::new).ok_or_else(|| {
                            LaneError::input(
                                "census-record",
                                format!("{} has an unnamed rewrite row", path.display()),
                            )
                        })?;
                        if recorded.parent() != Some(root) {
                            return Err(LaneError::input(
                                "census-record",
                                "node rewrite path escapes runs root",
                            ));
                        }
                        let row = super::read_reservation_for_conversion_checked(recorded, false)?
                            .ok_or_else(|| {
                                LaneError::input(
                                    "census-record",
                                    format!("{} vanished", recorded.display()),
                                )
                            })?;
                        let run = row["run"]
                            .as_str()
                            .filter(|run| valid_run_name(run))
                            .ok_or_else(|| {
                                LaneError::input("census-record", "node rewrite row has no run")
                            })?;
                        runs.insert(run.to_owned());
                    }
                    for run in runs {
                        self.blockers.push(json!({"kind":"pending-node-retirement-rewrite",
                            "run":run,"next_command":format!("superloop-lane retire rewrite-node {loop_name} --dry-run"),
                            "apply_command":format!("superloop-lane retire rewrite-node {loop_name} --expect-digest HEX"),
                            "then":"Replace HEX with the preview_sha256 from the dry run."}));
                    }
                }
            },
            Some("complete") => {}
            _ => {
                return Err(LaneError::input(
                    "census-record",
                    format!("{} has an unknown rewrite phase", path.display()),
                ));
            }
        }
        Ok(true)
    }

    fn report(mut self) -> Value {
        self.blockers.sort_by(|left, right| {
            (
                left["run"].as_str(),
                left["kind"].as_str(),
                left["index"].as_u64(),
            )
                .cmp(&(
                    right["run"].as_str(),
                    right["kind"].as_str(),
                    right["index"].as_u64(),
                ))
        });
        json!({
            "rows_without_member":{"live":self.live_without_member,"retired":self.retired_without_member},
            "rows_with_invalid_member":{"live":self.live_invalid_member,"retired":self.retired_invalid_member},
            "retained_records":self.retained_records,"retained_bytes":self.retained_bytes,
            "pending_rollback_before_images":self.pending_rollback_before_images,
            "stranded_rollback_before_images":self.stranded_rollback_before_images,
            "rollback_evidence":self.rollback_evidence,
            "pending_absence_plans":self.pending_absence_plans,
            "pending_rewrite_transactions":{
                "census":self.pending_census_rewrites,
                "retirement":self.pending_retirement_rewrites,
                "node_retirement":self.pending_node_retirement_rewrites,
                "reply_rows":self.pending_reply_rewrites,
            },
            "blockers":self.blockers
        })
    }
}

#[cfg(unix)]
#[path = "census_reply_rewrite.rs"]
pub mod reply_rewrite;
#[cfg(unix)]
#[path = "census_rewrite.rs"]
pub mod rewrite;

/// Refuse the journal of a rewrite, which no command of this host writes or completes.
#[cfg(windows)]
#[allow(clippy::case_sensitive_file_extension_comparisons)] // Protected journal names are exact.
fn refuse_rewrite_journal(name: &str, path: &Path) -> Result<(), LaneError> {
    if [".census-replies-pending.json", ".retire-node-rewrite.json"].contains(&name)
        || ([".census-rewrite-", ".retire-rewrite-"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && name.ends_with(".json"))
    {
        return Err(LaneError::input(
            "census-record",
            format!(
                "{} is a rewrite journal, which no command of this host writes or completes",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// What follows the retirement of a preparation whose rows can have an earlier form.
#[cfg(unix)]
fn after_retirement(loop_name: &str) -> String {
    format!(
        " Then run superloop-lane census rewrite-replies {loop_name} --dry-run and apply its preview_sha256 with superloop-lane census rewrite-replies {loop_name} --expect-digest HEX."
    )
}

/// No row of this host has an earlier form, so nothing follows the retirement.
#[cfg(windows)]
const fn after_retirement(_loop_name: &str) -> &'static str {
    ""
}

use super::retire::probe_retirement_lease;

/// Read a record by the complete rule. Every record of this host has the reply designation,
/// so one without it is damaged.
#[cfg(windows)]
use super::read_reservation as read_record;
/// Read a record that can predate the reply designation, which the report then counts.
#[cfg(unix)]
use super::read_reservation_for_conversion as read_record;

fn identity(result: Result<Option<(u32, u64)>, LaneError>) -> Result<Value, LaneError> {
    let recorded = result.map_err(|error| LaneError::input("census-record", error.line()))?;
    Ok(match recorded {
        Some((pid, start)) => {
            let presence = match crate::container_helper::process_presence(pid, start) {
                crate::container_helper::ProcessPresence::Present => "present",
                crate::container_helper::ProcessPresence::Absent => "absent",
                crate::container_helper::ProcessPresence::Unknown => "unknown",
            };
            json!({"pid":pid,"start":start,"presence":presence})
        }
        None => json!({"presence":"not-recorded"}),
    })
}

fn journaled_names(
    record: &Value,
    root: &Path,
    root_names: &std::collections::BTreeSet<String>,
    retired: bool,
) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for journal in std::iter::once(&record["current_retirement"])
        .chain(std::iter::once(&record["dead_preparation_retired"]))
        .chain(record["retry_retirements"].as_array().into_iter().flatten())
    {
        if let Some(paths) = journal["planned_paths"].as_array() {
            for pair in paths {
                if let Some(target) = pair["target"].as_str() {
                    let path = Path::new(target);
                    if path.parent() == Some(root)
                        && let Some(name) = path.file_name().and_then(|name| name.to_str())
                    {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
    }
    if retired && let Some(run) = record["run"].as_str() {
        let lease = format!(".prepare-{run}.lock");
        if root_names.contains(&lease) {
            names.insert(lease);
        }
    }
    names.into_iter().collect()
}

fn row(
    name: &str,
    record: &Value,
    path: &Path,
    root: &Path,
    root_names: &std::collections::BTreeSet<String>,
    retired: bool,
    credential_refresh: &Value,
) -> Result<Value, LaneError> {
    if record["loop"] != name || !record["run"].is_string() {
        return Err(LaneError::input(
            "census-record",
            format!("{} names another loop or has no run", path.display()),
        ));
    }
    Ok(json!({
        "run":record["run"],
        "phase":record["phase"],
        WORKER:record[WORKER],
        "door_scope":record["door_scope"],
        "door_pin_history":record["door_pin_history"],
        "round_door_pins":super::repin_door::round_pins(record)?,
        "record":path,
        "identities":{
            "launcher":identity(launcher_identity(record))?,
            "driver":identity(driver_identity(record))?,
            "helper":identity(helper_identity(record))?,
            "helper_parent":identity(helper_parent_identity(record))?,
            "observer":identity(observer_identity(record))?,
        },
        "settlement_uncertain":record["settlement_uncertain"],
        "accepted_absences":record["current_retirement"]["accepted_absences"],
        "credential_refresh":credential_refresh,
        "node_retirement":if retired || record.get("node_retirement").is_some() { super::retire::node_record::read(record)? } else { Value::Null },
        "journaled_names":journaled_names(record, root, root_names, retired),
    }))
}

pub(super) use super::retire::retired_name;

#[cfg(unix)]
fn credential_refresh(
    runs: &std::os::fd::OwnedFd,
    run: &str,
    owner: u32,
) -> Result<Value, LaneError> {
    Ok(
        crate::credential::read_evidence(runs, run, owner)?.map_or_else(
            || unavailable("absent", "missing-file"),
            |evidence| match evidence {
                crate::credential::EvidenceObservation::Current(document) => measurement(&document),
                crate::credential::EvidenceObservation::Historical(document) => {
                    let reason = if document.get("run_refusals").is_some() {
                        "historical-envelope:four-key-run-refusals"
                    } else {
                        "historical-envelope:five-key-refusal"
                    };
                    let mut result = unavailable("unmeasured", reason);
                    result["evidence_state"] = document["state"].clone();
                    result["refused"] = document["kind"].clone();
                    result
                }
            },
        ),
    )
}

/// No helper of this host records when a sign-in expires, so nothing is read.
#[cfg(windows)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Unix sibling reads the evidence of the helper"
)]
fn credential_refresh(_runs: &HeldLock, _run: &str, _owner: Account) -> Result<Value, LaneError> {
    Ok(unavailable("unmeasured", "not-recorded-on-this-host"))
}

fn unavailable(state: &str, reason: &str) -> Value {
    json!({"state":state,"reason":reason,"expires_unix":null,"refresh_due_unix":null,
        "evidence_state":null,"refused":null})
}

#[cfg(unix)]
fn measurement(evidence: &Value) -> Value {
    if let Some(provenance) = evidence.get("credential_rewrite") {
        return historical_measurement(evidence, &provenance["original"]);
    }
    let mut result = unavailable("measured", "measured");
    result["evidence_state"] = evidence["state"].clone();
    result["refused"] = evidence["kind"].clone();
    if evidence.get("expires_unix") == Some(&Value::Null)
        && evidence.get("refresh_due_unix") == Some(&Value::Null)
        && evidence["state"] == "refused"
        && evidence["kind"]
            .as_str()
            .is_some_and(|kind| !kind.is_empty())
    {
        result["state"] = json!("unmeasured");
        result["reason"] = json!("helper-could-not-measure");
        return result;
    }
    let mut reasons = Vec::new();
    let mut missing = false;
    let mut invalid = false;
    for field in ["expires_unix", "refresh_due_unix"] {
        match evidence.get(field) {
            None => {
                missing = true;
                reasons.push(format!("missing-field:{field}"));
            }
            Some(value) if value.as_u64().is_some() => result[field] = value.clone(),
            Some(_) => {
                invalid = true;
                reasons.push(format!("invalid-field:{field}"));
            }
        }
    }
    if let Some(expires) = result["expires_unix"].as_u64() {
        if expires < 600 {
            result["expires_unix"] = Value::Null;
            invalid = true;
            reasons.push("expiry-precedes-refresh-lead".to_owned());
        }
        if let Some(due) = result["refresh_due_unix"].as_u64()
            && expires.checked_sub(600) != Some(due)
        {
            result["refresh_due_unix"] = Value::Null;
            invalid = true;
            reasons.push("refresh-due-disagrees".to_owned());
        }
    }
    if invalid || missing {
        result["state"] = json!(if invalid { "invalid" } else { "absent" });
        result["reason"] = json!(reasons.join(","));
    }
    result
}

#[cfg(unix)]
fn historical_measurement(evidence: &Value, original: &Value) -> Value {
    let mut result = unavailable("unmeasured", "historical-helper-did-not-measure");
    result["evidence_state"] = original["state"].clone();
    result["refused"] = original["kind"].clone();
    let mut reasons = Vec::new();
    let mut invalid = false;
    for field in ["expires_unix", "refresh_due_unix"] {
        match evidence.get(field) {
            None => reasons.push(format!("missing-field:{field}")),
            Some(Value::Null) => {}
            Some(_) => {
                invalid = true;
                reasons.push(format!("historical-unmeasured-field:{field}"));
            }
        }
    }
    if !reasons.is_empty() {
        result["state"] = json!(if invalid { "invalid" } else { "absent" });
        result["reason"] = json!(reasons.join(","));
    }
    result
}

/// Report every protected reservation and retired reservation for a loop.
///
/// # Errors
///
/// Refuses an unsafe or malformed protected record and an unreadable runs root.
#[allow(clippy::too_many_lines)]
pub fn run(owner_home: &Path, loop_name: &str) -> Result<Value, LaneError> {
    run_with(owner_home, loop_name, false)
}
/// Inventory protected home generations for the held mail cutover.
///
/// # Errors
/// Refuses unsafe or inconsistent protected history under the ordinary census locks.
#[cfg(unix)]
pub fn mail_migration(owner_home: &Path, loop_name: &str) -> Result<Value, LaneError> {
    run_with(owner_home, loop_name, true)
}
/// Measure the namespace view only for homes that have no custody record.
#[cfg(unix)]
fn home_uid(owner_home: &Path, runtime: &Path, path: &Path) -> Result<u32, LaneError> {
    let uid = build::run_checked(
        runtime,
        vec![
            "unshare".into(),
            "/usr/bin/stat".into(),
            "-c".into(),
            "%u".into(),
            "--".into(),
            crate::pinned::path_word(path, "census-homes")?,
        ],
        &build::podman_environment(owner_home)?,
        owner_home,
        30,
        "census-homes",
    )?;
    uid.trim()
        .parse::<u32>()
        .map_err(|_| LaneError::input("census-homes", "invalid worker uid"))
}

#[cfg(unix)]
fn home_bytes(owner_home: &Path, runtime: &Path, path: &Path) -> Result<u64, LaneError> {
    let size = build::run_checked(
        runtime,
        vec![
            "unshare".into(),
            "/usr/bin/du".into(),
            "--summarize".into(),
            "--bytes".into(),
            "--one-file-system".into(),
            "--no-dereference".into(),
            "--".into(),
            crate::pinned::path_word(path, "census-homes")?,
        ],
        &build::podman_environment(owner_home)?,
        owner_home,
        60,
        "census-homes",
    )?;
    let bytes = size
        .split_once('\t')
        .and_then(|(count, _)| count.parse::<u64>().ok())
        .ok_or_else(|| LaneError::input("census-homes", "invalid namespace home measurement"))?;
    Ok(bytes)
}

/// The runtime is selected by the owner, never by an abandoned worker.
#[cfg(unix)]
fn unmatched_homes(
    owner_home: &Path,
    loop_name: &str,
    allocation: (u32, u32),
    known: &std::collections::BTreeSet<&str>,
    runtime: &Path,
) -> Result<(Vec<Value>, usize), LaneError> {
    let root = owner_home.join(".cache/tmp");
    for component in [owner_home.join(".cache"), root.clone()] {
        match fs::symlink_metadata(component) {
            Ok(meta) if meta.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), 0));
            }
            _ => {
                return Err(LaneError::input(
                    "census-homes",
                    "untrusted cache directory",
                ));
            }
        }
    }
    let inspect = |error: std::io::Error| LaneError::input("census-homes", error.to_string());
    let prefix = format!("lane-{loop_name}-");
    let mut homes = Vec::new();
    let mut outside = 0;
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((homes, outside)),
        Err(error) => return Err(inspect(error)),
    };
    for entry in entries {
        let entry = entry.map_err(inspect)?;
        let name = entry.file_name();
        let Some(run) = name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix.as_str()))
        else {
            continue;
        };
        if known.contains(run) {
            continue;
        }
        let kind = entry.file_type().map_err(inspect)?;
        if kind.is_symlink() {
            homes.push(json!({"run":run,"home":entry.path(),"projection":"unmeasurable","reason":"home-link"}));
            continue;
        }
        if !kind.is_dir() {
            continue;
        }
        let path = entry.path();
        crate::pinned::owner_executable(runtime, Uid::effective().as_raw())?;
        let Ok(uid) = home_uid(owner_home, runtime, &path) else {
            homes.push(
                json!({"run":run,"home":path,"projection":"unmeasurable","reason":"owner-unknown"}),
            );
            continue;
        };
        if uid < allocation.0 || uid - allocation.0 >= allocation.1 {
            // The same prefix can belong to a longer loop name. Count such
            // matches without attributing them or inspecting their contents.
            outside += 1;
            continue;
        }
        let bytes = home_bytes(owner_home, runtime, &path).ok();
        let mut projections = Vec::new();
        let mut unreadable = Vec::new();
        for backend in [
            crate::settings::BoxBackend::Codex,
            crate::settings::BoxBackend::Claude,
        ] {
            match super::retire::inspect_projection(owner_home, &path, backend, runtime) {
                Ok(projection) if projection["present"] == true => projections.push(projection),
                Ok(_) => {}
                Err(_) => unreadable.push(backend.name()),
            }
        }
        let mut row = json!({"run":run,"home":path,"bytes":bytes,"projections":projections});
        if !unreadable.is_empty() || bytes.is_none() {
            row["projection"] = json!("unmeasurable");
            row["unmeasurable_projections"] = json!(unreadable);
        }
        homes.push(row);
    }
    homes.sort_by(|left, right| left["run"].as_str().cmp(&right["run"].as_str()));
    Ok((homes, outside))
}

/// List the homes under the loop's prefix that no record names.
///
/// The exact rule with which a home is created names the identity of its run, so it takes
/// the place of the worker number. A home whose rule names a run of a longer loop name is
/// only counted. One whose rule names neither stays listed with an unknown owner.
#[cfg(windows)]
fn unmatched_homes(
    owner_home: &Path,
    loop_name: &str,
    known: &std::collections::BTreeSet<&str>,
) -> Result<(Vec<Value>, usize), LaneError> {
    let refuse = |reason: String| LaneError::input("census-homes", reason);
    let cache = owner_home.join(".cache");
    let root = cache.join("tmp");
    for component in [&cache, &root] {
        match fs::symlink_metadata(component) {
            Ok(meta) if meta.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), 0));
            }
            _ => return Err(refuse("untrusted cache directory".to_owned())),
        }
    }
    let held = crate::home::pin_parent(&root, caller()).map_err(|error| refuse(error.detail))?;
    let owner = Principal::current().map_err(|error| refuse(detail(&error)))?;
    let prefix = format!("lane-{loop_name}-");
    let mut homes = Vec::new();
    let mut outside = 0;
    for entry in held.read_dir().map_err(|error| refuse(detail(&error)))? {
        let Some(run) = entry
            .name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix.as_str()))
            .filter(|run| !known.contains(run))
        else {
            continue;
        };
        let path = root.join(&entry.name);
        match entry.kind {
            EntryKind::Link => {
                homes.push(
                    json!({"run":run,"home":path,"projection":"unmeasurable","reason":"home-link"}),
                );
                continue;
            }
            EntryKind::File => continue,
            EntryKind::Directory => {}
        }
        let home = held.open_dir(Path::new(&entry.name), Access::Read).ok();
        let belongs = |loop_name: &str, run: &str| {
            home.as_ref()
                .zip(Principal::for_role(loop_name, Role::Run(run)).ok())
                .is_some_and(|(home, worker)| {
                    let rule = AccessPolicy::owner_and_readers(owner.clone(), worker);
                    verify_exact(home.as_handle(), &rule).is_ok()
                })
        };
        if !belongs(loop_name, run) {
            if run
                .match_indices('-')
                .any(|(at, _)| belongs(&format!("{loop_name}-{}", &run[..at]), &run[at + 1..]))
            {
                outside += 1;
            } else {
                homes.push(json!({"run":run,"home":path,"projection":"unmeasurable","reason":"owner-unknown"}));
            }
            continue;
        }
        let bytes = home.and_then(home_bytes);
        let mut projections = Vec::new();
        let mut unreadable = Vec::new();
        for backend in [
            crate::settings::BoxBackend::Codex,
            crate::settings::BoxBackend::Claude,
        ] {
            match super::retire::inspect_projection(&path, backend) {
                Ok(projection) if projection["present"] == true => projections.push(projection),
                Ok(_) => {}
                Err(_) => unreadable.push(backend.name()),
            }
        }
        let mut row = json!({"run":run,"home":path,"bytes":bytes,"projections":projections});
        if !unreadable.is_empty() || bytes.is_none() {
            row["projection"] = json!("unmeasurable");
            row["unmeasurable_projections"] = json!(unreadable);
        }
        homes.push(row);
    }
    homes.sort_by(|left, right| left["run"].as_str().cmp(&right["run"].as_str()));
    Ok((homes, outside))
}

/// Add up the lengths of the files below a home within the time that Unix allows. A link
/// is not followed, and an unreadable entry leaves the size unknown.
#[cfg(windows)]
fn home_bytes(home: HeldDir) -> Option<u64> {
    let begun = Instant::now();
    let mut bytes = 0_u64;
    let mut pending = vec![home];
    while let Some(folder) = pending.pop() {
        for entry in folder.read_dir().ok()? {
            if begun.elapsed() >= Duration::from_secs(60) {
                return None;
            }
            let name = Path::new(&entry.name);
            match entry.kind {
                EntryKind::Directory => pending.push(folder.open_dir(name, Access::Read).ok()?),
                EntryKind::File => {
                    let file = folder.open_file(name, Access::Traverse).ok()?;
                    bytes = bytes.checked_add(file.metadata().ok()?.len())?;
                }
                EntryKind::Link => {}
            }
        }
    }
    Some(bytes)
}

#[allow(clippy::too_many_lines)]
fn run_with(owner_home: &Path, loop_name: &str, migration: bool) -> Result<Value, LaneError> {
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let begun = Instant::now();
    let config = owner_home.join(".config/loops").join(loop_name);
    let _configuration = lock_loop_config(&config, true)?;
    let owner = caller();
    let admission = admission::read(&config, owner)?;
    let settings = Settings::read_beneath(&config.join("workers.toml"), owner_home)?;
    settings.validate_grant(owner_home, loop_name)?;
    let root = settings.runs_root.as_deref().ok_or_else(|| {
        LaneError::input("census-grant", "runs_root is absent from loop settings")
    })?;
    let runs = lock_runs_root(root, false, owner)?;
    #[cfg(unix)]
    let (base, count) = worker_range(owner_home, loop_name)?;
    #[cfg(unix)]
    let allocation = json!({"base":base,"count":count});
    // No worker number exists: the profile of a run follows from its names.
    #[cfg(windows)]
    let allocation = Value::Null;
    let mut migration_rows = Vec::new();
    let mut reservations = Vec::new();
    let mut retired = Vec::new();
    let mut designation_counts = DesignationCounts::default();
    let mut skipped_names = Vec::new();
    let entries = root_entries(root)?;
    let root_names = entries
        .iter()
        .map(|(name, _)| name.clone())
        .collect::<std::collections::BTreeSet<_>>();
    for (name, path) in entries {
        if let Some(run) = name
            .strip_prefix(".reservation-")
            .and_then(|part| part.strip_suffix(".json"))
        {
            if !valid_run_name(run) {
                return Err(LaneError::input(
                    "census-record",
                    format!("{} has an invalid run name", path.display()),
                ));
            }
            let record = read_record(&path)
                .map_err(|error| LaneError::input("census-record", error.line()))?
                .ok_or_else(|| {
                    LaneError::input("census-record", format!("{} vanished", path.display()))
                })?;
            if record["run"] != run {
                return Err(LaneError::input(
                    "census-record",
                    format!("{} names another run", path.display()),
                ));
            }
            designation_counts.retained_records += 1;
            designation_counts.retained_bytes += fs::metadata(&path)
                .map_err(|error| LaneError::input("census-record", error.to_string()))?
                .len();
            if migration {
                migration_rows.push(super::migration_inventory::row(
                    owner_home, root, loop_name, &path, &record,
                )?);
            }
            designation_counts.preparing(root, &record, loop_name, owner);
            designation_counts.row(&record, false, loop_name);
            let due = credential_refresh(&runs, run, owner)?;
            reservations.push(row(
                loop_name,
                &record,
                &path,
                root,
                &root_names,
                false,
                &due,
            )?);
        } else if retired_name(&name) {
            let record = read_record(&path)
                .map_err(|error| LaneError::input("census-record", error.line()))?
                .ok_or_else(|| {
                    LaneError::input("census-record", format!("{} vanished", path.display()))
                })?;
            if record["phase"] != "retired"
                || record["current_retirement"]["reservation_path"]["target"]
                    != path.to_string_lossy().as_ref()
            {
                return Err(LaneError::input(
                    "census-record",
                    format!("{} is not a recorded retirement", path.display()),
                ));
            }
            designation_counts.retained_records += 1;
            designation_counts.retained_bytes += fs::metadata(&path)
                .map_err(|error| LaneError::input("census-record", error.to_string()))?
                .len();
            if migration {
                migration_rows.push(super::migration_inventory::row(
                    owner_home, root, loop_name, &path, &record,
                )?);
            }
            designation_counts.row(&record, true, loop_name);
            let due = unavailable("unmeasured", "retired");
            retired.push(row(
                loop_name,
                &record,
                &path,
                root,
                &root_names,
                true,
                &due,
            )?);
        } else {
            #[cfg(unix)]
            designation_counts.rewrite(&name, &path, root, loop_name)?;
            #[cfg(windows)]
            refuse_rewrite_journal(&name, &path)?;
            skipped_names.push(name);
        }
    }
    reservations.sort_by(|left, right| left["run"].as_str().cmp(&right["run"].as_str()));
    retired.sort_by(|left, right| left["record"].as_str().cmp(&right["record"].as_str()));
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for row in reservations.iter().chain(&retired) {
        if let Some(names) = row["journaled_names"].as_array() {
            for name in names.iter().filter_map(Value::as_str) {
                *counts.entry(name.to_owned()).or_default() += 1;
            }
        }
    }
    for row in reservations.iter_mut().chain(&mut retired) {
        let ambiguous = row["journaled_names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|name| counts.get(*name).is_some_and(|count| *count > 1))
            .collect::<Vec<_>>();
        row["ambiguous_journaled_names"] = json!(ambiguous);
    }
    let attributed = reservations
        .iter()
        .chain(&retired)
        .filter_map(|row| row["journaled_names"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    skipped_names.retain(|name| !attributed.contains(name.as_str()));
    // The lock file of the runs root stands for the directory that Unix locks.
    #[cfg(windows)]
    skipped_names.retain(|name| name != RUNS_LOCK);
    skipped_names.sort();
    let known = reservations
        .iter()
        .chain(&retired)
        .filter_map(|row| row["run"].as_str())
        .collect();
    #[cfg(unix)]
    let (orphans, outside) = unmatched_homes(
        owner_home,
        loop_name,
        (base, count),
        &known,
        Path::new("/usr/bin/podman"),
    )?;
    #[cfg(windows)]
    let (orphans, outside) = unmatched_homes(owner_home, loop_name, &known)?;
    let mut result = json!({"schema":1,"command":"census","loop":loop_name,"unrecorded_homes":orphans,"admission":admission,"allocation":allocation,"reservations":reservations,"retired_records":retired,"skipped_names":skipped_names,"reply_designation_readiness":designation_counts.report(),"wall_seconds":begun.elapsed().as_secs_f64()});
    result["prefix_matches_outside_allocation"] = json!(outside);
    if migration {
        result["mail_migration"] = json!({"records":migration_rows,"unattributed_names":skipped_names,"activation_verified":false});
    }
    Ok(result)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// ´test:unit:census-retired-names-accept-collision-suffixes´
    #[test]
    fn census_retired_names_accept_collision_suffixes() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("owner");
        let parent = fixture.path().join(".cache/tmp");
        let home = parent.join("lane-alpha-left");
        fs::create_dir_all(home.join(".codex")).expect("orphan");
        fs::write(home.join(".codex/auth.json"), b"x").expect("fake marker");
        std::os::unix::fs::symlink(&home, home.join(".claude")).expect("linked Claude folder");
        fs::create_dir(parent.join("lane-alpha-known")).expect("recorded");
        std::os::unix::fs::symlink(&home, parent.join("lane-alpha-alias")).expect("alias");
        fs::create_dir(parent.join("lane-alpha-beta-R")).expect("other loop");
        let runtime = fixture.path().join("runtime");
        fs::write(&runtime, b"#!/bin/sh\nshift\nif [ \"$1\" = /usr/bin/stat ]; then case $5 in *alpha-beta-R) echo 4000;; *) echo 3000;; esac; exit; fi\nexec \"$@\"\n").expect("fixture root");
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("mode");
        let (rows, outside) = unmatched_homes(
            fixture.path(),
            "alpha",
            (3000, 2),
            &["known"].into(),
            &runtime,
        )
        .expect("orphan inventory");
        assert_eq!(outside, 1);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["reason"], "home-link");
        let rows = &rows[1..];
        assert_eq!(rows[0]["run"], "left");
        assert_eq!(rows[0]["projection"], "unmeasurable");
        assert_eq!(rows[0]["unmeasurable_projections"], json!(["claude"]));
        assert_eq!(rows[0]["projections"][0]["present"], true);
        assert!(rows[0]["bytes"].as_u64().is_some_and(|size| size > 0));
        for name in [
            ".retired-run-with-dashes-20-1-2",
            ".retired-run-with-dashes-20-1-2.1",
            ".retired-run-with-dashes-20-1-2.12",
            ".retired-X-20-20-1-2.1",
        ] {
            assert!(retired_name(name), "{name}");
        }
        for name in [
            ".retired-R-21-1-2.1",
            ".retired-R-20-1-2.0",
            ".retired-R-20-1-2.01",
            ".retired-R-20-1-2.x",
            ".retired-R-20-1-2.",
            ".retired-R-20-1-2-1",
            ".retired-X-20-0-1-2",
            ".retired-X-20-21-1-2",
            ".retired-X-20-0-1-2.1",
            ".retired-X-20-21-1-2.1",
        ] {
            assert!(!retired_name(name), "{name}");
        }
    }

    struct RestoreDriver(std::path::PathBuf);

    impl Drop for RestoreDriver {
        fn drop(&mut self) {
            drop(fs::set_permissions(
                &self.0,
                fs::Permissions::from_mode(0o700),
            ));
        }
    }

    /// ´test:unit:census-reads-owner-records-with-unreadable-driver´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn census_reads_owner_records_with_unreadable_driver() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        let home = fixture.path();
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).expect("home mode");
        let config = home.join(".config/loops/alpha");
        fs::create_dir_all(&config).expect("configuration");
        for directory in [
            home.join(".config"),
            home.join(".config/loops"),
            config.clone(),
        ] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("configuration mode");
        }
        let root = home.join("runs");
        fs::create_dir(&root).expect("runs root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("runs mode");
        let registry = home.join(".config/loops/registry.toml");
        fs::write(&registry, format!("namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", uid = 41001, launch = \"src\", runs_root = \"{}\" }}]\n", root.display())).expect("registry");
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o600)).expect("registry mode");
        let allocations = home.join(".config/loops/allocations.toml");
        fs::write(&allocations, "[alpha]\nuids = { base = 3000, count = 2 }\n")
            .expect("allocations");
        fs::set_permissions(&allocations, fs::Permissions::from_mode(0o600))
            .expect("allocation mode");
        let settings = config.join("workers.toml");
        fs::write(&settings, format!("runs_root = \"{}\"\nentry_bin = \"/usr/bin/true\"\ndriver_argv = [\"/usr/bin/true\"]\nimage_digest = \"sha256:{}\"\ntemplate_dir = \"{}\"\nsocket_dir = \"{}\"\nresources = {{ memory_bytes = 2147483648, pids_max = 128, cpu_shares = 512 }}\n", root.display(), "a".repeat(64), home.join("template").display(), home.join("sockets").display())).expect("settings");
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).expect("settings mode");
        assert_ne!(Uid::effective().as_raw(), 41001);
        let driver = root.join("R");
        fs::create_dir(&driver).expect("driver");
        fs::set_permissions(&driver, fs::Permissions::from_mode(0o000)).expect("driver mode");
        let _restore = RestoreDriver(driver);
        let protected = root.join(".launch-R");
        fs::create_dir(&protected).expect("protected evidence directory");
        fs::set_permissions(&protected, fs::Permissions::from_mode(0o700))
            .expect("protected evidence mode");
        let evidence = crate::credential::evidence_for_check(
            &Ok(crate::credential::fixture_report(1_900_000_000)),
            true,
            crate::settings::BoxBackend::Codex,
        )
        .expect("first check evidence");
        crate::credential::publish_evidence(&root.join("R"), &evidence).expect("fixture evidence");
        let pid = std::process::id();
        let start = crate::container_helper::process_start(pid).expect("process start");
        let recovered = root.join(".retired-R-0-4-5");
        fs::create_dir(&recovered).expect("launch recovery path");
        let retried = root.join(".retired-R-0-6-7");
        fs::create_dir(&retried).expect("later retry path");
        publish_reservation(&reservation_path(&root, "R"), &json!({"schema":1,"phase":"started","loop":"alpha","run":"R","worker_uid":3000,"launcher_pid":pid,"launcher_start":start,"observer_state":"not-started","rounds":[{"step":"dispatch"},{"step":"review","reply_designation":{"state":"unmeasured"}},{"step":"close"}],"round_rollback":{"nonce":"a".repeat(64),"before":"{}"},"retirement_absence_plan":{"before":{},"flags":["--confirm-missing-lease"]},"dead_preparation_retired":{"state":"retired-dead-preparation","planned_paths":[{"source":root.join("R"),"target":recovered}]},"retry_retirements":[{"state":"retired-dead-preparation","planned_paths":[{"source":root.join("R"),"target":retried}]}],"plan":{}})).expect("reservation");
        publish_reservation(&reservation_path(&root, "T"), &json!({"schema":1,"phase":"started","loop":"alpha","run":"T","worker_uid":3001,"observer_state":"not-started","rounds":[{"step":"dispatch","reply_designation":{"state":"unmeasured"}}],"round_rollback":{"nonce":"b".repeat(64),"before":"{}"},"dispatch_intent":{"nonce":"b".repeat(64)},"plan":{}})).expect("stranded rollback");
        let retired_path = root.join(".retired-S-20-1-2");
        let retired_driver = root.join(".retired-S-0-1-2");
        fs::create_dir(&retired_driver).expect("retired driver");
        let lease = root.join(".prepare-S.lock");
        std::os::unix::fs::symlink("missing-target", &lease)
            .expect("lease name without readable target");
        fs::write(root.join(".prepare-orphan.lock"), b"").expect("orphan lease");
        publish_reservation(&retired_path, &json!({"schema":1,"phase":"retired","loop":"alpha","run":"S","worker_uid":3001,"observer_state":"not-started","rounds":[{"step":"dispatch","reply_designation":{"state":"unmeasured"}},{"step":"close"}],"current_retirement":{"reservation_path":{"target":retired_path},"planned_paths":[{"source":root.join("S"),"target":retired_driver},{"source":root.join("shared"),"target":retried}]},"plan":{}})).expect("retired record");
        for (name, phase) in [
            (".census-rewrite-R.json", "pending"),
            (".retire-rewrite-R.json", "pending"),
            (".retire-node-rewrite.json", "pending"),
            (".census-rewrite-S.json", "complete"),
        ] {
            publish_reservation(
                &root.join(name),
                &json!({"schema":1,"phase":phase,"plan":if name == ".retire-node-rewrite.json" {
                    json!({"files":[{"path":reservation_path(&root, "R")},{"path":reservation_path(&root, "T")}]})
                } else {json!({"before":{}})}}),
            )
            .expect("rewrite journal");
        }
        let before = fs::read(reservation_path(&root, "R")).expect("before census");
        admission::set(home, "alpha", true).expect("paused admission");
        let report = run(home, "alpha").expect("census");
        assert_eq!(
            fs::read(reservation_path(&root, "R")).expect("after census"),
            before
        );
        assert_eq!(
            report["reply_designation_readiness"]["rows_without_member"],
            json!({"live":2,"retired":1})
        );
        assert_eq!(
            report["reply_designation_readiness"]["pending_rollback_before_images"],
            1
        );
        assert_eq!(
            report["reply_designation_readiness"]["stranded_rollback_before_images"],
            1
        );
        assert_eq!(report["reply_designation_readiness"]["retained_records"], 3);
        assert!(
            report["reply_designation_readiness"]["retained_bytes"]
                .as_u64()
                .unwrap_or_default()
                > 0
        );
        assert_eq!(
            report["reply_designation_readiness"]["pending_absence_plans"],
            1
        );
        assert_eq!(
            report["reply_designation_readiness"]["pending_rewrite_transactions"],
            json!({"census":1,"retirement":1,"node_retirement":1,"reply_rows":0})
        );
        let blockers = report["reply_designation_readiness"]["blockers"]
            .as_array()
            .expect("blockers");
        for (kind, run, command) in [
            (
                "pending-absence-plan",
                "R",
                "superloop-lane retire alpha R --confirm-missing-lease --dry-run",
            ),
            (
                "pending-census-rewrite",
                "R",
                "superloop-lane census rewrite alpha R --dry-run",
            ),
            (
                "pending-retirement-rewrite",
                "R",
                "superloop-lane retire rewrite alpha R --dry-run",
            ),
            (
                "pending-node-retirement-rewrite",
                "R",
                "superloop-lane retire rewrite-node alpha --dry-run",
            ),
            (
                "pending-node-retirement-rewrite",
                "T",
                "superloop-lane retire rewrite-node alpha --dry-run",
            ),
        ] {
            assert!(
                blockers.iter().any(|row| row["kind"] == kind
                    && row["run"] == run
                    && row["next_command"] == command
                    && row["apply_command"] == command.replace("--dry-run", "--expect-digest HEX")),
                "missing {kind} for {run}"
            );
        }
        assert!(
            report["reply_designation_readiness"]["rollback_evidence"]
                .as_array()
                .expect("rollback evidence")
                .iter()
                .any(|row| row["kind"] == "rollback-after-dispatch-intent" && row["run"] == "T")
        );
        assert_eq!(
            blockers
                .iter()
                .filter(|row| row["kind"] == "rounds-without-member"
                    && row["run"] == "R"
                    && row["count"] == 2)
                .count(),
            1
        );
        assert_eq!(
            blockers
                .iter()
                .filter(|row| row["kind"] == "rounds-without-member"
                    && row["run"] == "S"
                    && row["count"] == 1)
                .count(),
            1
        );
        assert_eq!(report["admission"]["state"], "paused");
        assert_eq!(
            report["reservations"][0]["identities"]["launcher"]["presence"],
            "present"
        );
        assert_eq!(report["retired_records"][0]["run"], "S");
        assert_eq!(
            report["reservations"][0]["credential_refresh"],
            json!({"state":"measured","reason":"measured","expires_unix":1_900_000_000_u64,
                "refresh_due_unix":1_899_999_400_u64,"evidence_state":"current","refused":null})
        );
        assert_eq!(
            report["retired_records"][0]["credential_refresh"],
            unavailable("unmeasured", "retired")
        );
        assert_eq!(
            report["reservations"][0]["journaled_names"],
            json!([".retired-R-0-4-5", ".retired-R-0-6-7"])
        );
        assert_eq!(
            report["retired_records"][0]["journaled_names"],
            json!([".prepare-S.lock", ".retired-R-0-6-7", ".retired-S-0-1-2"])
        );
        assert_eq!(
            report["reservations"][0]["ambiguous_journaled_names"],
            json!([".retired-R-0-6-7"])
        );
        assert_eq!(
            report["retired_records"][0]["ambiguous_journaled_names"],
            json!([".retired-R-0-6-7"])
        );
        assert!(
            report["skipped_names"]
                .as_array()
                .expect("skipped")
                .contains(&json!(".prepare-orphan.lock"))
        );
        assert!(
            report["skipped_names"]
                .as_array()
                .expect("skipped")
                .iter()
                .any(|name| name == "R")
        );
        publish_reservation(
            &root.join(".retire-node-rewrite.json"),
            &json!({
                "schema":2,"phase":"pending","plan":{"files":[]},
                "manifest":[{"path":reservation_path(&root,"R")},
                    {"path":reservation_path(&root,"T")}]}
            ),
        )
        .expect("schema 2 rewrite journal");
        let schema_two = run(home, "alpha").expect("schema 2 census");
        assert_eq!(
            schema_two["reply_designation_readiness"]["pending_rewrite_transactions"]["node_retirement"],
            1
        );
        assert_eq!(
            schema_two["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .filter(|row| row["kind"] == "pending-node-retirement-rewrite")
                .count(),
            2
        );
        let reused_retired = root.join(".retired-R-20-3-4");
        publish_reservation(&reused_retired, &json!({"schema":1,"phase":"retired","loop":"alpha","run":"R","worker_uid":3001,"observer_state":"not-started","current_retirement":{"reservation_path":{"target":reused_retired},"planned_paths":[]},"plan":{}})).expect("retired reuse record");
        let overlap_report = run(home, "alpha").expect("reused live run census");
        let retired_r = overlap_report["retired_records"]
            .as_array()
            .expect("retired rows")
            .iter()
            .find(|row| row["run"] == "R")
            .expect("retired R");
        assert_eq!(
            retired_r["credential_refresh"],
            unavailable("unmeasured", "retired")
        );
        assert_eq!(
            overlap_report["reservations"][0]["credential_refresh"]["expires_unix"],
            1_900_000_000_u64
        );
        let mut vendor_report = crate::credential::fixture_report(1_900_000_000);
        vendor_report.authority_failure = Some(LaneError::input(
            "credential-refresh",
            "fixture vendor refusal",
        ));
        let vendor_evidence = crate::credential::evidence_for_check(
            &Ok(vendor_report),
            false,
            crate::settings::BoxBackend::Codex,
        )
        .expect("vendor refusal evidence");
        crate::credential::publish_evidence(&root.join("R"), &vendor_evidence)
            .expect("vendor refusal publication");
        let vendor_report = run(home, "alpha").expect("vendor refusal census");
        assert_eq!(
            vendor_report["reservations"][0]["credential_refresh"],
            json!({"state":"measured","reason":"measured","expires_unix":1_900_000_000_u64,
                "refresh_due_unix":1_899_999_400_u64,"evidence_state":"refused","refused":"credential-refresh"})
        );
        let source_error = LaneError::input("credential-sign-in", "source cannot be read");
        let failure_evidence = crate::credential::evidence_for_check(
            &Err(source_error),
            false,
            crate::settings::BoxBackend::Codex,
        )
        .expect("failed check evidence");
        crate::credential::publish_evidence(&root.join("R"), &failure_evidence)
            .expect("failed check replaces measurement");
        let failed_check_report = run(home, "alpha").expect("refused check census");
        assert_eq!(
            failed_check_report["reservations"][0]["credential_refresh"],
            json!({"state":"unmeasured","reason":"helper-could-not-measure","expires_unix":null,
                "refresh_due_unix":null,"evidence_state":"refused","refused":"credential-sign-in"})
        );
        assert_eq!(
            failed_check_report["retired_records"]
                .as_array()
                .expect("retired rows")
                .iter()
                .find(|row| row["run"] == "R")
                .expect("retired R")["credential_refresh"],
            unavailable("unmeasured", "retired")
        );
        fs::write(protected.join("credential-refresh.json"), json!({"schema":1,"host":crate::credential::REFRESH_HOST,"state":"published","run_refusals":[]}).to_string()).expect("base evidence shape");
        let historical = run(home, "alpha").expect("historical evidence census");
        assert_eq!(
            historical["reservations"][0]["credential_refresh"],
            json!({
                "state":"unmeasured","reason":"historical-envelope:four-key-run-refusals",
                "expires_unix":null,"refresh_due_unix":null,"evidence_state":"published","refused":null
            })
        );
        let live_path = reservation_path(&root, "R");
        let mut stranded = read_reservation_for_conversion(&live_path)
            .expect("reservation read")
            .expect("reservation");
        stranded["phase"] = json!("preparing");
        stranded["launcher_pid"] = Value::Null;
        stranded["launcher_start"] = Value::Null;
        publish_reservation(&live_path, &stranded).expect("stranded preparation");
        let absent = run(home, "alpha").expect("absent lease census");
        assert!(
            absent["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .any(|row| row["kind"] == "preparing-without-lease-or-launcher"
                    && row["run"] == "R"
                    && row["next_command"].is_null()
                    && row["clears_by"].as_str().is_some_and(
                        |text| text.contains("no command of this program converts it")
                    ))
        );
        let lease = root.join(".prepare-R.lock");
        fs::write(&lease, b"").expect("unheld lease");
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o600)).expect("lease mode");
        let unheld = run(home, "alpha").expect("unheld lease census");
        assert!(
            unheld["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .any(|row| row["kind"] == "preparing-without-launch"
                    && row["run"] == "R"
                    && row["next_command"] == "superloop-lane retire alpha R --dry-run")
        );
        let held = super::retire::probe_retirement_lease(&root, "R", Uid::effective().as_raw())
            .expect("probe lease")
            .expect("lease");
        let busy = run(home, "alpha").expect("held lease census");
        assert!(
            !busy["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .any(|row| row["run"] == "R" && row["kind"] == "preparing-without-launch")
        );
        assert!(
            !busy["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .any(|row| row["run"] == "R" && row["kind"] == "preparing-lease-unmeasured")
        );
        drop(held);
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o644))
            .expect("unmeasurable lease mode");
        let unmeasured = run(home, "alpha").expect("unmeasurable lease census");
        assert!(
            unmeasured["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .any(|row| row["run"] == "R" && row["kind"] == "preparing-lease-unmeasured")
        );
        assert!(
            !unmeasured["reply_designation_readiness"]["blockers"]
                .as_array()
                .expect("blockers")
                .iter()
                .any(|row| row["run"] == "R" && row["kind"] == "preparing-without-launch")
        );
        let rewrite = root.join(".retire-rewrite-R.json");
        publish_reservation(&rewrite, &json!({"schema":1,"phase":"unknown"}))
            .expect("unknown phase journal");
        assert_eq!(
            run(home, "alpha").expect_err("unknown phase refuses").kind,
            "census-record"
        );
        fs::write(&rewrite, b"malformed").expect("corrupt journal");
        assert_eq!(
            run(home, "alpha")
                .expect_err("malformed journal refuses")
                .kind,
            "census-record"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use serde_json::json;
    use superloop_cli_common::platform::{
        access::AccessPolicy,
        identity::{Principal, Role},
    };

    use super::unmatched_homes;
    use crate::pinned::fixtures::{file, folder, junction, private};

    /// ´test:unit:windows-census-lists-unrecorded-homes-by-their-rule´
    #[test]
    fn windows_census_lists_unrecorded_homes_by_their_rule() {
        let fixture = tempfile::tempdir().expect("owner");
        let none = std::collections::BTreeSet::new();
        let absent = unmatched_homes(fixture.path(), "alpha", &none).expect("no cache");
        assert_eq!(absent, (Vec::new(), 0));
        let cache = folder(fixture.path(), ".cache", &private());
        let parent = folder(&cache, "tmp", &private());
        let rule = |loop_name: &str, run: &str| {
            AccessPolicy::owner_and_readers(
                Principal::current().expect("owner identity"),
                Principal::for_role(loop_name, Role::Run(run)).expect("run identity"),
            )
        };
        let home = folder(&parent, "lane-alpha-left", &rule("alpha", "left"));
        let state = folder(&home, ".codex", &private());
        file(&state, "auth.json", &private(), b"x");
        junction(&home.join(".claude"), &state);
        folder(&parent, "lane-alpha-known", &rule("alpha", "known"));
        folder(&parent, "lane-alpha-beta-r1", &rule("alpha-beta", "r1"));
        folder(&parent, "lane-alpha-stray", &private());
        junction(&parent.join("lane-alpha-alias"), &home);

        let (rows, outside) =
            unmatched_homes(fixture.path(), "alpha", &["known"].into()).expect("inventory");
        assert_eq!(outside, 1);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(rows[0]["reason"], "home-link");
        assert_eq!(rows[1]["run"], "left");
        assert_eq!(rows[1]["bytes"], 1);
        assert_eq!(rows[1]["projections"][0]["name"], "auth.json");
        assert_eq!(rows[1]["projection"], "unmeasurable");
        assert_eq!(rows[1]["unmeasurable_projections"], json!(["claude"]));
        assert_eq!(rows[2]["run"], "stray");
        assert_eq!(rows[2]["reason"], "owner-unknown");
    }
}
