//! What a plan starts: the container runtime of Linux or a confined Windows process.
//!
//! The confined record holds names, paths and roles only. It opens nothing and stores no
//! identifier, so a saved plan can be read, compared and checked again before a start.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use superloop_cli_common::platform::access::{Reach, Rights};
use superloop_cli_common::platform::confine::{Confinement, Network, PathGrant};
use superloop_cli_common::platform::identity::{IdentityError, Role, profile_name};
use superloop_cli_common::platform::unit::{Limits, Priority, StartRecord, Stream};

use crate::engine_gate::{Starter, confined_gate};
use crate::error::LaneError;
use crate::host_refusal::{detail, refused};
use crate::settings::Resources;

/// Instructions for a confined worker, whose paths are relative to its home.
pub const WORKER_CHARTER: &str = include_str!("../data/worker-AGENTS-confined.md");

/// The start form of one saved plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Engine {
    /// The argument vector of a container runtime. Windows plans it for no run.
    ContainerBox { argv: Vec<String> },
    /// A process under the container profile of its run.
    Confined(Box<ConfinedPlan>),
}

impl Engine {
    /// Read the start form of a plan document. A document without one predates the choice
    /// and names a container runtime.
    ///
    /// # Errors
    ///
    /// Refuses an unknown form, a malformed record, and a confined record that describes
    /// another run than its document. A confined document with a workspace declaration is
    /// refused as well, because the record has no field for it and a start would drop it;
    /// a malformed declaration keeps the refusal of its reader.
    pub fn from_plan(document: &Value) -> Result<Self, LaneError> {
        let refusal = |reason: String| LaneError::input("engine", reason);
        match document.get("engine").map(Value::as_str) {
            None | Some(Some("container-box")) => {
                serde_json::from_value(document["runtime_argv"].clone())
                    .map(|argv| Self::ContainerBox { argv })
                    .map_err(|error| refusal(format!("runtime_argv: {error}")))
            }
            Some(Some("confined")) => {
                if crate::plan::workspace_snapshot(document)?.is_some() {
                    return Err(refused(
                        "a declared workspace",
                        "file handles of a Linux file system",
                    ));
                }
                let plan: ConfinedPlan = serde_json::from_value(document["confinement"].clone())
                    .map_err(|error| refusal(format!("confinement: {error}")))?;
                plan.check_document(document)?;
                Ok(Self::Confined(Box::new(plan)))
            }
            Some(_) => Err(refusal("plan names no known engine".to_owned())),
        }
    }
}

/// Everything that a confined start depends on, without open objects.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfinedPlan {
    pub arguments: Vec<String>,
    pub backend: String,
    pub directory: PathBuf,
    /// The complete environment of the worker.
    pub environment: BTreeMap<String, String>,
    pub grants: Vec<PlannedGrant>,
    /// Disposable home of the run.
    pub home: PathBuf,
    /// Name of the kill unit.
    pub job: String,
    pub limits: PlannedLimits,
    pub network: PlannedNetwork,
    pub program: PinnedProgram,
    pub role: WorkerRole,
    /// Folder of the installed vendor programs.
    pub tools: PathBuf,
}

/// The role from which the worker's container profile is derived at the start.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum WorkerRole {
    Run {
        #[serde(rename = "loop")]
        loop_name: String,
        run: String,
    },
}

/// A program and the digest of the bytes that were planned.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedProgram {
    pub path: PathBuf,
    pub sha256: String,
}

/// One path that the worker's profile may use.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedGrant {
    pub path: PathBuf,
    pub reach: PlannedReach,
    pub rights: PlannedRights,
}

/// The rights that a plan can give. The right to change a rule has no planned form.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlannedRights {
    Read,
    Modify,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlannedReach {
    /// The object alone.
    Object,
    /// The object and what is created below it after the start.
    Subtree,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlannedNetwork {
    None,
    /// The named channel of the run's vendor proxy.
    ViaChannel(String),
    Open,
}

/// Limits of the whole kill unit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedLimits {
    /// Step from 1 to 9 in which the host shares the processor.
    pub cpu_weight_step: u8,
    /// Committed memory; an allocation above it fails.
    pub memory_bytes: u64,
    pub processes: u32,
}

impl From<&Resources> for PlannedLimits {
    fn from(resources: &Resources) -> Self {
        Self {
            cpu_weight_step: resources.cpu_weight_step(),
            memory_bytes: resources.memory_bytes,
            processes: resources.pids_max,
        }
    }
}

/// The resources of a plan document with the weights that follow from the shares.
pub(crate) fn resource_record(resources: &Resources) -> Value {
    json!({
        "cpu_shares": resources.cpu_shares,
        "cpu_weight_requested": resources.cpu_weight_requested(),
        "cpu_weight_step": resources.cpu_weight_step(),
        "memory_bytes": resources.memory_bytes,
        "pids_max": resources.pids_max,
    })
}

fn recorded_resources(record: &Value) -> Option<Resources> {
    let count = |key: &str| u32::try_from(record[key].as_u64()?).ok();
    Some(Resources {
        memory_bytes: record["memory_bytes"].as_u64()?,
        pids_max: count("pids_max")?,
        cpu_shares: count("cpu_shares")?,
    })
}

impl ConfinedPlan {
    /// Compare the record with the document that carries it.
    fn check_document(&self, document: &Value) -> Result<(), LaneError> {
        let refusal = |field: &str| {
            LaneError::input("engine", format!("confinement and plan differ in {field}"))
        };
        let WorkerRole::Run { loop_name, run } = &self.role;
        for (field, value) in [
            ("backend", &self.backend),
            ("loop", loop_name),
            ("run", run),
        ] {
            if document[field].as_str() != Some(value) {
                return Err(refusal(field));
            }
        }
        if document["home"].as_str().map(PathBuf::from).as_ref() != Some(&self.home) {
            return Err(refusal("home"));
        }
        let hosts = document["vendor_hosts"]
            .as_array()
            .ok_or_else(|| refusal("vendor_hosts"))?;
        if hosts.is_empty() != (self.network == PlannedNetwork::None) {
            return Err(refusal("vendor_hosts"));
        }
        let resources = recorded_resources(&document["resources"])
            .filter(|resources| document["resources"] == resource_record(resources))
            .ok_or_else(|| refusal("resources"))?;
        if self.limits != PlannedLimits::from(&resources) {
            return Err(refusal("resources"));
        }
        Ok(())
    }

    /// Check the record again and turn it into the start and its confinement.
    ///
    /// The worker's streams are pipes, and it receives a stop event because its console is
    /// not the caller's. It runs below the normal priority class, as boxed workers do. The
    /// caller compares the program with its digest and creates the profile first.
    ///
    /// # Errors
    ///
    /// Every refusal of [`confined_gate`], so no record starts that the gate refuses. What
    /// only the plan document shows is refused by [`Engine::from_plan`], through which a
    /// saved plan is read.
    pub fn to_start(&self, starter: &Starter) -> Result<(StartRecord, Confinement), LaneError> {
        confined_gate(self, starter)?;
        let WorkerRole::Run { loop_name, run } = &self.role;
        let record = StartRecord {
            program: self.program.path.clone(),
            arguments: self.arguments.iter().map(Into::into).collect(),
            environment: self
                .environment
                .iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
            directory: self.directory.clone(),
            inherited: Vec::new(),
            stdin: Stream::Pipe,
            stdout: Stream::Pipe,
            stderr: Stream::Pipe,
            priority: Priority::BelowNormal,
            limits: Limits {
                memory_bytes: Some(self.limits.memory_bytes),
                processes: Some(self.limits.processes),
                cpu_weight: Some(self.limits.cpu_weight_step),
            },
            stop_event: true,
            name: Some(self.job.clone()),
        };
        let confinement = Confinement {
            profile: run_profile(loop_name, run)?,
            network: match &self.network {
                PlannedNetwork::None => Network::None,
                PlannedNetwork::ViaChannel(name) => Network::ViaChannel(name.clone()),
                PlannedNetwork::Open => Network::Open,
            },
            grants: self.grants.iter().map(PlannedGrant::to_grant).collect(),
        };
        Ok((record, confinement))
    }
}

impl PlannedGrant {
    fn to_grant(&self) -> PathGrant {
        PathGrant {
            path: self.path.clone(),
            rights: match self.rights {
                PlannedRights::Read => Rights::Read,
                PlannedRights::Modify => Rights::Modify,
            },
            reach: match self.reach {
                PlannedReach::Object => Reach::Object,
                PlannedReach::Subtree => Reach::Subtree,
            },
        }
    }
}

/// The container profile of one run.
///
/// # Errors
///
/// Refuses names that do not fit a profile, upper case among them.
pub fn run_profile(loop_name: &str, run: &str) -> Result<String, LaneError> {
    profile_name(loop_name, Role::Run(run)).map_err(|error| match error {
        IdentityError::RoleName => LaneError::input(
            "name-not-representable",
            format!("loop {loop_name} and run {run} do not fit a container profile"),
        ),
        error => LaneError::input("worker-identity", detail(&error)),
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use serde_json::{Value, json};
    use superloop_cli_common::platform::access::{Reach, Rights};
    use superloop_cli_common::platform::confine::Network;
    use superloop_cli_common::platform::unit::{Priority, Stream};

    use super::{Engine, WORKER_CHARTER, run_profile};
    use crate::engine_gate::fixtures::{CLAUDE, CODEX, confined, document, starter};

    /// ´test:unit:windows-plan-without-an-engine-names-a-container-runtime´
    #[test]
    fn windows_plan_without_an_engine_names_a_container_runtime() {
        let argv = json!({"runtime_argv": ["podman", "run"]});
        let mut named = argv.clone();
        named["engine"] = json!("container-box");
        for plan in [argv, named] {
            assert_eq!(
                Engine::from_plan(&plan).expect("container runtime"),
                Engine::ContainerBox {
                    argv: vec!["podman".to_owned(), "run".to_owned()]
                }
            );
        }
        for plan in [
            json!({}),
            json!({"engine": "container-box"}),
            json!({"engine": null, "runtime_argv": []}),
            json!({"engine": "other", "runtime_argv": []}),
            json!({"engine": "confined", "runtime_argv": []}),
        ] {
            assert_eq!(
                Engine::from_plan(&plan).expect_err("no engine").kind,
                "engine"
            );
        }
    }

    /// ´test:unit:windows-confined-record-belongs-to-its-document´
    #[test]
    fn windows_confined_record_belongs_to_its_document() {
        for text in [CODEX, CLAUDE] {
            let plan = document(text);
            assert!(matches!(Engine::from_plan(&plan), Ok(Engine::Confined(_))));
            for (field, value) in [
                ("loop", json!("beta")),
                ("run", json!("r2")),
                ("backend", json!("other")),
                ("home", json!(r"C:\profiles\owner\.cache\tmp\lane-alpha-r2")),
                ("vendor_hosts", Value::Null),
                ("resources", Value::Null),
            ] {
                let mut other = plan.clone();
                other[field] = value;
                let error = Engine::from_plan(&other).expect_err("another run");
                assert_eq!(error.kind, "engine", "{field}");
                assert!(error.detail.contains(field), "{error}");
            }
        }
        // The record cannot carry a workspace, so no reader may drop its declaration. The
        // fixture workspace belongs to run R.
        let mut declared = document(CLAUDE);
        declared["run"] = json!("R");
        declared["compute_workspace"] = crate::plan::fixture_workspace_snapshot();
        let error = Engine::from_plan(&declared).expect_err("declared workspace");
        assert_eq!(
            (error.status, error.line().as_str()),
            (
                2,
                "host-unsupported: a declared workspace requires file handles of a Linux file system"
            )
        );
        declared["compute_workspace"] = Value::Null;
        assert_eq!(
            Engine::from_plan(&declared)
                .expect_err("malformed workspace")
                .kind,
            "door-workspace-protocol-refusal"
        );
        // A plan with vendor hosts cannot drop its proxy to pass for one without them.
        let mut without = document(CODEX);
        without["confinement"]["network"] = json!("none");
        assert!(Engine::from_plan(&without).is_err());
        let mut unknown = document(CLAUDE);
        unknown["confinement"]["extra"] = json!(true);
        assert!(Engine::from_plan(&unknown).is_err());
        let mut full = document(CLAUDE);
        full["confinement"]["grants"][0]["rights"] = json!("full");
        assert!(Engine::from_plan(&full).is_err());
    }

    /// ´test:unit:windows-confined-start-takes-every-planned-value´
    #[test]
    fn windows_confined_start_takes_every_planned_value() {
        let plan = confined(CLAUDE);
        let (record, confinement) = plan.to_start(&starter()).expect("start");
        assert_eq!(record.program, plan.program.path);
        assert_eq!(
            record.arguments,
            plan.arguments
                .iter()
                .map(OsString::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(record.environment.len(), plan.environment.len());
        assert!(record.environment.iter().all(|(name, value)| {
            plan.environment
                .get(name.to_str().expect("name"))
                .is_some_and(|planned| value == planned.as_str())
        }));
        assert_eq!(record.directory, plan.directory);
        assert!(record.inherited.is_empty() && record.stop_event);
        assert!(
            [&record.stdin, &record.stdout, &record.stderr]
                .iter()
                .all(|stream| matches!(stream, Stream::Pipe))
        );
        assert_eq!(record.priority, Priority::BelowNormal);
        assert_eq!(record.limits.memory_bytes, Some(2_147_483_648));
        assert_eq!(record.limits.processes, Some(128));
        assert_eq!(record.limits.cpu_weight, Some(5));
        assert_eq!(
            record.name.as_deref(),
            Some("superloop-lane-alpha-r1-attempt-1")
        );
        assert_eq!(confinement.profile, "superloop.alpha.run.r1");
        assert_eq!(confinement.network, Network::None);
        assert_eq!(confinement.grants.len(), plan.grants.len());
        for (grant, planned) in confinement.grants.iter().zip(&plan.grants) {
            assert_eq!(grant.path, planned.path);
            let writable = grant.path.ends_with(".claude")
                || grant.path.ends_with(r".cache\work")
                || grant.path.ends_with(r".cache\tmp")
                || grant.path.ends_with(r".local\outbox")
                || grant.path.ends_with(r".local\sources");
            assert_eq!(
                (grant.rights, grant.reach),
                if writable {
                    (Rights::Modify, Reach::Subtree)
                } else {
                    (Rights::Read, Reach::Object)
                },
                "{}",
                grant.path.display()
            );
        }
    }

    /// ´test:unit:windows-confined-start-repeats-the-gate´
    #[test]
    fn windows_confined_start_repeats_the_gate() {
        let refused = confined(CODEX).to_start(&starter()).expect_err("vendor");
        assert_eq!(refused.kind, "unmeasured-combination");
        let mut changed = confined(CLAUDE);
        changed.program.sha256.clear();
        let refused = changed.to_start(&starter()).expect_err("changed record");
        assert_eq!((refused.status, refused.kind), (2, "unpinned-program"));
    }

    /// ´test:unit:windows-run-profile-refuses-names-that-do-not-fit´
    #[test]
    fn windows_run_profile_refuses_names_that_do_not_fit() {
        assert_eq!(
            run_profile("alpha", "r1").expect("profile"),
            "superloop.alpha.run.r1"
        );
        for run in ["R1", "r1.", &"r".repeat(60)] {
            let error = run_profile("alpha", run).expect_err("unfit run");
            assert_eq!((error.status, error.kind), (2, "name-not-representable"));
        }
    }

    /// ´test:unit:windows-confined-charter-names-no-box-path´
    #[test]
    fn windows_confined_charter_names_no_box_path() {
        for text in ["/mail", "/home/worker", "/run/worker"] {
            assert!(!WORKER_CHARTER.contains(text), "{text}");
        }
        for rule in [
            "`brief.txt`",
            "`mail/inbox`",
            "`mail/outbox`",
            "`Stop: yes`",
        ] {
            assert!(WORKER_CHARTER.contains(rule), "{rule}");
        }
    }
}
