//! Remove an exercise client's own probe and name stale labeled probes.

#[cfg(unix)]
use crate::build;
use crate::error::LaneError;
#[cfg(windows)]
use crate::host_refusal::{detail, refused};
#[cfg(unix)]
use nix::unistd::Uid;
use serde_json::{Value, json};
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::Path;
#[cfg(windows)]
use std::time::{Duration, Instant};
#[cfg(windows)]
use superloop_cli_common::platform::unit::{StartRecord, Unit, spawn};

const LABEL: &str = "org.superloop.probe";
#[cfg(unix)]
const IDENTITY_LABEL: &str = "org.superloop.probe.identity";
#[cfg(unix)]
const CLIENT_BOUND_SECONDS: u64 = 125;
/// Bound of a forced end, as for the removal of a container.
#[cfg(windows)]
const END_BOUND: Duration = Duration::from_secs(30);
/// Exit status of a probe that its client ended.
#[cfg(windows)]
const STOPPED: u32 = 1;

pub(super) fn identity(loop_name: &str, run: &str) -> String {
    format!("{loop_name}/{run}")
}

#[cfg(unix)]
pub(super) fn identity_option(loop_name: &str, run: &str) -> String {
    format!("--label={IDENTITY_LABEL}={}", identity(loop_name, run))
}

pub(super) struct ProbeSurvivors {
    pub rows: Vec<Value>,
    pub total: usize,
}

/// The first process of a probe and everything below it, in one named kill unit.
///
/// The client that started the probe owns it. The host ends every process of the unit
/// with this value, so a client that dies leaves no probe behind.
#[cfg(windows)]
#[derive(Debug)]
pub(super) struct Probe {
    unit: Unit,
    name: String,
    kind: String,
    identity: String,
    started: Instant,
}

#[cfg(windows)]
impl Probe {
    /// Start a probe in the unit that its record names.
    ///
    /// # Errors
    ///
    /// Refuses a record without a plain unit name, a taken name, and a failed start.
    pub fn start(
        record: StartRecord,
        kind: &str,
        loop_name: &str,
        run: &str,
    ) -> Result<Self, LaneError> {
        let name = record
            .name
            .clone()
            .filter(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            .ok_or_else(|| LaneError::input("exercise-probe", "probe name is absent or invalid"))?;
        let unit = spawn(record)
            .map_err(|error| LaneError::operation("exercise-probe-start", detail(&error)))?;
        Ok(Self {
            unit,
            name,
            kind: kind.to_owned(),
            identity: identity(loop_name, run),
            started: Instant::now(),
        })
    }

    /// Name the active processes of the unit, also after its first process has ended.
    ///
    /// # Errors
    ///
    /// Reports an unreadable list, which is no empty one.
    pub fn survivors(&self) -> Result<ProbeSurvivors, LaneError> {
        let processes = self
            .unit
            .process_ids()
            .map_err(|error| LaneError::operation("reaping-probe-list", detail(&error)))?;
        let age = format!("{} seconds", self.started.elapsed().as_secs());
        let label = format!("{LABEL}={}", self.kind);
        let rows = processes
            .iter()
            .take(64)
            .map(|id| {
                json!({"id":id,"label":label,"identity":self.identity,"unit_name":self.name,"age":age})
            })
            .collect();
        Ok(ProbeSurvivors {
            rows,
            total: processes.len(),
        })
    }

    /// End every process of the unit and confirm that each has released its files.
    ///
    /// # Errors
    ///
    /// Reports a refused end, an unreadable list, and a process that outlives the bound.
    pub fn remove(self) -> Result<(), LaneError> {
        let failed = |reason: String| LaneError::operation("exercise-probe-remove", reason);
        match self.unit.end(STOPPED, END_BOUND) {
            Ok(true) => Ok(()),
            Ok(false) => Err(failed(format!("{}: a process outlived its end", self.name))),
            Err(error) => Err(failed(detail(&error))),
        }
    }
}

/// Refuse to list the probes of other clients. A unit is opened by its name through a
/// recorded process, and a client records neither for its probes.
///
/// # Errors
///
/// Always refuses; no list is taken for an empty one.
#[cfg(windows)]
pub(super) fn survivors(_loop_name: &str, _run: &str) -> Result<ProbeSurvivors, LaneError> {
    Err(refused(
        "probe list",
        "a record of the probes that other clients started",
    ))
}

pub(super) fn name<'a>(words: &'a [String], prefix: &str) -> Result<&'a str, LaneError> {
    words
        .iter()
        .find_map(|word| word.strip_prefix("--name="))
        .filter(|name| {
            name.starts_with(prefix)
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .ok_or_else(|| LaneError::input("exercise-probe", "probe name is absent or invalid"))
}

/// Remove only the probe whose exact name and probe label match this client.
///
/// # Errors
///
/// Refuses an unverified Podman program, malformed identity, or failed cleanup.
#[cfg(unix)]
pub(super) fn remove(
    program: &Path,
    owner_home: &Path,
    environment: &BTreeMap<String, String>,
    name: &str,
    kind: &str,
    loop_name: &str,
    run: &str,
) -> Result<(), LaneError> {
    crate::pinned::owner_executable(program, Uid::effective().as_raw())?;
    let output = build::run_checked(
        program,
        vec![
            "ps".into(),
            "--all".into(),
            "--no-trunc".into(),
            "--filter".into(),
            format!("label={LABEL}={kind}"),
            "--filter".into(),
            format!("label={IDENTITY_LABEL}={}", identity(loop_name, run)),
            "--filter".into(),
            format!("name=^{name}$"),
            "--format".into(),
            "{{.ID}}".into(),
        ],
        environment,
        owner_home,
        30,
        "exercise-probe-list",
    )?;
    let mut ids = output.lines();
    let Some(id) = ids.next() else {
        return Ok(());
    };
    if ids.next().is_some() || !valid_id(id) {
        return Err(LaneError::input(
            "exercise-probe",
            "probe lookup returned an invalid identity",
        ));
    }
    build::run_checked(
        program,
        vec![
            "rm".into(),
            "--force".into(),
            "--ignore".into(),
            "--time=0".into(),
            id.into(),
        ],
        environment,
        owner_home,
        30,
        "exercise-probe-remove",
    )?;
    Ok(())
}

#[cfg(unix)]
fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Find probes older than the client's run and cleanup bound for one run.
///
/// # Errors
///
/// Refuses an unverified program, failed listing, or malformed bounded output.
#[cfg(unix)]
pub(super) fn survivors(
    program: &Path,
    owner_home: &Path,
    loop_name: &str,
    run: &str,
) -> Result<ProbeSurvivors, LaneError> {
    crate::pinned::owner_executable(program, Uid::effective().as_raw())?;
    let output = build::run_checked(
        program,
        survivor_argv(loop_name, run),
        &build::podman_environment(owner_home)?,
        owner_home,
        30,
        "reaping-probe-list",
    )?;
    parse_survivors(&output, &identity(loop_name, run))
}

#[cfg(unix)]
fn survivor_argv(loop_name: &str, run: &str) -> Vec<String> {
    vec![
        "ps".into(),
        "--all".into(),
        "--no-trunc".into(),
        "--filter".into(),
        format!("label={LABEL}"),
        "--filter".into(),
        format!("label={IDENTITY_LABEL}={}", identity(loop_name, run)),
        "--filter".into(),
        format!("until={CLIENT_BOUND_SECONDS}s"),
        "--format".into(),
        "{{.ID}}\t{{.Names}}\t{{.CreatedHuman}}\t{{.Label \"org.superloop.probe\"}}\t{{.Label \"org.superloop.probe.identity\"}}".into(),
    ]
}

#[cfg(unix)]
fn parse_survivors(output: &str, identity: &str) -> Result<ProbeSurvivors, LaneError> {
    let mut rows = Vec::new();
    let mut total = 0;
    for line in output.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 5
            || !valid_id(fields[0])
            || fields[1].is_empty()
            || fields[2].is_empty()
            || fields[3].is_empty()
            || fields[4].is_empty()
        {
            return Err(LaneError::input(
                "reaping-probe-list",
                "probe listing has an invalid row",
            ));
        }
        if fields[4] != identity {
            continue;
        }
        total += 1;
        if rows.len() < 64 {
            rows.push(json!({"id":fields[0],"label":format!("{LABEL}={}",fields[3]),"identity":fields[4],"container_name":fields[1],"age":fields[2]}));
        }
    }
    Ok(ProbeSurvivors { rows, total })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// ´test:unit:stale-probe-list-names-label-container-and-age´
    #[test]
    fn stale_probe_list_names_label_container_and_age() {
        let line = format!(
            "{}\tsuperloop-mount-probe-fixture\t2 minutes ago\tmounts\talpha/R\n",
            "a".repeat(64)
        );
        let survivors = parse_survivors(&line, "alpha/R").expect("labeled probe");
        assert_eq!(survivors.total, 1);
        assert_eq!(survivors.rows[0]["label"], "org.superloop.probe=mounts");
        assert_eq!(survivors.rows[0]["identity"], "alpha/R");
        assert_eq!(
            survivors.rows[0]["container_name"],
            "superloop-mount-probe-fixture"
        );
        assert_eq!(survivors.rows[0]["age"], "2 minutes ago");
        assert_eq!(
            parse_survivors(&line, "alpha/other")
                .expect("another run")
                .total,
            0
        );
        assert!(parse_survivors("short row", "alpha/R").is_err());
    }

    /// ´test:unit:stale-probe-list-bounds-names-and-keeps-total´
    #[test]
    fn stale_probe_list_bounds_names_and_keeps_total() {
        let line = format!(
            "{}\tprobe\t3 minutes ago\tresources\talpha/R\n",
            "a".repeat(64)
        );
        let survivors = parse_survivors(&line.repeat(65), "alpha/R").expect("many probes");
        assert_eq!(survivors.total, 65);
        assert_eq!(survivors.rows.len(), 64);
    }

    /// ´test:unit:stale-probe-list-waits-for-client-cleanup-and-scopes-run´
    #[test]
    fn stale_probe_list_waits_for_client_cleanup_and_scopes_run() {
        let words = survivor_argv("alpha", "R");
        assert!(words.iter().any(|word| word == "until=125s"));
        assert!(
            words
                .iter()
                .any(|word| word == "label=org.superloop.probe.identity=alpha/R")
        );
        assert!(
            words
                .iter()
                .all(|word| !word.contains("org.superloop.run="))
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::process::{Command, Stdio};

    use superloop_cli_common::bound_roots::{ProcessObservation, pid_live_from_proc};
    use superloop_cli_common::platform::unit::{Limits, Priority, Stream, Wait};

    use super::*;

    /// Selects what the test program does as a probe.
    const ROLE: &str = "SUPERLOOP_LANE_PROBE_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);

    fn child_arguments() -> [String; 4] {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        [
            format!("{module}::windows_probe_child_role"),
            "--exact".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ]
    }

    /// A record that runs [`windows_probe_child_role`] of this test program.
    fn record(name: Option<&str>, role: &str) -> StartRecord {
        StartRecord {
            program: std::env::current_exe().expect("test program"),
            arguments: child_arguments().map(Into::into).into(),
            environment: ["PATH", "SystemRoot", "TEMP"]
                .into_iter()
                .filter_map(|kept| Some((kept.into(), std::env::var_os(kept)?)))
                .chain([(ROLE.into(), role.into())])
                .collect(),
            directory: std::env::temp_dir(),
            inherited: Vec::new(),
            stdin: Stream::Null,
            stdout: Stream::Null,
            stderr: Stream::Null,
            priority: Priority::Normal,
            limits: Limits::default(),
            stop_event: false,
            name: name.map(|name| format!("{name}-{}", std::process::id())),
        }
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:windows-probe-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their probe"]
    #[expect(
        clippy::zombie_processes,
        reason = "the probe leaves its child running for the removal to end"
    )]
    fn windows_probe_child_role() {
        match std::env::var(ROLE).as_deref() {
            Ok("sleep") => std::thread::sleep(PATIENCE * 4),
            Ok("leave") => {
                let program = std::env::current_exe().expect("test program");
                let _left = Command::new(program)
                    .args(child_arguments())
                    .env(ROLE, "sleep")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("grandchild");
            }
            _ => {}
        }
    }

    /// # Panics
    /// Panics if a process that outlives the first one is not named or survives the
    /// removal.
    /// ´test:unit:windows-probe-removal-ends-a-surviving-grandchild´
    #[test]
    fn windows_probe_removal_ends_a_surviving_grandchild() {
        let record = record(Some("superloop-mount-probe-left"), "leave");
        let probe = Probe::start(record, "mounts", "alpha", "R").expect("probe");
        assert_eq!(
            probe.unit.wait(Some(PATIENCE)).expect("first process"),
            Wait::Exited(0)
        );
        let survivors = probe.survivors().expect("process list");
        assert!(survivors.total >= 1, "the grandchild is not named");
        assert_eq!(survivors.rows.len(), survivors.total);
        assert_eq!(survivors.rows[0]["label"], "org.superloop.probe=mounts");
        assert_eq!(survivors.rows[0]["identity"], "alpha/R");
        let observed = survivors
            .rows
            .iter()
            .map(|row| {
                let id = u32::try_from(row["id"].as_u64().expect("identifier")).expect("width");
                (id, pid_live_from_proc(id))
            })
            .collect::<Vec<_>>();
        assert!(
            observed
                .iter()
                .any(|(_, state)| matches!(state, ProcessObservation::Alive { .. }))
        );
        probe.remove().expect("removal");
        for (id, before) in observed {
            // An ended process can stay visible for a moment, and its identifier can
            // already belong to another process with a later start.
            let survives = (0..100).all(|_| {
                let same = pid_live_from_proc(id) == before;
                if same {
                    std::thread::sleep(Duration::from_millis(50));
                }
                same
            });
            assert!(!survives, "{id} survives");
        }
    }

    /// ´test:unit:windows-probe-name-is-required-and-exclusive´
    #[test]
    fn windows_probe_name_is_required_and_exclusive() {
        let start = |record| Probe::start(record, "mounts", "alpha", "R");
        let mut odd = record(None, "sleep");
        odd.name = Some(r"Global\probe".into());
        for unnamed in [record(None, "sleep"), odd] {
            let error = start(unnamed).expect_err("no plain name");
            assert_eq!((error.status, error.kind), (2, "exercise-probe"));
        }
        let named = || record(Some("superloop-mount-probe-taken"), "sleep");
        let first = start(named()).expect("free name");
        assert_eq!(
            start(named()).expect_err("taken name").kind,
            "exercise-probe-start"
        );
        assert!(first.survivors().expect("process list").total >= 1);
        first.remove().expect("removal");
        start(named())
            .expect("free again")
            .remove()
            .expect("removal");
    }

    /// ´test:unit:windows-probes-of-other-clients-are-refused-not-empty´
    #[test]
    fn windows_probes_of_other_clients_are_refused_not_empty() {
        let error = survivors("alpha", "R").err().expect("no list");
        assert_eq!(error.status, 2);
        assert_eq!(
            error.line(),
            "host-unsupported: probe list requires a record of the probes that other clients started"
        );
    }
}
