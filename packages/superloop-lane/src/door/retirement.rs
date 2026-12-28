//! Host retirement bridge using the door's owner-private route and runner.

use std::io::{self, Read};
use std::path::Path;
use std::process::ExitStatus;
#[cfg(unix)]
use std::process::{Child, ChildStderr, ChildStdout};
use std::thread;
use std::time::{Duration, Instant};

use execute_command::posix;
#[cfg(unix)]
use nix::fcntl::{FcntlArg, OFlag, fcntl};
#[cfg(unix)]
use nix::sys::signal::{Signal, killpg};
#[cfg(unix)]
use nix::unistd::{Pid, Uid};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::transport::HostRunner;
pub use super::transport::Runner;
use crate::error::LaneError;
#[cfg(windows)]
use crate::route_child::{Arrived, RouteChild as Child};

pub const NODE_SCRIPT: &str = include_str!("retire_node.py");
pub const DEADLINE: Duration = Duration::from_secs(120);
const OUTPUT_LIMIT: usize = 16_384;

pub struct Plan {
    pub value: Value,
    runner: Option<HostRunner>,
}

impl Plan {
    pub(crate) fn set_artifact_root(&mut self, root: &str) {
        if let Some(runner) = &mut self.runner {
            runner.set_retirement_root(root);
            self.value["route"]["node_root"] = json!(root);
            let run = self.value["run"].as_str().unwrap_or_default().to_owned();
            let artifacts = posix::join(root, "lanes");
            self.value["paths"][1] = json!(posix::join(&artifacts, &format!("{run}-build")));
            self.value["paths"][2] = json!(posix::join(&artifacts, &format!("{run}-tmp")));
        }
    }
}

/// The path above a node path, or nothing above the root and an empty path. Repeated
/// separators and every `.` but a leading one are dropped before the cut.
fn parent(path: &str) -> Option<&str> {
    let root = usize::from(posix::is_absolute(path));
    let settled = |mut names: &'_ str| {
        while let Some(shorter) = names.strip_suffix('/').or_else(|| names.strip_suffix("/.")) {
            names = shorter;
        }
        if root == 1 && names == "." {
            0
        } else {
            names.len()
        }
    };
    let names = &path[root..];
    let end = settled(names);
    if end == 0 {
        return None;
    }
    let cut = names[..end].rfind('/').unwrap_or(0);
    Some(&path[..root + settled(&names[..cut])])
}

/// The four paths that a retired run leaves nothing at, and the marker of its end. All
/// are paths of the node.
fn node_paths(mirror: &str, node_root: &str, run: &str) -> (Value, Value) {
    let lanes = posix::join(parent(mirror).unwrap_or("~"), "lanes");
    let artifacts = posix::join(node_root, "lanes");
    (
        json!([
            posix::join(&lanes, run),
            posix::join(&artifacts, &format!("{run}-build")),
            posix::join(&artifacts, &format!("{run}-tmp")),
            posix::join(&lanes, &format!("{run}.lock"))
        ]),
        json!(posix::join(&lanes, &format!("{run}.retired"))),
    )
}

pub fn digest(value: &Value) -> String {
    hash(value.to_string().as_bytes())
}

fn hash(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    Sha256::digest(bytes)
        .iter()
        .flat_map(|byte| {
            [
                char::from(HEX[usize::from(byte >> 4)]),
                char::from(HEX[usize::from(byte & 15)]),
            ]
        })
        .collect()
}

/// Whether the held configuration directory has a route registration.
#[cfg(unix)]
fn registered(directory: &impl std::os::fd::AsFd) -> Result<bool, LaneError> {
    match nix::sys::stat::fstatat(
        directory,
        "door-compute-registration.json",
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Err(nix::errno::Errno::ENOENT) => Ok(false),
        Err(error) => Err(LaneError::input(
            "door-compute-registration",
            error.to_string(),
        )),
        Ok(_) => Ok(true),
    }
}

/// Whether the held configuration directory has a route registration.
#[cfg(windows)]
fn registered(directory: &crate::held::HeldDir) -> Result<bool, LaneError> {
    crate::held::exists_no_follow(directory, "door-compute-registration.json")
        .map_err(|error| LaneError::input("door-compute-registration", error.to_string()))
}

pub fn plan(owner_home: &Path, loop_name: &str, run: &str) -> Plan {
    let config = owner_home.join(".config/loops").join(loop_name);
    let loaded = (|| -> Result<Option<(HostRunner, Value)>, LaneError> {
        #[cfg(unix)]
        let owner = Uid::effective().as_raw();
        #[cfg(windows)]
        let owner = crate::account::Account::Owner;
        let directory = crate::pinned::open_protected(owner_home, &config, owner)?;
        if !registered(&directory)? {
            return Ok(None);
        }
        let route = HostRunner::load(&directory, &config, loop_name, owner)?;
        let identity = route.retirement_route();
        Ok(Some((route, identity)))
    })();
    let mut value = json!({"schema":1,"loop":loop_name,"run":run,"deadline_seconds":120,
        "helper_sha256":hash(NODE_SCRIPT.as_bytes()),
        "policy":"host-completes-node-owed","route":null,"paths":null,"marker":null});
    let runner = match loaded {
        Ok(Some((route, identity))) => {
            let (paths, marker) = node_paths(
                identity["mirror_root"].as_str().unwrap_or_default(),
                identity["node_root"].as_str().unwrap_or_default(),
                run,
            );
            value["route"] = identity;
            value["paths"] = paths;
            value["marker"] = marker;
            value["reason"] = json!("node-retirement-pending");
            Some(route)
        }
        Ok(None) => {
            value["reason"] = json!("node-retirement-no-registration");
            None
        }
        Err(error) => {
            value["reason"] = json!("node-retirement-registration-refusal");
            value["detail"] = json!(error.line());
            None
        }
    };
    Plan { value, runner }
}

/// End the child, with its group when it owns one.
#[cfg(unix)]
fn stop(child: &mut Child, group: bool) {
    if group && let Ok(pid) = i32::try_from(child.id()) {
        let _killed = killpg(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _killed = child.kill();
    let _waited = child.wait();
}

/// End the child with its descendants. A child whose end is unconfirmed goes on ending
/// when its value drops.
#[cfg(windows)]
fn stop(child: &mut Child, group: bool) {
    let _ended = super::transport::end_child(child, group);
}

/// Close the child's input and take its outputs, whose reads never wait.
#[cfg(unix)]
fn outputs(child: &mut Child) -> io::Result<(ChildStdout, ChildStderr)> {
    drop(child.stdin.take());
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("stdout absent"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("stderr absent"))?;
    for fd in [
        &stdout as &dyn std::os::fd::AsFd,
        &stderr as &dyn std::os::fd::AsFd,
    ] {
        let flags = OFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFL)?);
        fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    }
    Ok((stdout, stderr))
}

/// Close the child's input and take its outputs, whose reads never wait.
#[cfg(windows)]
fn outputs(child: &mut Child) -> io::Result<(Arrived, Arrived)> {
    drop(child.input.take());
    let arrived = |stream| Arrived {
        stream,
        limit: Duration::ZERO,
    };
    let stdout = child
        .output
        .take()
        .ok_or_else(|| io::Error::other("stdout absent"))?;
    let stderr = child
        .diagnostics
        .take()
        .ok_or_else(|| io::Error::other("stderr absent"))?;
    Ok((arrived(stdout), arrived(stderr)))
}

fn drain(pipe: &mut impl Read, bytes: &mut Vec<u8>) -> io::Result<bool> {
    let mut chunk = [0; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(count) => {
                if bytes.len() + count > OUTPUT_LIMIT {
                    return Err(io::Error::other("node retirement output exceeds bound"));
                }
                bytes.extend_from_slice(&chunk[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn capture(child: &mut Child, deadline: Instant) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let (mut stdout, mut stderr) = outputs(child)?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "node retirement deadline",
            ));
        }
        let out_done = drain(&mut stdout, &mut out)?;
        let err_done = drain(&mut stderr, &mut err)?;
        if let Some(status) = child.try_wait()?
            && out_done
            && err_done
        {
            return Ok((status, out, err));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn valid_listing(value: &Value, paths: &Value) -> bool {
    let (Some(rows), Some(paths)) = (value.as_array(), paths.as_array()) else {
        return false;
    };
    let prefix = rows
        .first()
        .and_then(|row| row["path"].as_str())
        .zip(paths.first().and_then(Value::as_str))
        .and_then(|(actual, expected)| actual.strip_suffix(expected.trim_start_matches('~')));
    rows.len() == 4
        && paths.len() == 4
        && prefix.is_some()
        && rows.iter().zip(paths).all(|(row, path)| {
            row.as_object().is_some_and(|object| object.len() == 4)
                && row["path"]
                    .as_str()
                    .zip(path.as_str())
                    .is_some_and(|(actual, expected)| {
                        actual.starts_with('/')
                            && !actual.split('/').any(|p| p == ".." || p == ".")
                            && if expected.starts_with('/') {
                                actual == expected
                            } else {
                                actual.strip_suffix(expected.trim_start_matches('~')) == prefix
                            }
                    })
                && row["exists"].as_bool().is_some()
                && row["entries"].as_u64().is_some()
                && row["bytes"].as_u64().is_some()
                && if row["exists"] == true {
                    row["entries"].as_u64().is_some_and(|entries| entries > 0)
                } else {
                    row["entries"] == 0 && row["bytes"] == 0
                }
        })
}

fn evidence(bytes: &[u8], status: ExitStatus, plan: &Value) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    let value: Value =
        serde_json::from_str(lines.next()?.strip_prefix("NODE-RETIREMENT ")?).ok()?;
    (lines.next().is_none() && valid_evidence(&value, status.code().map(i64::from), plan))
        .then_some(value)
}

fn valid_evidence(value: &Value, exit: Option<i64>, plan: &Value) -> bool {
    checked_evidence(value, exit, plan).is_some()
}

fn checked_evidence(value: &Value, exit: Option<i64>, plan: &Value) -> Option<()> {
    let keys = [
        "schema",
        "run",
        "loop",
        "before",
        "after",
        "bytes_freed",
        "wall_seconds",
        "helper_exit",
        "reason",
        "marker",
    ];
    if value.as_object().is_none_or(|object| {
        keys.iter().any(|key| !object.contains_key(*key))
            || object
                .keys()
                .any(|key| !keys.contains(&key.as_str()) && key != "error")
    }) || value
        .get("error")
        .is_some_and(|error| error.as_str().is_none_or(|error| error.len() > 4096))
        || value["schema"] != 1
        || value["run"] != plan["run"]
        || value["loop"] != plan["loop"]
        || value["helper_exit"].as_i64() != exit
        || !value["marker"].is_boolean()
        || !value["wall_seconds"]
            .as_f64()
            .is_some_and(|wall| wall.is_finite() && wall >= 0.0)
        || ![
            "node-retirement-complete",
            "node-retirement-removal-failed",
            "node-retirement-deadline",
        ]
        .contains(&value["reason"].as_str()?)
    {
        return None;
    }
    for key in ["before", "after"] {
        if !value[key].is_null() && !valid_listing(&value[key], &plan["paths"]) {
            return None;
        }
    }
    let expected = match value["reason"].as_str()? {
        "node-retirement-complete" => 0,
        "node-retirement-deadline" => 124,
        _ => 125,
    };
    if exit != Some(expected) {
        return None;
    }
    if value["reason"] == "node-retirement-complete"
        && (value["marker"] != true
            || !valid_listing(&value["before"], &plan["paths"])
            || !valid_listing(&value["after"], &plan["paths"])
            || value["after"]
                .as_array()?
                .iter()
                .any(|row| row["exists"] != false))
    {
        return None;
    }
    if let (Some(before), Some(after)) = (value["before"].as_array(), value["after"].as_array()) {
        if before
            .iter()
            .zip(after)
            .any(|(before, after)| before["path"] != after["path"])
        {
            return None;
        }
        let sum = |rows: &[Value]| {
            rows.iter().try_fold(0_u64, |total, row| {
                total.checked_add(row["bytes"].as_u64()?)
            })
        };
        if value["bytes_freed"].as_u64()? != sum(before)?.saturating_sub(sum(after)?) {
            return None;
        }
    } else if !value["bytes_freed"].is_null() {
        return None;
    }
    Some(())
}

pub fn valid_plan(value: &Value) -> bool {
    let keys = [
        "schema",
        "loop",
        "run",
        "deadline_seconds",
        "helper_sha256",
        "policy",
        "route",
        "paths",
        "marker",
        "reason",
    ];
    if value.as_object().is_none_or(|object| {
        keys.iter().any(|key| !object.contains_key(*key))
            || object
                .keys()
                .any(|key| !keys.contains(&key.as_str()) && key != "detail")
    }) || value["schema"] != 1
        || value["deadline_seconds"] != 120
        || value["policy"] != "host-completes-node-owed"
        || !value["run"].as_str().is_some_and(crate::valid_run_name)
        || value["loop"]
            .as_str()
            .is_none_or(|name| loop_home::validate_name(name).is_err())
        || !hex_digest(&value["helper_sha256"])
        || value
            .get("detail")
            .is_some_and(|detail| !detail.is_string())
    {
        return false;
    }
    if value["route"].is_null() {
        return value["paths"].is_null()
            && value["marker"].is_null()
            && matches!(
                value["reason"].as_str(),
                Some("node-retirement-no-registration" | "node-retirement-registration-refusal")
            );
    }
    let route = &value["route"];
    if route.as_object().is_none_or(|object| object.len() != 5)
        || !["alias", "mirror_root", "key_path", "node_root"]
            .iter()
            .all(|key| route[*key].as_str().is_some_and(|word| !word.is_empty()))
        || !route["node_root"].as_str().is_some_and(|root| {
            posix::is_absolute(root)
                || (root == "~" || root.starts_with("~/"))
                    && parent(route["mirror_root"].as_str().unwrap_or_default())
                        .is_some_and(|above| posix::components(above).eq(posix::components(root)))
        })
        || !hex_digest(&route["ssh_config_sha256"])
        || value["reason"] != "node-retirement-pending"
    {
        return false;
    }
    let (paths, marker) = node_paths(
        route["mirror_root"].as_str().unwrap_or_default(),
        route["node_root"].as_str().unwrap_or_default(),
        value["run"].as_str().unwrap_or_default(),
    );
    value["paths"] == paths && value["marker"] == marker
}

fn hex_digest(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|word| word.len() == 64 && word.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

pub fn valid_outcome(value: &Value, plan: &Value) -> bool {
    let untimed = value["remote_completion"] == "unknown"
        && matches!(
            value["reason"].as_str(),
            Some(
                "node-retirement-pending"
                    | "node-retirement-in-progress"
                    | "node-retirement-no-registration"
                    | "node-retirement-registration-refusal"
                    | "node-retirement-route-changed"
            )
        );
    let keys = [
        "state",
        "reason",
        "owed",
        "host_wall_seconds",
        "helper_exit",
        "remote_completion",
        "evidence",
    ];
    if value.as_object().is_none_or(|object| {
        keys.iter().any(|key| !object.contains_key(*key))
            || object.keys().any(|key| {
                !keys.contains(&key.as_str()) && key != "detail" && key != "transport_exit"
            })
    }) || !(value["host_wall_seconds"].is_null() && untimed
        || value["host_wall_seconds"]
            .as_f64()
            .is_some_and(|wall| wall.is_finite() && wall >= 0.0))
        || value
            .get("detail")
            .is_some_and(|detail| !detail.is_string())
        || value
            .get("transport_exit")
            .is_some_and(|exit| !exit.is_null() && exit.as_i64().is_none())
    {
        return false;
    }
    if value["remote_completion"] == "measured" {
        let complete = value["reason"] == "node-retirement-complete";
        return value["state"] == if complete { "complete" } else { "incomplete" }
            && !plan["route"].is_null()
            && value["owed"] == !complete
            && value["reason"] == value["evidence"]["reason"]
            && valid_evidence(&value["evidence"], value["helper_exit"].as_i64(), plan);
    }
    value["remote_completion"] == "unknown"
        && if matches!(
            value["reason"].as_str(),
            Some("node-retirement-no-registration" | "node-retirement-registration-refusal")
        ) {
            value["reason"] == plan["reason"] && plan["route"].is_null()
        } else {
            !plan["route"].is_null()
        }
        && value["state"] == "unmeasured"
        && value["helper_exit"].is_null()
        && value["evidence"].is_null()
        && value["owed"] == (value["reason"] != "node-retirement-no-registration")
        && matches!(
            value["reason"].as_str(),
            Some(
                "node-retirement-pending"
                    | "node-retirement-in-progress"
                    | "node-retirement-route-changed"
                    | "node-retirement-no-registration"
                    | "node-retirement-registration-refusal"
                    | "node-retirement-unreachable"
                    | "node-retirement-tools-absent"
                    | "node-retirement-deadline"
                    | "node-retirement-evidence-refusal"
                    | "node-retirement-transport-refusal"
            )
        )
}

pub fn attempt(plan: &Plan, override_runner: Option<&dyn Runner>, budget: Duration) -> Value {
    let started = Instant::now();
    let mut outcome = json!({"state":"unmeasured","reason":plan.value["reason"],"owed":plan.value["reason"] != "node-retirement-no-registration",
        "host_wall_seconds":null,"helper_exit":null,"remote_completion":"unknown","evidence":null});
    let Some(runner) = override_runner
        .or_else(|| plan.runner.as_ref().map(|r| r as &dyn Runner))
        .filter(|_| !plan.value["route"].is_null())
    else {
        return outcome;
    };
    let spawned = runner.spawn_retirement(
        plan.value["run"].as_str().unwrap_or_default(),
        plan.value["loop"].as_str().unwrap_or_default(),
        budget.as_secs_f64(),
    );
    match spawned {
        Err(error) => {
            outcome["reason"] = json!("node-retirement-unreachable");
            outcome["detail"] = json!(error.to_string());
        }
        Ok(mut child) => {
            let result = capture(&mut child, started + budget);
            stop(&mut child, runner.owns_process_group());
            match result {
                Ok((status, out, err)) => {
                    if let Some(evidence) = evidence(&out, status, &plan.value) {
                        let complete = evidence["reason"] == "node-retirement-complete";
                        outcome["state"] = json!(if complete { "complete" } else { "incomplete" });
                        outcome["reason"] = evidence["reason"].clone();
                        outcome["owed"] = json!(!complete);
                        outcome["helper_exit"] = evidence["helper_exit"].clone();
                        outcome["remote_completion"] = json!("measured");
                        outcome["evidence"] = evidence;
                    } else {
                        outcome["reason"] = json!(if String::from_utf8_lossy(&err)
                            .lines()
                            .any(|line| line == "NODE-RETIREMENT-TOOL-REFUSAL")
                        {
                            "node-retirement-tools-absent"
                        } else if status.code() == Some(255) {
                            "node-retirement-unreachable"
                        } else if matches!(status.code(), Some(124 | 137)) {
                            "node-retirement-deadline"
                        } else {
                            "node-retirement-evidence-refusal"
                        });
                        outcome["transport_exit"] = json!(status.code());
                    }
                }
                Err(error) => {
                    outcome["reason"] = json!(if error.kind() == io::ErrorKind::TimedOut {
                        "node-retirement-deadline"
                    } else {
                        "node-retirement-transport-refusal"
                    });
                    outcome["detail"] = json!(error.to_string());
                }
            }
        }
    }
    outcome["host_wall_seconds"] = json!(started.elapsed().as_secs_f64());
    outcome
}

/// Measure an unrecorded run's node absence without invoking node cleanup.
///
/// # Errors
/// Refuses an unavailable route, transport, lock or process measurement.
pub fn absence(plan: &Plan) -> Result<Value, LaneError> {
    let started = Instant::now();
    if plan.value["reason"] == "node-retirement-registration-refusal" {
        return Err(LaneError::input(
            "retire-node-registration",
            plan.value["detail"]
                .as_str()
                .unwrap_or("node-retirement-registration-refusal"),
        ));
    }
    if plan.value["reason"] == "node-retirement-no-registration" {
        return Ok(
            json!({"state":"not-applicable","reason":"no-compute-registration","wall_seconds":0.0}),
        );
    }
    let fail = |detail: String| LaneError::input("retire-uncertain", detail);
    let runner = plan
        .runner
        .as_ref()
        .ok_or_else(|| fail(plan.value.to_string()))?;
    let run = plan.value["run"].as_str().unwrap_or_default();
    let loop_name = plan.value["loop"].as_str().unwrap_or_default();
    let mut child = runner
        .spawn_retirement(&format!("--absence={run}"), loop_name, 30.0)
        .map_err(|error| fail(error.to_string()))?;
    let captured = capture(&mut child, started + Duration::from_secs(30));
    stop(&mut child, runner.owns_process_group());
    let (status, out, err) = captured.map_err(|error| fail(error.to_string()))?;
    let mut proof: Value = std::str::from_utf8(&out)
        .ok()
        .and_then(|text| text.trim().strip_prefix("NODE-ABSENCE "))
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or_else(|| {
            fail(format!(
                "node absence evidence unreadable: {}",
                String::from_utf8_lossy(&err)
            ))
        })?;
    if proof["schema"] == 1
        && proof["run"] == run
        && proof["loop"] == loop_name
        && proof["state"] == "present"
    {
        return Err(LaneError::input(
            "retire-busy",
            format!("node presence measured: {proof}"),
        ));
    }
    if !status.success()
        || proof["schema"] != 1
        || proof["run"] != run
        || proof["loop"] != loop_name
        || proof["state"] != "absent"
        || proof["processes"] != json!([])
        || !matches!(proof["lock"].as_str(), Some("absent" | "unheld"))
    {
        return Err(fail(format!("node absence not established: {proof}")));
    }
    proof["host_wall_seconds"] = json!(started.elapsed().as_secs_f64());
    proof["route"] = plan.value["route"].clone();
    Ok(proof)
}

#[cfg(all(test, unix))]
mod tests {

    /// ´test:unit:node-retirement-uses-registered-ssh-and-independent-remote-deadline´
    #[test]
    fn node_retirement_uses_registered_ssh_and_independent_remote_deadline() {
        let fixture = crate::requests::store::tests::Fixture::new();
        let route = super::super::tests::route_for(&fixture.home);
        let command = route.retirement_command("R", "alpha", 120.0);
        let args: Vec<_> = command
            .get_args()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        assert_eq!(command.get_program(), "/usr/bin/ssh");
        for option in [
            "BatchMode=yes",
            "ConnectTimeout=10",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "ControlMaster=no",
            "ControlPath=none",
        ] {
            assert!(args.iter().any(|arg| arg == option), "{option}");
        }
        assert!(args.iter().any(|arg| arg
            == &format!(
                "IdentityFile={}",
                fixture.home.join(".config/loops/alpha/door-key").display()
            )));
        assert_eq!(args[args.len() - 2], "fixture");
        let remote = args.last().expect("remote");
        assert!(remote.starts_with("if test -x /usr/bin/python3 && test -x /usr/bin/timeout;"));
        assert!(remote.contains("exec /usr/bin/timeout -k 5 105 /usr/bin/python3 -c"));
        assert!(remote.ends_with("'~/mirrors/R.git' 'R' 'alpha' '/srv/loops/loop-a'; else echo NODE-RETIREMENT-TOOL-REFUSAL >&2; exit 127; fi"));
        assert!(!fixture.home.join(".config/loops/alpha/door-key").exists());
    }
}

#[cfg(test)]
mod node_path_tests {
    use super::{node_paths, parent, valid_plan};
    use serde_json::json;

    /// ´test:unit:node-retirement-paths-are-one-text-on-every-host´
    #[test]
    fn node_retirement_paths_are_one_text_on_every_host() {
        for (path, above) in [
            ("~/mirrors", Some("~")),
            ("~/mirrors/", Some("~")),
            ("~/a//b/.", Some("~/a")),
            ("/srv/mirrors", Some("/srv")),
            ("/mirrors", Some("/")),
            ("//mirrors", Some("/")),
            ("/", None),
            ("/.", None),
            ("", None),
            ("mirrors", Some("")),
            (r"~/a\b", Some("~")),
            (r"C:\mirrors", Some("")),
        ] {
            assert_eq!(parent(path), above, "{path}");
        }
        let expected = json!([
            "~/lanes/R",
            "/srv/loops/loop-a/lanes/R-build",
            "/srv/loops/loop-a/lanes/R-tmp",
            "~/lanes/R.lock"
        ]);
        for root in ["/srv/loops/loop-a", "/srv/loops/loop-a/"] {
            let (paths, marker) = node_paths("~/mirrors", root, "R");
            assert_eq!(paths, expected);
            assert_eq!(marker, "~/lanes/R.retired");
        }
    }

    /// ´test:unit:node-retirement-plan-refuses-a-host-path-as-node-root´
    #[test]
    fn node_retirement_plan_refuses_a_host_path_as_node_root() {
        for (mirror, root, admitted) in [
            ("~/mirrors", "/srv/loops", true),
            ("~/mirrors", "~", true),
            ("~/work/mirrors", "~/work/", true),
            ("~/work/mirrors", "~", false),
            ("~/mirrors", r"C:\srv\loops", false),
            ("~/mirrors", "C:/srv/loops", false),
        ] {
            let (paths, marker) = node_paths(mirror, root, "R");
            let plan = json!({"schema":1,"loop":"alpha","run":"R","deadline_seconds":120,
                "helper_sha256":"a".repeat(64),"policy":"host-completes-node-owed",
                "route":{"alias":"fixture","mirror_root":mirror,"key_path":"door-key",
                    "node_root":root,"ssh_config_sha256":"b".repeat(64)},
                "paths":paths,"marker":marker,"reason":"node-retirement-pending"});
            assert_eq!(valid_plan(&plan), admitted, "{mirror} {root}");
        }
    }

    /// Exhaust short spellings against the native path type of a POSIX host.
    ///
    /// ´test:unit:node-path-parent-agrees-with-the-native-type-on-unix´
    #[cfg(unix)]
    #[test]
    fn node_path_parent_agrees_with_the_native_type_on_unix() {
        let mut spellings = vec![String::new()];
        let mut start = 0;
        for _ in 0..7 {
            let end = spellings.len();
            for index in start..end {
                for piece in ["/", ".", "a"] {
                    spellings.push(format!("{}{piece}", spellings[index]));
                }
            }
            start = end;
        }
        for path in &spellings {
            let native = std::path::Path::new(path).parent();
            assert_eq!(
                parent(path),
                native.map(|above| above.to_str().expect("fixture text")),
                "{path}"
            );
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::door::Registration;
    use crate::door::transport::Operation;
    use crate::pinned::fixtures::{folder, private, system_program};
    use crate::route_child::RouteCommand;
    use crate::workspace_node::windows_tests::{LONG, route};

    /// A runner whose client is a stand-in.
    struct StandIn(RouteCommand);

    impl Runner for StandIn {
        fn spawn(&self, _: &Registration, _: Operation) -> io::Result<Child> {
            Err(io::Error::other("no retirement"))
        }
        fn spawn_retirement(&self, _: &str, _: &str, _: f64) -> io::Result<Child> {
            Child::spawn(self.0.clone())
        }
    }

    fn role(role: &str) -> StandIn {
        StandIn(route(
            "route_child::tests::route_child_role",
            "SUPERLOOP_LANE_ROUTE_ROLE",
            role,
        ))
    }

    fn outcome(runner: &StandIn, budget: Duration) -> Value {
        let plan = Plan {
            value: json!({"loop":"alpha","run":"R","route":{},
                "reason":"node-retirement-pending"}),
            runner: None,
        };
        attempt(&plan, Some(runner), budget)
    }

    /// Only a closed input lets the copying program end by itself with status zero.
    ///
    /// ´test:unit:windows-retirement-separates-the-ends-of-its-route´
    #[test]
    fn windows_retirement_separates_the_ends_of_its_route() {
        let system = |line: &str| {
            let mut command = role("idle").0;
            command.program = system_program("cmd.exe");
            command.arguments = ["/d", "/c", line].map(Into::into).into();
            StandIn(command)
        };
        for (runner, reason, exit) in [
            (role("echo"), "node-retirement-evidence-refusal", 0),
            (system("exit 255"), "node-retirement-unreachable", 255),
            (system("exit 124"), "node-retirement-deadline", 124),
            (
                system("echo NODE-RETIREMENT-TOOL-REFUSAL>&2& exit 127"),
                "node-retirement-tools-absent",
                127,
            ),
        ] {
            let outcome = outcome(&runner, LONG);
            assert_eq!(outcome["reason"], reason);
            assert_eq!(outcome["transport_exit"], exit, "{reason}");
            assert_eq!(outcome["owed"], true);
        }
    }

    /// The descendant holds the streams, so that the call returns only because the
    /// deadline ends the whole unit.
    ///
    /// ´test:unit:windows-retirement-deadline-ends-the-whole-route´
    #[test]
    fn windows_retirement_deadline_ends_the_whole_route() {
        let budget = Duration::from_secs(2);
        let outcome = outcome(&role("tree"), budget);
        assert_eq!(outcome["reason"], "node-retirement-deadline");
        assert!(outcome["transport_exit"].is_null());
        let mut child = Child::spawn(role("tree").0).expect("stand-in route");
        capture(&mut child, Instant::now() + budget).expect_err("deadline");
        stop(&mut child, true);
        assert!(child.is_empty().expect("count"));
    }

    /// ´test:unit:windows-retirement-plan-tells-an-absent-from-an-unsafe-registration´
    #[test]
    fn windows_retirement_plan_tells_an_absent_from_an_unsafe_registration() {
        let root = tempfile::tempdir().expect("fixture");
        let mut place = root.path().to_owned();
        for name in [".config", "loops", "alpha"] {
            place = folder(&place, name, &private());
        }
        let absent = plan(root.path(), "alpha", "R").value;
        assert_eq!(absent["reason"], "node-retirement-no-registration");
        assert!(valid_plan(&absent));
        folder(&place, "door-compute-registration.json", &private());
        let refused = plan(root.path(), "alpha", "R").value;
        assert_eq!(refused["reason"], "node-retirement-registration-refusal");
        assert!(valid_plan(&refused));
    }
}
