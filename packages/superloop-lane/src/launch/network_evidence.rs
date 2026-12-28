//! Keep host-observed vendor phases in protected run custody.

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2, renameat};
#[cfg(unix)]
use nix::sys::stat::{Mode, fchmod, fstat};
#[cfg(unix)]
use nix::unistd::{Uid, UnlinkatFlags, unlinkat};
use serde_json::{Value, json};
#[cfg(windows)]
use superloop_cli_common::platform::dir::{DirError, Kind};
#[cfg(windows)]
use superloop_cli_common::platform::publish::{Existing, stage};

#[cfg(windows)]
use crate::account::Account;
#[cfg(windows)]
use crate::engine::{Engine, PlannedNetwork, run_profile};
#[cfg(windows)]
use crate::engine_gate::{Starter, confined_gate, proxy_channel};
use crate::error::LaneError;
use crate::held::{HeldDir, OwnerRef};
use crate::home;
#[cfg(windows)]
use crate::host_refusal::detail;
#[cfg(unix)]
use crate::plan::verify_box_attestation;
use crate::settings::Settings;
use crate::valid_run_name;

#[cfg(unix)]
use super::checkout;

const RECORD: &str = "network-evidence.json";
const ATTEMPT: &str = "network-evidence-attempt.json";
const LIMIT: usize = 65_536;
#[cfg(unix)]
const MEMBERS: &[&str] = &["schema", "loop", "run", "pinned_hosts", "events"];
/// The record also names the network form of the confinement, which the container
/// runtime states in its vector instead.
#[cfg(windows)]
const MEMBERS: &[&str] = &["schema", "loop", "run", "pinned_hosts", "events", "network"];

#[cfg(test)]
std::thread_local! {
    static FAIL_VERIFY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_RECORD_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_WITHDRAW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn error(detail: impl Into<String>) -> LaneError {
    LaneError::input("network-evidence-record", detail.into())
}

/// Hold the run's identity directory, whose rule lists the owner alone.
#[cfg(windows)]
fn custody(runs: &HeldDir, run: &str, owner: OwnerRef<'_>) -> Result<HeldDir, LaneError> {
    crate::held::open_child(runs, &format!(".launch-{run}"), owner)
        .map_err(|cause| error(format!("run custody is absent or differs: {cause}")))
}

#[cfg(unix)]
fn custody(runs: &OwnedFd, run: &str, owner: u32) -> Result<OwnedFd, LaneError> {
    let name = format!(".launch-{run}");
    let directory = openat2(
        runs,
        name.as_str(),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|cause| error(format!("run custody is absent: {cause}")))?;
    let stat = fstat(&directory).map_err(|cause| error(cause.to_string()))?;
    if stat.st_uid != owner || stat.st_mode & 0o7777 != 0o700 {
        return Err(error("run custody owner or mode differs"));
    }
    Ok(directory)
}

/// Read a bounded file that lists the owner alone. An absent file is `None`.
#[cfg(windows)]
fn read_leaf(
    directory: &HeldDir,
    name: &str,
    owner: OwnerRef<'_>,
) -> Result<Option<Vec<u8>>, LaneError> {
    crate::held::read_leaf(directory, name, owner, LIMIT)
        .map_err(|cause| error(format!("{name}: {cause}")))
}

#[cfg(unix)]
fn read_leaf(directory: &OwnedFd, name: &str, owner: u32) -> Result<Option<Vec<u8>>, LaneError> {
    let descriptor = match openat2(
        directory,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Ok(descriptor) => descriptor,
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(cause) => return Err(error(format!("{name}: {cause}"))),
    };
    let stat = fstat(&descriptor).map_err(|cause| error(cause.to_string()))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_uid != owner
        || stat.st_mode & 0o7777 != 0o600
        || stat.st_size < 0
        || !usize::try_from(stat.st_size).is_ok_and(|size| size <= LIMIT)
    {
        return Err(error(format!("{name} owner, mode or size differs")));
    }
    let mut bytes = Vec::new();
    File::from(descriptor)
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|cause| error(format!("{name}: {cause}")))?;
    if bytes.len() > LIMIT {
        return Err(error(format!("{name} exceeds limit")));
    }
    Ok(Some(bytes))
}

fn write_leaf(directory: &HeldDir, name: &str, bytes: &[u8]) -> Result<(), LaneError> {
    #[cfg(test)]
    if name == RECORD && FAIL_RECORD_WRITE.with(std::cell::Cell::take) {
        return Err(error("fixture record write failed"));
    }
    if bytes.len() > LIMIT {
        return Err(error(format!("{name} exceeds limit")));
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|cause| error(cause.to_string()))?
        .as_nanos();
    let temporary = format!(".network-{}-{stamp}.tmp", std::process::id());
    replace_leaf(directory, &temporary, name, bytes)
}

/// Replace a leaf by a staged sibling that carries the owner's rule alone from its first
/// moment. The host is asked to write the renamed entry through and confirms no more.
#[cfg(windows)]
fn replace_leaf(
    directory: &HeldDir,
    temporary: &str,
    name: &str,
    bytes: &[u8],
) -> Result<(), LaneError> {
    let policy = crate::pinned::private_policy(Account::Owner, 0o600)?;
    let staged = OsStr::new(temporary);
    let result = stage(directory, staged, bytes, &policy).and_then(|()| {
        crate::held::publish_waiting(directory, staged, OsStr::new(name), Existing::Replace)
    });
    if result.is_err() {
        // The failure is the cause to report; the removal is cleanup.
        drop(directory.remove(staged, Kind::File));
    }
    result
        .map(|_durability| ())
        .map_err(|cause| error(format!("{name}: {}", detail(&cause))))
}

/// Replace a leaf by a synced sibling at mode 0600, then sync the directory.
#[cfg(unix)]
fn replace_leaf(
    directory: &OwnedFd,
    temporary: &str,
    name: &str,
    bytes: &[u8],
) -> Result<(), LaneError> {
    let result = (|| {
        let descriptor = openat2(
            directory,
            temporary,
            OpenHow::new()
                .flags(
                    OFlag::O_WRONLY
                        | OFlag::O_CREAT
                        | OFlag::O_EXCL
                        | OFlag::O_CLOEXEC
                        | OFlag::O_NOFOLLOW,
                )
                .mode(Mode::S_IRUSR | Mode::S_IWUSR)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .map_err(|cause| error(format!("{name}: {cause}")))?;
        fchmod(&descriptor, Mode::S_IRUSR | Mode::S_IWUSR)
            .map_err(|cause| error(format!("{name}: {cause}")))?;
        let mut file = File::from(descriptor);
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|cause| error(format!("{name}: {cause}")))?;
        renameat(directory, temporary, directory, name)
            .map_err(|cause| error(format!("{name}: {cause}")))?;
        File::from(
            directory
                .as_fd()
                .try_clone_to_owned()
                .map_err(|cause| error(cause.to_string()))?,
        )
        .sync_all()
        .map_err(|cause| error(format!("{name}: {cause}")))
    })();
    if result.is_err() {
        let _removed = unlinkat(directory, temporary, UnlinkatFlags::NoRemoveDir);
    }
    result
}

fn keys(value: &Value, expected: &[&str], kind: &str) -> Result<(), LaneError> {
    if value.as_object().is_none_or(|object| {
        object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key))
    }) {
        return Err(error(format!("{kind} has unknown or missing keys")));
    }
    Ok(())
}

fn host_words(value: &Value) -> Result<Vec<String>, LaneError> {
    let rows = value
        .as_array()
        .ok_or_else(|| error("host list is absent"))?;
    if rows.is_empty() || rows.len() > 128 {
        return Err(error("host list is empty or over limit"));
    }
    let mut hosts = Vec::new();
    for row in rows {
        let host = row.as_str().ok_or_else(|| error("host is not a name"))?;
        if !crate::vendor_net::exact_dns_host(host) || hosts.contains(&host.to_owned()) {
            return Err(error(format!("host {host} is invalid or repeated")));
        }
        hosts.push(host.to_owned());
    }
    hosts.sort();
    Ok(hosts)
}

fn proxy_reply(value: &Value) -> bool {
    matches!(
        value.as_str(),
        Some("HTTP/1.1 403 Forbidden" | "HTTP/1.1 200 Connection Established")
    )
}

fn validate_proxy_observations(event: &Value, pinned: &[String]) -> Result<(), LaneError> {
    let transition = &event["host_list_transition"];
    if !transition.is_null() {
        keys(
            transition,
            &[
                "host",
                "prior_hosts",
                "before_reply",
                "after_reply",
                "source",
            ],
            "host list transition",
        )?;
        let prior = host_words(&transition["prior_hosts"])?;
        let host = transition["host"]
            .as_str()
            .ok_or_else(|| error("transition host is absent"))?;
        if !crate::vendor_net::exact_dns_host(host)
            || prior.contains(&host.to_owned())
            || !pinned.contains(&host.to_owned())
            || !proxy_reply(&transition["before_reply"])
            || !proxy_reply(&transition["after_reply"])
            || transition["source"]
                .as_str()
                .is_none_or(|source| source.is_empty() || source.len() > 256)
        {
            return Err(error(
                "host list transition observation differs from the pins",
            ));
        }
    }
    let checks = event["dns_answer_checks"]
        .as_array()
        .ok_or_else(|| error("DNS answer checks are absent"))?;
    if checks.len() > 6 {
        return Err(error("DNS answer checks exceed limit"));
    }
    let mut seen = Vec::new();
    for check in checks {
        keys(
            check,
            &["address", "proxy_reply", "source"],
            "DNS answer check",
        )?;
        let address = check["address"]
            .as_str()
            .and_then(|word| word.parse::<IpAddr>().ok())
            .ok_or_else(|| error("DNS answer address is invalid"))?;
        if crate::vendor_net::public_address(address)
            || seen.contains(&address)
            || !proxy_reply(&check["proxy_reply"])
            || check["source"]
                .as_str()
                .is_none_or(|source| source.is_empty() || source.len() > 256)
        {
            return Err(error("DNS answer observation is invalid or repeated"));
        }
        seen.push(address);
    }
    Ok(())
}

fn validate_event(
    event: &Value,
    loop_name: &str,
    run: &str,
    pinned: &[String],
) -> Result<(), LaneError> {
    keys(
        event,
        &[
            "schema",
            "loop",
            "run",
            "phase",
            "at",
            "source",
            "program_status",
            "proxy_mode",
            "proxy_hosts",
            "observed_hosts",
            "proxy_pass_hosts",
            "host_list_transition",
            "dns_answer_checks",
        ],
        "network event",
    )?;
    if event["schema"] != 1
        || event["loop"] != loop_name
        || event["run"] != run
        || !matches!(
            event["phase"].as_str(),
            Some("start" | "refresh" | "resume")
        )
        || event["program_status"] != "passed"
        || event["proxy_mode"] != "enforcing"
        || event["at"].as_str().is_none_or(|word| {
            word.len() < 10 || word.len() > 40 || !word.bytes().all(|byte| byte.is_ascii_digit())
        })
        || event["source"]
            .as_str()
            .is_none_or(|word| word.is_empty() || word.len() > 256)
    {
        return Err(error(
            "network event identity or successful host observation differs",
        ));
    }
    let proxy_hosts = host_words(&event["proxy_hosts"])?;
    let observed = host_words(&event["observed_hosts"])?;
    let passed = host_words(&event["proxy_pass_hosts"])?;
    if proxy_hosts != pinned
        || observed.iter().any(|host| !pinned.contains(host))
        || passed.iter().any(|host| !observed.contains(host))
        || (event["phase"] == "start" && observed != pinned)
    {
        return Err(error(
            "host observation or proxy grant differs from the run's pin",
        ));
    }
    validate_proxy_observations(event, pinned)?;
    Ok(())
}

fn decode(bytes: &[u8], loop_name: &str, run: &str, pinned: &[String]) -> Result<Value, LaneError> {
    let document: Value = serde_json::from_slice(bytes)
        .map_err(|cause| error(format!("network evidence is not JSON: {cause}")))?;
    keys(&document, MEMBERS, "network evidence")?;
    #[cfg(windows)]
    if document["network"] != network_form(loop_name, run)? {
        return Err(error("network form is not the proxy channel of the run"));
    }
    if document["schema"] != 1
        || document["loop"] != loop_name
        || document["run"] != run
        || host_words(&document["pinned_hosts"])? != pinned
    {
        return Err(error("network evidence identity or pinned hosts differ"));
    }
    let events = document["events"]
        .as_array()
        .ok_or_else(|| error("events are absent"))?;
    if events.is_empty() || events.len() > 3 {
        return Err(error("event count is outside the three phases"));
    }
    for (index, event) in events.iter().enumerate() {
        validate_event(event, loop_name, run, pinned)?;
        if event["phase"] != ["start", "refresh", "resume"][index]
            || (index > 0 && event["at"].as_str() <= events[index - 1]["at"].as_str())
        {
            return Err(error(
                "network phases or observation times are out of order",
            ));
        }
    }
    Ok(document)
}

/// The only network form with a vendor observation: the channel of the run's own proxy.
#[cfg(windows)]
fn network_form(loop_name: &str, run: &str) -> Result<Value, LaneError> {
    let channel = proxy_channel(&run_profile(loop_name, run)?);
    Ok(json!(PlannedNetwork::ViaChannel(channel)))
}

/// Read the host observation from a held runs-root descriptor.
///
/// # Errors
///
/// Refuses an older, malformed or changed evidence record by name.
pub(crate) fn read(
    runs: &HeldDir,
    run: &str,
    owner: OwnerRef<'_>,
    loop_name: &str,
    pinned: &[String],
) -> Result<Option<Value>, LaneError> {
    let directory = custody(runs, run, owner)?;
    read_leaf(&directory, RECORD, owner)?
        .map(|bytes| decode(&bytes, loop_name, run, pinned))
        .transpose()
}

fn attempt(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
    phase: &str,
    detail: &str,
) -> Result<(), LaneError> {
    let previous = read_leaf(directory, ATTEMPT, owner)?;
    let mut rows = if let Some(bytes) = previous {
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|cause| error(cause.to_string()))?;
        keys(&value, &["schema", "attempts"], "network attempt journal")?;
        if value["schema"] != 1 {
            return Err(error("network attempt journal schema differs"));
        }
        value["attempts"]
            .as_array()
            .cloned()
            .ok_or_else(|| error("network attempts are absent"))?
    } else {
        Vec::new()
    };
    if rows.len() >= 16 {
        return Err(error("network attempt journal is full"));
    }
    rows.push(json!({"phase":phase,"detail":detail}));
    let bytes = serde_json::to_vec(&json!({"schema":1,"attempts":rows}))
        .map_err(|cause| error(cause.to_string()))?;
    write_leaf(directory, ATTEMPT, &bytes)
}

fn commit(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
    loop_name: &str,
    run: &str,
    pinned: &[String],
    document: &Value,
) -> Result<(), LaneError> {
    let prior = read_leaf(directory, RECORD, owner)?;
    let bytes = serde_json::to_vec(document).map_err(|cause| error(cause.to_string()))?;
    decode(&bytes, loop_name, run, pinned)?;
    if let Err(cause) = write_leaf(directory, RECORD, &bytes) {
        let withdrawn = withdraw(directory, prior.as_deref());
        let phase = if withdrawn.is_ok() {
            "withdrawn"
        } else {
            "withdrawal-failed"
        };
        attempt(directory, owner, phase, &cause.line())?;
        return Err(cause);
    }
    let verified = read_leaf(directory, RECORD, owner)
        .and_then(|value| {
            value.ok_or_else(|| error("network evidence disappeared after publication"))
        })
        .and_then(|actual| decode(&actual, loop_name, run, pinned).map(|_| actual))
        .and_then(|actual| {
            if actual == bytes {
                Ok(())
            } else {
                Err(error("network evidence changed after publication"))
            }
        });
    #[cfg(test)]
    let verified = if FAIL_VERIFY.with(std::cell::Cell::take) {
        Err(error("fixture network verification failed"))
    } else {
        verified
    };
    if let Err(cause) = verified {
        let withdrawn = withdraw(directory, prior.as_deref());
        let phase = if withdrawn.is_ok() {
            "withdrawn"
        } else {
            "withdrawal-failed"
        };
        attempt(directory, owner, phase, &cause.line())?;
        return Err(cause);
    }
    Ok(())
}

fn withdraw(directory: &HeldDir, prior: Option<&[u8]>) -> Result<(), LaneError> {
    #[cfg(test)]
    if FAIL_WITHDRAW.with(std::cell::Cell::take) {
        return Err(error("fixture withdrawal failed"));
    }
    prior.map_or_else(
        || remove_record(directory),
        |prior| write_leaf(directory, RECORD, prior),
    )
}

/// Remove the record, which may be absent.
#[cfg(unix)]
fn remove_record(directory: &OwnedFd) -> Result<(), LaneError> {
    match unlinkat(directory, RECORD, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => Ok(()),
        Err(cause) => Err(error(cause.to_string())),
    }
}

/// Remove the record, which may be absent.
#[cfg(windows)]
fn remove_record(directory: &HeldDir) -> Result<(), LaneError> {
    match directory.remove(OsStr::new(RECORD), Kind::File) {
        Ok(()) | Err(DirError::NotFound) => Ok(()),
        Err(cause) => Err(error(detail(&cause))),
    }
}

/// Record one real host-observed vendor phase for a pinned run.
///
/// # Errors
///
/// Refuses malformed evidence, a changed host pin or an out-of-order phase before writing.
#[cfg(unix)]
pub fn run(owner_home: &Path, args: &[String], input: &mut impl Read) -> Result<Value, LaneError> {
    run_with_attestation(owner_home, args, input, verify_box_attestation)
}

/// Record one real host-observed vendor phase for a pinned run.
///
/// # Errors
///
/// Refuses what the Unix form refuses, a run without a vendor proxy, and a confinement
/// that its gate does not pass, before writing.
#[cfg(windows)]
pub fn run(owner_home: &Path, args: &[String], input: &mut impl Read) -> Result<Value, LaneError> {
    let (loop_name, run) = operands(args)?;
    let settings = crate::read_plan_settings(owner_home, loop_name, run)?;
    settings.validate_grant(owner_home, loop_name)?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| error("runs root is absent"))?;
    let runs = home::pin_parent(root, Account::Owner)?;
    let _lock = super::lock_runs_root(root, true, Account::Owner)?;
    let (record, _bytes) = super::read_reservation_raw(&super::reservation_path(root, run), true)?
        .ok_or_else(|| error("reservation is absent"))?;
    let pinned = pinned_hosts(&settings, &record, loop_name, run, |document| {
        verify_confinement(document, &Starter::observe(owner_home)?)
    })?;
    let owner = crate::held::current_owner().map_err(|cause| error(cause.to_string()))?;
    let directory = custody(&runs, run, &owner)?;
    record_phase(&directory, &owner, loop_name, run, &pinned, input)
}

/// Verify that the recorded confinement passes its gate and reaches a vendor through the
/// proxy whose observation is recorded.
#[cfg(windows)]
fn verify_confinement(document: &Value, starter: &Starter) -> Result<(), LaneError> {
    let Engine::Confined(plan) = Engine::from_plan(document)? else {
        return Err(error("recorded plan names a container runtime"));
    };
    if !matches!(plan.network, PlannedNetwork::ViaChannel(_)) {
        return Err(error("run has no vendor proxy to observe"));
    }
    confined_gate(&plan, starter)?;
    if document["confined_gate"]["verdict"] != "passed" {
        return Err(error("recorded plan did not pass its gate"));
    }
    Ok(())
}

fn operands(args: &[String]) -> Result<(&str, &str), LaneError> {
    let [command, loop_name, run] = args else {
        return Err(LaneError::input(
            "network-evidence-usage",
            "network-evidence LOOP RUN < HOST-OBSERVATION.json",
        ));
    };
    if command != "network-evidence" || !valid_run_name(run) {
        return Err(LaneError::input(
            "network-evidence-usage",
            "network-evidence LOOP RUN < HOST-OBSERVATION.json",
        ));
    }
    Ok((loop_name, run))
}

#[cfg(unix)]
fn run_with_attestation(
    owner_home: &Path,
    args: &[String],
    input: &mut impl Read,
    attest: impl Fn(&Value) -> Result<(), LaneError>,
) -> Result<Value, LaneError> {
    let (loop_name, run) = operands(args)?;
    let owner = Uid::effective().as_raw();
    let settings = super::exercise::door_shape::settings(owner_home, loop_name)?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| error("runs root is absent"))?;
    let runs = home::verify_host_launch_root(Path::new("/"), owner_home, root, owner, 0)?;
    let _lock = super::lock_runs_root(root, true, owner)?;
    let (record, _identity) = checkout::read_record_bound(&runs, run, owner)?;
    let pinned = pinned_hosts(&settings, &record, loop_name, run, attest)?;
    let directory = custody(&runs, run, owner)?;
    record_phase(&directory, owner, loop_name, run, &pinned, input)
}

/// The recorded hosts of an attested run, which the loop's settings still name.
fn pinned_hosts(
    settings: &Settings,
    record: &Value,
    loop_name: &str,
    run: &str,
    attest: impl Fn(&Value) -> Result<(), LaneError>,
) -> Result<Vec<String>, LaneError> {
    if record["loop"] != loop_name || record["run"] != run {
        return Err(error("reservation identity differs"));
    }
    attest(&record["plan"])?;
    let pinned = host_words(&record["plan"]["vendor_hosts"])?;
    let (_, configured_hosts) = super::selected_vendor_hosts(settings, &record["plan"])?;
    let mut active = configured_hosts.to_vec();
    active.sort();
    if pinned != active {
        return Err(error("active host list differs from the run's pin"));
    }
    Ok(pinned)
}

/// Append the observation of the input to the record in the run's custody.
fn record_phase(
    directory: &HeldDir,
    owner: OwnerRef<'_>,
    loop_name: &str,
    run: &str,
    pinned: &[String],
    input: &mut impl Read,
) -> Result<Value, LaneError> {
    let prior = read_leaf(directory, RECORD, owner)?
        .map(|bytes| decode(&bytes, loop_name, run, pinned))
        .transpose()?;
    let mut bytes = Vec::new();
    input
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|cause| LaneError::input("network-evidence-input", cause.to_string()))?;
    if bytes.len() > LIMIT {
        return Err(LaneError::input(
            "network-evidence-input",
            "host observation exceeds 65536 bytes",
        ));
    }
    let event: Value = serde_json::from_slice(&bytes)
        .map_err(|cause| LaneError::input("network-evidence-input", cause.to_string()))?;
    validate_event(&event, loop_name, run, pinned)?;
    let mut events = prior
        .as_ref()
        .and_then(|value| value["events"].as_array())
        .cloned()
        .unwrap_or_default();
    if events.len() >= 3
        || event["phase"] != ["start", "refresh", "resume"][events.len()]
        || events
            .last()
            .is_some_and(|last| event["at"].as_str() <= last["at"].as_str())
    {
        return Err(error("network phase is duplicate or out of order"));
    }
    events.push(event.clone());
    let document = json!({"schema":1,"loop":loop_name,"run":run,
        "pinned_hosts":pinned,"events":events});
    #[cfg(windows)]
    let document = {
        let mut document = document;
        document["network"] = network_form(loop_name, run)?;
        document
    };
    commit(directory, owner, loop_name, run, pinned, &document)?;
    Ok(
        json!({"schema":1,"command":"network-evidence","loop":loop_name,"run":run,
        "phase":event["phase"],"pinned_hosts":pinned,"events":events.len(),"changed":true}),
    )
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use nix::unistd::Uid;
    use serde_json::{Value, json};

    use crate::home;
    use crate::requests::store::tests::Fixture;

    use super::{
        ATTEMPT, FAIL_RECORD_WRITE, FAIL_VERIFY, FAIL_WITHDRAW, RECORD, attempt, custody, decode,
        read, read_leaf, run, run_with_attestation, validate_event, write_leaf,
    };

    pub fn recorded_fixture(fixture: &Fixture) {
        let config = fixture.home.join(".config/loops/alpha");
        let root = fixture.home.join("runs");
        let settings = format!(
            "runs_root = \"{}\"\nentry_bin = \"/usr/bin/true\"\ndriver_argv = [\"/usr/bin/true\"]\nimage_digest = \"sha256:{}\"\ntemplate_dir = \"{}\"\nsocket_dir = \"{}\"\nvendor_hosts = {{ codex = [\"api.example.com\"] }}\nresources = {{ memory_bytes = 2147483648, pids_max = 128, cpu_shares = 512 }}\n",
            root.display(),
            "a".repeat(64),
            fixture.home.join("template").display(),
            fixture.home.join("sockets").display(),
        );
        let path = config.join("workers.toml");
        fs::write(&path, settings).expect("settings");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("settings mode");
        let mut plan: Value = serde_json::from_str(include_str!("../../tests/fixtures/plan.json"))
            .expect("fixture plan");
        plan["vendor_hosts"] = json!(["api.example.com"]);
        let record = json!({"schema":1,"phase":"settled","loop":"alpha","run":"R",
            "worker_uid":3000,"door_scope":"review","plan":plan});
        crate::launch::publish_reservation(&crate::launch::reservation_path(&root, "R"), &record)
            .expect("reservation");
    }

    pub fn event(phase: &str, index: usize) -> Value {
        json!({"schema":1,"loop":"alpha","run":"R","phase":phase,
            "at":format!("170000000000000000{index}"),"source":format!("journal-{index}"),
            "program_status":"passed","proxy_mode":"enforcing",
            "proxy_hosts":["api.example.com"],"observed_hosts":["api.example.com"],
            "proxy_pass_hosts":["api.example.com"],
            "host_list_transition":null,"dns_answer_checks":[]})
    }

    pub fn observed_start() -> Value {
        let mut start = event("start", 0);
        start["host_list_transition"] = json!({"host":"api.example.com","prior_hosts":["prior.example.com"],
            "before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy-log-transition"});
        start["dns_answer_checks"] = json!(["127.0.0.1","10.0.0.1","198.51.100.1","::1","fc00::1","2001:db8::1"].into_iter().map(|address| json!({"address":address,"proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy-log-dns"})).collect::<Vec<_>>());
        start
    }

    pub fn submit(home: &Path, event: &Value) -> Result<Value, crate::error::LaneError> {
        let args = ["network-evidence".into(), "alpha".into(), "R".into()];
        let bytes = serde_json::to_vec(event).expect("event bytes");
        run(home, &args, &mut Cursor::new(bytes))
    }

    /// ´test:unit:network-evidence-selects-saved-backend-hosts´
    #[test]
    fn network_evidence_selects_saved_backend_hosts() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        let settings_path = fixture.home.join(".config/loops/alpha/workers.toml");
        let settings = fs::read_to_string(&settings_path).expect("settings");
        fs::write(
            &settings_path,
            settings.replace(
                "vendor_hosts = { codex = [\"api.example.com\"] }",
                "vendor_hosts = { codex = [\"other.example.com\"], claude = [\"api.example.com\"] }",
            ),
        )
        .expect("different reviewed lists");
        let reservation = crate::launch::reservation_path(&fixture.home.join("runs"), "R");
        let mut record: Value =
            serde_json::from_slice(&fs::read(&reservation).expect("reservation"))
                .expect("record JSON");
        record["plan"]["backend"] = json!("claude");
        crate::launch::publish_reservation(&reservation, &record).expect("Claude reservation");
        let result = run_with_attestation(
            &fixture.home,
            &["network-evidence".into(), "alpha".into(), "R".into()],
            &mut Cursor::new(serde_json::to_vec(&event("start", 0)).expect("event bytes")),
            |_| Ok(()),
        )
        .expect("saved backend host list admits the observation");
        assert_eq!(result["pinned_hosts"], json!(["api.example.com"]));
        assert_eq!(result["events"], 1);
    }

    /// ´test:unit:network-evidence-records-three-phases-under-run-custody´
    #[test]
    fn network_evidence_records_three_phases_under_run_custody() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        for (index, phase) in ["start", "refresh", "resume"].into_iter().enumerate() {
            let result = submit(&fixture.home, &event(phase, index)).expect("host event");
            assert_eq!(result["events"], index + 1);
        }
        let owner = Uid::effective().as_raw();
        let runs = home::verify_host_launch_root(
            Path::new("/"),
            &fixture.home,
            &fixture.home.join("runs"),
            owner,
            0,
        )
        .expect("runs descriptor");
        let record = read(&runs, "R", owner, "alpha", &["api.example.com".into()])
            .expect("evidence reader")
            .expect("record");
        assert_eq!(record["events"].as_array().map(Vec::len), Some(3));
        let directory = custody(&runs, "R", owner).expect("custody");
        assert!(
            read_leaf(&directory, RECORD, owner)
                .expect("leaf")
                .is_some()
        );
        assert!(
            read_leaf(&directory, ATTEMPT, owner)
                .expect("attempt")
                .is_none()
        );
    }

    /// ´test:unit:network-evidence-refuses-changed-events-and-withdraws-verified-failure´
    #[test]
    fn network_evidence_refuses_changed_events_and_withdraws_verified_failure() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        let owner = Uid::effective().as_raw();
        let runs = home::verify_host_launch_root(
            Path::new("/"),
            &fixture.home,
            &fixture.home.join("runs"),
            owner,
            0,
        )
        .expect("runs descriptor");
        let directory = custody(&runs, "R", owner).expect("custody");
        let bad = submit(&fixture.home, &event("refresh", 1)).expect_err("first phase");
        assert_eq!(bad.kind, "network-evidence-record");
        let mut changed = event("start", 0);
        changed["proxy_hosts"] = json!(["other.example.com"]);
        assert_eq!(
            submit(&fixture.home, &changed)
                .expect_err("host drift")
                .kind,
            "network-evidence-record"
        );
        submit(&fixture.home, &event("start", 0)).expect("first event");
        let before = read_leaf(&directory, RECORD, owner)
            .expect("before")
            .expect("bytes");
        FAIL_VERIFY.with(|flag| flag.set(true));
        let failure = submit(&fixture.home, &event("refresh", 1)).expect_err("verified failure");
        assert_eq!(failure.kind, "network-evidence-record");
        assert_eq!(
            read_leaf(&directory, RECORD, owner)
                .expect("after")
                .expect("bytes"),
            before
        );
        let journal: Value = serde_json::from_slice(
            &read_leaf(&directory, ATTEMPT, owner)
                .expect("journal read")
                .expect("journal"),
        )
        .expect("journal JSON");
        assert_eq!(journal["attempts"][0]["phase"], "withdrawn");
        assert_eq!(
            submit(&fixture.home, &event("start", 0))
                .expect_err("duplicate")
                .kind,
            "network-evidence-record"
        );
        write_leaf(&directory, RECORD, b"{\"schema\":0}").expect("old record");
        assert_eq!(
            read(&runs, "R", owner, "alpha", &["api.example.com".into()])
                .expect_err("old schema")
                .kind,
            "network-evidence-record"
        );
    }

    /// ´test:unit:network-evidence-bounds-input-and-names-usage´
    #[test]
    fn network_evidence_bounds_input_and_names_usage() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        let mut empty = Cursor::new(Vec::new());
        assert_eq!(
            run(&fixture.home, &["network-evidence".into()], &mut empty)
                .expect_err("usage")
                .kind,
            "network-evidence-usage"
        );
        let mut large = Cursor::new(vec![b' '; super::LIMIT + 1]);
        let args = ["network-evidence".into(), "alpha".into(), "R".into()];
        assert_eq!(
            run(&fixture.home, &args, &mut large)
                .expect_err("limit")
                .kind,
            "network-evidence-input"
        );
        let mut malformed = Cursor::new(b"not JSON".to_vec());
        assert_eq!(
            run(&fixture.home, &args, &mut malformed)
                .expect_err("JSON")
                .kind,
            "network-evidence-input"
        );
    }

    /// ´test:unit:network-evidence-every-event-identity-and-observation-refusal´
    #[test]
    fn network_evidence_every_event_identity_and_observation_refusal() {
        let pinned = vec!["api.example.com".to_owned()];
        for (key, value, detail) in [
            ("schema", json!(2), "identity"),
            ("loop", json!("other"), "identity"),
            ("run", json!("other"), "identity"),
            ("phase", json!("other"), "identity"),
            ("program_status", json!("failed"), "identity"),
            ("proxy_mode", json!("observing"), "identity"),
            ("at", json!("bad"), "identity"),
            ("source", json!(""), "identity"),
            ("proxy_hosts", json!(["other.example.com"]), "observation"),
            (
                "observed_hosts",
                json!(["other.example.com"]),
                "observation",
            ),
            (
                "proxy_pass_hosts",
                json!(["other.example.com"]),
                "observation",
            ),
        ] {
            let mut changed = event("start", 0);
            changed[key] = value;
            let refusal = validate_event(&changed, "alpha", "R", &pinned).expect_err(key);
            assert!(refusal.detail.contains(detail), "{key}: {refusal:?}");
        }
        let mut missing = event("start", 0);
        missing.as_object_mut().expect("event").remove("source");
        assert!(
            validate_event(&missing, "alpha", "R", &pinned)
                .expect_err("missing source")
                .detail
                .contains("missing keys")
        );
        let mut changed = event("start", 0);
        changed["observed_hosts"] = json!(["api.example.com", "other.example.com"]);
        assert!(
            validate_event(&changed, "alpha", "R", &pinned)
                .expect_err("observed outside pin")
                .detail
                .contains("observation")
        );
        let mut changed = event("start", 0);
        changed["proxy_hosts"] = json!(["api.example.com", "second.example.com"]);
        assert!(
            validate_event(
                &changed,
                "alpha",
                "R",
                &["api.example.com".into(), "second.example.com".into()]
            )
            .expect_err("start differs")
            .detail
            .contains("observation")
        );
        let mut changed = event("start", 0);
        changed["observed_hosts"] = json!(["api.example.com"]);
        changed["proxy_pass_hosts"] = json!(["api.example.com", "other.example.com"]);
        assert!(
            validate_event(&changed, "alpha", "R", &pinned)
                .expect_err("passed outside observed")
                .detail
                .contains("observation")
        );
        let mut changed = event("start", 0);
        changed["observed_hosts"] = json!(["api.example.com"]);
        changed["proxy_pass_hosts"] = json!(["api.example.com"]);
        assert!(validate_event(&changed, "alpha", "R", &pinned).is_ok());
    }

    /// ´test:unit:network-evidence-proxy-observations-require-one-closed-shape´
    #[test]
    fn network_evidence_proxy_observations_require_one_closed_shape() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        submit(&fixture.home, &observed_start()).expect("observed start");
        drop(fixture);
        for (field, value) in [
            ("host_list_transition", json!({"host":"api.example.com"})),
            ("host_list_transition", json!({"host":null,"prior_hosts":["prior.example.com"],"before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy"})),
            ("host_list_transition", json!({"host":"127.0.0.1","prior_hosts":["prior.example.com"],"before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy"})),
            ("host_list_transition", json!({"host":"api.example.com","prior_hosts":"bad","before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy"})),
            (
                "host_list_transition",
                json!({"host":"api.example.com","prior_hosts":["api.example.com"],"before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy"}),
            ),
            ("host_list_transition", json!({"host":"other.example.com","prior_hosts":["prior.example.com"],"before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy"})),
            ("host_list_transition", json!({"host":"api.example.com","prior_hosts":["prior.example.com"],"before_reply":"bad","after_reply":"HTTP/1.1 200 Connection Established","source":"proxy"})),
            ("host_list_transition", json!({"host":"api.example.com","prior_hosts":["prior.example.com"],"before_reply":"HTTP/1.1 403 Forbidden","after_reply":"bad","source":"proxy"})),
            ("host_list_transition", json!({"host":"api.example.com","prior_hosts":["prior.example.com"],"before_reply":"HTTP/1.1 403 Forbidden","after_reply":"HTTP/1.1 200 Connection Established","source":""})),
            ("dns_answer_checks", json!(null)),
            ("dns_answer_checks", json!((0..7).map(|_| json!({"address":"127.0.0.1","proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy"})).collect::<Vec<_>>())),
            ("dns_answer_checks", json!([{"address":"127.0.0.1"}])),
            ("dns_answer_checks", json!([{"address":"bad","proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy"}])),
            (
                "dns_answer_checks",
                json!([{"address":"8.8.8.8","proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy"}]),
            ),
            ("dns_answer_checks", json!([{"address":"127.0.0.1","proxy_reply":"bad","source":"proxy"}])),
            ("dns_answer_checks", json!([{"address":"127.0.0.1","proxy_reply":"HTTP/1.1 403 Forbidden","source":""}])),
            (
                "dns_answer_checks",
                json!([{"address":"127.0.0.1","proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy"},{"address":"127.0.0.1","proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy"}]),
            ),
        ] {
            let fixture = Fixture::new();
            recorded_fixture(&fixture);
            let mut changed = observed_start();
            let expected_detail = if field == "host_list_transition"
                && value["prior_hosts"] == json!(["prior.example.com"])
            {
                Some(if value["host"].is_null() {
                    "transition host is absent"
                } else {
                    "host list transition observation differs from the pins"
                })
            } else {
                None
            };
            changed[field] = value;
            let refusal = submit(&fixture.home, &changed).expect_err(field);
            assert_eq!(refusal.kind, "network-evidence-record");
            if let Some(detail) = expected_detail {
                assert_eq!(refusal.detail, detail);
            }
        }
    }

    /// ´test:unit:network-evidence-stored-count-order-and-time-refuse´
    #[test]
    fn network_evidence_stored_count_order_and_time_refuse() {
        let pinned = vec!["api.example.com".to_owned()];
        for events in [
            json!([]),
            json!([
                event("start", 0),
                event("refresh", 1),
                event("resume", 2),
                event("resume", 3)
            ]),
            json!([event("refresh", 0)]),
            json!([event("start", 0), event("refresh", 0)]),
        ] {
            let bytes = serde_json::to_vec(
                &json!({"schema":1,"loop":"alpha","run":"R","pinned_hosts":pinned,"events":events}),
            )
            .expect("record");
            assert_eq!(
                decode(&bytes, "alpha", "R", &pinned)
                    .expect_err("bad stored events")
                    .kind,
                "network-evidence-record"
            );
        }
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        submit(&fixture.home, &event("start", 0)).expect("start");
        let refusal = submit(&fixture.home, &event("refresh", 0)).expect_err("non-increasing time");
        assert!(refusal.detail.contains("out of order"));
    }

    /// ´test:unit:network-evidence-write-and-withdraw-failures-are-recorded´
    #[test]
    fn network_evidence_write_and_withdraw_failures_are_recorded() {
        for fail_withdraw in [false, true] {
            let fixture = Fixture::new();
            recorded_fixture(&fixture);
            submit(&fixture.home, &event("start", 0)).expect("start");
            let owner = Uid::effective().as_raw();
            let runs = home::verify_host_launch_root(
                Path::new("/"),
                &fixture.home,
                &fixture.home.join("runs"),
                owner,
                0,
            )
            .expect("runs");
            let directory = custody(&runs, "R", owner).expect("custody");
            FAIL_RECORD_WRITE.with(|flag| flag.set(true));
            FAIL_WITHDRAW.with(|flag| flag.set(fail_withdraw));
            let refusal = submit(&fixture.home, &event("refresh", 1)).expect_err("write failure");
            assert!(refusal.detail.contains("fixture record write failed"));
            let journal: Value = serde_json::from_slice(
                &read_leaf(&directory, ATTEMPT, owner)
                    .expect("journal")
                    .expect("journal bytes"),
            )
            .expect("journal JSON");
            assert_eq!(
                journal["attempts"][0]["phase"],
                if fail_withdraw {
                    "withdrawal-failed"
                } else {
                    "withdrawn"
                }
            );
        }
    }

    /// ´test:unit:network-evidence-verified-failure-reports-failed-withdrawal´
    #[test]
    fn network_evidence_verified_failure_reports_failed_withdrawal() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        submit(&fixture.home, &event("start", 0)).expect("start");
        let owner = Uid::effective().as_raw();
        let runs = home::verify_host_launch_root(
            Path::new("/"),
            &fixture.home,
            &fixture.home.join("runs"),
            owner,
            0,
        )
        .expect("runs");
        let directory = custody(&runs, "R", owner).expect("custody");
        FAIL_VERIFY.with(|flag| flag.set(true));
        FAIL_WITHDRAW.with(|flag| flag.set(true));
        let refusal = submit(&fixture.home, &event("refresh", 1)).expect_err("verified refusal");
        assert!(
            refusal
                .detail
                .contains("fixture network verification failed")
        );
        let record: Value = serde_json::from_slice(
            &read_leaf(&directory, RECORD, owner)
                .expect("record")
                .expect("bytes"),
        )
        .expect("JSON");
        assert_eq!(record["events"].as_array().map(Vec::len), Some(2));
        assert_eq!(record["events"][1]["phase"], "refresh");
        let journal: Value = serde_json::from_slice(
            &read_leaf(&directory, ATTEMPT, owner)
                .expect("journal")
                .expect("bytes"),
        )
        .expect("JSON");
        assert_eq!(journal["attempts"][0]["phase"], "withdrawal-failed");
    }

    /// ´test:unit:network-evidence-attempt-journal-and-custody-refuse-changed-leaves´
    #[test]
    fn network_evidence_attempt_journal_and_custody_refuse_changed_leaves() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        let owner = Uid::effective().as_raw();
        let runs = home::verify_host_launch_root(
            Path::new("/"),
            &fixture.home,
            &fixture.home.join("runs"),
            owner,
            0,
        )
        .expect("runs");
        let directory = custody(&runs, "R", owner).expect("custody");
        for bytes in [
            b"not JSON".as_slice(),
            b"{\"schema\":2,\"attempts\":[]}",
            b"{\"schema\":1,\"attempts\":null}",
        ] {
            write_leaf(&directory, ATTEMPT, bytes).expect("journal fixture");
            assert_eq!(
                attempt(&directory, owner, "withdrawn", "fixture")
                    .expect_err("bad journal")
                    .kind,
                "network-evidence-record"
            );
        }
        let full = json!({"schema":1,"attempts":(0..16).map(|_|json!({"phase":"withdrawn","detail":"fixture"})).collect::<Vec<_>>()});
        write_leaf(
            &directory,
            ATTEMPT,
            &serde_json::to_vec(&full).expect("full journal"),
        )
        .expect("journal fixture");
        assert!(
            attempt(&directory, owner, "withdrawn", "fixture")
                .expect_err("full journal")
                .detail
                .contains("full")
        );
        write_leaf(&directory, RECORD, b"{}").expect("leaf");
        let leaf = fixture.home.join("runs/.launch-R/network-evidence.json");
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o644)).expect("wrong mode");
        assert!(
            read_leaf(&directory, RECORD, owner)
                .expect_err("wrong mode")
                .detail
                .contains("owner, mode or size")
        );
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o600)).expect("restore mode");
        write_leaf(&directory, RECORD, &vec![b'a'; super::LIMIT]).expect("large leaf");
        let oversized = fs::OpenOptions::new()
            .append(true)
            .open(&leaf)
            .expect("append");
        oversized
            .set_len((super::LIMIT + 1) as u64)
            .expect("oversize");
        assert!(
            read_leaf(&directory, RECORD, owner)
                .expect_err("oversize")
                .detail
                .contains("owner, mode or size")
        );
        let custody_path = fixture.home.join("runs/.launch-R");
        fs::set_permissions(&custody_path, fs::Permissions::from_mode(0o755))
            .expect("wrong custody mode");
        assert!(
            custody(&runs, "R", owner)
                .expect_err("custody mode")
                .detail
                .contains("owner or mode")
        );
        fs::set_permissions(&custody_path, fs::Permissions::from_mode(0o700))
            .expect("restore custody");
        assert!(
            custody(&runs, "R", owner + 1)
                .expect_err("custody owner")
                .detail
                .contains("owner or mode")
        );
        assert!(
            read_leaf(&directory, ATTEMPT, owner + 1)
                .expect_err("leaf owner")
                .detail
                .contains("owner, mode or size")
        );
    }

    /// ´test:unit:network-evidence-refuses-changed-reservation-and-active-grant´
    #[test]
    fn network_evidence_refuses_changed_reservation_and_active_grant() {
        let fixture = Fixture::new();
        recorded_fixture(&fixture);
        let reservation = crate::launch::reservation_path(&fixture.home.join("runs"), "R");
        let mut record: Value =
            serde_json::from_slice(&fs::read(&reservation).expect("reservation")).expect("JSON");
        record["loop"] = json!("other");
        crate::launch::publish_reservation(&reservation, &record).expect("changed reservation");
        assert!(
            submit(&fixture.home, &event("start", 0))
                .expect_err("reservation identity")
                .detail
                .contains("reservation identity differs")
        );
        record["loop"] = json!("alpha");
        crate::launch::publish_reservation(&reservation, &record).expect("restored reservation");
        let settings = fixture.home.join(".config/loops/alpha/workers.toml");
        let prior = fs::read_to_string(&settings).expect("settings");
        fs::write(
            &settings,
            prior.replace("api.example.com", "other.example.com"),
        )
        .expect("changed grant");
        assert!(
            submit(&fixture.home, &event("start", 0))
                .expect_err("active list")
                .detail
                .contains("active host list differs")
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::io::Cursor;
    use std::path::PathBuf;

    use superloop_cli_common::platform::dir::Dir;

    use super::*;
    use crate::engine_gate::fixtures::{CLAUDE, CODEX, document, starter};
    use crate::held::current_owner;
    use crate::pinned::fixtures::{file, folder, junction, open_to_stranger, private, shared};

    /// A runs root with the private identity directory of the run `r1`.
    struct Fixture {
        root: tempfile::TempDir,
        custody: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("runs root");
            let custody = folder(root.path(), ".launch-r1", &private());
            Self { root, custody }
        }

        fn held(&self) -> Result<HeldDir, LaneError> {
            let runs = Dir::open_root(self.root.path()).expect("held runs root");
            custody(&runs, "r1", &current_owner().expect("owner"))
        }

        fn submit(&self, event: &Value) -> Result<Value, LaneError> {
            let bytes = serde_json::to_vec(event).expect("event bytes");
            self.submit_bytes(&bytes)
        }

        fn submit_bytes(&self, bytes: &[u8]) -> Result<Value, LaneError> {
            record_phase(
                &self.held()?,
                &current_owner().expect("owner"),
                "alpha",
                "r1",
                &hosts(),
                &mut Cursor::new(bytes),
            )
        }

        fn leaf(&self, name: &str) -> Option<Value> {
            read_leaf(
                &self.held().expect("custody"),
                name,
                &current_owner().expect("owner"),
            )
            .expect("private leaf")
            .map(|bytes| serde_json::from_slice(&bytes).expect("JSON leaf"))
        }
    }

    fn hosts() -> Vec<String> {
        vec!["api.example.com".to_owned()]
    }

    fn event(phase: &str, index: usize) -> Value {
        json!({"schema":1,"loop":"alpha","run":"r1","phase":phase,
            "at":format!("170000000000000000{index}"),"source":format!("journal-{index}"),
            "program_status":"passed","proxy_mode":"enforcing",
            "proxy_hosts":hosts(),"observed_hosts":hosts(),"proxy_pass_hosts":hosts(),
            "host_list_transition":null,"dns_answer_checks":[]})
    }

    /// # Panics
    /// Panics if a phase is lost, repeated or taken out of order, or the record omits the
    /// network form or leaves a staged file.
    /// ´test:unit:windows-network-evidence-records-phases-and-network-form´
    #[test]
    fn windows_network_evidence_records_phases_and_network_form() {
        let fixture = Fixture::new();
        assert!(fixture.submit(&event("refresh", 1)).is_err());
        assert_eq!(fixture.leaf(RECORD), None);
        for (index, phase) in ["start", "refresh", "resume"].into_iter().enumerate() {
            let report = fixture.submit(&event(phase, index)).expect("host event");
            assert_eq!(report["events"], index + 1);
            assert!(
                fixture.submit(&event(phase, index)).is_err(),
                "{phase} twice"
            );
        }
        let owner = current_owner().expect("owner");
        let runs = Dir::open_root(fixture.root.path()).expect("held runs root");
        let record = read(&runs, "r1", &owner, "alpha", &hosts())
            .expect("evidence reader")
            .expect("record");
        assert_eq!(record["events"].as_array().map(Vec::len), Some(3));
        let profile = run_profile("alpha", "r1").expect("profile");
        assert_eq!(
            record["network"],
            json!({"via-channel": format!("{profile}.proxy")})
        );
        assert_eq!(fixture.leaf(ATTEMPT), None);
        assert_eq!(
            std::fs::read_dir(&fixture.custody)
                .expect("listing")
                .count(),
            1
        );
    }

    /// A record without the form is what the other host writes.
    ///
    /// ´test:unit:windows-network-evidence-refuses-another-network-form´
    #[test]
    fn windows_network_evidence_refuses_another_network_form() {
        let record = json!({"schema":1,"loop":"alpha","run":"r1","pinned_hosts":hosts(),
            "events":[event("start", 0)],"network":network_form("alpha", "r1").expect("form")});
        let judge = |record: &Value| {
            let bytes = serde_json::to_vec(record).expect("record bytes");
            decode(&bytes, "alpha", "r1", &hosts())
        };
        judge(&record).expect("own form");
        let mut foreign = record.clone();
        foreign.as_object_mut().expect("record").remove("network");
        assert!(judge(&foreign).is_err());
        for form in [
            json!("open"),
            json!("none"),
            network_form("alpha", "r2").expect("other run"),
        ] {
            let mut changed = record.clone();
            changed["network"] = form;
            let refusal = judge(&changed).expect_err("another form");
            assert!(refusal.detail.contains("network form"), "{refusal}");
        }
        assert_eq!(
            network_form("alpha", "R1").expect_err("no profile").kind,
            "name-not-representable"
        );
    }

    /// ´test:unit:windows-network-evidence-separates-private-and-public-addresses´
    #[test]
    fn windows_network_evidence_separates_private_and_public_addresses() {
        let check = |address: &str| json!([{"address":address,"proxy_reply":"HTTP/1.1 403 Forbidden","source":"proxy"}]);
        for address in ["10.0.0.1", "127.0.0.1", "fc00::1"] {
            let mut listed = event("start", 0);
            listed["observed_hosts"] = json!([address]);
            assert!(
                validate_event(&listed, "alpha", "r1", &hosts()).is_err(),
                "{address} is no vendor host"
            );
            let mut answered = event("start", 0);
            answered["dns_answer_checks"] = check(address);
            validate_event(&answered, "alpha", "r1", &hosts()).expect("refused private answer");
        }
        let mut public = event("start", 0);
        public["dns_answer_checks"] = check("8.8.8.8");
        assert!(validate_event(&public, "alpha", "r1", &hosts()).is_err());
    }

    /// # Panics
    /// Panics if a failed publication keeps the new record or loses its cause.
    /// ´test:unit:windows-network-evidence-withdraws-a-failed-record´
    #[test]
    fn windows_network_evidence_withdraws_a_failed_record() {
        let fixture = Fixture::new();
        FAIL_VERIFY.with(|flag| flag.set(true));
        assert!(fixture.submit(&event("start", 0)).is_err());
        assert_eq!(fixture.leaf(RECORD), None, "the first record is removed");
        fixture.submit(&event("start", 0)).expect("start");
        let before = fixture.leaf(RECORD);
        FAIL_VERIFY.with(|flag| flag.set(true));
        assert!(fixture.submit(&event("refresh", 1)).is_err());
        FAIL_RECORD_WRITE.with(|flag| flag.set(true));
        FAIL_WITHDRAW.with(|flag| flag.set(true));
        assert!(fixture.submit(&event("refresh", 1)).is_err());
        assert_eq!(fixture.leaf(RECORD), before);
        let journal = fixture.leaf(ATTEMPT).expect("journal");
        let phases = journal["attempts"].as_array().expect("attempts");
        assert_eq!(
            phases.iter().map(|row| &row["phase"]).collect::<Vec<_>>(),
            ["withdrawn", "withdrawn", "withdrawal-failed"]
        );
    }

    /// # Panics
    /// Panics if a custody or record that others reach is read, or bounds are passed over.
    /// ´test:unit:windows-network-evidence-custody-lists-the-owner-alone´
    #[test]
    fn windows_network_evidence_custody_lists_the_owner_alone() {
        let fixture = Fixture::new();
        assert_eq!(
            fixture
                .submit_bytes(&vec![b' '; LIMIT + 1])
                .expect_err("oversized input")
                .kind,
            "network-evidence-input"
        );
        fixture.submit(&event("start", 0)).expect("start");
        open_to_stranger(&fixture.custody.join(RECORD));
        assert!(fixture.submit(&event("refresh", 1)).is_err());

        let large = Fixture::new();
        file(&large.custody, RECORD, &private(), &vec![b' '; LIMIT + 1]);
        assert!(large.submit(&event("start", 0)).is_err());

        let runs = tempfile::tempdir().expect("runs root");
        let held = Dir::open_root(runs.path()).expect("held runs root");
        let owner = current_owner().expect("owner");
        folder(runs.path(), ".launch-r2", &shared());
        junction(&runs.path().join(".launch-r3"), &fixture.custody);
        for run in ["r1", "r2", "r3"] {
            let refusal = custody(&held, run, &owner).expect_err("no private custody");
            assert_eq!(
                (refusal.status, refusal.kind),
                (2, "network-evidence-record")
            );
        }
    }

    /// ´test:unit:windows-network-evidence-needs-a-passed-proxy-confinement´
    #[test]
    fn windows_network_evidence_needs_a_passed_proxy_confinement() {
        let refusal = |document: &Value| {
            verify_confinement(document, &starter()).expect_err("no observed proxy")
        };
        let closed = refusal(&document(CLAUDE));
        assert!(closed.detail.contains("no vendor proxy"), "{closed}");
        let unmeasured = refusal(&document(CODEX));
        assert_eq!(
            (unmeasured.status, unmeasured.kind),
            (2, "unmeasured-combination")
        );
        let boxed = refusal(&json!({"engine":"container-box","runtime_argv":["podman"]}));
        assert!(boxed.detail.contains("container runtime"), "{boxed}");
    }

    /// ´test:unit:windows-network-evidence-checks-operands-before-its-input´
    #[test]
    fn windows_network_evidence_checks_operands_before_its_input() {
        let home = tempfile::tempdir().expect("owner home");
        for (words, kind) in [
            (&["network-evidence"][..], "network-evidence-usage"),
            (
                &["network-evidence", "alpha", r"..\r1"],
                "network-evidence-usage",
            ),
            (&["network-evidence", "..", "r1"], "loop-name"),
            (&["network-evidence", "alpha", "r1"], "protected-path"),
        ] {
            let words = words.iter().map(ToString::to_string).collect::<Vec<_>>();
            let mut input = Cursor::new(b"unread");
            let refusal = run(home.path(), &words, &mut input).expect_err("no run");
            assert_eq!((refusal.status, refusal.kind), (2, kind), "{words:?}");
            assert_eq!(input.position(), 0);
        }
    }
}
