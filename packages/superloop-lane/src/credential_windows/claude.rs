//! Windows sibling of the Claude authority of an entered loop: the private source, its
//! provider lease, the access-only projection and the worker file.
//!
//! The renewing secret stays in the source, and no program is started to renew it. The
//! lease ends at its deadline and not with its holder, as on Linux, because the platform
//! layer refuses a lease that a child inherits.
//!
//! Every object carries the owner's private rule. A loop area of the entry service has
//! another rule, which lists the loop's marker, so these folders refuse there until the
//! platform layer names that rule.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::{AccessError, create_dir_with, create_new_with};
use superloop_cli_common::platform::dir::{Access, DirError, Kind, link_count};
use superloop_cli_common::platform::identity::{self, IdentityError, Strength, require_strength};
use superloop_cli_common::platform::process::random_bytes;

use super::form::{ClaudeSource, REFRESH_AHEAD, failure};
use super::{
    FileStamp, LOCK_FILE, TICK, atomic_file, misnamed, open_dir, read_owner_file, replace,
    try_lock_dir,
};
use crate::account::Account;
use crate::build::{hex_digest, read_digest};
use crate::caller_home;
use crate::error::LaneError;
use crate::held::{
    HeldDir, HeldLock, LockMode, current_owner, exists_no_follow, open_child, read_leaf,
    verify_private,
};
use crate::host_refusal::{detail, refused};
use crate::pinned::{hold_directory, owner_executable, private_policy};
use crate::settings::BoxBackend;

const COMMAND: &str = "_claude-provider";
const SIGN_IN_FILE: &str = ".credentials.json";
const LEASE_FILE: &str = ".refresh.lease.json";
const MODE_FILE: &str = ".boxed-refresh-mode";
/// The worker's previous projection while its successor awaits acknowledgement.
const WORKER_BACKUP: &str = ".credentials.lease-backup";
/// The records of a member pool. Their selection is applied on Linux alone, so a source
/// that has one gives no authority here.
const POOL_RECORDS: [&str; 6] = [
    ".pool-returning.json",
    ".pool-init.json",
    ".pool-selection.json",
    ".pool-intent.json",
    ".pool-switch.json",
    ".signin-pool-active",
];
const LEASE_CALL_BOUND_MS: u64 = 30_000;
const TOOLS: [&str; 5] = [".local", "share", "orchestration-instance", "docs", "tools"];
const CHARTER: &str = "worker-charter.md";
const MAX_CHARTER_BYTES: usize = 1024 * 1024;

type Clock<'a> = &'a dyn Fn() -> Result<u64, LaneError>;
/// Version and SHA-256 of the program, and the settings that keep its tools away from
/// the source. The two belong together: the settings are judged for that program.
type Reviewed<'a> = (&'a str, &'a str, fn(&Path) -> Result<String, LaneError>);

/// No Claude program for Windows is reviewed. The digest that Linux pins names a Linux
/// program, and its deny rules name Linux paths.
const REVIEWED: Option<Reviewed<'static>> = None;

fn now_milliseconds() -> Result<u64, LaneError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| failure("credential-clock", "wall clock is out of range"))
}

/// Require the entry into this loop from the process that carries out `command`.
///
/// The strength shows only that some loop was entered, so the active marker of exactly
/// this loop is required too.
pub(super) fn require_entry(command: &str, loop_name: &str) -> Result<(), LaneError> {
    require_strength(command, &[Strength::Entry])
        .and_then(|_| identity::require_entry(command, loop_name))
        .map_err(|error| entry_refusal(command, loop_name, &error))
}

/// Word the refusal of [`require_entry`]. A loop name that gives no marker is a wrong name
/// and no absent entry.
fn entry_refusal(command: &str, loop_name: &str, error: &IdentityError) -> LaneError {
    let reason = match error {
        IdentityError::RoleName => return misnamed(command, loop_name),
        IdentityError::StrengthInsufficient {
            accepted, actual, ..
        } => format!("accepts {accepted:?}, found {actual:?}"),
        IdentityError::EntryAbsent { .. } => "the process does not carry the loop's marker".into(),
        error => detail(error),
    };
    failure(
        "identity-strength-insufficient",
        format!("{command} requires the entry into loop {loop_name}: {reason}"),
    )
}

/// Answer one request of the private word `_claude-provider`, which a loop's entry
/// starts.
///
/// The home is the profile directory that the environment of the process names; nothing
/// here checks that it is the loop's private home.
///
/// # Errors
///
/// Refuses malformed words as `usage`, a process that did not enter the named loop as
/// `identity-strength-insufficient`, and then what the request itself refuses.
pub fn claude_provider(words: &[OsString]) -> Result<Value, LaneError> {
    let malformed = || {
        failure(
            "usage",
            "_claude-provider {prepare|inspect|state|lease-state} LOOP | issue LOOP RUN boxed STEP_SECONDS DEADLINE_MS | ack LOOP RUN LEASE SHA256 | publish LOOP RUN PURPOSE SECONDS",
        )
    };
    let number = |text: &str| text.parse::<u64>().map_err(|_| malformed());
    let enter = |loop_name: &str| require_entry(COMMAND, loop_name).and_then(|()| caller_home());
    let words = words
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(malformed)?;
    match words.as_slice() {
        ["prepare", name] => prepare(&enter(name)?).map(|()| json!({"prepared": true})),
        ["inspect", name] => inspect_source(&enter(name)?, &now_milliseconds),
        ["state", name] => source_state(&enter(name)?),
        ["lease-state", name] => lease_state(&enter(name)?, &now_milliseconds),
        ["issue", name, run, "boxed", budget, deadline] => {
            let (budget, deadline) = (number(budget)?, number(deadline)?);
            let home = enter(name)?;
            BoxBackend::Claude.require_runtime()?;
            issue_lease(&home, run, budget, deadline, &now_milliseconds)
        }
        ["ack", name, run, id, digest] => {
            let home = enter(name)?;
            BoxBackend::Claude.require_runtime()?;
            acknowledge_lease(&home, run, id, digest, &now_milliseconds)
        }
        ["publish", name, run, purpose, budget] => {
            let budget = number(budget)?;
            publish_execution_home(
                &enter(name)?,
                run,
                purpose,
                budget,
                REVIEWED,
                &now_milliseconds,
            )
        }
        [
            "pool-state" | "pool-place" | "pool-init" | "pool-retire" | "pool-switch"
            | "pool-reconcile",
            ..,
        ] => Err(pool_refusal()),
        _ => Err(malformed()),
    }
}

fn pool_refusal() -> LaneError {
    refused(COMMAND, "a sign-in source without a member pool")
}

/// Refuse a source whose authority depends on the selection of a pool member.
fn require_single_source(dir: &HeldDir) -> Result<(), LaneError> {
    for name in POOL_RECORDS {
        if exists_no_follow(dir, name)
            .map_err(|error| failure("pool-state", format!("{name}: {error}")))?
        {
            return Err(pool_refusal());
        }
    }
    Ok(())
}

fn source_dir(home: &Path) -> PathBuf {
    home.join("lanes").join("claude")
}

/// Open a private folder, or create it with its finished rule.
pub(super) fn ensure_dir(parent: &HeldDir, name: &str) -> Result<HeldDir, LaneError> {
    let refusal = |reason: String| failure("credential-path", format!("{name}: {reason}"));
    // What a vendor program creates in the folder then inherits the owner's entry alone.
    let policy = private_policy(Account::Owner, 0o700)?.for_subtree();
    match create_dir_with(parent, OsStr::new(name), &policy) {
        Err(AccessError::Dir(DirError::AlreadyExists)) => current_owner()
            .and_then(|owner| open_child(parent, name, &owner))
            .map_err(|error| refusal(error.to_string())),
        created => created.map_err(|error| refusal(detail(&error))),
    }
}

/// Whether a file has this name. Refuses one without the owner's private rule and one
/// with a second name, and reads no content.
pub(super) fn checked_file(
    dir: &HeldDir,
    name: &str,
    kind: &'static str,
) -> Result<bool, LaneError> {
    let refusal = |reason: String| failure(kind, format!("{name}: {reason}"));
    let file = match dir.open_file(Path::new(name), Access::Traverse) {
        Err(DirError::NotFound) => return Ok(false),
        opened => opened.map_err(|error| refusal(detail(&error)))?,
    };
    current_owner()
        .and_then(|owner| verify_private(file.as_handle(), &owner))
        .map_err(|error| refusal(error.to_string()))?;
    if link_count(file.as_handle()).map_err(|error| refusal(detail(&error)))? != 1 {
        return Err(refusal("file has more than one name".into()));
    }
    Ok(true)
}

/// Create the private source folder and an empty charter. Existing content stays, and no
/// renewing secret is copied.
fn prepare(home: &Path) -> Result<(), LaneError> {
    let home = open_dir(home)?;
    let source = ensure_dir(&ensure_dir(&home, "lanes")?, "claude")?;
    // An observation of the lease takes this lock and creates none.
    drop(lock_source(&source, LockMode::Exclusive)?);
    let mut tools = ensure_dir(&home, TOOLS[0])?;
    for name in &TOOLS[1..] {
        tools = ensure_dir(&tools, name)?;
    }
    if !checked_file(&tools, CHARTER, "credential-path")? {
        create_new_with(
            &tools,
            OsStr::new(CHARTER),
            &private_policy(Account::Owner, 0o600)?,
        )
        .map_err(|error| failure("credential-path", format!("{CHARTER}: {}", detail(&error))))?;
    }
    Ok(())
}

/// Report whether the private source is active, without reading it.
fn source_state(home: &Path) -> Result<Value, LaneError> {
    let held = open_dir(home)?;
    let present = exists_no_follow(&held, "lanes")
        .map_err(|error| failure("credential-path", format!("lanes: {error}")))?;
    if !present
        || !checked_file(
            &open_dir(&home.join("lanes"))?,
            ".claude-private-active",
            "credential-cutover-marker",
        )?
    {
        return Ok(json!({"state": "legacy"}));
    }
    open_dir(&source_dir(home))
        .map_err(|error| failure("credential-cutover-marker", error.detail))?;
    Ok(json!({"state": "private"}))
}

fn read_claude_source(dir: &HeldDir) -> Result<ClaudeSource, LaneError> {
    let (document, stamp) = read_owner_file(dir, SIGN_IN_FILE)?;
    let mut source = ClaudeSource::parse(&document)?;
    source.stamp = Some(stamp);
    Ok(source)
}

/// Report the expiry of the private source, and nothing else of its content.
fn inspect_source(home: &Path, clock: Clock<'_>) -> Result<Value, LaneError> {
    let dir = open_dir(&source_dir(home))?;
    let _lock = lock_source(&dir, LockMode::Exclusive)?;
    require_single_source(&dir)?;
    let source = read_claude_source(&dir)?;
    Ok(json!({
        "expires_at_ms": source.expires_ms,
        "source": "loop-private",
        "due": source.needs_refresh(clock()? / 1000),
    }))
}

/// Take the source's lock, waiting for its holder as long as it works.
fn lock_source(dir: &HeldDir, mode: LockMode) -> Result<HeldLock, LaneError> {
    loop {
        match try_lock_dir(dir, mode) {
            Err(error) if error.kind == "credential-lock-busy" => std::thread::sleep(TICK),
            settled => return settled,
        }
    }
}

/// Refuse a requested renewal by the owner's program: nothing here excludes every other
/// program that renews the same source.
fn admit_mode(dir: &HeldDir) -> Result<(), LaneError> {
    let mode = current_owner()
        .and_then(|owner| read_leaf(dir, MODE_FILE, &owner, 16))
        .map_err(|_| failure("credential-mode", "Claude mode custody is unsafe"))?;
    match mode.as_deref() {
        None => Ok(()),
        Some(b"refresh\n") => Err(failure(
            "credential-cutover-gate",
            "Claude refresh cannot start until all home carriers can be excluded",
        )),
        Some(_) => Err(failure("credential-mode", "Claude mode is invalid")),
    }
}

/// Act on authority that is not due, under the source's lock. With `lease`, a live lease
/// refuses and an expired one is removed first.
fn with_authority<T>(
    source: &Path,
    lease: bool,
    clock: Clock<'_>,
    action: impl FnOnce(&HeldDir, &ClaudeSource) -> Result<T, LaneError>,
) -> Result<T, LaneError> {
    let dir = open_dir(source)?;
    admit_mode(&dir)?;
    let _lock = lock_source(&dir, LockMode::Exclusive)?;
    require_single_source(&dir)?;
    if lease && let Some(lease) = read_lease(&dir)? {
        if lease.deadline_ms > clock()? {
            return Err(failure(
                "credential-lease-live",
                format!("run {} has an unexpired provider lease", lease.run),
            ));
        }
        remove_lease(&dir, &lease)?;
    }
    let authority = read_claude_source(&dir)?;
    let now = clock()?;
    if authority.expires_ms <= now {
        return Err(failure(
            "credential-read-expired",
            "Claude access authority expired",
        ));
    }
    if authority.expires_ms <= now.saturating_add(ahead_ms()) {
        return Err(failure(
            "credential-read-due",
            "Claude access authority is due",
        ));
    }
    action(&dir, &authority)
}

const fn ahead_ms() -> u64 {
    REFRESH_AHEAD.as_secs() * 1000
}

/// Require that the authority outlasts a budget that begins at `start_ms`, and the lead
/// time of a renewal after it.
fn require_lifetime(authority: &ClaudeSource, start_ms: u64, budget: u64) -> Result<(), LaneError> {
    let required = start_ms
        .saturating_add(budget.saturating_mul(1000))
        .saturating_add(ahead_ms());
    if authority.expires_ms <= required {
        return Err(failure(
            "credential-lifetime",
            "Claude authority cannot cover the budget and refresh-ahead margin",
        ));
    }
    Ok(())
}

struct Lease {
    id: String,
    run: String,
    deadline_ms: u64,
    digest: String,
    stamp: FileStamp,
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn read_lease(dir: &HeldDir) -> Result<Option<Lease>, LaneError> {
    let invalid = |what: &str| failure("credential-lease", format!("lease {what} is invalid"));
    if !exists_no_follow(dir, LEASE_FILE)
        .map_err(|error| failure("credential-lease", error.to_string()))?
    {
        return Ok(None);
    }
    let (value, stamp) = read_owner_file(dir, LEASE_FILE)?;
    let text = |field: &str, valid: &dyn Fn(&str) -> bool| {
        value[field]
            .as_str()
            .filter(|text| valid(text))
            .map(str::to_owned)
            .ok_or_else(|| invalid(field))
    };
    if value["schema"] != 1 {
        return Err(invalid("schema"));
    }
    Ok(Some(Lease {
        id: text("id", &|id| is_hex(id, 32))?,
        run: text("run", &crate::valid_run_name)?,
        deadline_ms: value["deadline_ms"]
            .as_u64()
            .ok_or_else(|| invalid("deadline_ms"))?,
        digest: text("digest", &|digest| is_hex(digest, 64))?,
        stamp,
    }))
}

fn remove_lease(dir: &HeldDir, lease: &Lease) -> Result<(), LaneError> {
    let unchanged = dir
        .open_file(Path::new(LEASE_FILE), Access::Read)
        .is_ok_and(|file| FileStamp::of(&file).is_ok_and(|stamp| stamp == lease.stamp));
    if !unchanged {
        return Err(failure("credential-lease", "lease changed before release"));
    }
    dir.remove(OsStr::new(LEASE_FILE), Kind::File)
        .map_err(|error| {
            failure(
                "credential-lease",
                format!("lease cannot be released: {}", detail(&error)),
            )
        })
}

/// Observe the lease without removing an expired one.
fn lease_state(home: &Path, clock: Clock<'_>) -> Result<Value, LaneError> {
    let dir = open_dir(&source_dir(home))?;
    if !exists_no_follow(&dir, LOCK_FILE)
        .map_err(|error| failure("credential-lock", error.to_string()))?
    {
        return Err(failure(
            "credential-lock",
            "loop refresh lock cannot be opened",
        ));
    }
    let _lock = lock_source(&dir, LockMode::Shared)?;
    let mut report = match read_lease(&dir)? {
        Some(lease) => json!({
            "state": if lease.deadline_ms > clock()? { "live" } else { "expired" },
            "run": lease.run,
            "deadline_ms": lease.deadline_ms,
        }),
        None => json!({"state": "absent"}),
    };
    if let Err(error) = require_single_source(&dir) {
        report["selection"] = json!({"error": error.kind});
    }
    Ok(report)
}

/// Issue access-only authority and record its lease until the call deadline.
fn issue_lease(
    home: &Path,
    run: &str,
    step_budget: u64,
    deadline_ms: u64,
    clock: Clock<'_>,
) -> Result<Value, LaneError> {
    if !crate::valid_run_name(run) {
        return Err(failure("credential-selector", "lease run is invalid"));
    }
    if !(1..=86_400).contains(&step_budget) {
        return Err(failure(
            "credential-lifetime",
            "step budget is outside the admitted range",
        ));
    }
    let now = clock()?;
    if deadline_ms <= now || deadline_ms > now.saturating_add(LEASE_CALL_BOUND_MS) {
        return Err(failure(
            "credential-lease-deadline",
            "enforced call deadline is outside the admitted range",
        ));
    }
    with_authority(&source_dir(home), true, clock, |dir, authority| {
        require_lifetime(authority, deadline_ms, step_budget)?;
        if clock()? >= deadline_ms {
            return Err(failure(
                "credential-lease-expired",
                "call deadline passed before lease issue",
            ));
        }
        let random = random_bytes::<16>()
            .map_err(|_| failure("credential-lease", "lease id cannot be drawn"))?;
        let id = format!("{:032x}", u128::from_be_bytes(random));
        let projection = authority.worker_file();
        let record = json!({
            "schema": 1, "id": id, "run": run, "deadline_ms": deadline_ms,
            "digest": hex_digest(&projection),
        });
        atomic_file(dir, LEASE_FILE, record.to_string().as_bytes(), None)?;
        let authority: Value = serde_json::from_slice(&projection)
            .map_err(|_| failure("credential-publish", "projection cannot be encoded"))?;
        Ok(json!({
            "lease_id": id, "run": run, "deadline_ms": deadline_ms, "authority": authority,
        }))
    })
}

/// End the lease with the digest of the worker file that the caller published.
fn acknowledge_lease(
    home: &Path,
    run: &str,
    id: &str,
    digest: &str,
    clock: Clock<'_>,
) -> Result<Value, LaneError> {
    if !crate::valid_run_name(run) || !is_hex(id, 32) || !is_hex(digest, 64) {
        return Err(failure(
            "credential-lease",
            "acknowledgement selector is invalid",
        ));
    }
    let dir = open_dir(&source_dir(home))?;
    let _lock = lock_source(&dir, LockMode::Exclusive)?;
    let lease = read_lease(&dir)?
        .ok_or_else(|| failure("credential-lease-missing", "provider lease is absent"))?;
    if lease.id != id || lease.run != run {
        return Err(failure(
            "credential-lease-identity",
            "provider lease belongs to another request",
        ));
    }
    let expired = lease.deadline_ms <= clock()?;
    remove_lease(&dir, &lease)?;
    if expired {
        return Err(failure(
            "credential-lease-expired",
            "provider lease expired before destination acknowledgement",
        ));
    }
    if lease.digest != digest {
        return Err(failure(
            "credential-lease-mismatch",
            "worker destination digest differs from provider publication",
        ));
    }
    Ok(json!({"acknowledged": true, "run": run, "lease_id": id}))
}

/// Write the access-only projection of a Claude sign-in into a private state folder.
///
/// `source` is the folder that holds the sign-in, `state` the configuration folder of
/// one run. The projection has no `refreshToken` and serves a program under the owner's
/// account. No measurement shows that Claude on Windows accepts it, so
/// [`publish_execution_home`] and the pure mode of the host driver, the only callers,
/// stand behind their refusal `unmeasured-combination`.
fn project(
    source: &Path,
    state: &HeldDir,
    budget: u64,
    clock: Clock<'_>,
) -> Result<Value, LaneError> {
    with_authority(source, false, clock, |_, authority| {
        require_lifetime(authority, clock()?, budget)?;
        atomic_file(state, SIGN_IN_FILE, &authority.worker_file(), None)?;
        Ok(json!({"expires_at_ms": authority.expires_ms}))
    })
}

/// Write the projection of the sign-in in `source` into the private folder `state` for a
/// host step of this budget in seconds.
pub fn project_host_sign_in(source: &Path, state: &Path, budget: u64) -> Result<(), LaneError> {
    project(source, &open_dir(state)?, budget, &now_milliseconds).map(drop)
}

/// Compare the pinned program of the private home with its reviewed digest.
fn verify_program(home: &Path, version: &str, expected: &str) -> Result<(), LaneError> {
    let refusal = |reason: String| failure("credential-program-pin", reason);
    let folder = home
        .join(".local")
        .join("lib")
        .join("claude-pinned")
        .join(version);
    owner_executable(&folder.join("claude.exe"), Account::Owner)
        .map_err(|error| refusal(error.detail))?;
    let mut program = hold_directory(&folder, Account::Owner)?
        .open_file(Path::new("claude.exe"), Access::Read)
        .map_err(|error| refusal(detail(&error)))?;
    let stamp = |file: &File| FileStamp::of(file).map_err(|error| refusal(error.to_string()));
    let before = stamp(&program)?;
    let digest = read_digest(&mut program).map_err(|error| refusal(error.to_string()))?;
    if stamp(&program)? != before || digest != expected {
        return Err(refusal(
            "bound Claude program changed or differs from reviewed digest".into(),
        ));
    }
    Ok(())
}

/// Create the execution home of one host run, with charter, settings and projection.
fn publish_execution_home(
    home: &Path,
    run: &str,
    purpose: &str,
    budget: u64,
    reviewed: Option<Reviewed<'_>>,
    clock: Clock<'_>,
) -> Result<Value, LaneError> {
    if !crate::valid_run_name(run)
        || !matches!(purpose, "ordinary" | "pure")
        || !(1..=86_400).contains(&budget)
    {
        return Err(failure(
            "credential-selector",
            "invalid publication selector",
        ));
    }
    // Two runs that differ in case alone would share one folder on this host.
    if run.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(failure(
            "name-not-representable",
            "an execution home takes no run name with capital letters",
        ));
    }
    let Some((version, digest, settings)) = reviewed else {
        return Err(failure(
            "unmeasured-combination",
            "no Claude program for Windows has a reviewed digest and reviewed deny rules",
        ));
    };
    let held = open_dir(home)?;
    verify_program(home, version, digest)?;
    let tools = open_dir(&home.join(TOOLS.iter().collect::<PathBuf>()))?;
    for route in ["node-ssh", "ssh_config"] {
        if exists_no_follow(&tools, route)
            .map_err(|error| failure("credential-route", format!("{route}: {error}")))?
        {
            return Err(failure(
                "unmeasured-combination",
                format!("a Claude execution home with the node route {route}"),
            ));
        }
    }
    let charter = current_owner()
        .and_then(|owner| read_leaf(&tools, CHARTER, &owner, MAX_CHARTER_BYTES))
        .map_err(|error| failure("credential-charter", error.to_string()))?
        .filter(|charter| !charter.is_empty())
        .ok_or_else(|| failure("credential-charter", "bound charter is absent or empty"))?;

    let name = format!("{purpose}-{run}");
    let executions = ensure_dir(&ensure_dir(&held, "lanes")?, "claude-execution")?;
    let destination = ensure_dir(&executions, &name)?;
    if purpose == "pure" {
        ensure_dir(&destination, "cwd")?;
    }
    let state = ensure_dir(&destination, ".claude")?;
    let path = home.join("lanes").join("claude-execution").join(&name);
    let settings = settings(&path)?;
    atomic_file(&state, "CLAUDE.md", &charter, None)?;
    atomic_file(
        &destination,
        "session-settings.json",
        settings.as_bytes(),
        None,
    )?;
    atomic_file(&state, "settings.json", settings.as_bytes(), None)?;
    let authority = project(&source_dir(home), &state, budget, clock)?;
    Ok(json!({"home": path, "authority": authority, "charter_sha256": hex_digest(&charter)}))
}

/// The bytes of a projection that a provider issued, if it has exactly its six fields.
fn projection_bytes(value: &Value) -> Result<Vec<u8>, LaneError> {
    let exact = value
        .as_object()
        .filter(|root| root.len() == 1)
        .and_then(|root| root.get("claudeAiOauth")?.as_object())
        .is_some_and(|oauth| {
            oauth.len() == 6
                && [
                    "accessToken",
                    "expiresAt",
                    "scopes",
                    "subscriptionType",
                    "subscriptionTypeSource",
                    "rateLimitTier",
                ]
                .iter()
                .all(|field| oauth.contains_key(*field))
        });
    if !exact {
        return Err(failure(
            "credential-lease-projection",
            "provider returned an invalid projection",
        ));
    }
    let mut bytes = value.to_string().into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}

const DESTINATION: &str = "credential-lease-destination";

fn move_worker_file(state: &HeldDir, from: &str, to: &str) -> Result<(), LaneError> {
    replace(state, from, to, None).map(drop).map_err(|error| {
        failure(
            DESTINATION,
            format!("worker projection cannot be moved: {error}"),
        )
    })
}

/// Put the previous projection aside. One that an interrupted call left aside is the
/// last acknowledged one and returns first.
fn stage_previous_worker(state: &HeldDir) -> Result<bool, LaneError> {
    if checked_file(state, WORKER_BACKUP, DESTINATION)? {
        checked_file(state, SIGN_IN_FILE, DESTINATION)?;
        move_worker_file(state, WORKER_BACKUP, SIGN_IN_FILE)?;
    }
    let previous = checked_file(state, SIGN_IN_FILE, DESTINATION)?;
    if previous {
        move_worker_file(state, SIGN_IN_FILE, WORKER_BACKUP)?;
    }
    Ok(previous)
}

/// Retire the previous projection, or bring it back when the new one was not accepted.
fn finish_worker(state: &HeldDir, had_previous: bool, accepted: bool) -> Result<(), LaneError> {
    if had_previous && !checked_file(state, WORKER_BACKUP, DESTINATION)? {
        return Err(failure(DESTINATION, "prior worker projection is absent"));
    }
    let retired = match (had_previous, accepted) {
        (true, false) => return move_worker_file(state, WORKER_BACKUP, SIGN_IN_FILE),
        (true, true) => WORKER_BACKUP,
        (false, false) if checked_file(state, SIGN_IN_FILE, DESTINATION)? => SIGN_IN_FILE,
        (false, _) => return Ok(()),
    };
    state
        .remove(OsStr::new(retired), Kind::File)
        .map_err(|error| {
            failure(
                DESTINATION,
                format!("{retired} cannot be removed: {}", detail(&error)),
            )
        })
}

/// Publish issued authority as the worker file of a run home and have it acknowledged.
///
/// `acknowledge` receives the SHA-256 of the file as it was read back, and hands it to
/// the provider that issued the lease. The file carries the owner's private rule, so a
/// confined worker cannot read it.
///
/// # Errors
///
/// Refuses authority with other than the six access-only fields and an unsafe folder or
/// file. After a refusal the previous projection stands again, unless another program
/// holds the new file or the one put aside without sharing deletion. Then the new file
/// stays in place, the previous one stays aside as `.credentials.lease-backup`, and the
/// refusal adds this to the reason that came first. The next call brings the previous one back first; where
/// there was none, it takes the new file for the previous one.
pub fn publish_claude_worker(
    run_home: &Path,
    authority: &Value,
    acknowledge: impl FnOnce(&str) -> Result<(), LaneError>,
) -> Result<(), LaneError> {
    let bytes = projection_bytes(authority)?;
    let state = open_dir(&run_home.join(BoxBackend::Claude.state_leaf()))?;
    let had_previous = stage_previous_worker(&state)?;
    let result = atomic_file(&state, SIGN_IN_FILE, &bytes, None).and_then(|_| {
        let stored = current_owner()
            .and_then(|owner| read_leaf(&state, SIGN_IN_FILE, &owner, bytes.len()))
            .map_err(|error| failure(DESTINATION, error.to_string()))?
            .ok_or_else(|| failure(DESTINATION, "worker projection is absent"))?;
        acknowledge(&hex_digest(&stored))
    });
    let finished = finish_worker(&state, had_previous, result.is_ok());
    match (result, finished) {
        (Err(mut error), Err(left)) => {
            error.detail = format!("{}; {left}", error.detail);
            Err(error)
        }
        (result, finished) => result.and(finished),
    }
}

/// Remove the worker projection of the selected backend after its service ended, and no
/// other file. Its content is not read.
///
/// # Errors
///
/// Refuses an unsafe folder, and a projection whose kind, owner or rule changed.
pub fn withdraw_worker_projection(home: &Path, backend: BoxBackend) -> Result<(), LaneError> {
    let state = open_dir(&home.join(backend.state_leaf()))?;
    let name = backend.worker_projection_name();
    if !checked_file(&state, name, "credential-withdraw")? {
        return Ok(());
    }
    match state.remove(OsStr::new(name), Kind::File) {
        Ok(()) | Err(DirError::NotFound) => Ok(()),
        Err(error) => Err(failure(
            "credential-withdraw",
            format!("{name}: {}", detail(&error)),
        )),
    }
}

#[cfg(test)]
#[path = "claude_tests.rs"]
mod tests;
