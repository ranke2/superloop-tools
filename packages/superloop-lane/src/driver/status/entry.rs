use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Instant, SystemTime};

use super::{
    INTERNAL_DIAGNOSTIC, PUBLICATION_DIAGNOSTIC, USAGE_DIAGNOSTIC, observe, parse_args,
    publish_failure, publish_observation,
};

/// The reading that a silent, live producer would need.
#[cfg(windows)]
const CONNECTIONS: &str = "connection evidence of the recorded producer";
/// The reading that decides whether a silent run has a live driver.
#[cfg(windows)]
const DRIVER_LOCK: &str = "a readable driver lock";

pub fn main(arguments: Vec<std::ffi::OsString>) -> ExitCode {
    install_panic_hook();
    let started = Instant::now();
    match std::panic::catch_unwind(|| run_main(started, arguments)) {
        Ok(exit) => exit,
        Err(_panic) => {
            let stdout = io::stdout();
            let mut output = stdout.lock();
            if publish_failure(INTERNAL_DIAGNOSTIC, started.elapsed(), &mut output).is_err() {
                emit_stderr(PUBLICATION_DIAGNOSTIC);
            }
            ExitCode::from(1)
        }
    }
}

fn run_main(started: Instant, arguments: Vec<std::ffi::OsString>) -> ExitCode {
    let Some(config) = parse_args(arguments) else {
        emit_stderr(USAGE_DIAGNOSTIC);
        return ExitCode::from(2);
    };

    let observation = match observe(&config, SystemTime::now()) {
        Ok(observation) => observation,
        #[cfg(windows)]
        Err(super::WatchError::Unmeasured) => {
            return crate::host_refusal::exit("driver status", CONNECTIONS);
        }
        #[cfg(windows)]
        Err(super::WatchError::UnreadLock) => {
            return crate::host_refusal::exit("driver status", DRIVER_LOCK);
        }
        Err(error) => {
            let stdout = io::stdout();
            let mut output = stdout.lock();
            if publish_failure(error.diagnostic(), started.elapsed(), &mut output).is_err() {
                emit_stderr(PUBLICATION_DIAGNOSTIC);
            }
            return ExitCode::from(1);
        }
    };
    match loop_for_run(&config.run_dir) {
        #[cfg(windows)]
        Ok(Some((home, name))) => report_custody(&config.run_dir, &home, &name),
        #[cfg(unix)]
        Ok(Some((home, name))) => {
            match crate::driver::claude::workspace::stale_grants_for_run(
                &home.join(".cache/loops").join(&name).join("tmp/lanes"),
            ) {
                Ok(grants) => {
                    for (path, uid) in grants {
                        emit_stderr(
                            format!(
                                "claude-workspace-grant: stale {}\n",
                                serde_json::json!({"path":path,"loop_uid":uid})
                            )
                            .as_bytes(),
                        );
                    }
                }
                Err(error) => emit_stderr(format!("{error}\n").as_bytes()),
            }
            match reported_private_lease(&config.run_dir, &home, &name) {
                Ok(Some(lease)) => {
                    emit_stderr(format!("claude-provider-lease: {lease}\n").as_bytes());
                }
                Ok(None) => {}
                Err(error) => emit_stderr(format!("claude-provider-lease: {error}\n").as_bytes()),
            }
        }
        Ok(None) => {}
        Err(error) => emit_stderr(format!("claude-provider-status: {error}\n").as_bytes()),
    }
    let status = observation.verdict().status();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    if publish_observation(&observation, started.elapsed(), &mut output).is_err() {
        emit_stderr(PUBLICATION_DIAGNOSTIC);
        return ExitCode::from(1);
    }
    ExitCode::from(status)
}

/// The registered loop of a run beneath the home that `HOME` names.
#[cfg(unix)]
fn loop_for_run(run_dir: &Path) -> Result<Option<(std::path::PathBuf, String)>, String> {
    let owner_home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or("HOME is absent")?;
    loop_for_run_at(&owner_home, run_dir)
}

/// The registered loop of a run beneath the caller's profile directory.
///
/// The registry compares held directories, so a relative run directory is
/// completed first.
#[cfg(windows)]
fn loop_for_run(run_dir: &Path) -> Result<Option<(std::path::PathBuf, String)>, String> {
    let owner_home = crate::caller_home().map_err(|error| error.to_string())?;
    let run_dir = std::path::absolute(run_dir).map_err(|error| error.to_string())?;
    loop_for_run_at(&owner_home, &run_dir)
}

/// The custody lines of a registered run.
///
/// Workspace grants of ended drivers are read from their markers. A private provider
/// lease has no reader here, and its line says so, because a missing line means that
/// nothing is open.
#[cfg(windows)]
fn report_custody(run_dir: &Path, home: &Path, name: &str) {
    use crate::driver::claude::workspace::{lane_root, stale_grants_for_run};

    match stale_grants_for_run(&lane_root(home, name)) {
        Ok(grants) => {
            for (path, loop_name) in grants {
                let grant = serde_json::json!({"path": path, "loop": loop_name});
                emit_stderr(format!("claude-workspace-grant: stale {grant}\n").as_bytes());
            }
        }
        Err(error) => emit_stderr(format!("{error}\n").as_bytes()),
    }
    if names_claude(run_dir) {
        emit_stderr(b"claude-provider-lease: unmeasured\n");
    }
}

fn loop_for_run_at(
    owner_home: &Path,
    run_dir: &Path,
) -> Result<Option<(std::path::PathBuf, String)>, String> {
    let registry_file = loop_home::registry_path(
        std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(),
        owner_home,
    );
    match std::fs::symlink_metadata(&registry_file) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    }
    let registry = loop_home::load_registry(&registry_file).map_err(|error| error.to_string())?;
    let runs_root = run_dir.parent().ok_or("run directory has no parent")?;
    let loop_name = match registry.matching_runs_root(owner_home, runs_root) {
        Ok(name) => name,
        Err(loop_home::registry::RunsRootMatchError::Missing) => return Ok(None),
        Err(loop_home::registry::RunsRootMatchError::Ambiguous) => {
            return Err("run directory has multiple registered loops".into());
        }
    };
    Ok(Some((owner_home.to_path_buf(), loop_name)))
}

#[cfg(unix)]
fn private_claude_request(
    owner_home: &Path,
    loop_name: &str,
    request: &str,
) -> Result<Option<serde_json::Value>, String> {
    let settings = crate::settings::Settings::read(
        &owner_home
            .join(".config/loops")
            .join(loop_name)
            .join("workers.toml"),
    )
    .map_err(|error| error.to_string())?;
    let entry = settings.entry_bin.as_deref().ok_or("entry_bin is absent")?;
    let driver = settings
        .driver_argv
        .first()
        .ok_or("driver_argv is absent")?;
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    crate::credential::boxed_claude_entry_call(
        entry,
        loop_name,
        Path::new(driver),
        request,
        &[],
        deadline,
    )
    .map(Some)
    .map_err(|error| error.to_string())
}

#[cfg(unix)]
fn private_claude_lease(
    owner_home: &Path,
    loop_name: &str,
) -> Result<Option<serde_json::Value>, String> {
    private_claude_request(owner_home, loop_name, "lease-state")
}

/// Compose the entered Claude roster with host-owned usage observations.
/// # Errors
/// Refuses an unregistered loop or an unavailable private entry.
#[cfg(unix)]
pub fn pool_state(owner_home: &Path, loop_name: &str) -> Result<serde_json::Value, String> {
    validate_loop(owner_home, loop_name)?;
    let lease = private_claude_request(owner_home, loop_name, "lease-state")
        .unwrap_or_else(|error| Some(serde_json::json!({"state":"unavailable","error":error})));
    let mut snapshot = match private_claude_request(owner_home, loop_name, "pool-state") {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => serde_json::json!({"state":"unavailable",
            "observation":{"error":"private-pool-absent"}}),
        Err(error) => serde_json::json!({"state":"unavailable",
            "observation":{"error":error}}),
    };
    snapshot["lease"] = lease.unwrap_or_else(|| serde_json::json!({"state":"absent"}));
    if snapshot["state"] == "unavailable" {
        return Ok(snapshot);
    }
    let host = owner_home
        .join(".config/loops")
        .join(loop_name)
        .join("claude");
    join_pool_readings(&mut snapshot, &host)?;
    Ok(snapshot)
}

#[cfg(unix)]
fn join_pool_readings(snapshot: &mut serde_json::Value, host: &Path) -> Result<(), String> {
    if snapshot["state"] == "busy" {
        snapshot["observation"] = serde_json::json!("private-busy");
        return Ok(());
    }
    let path = host.join("lane-pool.json");
    let associations = crate::signin_home::claude_pool_import::prior_reading_associations(host)
        .unwrap_or_default();
    let unique_legacy = (associations.len() == 1).then(|| associations[0].0.as_str());
    let members = snapshot["members"]
        .as_array_mut()
        .ok_or("private roster invalid")?;
    for row in members {
        let label = row["member"]
            .as_str()
            .ok_or("private member label absent")?
            .to_owned();
        let reading = lane_lifecycle::pool_member_observation(&path, &label);
        row["reading"] = reading.unwrap_or_else(|| serde_json::json!({"state":"absent"}));
        if let Some((_, prior)) = associations.iter().find(|(member, _)| member == &label) {
            row["prior_reading_member"] = serde_json::json!(prior);
        }
    }
    if unique_legacy.is_none()
        && let Some(legacy) = lane_lifecycle::pool_legacy_observation(&path)
    {
        snapshot["unassociated_legacy_reading"] = legacy;
    }
    snapshot["observation"] = serde_json::json!("host-reading-joined");
    Ok(())
}

/// Whether the run's own settings evidence names the Claude backend.
fn names_claude(run_dir: &Path) -> bool {
    std::fs::read(run_dir.join("backend-settings.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .as_ref()
        .and_then(|value| value["backend"].as_str())
        == Some("claude")
}

#[cfg(unix)]
fn reported_private_lease(
    run_dir: &Path,
    owner_home: &Path,
    loop_name: &str,
) -> Result<Option<serde_json::Value>, String> {
    if !names_claude(run_dir) {
        return Ok(None);
    }
    let registry_file = loop_home::registry_path(
        std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(),
        owner_home,
    );
    let registry = loop_home::load_registry(&registry_file).map_err(|error| error.to_string())?;
    let row = registry
        .row(loop_name, owner_home)
        .map_err(|error| error.to_string())?;
    let settings = loop_home::workers_settings::read_host_execution_settings(
        owner_home, &row, None, "claude", None,
    );
    let private = settings
        .ok()
        .and_then(|settings| settings.backend_argv.get("claude").cloned())
        .is_some_and(|words| {
            loop_home::private_claude_host_vector(&words, &row.home.join("private"))
        });
    if !private {
        return Ok(None);
    }
    private_claude_lease(owner_home, loop_name)
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_panic| {}));
}

fn emit_stderr(diagnostic: &[u8]) {
    let stderr = io::stderr();
    let mut output = stderr.lock();
    let _ignored = output.write_all(diagnostic).and_then(|()| output.flush());
}

fn validate_loop(owner_home: &Path, loop_name: &str) -> Result<(), String> {
    let registry_file = loop_home::registry_path(
        std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(),
        owner_home,
    );
    let registry = loop_home::load_registry(&registry_file).map_err(|error| error.to_string())?;
    registry
        .row(loop_name, owner_home)
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Show the last observation without requesting a private lease.
///
/// # Errors
/// Returns registry errors for an unregistered loop.
pub fn codex_pool_state(owner_home: &Path, loop_name: &str) -> Result<String, String> {
    validate_loop(owner_home, loop_name)?;
    let home = owner_home
        .join(".config/loops")
        .join(loop_name)
        .join("codex");
    Ok(crate::driver::codex::allowance_table(&home, loop_name))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    /// # Panics
    /// Panics only if the synthetic host record cannot be written or joined.
    /// ´test:unit:claude-pool-state-joins-readings-and-keeps-absence-explicit´
    #[test]
    fn claude_pool_state_joins_readings_and_keeps_absence_explicit() {
        let host = tempfile::tempdir().expect("host");
        let record = serde_json::json!({"schema":2,"members":{"a":{
            "member":"a","selection_generation":4,"status":"allowed",
            "observed_at":200,"run_dir":"R","dispatch_started_unix_ms":1000}}});
        fs::write(host.path().join("lane-pool.json"), record.to_string()).expect("record");
        let mut snapshot = serde_json::json!({"active":"b","selection_generation":5,
            "members":[{"member":"a","placement":"resting"},
                {"member":"b","placement":"active"}]});
        join_pool_readings(&mut snapshot, host.path()).expect("join");
        assert_eq!(snapshot["members"][0]["reading"]["selection_generation"], 4);
        assert_eq!(snapshot["members"][1]["reading"]["state"], "absent");
        fs::write(host.path().join("lane-pool.json"), b"corrupt").expect("corrupt record");
        join_pool_readings(&mut snapshot, host.path()).expect("corrupt is unavailable");
        assert_eq!(snapshot["members"][0]["reading"]["state"], "absent");
        let mut busy = serde_json::json!({"state":"busy","journal":{"phase":"pending"}});
        join_pool_readings(&mut busy, host.path()).expect("private move is busy");
        assert_eq!(busy["observation"], "private-busy");
        assert!(busy.get("members").is_none());
    }

    /// # Panics
    /// Panics if one registered run cannot show both its stale grant and lease.
    /// ´test:unit:claude-status-finds-grant-and-lease-for-one-run´
    #[test]
    #[allow(clippy::too_many_lines)] // One run keeps its grant while vectors and backend evidence change.
    fn claude_status_finds_grant_and_lease_for_one_run() {
        let root = tempfile::tempdir().expect("status root");
        let home = root.path();
        let runs = home.join("custom-runs");
        let run = runs.join("R");
        fs::create_dir_all(&run).expect("run");
        let registry = home.join(".config/loops/registry.toml");
        fs::create_dir_all(registry.parent().expect("registry parent")).expect("config");
        for directory in [home.join(".config"), home.join(".config/loops")] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("owner settings directory mode");
        }
        fs::write(&registry, format!("namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"alpha\", uid = 41001, launch = \"src/alpha\", session = \"fixture\", runs_root = \"{}\" }}]\n", runs.display())).expect("registry");
        let (resolved_home, loop_name) = loop_for_run_at(home, &run)
            .expect("registry")
            .expect("registered run");
        assert_eq!(loop_name, "alpha");
        let scratch = home.join(".cache/loops/alpha/tmp/lanes");
        let workspace = scratch.join("one");
        let markers = scratch.join(".claude-workspace-grants");
        fs::create_dir_all(&workspace).expect("workspace");
        fs::create_dir(&markers).expect("markers");
        fs::set_permissions(&markers, fs::Permissions::from_mode(0o700)).expect("marker mode");
        let marker = markers.join("marker");
        fs::write(
            &marker,
            serde_json::json!({"workspace":workspace,"uid":41001}).to_string(),
        )
        .expect("marker");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).expect("file mode");
        let grants =
            crate::driver::claude::workspace::stale_grants_for_run(&scratch).expect("grants");
        assert_eq!(grants, vec![(workspace, 41001)]);
        let settings = home.join(".config/loops/alpha/workers.toml");
        fs::create_dir_all(settings.parent().expect("settings parent")).expect("loop config");
        fs::set_permissions(
            settings.parent().expect("settings parent"),
            fs::Permissions::from_mode(0o700),
        )
        .expect("loop config mode");
        let entry = home.join("entry");
        fs::write(&entry, b"#!/bin/sh\nprintf '{\"state\":\"live\"}\\n'\n").expect("entry stub");
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o700)).expect("entry mode");
        fs::write(
            &settings,
            format!(
                "driver_argv = [\"/bin/true\"]\nentry_bin = \"{}\"\n",
                entry.display()
            ),
        )
        .expect("settings");
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).expect("settings mode");
        let lease = private_claude_lease(&resolved_home, &loop_name)
            .expect("lease call")
            .expect("lease");
        assert_eq!(lease["state"], "live");
        let called = home.join("entry-called");
        fs::write(
            &entry,
            format!(
                "#!/bin/sh\nprintf called > '{}'\nprintf '{{\"state\":\"live\"}}\\n'\n",
                called.display()
            ),
        )
        .expect("entry sentinel");
        fs::write(
            run.join("backend-settings.json"),
            b"{\"backend\":\"claude\"}",
        )
        .expect("Claude run evidence");
        let host_settings = home.join(".config/loops/host-workers.toml");
        fs::write(&host_settings, b"backend_argv.claude = [\"/bin/true\"]\n")
            .expect("legacy host vector");
        fs::set_permissions(&host_settings, fs::Permissions::from_mode(0o600))
            .expect("host settings mode");
        assert!(
            reported_private_lease(&run, home, &loop_name)
                .expect("legacy status")
                .is_none()
        );
        assert!(!called.exists(), "legacy Claude status entered the loop");
        fs::write(
            run.join("backend-settings.json"),
            b"{\"backend\":\"codex\"}",
        )
        .expect("Codex evidence");
        assert!(
            reported_private_lease(&run, home, &loop_name)
                .expect("Codex status")
                .is_none()
        );
        assert!(!called.exists(), "Codex status entered the loop");
        let private = home.join(".var/loops/alpha/private");
        let vector = format!(
            "backend_argv.claude = [\"/usr/bin/env\", \"PATH={}:/usr/bin:/bin\", \"CLAUDE_PIN_SHA256=74c5538dddbdbacc701f55ada9b49f5b28790929678fcefe7e2e0c0331e48eb2\", \"SOCAT_PIN_SHA256=e29926706abe1df3580a466eeb3712fdab2c5d77419051ca3166ec724d0c8764\", \"{}\"]\n",
            private
                .join(".local/lib/sandbox-pinned/socat-1.8.1.1")
                .display(),
            private
                .join(".local/lib/claude-pinned/2.1.355/claude")
                .display(),
        );
        fs::write(&host_settings, vector).expect("private host vector");
        assert!(
            reported_private_lease(&run, home, &loop_name)
                .expect("Codex private status")
                .is_none()
        );
        assert!(!called.exists(), "Codex status used private Claude vector");
        fs::write(
            run.join("backend-settings.json"),
            b"{\"backend\":\"claude\"}",
        )
        .expect("Claude evidence");
        let registry = loop_home::load_registry(&registry).expect("fixture registry");
        let row = registry.row(&loop_name, home).expect("fixture row");
        let host = loop_home::workers_settings::read_host_execution_settings(
            home, &row, None, "claude", None,
        )
        .expect("fixture host settings");
        assert!(
            loop_home::private_claude_host_vector(
                &host.backend_argv["claude"],
                &row.home.join("private")
            ),
            "fixture private vector: {:?} vs {}",
            host.backend_argv["claude"],
            row.home.display()
        );
        let lease = reported_private_lease(&run, home, &loop_name)
            .expect("private status")
            .expect("private lease");
        assert_eq!(lease["state"], "live");
        assert!(called.exists(), "private Claude status skipped the entry");
    }
}
