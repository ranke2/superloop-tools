//! Keep launch admission in owner custody under the loop configuration lock.

#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::account::{Account, caller};
use crate::build;
#[cfg(windows)]
use crate::door_node::lock_loop_config;
use crate::error::LaneError;
#[cfg(unix)]
use crate::{home, install::lock_loop_config};

fn path(config: &Path) -> std::path::PathBuf {
    config.join("launch-admission.json")
}

fn initial() -> Value {
    json!({"schema":1,"state":"running","paused_wall_unix_seconds":null,"resumed_wall_unix_seconds":null})
}

/// Read the admission record, whose owner and mode are its protection.
#[cfg(unix)]
pub(crate) fn read(config: &Path, owner: Account) -> Result<Value, LaneError> {
    let _directory = home::pin_parent(config, owner)?;
    let name = path(config);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&name)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(initial()),
        Err(error) => {
            return Err(LaneError::input(
                "launch-admission",
                format!("{}: {error}", name.display()),
            ));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|error| LaneError::input("launch-admission", error.to_string()))?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.permissions().mode() & 0o7777 != 0o600
        || metadata.len() > 4096
    {
        return Err(LaneError::input(
            "launch-admission",
            format!(
                "{} is not a bounded owner record at mode 0600",
                name.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    file.take(4097)
        .read_to_end(&mut bytes)
        .map_err(|error| LaneError::input("launch-admission", error.to_string()))?;
    parse(&bytes, &name)
}

/// Read the admission record, whose access rule names the owner alone.
#[cfg(windows)]
pub(crate) fn read(config: &Path, owner: Account) -> Result<Value, LaneError> {
    let name = path(config);
    crate::pinned::read_private_optional(config, &name, owner, 0o600, 4096)
        .map_err(|error| LaneError::input("launch-admission", error.detail))?
        .map_or_else(|| Ok(initial()), |bytes| parse(&bytes, &name))
}

fn parse(bytes: &[u8], name: &Path) -> Result<Value, LaneError> {
    let record: Value = serde_json::from_slice(bytes)
        .map_err(|error| LaneError::input("launch-admission", error.to_string()))?;
    if record.as_object().is_none_or(|object| {
        object.len() != 4
            || ![
                "schema",
                "state",
                "paused_wall_unix_seconds",
                "resumed_wall_unix_seconds",
            ]
            .iter()
            .all(|key| object.contains_key(*key))
    }) || record["schema"] != 1
        || !["running", "paused"].contains(&record["state"].as_str().unwrap_or_default())
        || !(record["paused_wall_unix_seconds"].is_null()
            || record["paused_wall_unix_seconds"].is_u64())
        || !(record["resumed_wall_unix_seconds"].is_null()
            || record["resumed_wall_unix_seconds"].is_u64())
        || (record["state"] == "paused" && !record["paused_wall_unix_seconds"].is_u64())
    {
        return Err(LaneError::input(
            "launch-admission",
            format!("{} has an invalid admission record", name.display()),
        ));
    }
    Ok(record)
}

pub(crate) fn ensure_open(
    config: &Path,
    owner: Account,
    loop_name: &str,
) -> Result<Value, LaneError> {
    let record = read(config, owner)?;
    if record["state"] == "paused" {
        return Err(LaneError::input(
            "launch-paused",
            format!(
                "{} has paused launch admission; resume with superloop-lane resume {loop_name}",
                config.display()
            ),
        ));
    }
    Ok(record)
}

/// Pause or resume new launches while holding the loop configuration lock.
///
/// # Errors
///
/// Refuses an unsafe configuration, invalid record, or contended lock.
pub fn set(owner_home: &Path, loop_name: &str, paused: bool) -> Result<Value, LaneError> {
    loop_home::validate_name(loop_name)
        .map_err(|error| LaneError::input("loop-name", error.message()))?;
    let begun = Instant::now();
    let config = owner_home.join(".config/loops").join(loop_name);
    let _lock = lock_loop_config(&config, false)?;
    let owner = caller();
    let mut record = read(&config, owner)?;
    let next = if paused { "paused" } else { "running" };
    let changed = record["state"] != next;
    if changed {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| LaneError::operation("launch-admission", error.to_string()))?
            .as_secs();
        record["state"] = json!(next);
        record[if paused {
            "paused_wall_unix_seconds"
        } else {
            "resumed_wall_unix_seconds"
        }] = json!(wall);
        build::publish(
            &path(&config),
            &serde_json::to_vec(&record)
                .map_err(|error| LaneError::operation("launch-admission", error.to_string()))?,
        )?;
        // On Windows the replacement itself requests write-through; a directory has no
        // flush of its own.
        #[cfg(unix)]
        fs::File::open(&config)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| LaneError::operation("launch-admission", error.to_string()))?;
    }
    Ok(
        json!({"schema":1,"command":if paused {"pause"} else {"resume"},"loop":loop_name,"admission":record,"changed":changed,"wall_seconds":begun.elapsed().as_secs_f64()}),
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use nix::unistd::Uid;

    /// ´test:unit:pause-resume-records-walls-and-refuses-new-admission´
    #[test]
    fn pause_resume_records_walls_and_refuses_new_admission() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700)).expect("home mode");
        let config = fixture.path().join(".config/loops/alpha");
        fs::create_dir_all(&config).expect("configuration");
        for directory in [
            fixture.path().join(".config"),
            fixture.path().join(".config/loops"),
            config.clone(),
        ] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("configuration mode");
        }
        let owner = Uid::effective().as_raw();
        assert_eq!(
            read(&config, owner).expect("initial state")["state"],
            "running"
        );
        let paused = set(fixture.path(), "alpha", true).expect("pause");
        assert_eq!(paused["admission"]["state"], "paused");
        assert!(paused["admission"]["paused_wall_unix_seconds"].is_u64());
        assert_eq!(
            ensure_open(&config, owner, "alpha")
                .expect_err("pause gate")
                .kind,
            "launch-paused"
        );
        let request = super::super::LaunchRequest {
            backend: None,
            loop_name: "alpha".into(),
            run: "R".into(),
            letter: fixture.path().join("letter"),
            round: None,
            thread_choice: None,
            budget: 3600,
            dry_run: true,
            expect_digest: None,
            compute_workspace: None,
            observe: true,
            podman_bin: "/usr/bin/true".into(),
            proxy_bin: None,
            model: Some("gpt-6-sol".into()),
            effort: Some("high".into()),
            door_scope: crate::door::Scope::Work,
            rotation_source: None,
        };
        assert_eq!(
            super::super::run_with_host_root(fixture.path(), &request, fixture.path(), 0)
                .expect_err("public launch gate")
                .kind,
            "launch-paused"
        );
        assert_eq!(
            set(fixture.path(), "alpha", true).expect("repeat pause")["changed"],
            false
        );
        let resumed = set(fixture.path(), "alpha", false).expect("resume");
        assert!(resumed["admission"]["resumed_wall_unix_seconds"].is_u64());
        assert_eq!(
            ensure_open(&config, owner, "alpha").expect("resumed gate")["state"],
            "running"
        );
        fs::write(
            path(&config),
            br#"{"schema":1,"state":"running","paused_wall_unix_seconds":null,"extra":null}"#,
        )
        .expect("malformed record");
        assert_eq!(
            read(&config, owner)
                .expect_err("missing admission field")
                .kind,
            "launch-admission"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::{Path, PathBuf};

    use superloop_cli_common::platform::access::AccessPolicy;

    use super::{ensure_open, path, read, set};
    use crate::account::Account;
    use crate::pinned::fixtures::{file, folder, open_to_stranger, private, shared};

    /// A loop configuration whose folders name the owner alone.
    fn config(home: &Path) -> PathBuf {
        [".config", "loops", "alpha"]
            .iter()
            .fold(home.to_path_buf(), |parent, name| {
                folder(&parent, name, &private().for_subtree())
            })
    }

    /// ´test:unit:windows-pause-and-resume-record-walls-under-the-config-lock´
    #[test]
    fn windows_pause_and_resume_record_walls_under_the_config_lock() {
        let fixture = tempfile::tempdir().expect("home");
        let config = config(fixture.path());
        let initial = read(&config, Account::Owner).expect("initial state");
        assert_eq!(initial["state"], "running");
        let paused = set(fixture.path(), "alpha", true).expect("pause");
        assert!(paused["admission"]["paused_wall_unix_seconds"].is_u64());
        let gate = ensure_open(&config, Account::Owner, "alpha").expect_err("pause gate");
        assert_eq!((gate.status, gate.kind), (2, "launch-paused"));
        let again = set(fixture.path(), "alpha", true).expect("repeated pause");
        assert_eq!(again["changed"], false);

        let held = crate::door_node::lock_loop_config(&config, true).expect("another holder");
        let busy = set(fixture.path(), "alpha", false).expect_err("contended lock");
        assert_eq!((busy.status, busy.kind), (2, "install-busy"));
        drop(held);

        let resumed = set(fixture.path(), "alpha", false).expect("resume");
        assert!(resumed["admission"]["resumed_wall_unix_seconds"].is_u64());
        ensure_open(&config, Account::Owner, "alpha").expect("open gate");
    }

    /// ´test:unit:windows-admission-record-of-another-writer-is-refused´
    #[test]
    fn windows_admission_record_of_another_writer_is_refused() {
        let record = br#"{"schema":1,"state":"running","paused_wall_unix_seconds":null,"resumed_wall_unix_seconds":null}"#;
        let read_with = |policy: &AccessPolicy, bytes: &[u8], open: bool| {
            let fixture = tempfile::tempdir().expect("home");
            let config = config(fixture.path());
            let made = file(&config, "launch-admission.json", policy, bytes);
            assert_eq!(made, path(&config));
            if open {
                open_to_stranger(&made);
            }
            read(&config, Account::Owner).map_err(|error| (error.status, error.kind))
        };
        read_with(&private(), record, false).expect("the owner's record");
        for (policy, bytes, open) in [
            (shared(), &record[..], false),
            (private(), &record[..], true),
            (private(), &[b' '; 4097][..], false),
            (private(), br#"{"schema":1,"state":"running"}"#, false),
        ] {
            assert_eq!(
                read_with(&policy, bytes, open).expect_err("refused record"),
                (2, "launch-admission")
            );
        }
    }
}
