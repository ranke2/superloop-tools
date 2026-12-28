//! Windows sibling of the launch plan.
//!
//! The Unix plan describes a container runtime by accounts, modes and mounts. None of
//! them has a Windows value, so this sibling checks the inputs that both plans share and
//! then adds the record of a confined process.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use superloop_cli_common::platform::validate_component;

use crate::error::LaneError;
use crate::host_refusal::refused;
use crate::settings::{BoxBackend, Settings, plain_absolute};

#[derive(Debug)]
pub struct Plan {
    pub home: PathBuf,
    pub driver_dir: PathBuf,
    pub letter: PathBuf,
    pub document: Value,
}

impl Plan {
    /// Build the complete candidate launch document without changing disk.
    ///
    /// # Errors
    ///
    /// Refuses missing or invalid inputs, an installed door, an unsafe tool folder, and
    /// every fault that the confined gate finds. A network form without a measurement is
    /// a result in the document instead.
    pub(crate) fn build_with_door(
        home_root: &Path,
        loop_name: &str,
        run: &str,
        settings: &Settings,
        registry: &Value,
        include_door: bool,
        requested_backend: Option<BoxBackend>,
    ) -> Result<Self, LaneError> {
        let missing = |key: &str| {
            LaneError::input(
                "missing-setting",
                format!("{key} is absent in workers.toml"),
            )
        };
        let entry_bin = settings
            .entry_bin
            .as_ref()
            .ok_or_else(|| missing("entry_bin"))?;
        let driver_bin = settings
            .driver_bin
            .as_ref()
            .ok_or_else(|| missing("driver_argv"))?;
        let backend = settings.launch_backend(requested_backend)?;
        validate_component(OsStr::new(run))
            .map_err(|error| LaneError::input("run-name", error.to_string()))?;
        if required(registry, "name")? != loop_name {
            return Err(LaneError::input(
                "registry-row",
                format!("name differs from {loop_name}"),
            ));
        }
        if include_door {
            door_pin(home_root, loop_name)?;
        }
        let runs_word = required(registry, "runs_root")?;
        let runs_root = PathBuf::from(runs_word);
        if !plain_absolute(runs_word) {
            return Err(LaneError::input(
                "registry-row",
                format!("invalid runs_root: {runs_word}"),
            ));
        }
        if settings
            .runs_root
            .as_deref()
            .is_some_and(|configured| configured != runs_root)
        {
            return Err(LaneError::input(
                "settings-grant",
                "runs_root differs from the registry row",
            ));
        }
        let home = home_root
            .join(".cache/tmp")
            .join(format!("lane-{loop_name}-{run}"));
        let driver_dir = runs_root.join(run);
        let letter = home.join("brief.txt");
        let word = |path: &Path| crate::pinned::path_word(path, "path-utf8");
        let mut document = json!({
            "backend": backend.name(),
            "driver_argv": settings.driver_argv,
            "driver_bin": word(driver_bin)?,
            "driver_dir": word(&driver_dir)?,
            "entry_bin": word(entry_bin)?,
            "home": word(&home)?,
            "letter": word(&letter)?,
            "loop": loop_name,
            "run": run,
        });
        if let Some(seconds) = settings.attempt_wall_seconds()? {
            document["attempt_wall_seconds"] = json!(seconds);
        }
        crate::plan_confined::section(&mut document, home_root, settings, backend)?;
        Ok(Self {
            home,
            driver_dir,
            letter,
            document,
        })
    }

    /// Retain the validated workspace declaration and optional placement facts.
    ///
    /// # Errors
    /// Refuses a malformed snapshot or one bound to another rebuilt loop/run.
    pub(crate) fn retain_workspace(&mut self, protected: &Value) -> Result<(), LaneError> {
        if let Some(snapshot) = workspace_snapshot(protected)? {
            if self.document["loop"] != snapshot.grant.loop_name
                || self.document["run"] != snapshot.grant.run
            {
                return Err(LaneError::input(
                    "door-workspace-context-differs",
                    "rebuilt plan and workspace identities differ",
                ));
            }
            self.document["compute_workspace"] = protected["compute_workspace"].clone();
            if let Some(placement) = protected.get("compute_placement") {
                self.document["compute_placement"] = placement.clone();
            } else if let Some(document) = self.document.as_object_mut() {
                document.remove("compute_placement");
            }
        } else if let Some(document) = self.document.as_object_mut() {
            document.remove("compute_workspace");
            document.remove("compute_placement");
        }
        Ok(())
    }

    /// Retain the protected plan's optional attempt wall when rebuilding the plan.
    ///
    /// # Errors
    ///
    /// Refuses an explicit wall that is not a positive integer of seconds.
    pub(crate) fn retain_attempt_wall(&mut self, protected: &Value) -> Result<(), LaneError> {
        if let Some(value) = protected.get("attempt_wall_seconds") {
            let seconds = value
                .as_u64()
                .filter(|seconds| *seconds > 0)
                .ok_or_else(|| {
                    LaneError::input(
                        "attempt-wall",
                        "plan attempt_wall_seconds must be a positive integer",
                    )
                })?;
            self.document["attempt_wall_seconds"] = json!(seconds);
        } else if let Some(document) = self.document.as_object_mut() {
            document.remove("attempt_wall_seconds");
        }
        Ok(())
    }

    /// Serialize the key-sorted document.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the document cannot be encoded.
    pub fn json(&self) -> Result<String, LaneError> {
        serde_json::to_string(&self.document)
            .map_err(|error| LaneError::operation("plan-json", error.to_string()))
    }
}

fn required<'a>(row: &'a Value, key: &'static str) -> Result<&'a str, LaneError> {
    row.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| LaneError::input("registry-row", format!("missing {key}")))
}

/// Refuse a loop with an installed door, which a plan would have to name and check. A
/// loop without a door record plans without a door.
fn door_pin(owner_home: &Path, loop_name: &str) -> Result<(), LaneError> {
    let record = owner_home
        .join(".config/loops")
        .join(loop_name)
        .join("door-install-generation.json");
    match std::fs::symlink_metadata(&record) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LaneError::input("door-generation", error.to_string())),
        Ok(_) => Err(refused("plan", "a verified door installation")),
    }
}

/// Read the optional workspace declaration of a protected plan and check the placement
/// that it may carry. Both name a Linux node, so the check compares text and opens
/// nothing on this host.
///
/// # Errors
///
/// Refuses a malformed declaration and a placement that its grant does not bind.
pub fn workspace_snapshot(
    document: &Value,
) -> Result<Option<execute_command::workspace::GrantSnapshot>, LaneError> {
    let grant = document
        .get("compute_workspace")
        .map(|value| {
            execute_command::workspace::GrantSnapshot::decode(
                value.clone(),
                document["loop"].as_str().unwrap_or_default(),
                document["run"].as_str().unwrap_or_default(),
            )
            .map_err(|error| LaneError::input(error.kind, error.detail))
        })
        .transpose()?;
    let _placement = crate::placement::snapshot(document, grant.as_ref())?;
    Ok(grant)
}

/// The fictional owner declaration of the Unix plan, a Linux workspace on every host.
/// # Panics
/// Panics only if the static fixture violates the workspace grant contract.
#[cfg(test)]
pub(crate) fn fixture_workspace_snapshot() -> Value {
    let grant = execute_command::workspace::Grant::decode(json!({"schema":1,"loop":"alpha","run":"R","node":"fixture-node","workspace":"/work/R","baseline_env":[["PATH","/usr/bin"]],"resources":{},"shells":["/bin/sh"],"quick_policy_digest":"a".repeat(64),"blacklist_digest":"b".repeat(64),"executor_protocol":1})).expect("fictional grant");
    json!({"digest":grant.digest().expect("grant digest"),"grant":grant})
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};

    use super::{Plan, fixture_workspace_snapshot, workspace_snapshot};
    use crate::error::LaneError;
    use crate::pinned::fixtures::{file, folder, private};
    use crate::settings::{Resources, Settings};

    const ROOT: &str = r"C:\fixture\runs";

    fn settings() -> Settings {
        Settings {
            runs_root: Some(ROOT.into()),
            backend_argv: [("codex".into(), vec![r"C:\fixture\codex.exe".into()])].into(),
            driver_argv: vec![r"C:\fixture\driver.exe".into()],
            entry_bin: Some(r"C:\fixture\entry.exe".into()),
            driver_bin: Some(r"C:\fixture\driver.exe".into()),
            image_digest: None,
            template_dir: None,
            resources: None,
            socket_dir: None,
            vendor_hosts: std::collections::BTreeMap::new(),
            sandbox_mode: "danger-full-access".into(),
            context_threshold: None,
            retention: "keep".into(),
            source: String::new(),
        }
    }

    fn build(home: &Path, run: &str, settings: &Settings, row: &Value, door: bool) -> LaneError {
        Plan::build_with_door(home, "alpha", run, settings, row, door, None)
            .expect_err("refused plan")
    }

    /// ´test:unit:windows-plan-requires-the-settings-of-a-confined-worker´
    #[test]
    fn windows_plan_requires_the_settings_of_a_confined_worker() {
        let fixture = tempfile::tempdir().expect("fixture");
        let row = json!({"name":"alpha","runs_root":ROOT});
        let mut settings = settings();
        let missing = |settings: &Settings, key: &str| {
            let error = build(fixture.path(), "r1", settings, &row, true);
            assert_eq!((error.status, error.kind), (2, "missing-setting"));
            assert!(error.detail.contains(key), "{error}");
        };
        missing(&settings, "template_dir");
        settings.template_dir = Some(r"C:\fixture\tools".into());
        missing(&settings, "image_digest");
        settings.image_digest = Some(format!("sha256:{}", "a".repeat(64)));
        missing(&settings, "resources");
        settings.resources = Some(Resources {
            memory_bytes: 2_147_483_648,
            pids_max: 128,
            cpu_shares: 512,
        });
        // Upper case would let two runs share one profile folder.
        let error = build(fixture.path(), "R", &settings, &row, true);
        assert_eq!((error.status, error.kind), (2, "name-not-representable"));
        assert_eq!(
            std::fs::read_dir(fixture.path()).expect("listing").count(),
            0
        );
    }

    /// ´test:unit:windows-plan-checks-its-inputs-before-the-confined-section´
    #[test]
    fn windows_plan_checks_its_inputs_before_the_confined_section() {
        let home = Path::new(r"C:\fixture\absent");
        let good = json!({"name":"alpha","runs_root":ROOT});
        for (row, kind) in [
            (json!({"name":"beta","runs_root":ROOT}), "registry-row"),
            (json!({"name":"alpha"}), "registry-row"),
            (json!({"name":"alpha","runs_root":"runs"}), "registry-row"),
            (json!({"name":"alpha","runs_root":"C:runs"}), "registry-row"),
            (json!({"name":"alpha","runs_root":r"\runs"}), "registry-row"),
            (
                json!({"name":"alpha","runs_root":r"C:\fixture\.\runs"}),
                "registry-row",
            ),
            (
                json!({"name":"alpha","runs_root":"C:/fixture/../runs"}),
                "registry-row",
            ),
            (
                json!({"name":"alpha","runs_root":r"\\server\share"}),
                "registry-row",
            ),
            (
                json!({"name":"alpha","runs_root":r"C:\runs:stream"}),
                "registry-row",
            ),
            (
                json!({"name":"alpha","runs_root":r"C:\runs\nul"}),
                "registry-row",
            ),
            (
                json!({"name":"alpha","runs_root":r"C:\runs."}),
                "registry-row",
            ),
            (
                json!({"name":"alpha","runs_root":r"C:\other"}),
                "settings-grant",
            ),
        ] {
            let error = build(home, "R", &settings(), &row, false);
            assert_eq!((error.status, error.kind), (2, kind), "{row}");
        }
        for run in ["nul", "R.", "R:stream"] {
            assert_eq!(build(home, run, &settings(), &good, false).kind, "run-name");
        }
        let mut incomplete = settings();
        incomplete.entry_bin = None;
        let error = build(home, "R", &incomplete, &good, false);
        assert_eq!(error.kind, "missing-setting");
    }

    /// ´test:unit:windows-plan-refuses-an-installed-door´
    #[test]
    fn windows_plan_refuses_an_installed_door() {
        let fixture = tempfile::tempdir().expect("fixture");
        let configuration = fixture.path().join(".config/loops/alpha");
        std::fs::create_dir_all(&configuration).expect("configuration");
        std::fs::write(configuration.join("door-install-generation.json"), b"{}").expect("record");
        let row = json!({"name":"alpha","runs_root":ROOT});
        assert_eq!(
            build(fixture.path(), "r1", &settings(), &row, true).line(),
            "host-unsupported: plan requires a verified door installation"
        );
        let without = build(fixture.path(), "r1", &settings(), &row, false);
        assert_eq!(without.kind, "missing-setting");
    }

    /// ´test:unit:windows-declared-workspace-is-read-and-checked-not-dropped´
    #[test]
    fn windows_declared_workspace_is_read_and_checked_not_dropped() {
        assert!(
            workspace_snapshot(&json!({"loop":"alpha"}))
                .expect("no declaration")
                .is_none()
        );
        let declared =
            json!({"loop":"alpha","run":"R","compute_workspace":fixture_workspace_snapshot()});
        let grant = workspace_snapshot(&declared)
            .expect("Linux declaration")
            .expect("declared grant");
        assert_eq!(grant.grant.workspace, "/work/R");
        let mut foreign = declared.clone();
        foreign["run"] = json!("S");
        let mut altered = declared.clone();
        altered["compute_workspace"]["grant"]["workspace"] = json!("/work/S");
        let mut unplaced = declared;
        unplaced["compute_placement"] = json!(null);
        for (document, kind) in [
            (
                json!({"compute_workspace":null}),
                "door-workspace-protocol-refusal",
            ),
            (
                json!({"compute_placement":null}),
                "door-workspace-context-differs",
            ),
            (foreign, "door-workspace-context-differs"),
            (altered, "door-workspace-context-differs"),
            (unplaced, "door-workspace-context-differs"),
        ] {
            let error = workspace_snapshot(&document).expect_err("declaration");
            assert_eq!((error.status, error.kind), (2, kind), "{document}");
        }
    }

    /// ´test:unit:windows-plan-loader-checks-names-and-settings-first´
    #[test]
    fn windows_plan_loader_checks_names_and_settings_first() {
        let fixture = tempfile::tempdir().expect("fixture");
        let home = fixture.path();
        let load = |loop_name, run| crate::load_plan(home, loop_name, run).expect_err("refused");
        assert_eq!(load("../alpha", "R").kind, "loop-name");
        assert_eq!(load("alpha", "../R").kind, "run-name");
        assert_eq!(load("alpha", "R").kind, "protected-path");
        let loops = home.join(".config/loops");
        std::fs::create_dir_all(&loops).expect("configuration");
        let configuration = folder(&loops, "alpha", &private());
        assert_eq!(load("alpha", "R").kind, "settings-read");
        file(&configuration, "workers.toml", &private(), b"");
        assert_eq!(
            load("alpha", "R").line(),
            "missing-setting: backend_argv has no configured program"
        );
    }

    /// ´test:unit:windows-plan-refuses-a-loop-with-mailboxes´
    #[test]
    fn windows_plan_refuses_a_loop_with_mailboxes() {
        let fixture = tempfile::tempdir().expect("fixture");
        let home = fixture.path();
        let configuration = folder(home, ".config", &private());
        let loops = folder(&configuration, "loops", &private());
        file(
            &loops,
            "registry.toml",
            &private(),
            b"namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\n\
              loops = [{ name = 'alpha', launch = 'work', boundary = 'owner' }, \
              { name = 'beta', launch = 'work', boundary = 'owner' }]\n",
        );
        file(
            &loops,
            "allocations.toml",
            &private(),
            b"[alpha]\nworkers = ['a']\nmailbox = true\n[beta]\nworkers = ['b']\n",
        );
        for name in ["alpha", "beta"] {
            file(
                &folder(&loops, name, &private()),
                "workers.toml",
                &private(),
                b"backend_argv = { codex = ['C:\\fixture\\codex.exe'] }\n",
            );
        }
        let load = |name| crate::load_plan(home, name, "r1").expect_err("refused");
        assert_eq!(
            load("alpha").line(),
            "host-unsupported: plan requires a mail store"
        );
        // Without a mailbox the plan reaches the settings that this loop lacks.
        assert_eq!(
            load("beta").line(),
            "missing-setting: entry_bin is absent in workers.toml"
        );
    }
}
