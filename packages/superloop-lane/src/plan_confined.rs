//! The confined section of a Windows plan.
//!
//! The provider arguments come from the same settings as those of the boxed worker. Where
//! the box mounts fixed paths, the section names the run's own folders. The tool folder is
//! read, because a grant reaches no file that exists already below a granted folder and
//! because the program is pinned by its bytes.

use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use superloop_cli_common::platform::access::verify_only_trusted_can_replace;
use superloop_cli_common::platform::dir::{Access, Dir, EntryKind, link_count};
use superloop_cli_common::platform::identity::{Principal, owner_and_host};

use crate::account::Account;
use crate::engine::{
    ConfinedPlan, PinnedProgram, PlannedNetwork, WorkerRole, resource_record, run_profile,
};
use crate::engine_gate::{
    Starter, environment, home_grants, job_name, lane_home, native, plan_gate, program_folder,
    program_path, proxy_channel, read_grant, vendor_words, work_folder,
};
use crate::error::LaneError;
use crate::host_refusal::detail;
use crate::pinned::{hold_trusted, owner_executable};
use crate::settings::{BoxBackend, Settings};

/// Most files and folders that the program folder may hold. Each one is granted by itself.
const PROGRAM_FILES_MAX: usize = 256;

/// What a plan takes from the tool folder.
#[derive(Debug)]
struct ToolFolder {
    /// The program folder and everything below it, in order.
    readable: Vec<PathBuf>,
    program_sha256: String,
}

/// Add the confined record and the result of its gate to a plan document.
///
/// # Errors
///
/// Refuses missing settings, names without a container profile, an unsafe tool folder, and
/// every fault that [`plan_gate`] finds.
pub fn section(
    document: &mut Value,
    owner_root: &Path,
    settings: &Settings,
    backend: BoxBackend,
) -> Result<(), LaneError> {
    let tools = native(&backend.template_dir(settings)?);
    for (key, present) in [
        ("image_digest", settings.image_digest.is_some()),
        ("resources", settings.resources.is_some()),
    ] {
        if !present {
            return Err(LaneError::input(
                "missing-setting",
                format!("{key} is absent in workers.toml"),
            ));
        }
    }
    run_profile(word(document, "loop")?, word(document, "run")?)?;
    let starter = Starter::observe(owner_root)?;
    let observed = observe(&tools, backend)?;
    fill(document, &starter, settings, backend, &tools, observed)
}

fn word<'a>(document: &'a Value, key: &str) -> Result<&'a str, LaneError> {
    document[key]
        .as_str()
        .ok_or_else(|| LaneError::operation("plan-json", format!("{key} is absent")))
}

/// Write the record from the settings and the observed tool folder. Touches no disk.
fn fill(
    document: &mut Value,
    starter: &Starter,
    settings: &Settings,
    backend: BoxBackend,
    tools: &Path,
    observed: ToolFolder,
) -> Result<(), LaneError> {
    let loop_name = word(document, "loop")?.to_owned();
    let run = word(document, "run")?.to_owned();
    let resources = settings.resources.as_ref().ok_or_else(|| {
        LaneError::input("missing-setting", "resources is absent in workers.toml")
    })?;
    let vendor_hosts = settings
        .vendor_hosts
        .get(backend.name())
        .map_or(&[][..], Vec::as_slice);
    let home = lane_home(&starter.owner_root, &loop_name, &run);
    let mut arguments = settings.backend_argv[backend.name()]
        .iter()
        .skip(1)
        .cloned()
        .collect::<Vec<_>>();
    arguments.extend(vendor_words(&home, backend, &settings.sandbox_mode)?);
    let mut grants = home_grants(&home, backend);
    grants.extend(observed.readable.into_iter().map(read_grant));
    let plan = ConfinedPlan {
        arguments,
        backend: backend.name().to_owned(),
        directory: work_folder(&home),
        environment: environment(&home, backend, &starter.system_root)?,
        grants,
        job: job_name(&loop_name, &run),
        limits: resources.into(),
        network: if vendor_hosts.is_empty() {
            PlannedNetwork::None
        } else {
            PlannedNetwork::ViaChannel(proxy_channel(&run_profile(&loop_name, &run)?))
        },
        program: PinnedProgram {
            path: program_path(tools, backend),
            sha256: observed.program_sha256,
        },
        role: WorkerRole::Run { loop_name, run },
        tools: tools.to_owned(),
        home,
    };
    document["confinement"] = serde_json::to_value(plan)
        .map_err(|error| LaneError::operation("plan-json", error.to_string()))?;
    document["engine"] = json!("confined");
    document["image_digest"] = json!(settings.image_digest);
    document["resources"] = resource_record(resources);
    document["sandbox_mode"] = json!(settings.sandbox_mode);
    document["vendor_hosts"] = json!(vendor_hosts);
    document["confined_gate"] = plan_gate(document, starter)?;
    Ok(())
}

/// Pin the vendor program and list everything that the worker may read beside it.
///
/// Each object is reached without a link, and only the owner, the host and its
/// administrators can replace it.
///
/// A plan holds no file. A start holds every file that this list names and compares the
/// program again at the held one.
fn observe(tools: &Path, backend: BoxBackend) -> Result<ToolFolder, LaneError> {
    let program = program_path(tools, backend);
    owner_executable(&program, Account::Owner)?;
    let trusted = owner_and_host().map_err(|error| tool_refusal(tools, &detail(&error)))?;
    let folder = program_folder(tools);
    let held = hold_trusted(&folder, &trusted, Access::Read)
        .map_err(|(place, error)| tool_refusal(&place, &detail(&error)))?;
    let name = program
        .file_name()
        .ok_or_else(|| tool_refusal(&program, "path names no file"))?;
    let program_sha256 = held
        .open_file(Path::new(name), Access::Read)
        .map_err(|error| tool_refusal(&program, &detail(&error)))
        .and_then(|mut file| {
            crate::build::read_digest(&mut file)
                .map_err(|error| tool_refusal(&program, &error.to_string()))
        })?;
    let mut readable = vec![folder.clone()];
    collect(&held, &folder, &trusted, &mut readable)?;
    readable.sort();
    Ok(ToolFolder {
        readable,
        program_sha256,
    })
}

/// Add every object below a held folder, folders included. A file has one name only,
/// because a grant changes the rule of the file and so reaches it under every name.
fn collect(
    folder: &Dir,
    path: &Path,
    trusted: &[Principal],
    readable: &mut Vec<PathBuf>,
) -> Result<(), LaneError> {
    let entries = folder
        .read_dir()
        .map_err(|error| tool_refusal(path, &detail(&error)))?;
    for entry in entries {
        let place = path.join(&entry.name);
        if readable.len() == PROGRAM_FILES_MAX {
            return Err(tool_refusal(
                path,
                &format!("program folder holds more than {PROGRAM_FILES_MAX} objects"),
            ));
        }
        readable.push(place.clone());
        let name = Path::new(&entry.name);
        let judge = |object| {
            verify_only_trusted_can_replace(object, trusted)
                .map_err(|error| tool_refusal(&place, &detail(&error)))
        };
        match entry.kind {
            EntryKind::Directory => {
                let below = folder
                    .open_dir(name, Access::Read)
                    .map_err(|error| tool_refusal(&place, &detail(&error)))?;
                judge(below.as_handle())?;
                collect(&below, &place, trusted, readable)?;
            }
            EntryKind::File => {
                let file = folder
                    .open_file(name, Access::Read)
                    .map_err(|error| tool_refusal(&place, &detail(&error)))?;
                judge(file.as_handle())?;
                if link_count(file.as_handle())
                    .map_err(|error| tool_refusal(&place, &detail(&error)))?
                    != 1
                {
                    return Err(tool_refusal(&place, "file has more than one name"));
                }
            }
            EntryKind::Link => return Err(tool_refusal(&place, "links are not granted")),
        }
    }
    Ok(())
}

fn tool_refusal(path: &Path, reason: &str) -> LaneError {
    LaneError::input("tool-folder", format!("{}: {reason}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};

    use super::{ToolFolder, fill, observe};
    use crate::engine::{Engine, PlannedNetwork};
    use crate::engine_gate::fixtures::{CLAUDE, CODEX, confined, document, starter};
    use crate::pinned::fixtures::{file, folder, image, junction, open_to_stranger, private};
    use crate::plan::Plan;
    use crate::settings::{BoxBackend, Resources, Settings};

    /// Settings of both fixtures. Only Codex has a vendor host.
    fn settings(tools: PathBuf, runs_root: &Path) -> Settings {
        Settings {
            runs_root: Some(runs_root.to_owned()),
            backend_argv: ["codex", "claude"]
                .map(|name| (name.to_owned(), vec![format!(r"C:\programs\{name}.exe")]))
                .into(),
            driver_argv: vec![r"C:\programs\superloop-lane.exe".into()],
            entry_bin: Some(r"C:\programs\superloop.exe".into()),
            driver_bin: Some(r"C:\programs\superloop-lane.exe".into()),
            image_digest: Some(format!("sha256:{}", "a".repeat(64))),
            template_dir: Some(tools),
            resources: Some(Resources {
                memory_bytes: 2_147_483_648,
                pids_max: 128,
                cpu_shares: 512,
            }),
            socket_dir: None,
            vendor_hosts: [("codex".to_owned(), vec!["vendor.example".to_owned()])].into(),
            sandbox_mode: "danger-full-access".into(),
            context_threshold: None,
            retention: "keep".into(),
            source: String::new(),
        }
    }

    fn fixture_settings(tools: &Path) -> Settings {
        settings(
            tools.to_owned(),
            Path::new(r"C:\profiles\owner\.var\loops\alpha\runs"),
        )
    }

    /// Fill the part of a fixture that precedes the section.
    fn refill(text: &str, change: impl FnOnce(&mut Settings)) -> Result<Value, &'static str> {
        let plan = confined(text);
        let mut settings = fixture_settings(&plan.tools);
        change(&mut settings);
        let mut base = document(text);
        for key in [
            "confined_gate",
            "confinement",
            "engine",
            "image_digest",
            "resources",
            "sandbox_mode",
            "vendor_hosts",
        ] {
            base.as_object_mut().expect("plan").remove(key);
        }
        let observed = ToolFolder {
            readable: vec![plan.tools.join("bin"), plan.program.path],
            program_sha256: "b".repeat(64),
        };
        let backend = BoxBackend::parse(&plan.backend).expect("backend");
        fill(
            &mut base,
            &starter(),
            &settings,
            backend,
            &plan.tools,
            observed,
        )
        .map(|()| base)
        .map_err(|error| error.kind)
    }

    /// ´test:unit:windows-confined-plans-match-their-fixtures´
    #[test]
    fn windows_confined_plans_match_their_fixtures() {
        for text in [CODEX, CLAUDE] {
            assert_eq!(refill(text, |_| ()), Ok(document(text)));
        }
        assert_eq!(document(CODEX)["confined_gate"]["verdict"], "refused");
        assert_eq!(document(CLAUDE)["confined_gate"]["verdict"], "passed");
    }

    /// ´test:unit:windows-confined-plan-keeps-the-words-of-the-settings´
    #[test]
    fn windows_confined_plan_keeps_the_words_of_the_settings() {
        let plan = refill(CODEX, |settings| {
            settings
                .backend_argv
                .get_mut("codex")
                .expect("codex")
                .extend(["-c".to_owned(), "model_verbosity=low".to_owned()]);
        })
        .expect("plan");
        let words = &plan["confinement"]["arguments"];
        assert_eq!(
            (&words[0], &words[1], &words[2]),
            (&json!("-c"), &json!("model_verbosity=low"), &json!("exec"))
        );
        assert_eq!(
            refill(CODEX, |settings| settings.sandbox_mode =
                "workspace-write".into()),
            Err("confined-gate")
        );
        assert_eq!(
            refill(CODEX, |settings| {
                settings
                    .backend_argv
                    .get_mut("codex")
                    .expect("codex")
                    .extend(["--sandbox".to_owned(), "read-only".to_owned()]);
            }),
            Err("confined-gate")
        );
    }

    /// A tool folder below an owner's root, with one further file in a further folder.
    fn tool_folder(root: &Path) -> PathBuf {
        let tools = folder(root, "tools", &private());
        let bin = folder(&tools, "bin", &private());
        for name in ["codex.exe", "claude.exe"] {
            file(&bin, name, &private(), &image(0x8664, 0x0002));
        }
        let parts = folder(&bin, "parts", &private());
        file(&parts, "helper.dll", &private(), b"library");
        file(&tools, "config.toml", &private(), b"");
        tools
    }

    /// ´test:unit:windows-plan-reads-the-tool-folder-and-shows-its-gate´
    #[test]
    fn windows_plan_reads_the_tool_folder_and_shows_its_gate() {
        let fixture = tempfile::tempdir().expect("fixture");
        // The temporary folder may be named by a short name, which the gate refuses.
        let long = std::fs::canonicalize(fixture.path()).expect("long name");
        let long = long.to_str().expect("fixture path");
        let root = Path::new(long.strip_prefix(r"\\?\").unwrap_or(long));
        let tools = tool_folder(root);
        let settings = settings(tools.clone(), Path::new(r"C:\fixture\runs"));
        let row = json!({"name": "alpha", "runs_root": r"C:\fixture\runs"});
        for (backend, verdict) in [
            (BoxBackend::Codex, "refused"),
            (BoxBackend::Claude, "passed"),
        ] {
            let plan =
                Plan::build_with_door(root, "alpha", "r1", &settings, &row, true, Some(backend))
                    .expect("plan");
            assert_eq!(plan.document["confined_gate"]["verdict"], verdict);
            let Engine::Confined(record) = Engine::from_plan(&plan.document).expect("engine")
            else {
                panic!("a Windows plan is confined");
            };
            assert_eq!(record.home, plan.home);
            assert_eq!(
                record.program.sha256,
                crate::build::hex_digest(&image(0x8664, 0x0002))
            );
            assert_eq!(
                record.network == PlannedNetwork::None,
                backend == BoxBackend::Claude
            );
            for below in ["", "codex.exe", "claude.exe", "parts", r"parts\helper.dll"] {
                let path = tools.join("bin").join(below);
                assert!(
                    record.grants.iter().any(|grant| grant.path == path),
                    "{below}"
                );
            }
            assert!(
                !record
                    .grants
                    .iter()
                    .any(|grant| grant.path.ends_with("config.toml")
                        && grant.path.starts_with(&tools))
            );
        }
        assert!(!root.join(".cache").exists(), "a plan creates nothing");
    }

    /// ´test:unit:windows-plan-refuses-an-unsafe-tool-folder´
    #[test]
    fn windows_plan_refuses_an_unsafe_tool_folder() {
        let fixture = tempfile::tempdir().expect("fixture");
        let kind = |tools: &Path, backend| observe(tools, backend).expect_err("refused").kind;
        let refusal = |tools: &Path| observe(tools, BoxBackend::Codex).expect_err("refused");
        let root = |name: &str| folder(fixture.path(), name, &private());

        let good = tool_folder(&root("good"));
        observe(&good, BoxBackend::Codex).expect("safe folder");
        assert_eq!(
            kind(&good.join("absent"), BoxBackend::Codex),
            "owner-program"
        );

        let script = tool_folder(&root("script"));
        std::fs::write(script.join(r"bin\codex.exe"), b"@echo off").expect("script");
        assert_eq!(kind(&script, BoxBackend::Codex), "owner-program");
        observe(&script, BoxBackend::Claude).expect("other program");

        let writable = tool_folder(&root("writable"));
        open_to_stranger(&writable.join(r"bin\parts\helper.dll"));
        let error = refusal(&writable);
        assert_eq!((error.status, error.kind), (2, "tool-folder"));
        assert!(error.detail.contains("helper.dll"), "{error}");

        let linked = tool_folder(&root("linked"));
        junction(&linked.join(r"bin\linked"), &good);
        assert!(refusal(&linked).detail.contains("links are not granted"));

        let shared = tool_folder(&root("shared"));
        let outside = file(fixture.path(), "outside.json", &private(), b"{}");
        std::fs::hard_link(&outside, shared.join(r"bin\parts\data.json")).expect("second name");
        let error = refusal(&shared);
        assert_eq!((error.status, error.kind), (2, "tool-folder"));
        assert!(
            error.detail.contains("data.json") && error.detail.contains("more than one name"),
            "{error}"
        );

        let full = tool_folder(&root("full"));
        for index in 0..super::PROGRAM_FILES_MAX {
            file(&full.join("bin"), &index.to_string(), &private(), b"");
        }
        assert!(refusal(&full).detail.contains("more than 256 objects"));
    }
}
