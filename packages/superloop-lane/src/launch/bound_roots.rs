//! Measure recorded sandbox roots against the current driver locks without writes.

#[cfg(windows)]
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io;
#[cfg(windows)]
use std::io::{ErrorKind, Read as _};
use std::io::{IsTerminal as _, Write as _};
#[cfg(windows)]
use std::path::{Component, Prefix};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Value, json};
#[cfg(all(test, unix))]
use superloop_cli_common::bound_roots::record_roots;
#[cfg(windows)]
use superloop_cli_common::platform::dir::{Access, Dir, DirError, EntryKind};

/// Bound of one record, equal to the bound of the scan.
#[cfg(windows)]
const RECORD_MAX_BYTES: u64 = 1024 * 1024;

struct Request {
    runs_root: PathBuf,
    paths: Vec<PathBuf>,
}

impl Request {
    fn parse(args: &[OsString]) -> Result<Self, &'static str> {
        let [flag, root, paths @ ..] = args else {
            return Err("bound-roots-usage");
        };
        if flag != "--runs-root" || paths.is_empty() {
            return Err("bound-roots-usage");
        }
        let paths = paths.iter().map(PathBuf::from).collect::<Vec<_>>();
        if paths
            .iter()
            .any(|path| !path.is_absolute() || path.to_str().is_none() || !canonical_spelling(path))
        {
            return Err("bound-roots-path");
        }
        Ok(Self {
            runs_root: PathBuf::from(root),
            paths,
        })
    }
}

/// Whether an existing path is spelled as the host resolves it.
#[cfg(unix)]
fn canonical_spelling(path: &Path) -> bool {
    fs::canonicalize(path).is_ok_and(|canonical| canonical.as_os_str() == path.as_os_str())
}

/// Whether an existing path on a drive is spelled as the host resolves it.
///
/// The host resolves links, short names and substituted drives, so none of them passes.
/// Letter case and a verbatim prefix may differ, because the scan ignores both when it
/// matches a recorded root. The path may name a file, as on Unix, which a held
/// directory does not allow.
#[cfg(windows)]
fn canonical_spelling(path: &Path) -> bool {
    compared(path).is_some_and(|spelling| {
        fs::canonicalize(path).is_ok_and(|canonical| compared(&canonical) == Some(spelling))
    })
}

/// The text of a drive path without a verbatim prefix and without letter case.
///
/// A share or device path has none: the host resolves a share of a local folder to
/// itself, so its text never matches the drive path of the same folder.
#[cfg(windows)]
fn compared(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let plain = text.strip_prefix(r"\\?\").unwrap_or(text);
    let on_drive = matches!(
        Path::new(plain).components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    );
    on_drive.then(|| plain.to_uppercase())
}

/// Whether the text of a recorded root shows which requested paths contain it.
///
/// The part of a root that does not exist cannot hide a link, so the nearest existing
/// ancestor decides. Slashes and a trailing separator do not matter to the scan.
#[cfg(windows)]
fn resolved_root(root: &Path) -> bool {
    let root = root.components().collect::<PathBuf>();
    compared(&root).is_some() && nearest_existing(&root).is_some_and(canonical_spelling)
}

/// The path itself or its nearest ancestor that exists; a dangling link exists.
#[cfg(windows)]
fn nearest_existing(path: &Path) -> Option<&Path> {
    path.ancestors().find(|path| {
        !fs::symlink_metadata(path).is_err_and(|error| error.kind() == ErrorKind::NotFound)
    })
}

/// The spelling under which a driver records a root, so that the scan can place it.
///
/// Links, short names and substituted drives of the existing part are resolved; the part
/// that does not exist keeps its names. A root on a share, behind a link without a target
/// or without a Unicode name has no such spelling.
#[cfg(windows)]
pub(crate) fn resolved_spelling(root: &Path) -> Option<String> {
    let root = std::path::absolute(root).ok()?;
    // The text alone rules out a share, so no connection to its host is made.
    compared(&root)?;
    let existing = nearest_existing(&root)?;
    let absent = root.strip_prefix(existing).ok()?;
    // Joining an empty rest leaves a separator at the end, which the components drop.
    let resolved = fs::canonicalize(existing)
        .ok()?
        .join(absent)
        .components()
        .collect::<PathBuf>();
    let text = resolved.to_str()?;
    let plain = text.strip_prefix(r"\\?\").unwrap_or(text);
    resolved_root(Path::new(plain)).then(|| plain.to_owned())
}

/// The roots that one run recorded; a run without a record has none.
#[cfg(windows)]
fn recorded_roots(runs: &Dir, run: &Path) -> Result<Vec<PathBuf>, ()> {
    let record = runs
        .open_dir(run, Access::Traverse)
        .and_then(|run| run.open_file(Path::new("bound-roots.json"), Access::Read));
    let record = match record {
        Ok(record) => record,
        Err(DirError::NotFound) => return Ok(Vec::new()),
        Err(_) => return Err(()),
    };
    let mut bytes = Vec::new();
    record
        .take(RECORD_MAX_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    superloop_cli_common::bound_roots::record_roots(&bytes).map_err(|_| ())
}

#[cfg(unix)]
fn scan(request: &Request) -> Result<(Value, u8), &'static str> {
    scan_with_reader(request, &superloop_cli_common::bound_roots::read_proc_stat)
}

/// Scan the runs below the root, which is held through a descent without links.
///
/// The scan compares text, so a live run with a root that is not spelled as the host
/// resolves it could be bound to any requested path. Such roots join the scan as
/// further paths, and a live run among them refuses the clearance by its own kind.
#[cfg(windows)]
fn scan(request: &Request) -> Result<(Value, u8), &'static str> {
    let root = std::path::absolute(&request.runs_root).map_err(|_| "bound-roots-read")?;
    let root = Dir::open_root_with(&root, Access::Read).map_err(|_| "bound-roots-read")?;
    let mut unresolved = BTreeSet::new();
    let mut every_record_read = true;
    for entry in root.read_dir().map_err(|_| "bound-roots-read")? {
        if entry.kind != EntryKind::Directory {
            continue;
        }
        match recorded_roots(&root, Path::new(&entry.name)) {
            Ok(roots) => unresolved.extend(roots.into_iter().filter(|root| !resolved_root(root))),
            Err(()) => every_record_read = false,
        }
    }
    let paths = request
        .paths
        .iter()
        .cloned()
        .chain(unresolved)
        .collect::<Vec<_>>();
    let result = superloop_cli_common::bound_roots::scan(&root, &paths, None)?;
    // The scan names a lasting read failure itself; this one passed in between.
    if result.status == 0 && !every_record_read {
        return Err("bound-roots-read");
    }
    let mut report = result.report;
    let findings = if result.status == 1 {
        &mut report["evidence"]
    } else {
        &mut report
    };
    if let Some(rows) = findings["paths"].as_array_mut() {
        rows.truncate(request.paths.len());
    }
    if findings["refusal"]["kind"] == "bound-roots-live" {
        let requested = findings["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["runs"].as_array())
            .flatten()
            .filter(|run| run["live"] == true)
            .filter_map(|run| run["run"].as_str().map(str::to_owned))
            .collect::<BTreeSet<_>>();
        if requested.is_empty() {
            findings["refusal"]["kind"] = json!("bound-roots-unresolved");
        } else {
            findings["refusal"]["runs"] = json!(requested);
        }
    }
    Ok((report, result.status))
}

#[cfg(unix)]
fn scan_with_reader(
    request: &Request,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> Result<(Value, u8), &'static str> {
    let root = File::open(&request.runs_root).map_err(|_| "bound-roots-read")?;
    let result =
        superloop_cli_common::bound_roots::scan_with_reader(&root, &request.paths, None, reader)?;
    Ok((result.report, result.status))
}

fn diagnostic(kind: &str, status: u8) -> ExitCode {
    let report = json!({"schema": 1, "command": "superloop-lane bound-roots", "class": if status == 2 { "usage" } else { "runtime" }, "kind": kind});
    let _written = writeln!(std::io::stderr().lock(), "{report}");
    ExitCode::from(status)
}

/// Publish one clearance result, or a classed diagnostic, without changing runs.
pub fn command(args: &[OsString]) -> ExitCode {
    superloop_machine_output::install_json_panic_hook("superloop-lane bound-roots");
    if std::io::stdout().is_terminal() {
        return diagnostic("bound-roots-terminal", 2);
    }
    let request = match Request::parse(args) {
        Ok(request) => request,
        Err(kind) => return diagnostic(kind, 2),
    };
    let (report, status) = match scan(&request) {
        Ok(result) => result,
        Err(kind) => return diagnostic(kind, 1),
    };
    let published = if status == 1 {
        writeln!(std::io::stderr().lock(), "{report}")
    } else {
        writeln!(std::io::stdout().lock(), "{report}")
    };
    if published.is_err() {
        return diagnostic("bound-roots-publication", 1);
    }
    ExitCode::from(status)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn fixture() -> tempfile::TempDir {
        tempfile::tempdir().expect("fixture")
    }

    fn run(root: &Path, name: &str, record: Option<Value>, pid: Option<u32>) {
        let directory = root.join(name);
        fs::create_dir(&directory).expect("run directory");
        if let Some(record) = record {
            fs::write(directory.join("bound-roots.json"), record.to_string()).expect("record");
        }
        if let Some(pid) = pid {
            fs::write(directory.join(".codex-lane.lock"), format!("{pid}\n")).expect("lock");
        }
    }

    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("child");
        let pid = child.id();
        assert!(child.wait().expect("reap").success());
        assert!(matches!(
            superloop_cli_common::bound_roots::pid_live_from_proc(pid),
            superloop_cli_common::bound_roots::ProcessObservation::Dead
        ));
        pid
    }

    fn inspect(root: &Path) -> (Value, u8) {
        scan(&Request {
            runs_root: root.into(),
            paths: vec!["/clone".into(), "/clon".into()],
        })
        .expect("scan")
    }

    fn stat(state: &str) -> Vec<u8> {
        let mut fields = vec!["0"; 20];
        fields[0] = state;
        fields[19] = "42";
        format!("123 (fixture) {}", fields.join(" ")).into_bytes()
    }

    /// The clearance caller distinguishes live, dead and unreadable process evidence.
    ///
    /// # Panics
    /// Panics only if fixture setup or the scan's three verdicts differ.
    ///
    /// ´test:unit:bound-roots-proc-evidence-has-three-verdicts´
    #[test]
    fn bound_roots_proc_evidence_has_three_verdicts() {
        let root = fixture();
        run(
            root.path(),
            "recorded",
            Some(json!({"schema":1,"roots":["/clone"]})),
            Some(123),
        );
        let request = Request {
            runs_root: root.path().into(),
            paths: vec!["/clone".into()],
        };
        let (alive, status) = scan_with_reader(&request, &|_| Ok(stat("R"))).expect("alive");
        assert_eq!(status, 3);
        assert_eq!(alive["refusal"]["kind"], "bound-roots-live");
        let (dead, status) = scan_with_reader(&request, &|_| Ok(stat("Z"))).expect("dead");
        assert_eq!(status, 0);
        assert_eq!(dead["verdict"], "clear");
        for (unknown, status, cause) in [
            {
                let (report, status) = scan_with_reader(&request, &|_| {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                })
                .expect("unreadable");
                (report, status, "stat read")
            },
            {
                let (report, status) =
                    scan_with_reader(&request, &|_| Ok(b"malformed".to_vec())).expect("malformed");
                (report, status, "malformed stat")
            },
        ] {
            assert_eq!(status, 1);
            assert_eq!(unknown["kind"], "bound-roots-process");
            assert_eq!(unknown["failures"][0]["pid"], 123);
            assert!(
                unknown["failures"][0]["cause"]
                    .as_str()
                    .is_some_and(|text| text.contains(cause))
            );
        }
    }

    /// A live driver blocks an ancestor of its recorded root, without matching a string prefix.
    ///
    /// # Panics
    /// Panics only if fixture setup or the clearance assertions fail.
    ///
    /// ´test:unit:bound-roots-live-driver-blocks-ancestor´
    #[test]
    fn bound_roots_live_driver_blocks_ancestor() {
        let root = fixture();
        run(
            root.path(),
            "live",
            Some(json!({"schema":1,"roots":["/clone/.git"]})),
            Some(std::process::id()),
        );
        let (report, status) = inspect(root.path());
        assert_eq!(status, 3);
        assert_eq!(
            report["refusal"],
            json!({"kind":"bound-roots-live","runs":["live"]})
        );
        assert_eq!(
            report["paths"][0]["runs"],
            json!([{"run":"live","lock":".codex-lane.lock","driver_pid":std::process::id(),"child_pid":null,"live":true}])
        );
        assert_eq!(report["paths"][1]["runs"], json!([]));
        assert_eq!(report["unrecorded_live_runs"], json!([]));
    }

    /// Dead and absent driver locks retain matching evidence but permit clearance.
    ///
    /// # Panics
    /// Panics only if fixture setup, child reaping or the clearance assertions fail.
    ///
    /// ´test:unit:bound-roots-dead-and-absent-locks-clear´
    #[test]
    fn bound_roots_dead_and_absent_locks_clear() {
        let root = fixture();
        let pid = dead_pid();
        for (name, pid) in [("dead", Some(pid)), ("no-lock", None)] {
            run(
                root.path(),
                name,
                Some(json!({"schema":1,"roots":["/clone"]})),
                pid,
            );
        }
        run(root.path(), "empty", None, None);
        let (report, status) = inspect(root.path());
        assert_eq!(status, 0);
        assert_eq!(report["verdict"], "clear");
        assert_eq!(report["refusal"], Value::Null);
        assert_eq!(
            report["paths"][0]["runs"],
            json!([
                {"run":"dead","lock":".codex-lane.lock","driver_pid":pid,"child_pid":null,"live":false},
                {"run":"no-lock","lock":null,"driver_pid":null,"child_pid":null,"live":false}
            ])
        );
        assert_eq!(report["unrecorded_live_runs"], json!([]));
    }

    /// Unrecorded live drivers prevent clearance even when matching evidence also exists.
    ///
    /// # Panics
    /// Panics only if fixture setup or the refusal assertions fail.
    ///
    /// ´test:unit:bound-roots-unrecorded-live-driver-refuses´
    #[test]
    fn bound_roots_unrecorded_live_driver_refuses() {
        let root = fixture();
        run(root.path(), "unknown", None, Some(std::process::id()));
        run(
            root.path(),
            "known",
            Some(json!({"schema":1,"roots":["/clone"]})),
            Some(std::process::id()),
        );
        let (report, status) = inspect(root.path());
        assert_eq!(status, 3);
        assert_eq!(
            report["refusal"],
            json!({"kind":"bound-roots-unrecorded","runs":["unknown"]})
        );
        assert_eq!(
            report["unrecorded_live_runs"],
            json!([{"run":"unknown","lock":".codex-lane.lock","driver_pid":std::process::id(),"child_pid":null,"live":true}])
        );
        assert_eq!(report["paths"][0]["runs"][0]["run"], "known");
    }

    /// Invalid record syntax and every driver shape violation prevent clearance without losing evidence.
    ///
    /// # Panics
    /// Panics only if fixture setup or the validation assertions fail.
    ///
    /// ´test:unit:bound-roots-malformed-record-preserves-evidence´
    #[test]
    fn bound_roots_malformed_record_preserves_evidence() {
        for bytes in [
            "{",
            "[]",
            r#"{"schema":2,"roots":[]}"#,
            r#"{"schema":1}"#,
            r#"{"schema":1,"roots":[],"extra":0}"#,
            r#"{"schema":1,"roots":null}"#,
            r#"{"schema":1,"roots":[1]}"#,
            r#"{"schema":1,"roots":["relative"]}"#,
        ] {
            assert_eq!(
                record_roots(bytes.as_bytes()).expect_err("invalid record"),
                "bound-roots-shape"
            );
        }
        let root = fixture();
        run(
            root.path(),
            "malformed",
            Some(json!({"schema":1,"roots":["relative"]})),
            None,
        );
        run(
            root.path(),
            "known",
            Some(json!({"schema":1,"roots":["/clone"]})),
            Some(std::process::id()),
        );
        let (report, status) = inspect(root.path());
        assert_eq!(status, 1);
        assert_eq!(report["kind"], "bound-roots-shape");
        assert_eq!(
            report["failures"],
            json!([{"kind":"bound-roots-shape","run":"malformed"}])
        );
        assert_eq!(report["evidence"]["verdict"], "refused");
        assert_eq!(report["evidence"]["paths"][0]["runs"][0]["run"], "known");
    }

    /// A surviving sandbox child blocks clearance even after its driver dies.
    ///
    /// # Panics
    /// Panics only if fixture setup or liveness assertions fail.
    ///
    /// ´test:unit:bound-roots-live-child-under-dead-driver-refuses´
    #[test]
    fn bound_roots_live_child_under_dead_driver_refuses() {
        let root = fixture();
        let dead = dead_pid();
        let live = std::process::id();
        run(
            root.path(),
            "orphan",
            Some(json!({"schema":1,"roots":["/clone"]})),
            Some(dead),
        );
        fs::write(
            root.path().join("orphan/.codex-lane.lock"),
            format!("{dead}\n{live}\n"),
        )
        .expect("child lock");
        // A competing dead lock must not hide the live sandbox child.
        fs::write(
            root.path().join("orphan/.claude-lane.lock"),
            format!("{dead}\n"),
        )
        .expect("dead lock");
        let (report, status) = inspect(root.path());
        assert_eq!(status, 3);
        assert_eq!(
            report["refusal"],
            json!({"kind":"bound-roots-live","runs":["orphan"]})
        );
        assert_eq!(
            report["paths"][0]["runs"][0],
            json!({"run":"orphan","lock":".codex-lane.lock","driver_pid":dead,"child_pid":live,"live":true})
        );
    }

    /// Empty, malformed and unreadable locks refuse while valid matching evidence survives.
    ///
    /// # Panics
    /// Panics only if fixture setup or refusal assertions fail.
    ///
    /// ´test:unit:bound-roots-unmeasured-lock-refuses´
    #[test]
    fn bound_roots_unmeasured_lock_refuses() {
        for bytes in ["", "garbage\n"] {
            let root = fixture();
            run(
                root.path(),
                "uncertain",
                Some(json!({"schema":1,"roots":["/clone"]})),
                Some(std::process::id()),
            );
            fs::write(root.path().join("uncertain/.claude-lane.lock"), bytes)
                .expect("invalid lock");
            let (report, status) = inspect(root.path());
            assert_eq!(status, 1);
            assert_eq!(report["kind"], "bound-roots-lock");
            assert_eq!(
                report["failures"],
                json!([{"kind":"bound-roots-lock","run":"uncertain"}])
            );
            assert_eq!(report["evidence"]["paths"][0]["runs"][0]["live"], true);
        }
        let root = fixture();
        run(root.path(), "unreadable", None, None);
        std::os::unix::fs::symlink(
            root.path().join("missing"),
            root.path().join("unreadable/.codex-lane.lock"),
        )
        .expect("dangling lock");
        let (report, status) = inspect(root.path());
        assert_eq!(status, 1);
        assert_eq!(
            report["failures"],
            json!([{"kind":"bound-roots-lock","run":"unreadable"}])
        );
    }

    /// An unreadable run retains both named per-run failures and other evidence.
    ///
    /// # Panics
    /// Panics only if fixture setup or the refusal assertions fail.
    ///
    /// ´test:unit:bound-roots-unopenable-run-names-both-failures´
    #[test]
    fn bound_roots_unopenable_run_names_both_failures() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = fixture();
        run(root.path(), "sealed", None, None);
        run(
            root.path(),
            "readable",
            Some(json!({"schema":1,"roots":["/clone"]})),
            None,
        );
        let sealed = root.path().join("sealed");
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o000)).expect("sealed run");
        let (report, status) = inspect(root.path());
        assert_eq!(status, 1);
        assert_eq!(report["kind"], "bound-roots-lock");
        assert_eq!(
            report["failures"],
            json!([
                {"kind":"bound-roots-lock","run":"sealed"},
                {"kind":"bound-roots-read","run":"sealed"}
            ])
        );
        assert_eq!(report["evidence"]["paths"][0]["runs"][0]["run"], "readable");
    }

    /// A FIFO lock and oversized records refuse promptly by run and evidence kind.
    ///
    /// # Panics
    /// Panics only if fixture setup or the refusal assertions fail.
    ///
    /// ´test:unit:bound-roots-nonregular-and-oversized-evidence-refuses´
    #[test]
    fn bound_roots_nonregular_and_oversized_evidence_refuses() {
        let root = fixture();
        run(root.path(), "fifo", None, None);
        nix::unistd::mkfifo(
            &root.path().join("fifo/.codex-lane.lock"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("FIFO lock");
        run(root.path(), "large-lock", None, None);
        fs::write(
            root.path().join("large-lock/.codex-lane.lock"),
            vec![b'0'; 4097],
        )
        .expect("oversized lock");
        run(root.path(), "large-record", None, None);
        fs::write(
            root.path().join("large-record/bound-roots.json"),
            vec![b'0'; 1_048_577],
        )
        .expect("oversized record");
        let (report, status) = inspect(root.path());
        assert_eq!(status, 1);
        assert_eq!(report["kind"], "bound-roots-lock");
        assert_eq!(
            report["failures"],
            json!([
                {"kind":"bound-roots-lock","run":"fifo"},
                {"kind":"bound-roots-lock","run":"large-lock"},
                {"kind":"bound-roots-read","run":"large-record"}
            ])
        );
    }

    /// Only an existing canonical spelling is admitted as a clearance path.
    ///
    /// # Panics
    /// Panics only if fixture setup or path validation assertions fail.
    ///
    /// ´test:unit:bound-roots-noncanonical-path-refuses´
    #[test]
    fn bound_roots_noncanonical_path_refuses() {
        let root = fixture();
        let canonical = fs::canonicalize(root.path()).expect("canonical fixture");
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&canonical, &alias).expect("symlink");
        for path in [
            alias,
            canonical
                .join("..")
                .join(canonical.file_name().expect("name")),
            canonical.join("missing"),
        ] {
            let args = [
                OsString::from("--runs-root"),
                canonical.clone().into_os_string(),
                path.into_os_string(),
            ];
            assert_eq!(Request::parse(&args).err(), Some("bound-roots-path"));
        }
        let args = [
            OsString::from("--runs-root"),
            canonical.clone().into_os_string(),
            canonical.into_os_string(),
        ];
        assert!(Request::parse(&args).is_ok());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::pinned::fixtures::junction;

    fn parse(root: &Path, path: impl Into<OsString>) -> Result<Request, &'static str> {
        Request::parse(&["--runs-root".into(), root.into(), path.into()])
    }

    /// # Panics
    /// Panics if a spelling that the scan would not match is admitted, or one that it
    /// matches is refused.
    /// ´test:unit:windows-bound-roots-path-is-the-resolved-spelling´
    #[test]
    fn windows_bound_roots_path_is_the_resolved_spelling() {
        let fixture = tempfile::tempdir().expect("fixture");
        let verbatim = fs::canonicalize(fixture.path()).expect("canonical fixture");
        let text = verbatim.to_str().expect("UTF-8 path");
        let plain = text.strip_prefix(r"\\?\").expect("verbatim form");
        let target = Path::new(plain).join("target");
        fs::create_dir(&target).expect("target");
        let link = Path::new(plain).join("link");
        junction(&link, &target);
        let (drive, rest) = plain.split_once(':').expect("drive");
        for path in [
            text.to_owned(),
            plain.to_owned(),
            format!("{}:{rest}", drive.to_lowercase()),
            plain.to_uppercase(),
        ] {
            assert!(parse(&verbatim, &path).is_ok(), "{path}");
        }
        for path in [
            link.to_str().expect("UTF-8 link").to_owned(),
            format!(r"{plain}\link\..\target"),
            format!(r"{plain}\target\"),
            format!(r"{plain}\missing"),
            plain.replace('\\', "/"),
            rest.to_owned(),
            "target".to_owned(),
            // A short name where the volume keeps them, otherwise an absent path.
            format!(r"{drive}:\PROGRA~1"),
        ] {
            assert_eq!(
                parse(&verbatim, &path).err(),
                Some("bound-roots-path"),
                "{path}"
            );
        }
    }

    /// # Panics
    /// Panics if a share or device spelling of an existing local folder is admitted.
    /// ´test:unit:windows-bound-roots-share-and-device-paths-refuse´
    #[test]
    fn windows_bound_roots_share_and_device_paths_refuse() {
        let fixture = tempfile::tempdir().expect("fixture");
        let verbatim = fs::canonicalize(fixture.path()).expect("canonical fixture");
        let text = verbatim.to_str().expect("UTF-8 path");
        let plain = text.strip_prefix(r"\\?\").expect("verbatim form");
        let (drive, rest) = plain.split_once(':').expect("drive");
        for path in [
            format!(r"\\localhost\{drive}${rest}"),
            format!(r"\\127.0.0.1\{drive}${rest}"),
            format!(r"\\?\UNC\localhost\{drive}${rest}"),
            format!(r"\\.\{plain}"),
        ] {
            assert_eq!(
                parse(&verbatim, &path).err(),
                Some("bound-roots-path"),
                "{path}"
            );
            assert!(!resolved_root(Path::new(&path)), "{path}");
        }
    }

    /// # Panics
    /// Panics if a live run whose root the scan cannot place is called clear, or if a
    /// placed or ended one blocks another path.
    /// ´test:unit:windows-bound-roots-unresolved-live-root-is-not-clear´
    #[test]
    fn windows_bound_roots_unresolved_live_root_is_not_clear() {
        let fixture = tempfile::tempdir().expect("fixture");
        let base = fs::canonicalize(fixture.path()).expect("canonical fixture");
        let base = Path::new(
            base.to_str()
                .and_then(|text| text.strip_prefix(r"\\?\"))
                .expect("verbatim form"),
        );
        let (runs, clone, other) = (base.join("runs"), base.join("clone"), base.join("other"));
        for folder in [&runs, &clone, &other] {
            fs::create_dir(folder).expect("folder");
        }
        let link = base.join("link");
        junction(&link, &clone);
        let record = |name: &str, root: &str, live: bool| {
            let run = runs.join(name);
            fs::create_dir_all(&run).expect("run");
            let record = json!({"schema":1,"roots":[root]}).to_string();
            fs::write(run.join("bound-roots.json"), record).expect("record");
            if live {
                let lock = format!("{}\n", std::process::id());
                fs::write(run.join(".codex-lane.lock"), lock).expect("lock");
            }
        };
        let request = Request {
            runs_root: runs.clone(),
            paths: vec![clone.clone()],
        };
        let inspect = || scan(&request).expect("scan");
        let text = |path: &Path| path.to_str().expect("UTF-8 path").to_owned();

        record("placed", &text(&other).replace('\\', "/"), true);
        record("absent", &text(&other.join("absent")), true);
        record("aliased", &text(&link), false);
        let (report, status) = inspect();
        assert_eq!((status, &report["verdict"]), (0, &json!("clear")));

        for root in [
            text(&link),
            text(&link.join("absent")),
            r"\\localhost\share\clone".to_owned(),
        ] {
            record("aliased", &root, true);
            let (report, status) = inspect();
            assert_eq!(status, 3, "{root}");
            assert_eq!(report["verdict"], "refused");
            assert_eq!(
                report["refusal"],
                json!({"kind":"bound-roots-unresolved","runs":["aliased"]})
            );
            assert_eq!(report["paths"], json!([{"path":clone,"runs":[]}]));
        }

        record("bound", &text(&clone), true);
        let (report, status) = inspect();
        assert_eq!(status, 3);
        assert_eq!(
            report["refusal"],
            json!({"kind":"bound-roots-live","runs":["bound"]})
        );
        assert_eq!(report["paths"].as_array().map(Vec::len), Some(1));
    }

    /// # Panics
    /// Panics if a root keeps a spelling that the scan cannot place, loses its absent part,
    /// or receives a spelling although it has none.
    /// ´test:unit:windows-bound-roots-record-spelling-is-resolved´
    #[test]
    fn windows_bound_roots_record_spelling_is_resolved() {
        let fixture = tempfile::tempdir().expect("fixture");
        let base = fs::canonicalize(fixture.path()).expect("canonical fixture");
        let verbatim = base.to_str().expect("UTF-8 path");
        let plain = verbatim.strip_prefix(r"\\?\").expect("verbatim form");
        let target = format!(r"{plain}\Target");
        fs::create_dir(&target).expect("target");
        junction(&Path::new(plain).join("link"), Path::new(&target));
        for (root, expected) in [
            (target.clone(), target.clone()),
            (format!(r"{verbatim}\Target"), target.clone()),
            (format!(r"{plain}\target\"), target.clone()),
            (target.replace('\\', "/"), target.clone()),
            (format!(r"{plain}\link"), target.clone()),
            (
                format!(r"{plain}\link\absent\.git"),
                format!(r"{target}\absent\.git"),
            ),
        ] {
            assert_eq!(
                resolved_spelling(Path::new(&root)).as_deref(),
                Some(expected.as_str()),
                "{root}"
            );
        }
        assert!(!resolved_root(&Path::new(plain).join("link")));

        fs::remove_dir(&target).expect("dangling link");
        for root in [
            format!(r"{plain}\link"),
            format!(r"{plain}\link\absent"),
            r"\\localhost\share\clone".to_owned(),
        ] {
            assert_eq!(resolved_spelling(Path::new(&root)), None, "{root}");
        }
    }

    /// # Panics
    /// Panics if a runs root behind a link or an absent one is read as empty.
    /// ´test:unit:windows-bound-roots-linked-root-is-not-clear´
    #[test]
    fn windows_bound_roots_linked_root_is_not_clear() {
        let fixture = tempfile::tempdir().expect("fixture");
        let runs = fixture.path().join("runs");
        fs::create_dir(&runs).expect("runs root");
        let link = fixture.path().join("link");
        junction(&link, &runs);
        let inspect = |runs_root: PathBuf| {
            scan(&Request {
                runs_root,
                paths: vec![r"C:\fixture\clone".into()],
            })
        };
        assert_eq!(inspect(runs).expect("empty root").1, 0);
        for unread in [link, fixture.path().join("missing")] {
            assert_eq!(
                inspect(unread).expect_err("unread root"),
                "bound-roots-read"
            );
        }
    }
}
