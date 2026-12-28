//! Windows sibling of the verification report.
//!
//! No shell and no mount take part. The private word of this program runs as the
//! command of an ordinary entry and states as one JSON object what the entered process
//! holds. This process compares the folders and tries the private area from outside.
//! What nothing measures is reported as `unmeasured` and never as satisfied.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use superloop_cli_common::platform::detail;
use superloop_cli_common::platform::identity::{IdentityError, Principal, Role, TokenIdentity};
use superloop_cli_common::platform::unit::{STOP_EVENT_ENV, same_name};

use crate::driver_launch::run_paths::{RunPathFailure, hold_runs_root, pin_runs_root};
use crate::driver_launch::runs_root_rule;
use crate::ensure::RootInspection;
use crate::planner::custody_tier;
use crate::registry::Boundary;
use crate::{LoopError, LoopRecord};

/// Whether the entered process can list a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reading {
    Readable,
    Absent,
    Unreadable,
}

impl Reading {
    fn of(folder: &Path) -> Self {
        match fs::read_dir(folder) {
            Ok(_) => Self::Readable,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::Absent,
            Err(_) => Self::Unreadable,
        }
    }
}

/// Whether the entered process carries the loop's group mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupMark {
    /// The boundary has no mark.
    NotDeclared,
    Present,
    Absent,
}

impl GroupMark {
    fn of_this_process(name: &str, boundary: Boundary) -> Result<Self, LoopError> {
        if boundary != Boundary::EntryService {
            return Ok(Self::NotDeclared);
        }
        let mark = Principal::for_role(name, Role::Loop).map_err(|error| unmeasured(&error))?;
        let held = TokenIdentity::current().map_err(|error| unmeasured(&error))?;
        Ok(if held.groups.contains(&mark) {
            Self::Present
        } else {
            Self::Absent
        })
    }
}

/// The failure of a mark that was not compared. No report stands without the comparison.
fn unmeasured(error: &IdentityError) -> LoopError {
    let reason = detail(error);
    match error {
        IdentityError::System(_) => LoopError::runtime(reason),
        IdentityError::RoleUnavailable(_) => {
            LoopError::refusal(format!("entry-mark-unmeasured: {reason}"))
        }
        _ => LoopError::refusal(reason),
    }
}

/// What a process of the owner outside the entry finds at the private area.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Separation {
    /// The boundary `owner` separates nothing, whatever the folder's rule says.
    None,
    Closed,
    Open,
    Unmeasured,
}

impl Separation {
    /// Try to list an area and each of its `folders` from this process, which has not
    /// entered it.
    ///
    /// A closed folder does not protect what lies below it: whoever knows a path passes
    /// the folders above and meets the rule of the last one alone. One listed folder is
    /// therefore `open`, and `closed` takes a denial by the area and by every folder
    /// that exists.
    pub fn of_area(area: &Path, folders: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut found = match fs::read_dir(area) {
            Ok(_) => return Self::Open,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Self::Closed,
            Err(_) => Self::Unmeasured,
        };
        for folder in folders {
            match fs::read_dir(folder).map_err(|error| error.kind()) {
                Ok(_) => return Self::Open,
                Err(io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound) => {}
                Err(_) => found = Self::Unmeasured,
            }
        }
        found
    }
}

/// The compared folders of a loop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roots {
    /// 0 for complete, 3 for incomplete and 4 for refused folders.
    pub status: u8,
    pub would_create: usize,
    pub would_correct: usize,
    rows: Value,
}

impl Roots {
    pub fn new(inspection: &RootInspection) -> Result<Self, LoopError> {
        let counts = inspection.would_counts();
        Ok(Self {
            status: inspection.status(),
            would_create: counts.created,
            would_correct: counts.corrected,
            rows: serde_json::from_str(&inspection.to_json())
                .map_err(|error| LoopError::runtime(format!("root inspection: {error}")))?,
        })
    }
}

/// What the entered process states about itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    /// The objects of an `entry-service` area whose rule admits more than the area's own,
    /// added by the entered process that asked the entry program.
    pub area_deviations: Option<Vec<String>>,
    /// The custody folders by name, empty without a custody tier.
    custody: BTreeMap<String, Reading>,
    env: BTreeMap<String, String>,
    /// Added by the process that composed the entry, which alone knows the plan.
    env_drift: Option<Vec<String>>,
    group_mark: GroupMark,
    home: String,
    private: Reading,
    /// The folders of an area, which only an entered process reaches.
    roots: Option<Roots>,
}

impl Probe {
    /// Measure from inside the entry. `folders` holds the loop's `.config`.
    ///
    /// # Errors
    /// Refuses a variable that is no Unicode text, and an entry without a home.
    pub fn measure(
        name: &str,
        boundary: Boundary,
        folders: &Path,
        roots: Option<Roots>,
        environment: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, LoopError> {
        let env = environment
            .into_iter()
            .map(
                |(name, value)| match (name.into_string(), value.into_string()) {
                    (Ok(name), Ok(value)) => Ok((name, value)),
                    (Ok(name), Err(_)) => Err(name),
                    (Err(name), _) => Err(name.to_string_lossy().into_owned()),
                },
            )
            .collect::<Result<BTreeMap<_, _>, _>>()
            .map_err(|name| {
                LoopError::refusal(format!(
                    "name-not-representable: the variable {} is not Unicode text",
                    name.escape_debug()
                ))
            })?;
        let home = env
            .get("USERPROFILE")
            .cloned()
            .ok_or_else(|| LoopError::runtime("verify probe has no USERPROFILE"))?;
        let tier = custody_tier(folders, name);
        let custody = if Reading::of(&tier) == Reading::Absent {
            BTreeMap::new()
        } else {
            ["gh", "gpg", "ssh"]
                .map(|folder| (folder.to_owned(), Reading::of(&tier.join(folder))))
                .into()
        };
        Ok(Self {
            area_deviations: None,
            custody,
            env,
            env_drift: None,
            group_mark: GroupMark::of_this_process(name, boundary)?,
            private: Reading::of(Path::new(&home)),
            home,
            roots,
        })
    }

    /// Whether the entered process carries the loop's mark.
    pub fn is_marked(&self) -> bool {
        self.group_mark == GroupMark::Present
    }

    /// Read the statement of an entered process: exactly one object with every field.
    ///
    /// Values that the loop controls stay inside their strings.
    ///
    /// # Errors
    /// Returns status 1 for anything else.
    pub fn parse(source: &str) -> Result<Self, LoopError> {
        serde_json::from_str(source)
            .map_err(|error| LoopError::runtime(format!("malformed verify probe: {error}")))
    }

    /// One line for the process that started this one.
    ///
    /// # Errors
    /// Returns status 1 when the statement cannot be written as JSON.
    pub fn to_line(&self) -> Result<String, LoopError> {
        serde_json::to_string(self)
            .map_err(|error| LoopError::runtime(format!("verify probe: {error}")))
    }

    /// Compare the environment that arrived with the composed one.
    pub fn compare_environment(&mut self, planned: &[(OsString, OsString)]) {
        // The start adds its stop event. It announces no objects to an entry, so that
        // variable counts as added.
        let mut arrived = self
            .env
            .iter()
            .filter(|(name, _)| !same_name(name.as_ref(), STOP_EVENT_ENV.as_ref()))
            .collect::<Vec<_>>();
        let mut drift = Vec::new();
        for (name, value) in planned {
            let name = name.to_string_lossy();
            let found = arrived
                .iter()
                .position(|(held, _)| same_name(held.as_ref(), name.as_ref().as_ref()))
                .map(|place| arrived.remove(place).1);
            match found {
                Some(found) if OsStr::new(found) == value => {}
                Some(_) => drift.push(format!("{name}: changed")),
                None => drift.push(format!("{name}: missing")),
            }
        }
        let added = arrived.iter().map(|(name, _)| name.to_uppercase());
        let added = added.collect::<BTreeSet<_>>();
        drift.extend(added.iter().map(|name| format!("{name}: added")));
        self.env_drift = Some(drift);
    }

    /// Take the folders of an area out of a complete statement.
    ///
    /// # Errors
    /// Returns status 1 when the entered half left out a comparison.
    pub fn take_area_roots(&mut self) -> Result<Roots, LoopError> {
        if self.env_drift.is_none() {
            return Err(LoopError::runtime("verify probe omitted env_drift"));
        }
        if self.is_marked() && self.area_deviations.is_none() {
            return Err(LoopError::runtime("verify probe omitted area_deviations"));
        }
        self.roots
            .take()
            .ok_or_else(|| LoopError::runtime("verify probe omitted roots"))
    }
}

/// The declared durable runs root, the names of its owner and rule, and whether the way
/// to it was `trusted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RunsRootReport {
    owner_role: &'static str,
    path: String,
    rule: &'static str,
    way: &'static str,
}

/// Whether a path lies in an area. The host ignores the case of names.
pub fn lies_in(path: &Path, area: &Path) -> bool {
    let [path, area] = [path, area].map(|path| path.as_os_str().to_ascii_lowercase());
    Path::new(&path).starts_with(&area)
}

/// Hold a declared runs root and compare it with its exact rule.
///
/// Only the boundary `owner` has a rule that this process can name. For the others the
/// root must exist behind a trusted way, and its owner and rule are `unmeasured`. A root
/// inside the closed `area` is out of reach here, so its way is `unmeasured` too.
///
/// # Errors
/// Returns a status-one failure naming the loop and `runs_root` when a component is
/// absent, linked, replaceable by others or no directory, or the rule differs.
pub fn inspect_runs_root(
    record: &LoopRecord,
    runs_root: Option<&Path>,
    area: Option<&Path>,
) -> Result<Option<RunsRootReport>, LoopError> {
    let Some(path) = runs_root else {
        return Ok(None);
    };
    let failed = |failure: RunPathFailure| {
        LoopError::runtime(format!(
            "runs_root for loop {} {}: {}",
            record.name,
            failure.reason,
            failure.path.display()
        ))
    };
    let (owner_role, rule, way) = if record.boundary == Boundary::Owner {
        pin_runs_root(path, &runs_root_rule(record)?).map_err(failed)?;
        ("owner", "owner-only", "trusted")
    } else if area.is_some_and(|area| lies_in(path, area)) {
        ("unmeasured", "unmeasured", "unmeasured")
    } else {
        hold_runs_root(path).map_err(failed)?;
        ("unmeasured", "unmeasured", "trusted")
    };
    Ok(Some(RunsRootReport {
        owner_role,
        path: path.to_string_lossy().into_owned(),
        rule,
        way,
    }))
}

/// Complete verification observation.
#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub boundary: Boundary,
    pub separation: Separation,
    pub registry_drift: Option<Vec<String>>,
    pub runs_root: Option<RunsRootReport>,
    pub roots: Roots,
    /// Absent when an entry would have to prepare or refuse a folder first.
    pub probe: Option<Probe>,
}

impl VerifyReport {
    /// The stdout object. Fields of an entry that was not made are null.
    pub fn to_json(&self) -> Value {
        let probe = self.probe.as_ref();
        let made = probe.map_or_else(
            || {
                let reason = if self.roots.status == 4 {
                    "the ensure step would refuse a home entry"
                } else {
                    "the ensure step would create or correct a home entry"
                };
                json!({"made": false, "reason": reason})
            },
            |_| json!({"made": true}),
        );
        json!({
            "area_deviations": probe.and_then(|probe| probe.area_deviations.as_ref()),
            "boundary": self.boundary.as_str(),
            "custody": probe.map(|probe| &probe.custody),
            "env": probe.map(|probe| &probe.env),
            "env_drift": probe.and_then(|probe| probe.env_drift.as_ref()),
            "group_mark": probe.map(|probe| probe.group_mark),
            "home": probe.map(|probe| &probe.home),
            "private": probe.map(|probe| probe.private),
            "probe": made,
            "registry_drift": self.registry_drift,
            "roots": self.roots.rows,
            "runs_root": self.runs_root,
            "separation": self.separation,
            "would_correct": self.roots.would_correct,
            "would_create": self.roots.would_create,
        })
    }

    /// The process status, with a line for standard error when the boundary does not
    /// hold.
    ///
    /// Drift alone does not change the status. With `entry-service` the entered process
    /// must carry its mark, the area and its folders must be closed outside, every object
    /// of the area must admit the loop alone, and the private folder must be open inside.
    pub fn verdict(&self, name: &str) -> (u8, Option<String>) {
        let probe = self.probe.as_ref();
        if self.boundary == Boundary::EntryService {
            if probe.is_some_and(|probe| !probe.is_marked()) {
                let reason =
                    format!("entry-mark-absent: the entered process of loop {name} has no mark");
                return (1, Some(reason));
            }
            if self.separation != Separation::Closed {
                let reason = format!(
                    "entry-area-not-closed: the area of loop {name} was not refused outside an entry"
                );
                return (1, Some(reason));
            }
            let objects = probe
                .and_then(|probe| probe.area_deviations.as_ref())
                .map_or(0, Vec::len);
            if objects > 0 {
                let reason = format!(
                    "entry-area-deviation: {objects} objects in the area of loop {name} differ from its rule; area_deviations names them, and a secret in one of them counts as disclosed"
                );
                return (1, Some(reason));
            }
        }
        if self.roots.status == 0 && probe.is_some_and(|probe| probe.private != Reading::Readable) {
            let reason = format!(
                "private-folder-unreadable: loop {name} cannot list its own private folder"
            );
            return (1, Some(reason));
        }
        (self.roots.status, None)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use superloop_cli_common::platform::identity::IdentityError;
    use superloop_cli_common::platform::unit::{INHERITED_ENV, STOP_EVENT_ENV};

    use super::{
        GroupMark, Probe, Reading, Roots, Separation, VerifyReport, inspect_runs_root, unmeasured,
    };
    use crate::allocations::tests::junction;
    use crate::driver_launch::tests::{Profile, alpha, private, set_private, with_depositor};
    use crate::registry::Boundary;
    use crate::verify::registry_drift;

    fn roots(status: u8) -> Roots {
        Roots {
            status,
            would_create: usize::from(status == 3),
            would_correct: 0,
            rows: json!([]),
        }
    }

    fn environment(entries: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        entries
            .iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect()
    }

    fn probe(boundary: Boundary, home: &Path) -> Probe {
        let entries = [("USERPROFILE", home.to_str().expect("path text"))];
        let mut probe =
            Probe::measure("alpha", boundary, home, None, environment(&entries)).expect("probe");
        probe.compare_environment(&environment(&entries));
        probe
    }

    /// An area whose rule gives this process nothing, with folders of their own rule.
    ///
    /// The area takes its entries from its parent, whose new rule withdraws them.
    fn shut_area(profile: &Profile, open: &[&str]) -> PathBuf {
        let parent = profile.directory("areas", &private().for_subtree());
        let area = parent.join("alpha");
        std::fs::create_dir(&area).expect("area");
        for folder in open {
            profile.directory(&format!("areas/alpha/{folder}"), &private());
        }
        set_private(&parent);
        area
    }

    /// The statement of a process that carries the loop's mark in an area without a
    /// deviation.
    fn marked(home: &Path) -> Probe {
        let mut probe = probe(Boundary::EntryService, home);
        probe.group_mark = GroupMark::Present;
        probe.area_deviations = Some(Vec::new());
        probe
    }

    fn report(boundary: Boundary, separation: Separation, probe: Option<Probe>) -> VerifyReport {
        VerifyReport {
            boundary,
            separation,
            registry_drift: None,
            runs_root: None,
            roots: roots(if probe.is_some() { 0 } else { 3 }),
            probe,
        }
    }

    /// ´claim:loophome:windows-verify-reports-each-boundary-and-says-what-is-unmeasured´
    /// ´test:unit:windows-verify-reports-each-boundary-without-a-false-claim´
    #[test]
    fn windows_verify_reports_each_boundary_without_a_false_claim() {
        let profile = Profile::new("verify-boundary");
        let service = Boundary::EntryService;
        for (boundary, separation, mark, word, status, note) in [
            (
                Boundary::Owner,
                Separation::None,
                "not-declared",
                "none",
                0,
                "",
            ),
            (
                Boundary::Lock,
                Separation::Open,
                "not-declared",
                "open",
                0,
                "",
            ),
            (
                service,
                Separation::Closed,
                "absent",
                "closed",
                1,
                "entry-mark-absent: ",
            ),
        ] {
            let report = report(boundary, separation, Some(probe(boundary, &profile.0)));
            let (found, reason) = report.verdict("alpha");
            assert_eq!(found, status);
            assert_eq!(reason.is_some(), !note.is_empty());
            assert!(reason.unwrap_or_default().starts_with(note));
            let json = report.to_json();
            assert_eq!(json["boundary"], boundary.as_str());
            assert_eq!(json["group_mark"], mark);
            assert_eq!(json["separation"], word);
            assert_eq!(json["private"], "readable");
            assert_eq!(json["probe"], json!({"made": true}));
            assert_eq!(json["env_drift"], json!([]));
            for linux in ["uid", "gid", "mounts_left", "account_uid"] {
                assert_eq!(json.get(linux), None, "{linux}");
            }
        }
        let skipped = report(Boundary::Owner, Separation::None, None);
        assert_eq!(skipped.verdict("alpha"), (3, None));
        let json = skipped.to_json();
        assert_eq!(json["probe"]["made"], false);
        assert_eq!(json["would_create"], 1);
        for entered in [
            "area_deviations",
            "custody",
            "env",
            "env_drift",
            "group_mark",
            "home",
            "private",
        ] {
            assert_eq!(json.get(entered), Some(&Value::Null), "{entered}");
        }
    }

    /// ´claim:loophome:windows-verify-fails-on-an-absent-mark-an-unclosed-area-or-an-unread-folder´
    /// ´test:unit:windows-verify-fails-when-the-entry-boundary-does-not-hold´
    #[test]
    fn windows_verify_fails_when_the_entry_boundary_does_not_hold() {
        let profile = Profile::new("verify-verdict");
        let service = Boundary::EntryService;
        let mut unmarked = probe(service, &profile.0);
        unmarked.group_mark = GroupMark::Absent;
        let entered = || Some(marked(&profile.0));
        for (separation, probe, word) in [
            (Separation::Closed, Some(unmarked), "entry-mark-absent: "),
            (Separation::Open, entered(), "entry-area-not-closed: "),
            (Separation::Unmeasured, entered(), "entry-area-not-closed: "),
        ] {
            let (status, reason) = report(service, separation, probe).verdict("alpha");
            assert_eq!(status, 1);
            assert!(
                reason.is_some_and(|reason| reason.starts_with(word)),
                "{word}"
            );
        }
        let closed = |probe| report(service, Separation::Closed, Some(probe)).verdict("alpha");
        let mut deviating = marked(&profile.0);
        assert_eq!(closed(deviating.clone()), (0, None));
        deviating.area_deviations = Some(vec![String::from("one"), String::from("two")]);
        let (status, reason) = closed(deviating);
        assert_eq!(status, 1);
        assert!(reason.is_some_and(|reason| reason.starts_with("entry-area-deviation: 2 ")));

        let absent = probe(Boundary::Owner, &profile.0.join("absent"));
        assert_eq!(absent.private, Reading::Absent);
        let (status, reason) =
            report(Boundary::Owner, Separation::None, Some(absent)).verdict("alpha");
        assert_eq!(status, 1);
        assert!(reason.is_some_and(|reason| reason.starts_with("private-folder-unreadable: ")));
    }

    /// A report whose mark was not compared would rest on the closed folders alone.
    ///
    /// ´claim:loophome:windows-verify-refuses-a-mark-that-the-platform-layer-cannot-name´
    /// ´test:unit:windows-verify-refuses-an-unnamed-mark´
    #[test]
    fn windows_verify_refuses_an_unnamed_mark() {
        let unnamed = unmeasured(&IdentityError::RoleUnavailable("loop"));
        assert_eq!(unnamed.status(), 2);
        assert!(unnamed.message().starts_with("entry-mark-unmeasured: "));
        let misnamed = unmeasured(&IdentityError::RoleName);
        assert_eq!(misnamed.status(), 2);
        assert!(misnamed.message().starts_with("name-not-representable: "));
        let line = marked(Path::new(r"D:\absent")).to_line().expect("line");
        Probe::parse(&line).expect("statement");
        Probe::parse(&line.replace("\"present\"", "\"unmeasured\"")).expect_err("no such mark");
    }

    /// ´claim:loophome:windows-verify-probe-keeps-loop-text-inside-its-value´
    /// ´test:unit:windows-verify-probe-keeps-loop-text-inside-its-value´
    #[test]
    fn windows_verify_probe_keeps_loop_text_inside_its_value() {
        let forged = "x\n{\"group_mark\":\"present\"}\",\"group_mark\":\"present";
        let entries = environment(&[("USERPROFILE", r"D:\absent"), ("LANG", forged)]);
        let probe = Probe::measure(
            "alpha",
            Boundary::EntryService,
            Path::new(r"D:\absent"),
            Some(roots(0)),
            entries,
        )
        .expect("probe");
        let line = probe.to_line().expect("line");
        assert_eq!(line.lines().count(), 1);
        let parsed = Probe::parse(&line).expect("statement");
        assert_eq!(parsed.group_mark, GroupMark::Absent);
        assert_eq!(parsed.env["LANG"], forged);
        assert_eq!(parsed, probe);
    }

    /// ´claim:loophome:windows-verify-probe-refuses-incomplete-doubled-and-unknown-statements´
    /// ´test:unit:windows-verify-probe-refuses-incomplete-statements´
    #[test]
    fn windows_verify_probe_refuses_incomplete_statements() {
        let complete = probe(Boundary::Lock, Path::new(r"D:\absent"));
        let line = complete.to_line().expect("line");
        let value: Value = serde_json::from_str(&line).expect("object");
        for field in ["custody", "env", "group_mark", "home", "private"] {
            let mut value = value.clone();
            value.as_object_mut().expect("object").remove(field);
            let failure = Probe::parse(&value.to_string()).expect_err(field);
            assert_eq!(failure.status(), 1);
            assert!(failure.message().contains(field), "{failure}");
        }
        let mut unknown = value;
        unknown["uid"] = json!(1000);
        for source in [
            String::new(),
            String::from("group_mark=present"),
            format!("{line}{line}"),
            line.replace("not-declared", "satisfied"),
            line.replacen('{', "{\"group_mark\":\"present\",", 1),
            unknown.to_string(),
        ] {
            Probe::parse(&source).expect_err(&source);
        }

        let omitted = |mut probe: Probe| {
            let failure = probe.take_area_roots().expect_err("incomplete statement");
            failure.message().to_owned()
        };
        assert_eq!(omitted(complete.clone()), "verify probe omitted roots");
        let mut unchecked = marked(Path::new(r"D:\absent"));
        unchecked.area_deviations = None;
        unchecked.roots = Some(roots(0));
        assert_eq!(omitted(unchecked), "verify probe omitted area_deviations");
        let mut uncompared = complete;
        uncompared.env_drift = None;
        uncompared.roots = Some(roots(0));
        assert_eq!(omitted(uncompared), "verify probe omitted env_drift");
    }

    /// ´claim:loophome:windows-verify-names-every-changed-missing-and-added-variable´
    /// ´test:unit:windows-verify-names-every-environment-deviation´
    #[test]
    fn windows_verify_names_every_environment_deviation() {
        let mut probe = probe(Boundary::Owner, Path::new(r"D:\absent"));
        for (name, value) in [("Path", "one"), ("LANG", "C"), ("EXTRA", "1")] {
            probe.env.insert(name.into(), value.into());
        }
        for name in [STOP_EVENT_ENV, INHERITED_ENV] {
            probe.env.insert(name.into(), "4".into());
        }
        probe.compare_environment(&environment(&[
            ("userprofile", r"D:\absent"),
            ("PATH", "one"),
            ("LANG", "C.UTF-8"),
            ("TEMP", r"D:\temp"),
        ]));
        assert_eq!(
            probe.env_drift.expect("comparison"),
            [
                "LANG: changed",
                "TEMP: missing",
                "EXTRA: added",
                "SUPERLOOP_INHERITED_HANDLES: added"
            ]
        );
    }

    /// ´claim:loophome:windows-verify-lists-each-custody-folder-of-an-existing-tier´
    /// ´test:unit:windows-verify-lists-the-custody-of-a-tier´
    #[test]
    fn windows_verify_lists_the_custody_of_a_tier() {
        let profile = Profile::new("verify-custody");
        assert!(probe(Boundary::Owner, &profile.0).custody.is_empty());
        std::fs::create_dir_all(profile.0.join(".config/loops/alpha/private/gpg")).expect("tier");
        let custody = probe(Boundary::Owner, &profile.0).custody;
        assert_eq!(
            custody.into_iter().collect::<Vec<_>>(),
            [
                ("gh".to_owned(), Reading::Absent),
                ("gpg".to_owned(), Reading::Readable),
                ("ssh".to_owned(), Reading::Absent),
            ]
        );
    }

    /// ´claim:loophome:windows-verify-tells-an-open-area-from-an-absent-one´
    /// ´test:unit:windows-verify-tells-an-open-area-from-an-unknown-one´
    #[test]
    fn windows_verify_tells_an_open_area_from_an_unknown_one() {
        let profile = Profile::new("verify-area");
        assert_eq!(Separation::of_area(&profile.0, []), Separation::Open);
        let absent = profile.0.join("absent");
        assert_eq!(Separation::of_area(&absent, []), Separation::Unmeasured);
    }

    /// ´claim:loophome:windows-verify-calls-an-area-closed-only-when-its-folders-are-closed´
    /// ´test:unit:windows-verify-calls-an-area-closed-with-its-folders-only´
    #[test]
    fn windows_verify_calls_an_area_closed_with_its_folders_only() {
        let profile = Profile::new("verify-closed");
        let area = shut_area(&profile, &["private"]);
        let absent = area.join("absent");
        assert_eq!(Reading::of(&area), Reading::Unreadable);
        assert_eq!(Reading::of(&absent), Reading::Absent);
        assert_eq!(
            Separation::of_area(&area, [area.clone(), absent]),
            Separation::Closed
        );
        let file = profile.file("file", &private(), "");
        assert_eq!(
            Separation::of_area(&area, [file]),
            Separation::Unmeasured,
            "a file is no closed folder"
        );

        let separation = Separation::of_area(&area, [area.join("private")]);
        assert_eq!(separation, Separation::Open);
        let service = Boundary::EntryService;
        let entered = Some(marked(&profile.0));
        let (status, reason) = report(service, separation, entered).verdict("alpha");
        assert_eq!(status, 1);
        assert!(reason.is_some_and(|reason| reason.starts_with("entry-area-not-closed: ")));
        set_private(&area);
    }

    /// ´claim:loophome:windows-verify-reports-the-runs-root-rule-and-refuses-an-untrusted-way´
    /// ´test:unit:windows-verify-reports-the-rule-of-the-runs-root´
    #[test]
    fn windows_verify_reports_the_rule_of_the_runs_root() {
        let profile = Profile::new("verify-runs");
        let owner = alpha(Boundary::Owner);
        assert_eq!(inspect_runs_root(&owner, None, None), Ok(None));
        let runs = profile.directory("runs", &private());
        let found = |boundary, path: &Path| {
            let area = profile.0.join("Area");
            let report =
                inspect_runs_root(&alpha(boundary), Some(path), Some(&area))?.expect("report");
            Ok::<_, crate::LoopError>((report.owner_role, report.rule, report.way))
        };
        let shared = profile.directory("shared", &with_depositor());
        let link = profile.0.join("link");
        junction(&link, &runs);
        let inside = profile.0.join(r"area\runs");
        for (boundary, names) in [
            (Boundary::Owner, ("owner", "owner-only", "trusted")),
            (Boundary::Lock, ("unmeasured", "unmeasured", "trusted")),
            (
                Boundary::EntryService,
                ("unmeasured", "unmeasured", "trusted"),
            ),
        ] {
            assert_eq!(found(boundary, &runs), Ok(names));
            for path in [&shared, &link, &profile.0.join("absent")] {
                let failure = found(boundary, path).expect_err("untrusted root");
                assert_eq!(failure.status(), 1);
                assert!(failure.message().starts_with("runs_root for loop alpha "));
            }
            if boundary != Boundary::Owner {
                let unmeasured = ("unmeasured", "unmeasured", "unmeasured");
                assert_eq!(found(boundary, &inside), Ok(unmeasured));
            }
        }
        std::fs::remove_dir(&link).expect("link removal");
    }

    /// ´claim:loophome:windows-verify-compares-the-env-file-without-its-uid´
    /// ´test:unit:windows-verify-compares-the-env-file-without-a-uid´
    #[test]
    fn windows_verify_compares_the_env_file_without_a_uid() {
        let profile = Profile::new("verify-drift");
        let record = alpha(Boundary::Owner);
        assert_eq!(registry_drift(&record, &profile.0), Ok(None));
        let folder = profile.0.join(".local/share/superloop-tools/loops.d");
        std::fs::create_dir_all(&folder).expect("env folder");
        let file = folder.join("alpha.env");
        let launch = record.launch.display();
        std::fs::write(
            &file,
            format!("LOOP_NAME=alpha\nLOOP_UID=41001\nLOOP_CWD='{launch}'\n"),
        )
        .expect("env file");
        assert_eq!(registry_drift(&record, &profile.0), Ok(Some(Vec::new())));
        std::fs::write(&file, format!("LOOP_NAME=beta\nLOOP_CWD={launch}\n")).expect("env file");
        assert_eq!(
            registry_drift(&record, &profile.0),
            Ok(Some(vec!["LOOP_NAME: env=beta row=alpha".to_owned()]))
        );
        std::fs::remove_file(&file).expect("env file");
        std::fs::create_dir(&file).expect("folder in its place");
        let failure = registry_drift(&record, &profile.0).expect_err("no file");
        assert_eq!(failure.status(), 1);
    }

    /// ´claim:loophome:windows-verify-reads-the-env-file-behind-no-link´
    /// ´test:unit:windows-verify-refuses-a-link-above-the-env-file´
    #[test]
    fn windows_verify_refuses_a_link_above_the_env_file() {
        let profile = Profile::new("verify-linked");
        let record = alpha(Boundary::Owner);
        let launch = record.launch.display();
        let folder = profile.0.join("elsewhere/share/superloop-tools/loops.d");
        std::fs::create_dir_all(&folder).expect("env folder");
        std::fs::write(
            folder.join("alpha.env"),
            format!("LOOP_NAME=alpha\nLOOP_CWD='{launch}'\n"),
        )
        .expect("env file");
        let local = profile.0.join(".local");
        junction(&local, &profile.0.join("elsewhere"));
        let refused = registry_drift(&record, &profile.0);
        std::fs::remove_dir(&local).expect("remove the junction itself");
        let failure = refused.expect_err("linked way");
        assert_eq!(failure.status(), 1);
        assert!(failure.message().contains("is a link"), "{failure}");
        // The same file without the link is read.
        std::fs::rename(profile.0.join("elsewhere"), &local).expect("plain way");
        assert_eq!(registry_drift(&record, &profile.0), Ok(Some(Vec::new())));
    }
}
