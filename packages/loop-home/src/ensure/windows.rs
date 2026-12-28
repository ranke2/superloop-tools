//! Held creation and checking of the standard loop roots under named access rules.
//!
//! A row keeps the path and the ensure class of the Unix table. A named rule takes
//! the place of owner, mode and access-control list. Every directory is opened
//! through its held parent, so a link or another redirection is refused.
//!
//! With the boundary `owner` a loop has the owner's own identity: every rule falls
//! together with the owner's alone, and reports name the declared rule beside the
//! one that is in force. With the boundary `entry-service` the loop's private
//! directories must not belong to the owner, who could otherwise change their rule.
//! Only the entry service can make such a directory, so both steps refuse. They also
//! refuse the boundary `lock`, whose rules the entry program sets at every entry.
//!
//! A rule covers one directory and what is created below it later. Correcting a
//! directory leaves the rules of its present content as they are, and that content
//! stays reachable by path to whomever its own rules allow. A directory whose rule
//! includes its content is therefore corrected only while it holds nothing but
//! declared rows, which are compared themselves; other content refuses.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use superloop_cli_common::platform::access::{
    AccessError, AccessPolicy, apply, create_dir_with, verify_exact,
    verify_only_trusted_can_replace,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Strength, owner_and_host, require_strength,
};

use crate::LoopError;
use crate::registry::{Boundary, hold_trusted_directory, validate_name};
use crate::runner::identity_reason;
use crate::verify::push_json_string;

/// The declared rule of a standard root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootRule {
    /// Unix mode 0711: the owner's, traversed by the loop.
    OwnerTraversed,
    /// Unix mode 0700: the owner's alone.
    Owner,
    /// Unix mode 0700 with a search entry: the owner's, traversed by this loop alone.
    LaneAncestor,
    /// Unix mode 0700 of the loop: the loop's alone, content included.
    Loop,
    /// Unix mode 0750 of the loop: the loop's, read by the owner, content included.
    LoopShared,
    /// Unix mode 02750: the owner's, read by the loop, content included.
    Policy,
}

impl RootRule {
    const fn declared(self) -> &'static str {
        match self {
            Self::OwnerTraversed => "owner-traversed",
            Self::Owner => "owner-private",
            Self::LaneAncestor => "lane-ancestor",
            Self::Loop => "loop-private",
            Self::LoopShared => "loop-shared",
            Self::Policy => "loop-policy",
        }
    }

    /// Whether the rule passes to what is created below the directory later.
    const fn covers_content(self) -> bool {
        matches!(self, Self::Loop | Self::LoopShared | Self::Policy)
    }

    /// The rule in force where the loop has the owner's identity.
    fn policy(self, owner: &Principal) -> AccessPolicy {
        owner_policy(owner, self.covers_content())
    }
}

fn owner_policy(owner: &Principal, covers_content: bool) -> AccessPolicy {
    let policy = AccessPolicy::owner_only(owner.clone());
    if covers_content {
        policy.for_subtree()
    } else {
        policy
    }
}

const fn policy_name(covers_content: bool) -> &'static str {
    if covers_content {
        "owner-only-tree"
    } else {
        "owner-only"
    }
}

/// How the ensure step treats an absent row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnsureClass {
    /// Create an absent row and check an existing row.
    Created,
    /// Require the class root, but never create or change it.
    Checked,
    /// Check and correct when present, but never create it.
    WhenPresent,
    /// Create an absent child only when its optional parent already exists.
    CreatedWhenParentPresent,
}

/// One row of the estate layout's loop roots table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandardRoot {
    /// Absolute path derived from the caller's home and loop name.
    pub path: PathBuf,
    /// Declared rule. A checked class root only needs the owner and no foreign replacer.
    pub rule: RootRule,
    /// Creation and checking policy.
    pub ensure: EnsureClass,
}

impl StandardRoot {
    /// The declared rule beside the one in force, as one word for reports.
    fn rule_name(&self) -> String {
        if self.ensure == EnsureClass::Checked {
            return String::from("trusted-replacers");
        }
        format!(
            "{}={}",
            self.rule.declared(),
            policy_name(self.rule.covers_content())
        )
    }
}

/// Number of rows created and corrected by one step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnsureCounts {
    /// Rows made by this invocation.
    pub created: usize,
    /// Existing rows whose rule was corrected.
    pub corrected: usize,
}

/// A named path and the reason the step refused it.
#[derive(Debug, PartialEq, Eq)]
pub struct EnsureFailure {
    /// The path refused.
    pub path: PathBuf,
    /// What was found or which operating-system operation failed.
    pub reason: String,
}

impl fmt::Display for EnsureFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ensure refused: {}: {}",
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for EnsureFailure {}

fn refused(path: &Path, reason: impl fmt::Display) -> EnsureFailure {
    EnsureFailure {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    }
}

/// The identities that the rules of one loop's roots name.
///
/// A value exists only where this process can set those rules, so every step that
/// takes one has passed the boundary.
#[derive(Clone, Debug)]
pub struct RootIdentity {
    owner: Principal,
    /// The owner, `SYSTEM` and administrators, in this order.
    trusted: [Principal; 3],
}

impl RootIdentity {
    /// Establish the identities for a loop's declared boundary.
    ///
    /// # Errors
    /// Refuses `entry-service`, whose directories the entry service has to make,
    /// `lock`, whose rules the entry program sets, and a process that is confined to a
    /// container.
    pub fn admit(command: &str, boundary: Boundary) -> Result<Self, LoopError> {
        let refusal = |error: IdentityError| LoopError::refusal(identity_reason(command, &error));
        let required = match boundary {
            Boundary::Owner | Boundary::Lock => Strength::Owner,
            Boundary::EntryService => Strength::Entry,
        };
        require_strength(command, &[required]).map_err(refusal)?;
        let provisioner = match boundary {
            Boundary::Owner => None,
            Boundary::Lock => Some("entry-program-provisioning"),
            Boundary::EntryService => Some("entry-service-provisioning"),
        };
        if let Some(property) = provisioner {
            return Err(LoopError::host_unsupported(command, property));
        }
        let trusted = owner_and_host().map_err(refusal)?;
        Ok(Self {
            owner: trusted[0].clone(),
            trusted,
        })
    }

    pub(crate) const fn trusted(&self) -> &[Principal; 3] {
        &self.trusted
    }

    /// The report's word for an owner. Reports carry no identifier.
    fn role(&self, principal: &Principal) -> &'static str {
        let [_, system, administrators] = &self.trusted;
        if *principal == self.owner {
            "owner"
        } else if principal == system {
            "system"
        } else if principal == administrators {
            "administrators"
        } else {
            "other"
        }
    }
}

/// Derive the table rows in table order; absent custody rows remain optional.
///
/// The Unix table also holds `private/.config/custody` and `private/.ssh`. They are
/// mount targets there; here the entry names the custody directories themselves.
#[must_use]
pub fn standard_roots(caller_home: &Path, name: &str) -> Vec<StandardRoot> {
    use EnsureClass::{Checked, Created, CreatedWhenParentPresent, WhenPresent};
    use RootRule::{LaneAncestor, Loop, LoopShared, Owner, OwnerTraversed, Policy};

    let var = caller_home.join(".var");
    let cache = caller_home.join(".cache");
    let durable = var.join("loops");
    let loop_home = durable.join(name);
    let private = loop_home.join("private");
    let custody = caller_home.join(".config/loops");
    let custody_home = custody.join(name);
    let cache_partition = cache.join("loops");
    let loop_cache = cache_partition.join(name);
    [
        (var, OwnerTraversed, Checked),
        (cache, OwnerTraversed, Checked),
        (durable, OwnerTraversed, Created),
        (loop_home.clone(), OwnerTraversed, Created),
        (private.clone(), Loop, Created),
        (private.join(".run"), Loop, Created),
        (private.join(".config"), Loop, Created),
        (private.join(".local"), Loop, Created),
        (private.join(".local/bin"), Loop, Created),
        (private.join(".local/share"), Loop, Created),
        (private.join(".local/state"), Loop, Created),
        (loop_home.join("shared"), LoopShared, Created),
        (loop_home.join("src"), Loop, Created),
        (loop_home.join("direct"), Loop, Created),
        (loop_home.join("policy"), Policy, Created),
        (loop_home.join("runs"), OwnerTraversed, Created),
        (loop_home.join("waits"), Owner, Created),
        (custody, Owner, Created),
        (custody_home.clone(), Owner, Created),
        (custody_home.join("lanes"), Owner, Created),
        (custody_home.join("lanes/keys"), Owner, Created),
        (custody_home.join("private"), Loop, WhenPresent),
        (custody_home.join("private/ssh"), Loop, WhenPresent),
        (custody_home.join("private/gpg"), Loop, WhenPresent),
        (
            custody_home.join("private/gh"),
            Loop,
            CreatedWhenParentPresent,
        ),
        (cache_partition, OwnerTraversed, Created),
        (loop_cache.clone(), OwnerTraversed, Created),
        (loop_cache.join("cache"), Loop, Created),
        (loop_cache.join("tmp"), OwnerTraversed, Created),
        (loop_cache.join("tmp/files"), Loop, Created),
        (loop_cache.join("tmp/lanes"), LaneAncestor, Created),
        (loop_cache.join("tmp/session"), Owner, Created),
    ]
    .into_iter()
    .map(|(path, rule, ensure)| StandardRoot {
        // Reports show one separator throughout.
        path: path.components().collect(),
        rule,
        ensure,
    })
    .collect()
}

/// The only names that a shared cache junction may hold.
fn junction_names(row: &StandardRoot) -> Option<&'static [&'static str]> {
    let parent = row.path.parent()?;
    if parent.ends_with(".cache/loops") {
        Some(&["cache", "tmp"])
    } else if row.path.file_name() == Some(OsStr::new("tmp"))
        && parent
            .parent()
            .is_some_and(|path| path.ends_with(".cache/loops"))
    {
        Some(&["files", "lanes", "session"])
    } else {
        None
    }
}

fn is_loop_home(row: &StandardRoot) -> bool {
    row.path
        .parent()
        .is_some_and(|parent| parent.ends_with(".var/loops"))
}

/// Name what a junction or a loop home must not hold.
fn unexpected_content(dir: &Dir, row: &StandardRoot) -> Result<Option<String>, DirError> {
    if let Some(allowed) = junction_names(row) {
        return Ok(dir
            .read_dir()?
            .iter()
            .find(|entry| {
                !allowed
                    .iter()
                    .any(|name| entry.name.eq_ignore_ascii_case(name))
            })
            .map(|entry| format!("unexpected junction child {}", entry.name.display())));
    }
    if is_loop_home(row) {
        let entries = dir.read_dir()?;
        let prepared = entries
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case("private"));
        if !entries.is_empty() && !prepared {
            return Ok(Some(String::from("holds entries without private/")));
        }
    }
    Ok(None)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RootAction {
    Nothing,
    Create,
    Correct,
    Refuse(String),
    Unseen(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RootObservation {
    pub path: PathBuf,
    pub kind: &'static str,
    pub owner_role: Option<&'static str>,
    /// Name of the rule found, `unrecognized` for one that no row uses.
    pub rule: Option<&'static str>,
    /// Name of the rule that the row requires.
    pub required: String,
    pub action: RootAction,
}

impl RootObservation {
    fn unmeasured(row: &StandardRoot, kind: &'static str, action: RootAction) -> Self {
        Self {
            path: row.path.clone(),
            kind,
            owner_role: None,
            rule: None,
            required: row.rule_name(),
            action,
        }
    }

    fn unopened(row: &StandardRoot, error: &DirError) -> Self {
        let (kind, action) = match error {
            DirError::NotFound => (
                "missing",
                match row.ensure {
                    EnsureClass::Created | EnsureClass::CreatedWhenParentPresent => {
                        RootAction::Create
                    }
                    EnsureClass::WhenPresent => RootAction::Nothing,
                    EnsureClass::Checked => RootAction::Refuse(error.to_string()),
                },
            ),
            DirError::LinkRefused(_) => ("link", RootAction::Refuse(error.to_string())),
            DirError::KindMismatch => ("file", RootAction::Refuse(String::from("not a directory"))),
            _ => ("unseen", RootAction::Unseen(error.to_string())),
        };
        Self::unmeasured(row, kind, action)
    }

    /// A row whose parent directory is not held.
    fn without_parent(row: &StandardRoot, parent: &Path, seen: &[Self]) -> Self {
        let parent_missing = seen.iter().any(|other| {
            other.path == parent
                && other.kind == "missing"
                && matches!(other.action, RootAction::Create | RootAction::Nothing)
        });
        if !parent_missing {
            let reason = format!("parent {} cannot be inspected", parent.display());
            Self::unmeasured(row, "unseen", RootAction::Unseen(reason))
        } else if row.ensure == EnsureClass::CreatedWhenParentPresent {
            Self::unmeasured(row, "missing", RootAction::Nothing)
        } else {
            Self::unopened(row, &DirError::NotFound)
        }
    }

    fn failure(&self) -> Option<EnsureFailure> {
        match &self.action {
            RootAction::Refuse(reason) | RootAction::Unseen(reason) => {
                Some(refused(&self.path, reason))
            }
            _ => None,
        }
    }
}

/// Compare a held directory with its row.
fn examine(
    dir: &Dir,
    row: &StandardRoot,
    identity: &RootIdentity,
) -> Result<RootObservation, AccessError> {
    let owner_role = identity.role(&Principal::owner_of(dir.as_handle())?);
    let mut rule = "unrecognized";
    for covers_content in [false, true] {
        match verify_exact(
            dir.as_handle(),
            &owner_policy(&identity.owner, covers_content),
        ) {
            Ok(()) => rule = policy_name(covers_content),
            Err(AccessError::Mismatch { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    let action = if owner_role != "owner" {
        RootAction::Refuse(format!("owner role {owner_role}, expected owner"))
    } else if row.ensure == EnsureClass::Checked {
        match verify_only_trusted_can_replace(dir.as_handle(), &identity.trusted) {
            Ok(()) => RootAction::Nothing,
            Err(error) => RootAction::Refuse(error.to_string()),
        }
    } else if let Some(reason) = unexpected_content(dir, row)? {
        RootAction::Refuse(reason)
    } else if rule == policy_name(row.rule.covers_content()) {
        RootAction::Nothing
    } else {
        RootAction::Correct
    };
    Ok(RootObservation {
        owner_role: Some(owner_role),
        rule: Some(rule),
        ..RootObservation::unmeasured(row, "directory", action)
    })
}

/// Name content that a correction of its directory would leave under another rule.
fn uncovered_content(
    dir: &Dir,
    row: &StandardRoot,
    rows: &[StandardRoot],
) -> Result<Option<String>, DirError> {
    let declared = |name: &OsStr| {
        rows.iter().any(|other| {
            other.path.parent() == Some(row.path.as_path())
                && final_name(other).as_os_str().eq_ignore_ascii_case(name)
        })
    };
    Ok(dir
        .read_dir()?
        .iter()
        .find(|entry| !declared(&entry.name))
        .map(|entry| {
            format!(
                "content {} would keep its own rule: empty the directory, prepare it again and copy the content back",
                entry.name.display()
            )
        }))
}

/// Open one row of the table beneath its held parent and compare it.
fn observe(
    parent: &Dir,
    row: &StandardRoot,
    rows: &[StandardRoot],
    identity: &RootIdentity,
) -> (RootObservation, Option<Dir>) {
    let access = if junction_names(row).is_some() || is_loop_home(row) || row.rule.covers_content()
    {
        Access::Read
    } else {
        Access::Traverse
    };
    match parent.open_dir(final_name(row), access) {
        Ok(dir) => {
            let mut observation = examine(&dir, row, identity).unwrap_or_else(|error| {
                RootObservation::unmeasured(row, "directory", RootAction::Refuse(error.to_string()))
            });
            if observation.action == RootAction::Correct && row.rule.covers_content() {
                match uncovered_content(&dir, row, rows) {
                    Ok(None) => {}
                    Ok(Some(reason)) => observation.action = RootAction::Refuse(reason),
                    Err(error) => observation.action = RootAction::Unseen(error.to_string()),
                }
            }
            (observation, Some(dir))
        }
        Err(error) => (RootObservation::unopened(row, &error), None),
    }
}

/// The last component. An absent one is empty, which every open refuses.
fn final_name(row: &StandardRoot) -> &Path {
    Path::new(row.path.file_name().unwrap_or_default())
}

/// Require a held standard root to carry its rule.
pub(crate) fn require_root(
    dir: &Dir,
    row: &StandardRoot,
    identity: &RootIdentity,
) -> Result<(), EnsureFailure> {
    let observation = examine(dir, row, identity).map_err(|error| refused(&row.path, error))?;
    if let Some(failure) = observation.failure() {
        return Err(failure);
    }
    if observation.action == RootAction::Correct {
        return Err(refused(
            &row.path,
            format!(
                "rule {}, expected {}",
                observation.rule.unwrap_or("unread"),
                observation.required
            ),
        ));
    }
    Ok(())
}

pub(crate) struct RootInspection {
    pub observations: Vec<RootObservation>,
}

impl RootInspection {
    pub fn status(&self) -> u8 {
        if self.observations.iter().any(|row| row.failure().is_some()) {
            4
        } else if self.would_counts() == EnsureCounts::default() {
            0
        } else {
            3
        }
    }

    pub fn would_counts(&self) -> EnsureCounts {
        let count = |action: &RootAction| {
            self.observations
                .iter()
                .filter(|row| row.action == *action)
                .count()
        };
        EnsureCounts {
            created: count(&RootAction::Create),
            corrected: count(&RootAction::Correct),
        }
    }

    pub fn to_json(&self) -> String {
        let mut output = String::from("[");
        for (index, row) in self.observations.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            let (action, reason) = match &row.action {
                RootAction::Nothing => ("nothing", None),
                RootAction::Create => ("create", None),
                RootAction::Correct => ("correct", None),
                RootAction::Refuse(reason) => ("refuse", Some(reason.as_str())),
                RootAction::Unseen(reason) => ("unseen", Some(reason.as_str())),
            };
            output.push_str("{\"action\":");
            push_json_string(&mut output, action);
            output.push_str(",\"kind\":");
            push_json_string(&mut output, row.kind);
            output.push_str(",\"owner_role\":");
            push_json_optional(&mut output, row.owner_role);
            output.push_str(",\"path\":");
            push_json_string(&mut output, &row.path.to_string_lossy());
            if let Some(reason) = reason {
                output.push_str(",\"reason\":");
                push_json_string(&mut output, reason);
            }
            output.push_str(",\"required\":");
            push_json_string(&mut output, &row.required);
            output.push_str(",\"rule\":");
            push_json_optional(&mut output, row.rule);
            output.push('}');
        }
        output.push(']');
        output
    }
}

fn push_json_optional(output: &mut String, value: Option<&str>) {
    match value {
        Some(value) => push_json_string(output, value),
        None => output.push_str("null"),
    }
}

/// Open and compare every row: the class roots and the caller's `.config` first,
/// then the others in table order. Nothing is created or changed.
fn walk(
    rows: &[StandardRoot],
    identity: &RootIdentity,
) -> Result<(RootInspection, BTreeMap<PathBuf, Dir>), EnsureFailure> {
    let home = rows
        .first()
        .and_then(|row| row.path.parent())
        .ok_or_else(|| refused(Path::new(""), "no class roots"))?;
    let held_home = hold_trusted_directory(home, &identity.trusted)
        .map_err(|(directory, error)| refused(&directory, error))?;
    let mut held = BTreeMap::from([(home.to_path_buf(), held_home)]);
    let config = StandardRoot {
        path: home.join(".config"),
        rule: RootRule::Owner,
        ensure: EnsureClass::Checked,
    };
    let (classes, others): (Vec<_>, Vec<_>) = rows
        .iter()
        .partition(|row| row.ensure == EnsureClass::Checked);
    let mut observations = Vec::with_capacity(rows.len() + 1);
    for row in classes.into_iter().chain([&config]).chain(others) {
        let parent = parent_path(row)?;
        let (observation, dir) = held.get(parent).map_or_else(
            || {
                (
                    RootObservation::without_parent(row, parent, &observations),
                    None,
                )
            },
            |parent| observe(parent, row, rows, identity),
        );
        observations.push(observation);
        held.extend(dir.map(|dir| (row.path.clone(), dir)));
    }
    Ok((RootInspection { observations }, held))
}

fn parent_path(row: &StandardRoot) -> Result<&Path, EnsureFailure> {
    row.path
        .parent()
        .ok_or_else(|| refused(&row.path, "no parent"))
}

/// Inspect declared rows without changing them.
///
/// # Errors
/// Refuses a home that cannot be held or that others can replace.
pub(crate) fn inspect_roots(
    rows: &[StandardRoot],
    identity: &RootIdentity,
) -> Result<RootInspection, EnsureFailure> {
    walk(rows, identity).map(|(inspection, _held)| inspection)
}

/// Open and check all existing rows, then create missing rows and correct rules.
///
/// The first refusal in the order of [`inspect_roots`] ends the step before any
/// change. A new directory carries its rule from its first moment.
///
/// # Errors
///
/// Returns one named refusal when a row or an operating-system operation fails.
pub fn ensure_roots<W: io::Write>(
    rows: &[StandardRoot],
    identity: &RootIdentity,
    report: &mut W,
) -> Result<EnsureCounts, EnsureFailure> {
    let (inspection, mut held) = walk(rows, identity)?;
    if let Some(failure) = inspection
        .observations
        .iter()
        .find_map(RootObservation::failure)
    {
        return Err(failure);
    }
    let mut counts = EnsureCounts::default();
    let mut corrections = Vec::new();
    for row in rows {
        let mut observation = inspection
            .observations
            .iter()
            .find(|seen| seen.path == row.path)
            .cloned()
            .ok_or_else(|| refused(&row.path, "row absent"))?;
        if observation.action == RootAction::Create {
            let parent = held
                .get(parent_path(row)?)
                .ok_or_else(|| refused(&row.path, "parent absent"))?;
            let (dir, existing) = create_row(parent, row, rows, identity)?;
            held.insert(row.path.clone(), dir);
            let Some(existing) = existing else {
                writeln!(report, "created {} {}", row.path.display(), row.rule_name())
                    .map_err(|error| refused(&row.path, error))?;
                counts.created += 1;
                continue;
            };
            observation = existing;
        }
        if observation.action == RootAction::Correct {
            corrections.push((row, observation));
        }
    }
    for (row, observation) in corrections {
        let parent = held
            .get(parent_path(row)?)
            .ok_or_else(|| refused(&row.path, "parent absent"))?;
        // The compared directory is still held and so keeps its name: this opens it again.
        let managed = parent
            .open_dir(final_name(row), Access::Manage)
            .map_err(|error| refused(&row.path, error))?;
        apply(managed.as_handle(), &row.rule.policy(&identity.owner))
            .map_err(|error| refused(&row.path, error))?;
        writeln!(
            report,
            "corrected {} {} {}",
            row.path.display(),
            observation.rule.unwrap_or("unread"),
            row.rule_name()
        )
        .map_err(|error| refused(&row.path, error))?;
        counts.corrected += 1;
    }
    Ok(counts)
}

/// Create a row, or compare the one that another process made since the inspection.
fn create_row(
    parent: &Dir,
    row: &StandardRoot,
    rows: &[StandardRoot],
    identity: &RootIdentity,
) -> Result<(Dir, Option<RootObservation>), EnsureFailure> {
    let policy = row.rule.policy(&identity.owner);
    match create_dir_with(parent, final_name(row).as_os_str(), &policy) {
        Ok(dir) => Ok((dir, None)),
        Err(AccessError::Dir(DirError::AlreadyExists)) => {
            let (observation, dir) = observe(parent, row, rows, identity);
            if let Some(failure) = observation.failure() {
                return Err(failure);
            }
            dir.map(|dir| (dir, Some(observation)))
                .ok_or_else(|| refused(&row.path, "changed while it was prepared"))
        }
        Err(error) => Err(refused(&row.path, error)),
    }
}

/// The validated operands of one private step.
struct Step {
    rows: Vec<StandardRoot>,
    identity: RootIdentity,
    report: PathBuf,
}

impl Step {
    fn parse<I, A>(command: &str, arguments: I) -> Result<Self, LoopError>
    where
        I: IntoIterator<Item = A>,
        A: Into<OsString>,
    {
        let usage = || {
            LoopError::refusal(format!(
                "usage: superloop {command} BOUNDARY NAME HOME REPORT"
            ))
        };
        let arguments = arguments
            .into_iter()
            .map(|value| value.into().into_string())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| usage())?;
        let [boundary, name, home, report] = arguments.as_slice() else {
            return Err(usage());
        };
        let boundary = Boundary::parse(boundary).ok_or_else(usage)?;
        validate_name(name)?;
        if !Path::new(home).is_absolute() || !Path::new(report).is_absolute() {
            return Err(usage());
        }
        Ok(Self {
            rows: standard_roots(Path::new(home), name),
            identity: RootIdentity::admit(command, boundary)?,
            report: PathBuf::from(report),
        })
    }
}

/// Run the private step from `BOUNDARY NAME HOME REPORT`.
///
/// The boundary takes the place of the Unix uid. The report file must exist.
///
/// # Errors
///
/// Writes one usage or named refusal line on failure and returns status 2.
pub fn ensure_roots_entry<I, A, E>(arguments: I, error: &mut E) -> u8
where
    I: IntoIterator<Item = A>,
    A: Into<OsString>,
    E: io::Write,
{
    let started = Instant::now();
    let outcome = Step::parse("ensure-roots", arguments)
        .map_err(|failure| failure.to_string())
        .and_then(|step| {
            let unreported = |failure: io::Error| refused(&step.report, failure).to_string();
            let mut report = OpenOptions::new()
                .append(true)
                .open(&step.report)
                .map_err(unreported)?;
            ensure_roots(&step.rows, &step.identity, &mut report)
                .map_err(|failure| failure.to_string())?;
            writeln!(report, "wall {}", started.elapsed().as_micros()).map_err(unreported)
        });
    match outcome {
        Ok(()) => 0,
        Err(failure) => {
            let _written = writeln!(error, "{failure}");
            2
        }
    }
}

/// Run the read-only root inspection from `BOUNDARY NAME HOME REPORT`.
///
/// Status 0, 3 and 4 name a finished inspection: complete, incomplete and refusing.
/// Status 2 is a refusal of the inspection itself, and 1 a failed report.
pub(crate) fn inspect_roots_entry<I, A, E>(arguments: I, error: &mut E) -> u8
where
    I: IntoIterator<Item = A>,
    A: Into<OsString>,
    E: io::Write,
{
    let inspected = Step::parse("inspect-roots", arguments)
        .map_err(|failure| failure.to_string())
        .and_then(|step| {
            inspect_roots(&step.rows, &step.identity)
                .map(|inspection| (inspection, step.report))
                .map_err(|failure| failure.to_string())
        });
    let (inspection, report_path) = match inspected {
        Ok(inspected) => inspected,
        Err(failure) => {
            let _written = writeln!(error, "{failure}");
            return 2;
        }
    };
    let status = inspection.status();
    let counts = inspection.would_counts();
    let result = OpenOptions::new()
        .append(true)
        .open(&report_path)
        .and_then(|mut report| {
            writeln!(
                report,
                "inspection {status} {} {}",
                counts.created, counts.corrected
            )?;
            writeln!(report, "{}", inspection.to_json())
        });
    if let Err(failure) = result {
        let _written = writeln!(
            error,
            "inspect refused: {}: {failure}",
            report_path.display()
        );
        1
    } else {
        status
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
pub(crate) mod tests;
